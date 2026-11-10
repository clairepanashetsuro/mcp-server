"""Per-identity rate limiting for the resource server.

Scope of this limiter
---------------------

It is a **request** limiter, not a per-tool-call one: every inbound JSON-RPC
message that carries a validated identity consumes budget. That includes the
``initialize`` handshake and ``tools/list``, which is deliberate -- a client
hammering discovery is a client consuming server capacity.

Identity
--------

The bucket is keyed on a value taken from the **verified** ``AccessToken``, never
from a request header. Anyone can send an ``X-Client-Id`` header, so keying on a
header would let one caller frame another.

The key is chosen by :class:`RateLimitConfig.identity_strategy`:

``subject`` (default)
    Key on ``AccessToken.subject``. This is per-user and is the correct default.
    When a provider omits ``sub``, the limiter falls back to the ``client_id``
    bucket rather than refusing service. That fallback is *explicit and audited*:
    every request that lands in it is logged with
    ``reason="identity_fallback"``, so an operator can see that traffic has
    collapsed onto a shared bucket. See :func:`resolve_identity`.

``client_id``
    Key on ``AccessToken.client_id`` unconditionally. Useful when a provider
    issues one shared service credential for many callers.

If neither is available the request is **refused**, not lumped into a shared
bucket: an unidentifiable caller cannot be given a quota.

Concurrency and deployment
--------------------------

State is an in-process dictionary guarded by a lock. That is correct and
sufficient for the supported single-process loopback deployment, and it is the
whole reason this implementation is small.

It is **not** correct across processes. With multiple uvicorn workers or
replicas, each gets its own counters, so the effective limit multiplies by the
worker count and no process sees another's traffic. A deployment that needs a
global limit must front this server with a shared limiter (nginx
``limit_req``, an API gateway, or a Redis-backed store). This is a documented
limitation rather than a solved problem; see the README.
"""

from __future__ import annotations

import threading
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable, Deque, Optional

from secureintel.security.audit import (
    EVENT_RATE_LIMITED,
    OUTCOME_DENIED,
    audit_event,
)

#: JSON-RPC application-level code for a rate-limited request. Defined locally
#: because the SDK exports no equivalent; see authorization.py for the same
#: convention.
RATE_LIMITED = -32029

IDENTITY_SUBJECT = "subject"
IDENTITY_CLIENT_ID = "client_id"


@dataclass(frozen=True)
class RateLimitConfig:
    """Rate-limit policy."""

    enabled: bool = True
    limit: int = 60
    window_seconds: float = 60.0
    identity_strategy: str = IDENTITY_SUBJECT

    def validate(self) -> "RateLimitConfig":
        if self.limit < 1:
            raise ValueError(f"rate limit must be at least 1, got {self.limit}")
        if self.window_seconds <= 0:
            raise ValueError(
                f"rate limit window must be positive, got {self.window_seconds}"
            )
        if self.identity_strategy not in (IDENTITY_SUBJECT, IDENTITY_CLIENT_ID):
            raise ValueError(
                "identity_strategy must be 'subject' or 'client_id', got "
                f"{self.identity_strategy!r}"
            )
        return self


@dataclass(frozen=True)
class Identity:
    """A resolved caller identity and how it was derived."""

    key: str
    kind: str
    used_fallback: bool = False


@dataclass(frozen=True)
class RateLimitDecision:
    """The outcome of a limit check."""

    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int
    identity: Optional[Identity] = None


def resolve_identity(
    *, subject: Optional[str], client_id: Optional[str], strategy: str = IDENTITY_SUBJECT
) -> Optional[Identity]:
    """Derive the rate-limit bucket from verified token claims.

    Returns ``None`` when no identity can be established, which the limiter treats
    as a refusal rather than a shared bucket.
    """
    if strategy == IDENTITY_CLIENT_ID:
        if client_id:
            return Identity(key=f"client:{client_id}", kind=IDENTITY_CLIENT_ID)
        return None

    if subject:
        return Identity(key=f"subject:{subject}", kind=IDENTITY_SUBJECT)
    if client_id:
        # Explicit, audited fallback: this provider did not give us a subject, so
        # every caller of this client shares one bucket.
        return Identity(
            key=f"client:{client_id}", kind=IDENTITY_CLIENT_ID, used_fallback=True
        )
    return None


class RateLimiter:
    """A sliding-window counter keyed by identity.

    A sliding window is used rather than a fixed one because a fixed window lets a
    caller spend its whole quota at the end of one window and again at the start
    of the next, doubling the effective rate exactly at the boundary.
    """

    def __init__(
        self,
        config: RateLimitConfig,
        *,
        clock: Callable[[], float],
        monotonic: bool = True,
    ) -> None:
        self._config = config.validate()
        self._clock = clock
        self._monotonic = monotonic
        self._hits: dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    @property
    def config(self) -> RateLimitConfig:
        return self._config

    def check(
        self, *, subject: Optional[str], client_id: Optional[str]
    ) -> RateLimitDecision:
        """Consume one unit of budget for this caller, or report the limit.

        The clock is injected so tests can advance time deterministically instead
        of sleeping.
        """
        if not self._config.enabled:
            return RateLimitDecision(
                allowed=True,
                limit=self._config.limit,
                remaining=self._config.limit,
                retry_after_seconds=0,
            )

        identity = resolve_identity(
            subject=subject,
            client_id=client_id,
            strategy=self._config.identity_strategy,
        )
        if identity is None:
            # Fail closed: an unidentifiable caller cannot be given a quota.
            return RateLimitDecision(
                allowed=False,
                limit=self._config.limit,
                remaining=0,
                retry_after_seconds=self._retry_after_full_window(),
                identity=None,
            )

        now = self._clock()
        window = self._config.window_seconds

        with self._lock:
            hits = self._hits[identity.key]
            while hits and now - hits[0] >= window:
                hits.popleft()

            if len(hits) >= self._config.limit:
                # The oldest hit still inside the window is when a slot frees up.
                retry_after = max(1, int(round(hits[0] + window - now)))
                self._audit(identity, retry_after)
                return RateLimitDecision(
                    allowed=False,
                    limit=self._config.limit,
                    remaining=0,
                    retry_after_seconds=retry_after,
                    identity=identity,
                )

            hits.append(now)
            remaining = self._config.limit - len(hits)

        return RateLimitDecision(
            allowed=True,
            limit=self._config.limit,
            remaining=remaining,
            retry_after_seconds=0,
            identity=identity,
        )

    def _retry_after_full_window(self) -> int:
        return max(1, int(round(self._config.window_seconds)))

    @staticmethod
    def _audit(identity: Identity, retry_after: int) -> None:
        audit_event(
            EVENT_RATE_LIMITED,
            outcome=OUTCOME_DENIED,
            # The limiter hashes this itself; the raw identity never leaves here.
            principal=identity.key,
            reason="identity_fallback" if identity.used_fallback else "limit_exceeded",
            retry_after_seconds=retry_after,
        )

    def reset(self, identity_key: Optional[str] = None) -> None:
        """Clear counters for one identity, or all of them.

        Exposed for tests and for an operator endpoint; never called from a
        request path.
        """
        with self._lock:
            if identity_key is None:
                self._hits.clear()
            else:
                self._hits.pop(identity_key, None)

    def tracked_identities(self) -> set[str]:
        """The bucket keys currently holding state."""
        with self._lock:
            return set(self._hits)
