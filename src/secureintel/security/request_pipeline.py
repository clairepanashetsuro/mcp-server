"""Request pipeline for the SecureIntel MCP server.

One middleware, in the SDK's context tier, performs the three checks that must
happen before any tool body executes, in this order:

1. **Rate limit.** Checked first so a flooding client is stopped before it can
   spend any other work.
2. **Scope.** Only once the caller is known to be within its quota.

Both read from the verified ``AccessToken`` installed by the SDK's bearer
middleware. Neither trusts a request header.

Every outcome is audited: allowed, rate-limited, scope-denied, and tool invoked.

Why the context tier
--------------------

This is the only SDK hook that runs after authentication with the caller's
identity available. An ASGI middleware added to the returned Starlette app is
placed *outside* the SDK's ``AuthenticationMiddleware``, so it observes requests
before any token is verified -- verified experimentally: ``scope["auth"]`` is
absent and ``get_access_token()`` returns ``None``. That makes it useless for
per-identity limiting, and using an unverified header as a key would let one
caller frame another.

The cost of this choice is that a refusal is delivered as a JSON-RPC error inside
an HTTP 200 rather than an HTTP 429 with a ``Retry-After`` header; the retry
guidance is carried in the error's ``data`` instead. See the README.
"""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable, Optional, TypeVar

from mcp import MCPError
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.context import ServerRequestContext

from secureintel.security.audit import (
    EVENT_AUTHZ_DENIED,
    EVENT_TOOL_INVOKED,
    OUTCOME_DENIED,
    OUTCOME_SUCCESS,
    audit_event,
)
from secureintel.security.authorization import (
    INSUFFICIENT_SCOPE,
    TOOL_REQUIRED_SCOPES,
)
from secureintel.security.rate_limit import RATE_LIMITED, RateLimiter

_logger = logging.getLogger("secureintel.request")

_T = TypeVar("_T")

#: Methods that consume quota. Notifications are excluded because the SDK routes
#: them differently and a client cannot flood them the way it can requests.
_COUNTED_METHODS = frozenset(
    {
        "initialize",
        "tools/list",
        "tools/call",
        "resources/list",
        "resources/read",
        "resources/templates/list",
        "prompts/list",
        "ping",
    }
)


class SecurityMiddleware:
    """Rate limiting, scope enforcement and audit logging for every request."""

    def __init__(
        self,
        limiter: RateLimiter,
        *,
        scope_table: Optional[dict[str, str]] = None,
    ) -> None:
        self._limiter = limiter
        self._scopes = dict(scope_table if scope_table is not None else TOOL_REQUIRED_SCOPES)

    async def __call__(
        self,
        ctx: ServerRequestContext[Any],
        call_next: Callable[[ServerRequestContext[Any]], Awaitable[_T]],
    ) -> _T:
        token = get_access_token()
        # An absent token context means the request did not arrive over an
        # authenticated HTTP transport (in-process client, or stdio). There is
        # nothing to rate limit and no identity to scope against, so the request
        # proceeds; over HTTP the bearer middleware has already answered 401.
        if token is None:
            return await call_next(ctx)

        if ctx.method in _COUNTED_METHODS:
            decision = self._limiter.check(
                subject=token.subject, client_id=token.client_id
            )
            if not decision.allowed:
                self._audit_rate_limited(ctx, token, decision)
                raise MCPError(
                    code=RATE_LIMITED,
                    message=(
                        "rate_limited: too many requests for this caller; retry "
                        f"after {decision.retry_after_seconds}s"
                    ),
                    data={
                        "retry_after_seconds": decision.retry_after_seconds,
                        "limit": decision.limit,
                        "reason": "identity_unavailable"
                        if decision.identity is None
                        else "limit_exceeded",
                    },
                ) from None

        tool_name = self._tool_name(ctx)
        if tool_name is not None and tool_name in self._scopes:
            required = self._scopes[tool_name]
            if required not in (token.scopes or []):
                audit_event(
                    EVENT_AUTHZ_DENIED,
                    outcome=OUTCOME_DENIED,
                    principal=token.subject or token.client_id,
                    client_id=token.client_id,
                    tool=tool_name,
                    reason="insufficient_scope",
                    request_id=ctx.request_id,
                    required_scope=required,
                )
                raise MCPError(
                    code=INSUFFICIENT_SCOPE,
                    message=(
                        f"insufficient_scope: tool {tool_name!r} requires the "
                        f"{required!r} scope"
                    ),
                    data={"required_scope": required},
                ) from None

        result = await call_next(ctx)

        if tool_name is not None:
            audit_event(
                EVENT_TOOL_INVOKED,
                outcome=OUTCOME_SUCCESS,
                principal=token.subject or token.client_id,
                client_id=token.client_id,
                tool=tool_name,
                request_id=ctx.request_id,
            )
        return result

    @staticmethod
    def _tool_name(ctx: ServerRequestContext[Any]) -> Optional[str]:
        if ctx.method != "tools/call":
            return None
        params = ctx.params or {}
        name = params.get("name")
        return name if isinstance(name, str) else None

    @staticmethod
    def _audit_rate_limited(ctx, token, decision) -> None:
        # The limiter already recorded the rejection; this adds the tool and
        # request id, which the limiter cannot see.
        audit_event(
            "rate_limited",
            outcome=OUTCOME_DENIED,
            principal=token.subject or token.client_id,
            client_id=token.client_id,
            tool=SecurityMiddleware._tool_name(ctx),
            reason="limit_exceeded",
            retry_after_seconds=decision.retry_after_seconds,
            request_id=ctx.request_id,
        )
