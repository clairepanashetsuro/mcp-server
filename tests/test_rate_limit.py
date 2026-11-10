"""Tests for rate limiting, identity isolation and audit logging.

The limiter takes an injected clock, so every boundary and window-expiry case is
exercised deterministically without sleeping.
"""

from __future__ import annotations

import io
import json
import logging
from typing import Iterator

import pytest

from secureintel.security.audit import (
    EVENT_AUTH_FAILURE,
    EVENT_AUTHZ_DENIED,
    EVENT_RATE_LIMITED,
    EVENT_TOOL_INVOKED,
    OUTCOME_DENIED,
    OUTCOME_SUCCESS,
    audit_event,
    configure_audit_logging,
    principal_hash,
    redact_for_log,
)
from secureintel.security.rate_limit import (
    IDENTITY_CLIENT_ID,
    IDENTITY_SUBJECT,
    RATE_LIMITED,
    RateLimitConfig,
    RateLimiter,
    resolve_identity,
)


class FakeClock:
    """A clock the test advances explicitly."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_limiter(
    *, limit: int = 3, window: float = 60.0, strategy: str = IDENTITY_SUBJECT
) -> tuple[RateLimiter, FakeClock]:
    clock = FakeClock()
    limiter = RateLimiter(
        RateLimitConfig(
            limit=limit, window_seconds=window, identity_strategy=strategy
        ),
        clock=clock,
    )
    return limiter, clock


class TestConfiguration:
    def test_defaults(self) -> None:
        config = RateLimitConfig().validate()

        assert config.enabled is True
        assert config.limit == 60
        assert config.window_seconds == 60.0
        assert config.identity_strategy == IDENTITY_SUBJECT

    @pytest.mark.parametrize("limit", [0, -1])
    def test_limit_must_be_positive(self, limit: int) -> None:
        with pytest.raises(ValueError, match="at least 1"):
            RateLimitConfig(limit=limit).validate()

    @pytest.mark.parametrize("window", [0, -5])
    def test_window_must_be_positive(self, window: float) -> None:
        with pytest.raises(ValueError, match="must be positive"):
            RateLimitConfig(window_seconds=window).validate()

    def test_unknown_strategy_rejected(self) -> None:
        with pytest.raises(ValueError, match="identity_strategy"):
            RateLimitConfig(identity_strategy="ip_address").validate()


class TestIdentityResolution:
    def test_subject_is_preferred(self) -> None:
        identity = resolve_identity(subject="alice", client_id="app")

        assert identity.key == "subject:alice"
        assert identity.kind == IDENTITY_SUBJECT
        assert identity.used_fallback is False

    def test_falls_back_to_client_when_no_subject(self) -> None:
        """The fallback is explicit, not accidental, and is reported."""
        identity = resolve_identity(subject=None, client_id="app")

        assert identity.key == "client:app"
        assert identity.used_fallback is True

    def test_client_strategy_ignores_subject(self) -> None:
        identity = resolve_identity(
            subject="alice", client_id="app", strategy=IDENTITY_CLIENT_ID
        )

        assert identity.key == "client:app"
        assert identity.used_fallback is False

    def test_no_identity_at_all_returns_none(self) -> None:
        assert resolve_identity(subject=None, client_id=None) is None

    def test_empty_strings_are_not_identities(self) -> None:
        assert resolve_identity(subject="", client_id="") is None


class TestBoundaries:
    def test_requests_up_to_the_limit_are_allowed(self) -> None:
        limiter, _ = make_limiter(limit=3)

        for _ in range(3):
            assert limiter.check(subject="a", client_id="c").allowed is True

    def test_the_next_request_is_refused(self) -> None:
        limiter, _ = make_limiter(limit=3)
        for _ in range(3):
            limiter.check(subject="a", client_id="c")

        decision = limiter.check(subject="a", client_id="c")

        assert decision.allowed is False
        assert decision.remaining == 0
        assert decision.retry_after_seconds > 0

    def test_limit_of_one_allows_exactly_one(self) -> None:
        limiter, _ = make_limiter(limit=1)

        assert limiter.check(subject="a", client_id="c").allowed is True
        assert limiter.check(subject="a", client_id="c").allowed is False

    def test_remaining_counts_down(self) -> None:
        limiter, _ = make_limiter(limit=3)

        assert limiter.check(subject="a", client_id="c").remaining == 2
        assert limiter.check(subject="a", client_id="c").remaining == 1
        assert limiter.check(subject="a", client_id="c").remaining == 0

    def test_disabled_limiter_allows_everything(self) -> None:
        clock = FakeClock()
        limiter = RateLimiter(
            RateLimitConfig(enabled=False, limit=1, window_seconds=60), clock=clock
        )

        for _ in range(50):
            assert limiter.check(subject="a", client_id="c").allowed is True


class TestWindowExpiry:
    def test_budget_recovers_after_the_window(self) -> None:
        limiter, clock = make_limiter(limit=2, window=60)
        assert limiter.check(subject="a", client_id="c").allowed
        assert limiter.check(subject="a", client_id="c").allowed
        assert limiter.check(subject="a", client_id="c").allowed is False

        clock.advance(59)
        assert limiter.check(subject="a", client_id="c").allowed is False

        clock.advance(2)  # now 61s past the first hit
        assert limiter.check(subject="a", client_id="c").allowed is True

    def test_sliding_window_rejects_the_fixed_boundary_burst(self) -> None:
        """A fixed window would let a caller double-spend across the boundary.

        With limit=3 over a 10s window, a fixed window aligned to [1000,1010)
        accepts three requests up to 1009.9 and three more from 1010.1 -- six in
        0.2 seconds. The sliding window keeps the total to five, because the hit
        at t=1009.9 is still inside the window when 1010.1 arrives.
        """
        limiter, clock = make_limiter(limit=3, window=10)

        allowed = 0
        for step in (0.0, 0.0, 9.9, 10.1, 10.1, 10.2):
            clock.now = 1000.0 + step
            if limiter.check(subject="a", client_id="c").allowed:
                allowed += 1

        assert allowed == 5, "a fixed window would have permitted 6"

    def test_retry_after_points_at_the_next_free_slot(self) -> None:
        limiter, clock = make_limiter(limit=1, window=30)
        limiter.check(subject="a", client_id="c")

        clock.advance(10)
        decision = limiter.check(subject="a", client_id="c")

        assert decision.allowed is False
        assert 19 <= decision.retry_after_seconds <= 20


class TestIdentityIsolation:
    def test_different_subjects_have_independent_budgets(self) -> None:
        limiter, _ = make_limiter(limit=2)

        assert limiter.check(subject="alice", client_id="app").allowed
        assert limiter.check(subject="alice", client_id="app").allowed
        assert limiter.check(subject="alice", client_id="app").allowed is False

        assert limiter.check(subject="bob", client_id="app").allowed is True

    def test_same_client_different_subjects_do_not_share(self) -> None:
        limiter, _ = make_limiter(limit=1, strategy=IDENTITY_SUBJECT)

        limiter.check(subject="alice", client_id="shared-app")

        assert limiter.check(subject="bob", client_id="shared-app").allowed is True

    def test_client_strategy_shares_across_subjects(self) -> None:
        limiter, _ = make_limiter(limit=1, strategy=IDENTITY_CLIENT_ID)

        assert limiter.check(subject="alice", client_id="shared-app").allowed
        assert limiter.check(subject="bob", client_id="shared-app").allowed is False

    def test_missing_subject_collapses_to_one_shared_bucket(self) -> None:
        """Documented fallback: all callers of a subject-less client share a quota."""
        limiter, _ = make_limiter(limit=2, strategy=IDENTITY_SUBJECT)

        assert limiter.check(subject=None, client_id="service").allowed
        assert limiter.check(subject=None, client_id="service").allowed
        assert limiter.check(subject=None, client_id="service").allowed is False

    def test_unidentifiable_caller_is_refused(self) -> None:
        """No identity means no quota, rather than a shared anonymous bucket."""
        limiter, _ = make_limiter(limit=100)

        decision = limiter.check(subject=None, client_id=None)

        assert decision.allowed is False
        assert decision.identity is None
        assert decision.retry_after_seconds > 0


class TestReset:
    def test_reset_clears_one_identity(self) -> None:
        limiter, _ = make_limiter(limit=1)
        limiter.check(subject="alice", client_id="app")
        limiter.check(subject="bob", client_id="app")

        limiter.reset("subject:alice")

        assert limiter.check(subject="alice", client_id="app").allowed is True
        assert limiter.check(subject="bob", client_id="app").allowed is False

    def test_reset_all_clears_everything(self) -> None:
        limiter, _ = make_limiter(limit=1)
        limiter.check(subject="alice", client_id="app")

        limiter.reset()

        assert limiter.tracked_identities() == set()
        assert limiter.check(subject="alice", client_id="app").allowed is True


class TestAuditRedaction:
    def test_principal_hash_is_stable_and_opaque(self) -> None:
        first = principal_hash("alice@example.com")

        assert first == principal_hash("alice@example.com")
        assert first != principal_hash("bob@example.com")
        assert "alice" not in first and "example.com" not in first
        assert len(first) == 16

    def test_principal_hash_of_none_is_none(self) -> None:
        assert principal_hash(None) is None

    @pytest.mark.parametrize(
        "key",
        [
            "token", "access_token", "authorization", "client_secret", "secret",
            "private_key", "arguments", "keyword", "cve_id", "payload", "api_key",
        ],
    )
    def test_forbidden_keys_are_stripped(self, key: str) -> None:
        assert redact_for_log({key: "sensitive", "safe": "value"}) == {"safe": "value"}

    def test_secrets_never_reach_the_audit_record(self, caplog) -> None:
        with caplog.at_level(logging.INFO, logger="secureintel.audit"):
            audit_event(
                EVENT_AUTH_FAILURE,
                outcome=OUTCOME_SUCCESS,
                token="eyJhbGciOi.secret.signature",
                client_secret="s3cr3t",
                authorization="Bearer abc",
                cve_id="CVE-2021-44228",
            )

        assert "eyJhbGciOi" not in caplog.text
        assert "s3cr3t" not in caplog.text
        assert "Bearer abc" not in caplog.text
        assert "CVE-2021-44228" not in caplog.text


class TestAuditRecords:
    @pytest.fixture
    def audit_log(self) -> Iterator[io.StringIO]:
        """Capture the audit stream.

        ``configure_audit_logging`` is deliberately idempotent, so the existing
        handler is detached first; otherwise every test after the first would
        write to a stream nobody is reading.
        """
        logger = logging.getLogger("secureintel.audit")
        saved = list(logger.handlers)
        logger.handlers.clear()
        stream = io.StringIO()
        configure_audit_logging(logging.INFO, stream=stream)
        yield stream
        for handler in list(logger.handlers):
            handler.flush()
        logger.handlers.clear()
        logger.handlers.extend(saved)

    def test_record_is_a_json_line(self, audit_log) -> None:
        audit_event(EVENT_TOOL_INVOKED, outcome=OUTCOME_SUCCESS, tool="ping")
        text = audit_log.getvalue().strip().splitlines()

        assert text
        record = json.loads(text[-1])
        assert record["event"] == EVENT_TOOL_INVOKED
        assert record["outcome"] == OUTCOME_SUCCESS
        assert record["tool"] == "ping"

    def test_record_carries_a_timestamp(self, audit_log) -> None:
        audit_event(EVENT_TOOL_INVOKED, outcome=OUTCOME_SUCCESS)
        record = json.loads(audit_log.getvalue().strip().splitlines()[-1])

        assert record["timestamp"].endswith("+00:00")

    def test_principal_is_hashed_in_the_record(self, audit_log) -> None:
        audit_event(
            EVENT_TOOL_INVOKED,
            outcome=OUTCOME_SUCCESS,
            principal="alice@example.com",
            client_id="app",
        )
        record = json.loads(audit_log.getvalue().strip().splitlines()[-1])

        assert record["principal"] == principal_hash("alice@example.com")
        assert record["client_id"] == "app"
        assert "alice@example.com" not in audit_log.getvalue()

    def test_rate_limit_event_records_retry_after(self, audit_log) -> None:
        audit_event(
            EVENT_RATE_LIMITED,
            outcome=OUTCOME_DENIED,
            principal="alice",
            reason="limit_exceeded",
            retry_after_seconds=42,
        )
        record = json.loads(audit_log.getvalue().strip().splitlines()[-1])

        assert record["event"] == EVENT_RATE_LIMITED
        assert record["retry_after_seconds"] == 42
        assert record["outcome"] == OUTCOME_DENIED

    def test_authorization_denial_records_the_tool_and_scope(
        self, audit_log
    ) -> None:
        audit_event(
            EVENT_AUTHZ_DENIED,
            outcome=OUTCOME_DENIED,
            principal="alice",
            tool="get_security_statistics",
            reason="insufficient_scope",
            required_scope="security:stats",
        )
        record = json.loads(audit_log.getvalue().strip().splitlines()[-1])

        assert record["tool"] == "get_security_statistics"
        assert record["required_scope"] == "security:stats"

    def test_limiter_emits_a_rate_limited_record(self, audit_log) -> None:
        limiter, _ = make_limiter(limit=1)
        limiter.check(subject="alice", client_id="app")
        limiter.check(subject="alice", client_id="app")

        record = json.loads(audit_log.getvalue().strip().splitlines()[-1])

        assert record["event"] == EVENT_RATE_LIMITED
        assert record["outcome"] == OUTCOME_DENIED

    def test_fallback_bucket_is_flagged_in_the_record(self, audit_log) -> None:
        limiter, _ = make_limiter(limit=1, strategy=IDENTITY_SUBJECT)
        limiter.check(subject=None, client_id="service")
        limiter.check(subject=None, client_id="service")

        record = json.loads(audit_log.getvalue().strip().splitlines()[-1])

        assert record["reason"] == "identity_fallback"
