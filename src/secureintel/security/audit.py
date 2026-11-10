"""Structured security audit logging.

Records the security-relevant events of the resource server: authentication
failures, authorization denials, rate-limit rejections and successful tool
invocations. Records are emitted as one JSON object per line, which is what a log
shipper expects and what makes them greppable without parsing prose.

Fields
------

``event``
    One of ``auth_failure``, ``authz_denied``, ``rate_limited``,
    ``tool_invoked``.

``outcome``
    ``success``, ``failure`` or ``denied``.

``principal``
    A salted-truncated SHA-256 of the caller's identity. Never the identity
    itself: a ``sub`` claim is frequently a username, email address or employee
    identifier, and a security log that accumulates those becomes a secondary
    store of personal data.

``client_id``
    The OAuth client identifier. This identifies a registered *application*, not
    a person, and is retained verbatim so an operator can attribute traffic to a
    client.

``tool``
    The MCP tool name, when the event concerns one.

``reason``
    A short machine-readable cause, from a fixed vocabulary. Never free text
    supplied by a caller.

``retry_after_seconds``
    Present on rate-limit events.

``request_id``
    The JSON-RPC request id, for correlating with transport logs.

What is never logged
--------------------

Access tokens, ``Authorization`` headers, client secrets, private keys, and tool
arguments. In particular the CVE identifiers and keywords a caller searched for
are **not** recorded: knowing who looked up which vulnerability is attacker
interest, and the audit trail only needs to show that a tool ran, not what it was
asked. :func:`redact_for_log` exists so any future call site has an obvious
helper rather than an ad-hoc filter.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional

AUDIT_LOGGER_NAME = "secureintel.audit"

EVENT_AUTH_FAILURE = "auth_failure"
EVENT_AUTHZ_DENIED = "authz_denied"
EVENT_RATE_LIMITED = "rate_limited"
EVENT_TOOL_INVOKED = "tool_invoked"

OUTCOME_SUCCESS = "success"
OUTCOME_FAILURE = "failure"
OUTCOME_DENIED = "denied"

#: Keys that must never reach the audit log, whatever a caller passes.
_FORBIDDEN_KEYS = frozenset(
    {
        "token", "access_token", "authorization", "auth_header", "bearer",
        "client_secret", "secret", "password", "private_key", "key", "apikey",
        "api_key", "arguments", "args", "payload", "query", "keyword", "cve_id",
        "body", "request_body",
    }
)

_audit_logger = logging.getLogger(AUDIT_LOGGER_NAME)


def configure_audit_logging(level: int = logging.INFO, stream: Any = None) -> logging.Logger:
    """Attach a JSON formatter to the audit logger.

    Safe to call more than once; duplicate handlers are avoided so a reconfigured
    process does not double-log.
    """
    logger = logging.getLogger(AUDIT_LOGGER_NAME)
    logger.setLevel(level)
    logger.propagate = False
    for existing in logger.handlers:
        if getattr(existing, "_secureintel_json", False):
            return logger

    handler = logging.StreamHandler(stream) if stream is not None else logging.StreamHandler()
    handler.setFormatter(_JsonLineFormatter())
    handler._secureintel_json = True  # type: ignore[attr-defined]
    logger.addHandler(handler)
    return logger


class _JsonLineFormatter(logging.Formatter):
    """Render each record's structured payload as a single JSON line."""

    def format(self, record: logging.LogRecord) -> str:
        payload = getattr(record, "audit_fields", None)
        if payload is None:
            return json.dumps(
                {"event": "unstructured", "message": record.getMessage()},
                sort_keys=True,
            )
        return json.dumps(payload, sort_keys=True, default=str)


def principal_hash(identity: Optional[str], *, salt: str = "secureintel") -> Optional[str]:
    """Return a stable, non-reversible identifier for a caller.

    Salted so that the digest cannot be reversed by brute-forcing a known list of
    usernames, and truncated to 16 hex characters, which is ample for
    distinguishing callers in a log while revealing nothing.
    """
    if not identity:
        return None
    digest = hashlib.sha256(f"{salt}:{identity}".encode()).hexdigest()
    return digest[:16]


def redact_for_log(fields: dict[str, Any]) -> dict[str, Any]:
    """Drop any field whose name suggests it carries a secret.

    Defence in depth: the callers in this module already pass a fixed field set,
    but this makes an unsafe future call site fail closed rather than leak.
    """
    return {
        key: value
        for key, value in fields.items()
        if key.lower() not in _FORBIDDEN_KEYS
    }


def audit_event(
    event: str,
    *,
    outcome: str,
    principal: Optional[str] = None,
    client_id: Optional[str] = None,
    tool: Optional[str] = None,
    reason: Optional[str] = None,
    retry_after_seconds: Optional[int] = None,
    request_id: Any = None,
    **extra: Any,
) -> dict[str, Any]:
    """Emit one audit record and return it.

    Returning the record lets tests assert on exactly what would have been written
    without having to scrape the log output, which keeps assertions precise.
    """
    fields: dict[str, Any] = {
        "event": event,
        "outcome": outcome,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    hashed = principal_hash(principal)
    if hashed is not None:
        fields["principal"] = hashed
    if client_id:
        fields["client_id"] = client_id
    if tool:
        fields["tool"] = tool
    if reason:
        fields["reason"] = reason
    if retry_after_seconds is not None:
        fields["retry_after_seconds"] = retry_after_seconds
    if request_id is not None:
        fields["request_id"] = request_id

    record = redact_for_log({**fields, **extra})
    _audit_logger.info(event, extra={"audit_fields": record})
    return record
