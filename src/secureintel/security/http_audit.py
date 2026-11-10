"""Outermost HTTP observer that audits requests the SDK rejects before dispatch.

An ASGI middleware added to the returned Starlette app is placed *outside* the
SDK's ``AuthenticationMiddleware``. That makes it useless for rate limiting --
no identity exists yet -- but it is exactly the right vantage point for one job:
seeing the HTTP status the transport ultimately produced.

Its single purpose is to record an ``auth_failure`` for requests the SDK answered
with 401, including those that never reached the token verifier at all because no
``Authorization`` header was present. Without this, a flood of header-less
requests would leave no trace.

It is deliberately **observational**. It cannot grant access, cannot alter a
status, and cannot weaken authentication: it only reads the response status after
the SDK has finished deciding. Its position in the stack is not relied upon for
any security property, so an SDK reordering would cost audit coverage, not safety.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Optional

from secureintel.security.audit import (
    EVENT_AUTH_FAILURE,
    OUTCOME_FAILURE,
    audit_event,
)

_logger = logging.getLogger("secureintel.http")

#: Statuses worth an audit record. 401 is the authentication refusal; 403 is the
#: SDK's insufficient-scope refusal at the connection gate.
AUDITED_STATUSES = frozenset({401, 403})


class AuthFailureAuditMiddleware:
    """Audit 401/403 responses produced by the SDK's authentication layer."""

    def __init__(self, app: Callable, *, statuses: Optional[frozenset[int]] = None) -> None:
        self.app = app
        self._statuses = statuses if statuses is not None else AUDITED_STATUSES

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        status_holder: dict[str, Any] = {"status": None}

        async def send_wrapper(message: dict) -> None:
            if message.get("type") == "http.response.start":
                status_holder["status"] = message.get("status")
            await send(message)

        await self.app(scope, receive, send_wrapper)

        status = status_holder["status"]
        if status in self._statuses:
            audit_event(
                EVENT_AUTH_FAILURE,
                outcome=OUTCOME_FAILURE,
                # No identity: the request was refused before one existed.
                principal=None,
                client_id=None,
                reason="http_401" if status == 401 else "http_403",
                path=scope.get("path"),
                status=status,
            )
