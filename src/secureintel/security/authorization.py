"""Scope-based authorization for the SecureIntel MCP tools.

Authentication answers "is this a valid token?". Authorization answers "is this
caller allowed to do this specific thing?". The two are kept separate: a
perfectly valid token with no scopes, or with the wrong scopes, is still refused
here.

Least-privilege mapping
-----------------------

===============================  ===================
Tool                             Required scope
===============================  ===================
``get_vulnerability``            ``security:read``
``find_exploited_vulnerabilities``  ``security:read``
``search_vulnerabilities``       ``security:search``
``get_security_statistics``      ``security:stats``
===============================  ===================

Two independent enforcement points are used deliberately:

1. :class:`ScopeAuthorizationMiddleware` runs at the context tier, before the
   tool handler is resolved or executed. A refused call therefore never reaches
   the tool, and never touches the dataset.
2. :func:`require_scope` is called inside each handler. It is defence in depth:
   if a future refactor drops the middleware, or a tool is registered without
   it, the handler still refuses.

Both read the same ``TOOL_REQUIRED_SCOPES`` table, so the two layers cannot drift
apart, and both are exercised by tests.
"""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable, Mapping, Optional, TypeVar

from mcp import MCPError
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.context import ServerRequestContext

_logger = logging.getLogger("secureintel.authz")

#: Application-level JSON-RPC code reported when a valid token lacks the scope a
#: tool requires. JSON-RPC reserves -32000..-32099 for implementation-defined
#: codes; the SDK defines no insufficient-scope code of its own, so this constant
#: is local to SecureIntel rather than borrowed from a specification it does not
#: appear in. RFC 6750's ``insufficient_scope`` is an OAuth error code, not a
#: JSON-RPC code, so the two namespaces are kept distinct.
INSUFFICIENT_SCOPE = -32002

#: The single source of truth for which scope each tool needs.
TOOL_REQUIRED_SCOPES: Mapping[str, str] = {
    "get_vulnerability": "security:read",
    "find_exploited_vulnerabilities": "security:read",
    "search_vulnerabilities": "security:search",
    "get_security_statistics": "security:stats",
}


class AuthorizationError(Exception):
    """Raised internally when a caller's token lacks the required scope.

    Carries no token material and no internal detail beyond the scope that was
    missing, which the caller is already expected to know.
    """

    def __init__(self, required_scope: str) -> None:
        super().__init__(f"required scope {required_scope!r} is missing from the access token")
        self.required_scope = required_scope


def required_scope_for(tool_name: str) -> Optional[str]:
    """The scope a tool requires, or ``None`` when the tool is unprotected.

    A tool absent from the table is one this server does not know about. Treating
    an unknown tool as "no scope needed" would be a fail-open mistake, so callers
    must decide explicitly; see :func:`check_tool_scope`.
    """
    return TOOL_REQUIRED_SCOPES.get(tool_name)


def check_tool_scope(tool_name: str, scopes: Optional[list[str]]) -> None:
    """Raise :class:`AuthorizationError` unless ``scopes`` covers the tool.

    An unknown tool name raises too. That is deliberate: if a tool is added to the
    server and forgotten here, the safe outcome is a refusal that someone notices,
    not silent access.
    """
    required = required_scope_for(tool_name)
    if required is None:
        raise AuthorizationError(f"no scope policy is defined for tool {tool_name!r}")
    if not scopes or required not in scopes:
        raise AuthorizationError(required)


_T = TypeVar("_T")


class ScopeAuthorizationMiddleware:
    """Context-tier middleware enforcing :data:`TOOL_REQUIRED_SCOPES`.

    Implements the SDK's ``ServerMiddleware`` protocol, which runs before
    validation, tool lookup and the handler call. A refusal here means the tool
    body never executes at all.

    The middleware is inert when no token is present in the context. That is the
    in-process and ``stdio`` case, where the SDK never populates one: there is no
    ``Authorization`` header to enforce, and pretending otherwise would break
    ordinary unit testing. Over Streamable HTTP the bearer middleware always runs
    first, so an anonymous request is rejected with 401 before reaching this code.
    """

    def __init__(self, table: Optional[Mapping[str, str]] = None) -> None:
        self._table = dict(table if table is not None else TOOL_REQUIRED_SCOPES)

    async def __call__(
        self,
        ctx: ServerRequestContext[Any],
        call_next: Callable[[ServerRequestContext[Any]], Awaitable[_T]],
    ) -> _T:
        tool_name = self._tool_name_from(ctx)
        if tool_name is not None and tool_name in self._table:
            token = get_access_token()
            if token is not None:
                required = self._table[tool_name]
                if required not in (token.scopes or []):
                    # Logged without the token, and surfaced to the caller as a
                    # refusal naming only the scope that was missing.
                    _logger.info(
                        "denied tool %s: token for client %r lacks scope %s",
                        tool_name,
                        token.client_id,
                        required,
                    )
                    # Raised as MCPError, not as the bare AuthorizationError.
                    # The SDK treats any other exception as an unexpected crash
                    # and reports it with JSON-RPC code 0, which is not a code a
                    # client can act on.
                    raise MCPError(
                        code=INSUFFICIENT_SCOPE,
                        message=(
                            f"insufficient_scope: tool {tool_name!r} requires the "
                            f"{required!r} scope"
                        ),
                        data={"required_scope": required},
                    ) from None
        return await call_next(ctx)

    @staticmethod
    def _tool_name_from(ctx: ServerRequestContext[Any]) -> Optional[str]:
        if ctx.method != "tools/call":
            return None
        params = ctx.params or {}
        name = params.get("name")
        return name if isinstance(name, str) else None


def require_scope(tool_name: str) -> None:
    """Handler-level scope check, for defence in depth.

    Raises :class:`AuthorizationError` when the current request's token lacks the
    scope this tool needs. A missing token context is treated as unauthorized:
    over HTTP the request never gets this far unauthenticated, so its absence
    here means the call arrived by a path where scope cannot be established.
    """
    token = get_access_token()
    if token is None:
        raise AuthorizationError(
            (TOOL_REQUIRED_SCOPES.get(tool_name) or "unknown")
        )
    check_tool_scope(tool_name, list(token.scopes or []))
