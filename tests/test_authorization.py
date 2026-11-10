"""Tests for scope-based authorization.

Covers the scope table, the handler-level check, and the context-tier middleware
that refuses a call before its handler runs.

The tests do not weaken the middleware to make a pass: the middleware is
exercised with a real token context installed via the SDK's own
``auth_context_var``, exactly as the bearer middleware installs it in production.
"""

from __future__ import annotations

from contextlib import contextmanager

import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

from mcp import MCPError

from secureintel.security.authorization import (
    INSUFFICIENT_SCOPE,
    TOOL_REQUIRED_SCOPES,
    AuthorizationError,
    ScopeAuthorizationMiddleware,
    check_tool_scope,
    require_scope,
    required_scope_for,
)
from tests.conftest import local_developer_session

READ = "security:read"
SEARCH = "security:search"
STATS = "security:stats"


pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def token(*scopes: str) -> AccessToken:
    return AccessToken(
        token="test-token",
        client_id="test-client",
        scopes=list(scopes),
        expires_at=None,
        resource="https://mcp.example.test/mcp",
    )


class FakeContext:
    """Minimal stand-in exposing only what the middleware reads."""

    def __init__(self, method: str, params: dict | None) -> None:
        self.method = method
        self.params = params


class TestScopeTable:
    def test_declared_mapping_is_exactly_the_specified_one(self) -> None:
        assert dict(TOOL_REQUIRED_SCOPES) == {
            "get_vulnerability": "security:read",
            "find_exploited_vulnerabilities": "security:read",
            "search_vulnerabilities": "security:search",
            "get_security_statistics": "security:stats",
        }

    def test_every_tool_is_covered(self) -> None:
        registered = {
            "get_vulnerability",
            "find_exploited_vulnerabilities",
            "search_vulnerabilities",
            "get_security_statistics",
        }

        assert registered == set(TOOL_REQUIRED_SCOPES)

    def test_required_scope_lookup(self) -> None:
        assert required_scope_for("get_vulnerability") == READ
        assert required_scope_for("search_vulnerabilities") == SEARCH
        assert required_scope_for("get_security_statistics") == STATS

    def test_unknown_tool_has_no_policy(self) -> None:
        assert required_scope_for("delete_everything") is None


class TestCheckToolScope:
    def test_allows_the_required_scope(self) -> None:
        check_tool_scope("get_vulnerability", [READ])

    def test_allows_extra_scopes(self) -> None:
        check_tool_scope("get_vulnerability", [READ, SEARCH, STATS])

    @pytest.mark.parametrize(
        ("tool", "held"),
        [
            ("get_vulnerability", [SEARCH]),
            ("get_vulnerability", []),
            ("search_vulnerabilities", [READ]),
            ("get_security_statistics", [READ, SEARCH]),
        ],
    )
    def test_refuses_insufficient_scope(self, tool: str, held: list[str]) -> None:
        with pytest.raises(AuthorizationError):
            check_tool_scope(tool, held)

    def test_refuses_none_scopes(self) -> None:
        with pytest.raises(AuthorizationError):
            check_tool_scope("get_vulnerability", None)

    def test_unknown_tool_is_refused_not_allowed(self) -> None:
        """Fail closed: an unmapped tool must not be reachable by default."""
        with pytest.raises(AuthorizationError, match="no scope policy"):
            check_tool_scope("brand_new_tool", [READ, SEARCH, STATS])


@contextmanager
def as_caller(*scopes: str):
    """Install an authenticated caller into the SDK's auth context.

    Uses the SDK's own context variable and its ``AuthenticatedUser`` wrapper,
    which is exactly what the bearer middleware populates in production, so these
    tests exercise the same lookup path ``get_access_token()`` reads.
    """
    var = auth_context_var
    marker = var.set(AuthenticatedUser(token(*scopes)))
    try:
        yield
    finally:
        var.reset(marker)


@contextmanager
def as_anonymous():
    """Run with no token in the auth context."""
    var = auth_context_var
    marker = var.set(None)
    try:
        yield
    finally:
        var.reset(marker)


@contextmanager
def as_developer():
    """Present a full-scope caller; see tests/conftest.py for why this exists."""
    with local_developer_session():
        yield


class TestRequireScope:
    def test_allows_a_scoped_token(self) -> None:
        with as_caller(READ):
            require_scope("get_vulnerability")

    def test_refuses_a_token_without_the_scope(self) -> None:
        with as_caller(STATS):
            with pytest.raises(AuthorizationError) as excinfo:
                require_scope("get_vulnerability")

        assert excinfo.value.required_scope == READ

    def test_missing_token_context_is_refused(self) -> None:
        """No token means scope cannot be established, so the call is denied."""
        with as_anonymous():
            with pytest.raises(AuthorizationError):
                require_scope("get_vulnerability")


class TestMiddleware:
    async def test_allows_a_token_with_the_scope(self) -> None:
        called = []

        async def call_next(ctx):
            called.append(ctx)
            return "ok"

        with as_caller(STATS):
            result = await ScopeAuthorizationMiddleware()(
                FakeContext("tools/call", {"name": "get_security_statistics"}), call_next
            )

        assert result == "ok"
        assert len(called) == 1

    async def test_blocks_before_the_handler_runs(self) -> None:
        """The refusal must happen before any tool body executes."""
        called = []

        async def call_next(ctx):
            called.append(ctx)
            return "ok"

        with as_caller(READ):
            with pytest.raises(MCPError) as excinfo:
                await ScopeAuthorizationMiddleware()(
                    FakeContext("tools/call", {"name": "get_security_statistics"}), call_next
                )

        assert called == [], "handler must not run when scope is insufficient"
        assert excinfo.value.code == INSUFFICIENT_SCOPE
        assert excinfo.value.data["required_scope"] == STATS

    async def test_cross_scope_tool_call_is_blocked(self) -> None:
        """A token scoped for search must not reach the stats tool."""
        async def call_next(ctx):
            return "ok"

        with as_caller(SEARCH):
            with pytest.raises(MCPError):
                await ScopeAuthorizationMiddleware()(
                    FakeContext("tools/call", {"name": "get_security_statistics"}), call_next
                )

    async def test_read_scope_cannot_reach_search(self) -> None:
        async def call_next(ctx):
            return "ok"

        with as_caller(READ):
            with pytest.raises(MCPError):
                await ScopeAuthorizationMiddleware()(
                    FakeContext("tools/call", {"name": "search_vulnerabilities"}), call_next
                )

    async def test_read_scope_reaches_both_read_tools(self) -> None:
        async def call_next(ctx):
            return "ok"

        with as_caller(READ):
            for tool in ("get_vulnerability", "find_exploited_vulnerabilities"):
                assert (
                    await ScopeAuthorizationMiddleware()(
                        FakeContext("tools/call", {"name": tool}), call_next
                    )
                    == "ok"
                )

    async def test_token_with_no_scopes_is_blocked(self) -> None:
        async def call_next(ctx):
            return "ok"

        with as_caller():
            with pytest.raises(MCPError):
                await ScopeAuthorizationMiddleware()(
                    FakeContext("tools/call", {"name": "get_vulnerability"}), call_next
                )

    async def test_non_tool_methods_pass_through(self) -> None:
        """Only tools/call is scope-gated; discovery and listing are not."""
        async def call_next(ctx):
            return "ok"

        with as_caller():
            for method, params in (
                ("initialize", None),
                ("tools/list", {}),
                ("resources/list", {}),
            ):
                assert (
                    await ScopeAuthorizationMiddleware()(
                        FakeContext(method, params), call_next
                    )
                    == "ok"
                )

    async def test_inert_without_a_token_context(self) -> None:
        """In-process and stdio have no Authorization header, so nothing is enforced.

        The middleware must not break ordinary unit testing; over HTTP the bearer
        middleware has already rejected anonymous requests with 401.
        """
        async def call_next(ctx):
            return "ok"

        with as_anonymous():
            result = await ScopeAuthorizationMiddleware()(
                FakeContext("tools/call", {"name": "get_vulnerability"}), call_next
            )

        assert result == "ok"

    async def test_malformed_params_do_not_crash(self) -> None:
        async def call_next(ctx):
            return "ok"

        with as_caller(READ):
            for params in ({}, {"name": None}, {"name": 123}, {"other": "x"}):
                assert (
                    await ScopeAuthorizationMiddleware()(
                        FakeContext("tools/call", params), call_next
                    )
                    == "ok"
                )
