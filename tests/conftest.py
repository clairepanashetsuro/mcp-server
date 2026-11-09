"""Shared test fixtures.

Establishes a full-scope caller for in-process MCP tests.

The MCP SDK's in-memory ``Client(mcp)`` connects straight to the server object
and skips the HTTP layer entirely -- the SDK's own documentation notes that
authorization "does not" apply there. The tool handlers still run their
defence-in-depth scope check, though, and with no token context that check
correctly refuses. So an in-process test needs a caller.

This fixture installs a token holding every scope, which is the honest analogue
of a developer running the server locally against a full-access credential.
It does not weaken any production code path, and it cannot mask an authorization
bug: scope enforcement is verified for real, over HTTP, in ``test_auth_http.py``.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

ALL_SCOPES = ("security:read", "security:search", "security:stats")


@contextmanager
def local_developer_session() -> Iterator[None]:
    """Present a full-scope caller for the duration of the block."""
    var = auth_context_var
    marker = var.set(
        AuthenticatedUser(
            AccessToken(
                token="in-process-test-token",
                client_id="in-process-test-client",
                scopes=list(ALL_SCOPES),
                resource="in-process",
            )
        )
    )
    try:
        yield
    finally:
        var.reset(marker)


@pytest.fixture(autouse=True)
def _default_caller():
    """Wrap every test in the full-scope in-process caller.

    Tests that need a specific scope, or no token at all, install their own
    context inside this block and it takes precedence.
    """
    with local_developer_session():
        yield
