"""Tests for the server entry points.

These exist because the documented way to start the server is a public API, and
it broke once: ``streamable_http_app`` passed an already-loaded store to
``build_server``, which expected a dataset path, so ``python -m secureintel.server``
raised TypeError before binding a port. Nothing else caught it, because every
other test built its server directly.

So the composition is asserted here, for the same code path ``main`` uses.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from secureintel.data.store import VulnerabilityStore
from secureintel.server import (
    build_server,
    build_store,
    create_server,
    server_for_store,
    streamable_http_app,
)

DATASET = Path(__file__).resolve().parent.parent / "data" / "vulnerabilities.json"


@pytest.fixture
def store() -> VulnerabilityStore:
    if not DATASET.exists():
        pytest.skip("no bundled dataset")
    return VulnerabilityStore.from_path(DATASET)


class TestEntryPoints:
    def test_server_for_store_accepts_a_store(self, store: VulnerabilityStore) -> None:
        """The function the app factory calls must not expect a path."""
        assert server_for_store(store, env={"SECUREINTEL_AUTH_MODE": "off"}) is not None

    def test_streamable_http_app_builds(self, store: VulnerabilityStore) -> None:
        """Regression: this used to raise TypeError before binding a port."""
        server, app = streamable_http_app(store, env={"SECUREINTEL_AUTH_MODE": "off"})

        assert server is not None
        assert app is not None
        assert any(
            getattr(mw, "cls", None).__name__ == "AuthFailureAuditMiddleware"
            for mw in app.user_middleware
        ), "the auth-failure audit observer must be installed"

    def test_build_server_loads_from_a_path(self) -> None:
        if not DATASET.exists():
            pytest.skip("no bundled dataset")
        server = build_server(DATASET, env={"SECUREINTEL_AUTH_MODE": "off"})

        assert server is not None

    def test_build_store_returns_a_store(self) -> None:
        if not DATASET.exists():
            pytest.skip("no bundled dataset")
        assert isinstance(build_store(DATASET), VulnerabilityStore)

    def test_missing_dataset_fails_with_a_clear_message(self, tmp_path: Path) -> None:
        with pytest.raises(SystemExit, match="not found"):
            build_server(tmp_path / "absent.json")

    def test_corrupt_dataset_fails_with_a_clear_message(self, tmp_path: Path) -> None:
        bad = tmp_path / "vulnerabilities.json"
        bad.write_text("{not json", encoding="utf-8")

        with pytest.raises(SystemExit, match="not valid JSON"):
            build_server(bad)

    def test_incomplete_oauth_config_fails_fast(self, store: VulnerabilityStore) -> None:
        """A resource server that cannot verify a token must refuse to start."""
        with pytest.raises(SystemExit, match="SECUREINTEL_OAUTH_ISSUER_URL"):
            server_for_store(store, env={"SECUREINTEL_AUTH_MODE": "jwt"})

    def test_create_server_without_auth_still_works(
        self, store: VulnerabilityStore
    ) -> None:
        assert create_server(store) is not None


class TestUnauthenticatedDevMode:
    """With authentication off, the documented development path must work.

    Regression: the handler-level scope check denied every call when no token was
    present, so `python -m secureintel.server` with the default
    SECUREINTEL_AUTH_MODE=off listed all four tools and then refused every one of
    them with insufficient_scope. The mode is decided once, at construction, from
    the configured auth mode -- never inferred per request.
    """

    def test_dev_mode_tools_are_callable(self, store: VulnerabilityStore) -> None:
        """The tools must actually run, not merely be listed.

        This is the test that catches the original defect: it invokes a tool and
        asserts on its result, so reverting the fix makes it fail.
        """
        import asyncio

        from mcp import Client
        from mcp.server.auth.middleware.auth_context import auth_context_var

        async def run() -> dict:
            server = server_for_store(store, env={"SECUREINTEL_AUTH_MODE": "off"})
            async with Client(server, raise_exceptions=True) as client:
                return await client.call_tool("get_security_statistics", {})

        # No caller in the auth context at all: exactly the dev-mode situation.
        auth_context_var.set(None)
        result = asyncio.run(run())

        assert result.is_error is False
        assert result.structured_content["record_count"] > 0


class TestCliParsing:
    def test_defaults_are_loopback(self) -> None:
        """The safe default must not be a public bind."""
        from secureintel.server import main

        with pytest.raises(SystemExit, match="loopback"):
            main(["--host", "0.0.0.0"])

    def test_help_lists_documented_flags(self, capsys) -> None:
        from secureintel.server import main

        with pytest.raises(SystemExit):
            main(["--help"])
        out = capsys.readouterr().out

        for flag in ("--dataset", "--host", "--port", "--path"):
            assert flag in out
