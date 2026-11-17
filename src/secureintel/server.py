"""The SecureIntel MCP server.

Read-only by construction: the dataset is loaded once at startup, indexed, and
never mutated. There is no write tool and no path by which a tool call changes
any data.

Authentication modes
--------------------

``SECUREINTEL_AUTH_MODE=off`` (default)
    No token verification. Only permitted on a loopback address; ``main``
    refuses to bind anything else in this mode.

``jwt`` / ``introspection``
    The server is an OAuth 2.1 **resource server**. It verifies bearer tokens
    issued by an external authorization server, publishes RFC 9728 protected
    resource metadata so a client can discover where to get one, and enforces
    per-tool scopes.

The server never issues tokens, never signs anyone in, and contains no
authorization-server behaviour. Decoding a JWT is never treated as verification:
a token is accepted only after its signature is checked against the issuer's
published keys and its issuer, audience, expiry and required claims all match.
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path
from typing import Optional

from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings
from pydantic import AnyHttpUrl

from mcp.types import ToolAnnotations

from secureintel.data.dataset import DEFAULT_OUTPUT_PATH
from secureintel.data.store import DatasetLoadError, VulnerabilityStore
from secureintel.security.authentication import (
    SUPPORTED_SCOPES,
    AuthConfigurationError,
    auth_mode_from_env,
    build_token_verifier,
    settings_from_env,
)
from secureintel.security.audit import configure_audit_logging
from secureintel.security.authorization import ScopeAuthorizationMiddleware
from secureintel.security.http_audit import AuthFailureAuditMiddleware
from secureintel.security.rate_limit import RateLimitConfig, RateLimiter
from secureintel.security.request_pipeline import SecurityMiddleware
from secureintel.tools.statistics import STATISTICS_DESCRIPTION, make_tool
from secureintel.tools.vulnerabilities import (
    EXPLOITED_DESCRIPTION,
    GET_DESCRIPTION,
    SEARCH_DESCRIPTION,
    make_tools,
)

SERVER_NAME = "secureintel"
SERVER_VERSION = "0.1.0"

SERVER_INSTRUCTIONS = (
    "SecureIntel answers questions about the bundled CISA Known Exploited "
    "Vulnerabilities (KEV) catalog, enriched with NVD data.\n\n"
    "This is a KEV-scoped snapshot, not a complete CVE database. Every result "
    "states this in its scope_notice field. A CVE that is absent is NOT evidence "
    "that it is safe.\n\n"
    "CVSS v2.0, v3.x and v4.0 are different specifications on non-comparable "
    "scales. Every tool reports the revision, source and severity of each "
    "measurement separately, and no score is compared across versions."
)

#: Every tool here only reads, so the SDK annotations say so explicitly. A host
#: can then refuse to offer them where a mutating server was expected.
READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)

TOOL_METADATA = {
    "search_vulnerabilities": SEARCH_DESCRIPTION,
    "get_vulnerability": GET_DESCRIPTION,
    "find_exploited_vulnerabilities": EXPLOITED_DESCRIPTION,
    "get_security_statistics": STATISTICS_DESCRIPTION,
}


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def rate_limit_config_from_env(env: Optional[dict[str, str]] = None) -> RateLimitConfig:
    """Read the rate-limit policy from the environment.

    Defaults: 60 requests per 60 seconds, keyed on the token's ``subject``.
    """
    import os

    env = dict(os.environ if env is None else env)

    def read_int(name: str, default: int) -> int:
        raw = env.get(name, "").strip()
        if not raw:
            return default
        try:
            return int(raw)
        except ValueError as exc:
            raise AuthConfigurationError(
                f"{name} must be an integer, got {raw!r}"
            ) from exc

    enabled = env.get("SECUREINTEL_RATE_LIMIT_ENABLED", "true").strip().lower()
    window_raw = env.get("SECUREINTEL_RATE_LIMIT_WINDOW_SECONDS", "60").strip()
    try:
        window = float(window_raw)
    except ValueError as exc:
        raise AuthConfigurationError(
            f"SECUREINTEL_RATE_LIMIT_WINDOW_SECONDS must be a number, got {window_raw!r}"
        ) from exc

    try:
        return RateLimitConfig(
            enabled=enabled not in ("false", "0", "no", "off"),
            limit=read_int("SECUREINTEL_RATE_LIMIT_REQUESTS", 60),
            window_seconds=window,
            identity_strategy=env.get(
                "SECUREINTEL_RATE_LIMIT_IDENTITY", "subject"
            ).strip()
            or "subject",
        ).validate()
    except ValueError as exc:
        raise AuthConfigurationError(str(exc)) from exc


def _default_limiter() -> RateLimiter:
    return RateLimiter(rate_limit_config_from_env(), clock=time.monotonic)


def create_server(
    store: VulnerabilityStore,
    *,
    auth: Optional[AuthSettings] = None,
    token_verifier: Optional[object] = None,
    limiter: Optional[RateLimiter] = None,
    enforce_scopes: bool = True,
) -> MCPServer:
    """Build the MCP server with all four tools registered against ``store``.

    ``auth`` and ``token_verifier`` travel together because the SDK raises if only
    one is given. Passing neither yields an unauthenticated build, which is only
    safe on loopback.

    When both are supplied the SDK's bearer middleware verifies the token before
    any request is dispatched, and :class:`SecurityMiddleware` applies the rate
    limit and the per-tool scope table before a handler runs.

    ``enforce_scopes`` must be ``False`` only when authentication is switched off
    entirely. With authentication on it stays ``True`` and remains a genuine
    fail-closed backstop behind the middleware: over HTTP an anonymous request has
    already been answered 401 by the time a handler runs, so the handler-level
    check cannot be bypassed by simply omitting a token.

    Split out from module import so tests can construct a server over a small
    fixture dataset without loading the real 6 MB artifact.
    """
    server_kwargs: dict = {}
    if (auth is None) != (token_verifier is None):
        raise ValueError(
            "auth and token_verifier must be supplied together; the MCP SDK "
            "requires both or neither"
        )
    if auth is not None:
        server_kwargs["auth"] = auth
        server_kwargs["token_verifier"] = token_verifier
        server_kwargs["middleware"] = [
            SecurityMiddleware(
                limiter if limiter is not None else _default_limiter()
            ),
            ScopeAuthorizationMiddleware(),
        ]

    server = MCPServer(
        SERVER_NAME,
        title="SecureIntel Vulnerability Intelligence",
        instructions=SERVER_INSTRUCTIONS,
        version=SERVER_VERSION,
        **server_kwargs,
    )

    tools = make_tools(store, enforce_scopes=enforce_scopes)
    tools["get_security_statistics"] = make_tool(store, enforce_scopes=enforce_scopes)

    for name, handler in tools.items():
        handler.__doc__ = TOOL_METADATA[name]
        server.add_tool(
            handler, name=name, description=TOOL_METADATA[name], annotations=READ_ONLY
        )

    return server


def build_server(
    dataset_path: Path = DEFAULT_OUTPUT_PATH,
    *,
    env: Optional[dict[str, str]] = None,
) -> MCPServer:
    """Load the dataset and build the server, failing loudly if either is unusable.

    A server that starts against a corrupt dataset would answer every query with
    confident nonsense, so a bad artifact is a startup failure. Likewise, an
    incomplete OAuth configuration is fatal: a resource server that cannot verify
    a token has no safe way to reject one.
    """
    try:
        store = VulnerabilityStore.from_path(dataset_path)
    except DatasetLoadError as exc:
        raise SystemExit(f"error: {exc}") from exc
    return server_for_store(store, env=env)


def server_for_store(
    store: VulnerabilityStore, *, env: Optional[dict[str, str]] = None
) -> MCPServer:
    """Build the MCP server over an already-loaded store, applying OAuth config.

    Split from :func:`build_server` so that a caller holding a store -- the HTTP
    app factory, or a test with an in-memory fixture -- does not have to go back
    to a dataset path to construct a server.
    """
    mode = auth_mode_from_env(env)
    if mode == "off":
        # No authentication at all, therefore no scopes to evaluate. The server is
        # loopback-only in this mode, so this is the documented development path
        # rather than a weakening of an authenticated deployment.
        return create_server(store, enforce_scopes=False)

    try:
        settings = settings_from_env(env)
        verifier = build_token_verifier(settings, mode)
    except AuthConfigurationError as exc:
        raise SystemExit(f"error: {exc}") from exc

    # Whether the SDK should compare AccessToken.resource to the resource URL
    # depends on how the provider names its audience.
    #
    # When the audience *is* the resource URL, the SDK can do the comparison and
    # it is enabled. When the provider issues tokens under its own API identifier
    # (an Auth0 API identifier, an Entra application ID), those two differ by
    # design, and the SDK's comparison would reject every valid token. The
    # verifier already pins `aud` cryptographically via jwt.decode, so the
    # audience check happens there instead, exactly as the SDK documents.
    audience_is_resource_url = (
        settings.audience.rstrip("/") == settings.resource_server_url.rstrip("/")
    )

    auth = AuthSettings(
        issuer_url=AnyHttpUrl(settings.issuer_url),
        resource_server_url=AnyHttpUrl(settings.resource_server_url),
        # Per-tool scopes are enforced by ScopeAuthorizationMiddleware and by the
        # handlers. The SDK's own list is left empty so that a token holding only
        # one scope is not refused at the connection, before the tool it was
        # legitimately issued for can run.
        required_scopes=[],
        validate_token_resource=audience_is_resource_url,
    )
    return create_server(store, auth=auth, token_verifier=verifier)


def build_store(dataset_path: Path = DEFAULT_OUTPUT_PATH) -> VulnerabilityStore:
    """Load the dataset, failing loudly if the artifact is unusable.

    A server that started against a corrupt dataset would answer every query with
    confident nonsense, so a bad artifact is a startup failure rather than a
    runtime surprise.
    """
    try:
        return VulnerabilityStore.from_path(dataset_path)
    except DatasetLoadError as exc:
        raise SystemExit(f"error: {exc}") from exc


def streamable_http_app(
    store: VulnerabilityStore,
    *,
    path: str = "/mcp",
    env: Optional[dict[str, str]] = None,
):
    """Build the ASGI app, adding the outermost auth-failure audit observer.

    The observer sits outside the SDK's authentication middleware so it can see
    the 401s the SDK produces. It is observational only -- it cannot grant access
    or change a status -- and it is what makes a request with no
    ``Authorization`` header visible in the audit log.

    Takes an already-loaded store, so it must call :func:`server_for_store`
    rather than :func:`build_server`, which expects a dataset path.
    """
    server = server_for_store(store, env=env)
    app = server.streamable_http_app(streamable_http_path=path)
    app.add_middleware(AuthFailureAuditMiddleware)
    return server, app

def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Run the SecureIntel MCP server.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Path to the normalized dataset JSON.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind address. Required to be loopback unless OAuth is configured.",
    )
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument(
        "--path", default="/mcp", help="Streamable HTTP endpoint path."
    )
    args = parser.parse_args(argv)

    mode = auth_mode_from_env()
    if args.host not in LOOPBACK_HOSTS:
        if mode == "off":
            raise SystemExit(
                f"refusing to bind {args.host}: with SECUREINTEL_AUTH_MODE=off there "
                "is no token verification, so the server must stay on loopback. "
                "Configure an OAuth provider, or bind 127.0.0.1 and put an "
                "authenticating proxy in front of it."
            )
        print(
            f"warning: binding {args.host} with OAuth mode {mode!r}. Anyone able to "
            "reach this port can attempt token verification against your issuer."
        )

    server, app = streamable_http_app(build_store(args.dataset), path=args.path)
    configure_audit_logging()
    if mode == "off":
        banner = "UNAUTHENTICATED - loopback only"
    else:
        banner = f"OAuth resource server, mode={mode}"
    print(
        f"SecureIntel MCP listening on http://{args.host}:{args.port}{args.path} ({banner})"
    )

    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
