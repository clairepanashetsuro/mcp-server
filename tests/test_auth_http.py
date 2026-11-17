"""HTTP integration tests for the authentication and authorization boundary.

The in-process ``Client(mcp)`` connects straight to the server object and skips
the HTTP layer entirely, so it cannot observe any of this. These tests bind a
real uvicorn server on loopback and speak JSON-RPC over HTTP, which is the only
way to check the 401 challenge, the RFC 9728 metadata document, and whether an
unauthenticated caller can actually reach a tool.

Everything is loopback and self-contained: a real RSA key pair signs real tokens,
and a loopback JWKS server publishes the matching public key. No network egress
and no real identity provider is involved.
"""

from __future__ import annotations

import base64
import json
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Optional

import httpx2
import jwt
import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp.types.version import LATEST_PROTOCOL_VERSION

from secureintel.data.dataset import Dataset
from secureintel.data.store import VulnerabilityStore
from secureintel.models import KEVEntry, Vulnerability
from secureintel.security.authentication import JWTTokenVerifier, settings_from_env
from secureintel.server import create_server

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


# ------------------------------------------------------------------- test material

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_KID = "test-key-1"


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwk(key: rsa.RSAPrivateKey, kid: str) -> dict:
    numbers = key.public_key().public_numbers()

    def enc(value: int) -> str:
        return _b64u(value.to_bytes((value.bit_length() + 7) // 8, "big"))

    return {
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": enc(numbers.n), "e": enc(numbers.e),
    }


def _free_port() -> int:
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module")
def jwks_url() -> Iterator[str]:
    payload = json.dumps({"keys": [_jwk(_KEY, _KID), _jwk(_OTHER_KEY, "test-key-2")]}).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    try:
        yield f"http://{host}:{port}/jwks.json"
    finally:
        server.shutdown()
        server.server_close()


def mint(
    *,
    key: Optional[rsa.RSAPrivateKey] = None,
    scopes: str = "security:read",
    issuer: str = "PLACEHOLDER",
    audience: str = "PLACEHOLDER",
    expires_in: int = 3600,
    kid: str = _KID,
    omit: tuple[str, ...] = (),
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": issuer, "aud": audience, "sub": "user-1",
        "exp": now + expires_in, "iat": now, "scope": scopes, "azp": "test-client",
    }
    for name in omit:
        claims.pop(name, None)
    return jwt.encode(claims, key or _KEY, algorithm="RS256", headers={"kid": kid})


def unsigned_none_token(issuer: str, audience: str) -> str:
    header = _b64u(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64u(
        json.dumps({
            "iss": issuer, "aud": audience, "sub": "attacker",
            "exp": int(time.time()) + 3600,
            "scope": "security:read security:search security:stats",
        }).encode()
    )
    return f"{header}.{payload}."


def _store() -> VulnerabilityStore:
    def kev(cve_id: str, **overrides) -> KEVEntry:
        record = {
            "cveID": cve_id, "vendorProject": "Acme", "product": "Widget",
            "vulnerabilityName": "Example", "shortDescription": "Example description.",
            "requiredAction": "Patch.", "dateAdded": "2024-01-15", "dueDate": "2099-01-01",
            "knownRansomwareCampaignUse": "Unknown", "forensicTriage": "No",
            "cwes": ["CWE-120"],
        }
        record.update(overrides)
        return KEVEntry(**record)

    records = [
        Vulnerability(
            cve_id="CVE-2021-0001",
            description="Remote code execution.",
            description_lang="en",
            cvss_v3={
                "version": "3.1", "vectorString": "CVSS:3.1/AV:N",
                "baseScore": 9.8, "baseSeverity": "CRITICAL",
                "source": "nvd@nist.gov", "type": "Primary",
            },
            kev=kev("CVE-2021-0001"),
        )
    ]
    return VulnerabilityStore(
        Dataset(
            source={"kev_catalog_version": "2026.10.08"},
            reconciliation={
                "kev_entry_count": 1, "nvd_record_count": 1, "matched_count": 1,
                "only_in_kev_count": 0, "only_in_nvd_count": 0,
            },
            records=records,
        )
    )


class _AuthServer:
    """A real uvicorn server bound to loopback, running the MCP HTTP app."""

    def __init__(self, jwks_url: str) -> None:
        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.resource = f"{self.base}/mcp"
        self.issuer = "https://issuer.example.test"
        self.audience = "secureintel-api"

        settings = settings_from_env(
            {
                "SECUREINTEL_OAUTH_ISSUER_URL": self.issuer,
                "SECUREINTEL_RESOURCE_SERVER_URL": self.resource,
                "SECUREINTEL_OAUTH_AUDIENCE": self.audience,
                "SECUREINTEL_OAUTH_JWKS_URL": jwks_url,
                "SECUREINTEL_OAUTH_CLOCK_SKEW_SECONDS": "0",
            }
        )
        from mcp.server.auth.settings import AuthSettings
        from pydantic import AnyHttpUrl

        mcp = create_server(
            _store(),
            auth=AuthSettings(
                issuer_url=AnyHttpUrl(self.issuer),
                resource_server_url=AnyHttpUrl(self.resource),
                required_scopes=[],
                # The audience is a provider-specific API identifier, not the
                # resource URL, so the SDK must not compare the two. The verifier
                # pins `aud` cryptographically instead.
                validate_token_resource=False,
            ),
            token_verifier=JWTTokenVerifier(settings),
        )
        # The middleware is installed by create_server; this app is the SDK's own.
        self.app = mcp.streamable_http_app(streamable_http_path="/mcp")

        config = uvicorn.Config(
            self.app, host="127.0.0.1", port=self.port, log_level="error",
            lifespan="on",
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self, timeout: float = 15.0) -> None:
        self._thread.start()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if getattr(self._server, "started", False):
                return
            time.sleep(0.05)
        raise RuntimeError("test server did not start in time")

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=10)

    # -- client helpers ----------------------------------------------------

    def headers(
        self, token: Optional[str], session: Optional[str] = None
    ) -> dict[str, str]:
        base = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if token is not None:
            base["Authorization"] = f"Bearer {token}"
        if session is not None:
            base["mcp-session-id"] = session
        return base

    def post(
        self,
        payload: dict,
        token: Optional[str] = None,
        session: Optional[str] = None,
    ) -> httpx2.Response:
        with httpx2.Client(timeout=20.0) as client:
            return client.post(
                f"{self.base}/mcp",
                json=payload,
                headers=self.headers(token, session),
            )

    def handshake(self, token: Optional[str]) -> tuple[httpx2.Response, Optional[str]]:
        """Run the Streamable HTTP initialize handshake.

        Returns the initialize response and the session id it issued. A rejected
        token yields a 401 and no session, so the caller stops there.
        """
        response = self.post(
            {
                "jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {
                    "protocolVersion": LATEST_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "auth-test", "version": "1.0"},
                },
            },
            token,
        )
        session = response.headers.get("mcp-session-id")
        if response.status_code != 200 or not session:
            return response, None
        # The transport requires the initialized notification before any request.
        self.post(
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            token,
            session,
        )
        return response, session

    def call(self, tool: str, arguments: dict, token: Optional[str]) -> httpx2.Response:
        response, session = self.handshake(token)
        if session is None:
            return response
        return self.post(
            {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            },
            token,
            session,
        )

    def token(self, **overrides) -> str:
        params = {
            "issuer": self.issuer, "audience": self.audience, **overrides
        }
        return mint(**params)


@pytest.fixture(scope="module")
def auth_server(jwks_url: str) -> Iterator[_AuthServer]:
    server = _AuthServer(jwks_url)
    server.start()
    try:
        yield server
    finally:
        server.stop()


def _body(response: httpx2.Response) -> Any:
    """Parse a JSON-RPC body out of either plain JSON or an SSE frame."""
    text = response.text
    if text.startswith("event:"):
        for line in text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[5:].strip())
    return json.loads(text) if text.strip() else None


# -------------------------------------------------------------- authentication


class TestAuthenticationBoundary:
    def test_no_token_is_refused(self, auth_server: _AuthServer) -> None:
        response = auth_server.call("get_vulnerability", {"cve_id": "CVE-2021-0001"}, None)

        assert response.status_code == 401

    def test_challenge_header_points_at_the_metadata_document(
        self, auth_server: _AuthServer
    ) -> None:
        response = auth_server.call("get_vulnerability", {"cve_id": "CVE-2021-0001"}, None)

        challenge = response.headers.get("www-authenticate", "")
        assert challenge.startswith("Bearer")
        assert "invalid_token" in challenge
        assert "/.well-known/oauth-protected-resource/mcp" in challenge

    def test_no_tool_runs_without_a_token(self, auth_server: _AuthServer) -> None:
        """The response must not contain tool output."""
        response = auth_server.call("get_vulnerability", {"cve_id": "CVE-2021-0001"}, None)

        assert "Remote code execution" not in response.text

    @pytest.mark.parametrize(
        "factory",
        [
            pytest.param(lambda s: "not-a-jwt", id="garbage"),
            pytest.param(
                lambda s: mint(issuer="https://evil.example", audience=s.audience),
                id="wrong-issuer",
            ),
            pytest.param(
                lambda s: mint(issuer=s.issuer, audience="another-api"),
                id="wrong-audience",
            ),
            pytest.param(
                lambda s: mint(
                    issuer=s.issuer, audience=s.audience, expires_in=-60
                ),
                id="expired",
            ),
            pytest.param(
                lambda s: mint(
                    issuer=s.issuer, audience=s.audience, omit=("sub",)
                ),
                id="missing-subject",
            ),
            pytest.param(
                lambda s: mint(
                    key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
                    issuer=s.issuer, audience=s.audience,
                ),
                id="wrong-signing-key",
            ),
            pytest.param(
                lambda s: unsigned_none_token(s.issuer, s.audience), id="alg-none"
            ),
        ],
    )
    def test_invalid_tokens_are_refused(
        self, auth_server: _AuthServer, factory
    ) -> None:
        response = auth_server.call(
            "get_vulnerability", {"cve_id": "CVE-2021-0001"}, factory(auth_server)
        )

        assert response.status_code == 401, response.text

    def test_refusal_body_does_not_leak_internals(
        self, auth_server: _AuthServer
    ) -> None:
        response = auth_server.call("get_vulnerability", {"cve_id": "CVE-2021-0001"}, None)

        assert "Traceback" not in response.text
        assert "pyjwt" not in response.text.lower()

    def test_valid_token_without_scopes_is_not_an_authentication_failure(
        self, auth_server: _AuthServer
    ) -> None:
        """A scope-free token is authentic but unauthorized, so it must not be 401.

        Answering 401 would tell the client to fetch a new token when the token it
        has is perfectly valid; the correct answer is insufficient_scope.
        """
        response = auth_server.call(
            "get_vulnerability", {"cve_id": "CVE-2021-0001"}, auth_server.token(scopes="")
        )

        assert response.status_code != 401
        assert "insufficient_scope" in response.text


class TestDiscoveryMetadata:
    def test_rfc9728_document_is_served(self, auth_server: _AuthServer) -> None:
        url = f"{auth_server.base}/.well-known/oauth-protected-resource/mcp"

        with httpx2.Client(timeout=15.0) as client:
            response = client.get(url)

        assert response.status_code == 200
        document = response.json()
        assert document["resource"] == auth_server.resource
        assert auth_server.issuer.rstrip("/") + "/" in [
            s.rstrip("/") + "/" for s in document["authorization_servers"]
        ]
        assert "bearer_methods_supported" in document


# -------------------------------------------------------------- authorization


class TestScopeEnforcement:
    @pytest.mark.parametrize(
        "tool",
        ["get_vulnerability", "find_exploited_vulnerabilities"],
    )
    def test_read_scope_reaches_both_read_tools(
        self, auth_server: _AuthServer, tool: str
    ) -> None:
        """Both read tools share security:read, so this pair is deliberately equal."""
        token = auth_server.token(scopes="security:read")
        arguments = (
            {"cve_id": "CVE-2021-0001"} if tool == "get_vulnerability" else {}
        )

        response = auth_server.call(tool, arguments, token)

        assert response.status_code == 200, response.text
        assert "error" not in (_body(response) or {})
        assert "insufficient_scope" not in response.text

    def test_search_scope_reaches_search(self, auth_server: _AuthServer) -> None:
        response = auth_server.call(
            "search_vulnerabilities", {}, auth_server.token(scopes="security:search")
        )

        assert response.status_code == 200
        assert "error" not in (_body(response) or {})

    def test_stats_scope_reaches_statistics(self, auth_server: _AuthServer) -> None:
        response = auth_server.call(
            "get_security_statistics", {}, auth_server.token(scopes="security:stats")
        )

        assert response.status_code == 200
        assert "error" not in (_body(response) or {})

    @pytest.mark.parametrize(
        ("scope", "tool"),
        [
            ("security:search", "get_vulnerability"),
            ("security:search", "get_security_statistics"),
            ("security:stats", "search_vulnerabilities"),
            ("security:stats", "get_vulnerability"),
            ("security:read", "search_vulnerabilities"),
            ("security:read", "get_security_statistics"),
            ("security:search", "find_exploited_vulnerabilities"),
        ],
    )
    def test_one_scope_cannot_reach_another_scope_tool(
        self, auth_server: _AuthServer, scope: str, tool: str
    ) -> None:
        arguments = {"cve_id": "CVE-2021-0001"} if tool == "get_vulnerability" else {}
        if tool == "search_vulnerabilities":
            arguments = {}

        response = auth_server.call(tool, arguments, auth_server.token(scopes=scope))

        assert "insufficient_scope" in response.text, response.text

    def test_token_with_no_scopes_reaches_nothing(self, auth_server: _AuthServer) -> None:
        token = auth_server.token(scopes="")

        for tool in (
            "get_vulnerability", "search_vulnerabilities",
            "get_security_statistics", "find_exploited_vulnerabilities",
        ):
            arguments = {"cve_id": "CVE-2021-0001"} if tool == "get_vulnerability" else {}
            response = auth_server.call(tool, arguments, token)
            assert "insufficient_scope" in response.text, tool

    def test_broad_scope_reaches_every_tool(self, auth_server: _AuthServer) -> None:
        token = auth_server.token(scopes="security:read security:search security:stats")

        for tool in (
            "get_vulnerability", "search_vulnerabilities",
            "get_security_statistics", "find_exploited_vulnerabilities",
        ):
            arguments = {"cve_id": "CVE-2021-0001"} if tool == "get_vulnerability" else {}
            response = auth_server.call(tool, arguments, token)
            assert "insufficient_scope" not in response.text, tool

    def test_authorized_caller_receives_real_data(self, auth_server: _AuthServer) -> None:
        response = auth_server.call(
            "get_vulnerability", {"cve_id": "CVE-2021-0001"},
            auth_server.token(scopes="security:read"),
        )

        assert "Remote code execution" in response.text

    def test_token_value_never_appears_in_the_response(
        self, auth_server: _AuthServer
    ) -> None:
        token = auth_server.token(scopes="security:read")

        response = auth_server.call("get_vulnerability", {"cve_id": "CVE-2021-0001"}, token)

        assert token not in response.text

    def test_authorization_refusal_uses_a_protocol_error_code(
        self, auth_server: _AuthServer
    ) -> None:
        """An insufficient-scope refusal must be a real JSON-RPC error code.

        A bare exception would be reported with code 0, which is not a code a
        client can branch on.
        """
        response = auth_server.call(
            "get_security_statistics", {}, auth_server.token(scopes="security:read")
        )

        body = _body(response)
        assert body is not None
        assert "error" in body, body
        assert body["error"]["code"] != 0
        assert body["error"]["data"]["required_scope"] == "security:stats"

    def test_refusal_names_only_the_missing_scope(
        self, auth_server: _AuthServer
    ) -> None:
        """The message must not carry token material, claims or internals."""
        token = auth_server.token(scopes="security:read")
        response = auth_server.call("get_security_statistics", {}, token)

        body = _body(response)
        assert body is not None
        message = body["error"]["message"]
        assert "security:stats" in message
        assert "user-1" not in message, "subject must not be echoed"
        assert token not in message
        assert "Traceback" not in message
        assert "jwks" not in message.lower()
