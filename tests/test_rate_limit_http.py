"""HTTP integration tests for rate limiting, audit logging and error hygiene.

Real uvicorn on loopback, real JSON-RPC, real signed tokens. These prove the
controls hold at the transport boundary rather than only in unit tests.
"""

from __future__ import annotations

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
from pydantic import AnyHttpUrl
from mcp.server.auth.settings import AuthSettings

from secureintel.data.dataset import Dataset
from secureintel.data.store import VulnerabilityStore
from secureintel.models import KEVEntry, Vulnerability
from secureintel.security.audit import (
    EVENT_AUTH_FAILURE,
    EVENT_AUTHZ_DENIED,
    EVENT_RATE_LIMITED,
    EVENT_TOOL_INVOKED,
    configure_audit_logging,
)
from secureintel.security.authentication import JWTTokenVerifier, settings_from_env
from secureintel.security.http_audit import AuthFailureAuditMiddleware
from secureintel.security.rate_limit import RATE_LIMITED, RateLimitConfig, RateLimiter
from secureintel.server import create_server

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_KID = "test-key-1"
ISSUER = "https://issuer.example.test"
AUDIENCE = "secureintel-api"


def _b64u(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwk(key: rsa.RSAPrivateKey, kid: str) -> dict:
    numbers = key.public_key().public_numbers()

    def enc(value: int) -> str:
        return _b64u(value.to_bytes((value.bit_length() + 7) // 8, "big"))

    return {
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": enc(numbers.n), "e": enc(numbers.e),
    }


@pytest.fixture(scope="module")
def jwks_url() -> Iterator[str]:
    payload = json.dumps({"keys": [_jwk(_KEY, _KID)]}).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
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


def mint(*, subject: Optional[str] = "user-1", client_id: str = "test-client",
         scopes: str = "security:read security:search security:stats",
         expires_in: int = 3600) -> str:
    claims: dict[str, Any] = {
        "iss": ISSUER, "aud": AUDIENCE, "sub": subject, "exp": int(time.time()) + expires_in,
        "iat": int(time.time()), "scope": scopes, "azp": client_id,
    }
    return jwt.encode(claims, _KEY, algorithm="RS256", headers={"kid": _KID})


def _store() -> VulnerabilityStore:
    kev = KEVEntry(
        cveID="CVE-2021-0001", vendorProject="Acme", product="Widget",
        vulnerabilityName="Example", shortDescription="Example description.",
        requiredAction="Patch.", dateAdded="2024-01-15", dueDate="2099-01-01",
        knownRansomwareCampaignUse="Unknown", forensicTriage="No", cwes=["CWE-120"],
    )
    return VulnerabilityStore(
        Dataset(
            source={"kev_catalog_version": "2026.10.08"},
            reconciliation={
                "kev_entry_count": 1, "nvd_record_count": 1, "matched_count": 1,
                "only_in_kev_count": 0, "only_in_nvd_count": 0,
            },
            records=[
                Vulnerability(
                    cve_id="CVE-2021-0001",
                    description="Remote code execution.",
                    description_lang="en",
                    cvss_v3={
                        "version": "3.1", "vectorString": "CVSS:3.1/AV:N",
                        "baseScore": 9.8, "baseSeverity": "CRITICAL",
                        "source": "nvd@nist.gov", "type": "Primary",
                    },
                    kev=kev,
                )
            ],
        )
    )


class Harness:
    """A real loopback MCP server with a chosen rate-limit policy."""

    def __init__(self, jwks_url: str, *, limit: int = 1000, window: float = 60.0) -> None:
        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.resource = f"{self.base}/mcp"
        self.limiter = RateLimiter(
            RateLimitConfig(limit=limit, window_seconds=window), clock=time.monotonic
        )
        settings = settings_from_env(
            {
                "SECUREINTEL_OAUTH_ISSUER_URL": ISSUER,
                "SECUREINTEL_RESOURCE_SERVER_URL": self.resource,
                "SECUREINTEL_OAUTH_AUDIENCE": AUDIENCE,
                "SECUREINTEL_OAUTH_JWKS_URL": jwks_url,
                "SECUREINTEL_OAUTH_CLOCK_SKEW_SECONDS": "0",
            }
        )
        mcp = create_server(
            _store(),
            auth=AuthSettings(
                issuer_url=AnyHttpUrl(ISSUER),
                resource_server_url=AnyHttpUrl(self.resource),
                required_scopes=[],
                validate_token_resource=False,
            ),
            token_verifier=JWTTokenVerifier(settings),
            limiter=self.limiter,
        )
        app = mcp.streamable_http_app(streamable_http_path="/mcp")
        app.add_middleware(AuthFailureAuditMiddleware)
        self._server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error", lifespan="on")
        )
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self, timeout: float = 15.0) -> None:
        self._thread.start()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if getattr(self._server, "started", False):
                return
            time.sleep(0.05)
        raise RuntimeError("server did not start")

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=10)

    def _post(self, payload: dict, token: Optional[str], session: Optional[str] = None):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if session:
            headers["mcp-session-id"] = session
        with httpx2.Client(timeout=20.0) as client:
            return client.post(f"{self.base}/mcp", json=payload, headers=headers)

    def handshake(self, token: Optional[str]) -> tuple[Any, Optional[str]]:
        response = self._post(
            {"jsonrpc": "2.0", "id": 0, "method": "initialize",
             "params": {"protocolVersion": LATEST_PROTOCOL_VERSION, "capabilities": {},
                        "clientInfo": {"name": "t", "version": "1"}}},
            token,
        )
        session = response.headers.get("mcp-session-id")
        if response.status_code != 200 or not session:
            return response, None
        self._post(
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            token, session,
        )
        return response, session

    def call(self, tool: str, token: Optional[str], arguments: Optional[dict] = None):
        response, session = self.handshake(token)
        if session is None:
            return response
        return self._post(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": tool, "arguments": arguments or {}}},
            token, session,
        )


def _free_port() -> int:
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _body(response) -> Any:
    text = response.text
    if text.startswith("event:"):
        for line in text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[5:].strip())
    return json.loads(text) if text.strip() else None


@pytest.fixture(scope="module")
def audit_stream():
    import io

    import logging

    logger = logging.getLogger("secureintel.audit")
    saved = list(logger.handlers)
    logger.handlers.clear()
    stream = io.StringIO()
    configure_audit_logging(logging.INFO, stream=stream)
    yield stream
    logger.handlers.clear()
    logger.handlers.extend(saved)


@pytest.fixture
def harness(jwks_url: str, audit_stream) -> Iterator[Harness]:
    server = Harness(jwks_url, limit=1000)
    server.start()
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def tight_harness(jwks_url: str, audit_stream) -> Iterator[Harness]:
    server = Harness(jwks_url, limit=5, window=60.0)
    server.start()
    try:
        yield server
    finally:
        server.stop()


def _audit_records(stream) -> list[dict]:
    return [
        json.loads(line)
        for line in stream.getvalue().splitlines()
        if line.strip().startswith("{")
    ]


class TestRateLimitingOverHttp:
    def test_requests_under_the_limit_succeed(self, harness: Harness) -> None:
        for _ in range(10):
            response = harness.call("get_vulnerability", mint(), {"cve_id": "CVE-2021-0001"})
            assert "insufficient_scope" not in response.text
            assert "rate_limited" not in response.text

    def test_exceeding_the_limit_is_refused(self, tight_harness: Harness) -> None:
        """limit=5; the handshake and the call each consume budget."""
        token = mint()
        refused = None
        for _ in range(12):
            response = tight_harness.call("get_vulnerability", token, {"cve_id": "CVE-2021-0001"})
            body = _body(response)
            if body and "error" in body and body["error"].get("code") == RATE_LIMITED:
                refused = body
                break

        assert refused is not None, "expected the limiter to engage"
        assert "rate_limited" in refused["error"]["message"]
        assert refused["error"]["data"]["retry_after_seconds"] > 0
        assert refused["error"]["data"]["limit"] == 5

    def test_refusal_carries_retry_guidance(self, tight_harness: Harness) -> None:
        token = mint()
        last = None
        for _ in range(12):
            last = tight_harness.call("get_security_statistics", token)
            body = _body(last)
            if body and "error" in body and body["error"].get("code") == RATE_LIMITED:
                break

        assert body["error"]["data"]["retry_after_seconds"] >= 1

    def test_identity_isolation_over_http(self, tight_harness: Harness) -> None:
        """A caller exhausting the limit does not throttle a different subject."""
        noisy = mint(subject="noisy-user")
        for _ in range(12):
            tight_harness.call("get_security_statistics", noisy)

        quiet = tight_harness.call("get_security_statistics", mint(subject="quiet-user"))
        body = _body(quiet)

        assert "error" not in body, quiet.text

    def test_limiting_does_not_bypass_scope_checks(self, tight_harness: Harness) -> None:
        """A caller with the wrong scope is still scope-denied, not rate-denied."""
        response = tight_harness.call(
            "get_security_statistics", mint(scopes="security:read")
        )
        body = _body(response)

        assert "insufficient_scope" in response.text
        assert body["error"]["code"] != RATE_LIMITED


class TestAuditOverHttp:
    def test_successful_call_is_audited(self, harness: Harness, audit_stream) -> None:
        before = len(_audit_records(audit_stream))
        harness.call("get_vulnerability", mint(), {"cve_id": "CVE-2021-0001"})

        records = _audit_records(audit_stream)[before:]
        invoked = [r for r in records if r["event"] == EVENT_TOOL_INVOKED]

        assert invoked, "a successful tool call must be audited"
        assert invoked[-1]["tool"] == "get_vulnerability"
        assert invoked[-1]["outcome"] == "success"
        assert "principal" in invoked[-1]
        assert "client_id" in invoked[-1]

    def test_authentication_failure_is_audited(self, harness: Harness, audit_stream) -> None:
        before = len(_audit_records(audit_stream))
        harness.call("get_vulnerability", "not-a-jwt")

        records = _audit_records(audit_stream)[before:]
        failures = [r for r in records if r["event"] == EVENT_AUTH_FAILURE]

        assert failures, "a rejected token must be audited"
        assert failures[-1]["outcome"] == "failure"

    def test_missing_token_is_audited(self, harness: Harness, audit_stream) -> None:
        before = len(_audit_records(audit_stream))
        harness.call("get_vulnerability", None)

        records = _audit_records(audit_stream)[before:]
        failures = [r for r in records if r["event"] == EVENT_AUTH_FAILURE]

        assert failures, "a request with no token must be audited"
        assert failures[-1].get("reason") == "http_401"

    def test_authorization_denial_is_audited(self, harness: Harness, audit_stream) -> None:
        before = len(_audit_records(audit_stream))
        harness.call("get_security_statistics", mint(scopes="security:read"))

        records = _audit_records(audit_stream)[before:]
        denials = [r for r in records if r["event"] == EVENT_AUTHZ_DENIED]

        assert denials, "a scope denial must be audited"
        assert denials[-1]["tool"] == "get_security_statistics"
        assert denials[-1]["outcome"] == "denied"
        assert denials[-1]["required_scope"] == "security:stats"

    def test_rate_limit_rejection_is_audited(
        self, tight_harness: Harness, audit_stream
    ) -> None:
        before = len(_audit_records(audit_stream))
        token = mint()
        for _ in range(12):
            tight_harness.call("get_security_statistics", token)

        records = _audit_records(audit_stream)[before:]
        limited = [r for r in records if r["event"] == EVENT_RATE_LIMITED]

        assert limited, "a rate-limited request must be audited"
        assert limited[-1]["outcome"] == "denied"


class TestSecretHygiene:
    def test_token_never_appears_in_audit_records(
        self, harness: Harness, audit_stream
    ) -> None:
        token = mint()
        harness.call("get_vulnerability", token, {"cve_id": "CVE-2021-0001"})

        assert token not in audit_stream.getvalue()

    def test_token_never_appears_in_error_responses(self, harness: Harness) -> None:
        token = mint()
        response = harness.call("get_security_statistics", token, {"nope": 1})

        assert token not in response.text

    def test_query_content_is_not_audited(self, harness: Harness, audit_stream) -> None:
        """Knowing who searched which CVE is attacker-interest, not audit data."""
        harness.call("get_vulnerability", mint(), {"cve_id": "CVE-2021-0001"})

        text = audit_stream.getvalue()
        assert "CVE-2021-0001" not in text
        assert "Remote code execution" not in text

    def test_subject_is_hashed_not_stored(self, harness: Harness, audit_stream) -> None:
        harness.call("get_security_statistics", mint(subject="alice@example.com"))

        assert "alice@example.com" not in audit_stream.getvalue()

    def test_error_response_has_no_stack_trace(self, harness: Harness) -> None:
        response = harness.call("get_security_statistics", mint(scopes="security:read"))

        assert "Traceback" not in response.text
        assert "File \"" not in response.text

    def test_error_response_has_no_internals(self, harness: Harness) -> None:
        response = harness.call("get_vulnerability", "not-a-jwt")

        assert "Traceback" not in response.text
        assert "jwks" not in response.text.lower()
        assert ISSUER not in response.text


class TestLoopbackRestrictionUnchanged:
    def test_public_bind_still_refused_when_auth_is_off(self, monkeypatch) -> None:
        from secureintel.server import main

        monkeypatch.setenv("SECUREINTEL_AUTH_MODE", "off")
        with pytest.raises(SystemExit, match="loopback"):
            main(["--host", "0.0.0.0"])
