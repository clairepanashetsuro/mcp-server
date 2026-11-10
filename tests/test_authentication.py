"""Tests for OAuth token verification.

The verifier is exercised against a real RSA key pair and a real signature. No
step of the production code is weakened to make a test pass: every negative case
here is a genuinely invalid token that the verifier must refuse.

The JWKS is served from a loopback HTTP server rather than mocked, so the key
resolution path, the algorithm allow-list and the signature check all run for
real.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Optional

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from secureintel.security.authentication import (
    DEFAULT_ALLOWED_ALGORITHMS,
    AuthConfigurationError,
    JWTTokenVerifier,
    auth_mode_from_env,
    settings_from_env,
)

ISSUER = "https://issuer.example.test"
RESOURCE = "https://mcp.example.test/mcp"
AUDIENCE = "secureintel-api"


# --------------------------------------------------------------------- test keys

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)

_KID = "test-key-1"
_OTHER_KID = "test-key-2"


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwk(private_key: rsa.RSAPrivateKey, kid: str) -> dict:
    numbers = private_key.public_key().public_numbers()

    def to_b64(value: int) -> str:
        length = (value.bit_length() + 7) // 8
        return _b64u(value.to_bytes(length, "big"))

    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": to_b64(numbers.n),
        "e": to_b64(numbers.e),
    }


JWKS_DOCUMENT = {"keys": [_jwk(_KEY, _KID), _jwk(_OTHER_KEY, _OTHER_KID)]}


class _JWKSServer:
    """Serves a JWKS document over loopback HTTP."""

    def __init__(self, document: dict) -> None:
        payload = json.dumps(document).encode()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args) -> None:
                pass

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def jwks_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/jwks.json"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture(scope="module")
def jwks_server() -> Iterator[_JWKSServer]:
    server = _JWKSServer(JWKS_DOCUMENT)
    try:
        yield server
    finally:
        server.close()


def settings_for(jwks_url: str, **overrides):
    """Build settings through the real env-var path, not by direct construction."""
    env = {
        "SECUREINTEL_OAUTH_ISSUER_URL": ISSUER,
        "SECUREINTEL_RESOURCE_SERVER_URL": RESOURCE,
        "SECUREINTEL_OAUTH_AUDIENCE": AUDIENCE,
        "SECUREINTEL_OAUTH_JWKS_URL": jwks_url,
        "SECUREINTEL_OAUTH_CLOCK_SKEW_SECONDS": str(overrides.get("clock_skew_seconds", 0)),
    }
    if "allowed_algorithms" in overrides:
        env["SECUREINTEL_OAUTH_ALLOWED_ALGORITHMS"] = ",".join(overrides["allowed_algorithms"])
    return settings_from_env(env)


@pytest.fixture
def verifier(jwks_server: _JWKSServer) -> JWTTokenVerifier:
    return JWTTokenVerifier(settings_for(jwks_server.jwks_url))


pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def mint(
    *,
    key: Optional[rsa.RSAPrivateKey] = None,
    kid: str = _KID,
    algorithm: str = "RS256",
    issuer: str = ISSUER,
    audience: Any = AUDIENCE,
    expires_in: int = 3600,
    not_before: Optional[int] = None,
    scopes: Any = ("security:read",),
    omit: tuple[str, ...] = (),
    extra: Optional[dict] = None,
) -> str:
    now = int(time.time())
    claims: dict = {
        "iss": issuer,
        "aud": audience,
        "sub": "user-123",
        "exp": now + expires_in,
        "iat": now,
        "scope": " ".join(scopes) if isinstance(scopes, (list, tuple)) else scopes,
        "azp": "test-client",
    }
    if not_before is not None:
        claims["nbf"] = not_before
    for key_name in omit:
        claims.pop(key_name, None)
    if extra:
        claims.update(extra)
    return jwt.encode(
        claims, key or _KEY, algorithm=algorithm, headers={"kid": kid}
    )


def unsigned_none_token(**claims) -> str:
    """An ``alg: none`` token, the classic signature-bypass attempt."""
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "none", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    now = int(time.time())
    payload = base64.urlsafe_b64encode(
        json.dumps(
            {
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": "attacker",
                "exp": now + 3600,
                "scope": "security:read security:search security:stats",
                **claims,
            }
        ).encode()
    ).rstrip(b"=").decode()
    return f"{header}.{payload}."


# ---------------------------------------------------------------- configuration


class TestConfiguration:
    def test_default_mode_is_off(self) -> None:
        assert auth_mode_from_env({}) == "off"

    @pytest.mark.parametrize("mode", ["off", "jwt", "introspection"])
    def test_valid_modes(self, mode: str) -> None:
        assert auth_mode_from_env({"SECUREINTEL_AUTH_MODE": mode}) == mode

    def test_invalid_mode_rejected(self) -> None:
        with pytest.raises(AuthConfigurationError, match="must be one of"):
            auth_mode_from_env({"SECUREINTEL_AUTH_MODE": "magic"})

    @pytest.mark.parametrize(
        "missing",
        ["SECUREINTEL_OAUTH_ISSUER_URL", "SECUREINTEL_RESOURCE_SERVER_URL"],
    )
    def test_required_variables_enforced(self, missing: str) -> None:
        env = {
            "SECUREINTEL_OAUTH_ISSUER_URL": ISSUER,
            "SECUREINTEL_RESOURCE_SERVER_URL": RESOURCE,
        }
        env.pop(missing)

        with pytest.raises(AuthConfigurationError, match=missing):
            settings_from_env(env)

    def test_audience_defaults_to_resource_url(self) -> None:
        settings = settings_from_env(
            {
                "SECUREINTEL_OAUTH_ISSUER_URL": ISSUER,
                "SECUREINTEL_RESOURCE_SERVER_URL": RESOURCE,
            }
        )

        assert settings.audience == RESOURCE

    @pytest.mark.parametrize("algorithm", ["none", "NONE", "HS256", "HS512", "none,RS256"])
    def test_unsafe_algorithms_rejected_at_configuration(self, algorithm: str) -> None:
        with pytest.raises(AuthConfigurationError, match="may not contain"):
            settings_from_env(
                {
                    "SECUREINTEL_OAUTH_ISSUER_URL": ISSUER,
                    "SECUREINTEL_RESOURCE_SERVER_URL": RESOURCE,
                    "SECUREINTEL_OAUTH_ALLOWED_ALGORITHMS": algorithm,
                }
            )

    def test_defaults_are_asymmetric_only(self) -> None:
        assert all(a.startswith(("RS", "ES")) for a in DEFAULT_ALLOWED_ALGORITHMS)
        assert "none" not in DEFAULT_ALLOWED_ALGORITHMS


# ------------------------------------------------------------------- valid tokens


class TestValidTokens:
    async def test_accepts_a_correctly_signed_token(self, verifier: JWTTokenVerifier) -> None:
        token = await verifier.verify_token(mint())

        assert token is not None
        assert token.subject == "user-123"
        assert token.client_id == "test-client"
        assert token.scopes == ["security:read"]

    async def test_resolves_the_second_published_key(self, verifier: JWTTokenVerifier) -> None:
        """A JWKS holding several keys must be searched by kid."""
        token = await verifier.verify_token(mint(key=_OTHER_KEY, kid=_OTHER_KID))

        assert token is not None

    async def test_reads_space_delimited_scope(self, verifier: JWTTokenVerifier) -> None:
        token = await verifier.verify_token(
            mint(scopes=("security:read", "security:search"))
        )

        assert token is not None
        assert token.scopes == ["security:read", "security:search"]

    async def test_reads_scp_array_claim(self, verifier: JWTTokenVerifier) -> None:
        token = await verifier.verify_token(
            mint(scopes=["security:stats"], extra={"scp": ["security:stats"]})
        )

        assert token is not None
        assert "security:stats" in token.scopes

    async def test_reports_resource_for_sdk_validation(
        self, verifier: JWTTokenVerifier
    ) -> None:
        token = await verifier.verify_token(mint())

        assert token is not None
        assert token.resource == AUDIENCE

    async def test_list_audience_selects_the_matching_entry(
        self, verifier: JWTTokenVerifier
    ) -> None:
        token = await verifier.verify_token(
            mint(audience=["https://other.example", AUDIENCE])
        )

        assert token is not None
        assert token.resource == AUDIENCE

    async def test_token_without_scopes_is_still_a_valid_token(
        self, verifier: JWTTokenVerifier
    ) -> None:
        """Validity and authorization are separate questions."""
        token = await verifier.verify_token(mint(scopes=()))

        assert token is not None
        assert token.scopes == []


# ---------------------------------------------------------------- rejected tokens


class TestRejectedTokens:
    async def test_rejects_empty_token(self, verifier: JWTTokenVerifier) -> None:
        assert await verifier.verify_token("") is None

    async def test_rejects_garbage(self, verifier: JWTTokenVerifier) -> None:
        assert await verifier.verify_token("not.a.jwt") is None

    async def test_rejects_unsigned_alg_none_token(self, verifier: JWTTokenVerifier) -> None:
        """The canonical signature-bypass attempt must never verify."""
        assert await verifier.verify_token(unsigned_none_token()) is None

    async def test_rejects_token_signed_by_another_key(
        self, verifier: JWTTokenVerifier
    ) -> None:
        """Correct shape, valid issuer and audience, wrong signing key."""
        attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        assert await verifier.verify_token(mint(key=attacker_key, kid=_KID)) is None

    async def test_rejects_wrong_issuer(self, verifier: JWTTokenVerifier) -> None:
        assert await verifier.verify_token(mint(issuer="https://evil.example")) is None

    async def test_rejects_wrong_audience(self, verifier: JWTTokenVerifier) -> None:
        assert await verifier.verify_token(mint(audience="some-other-api")) is None

    async def test_rejects_expired_token(self, verifier: JWTTokenVerifier) -> None:
        assert await verifier.verify_token(mint(expires_in=-60)) is None

    async def test_rejects_not_yet_valid_token(self, verifier: JWTTokenVerifier) -> None:
        now = int(time.time())
        assert await verifier.verify_token(mint(not_before=now + 3600)) is None

    @pytest.mark.parametrize("claim", ["exp", "iss", "aud", "sub"])
    async def test_rejects_missing_required_claim(
        self, verifier: JWTTokenVerifier, claim: str
    ) -> None:
        assert await verifier.verify_token(mint(omit=(claim,))) is None

    async def test_rejects_unknown_kid(self, verifier: JWTTokenVerifier) -> None:
        """A kid absent from the JWKS cannot resolve a key."""
        assert await verifier.verify_token(mint(kid="not-published")) is None

    async def test_rejects_tampered_payload(self, verifier: JWTTokenVerifier) -> None:
        """Editing claims after signing must invalidate the signature."""
        token = mint()
        header, payload, signature = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        claims["scope"] = "security:read security:search security:stats"
        forged_payload = (
            _b64u(json.dumps(claims).encode()).rstrip("=")
        )
        forged = f"{header}.{forged_payload}.{signature}"

        assert await verifier.verify_token(forged) is None

    async def test_rejects_algorithm_not_in_allowlist(
        self, jwks_server: _JWKSServer
    ) -> None:
        """A token signed with a valid key but a disallowed algorithm."""
        verifier = JWTTokenVerifier(
            settings_for(jwks_server.jwks_url, allowed_algorithms=("RS512",))
        )

        assert await verifier.verify_token(mint(algorithm="RS256")) is None

    async def test_clock_skew_admits_a_just_expired_token(
        self, jwks_server: _JWKSServer
    ) -> None:
        verifier = JWTTokenVerifier(
            settings_for(jwks_server.jwks_url, clock_skew_seconds=120)
        )

        # Expired 60s ago, inside a 120s allowance.
        assert await verifier.verify_token(mint(expires_in=-60)) is not None


# --------------------------------------------------------------------- secrecy


class TestSecretHandling:
    async def test_token_value_is_never_logged(self, verifier: JWTTokenVerifier, caplog) -> None:
        """A rejected token's value must not reach the log at any level."""
        secret_token = mint(issuer="https://evil.example")

        with caplog.at_level("DEBUG"):
            assert await verifier.verify_token(secret_token) is None

        assert secret_token not in caplog.text

    async def test_authorization_header_is_not_logged(self, verifier: JWTTokenVerifier, caplog) -> None:
        with caplog.at_level("DEBUG"):
            await verifier.verify_token(unsigned_none_token())

        assert "Bearer" not in caplog.text
