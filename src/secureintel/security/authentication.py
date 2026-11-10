"""OAuth 2.1 resource-server token verification for SecureIntel.

This module verifies access tokens issued by an external authorization server.
It does not issue, mint, or introspect-on-behalf-of anything, and there is no
code path here that accepts a token it has not cryptographically verified.

Two verifier shapes are provided because providers differ:

``JWTTokenVerifier``
    For providers issuing signed JWT access tokens. The signature is verified
    against the provider's published JWKS, using a pinned algorithm list so an
    ``alg: none`` token or an algorithm-confusion downgrade is rejected before
    any claim is trusted.

``IntrospectionTokenVerifier``
    For opaque tokens, validated at the provider's RFC 7662 introspection
    endpoint.

Both are configured entirely from environment variables and both refuse to start
without a complete configuration. Decoding a JWT is *never* treated as
verification: :func:`jwt.decode` is always called with the key resolved from the
JWKS and an explicit ``algorithms`` allow-list.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

import jwt
from mcp.server.auth.provider import AccessToken, TokenVerifier
from pydantic import AnyHttpUrl, BaseModel, Field, ValidationError

from secureintel.security.audit import (
    EVENT_AUTH_FAILURE,
    OUTCOME_FAILURE,
    audit_event,
)

#: Algorithms accepted unless the operator narrows the list. Asymmetric only.
#: Symmetric algorithms (HS*) are deliberately excluded: the resource server has
#: no shared secret, and accepting them would open up algorithm confusion if a
#: provider's JWKS were ever mis-served.
DEFAULT_ALLOWED_ALGORITHMS = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")

DISCOVERY_SUFFIX = "/.well-known/openid-configuration"
JWKS_SUFFIX = "/.well-known/jwks.json"

#: Scopes this resource server understands. Advertised in the RFC 9728 metadata.
SUPPORTED_SCOPES = ("security:read", "security:search", "security:stats")

_logger = logging.getLogger("secureintel.auth")


class AuthConfigurationError(RuntimeError):
    """Required OAuth configuration is missing or unusable.

    Raised at startup. A resource server that starts without knowing its issuer
    would have no safe way to reject a token, so this is fatal by design.
    """


class OAuthResourceServerSettings(BaseModel):
    """Validated configuration for the resource server."""

    issuer_url: str
    resource_server_url: str
    audience: str
    jwks_url: Optional[str] = None
    allowed_algorithms: tuple[str, ...] = DEFAULT_ALLOWED_ALGORITHMS
    clock_skew_seconds: int = Field(default=30, ge=0, le=300)
    jwks_cache_seconds: int = Field(default=300, ge=0)
    introspection_url: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    request_timeout_seconds: float = Field(default=10.0, gt=0)

    @property
    def resolved_jwks_url(self) -> str:
        """The JWKS location, discovered from the issuer when not configured."""
        if self.jwks_url:
            return self.jwks_url
        return discover_jwks_url(self.issuer_url, self.request_timeout_seconds)

    @property
    def introspection_endpoint(self) -> str:
        if self.introspection_url:
            return self.introspection_url
        return f"{self.issuer_url.rstrip('/')}/oauth/introspect"


def _require(env: dict[str, str], key: str) -> str:
    value = env.get(key, "").strip()
    if not value:
        raise AuthConfigurationError(
            f"{key} is required. Set it to the value published by your OAuth "
            "authorization server; SecureIntel will not start without it."
        )
    return value


def settings_from_env(env: Optional[dict[str, str]] = None) -> OAuthResourceServerSettings:
    """Build settings from environment variables, failing fast if incomplete.

    ``SECUREINTEL_AUTH_MODE`` selects the strategy; it is read by
    :func:`auth_mode_from_env`, not here, so that an unauthenticated local run
    needs none of these variables.
    """
    env = dict(os.environ if env is None else env)

    issuer = _require(env, "SECUREINTEL_OAUTH_ISSUER_URL")
    resource = _require(env, "SECUREINTEL_RESOURCE_SERVER_URL")
    audience = env.get("SECUREINTEL_OAUTH_AUDIENCE", "").strip() or resource

    algorithms = env.get("SECUREINTEL_OAUTH_ALLOWED_ALGORITHMS", "").strip()
    parsed_algorithms = (
        tuple(a.strip() for a in algorithms.split(",") if a.strip())
        if algorithms
        else DEFAULT_ALLOWED_ALGORITHMS
    )
    if any(a.lower() in ("none",) or a.upper().startswith("HS") for a in parsed_algorithms):
        raise AuthConfigurationError(
            "SECUREINTEL_OAUTH_ALLOWED_ALGORITHMS may not contain 'none' or any "
            f"symmetric HS* algorithm; got {sorted(parsed_algorithms)}"
        )

    try:
        return OAuthResourceServerSettings(
            issuer_url=issuer,
            resource_server_url=resource,
            audience=audience,
            jwks_url=env.get("SECUREINTEL_OAUTH_JWKS_URL", "").strip() or None,
            allowed_algorithms=parsed_algorithms,
            clock_skew_seconds=int(env.get("SECUREINTEL_OAUTH_CLOCK_SKEW_SECONDS", "30")),
            jwks_cache_seconds=int(env.get("SECUREINTEL_OAUTH_JWKS_CACHE_SECONDS", "300")),
            introspection_url=env.get("SECUREINTEL_OAUTH_INTROSPECTION_URL", "").strip() or None,
            client_id=env.get("SECUREINTEL_OAUTH_CLIENT_ID", "").strip() or None,
            client_secret=env.get("SECUREINTEL_OAUTH_CLIENT_SECRET", "").strip() or None,
        )
    except (ValidationError, ValueError) as exc:
        raise AuthConfigurationError(f"invalid OAuth configuration: {exc}") from exc


def auth_mode_from_env(env: Optional[dict[str, str]] = None) -> str:
    """``off`` | ``jwt`` | ``introspection``, defaulting to ``off``."""
    env = dict(os.environ if env is None else env)
    mode = env.get("SECUREINTEL_AUTH_MODE", "off").strip().lower() or "off"
    if mode not in ("off", "jwt", "introspection"):
        raise AuthConfigurationError(
            f"SECUREINTEL_AUTH_MODE must be one of off, jwt, introspection; got {mode!r}"
        )
    return mode


def _http_get_json(url: str, timeout: float) -> dict[str, Any]:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        raise AuthConfigurationError(f"{url} returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise AuthConfigurationError(f"could not reach {url}: {exc}") from exc


def discover_jwks_url(issuer_url: str, timeout: float = 10.0) -> str:
    """Resolve the provider's JWKS location via OIDC discovery.

    Falls back to the well-known JWKS path when the issuer serves no discovery
    document, which is common for API-only providers.
    """
    discovery = f"{issuer_url.rstrip('/')}{DISCOVERY_SUFFIX}"
    try:
        document = _http_get_json(discovery, timeout)
    except AuthConfigurationError:
        fallback = f"{issuer_url.rstrip('/')}{JWKS_SUFFIX}"
        _http_get_json(fallback, timeout)  # raises with a clear message if absent
        return fallback
    jwks = document.get("jwks_uri")
    if not isinstance(jwks, str) or not jwks:
        raise AuthConfigurationError(
            f"{discovery} did not advertise a jwks_uri; set "
            "SECUREINTEL_OAUTH_JWKS_URL explicitly."
        )
    return jwks


def _b64url_decode(segment: str) -> dict[str, Any]:
    padding = "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + padding))


def _extract_scopes(claims: dict[str, Any]) -> list[str]:
    """Read scopes from the claim shapes providers actually use.

    RFC 8693 allows either a space-delimited ``scope`` string or a ``scp`` array;
    Azure AD uses a space-delimited ``scp`` string. All three are accepted.
    """
    raw = claims.get("scope", claims.get("scp", []))
    if isinstance(raw, str):
        return [s for s in raw.split() if s]
    if isinstance(raw, (list, tuple)):
        return [str(s) for s in raw]
    return []


class JWTTokenVerifier(TokenVerifier):
    """Verify a signed JWT access token against the provider's JWKS.

    Every one of these is checked before any claim is trusted:

    * the header algorithm is in the configured allow-list, so ``none`` and
      algorithm-confusion attempts are rejected before key resolution;
    * the signature verifies against a key from the provider's published JWKS;
    * ``iss`` equals the configured issuer;
    * ``aud`` contains the configured audience (the resource-server identifier);
    * ``exp`` is in the future and ``nbf`` is in the past, within the configured
      clock skew;
    * ``exp``, ``iss``, ``aud`` and ``sub`` are all present.

    Returning ``None`` is how the SDK is told "not a valid token", and it is what
    every failure path here does. No failure detail is logged with the token.
    """

    def __init__(self, settings: OAuthResourceServerSettings) -> None:
        self._settings = settings
        self._jwks_url = settings.resolved_jwks_url
        self._jwks_client = jwt.PyJWKClient(
            self._jwks_url,
            cache_keys=True,
            lifespan=settings.jwks_cache_seconds,
            timeout=settings.request_timeout_seconds,
        )

    @property
    def jwks_url(self) -> str:
        """Exposed for diagnostics; contains no secret material."""
        return self._jwks_url

    def _reject(self, reason: str, *, client_id: Optional[str] = None) -> None:
        """Record an authentication failure.

        The token value is deliberately absent from both the log line and the
        reason. A bearer token in a log is a credential leak, and the reason is a
        fixed vocabulary item rather than anything derived from the token.
        """
        _logger.debug("token rejected: %s", reason)
        audit_event(
            EVENT_AUTH_FAILURE,
            outcome=OUTCOME_FAILURE,
            principal=None,
            client_id=client_id,
            reason=reason,
        )

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        if not token:
            return None
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            self._reject("malformed token")
            return None

        algorithm = header.get("alg")
        if algorithm not in self._settings.allowed_algorithms:
            # Covers alg=none and any downgrade outside the allow-list.
            self._reject("algorithm_not_allowed")
            return None

        try:
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
        except Exception:  # network, malformed JWK set, unknown kid
            self._reject("no signing key could be resolved from the JWKS")
            return None

        try:
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=list(self._settings.allowed_algorithms),
                audience=self._settings.audience,
                issuer=self._settings.issuer_url,
                leeway=self._settings.clock_skew_seconds,
                options={
                    "require": ["exp", "iss", "aud", "sub"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": False,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
        except jwt.ExpiredSignatureError:
            self._reject("expired")
            return None
        except jwt.InvalidTokenError:
            # Covers bad signature, wrong issuer, wrong audience, missing claims.
            self._reject("signature_or_claim_invalid")
            return None

        audience = claims.get("aud")
        resource = self._settings.audience
        if isinstance(audience, list):
            resource = next(
                (a for a in audience if a == self._settings.audience), self._settings.audience
            )

        return AccessToken(
            token=token,
            client_id=str(
                claims.get("azp") or claims.get("client_id") or claims.get("sub") or "unknown"
            ),
            scopes=_extract_scopes(claims),
            expires_at=int(claims["exp"]),
            resource=str(resource),
            subject=str(claims.get("sub")) if claims.get("sub") else None,
            claims=dict(claims),
        )


class IntrospectionTokenVerifier(TokenVerifier):
    """Validate an opaque token at an RFC 7662 introspection endpoint.

    Used for providers that issue opaque access tokens, where there is nothing to
    verify locally and the provider must be asked. ``client_secret`` is sent in a
    Basic auth header and is never logged or echoed.
    """

    def __init__(self, settings: OAuthResourceServerSettings) -> None:
        if not settings.client_id:
            raise AuthConfigurationError(
                "SECUREINTEL_OAUTH_CLIENT_ID is required for introspection mode."
            )
        self._settings = settings
        self._endpoint = settings.introspection_endpoint

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        if not token:
            return None
        payload = urllib.parse.urlencode({"token": token, "token_type_hint": "access_token"})
        credentials = f"{self._settings.client_id}:{self._settings.client_secret or ''}"
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "Authorization": "Basic "
            + base64.b64encode(credentials.encode()).decode(),
        }
        request = urllib.request.Request(
            self._endpoint, data=payload.encode(), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(
                request, timeout=self._settings.request_timeout_seconds
            ) as response:
                result = json.loads(response.read())
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError):
            _logger.debug("introspection call failed")
            return None

        if not result.get("active"):
            return None

        # An introspection response has no signature to check, so the audience
        # check the JWT path performs is mandatory here instead.
        audience = result.get("aud") or result.get("client_id")
        audiences = audience if isinstance(audience, list) else [audience]
        if self._settings.audience not in audiences:
            _logger.debug("introspection response audience does not match this server")
            return None

        expires_at = result.get("exp")
        if expires_at is not None and int(expires_at) < int(time.time()):
            return None

        return AccessToken(
            token=token,
            client_id=str(result.get("client_id") or result.get("username") or "unknown"),
            scopes=_extract_scopes(result),
            expires_at=int(expires_at) if expires_at is not None else None,
            resource=self._settings.audience,
            subject=str(result.get("username")) if result.get("username") else None,
            claims=dict(result),
        )


def build_token_verifier(settings: OAuthResourceServerSettings, mode: str):
    """Construct the verifier for the configured mode."""
    if mode == "jwt":
        return JWTTokenVerifier(settings)
    if mode == "introspection":
        return IntrospectionTokenVerifier(settings)
    raise AuthConfigurationError(f"cannot build a token verifier for auth mode {mode!r}")
