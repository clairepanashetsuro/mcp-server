# Threat Model

This document describes the security-relevant behavior, controls, and limitations
of SecureIntel MCP as implemented. It distinguishes implemented, tested behavior
from integrations that have not been exercised against live external systems.

## Scope and assets

- **Assets:** availability of the local service, integrity/correctness of
  responses served from the bundled dataset, and confidentiality of bearer tokens
  and caller identity information in logs.
- **Data:** a read-only, KEV-scoped vulnerability snapshot
  (`data/vulnerabilities.json`, 1,739 records, catalog `2026.10.08`) built from
  CISA KEV and NVD. It is not a complete CVE database; absence is not evidence of
  safety.
- **Interfaces:** Streamable HTTP MCP endpoint (default `http://127.0.0.1:8000/mcp`)
  exposing four read-only tools (`search_vulnerabilities`, `get_vulnerability`,
  `find_exploited_vulnerabilities`, `get_security_statistics`).

## Trust boundaries

- **Untrusted callers:** MCP clients and any network actor that can reach the
  bound address. All tool arguments and bearer tokens are untrusted input.
- **External identity provider (when enabled):** the authorization server that
  issues tokens and publishes JWKS/introspection endpoints is trusted to assert
  identity and scopes correctly, within the configured issuer/audience/algorithm
  constraints.
- **Upstream data sources:** CISA and NVD content (descriptions, names, notes,
  references) is treated as data, not instructions; it may be attacker-influenced.
- **Operator/environment:** process host, filesystem, environment variables, and
  any fronting proxy/TLS terminator are part of the deployment trust boundary.

## Implemented controls

### Authentication (OAuth 2.1 resource server)

The server verifies bearer tokens; it does not issue tokens or act as an
authorization server. `SECUREINTEL_AUTH_MODE` selects:

- **`off` (default):** no token verification. The server refuses to bind any
  non-loopback address in this mode.
- **`jwt`:** verifies signed JWT access tokens against the issuer's JWKS
  (resolved via OIDC discovery with a well-known JWKS fallback). Verification
  enforces the configured issuer and audience, requires expected claims, checks
  `exp`/`nbf` with configurable clock skew, and validates signatures using a
  pinned asymmetric algorithm allow-list (symmetric/`none` algorithms are
  rejected). Keys are cached per process (`SECUREINTEL_OAUTH_JWKS_CACHE_SECONDS`).
- **`introspection` (RFC 7662):** validates opaque tokens at the configured
  introspection endpoint (Basic auth), requiring an active token with matching
  audience and a non-expired `exp` when present.

Startup fails on invalid/incomplete authentication configuration. **Verification
status:** covered by automated tests and local JWKS fixtures; not exercised
against a live identity provider or a live introspection endpoint.

### Authorization (least privilege, defense in depth)

Per-tool scopes are enforced against a single scope table: `security:read`
(`get_vulnerability`, `find_exploited_vulnerabilities`), `security:search`
(`search_vulnerabilities`), and `security:stats` (`get_security_statistics`).
Enforcement occurs in request middleware and again at the handler level; missing
or insufficient scope, and unknown tools, are denied (fail-closed). Over HTTP,
unauthenticated requests are rejected by the bearer authentication layer before
handlers run.

### Input validation

Tool arguments are validated by `security/validation.py` before store/business
logic (types, required values, formats/ranges/enums, bounds, and strict handling
of unexpected arguments as applicable). Validation failures are returned as safe,
consistent tool errors without stack traces, internal paths, or sensitive data.

### Rate limiting

**Protects against:** a single authenticated identity flooding the server or
exhausting capacity for others. **Does not protect against:** a distributed
flood from many distinct identities (requires upstream/global limiting).

- **Scope:** per verified identity, per JSON-RPC request that consumes capacity
  (including `initialize` and `tools/list`), using a sliding window (default 60
  requests / 60 seconds).
- **Keying:** derived from the verified token (`subject` by default, with an
  explicit audited fallback to `client_id` when `sub` is absent; `client_id`
  mode available). Request headers are never trusted for identity. Unidentifiable
  callers are refused rather than sharing a quota.
- **Response:** refusals are returned as JSON-RPC errors carrying retry guidance
  (not HTTP 429 / `Retry-After`), because identity-aware limiting runs in the
  authenticated context tier.
- **State:** per-process, in-memory. With N workers/replicas the effective limit
  multiplies and state is not shared.

### Audit logging

Structured JSON events are emitted on the `secureintel.audit` logger (stderr by
default): `auth_failure`, `authz_denied`, `rate_limited`, and `tool_invoked`.
Records include outcome, timestamp, tool/reason/request correlation where
applicable, and a salted hash prefix of caller identity (the raw identity, tokens,
authorization headers, secrets, and tool arguments — including CVE IDs/keywords —
are not logged). A separate HTTP observer records 401/403 responses produced at
the transport/auth layer.

**Limitation:** the log stream is not tamper-evident and has no append-only
guarantee; durable, tamper-resistant retention is an operator responsibility.

### Untrusted external content

Descriptions, product names, remediation text, notes, and reference URLs
originate from upstream sources and may be attacker-influenced. They are treated
as data to be reported, not instructions to execute. Tools perform read-only
lookups over the bundled dataset; they do not read local files, execute commands,
or make outbound requests on a caller's behalf.

## Residual risks and known limitations

- **No TLS:** tokens and traffic are plaintext HTTP. The server is suitable for
  local development; production requires HTTPS termination in front of it and a
  defined trust boundary at that terminator.
- **No CORS configuration:** no cross-origin policy/headers are configured.
- **Per-process, non-distributed controls:** rate-limit counters and JWKS caches
  are per process (no shared store, no global limit); key rotations propagate per
  worker within the cache window.
- **Audit sink:** default stream logging (stderr) only; no tamper-evident or
  append-only storage.
- **Clock dependence:** `overdue`/remediation status derived from the wall clock
  changes over time.
- **Dataset/scope limits:** responses reflect a fixed KEV snapshot, not all CVEs;
  upstream data quality/availability and reconciliation results bound accuracy.
- **Unverified integrations:** no live authorization-provider or live
  introspection-endpoint testing, and MCP Inspector not tested.

These limitations are properties of the current implementation and deployment
posture, not claims of protection.
