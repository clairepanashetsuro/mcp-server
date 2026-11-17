# Architecture

## Purpose and scope

SecureIntel MCP is a read-only MCP server that exposes CISA Known Exploited
Vulnerabilities (KEV) intelligence, enriched with National Vulnerability
Database (NVD) data, over Streamable HTTP.

The served dataset is **KEV-scoped** (1,739 records for catalog version
`2026.10.08` in the committed snapshot). It is not a comprehensive CVE
database: absence of a CVE from a response is not evidence that the CVE is
safe. Every tool response carries this caveat in `scope_notice`.

## Components

```
External sources                     Build-time pipeline                Runtime
-----------------                    -------------------                -------

CISA KEV catalog  --+               scripts/fetch_and_reconcile.py
                    |                 -> data/nvd_client.py (throttled,
NVD CVE API 2.0   --+                    paginated, error-handled fetch)
   (hasKev filter)                    -> data/reconcile.py (projection,
                                         cross-source reconciliation)
                                      -> data/dataset.py (validated model,
                                         deterministic serialization)
                                              |
                                              v
                                    data/vulnerabilities.json
                                      (tracked, deterministic)
                                              |
                                              v
                                    data/store.py (indexed, read-only
                                      queries and statistics)
                                              |
                                              v
                                    tools/output.py + tools/*.py
                                      (schemas, handlers, delegation)
                                              |
                                              v
                                    server.py (MCPServer, Streamable
                                      HTTP, middleware composition)
                                              ^
                                              |
                                    security/ (authentication,
                                      authorization, rate limiting,
                                      audit, request pipeline)
```

## Data pipeline and dataset

- **Sources:** the CISA KEV catalog (authoritative for exploited status and
  remediation fields) and the NVD CVE API 2.0 queried with the `hasKev` filter.
- **Fetch/build:** `scripts/fetch_and_reconcile.py` downloads inputs into
  `data/raw/` (git-ignored), reconciles them, and writes the normalized dataset.
  `data/nvd_client.py` handles throttling, pagination, timeouts, and guarded
  retrieval.
- **Reconciliation:** `data/reconcile.py` joins records by exact, normalized CVE
  ID (trimmed, upper-cased, `CVE-YYYY-NNNN`, 4–19 digit sequence). Mismatched
  identifiers are rejected by `Vulnerability.from_sources`. CISA remains
  authoritative for KEV/remediation fields; NVD mirror disagreements are
  preserved as discrepancies rather than overwritten.
- **Dataset artifact:** `data/dataset.py` defines the schema-versioned envelope
  and deterministic serialization. Records are sorted by CVE ID and the output
  carries no fetch timestamp, so identical inputs produce byte-identical output
  (verified by SHA-256). `remediation_overdue` is computed at read time from the
  wall clock, not persisted.
- **Snapshot (2026.10.08):** 1,739 KEV entries, 1,739 NVD `hasKev` records,
  1,739 matched, 0 only-in-KEV, 0 only-in-NVD, 0 field discrepancies. Equality
  is a measurement of this snapshot, not an invariant.

## Query layer

`data/store.py` (`VulnerabilityStore`) loads and validates the dataset, indexes
records by normalized CVE ID, and provides read-only operations: exact lookup,
search, exploited-record filtering, and statistics with pagination/bounds. It is
the only place filtering logic lives; tool handlers delegate to it.

CVSS v2.0, v3.x, and v4.0 are reported with version/source/severity and are
never compared or aggregated across revisions. The headline metric is a display
choice (newest revision present), not a claim of authority.

## MCP tools and server

Four read-only tools, each mapped to a required scope:

| Tool | Required scope | Purpose |
|---|---|---|
| `search_vulnerabilities` | `security:search` | Filter/search KEV records (bounded, paginated) |
| `get_vulnerability` | `security:read` | Exact lookup by normalized CVE ID |
| `find_exploited_vulnerabilities` | `security:read` | KEV records with remediation/ransomware filters |
| `get_security_statistics` | `security:stats` | Aggregate counts and distributions |

`tools/output.py` defines response schemas; `tools/vulnerabilities.py` and
`tools/statistics.py` implement handlers that validate inputs via
`security/validation.py`, enforce scopes, delegate to the store, and shape
responses. Caller-actionable failures are returned as tool errors with safe
messages (not stack traces or internal paths).

`server.py` builds the `MCPServer`, registers tools, and serves Streamable HTTP
(default bind `127.0.0.1:8000`, path `/mcp`) via `uvicorn`. Startup fails fast
on a missing/invalid dataset or invalid authentication configuration.

## Security controls

- **Authentication (resource server, no token issuance):** `SECUREINTEL_AUTH_MODE`
  selects `off` (default, loopback-only), `jwt`, or `introspection`.
  - `jwt`: verifies signed JWTs against issuer JWKS (with OIDC discovery
    fallback), enforcing issuer, audience, required claims, `exp`/`nbf` with
    clock skew, and a pinned asymmetric algorithm allow-list (rejects `none`/HS*).
  - `introspection`: validates opaque tokens via RFC 7662 introspection (Basic
    auth to the endpoint), requiring an active token with matching audience and
    valid expiry.
- **Authorization:** per-tool scopes are enforced in defense in depth — by
  request middleware and again at the handler level — against the same scope
  table (fail-closed for missing/insufficient scope and unknown tools).
- **Input validation:** `security/validation.py` provides reusable,
  type/contract validation of tool arguments before store/business logic;
  invalid input is rejected with safe, consistent errors.
- **Rate limiting:** when auth is enabled, a per-verified-identity sliding-window
  limiter (default 60 requests/60s, keyed by token `subject` with explicit
  audited fallback behavior) runs before scope checks; refusals are returned as
  JSON-RPC errors with retry guidance (not HTTP 429). State is per-process.
- **Audit logging:** structured JSON events (`auth_failure`, `authz_denied`,
  `rate_limited`, `tool_invoked`) on the `secureintel.audit` logger (stderr by
  default). Identities are hashed; tokens, secrets, and tool arguments (including
  CVE IDs/keywords) are not logged.
- **HTTP auth-failure observation:** an ASGI middleware records 401/403 responses
  produced outside the context-tier pipeline.

## Transport and deployment model

Streamable HTTP only. When authentication is off, the server refuses non-loopback
bind addresses. There is no TLS, no CORS configuration, no distributed rate
limiter, and no tamper-evident audit sink in this implementation; production use
requires appropriate fronting controls (HTTPS termination, upstream/global
limiting, log shipping) outside this server.

## Verified vs unverified

Automated tests and local HTTP/JWKS-fixture demonstrations cover the implemented
behavior. MCP Inspector and integration against a live authorization
server/provider (including live introspection) have **not** been exercised.
