"""The three record-oriented MCP tools.

Handlers delegate filtering to :class:`~secureintel.data.store.VulnerabilityStore`
and shape the response; they contain no query logic of their own.

Arguments are declared with type annotations and ``Field`` constraints so the MCP
schema documents them clearly. In addition, each handler runs the corresponding
validator from :mod:`secureintel.security.validation` before calling the store.
The schema catches many mistakes at the protocol boundary, but the reusable
validation layer is the authoritative, testable contract and guarantees that
malformed arguments are rejected with a safe, consistent error even when a handler
is invoked outside the schema-validated path.
"""

from __future__ import annotations

from datetime import date
from typing import Optional

from pydantic import Field
from typing_extensions import Annotated

from mcp import MCPError
from mcp.server.mcpserver.exceptions import ToolError

from secureintel.data.store import (
    HEADLINE_VERSION,
    MAX_PAGE_SIZE,
    VulnerabilityStore,
)
from secureintel.models import CVEId, RansomwareCampaignUse, Severity
from secureintel.security.authorization import (
    INSUFFICIENT_SCOPE,
    AuthorizationError,
    require_scope,
)
from secureintel.security.validation import (
    InputValidationError,
    validate_find_exploited_arguments,
    validate_get_vulnerability_arguments,
    validate_search_arguments,
)
from secureintel.tools.output import (
    ExploitedResponse,
    SearchResponse,
    VulnerabilityDetail,
    detail,
    exploited_response,
    search_response,
)

SEARCH_DESCRIPTION = (
    "Search the bundled CISA Known Exploited Vulnerabilities dataset. Filters are "
    "case-insensitive substring matches. Returns a bounded page of matches plus "
    "the total number that matched. IMPORTANT: this dataset is not a complete CVE "
    "database; it covers only vulnerabilities CISA has confirmed as exploited."
)

GET_DESCRIPTION = (
    "Retrieve one vulnerability by exact CVE ID from the bundled CISA KEV dataset. "
    "The ID is matched after normalization (surrounding whitespace is trimmed and "
    "the ID is upper-cased); no fuzzy or partial matching is performed. Returns an "
    "error if the CVE is not present in this KEV-scoped dataset, which does not "
    "mean the CVE is safe."
)

EXPLOITED_DESCRIPTION = (
    "List vulnerabilities with a CISA KEV entry, with filters for the remediation "
    "data CISA publishes: vendor, product, known ransomware campaign use, whether "
    "the federal remediation deadline has passed, and a due-date cutoff. Returns a "
    "bounded page plus the total number that matched."
)

#: Selectable CVSS revisions for score filtering. Scores are not comparable across
#: revisions, so a caller supplying a bound states which one they mean.
ScoreVersion = Annotated[str, Field(pattern=r"^(headline|4\.0|3\.1|3\.0|2\.0)$")]


def _authorize(tool_name: str, enforce_scopes: bool) -> None:
    """Refuse the call unless the caller's token carries this tool's scope.

    The scope is enforced in two places: :class:`ScopeAuthorizationMiddleware`,
    which runs before the handler, and here. This second check is what keeps the
    guarantee if the middleware is ever omitted from the server configuration.

    Raised as ``MCPError`` rather than the internal ``AuthorizationError`` so the
    SDK reports it as a protocol error the caller can read. The message names the
    missing scope and nothing else; no token, claim or internal detail is
    included.

    Skipped when the server was built with ``enforce_scopes=False``, which only
    happens when authentication is switched off entirely.
    """
    if not enforce_scopes:
        return
    try:
        require_scope(tool_name)
    except AuthorizationError as exc:
        raise MCPError(
            code=INSUFFICIENT_SCOPE,
            message=f"insufficient_scope: this tool requires the {exc.required_scope!r} scope",
            data={"required_scope": exc.required_scope},
        ) from None


def make_tools(store: VulnerabilityStore, *, enforce_scopes: bool = True) -> dict:
    """Build the tool callables bound to a store.

    ``enforce_scopes`` is decided once, at server construction, from the
    configured authentication mode -- it is not inferred per request from whether
    a token happens to be present.

    In an authenticated deployment it is ``True`` and the handler-level check is
    a genuine fail-closed backstop behind the middleware. With authentication
    switched off there is no identity to evaluate a scope against, and refusing
    every call would make the documented local-development mode unusable; the
    server is loopback-only in that mode and no token is expected at all.

    Returning a dict rather than registering globally keeps the handlers
    importable and testable without an ``MCPServer`` instance existing.
    """

    def search_vulnerabilities(
        keyword: Optional[str] = Field(
            default=None,
            description="Free-text term matched against the description, vendor, "
            "product and vulnerability name.",
        ),
        vendor: Optional[str] = Field(
            default=None, description="Substring match on the CISA vendor or project."
        ),
        product: Optional[str] = Field(
            default=None, description="Substring match on the CISA product."
        ),
        severity: Optional[Severity] = Field(
            default=None,
            description="Filter by the headline severity rating (NONE, LOW, "
            "MEDIUM, HIGH, CRITICAL). Unrated CVEs never match.",
        ),
        min_score: Optional[float] = Field(
            default=None, ge=0.0, le=10.0, description="Inclusive lower bound."
        ),
        max_score: Optional[float] = Field(
            default=None, ge=0.0, le=10.0, description="Inclusive upper bound."
        ),
        cvss_version: ScoreVersion = Field(
            default=HEADLINE_VERSION,
            description="Which CVSS revision the score bounds apply to. Scores "
            "from different revisions are not comparable, so this must be stated. "
            "'headline' uses the dataset's display pick.",
        ),
        limit: int = Field(
            default=20, ge=1, le=MAX_PAGE_SIZE, description="Maximum records to return."
        ),
        offset: int = Field(
            default=0, ge=0, description="Records to skip, for paging."
        ),
    ) -> SearchResponse:
        """Search the bundled CISA KEV dataset."""
        _authorize("search_vulnerabilities", enforce_scopes)
        try:
            validated = validate_search_arguments(
                keyword=keyword,
                vendor=vendor,
                product=product,
                severity=severity,
                min_score=min_score,
                max_score=max_score,
                cvss_version=cvss_version,
                limit=limit,
                offset=offset,
            )
        except InputValidationError as exc:
            raise ToolError(str(exc)) from None

        records, total = store.search(
            keyword=validated["keyword"],
            vendor=validated["vendor"],
            product=validated["product"],
            severity=validated["severity"],
            min_score=validated["min_score"],
            max_score=validated["max_score"],
            cvss_version=validated["cvss_version"],
            limit=validated["limit"],
            offset=validated["offset"],
        )
        scoring = validated["min_score"] is not None or validated["max_score"] is not None
        return search_response(
            store,
            records,
            total,
            validated["offset"],
            validated["limit"],
            validated["cvss_version"] if scoring else None,
        )

    def get_vulnerability(cve_id: CVEId) -> VulnerabilityDetail:
        """Retrieve a single record by exact CVE ID."""
        _authorize("get_vulnerability", enforce_scopes)
        try:
            validated = validate_get_vulnerability_arguments(cve_id=cve_id)
        except InputValidationError as exc:
            raise ToolError(str(exc)) from None

        normalized_cve_id = validated["cve_id"]
        record = store.get(normalized_cve_id)
        if record is None:
            raise ToolError(
                f"{normalized_cve_id} is not present in the bundled CISA KEV dataset "
                f"(catalog version {store.kev_catalog_version}, "
                f"{store.record_count} records). This dataset covers only "
                "vulnerabilities CISA has confirmed as exploited, so an absent "
                "CVE is not evidence that it is safe. For a CVE outside the KEV "
                "catalog, consult the NVD directly."
            )
        return detail(record)

    def find_exploited_vulnerabilities(
        vendor: Optional[str] = Field(
            default=None, description="Substring match on the CISA vendor or project."
        ),
        product: Optional[str] = Field(
            default=None, description="Substring match on the CISA product."
        ),
        known_ransomware_campaign_use: Optional[RansomwareCampaignUse] = Field(
            default=None,
            description="'Known' only when CISA confirms ransomware use; "
            "'Unknown' means CISA lacks confirmation, not that the CVE is unaffected.",
        ),
        overdue: Optional[bool] = Field(
            default=None,
            description="Filter on whether the CISA remediation deadline has passed.",
        ),
        due_before: Optional[date] = Field(
            default=None,
            description="Keep only entries whose remediation deadline falls before "
            "this date.",
        ),
        limit: int = Field(
            default=20, ge=1, le=MAX_PAGE_SIZE, description="Maximum records to return."
        ),
        offset: int = Field(default=0, ge=0, description="Records to skip, for paging."),
    ) -> ExploitedResponse:
        """List CISA KEV entries with remediation filters."""
        _authorize("find_exploited_vulnerabilities", enforce_scopes)
        try:
            validated = validate_find_exploited_arguments(
                vendor=vendor,
                product=product,
                known_ransomware_campaign_use=known_ransomware_campaign_use,
                overdue=overdue,
                due_before=due_before,
                limit=limit,
                offset=offset,
            )
        except InputValidationError as exc:
            raise ToolError(str(exc)) from None

        records, total = store.find_exploited(
            vendor=validated["vendor"],
            product=validated["product"],
            ransomware_use=validated["known_ransomware_campaign_use"],
            overdue=validated["overdue"],
            due_before=validated["due_before"],
            limit=validated["limit"],
            offset=validated["offset"],
        )
        return exploited_response(store, records, total, validated["offset"], validated["limit"])

    return {
        "search_vulnerabilities": search_vulnerabilities,
        "get_vulnerability": get_vulnerability,
        "find_exploited_vulnerabilities": find_exploited_vulnerabilities,
    }
