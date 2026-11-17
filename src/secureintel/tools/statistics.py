"""The aggregate statistics MCP tool."""

from __future__ import annotations

from pydantic import Field

from mcp import MCPError
from mcp.server.mcpserver.exceptions import ToolError

from secureintel.data.store import MAX_PAGE_SIZE, VulnerabilityStore
from secureintel.security.authorization import (
    INSUFFICIENT_SCOPE,
    AuthorizationError,
    require_scope,
)
from secureintel.security.validation import (
    InputValidationError,
    validate_get_security_statistics_arguments,
)
from secureintel.tools.output import StatisticsResponse, statistics_response

STATISTICS_DESCRIPTION = (
    "Aggregate counts over the bundled CISA Known Exploited Vulnerabilities "
    "dataset: headline severity distribution, CVSS revision counts, ransomware "
    "campaign use, remediation deadlines and top vendors. Every CVSS tally is "
    "broken down by revision because scores from different CVSS versions are not "
    "comparable and are never averaged or ranked against one another."
)


def make_tool(store: VulnerabilityStore, *, enforce_scopes: bool = True):
    """Build the statistics handler bound to a store.

    ``enforce_scopes`` follows the same rule as the other tools: it is decided at
    server construction from the configured authentication mode, and is only False
    when authentication is switched off entirely.
    """

    def get_security_statistics(
        top_vendors: int = Field(
            default=10,
            ge=1,
            le=MAX_PAGE_SIZE,
            description="How many vendors to include in the top-vendor list.",
        ),
    ) -> StatisticsResponse:
        """Summarize the bundled CISA KEV dataset."""
        if enforce_scopes:
            try:
                require_scope("get_security_statistics")
            except AuthorizationError as exc:
                raise MCPError(
                    code=INSUFFICIENT_SCOPE,
                    message=(
                        f"insufficient_scope: this tool requires the "
                        f"{exc.required_scope!r} scope"
                    ),
                    data={"required_scope": exc.required_scope},
                ) from None

        try:
            validated = validate_get_security_statistics_arguments(
                top_vendors=top_vendors
            )
        except InputValidationError as exc:
            raise ToolError(str(exc)) from None

        return statistics_response(store, validated["top_vendors"])

    return get_security_statistics
