"""Response shapes returned by the MCP tools.

These are Pydantic models, so the SDK derives an ``output_schema`` for each tool
and the client receives structured content rather than prose to parse.

Separating them from the handlers keeps the tool functions thin and lets the
conversion from a ``Vulnerability`` to a wire shape be tested on its own.
"""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field

from secureintel.data.store import VulnerabilityStore
from secureintel.models import Vulnerability


class CvssSummary(BaseModel):
    """One CVSS measurement, always carrying the revision it came from.

    ``version`` and ``source`` are not decoration: they are what stops a reader
    from treating a v2 number as if it were a v4 number.
    """

    version: str
    base_score: float
    base_severity: Optional[str] = None
    source: Optional[str] = None
    metric_type: Optional[str] = Field(
        default=None, description="'Primary' when NVD attributes it to its own analysis."
    )
    vector_string: Optional[str] = None


class VulnerabilitySummary(BaseModel):
    """The compact form used by list-style tools."""

    cve_id: str
    is_known_exploited: bool
    headline_cvss: Optional[CvssSummary] = Field(
        default=None,
        description="The display pick: newest CVSS revision present. This is a "
        "presentation choice, not a judgement that this revision is the most "
        "authoritative analysis.",
    )
    alternative_metrics: dict[str, CvssSummary] = Field(
        default_factory=dict,
        description="Every other measurement present, keyed by CVSS revision.",
    )
    description: Optional[str] = None
    description_lang: Optional[str] = Field(
        default=None, description="ISO 639-1 code of the description, e.g. 'en'."
    )
    vendor_project: Optional[str] = None
    product: Optional[str] = None
    vulnerability_name: Optional[str] = None
    date_added: Optional[str] = Field(
        default=None, description="When CISA added it to the KEV catalog."
    )
    due_date: Optional[str] = Field(
        default=None, description="CISA federal remediation deadline."
    )
    known_ransomware_campaign_use: Optional[str] = Field(
        default=None,
        description="CISA's assessment. 'Unknown' means CISA lacks confirmation, "
        "not that the CVE is unaffected.",
    )
    remediation_overdue: Optional[bool] = None
    cwes: list[str] = Field(default_factory=list)


class VulnerabilityDetail(VulnerabilitySummary):
    """The full record returned by the single-record lookup tool."""

    short_description: Optional[str] = None
    required_action: Optional[str] = None
    notes: Optional[str] = None
    forensic_triage: Optional[str] = None
    published: Optional[str] = None
    last_modified: Optional[str] = None
    status: Optional[str] = None
    source_identifier: Optional[str] = None
    reference_urls: list[str] = Field(default_factory=list)
    provenance: Optional[dict] = None


class SearchResponse(BaseModel):
    scope_notice: str
    kev_catalog_version: str
    total_matched: int
    returned: int
    offset: int
    limit: int
    score_filter_version: Optional[str] = Field(
        default=None,
        description="Which CVSS revision the score bounds were applied to. Null "
        "when no score filter was used.",
    )
    cvss_comparison_note: str
    results: list[VulnerabilitySummary]


class ExploitedResponse(BaseModel):
    scope_notice: str
    kev_catalog_version: str
    total_matched: int
    returned: int
    offset: int
    limit: int
    results: list[VulnerabilitySummary]


class StatisticsResponse(BaseModel):
    scope_notice: str
    cvss_comparison_note: str
    kev_catalog_version: str
    dataset_schema_version: int
    record_count: int
    with_kev_entry: int
    remediation_overdue: int
    records_without_description: int
    unrated_by_nvd: int
    headline_cvss_version: dict[str, int]
    metrics_present_by_version: dict[str, int]
    headline_severity: dict[str, int]
    known_ransomware_campaign_use: dict[str, int]
    top_vendors: list[dict]


def _metric_summary(metric) -> Optional[CvssSummary]:
    if metric is None:
        return None
    return CvssSummary(
        version=metric.version,
        base_score=metric.base_score,
        base_severity=metric.base_severity.value if metric.base_severity else None,
        source=metric.source,
        metric_type=metric.metric_type,
        vector_string=metric.vector_string,
    )


def summarize(record: Vulnerability) -> VulnerabilitySummary:
    """Convert a domain record into its summary form.

    Every measurement present is preserved under its own revision, so a client
    that disagrees with the headline order can still see the alternatives rather
    than a single flattened number.
    """
    headline = record.preferred_cvss
    alternatives: dict[str, CvssSummary] = {}
    for slot in (record.cvss_v4, record.cvss_v3, record.cvss_v2):
        if slot is None:
            continue
        if headline is not None and slot.version == headline.version:
            continue
        alternatives[slot.version] = _metric_summary(slot)  # type: ignore[assignment]

    kev = record.kev
    return VulnerabilitySummary(
        cve_id=record.cve_id,
        is_known_exploited=record.is_known_exploited,
        headline_cvss=_metric_summary(headline),
        alternative_metrics=alternatives,
        description=record.description,
        description_lang=record.description_lang,
        vendor_project=kev.vendor_project if kev else None,
        product=kev.product if kev else None,
        vulnerability_name=kev.vulnerability_name if kev else None,
        date_added=kev.date_added.isoformat() if kev else None,
        due_date=kev.due_date.isoformat() if kev else None,
        known_ransomware_campaign_use=(
            kev.known_ransomware_campaign_use.value
            if kev and kev.known_ransomware_campaign_use
            else None
        ),
        remediation_overdue=kev.remediation_overdue if kev else None,
        cwes=list(record.cwes),
    )


def detail(record: Vulnerability) -> VulnerabilityDetail:
    """Convert a domain record into its full form."""
    base = summarize(record)
    kev = record.kev
    return VulnerabilityDetail(
        **base.model_dump(),
        short_description=kev.short_description if kev else None,
        required_action=kev.required_action if kev else None,
        notes=kev.notes if kev else None,
        forensic_triage=kev.forensic_triage.value if kev and kev.forensic_triage else None,
        published=record.published.isoformat() if record.published else None,
        last_modified=record.last_modified.isoformat() if record.last_modified else None,
        status=record.status,
        source_identifier=record.source_identifier,
        reference_urls=list(record.reference_urls),
        provenance=record.provenance.model_dump(mode="json"),
    )


def search_response(
    store: VulnerabilityStore,
    records: list[Vulnerability],
    total: int,
    offset: int,
    limit: int,
    score_filter_version: Optional[str],
) -> SearchResponse:
    return SearchResponse(
        scope_notice=store.scope_notice,
        kev_catalog_version=store.kev_catalog_version,
        total_matched=total,
        returned=len(records),
        offset=offset,
        limit=limit,
        score_filter_version=score_filter_version,
        cvss_comparison_note=store.cvss_comparison_note,
        results=[summarize(r) for r in records],
    )


def exploited_response(
    store: VulnerabilityStore,
    records: list[Vulnerability],
    total: int,
    offset: int,
    limit: int,
) -> ExploitedResponse:
    return ExploitedResponse(
        scope_notice=store.scope_notice,
        kev_catalog_version=store.kev_catalog_version,
        total_matched=total,
        returned=len(records),
        offset=offset,
        limit=limit,
        results=[summarize(r) for r in records],
    )


def statistics_response(store: VulnerabilityStore, top_vendors: int) -> StatisticsResponse:
    return StatisticsResponse(
        scope_notice=store.scope_notice,
        cvss_comparison_note=store.cvss_comparison_note,
        **store.statistics(top_vendors=top_vendors),
    )
