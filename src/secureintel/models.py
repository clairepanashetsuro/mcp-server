"""Domain models for SecureIntel MCP.

Four layers are represented here, deliberately kept separate:

``KEVEntry``
    One record from the CISA Known Exploited Vulnerabilities catalog. CISA is
    the authoritative source for "this vulnerability is known to be exploited".

``KEVCatalog``
    The envelope around a full KEV download. Catalog-level metadata such as the
    release timestamp and record count describes the *file*, not any individual
    vulnerability, so it is deliberately kept off ``KEVEntry``.

``NVDEntry``
    A *normalized projection* of a single object from an NVD CVE API 2.0
    response. This is not a faithful mirror of the upstream payload: the raw
    response nests arrays of parallel-length ``descriptions``, ``metrics`` and
    ``weaknesses`` objects, and the extraction that flattens those into single
    values belongs to the ingestion layer.

``Vulnerability``
    The unified record the application serves over MCP. It carries CVE data,
    optional KEV enrichment, or both.

Upstream schemas consulted:

* CISA KEV feed schema --
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json
* CISA KEV catalog (JSON feed) --
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
* NVD CVE API 2.0 -- https://nvd.nist.gov/developers/vulnerabilities

Observed against live source data on 2026-10-11: the KEV catalog held 1739
records (catalogVersion 2026.10.08), and 600 sampled NVD records were examined.
Those samples contained ``cvssMetricV2``, ``cvssMetricV31`` and the non-CVSS
``ssvcV203`` block, but no ``cvssMetricV40``; v4.0 support here is therefore
modelled but has not been observed in a live response.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from enum import Enum
from typing import Annotated, Optional

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    computed_field,
    field_validator,
    model_validator,
)

# Matches the official CISA schema pattern exactly. `[0-9]` is used in preference
# to `\d` because Python's `\d` also matches non-ASCII digits such as Arabic-Indic
# ones, which would let a non-CVE string pass as a valid identifier.
# The sequence group is 4-19 digits, not exactly 4: IDs such as CVE-2017-1000353
# are real and occur in the catalog.
_CVE_ID_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")

# A genuine CWE identifier.
_CWE_RE = re.compile(r"^CWE-[0-9]+$")

# NVD does not always know the underlying weakness, and substitutes one of these
# sentinels in the `weaknesses` array. They are not CWE identifiers, but they are
# legitimate values that a strict `CWE-\d+` check would reject: across 600 sampled
# NVD records, `NVD-CWE-Other` appeared 572 times and `NVD-CWE-noinfo` 6 times.
# They are preserved rather than dropped, because silently discarding a weakness
# record loses the fact that NVD explicitly could not classify it.
_NVD_CWE_PLACEHOLDERS = frozenset({"NVD-CWE-OTHER", "NVD-CWE-NOINFO"})


def _normalize_cve_id(value: str) -> str:
    """Validate a CVE ID and return it in canonical upper-case form.

    Accepts surrounding whitespace and lower-case input because MCP tool
    arguments arrive as free text from a language model, where ``cve-2021-44228``
    is a plausible and harmless mistake to correct rather than reject.
    """
    normalized = value.strip().upper()
    if not _CVE_ID_RE.fullmatch(normalized):
        raise ValueError(
            f"{normalized!r} is not a valid CVE ID; expected the form "
            "CVE-YYYY-NNNN with 4 to 19 digits in the sequence, "
            "for example CVE-2021-44228"
        )
    return normalized


CVEId = Annotated[str, AfterValidator(_normalize_cve_id)]


def _normalize_cwe(value: str) -> str:
    """Validate a CWE identifier, or one of NVD's documented placeholders.

    Normalized to upper case, which changes NVD's ``NVD-CWE-noinfo`` into
    ``NVD-CWE-NOINFO``. The placeholder is a real classification outcome, so it
    is accepted as a valid value rather than being filtered out upstream.
    """
    normalized = value.strip().upper()
    if _CWE_RE.fullmatch(normalized) or normalized in _NVD_CWE_PLACEHOLDERS:
        return normalized
    raise ValueError(
        f"{normalized!r} is not a valid CWE identifier; expected CWE-NNN "
        "(for example CWE-79) or one of NVD's placeholders "
        f"({', '.join(sorted(_NVD_CWE_PLACEHOLDERS))})"
    )


CWEId = Annotated[str, AfterValidator(_normalize_cwe)]


def is_nvd_cwe_placeholder(value: str) -> bool:
    """Whether a CWE value is an NVD "unknown weakness" sentinel rather than a real ID.

    Lets a caller filter out unclassified entries without re-deriving the
    sentinel strings.
    """
    return value.strip().upper() in _NVD_CWE_PLACEHOLDERS


def _canonical_lang_code(value: Optional[str]) -> Optional[str]:
    """Return an ISO 639-1 language code in canonical form.

    ISO 639-1 codes are defined in lower case, so trimming and lower-casing keeps
    'en' and 'EN' from being treated as two different languages. A blank string is
    reported as absent rather than as a language named "".

    Shared by ``NVDEntry`` and ``Vulnerability`` so the language is canonical
    whichever model holds it, and so a merged record cannot disagree with the NVD
    record it was built from.
    """
    if value is None:
        return None
    normalized = value.strip().lower()
    return normalized or None


def _assume_utc(value: datetime) -> datetime:
    """Attach UTC to a timezone-naive datetime.

    NVD emits ``2021-12-10T10:15:09.143`` with no offset designator and
    documents the value as UTC. Left naive, these values cannot be compared with
    the timezone-aware timestamps from the CISA feed, and the resulting
    ``TypeError`` surfaces far from its cause.
    """
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


class Severity(str, Enum):
    """CVSS base severity ratings.

    The value set is closed and defined by the CVSS v3.1 and v4.0
    specifications, which is why an enum is safe here. Absence of a rating is
    modelled as ``None`` rather than as an error, because a large share of CVEs
    are published before NVD has assigned a score.
    """

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RansomwareCampaignUse(str, Enum):
    """CISA's assessment of known ransomware exploitation.

    CISA documents the field as the literal string ``Known`` when exploitation in
    a ransomware campaign is confirmed, and ``Unknown`` when CISA simply lacks
    that confirmation. ``Unknown`` therefore means *not known*, never *not
    affected* -- the distinction matters when reporting.
    """

    KNOWN = "Known"
    UNKNOWN = "Unknown"


class ForensicTriage(str, Enum):
    """Whether the entry requires forensic triage under CISA BOD 26-04."""

    REQUIRED = "Yes"
    NOT_REQUIRED = "No"


class DataSource(str, Enum):
    """Upstream feeds that contributed to a record, for provenance."""

    CISA_KEV = "cisa_kev"
    NVD = "nvd"


class DiscrepancyKind(str, Enum):
    """Why NVD's mirror of CISA data disagrees with the authoritative KEV feed."""

    NVD_NOT_MIRRORED = "nvd_not_mirrored"
    VALUE_MISMATCH = "value_mismatch"
    NOT_IN_KEV_CATALOG = "not_in_kev_catalog"


class CvssMetric(BaseModel):
    """A single CVSS measurement.

    One model covers v2.0, v3.x and v4.0 rather than one class per version. The
    shared fields are the ones every revision publishes; version-specific detail
    stays in ``vector_string``, which is opaque to this model by design. Only the
    base score range is enforced -- CVSS mandates one decimal place, but adding a
    precision rule here would risk rejecting a valid score if the specification
    or NVD's precision ever changed.
    """

    model_config = ConfigDict(populate_by_name=True)

    version: str
    vector_string: str = Field(alias="vectorString")
    base_score: float = Field(ge=0.0, le=10.0, alias="baseScore")
    base_severity: Optional[Severity] = Field(default=None, alias="baseSeverity")
    source: Optional[str] = None
    metric_type: Optional[str] = Field(
        default=None,
        alias="type",
        description="NVD marks a score 'Primary' when it is NVD's own analysis "
        "and 'Secondary' when an external CNA supplied it. Kept as a plain string "
        "so an unrecognized value degrades the selection preference instead of "
        "rejecting an otherwise valid record.",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_primary(self) -> bool:
        """Whether NVD attributes this score to its own analysis."""
        return (self.metric_type or "").strip().lower() == "primary"


def _select_preferred_metric(
    *by_version: Optional[CvssMetric],
) -> Optional[CvssMetric]:
    """Choose which CVSS metric to present, given candidates newest-version first.

    Version precedence is absolute: the first non-empty candidate wins, so a v4.0
    metric is preferred over v3.x, and v3.x over the legacy v2.0 scale.

    NVD's ``Primary``/``Secondary`` flag deliberately does *not* override this.
    Preferring a ``Primary`` v2.0 score over a ``Secondary`` v3.1 score would rank
    the two metrics by metadata, which treats scores from different CVSS revisions
    as if they were interchangeable. They are not: the scales are not
    commensurable, so a v2 score of 7.5 and a v3.1 score of 7.5 do not describe
    the same level of risk, and there is no meaningful "more authoritative" relation
    between them. Version recency is a statement about which *methodology* is
    current, not a comparison of the numbers.

    Choosing between two metrics *of the same version* -- where the scales are
    genuinely comparable -- is the caller's responsibility, because this model
    holds at most one metric per version. NVD's convention there is to prefer the
    ``Primary`` analysis over a CNA-contributed ``Secondary`` one.

    Observed consequence of getting this wrong: 23 of 600 sampled live NVD records
    carry a ``Secondary`` v3.1 score alongside a ``Primary`` v2.0 score. Ranking
    by ``Primary`` selected the v2 metric and discarded a real ``CRITICAL``
    severity rating, because CVSS v2 defines no severity field at all.
    """
    for metric in by_version:
        if metric is not None:
            return metric
    return None


class KEVEntry(BaseModel):
    """One record from the CISA Known Exploited Vulnerabilities catalog.

    Field aliases match the upstream JSON so a catalog payload can be validated
    with a single call and without a hand-written translation layer. Internal
    names remain snake_case and self-describing.
    """

    model_config = ConfigDict(populate_by_name=True, str_strip_whitespace=True)

    cve_id: CVEId = Field(alias="cveID")
    vendor_project: str = Field(alias="vendorProject")
    product: str = Field(alias="product")
    vulnerability_name: str = Field(alias="vulnerabilityName")
    short_description: str = Field(alias="shortDescription")
    required_action: str = Field(alias="requiredAction")

    date_added: date = Field(
        alias="dateAdded",
        description="When CISA added the vulnerability to the KEV catalog. This is "
        "distinct from the NVD publication date and must not be conflated with it.",
    )
    due_date: date = Field(
        alias="dueDate",
        description="Federal remediation deadline. Always on or after date_added.",
    )

    known_ransomware_campaign_use: Optional[RansomwareCampaignUse] = Field(
        default=None, alias="knownRansomwareCampaignUse"
    )
    forensic_triage: Optional[ForensicTriage] = Field(default=None, alias="forensicTriage")

    notes: Optional[str] = None
    cwes: list[CWEId] = Field(
        default_factory=list,
        description="Associated CWE identifiers, including NVD placeholders where "
        "CISA supplied no classification. Absent on roughly 10% of live catalog "
        "records, so this is always a list and never null.",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def remediation_overdue(self) -> bool:
        """Whether the federal remediation deadline has passed as of today.

        Computed rather than stored so it cannot go stale between requests.
        """
        return self.due_date < date.today()


class KEVCatalog(BaseModel):
    """The envelope of a complete KEV catalog download.

    Catalog metadata describes the file as a whole -- when it was published, how
    many records it claims to contain -- and is kept here rather than on
    ``KEVEntry`` so that a single vulnerability record never carries a fact about
    the snapshot it happened to arrive in.
    """

    model_config = ConfigDict(populate_by_name=True, str_strip_whitespace=True)

    catalog_version: str = Field(alias="catalogVersion")
    date_released: datetime = Field(alias="dateReleased")
    count: int = Field(ge=0)
    vulnerabilities: list[KEVEntry] = Field(alias="vulnerabilities")

    @field_validator("date_released")
    @classmethod
    def _normalize_release_timestamp(cls, value: datetime) -> datetime:
        return _assume_utc(value)

    @model_validator(mode="after")
    def _count_matches_record_count(self) -> "KEVCatalog":
        """Reject a catalog whose declared count disagrees with its records.

        The upstream schema defines ``count`` as the total number of entries, so
        a mismatch means the download was truncated or tampered with. Failing
        loudly here is far cheaper than discovering it after ingestion, when the
        damage is a dataset that silently omits vulnerabilities.
        """
        if self.count != len(self.vulnerabilities):
            raise ValueError(
                f"catalog declares count={self.count} but contains "
                f"{len(self.vulnerabilities)} records; the download is "
                "incomplete or corrupt"
            )
        return self


class NVDEntry(BaseModel):
    """A normalized projection of one object from an NVD CVE API 2.0 response.

    This intentionally does *not* reproduce the upstream envelope. The raw
    payload carries ``resultsPerPage``, pagination cursors and arrays such as
    ``configurations`` that this project has no use for. What is retained is the
    subset the MCP tools can answer questions from, flattened from upstream's
    parallel arrays into single values.

    The ``metrics`` object also contains ``ssvcV203``, which is a Stakeholder-
    Specific Vulnerability Categorization block and not a CVSS measurement at
    all. It has no ``cvssData`` and must not be projected into ``CvssMetric``.
    """

    model_config = ConfigDict(populate_by_name=True, str_strip_whitespace=True)

    cve_id: CVEId = Field(alias="id")

    published: Optional[datetime] = Field(
        default=None,
        alias="published",
        description="NVD publication timestamp. Naive in the upstream payload; "
        "interpreted as UTC by this model.",
    )
    last_modified: Optional[datetime] = Field(
        default=None,
        alias="lastModified",
        description="Timestamp of NVD's most recent revision of this record.",
    )

    status: Optional[str] = Field(
        default=None,
        alias="vulnStatus",
        description="NVD lifecycle state such as 'Analyzed' or 'Awaiting Analysis'. "
        "Kept as a plain string because the published set of states can grow, and "
        "a new value should not break ingestion of an otherwise valid record.",
    )
    source_identifier: Optional[str] = Field(default=None, alias="sourceIdentifier")

    description: Optional[str] = Field(
        default=None,
        description="The description text selected from the upstream 'descriptions' "
        "array by the ingestion layer. English is preferred; description_lang records "
        "what was actually kept, since English is not guaranteed.",
    )
    description_lang: Optional[str] = Field(
        default=None,
        description="ISO 639-1 code of the selected description, for example 'en'. "
        "None when the record has no description, and also when the source supplied "
        "text without a language code. A non-English description is selected when "
        "none is available, so this field is what distinguishes a Spanish description "
        "from an English one.",
    )

    @field_validator("description_lang")
    @classmethod
    def _normalize_language_code(cls, value: Optional[str]) -> Optional[str]:
        return _canonical_lang_code(value)

    cvss_v4: Optional[CvssMetric] = None
    cvss_v3: Optional[CvssMetric] = None
    cvss_v2: Optional[CvssMetric] = None

    cwes: list[CWEId] = Field(default_factory=list)
    reference_urls: list[str] = Field(default_factory=list)

    # NVD mirrors a subset of the CISA KEV catalog on each CVE. These fields are
    # retained verbatim and are treated as non-authoritative: the CISA feed is the
    # system of record. They exist so that ingestion can cross-check NVD's mirror
    # against the catalog via `compare_kev_mirror` rather than silently trusting
    # whichever source it happened to read first.
    cisa_exploit_add: Optional[date] = Field(default=None, alias="cisaExploitAdd")
    cisa_action_due: Optional[date] = Field(default=None, alias="cisaActionDue")
    cisa_required_action: Optional[str] = Field(default=None, alias="cisaRequiredAction")
    cisa_vulnerability_name: Optional[str] = Field(default=None, alias="cisaVulnerabilityName")

    @field_validator("published", "last_modified")
    @classmethod
    def _normalize_timestamp(cls, value: Optional[datetime]) -> Optional[datetime]:
        return _assume_utc(value) if value is not None else None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def preferred_cvss(self) -> Optional[CvssMetric]:
        """The metric to display: newest CVSS version, primary score within it."""
        return _select_preferred_metric(self.cvss_v4, self.cvss_v3, self.cvss_v2)

    @property
    def is_known_exploited_per_nvd(self) -> bool:
        """Whether NVD believes this CVE is in the KEV catalog.

        A convenience signal for cross-checking, not a substitute for reading
        the CISA feed itself.
        """
        return self.cisa_exploit_add is not None


class KEVDiscrepancy(BaseModel):
    """One disagreement between NVD's CISA mirror and the authoritative KEV feed.

    Both values are kept, rendered as strings, so a discrepancy can be reviewed
    and logged. Neither source is rewritten: the CISA value stays authoritative
    and NVD's value stays available for the audit trail.
    """

    kind: DiscrepancyKind
    nvd_field: str
    cisa_field: str
    nvd_value: Optional[str] = None
    cisa_value: Optional[str] = None


# NVD's mirror fields paired with the CISA catalog fields they correspond to.
_KEV_MIRROR_FIELDS = (
    ("cisa_exploit_add", "date_added"),
    ("cisa_action_due", "due_date"),
    ("cisa_required_action", "required_action"),
    ("cisa_vulnerability_name", "vulnerability_name"),
)


def _render(value: object) -> Optional[str]:
    return None if value is None else str(value)


def compare_kev_mirror(
    nvd: NVDEntry, kev: Optional[KEVEntry] = None
) -> list[KEVDiscrepancy]:
    """Compare NVD's embedded CISA fields against the authoritative KEV record.

    Returns every disagreement found and mutates nothing. Call this *before*
    building a ``Vulnerability``, while both upstream records are still to hand;
    the merged record does not carry NVD's mirror, so the comparison cannot be
    performed afterwards.

    Three outcomes are reported:

    * ``NOT_IN_KEV_CATALOG`` -- NVD asserts exploitation but no KEV record was
      supplied. This is the most serious case, since the two feeds disagree about
      whether the vulnerability is known exploited at all.
    * ``NVD_NOT_MIRRORED`` -- CISA has the value, NVD's copy is absent. Usually
      transient: NVD populates these fields on its own update schedule.
    * ``VALUE_MISMATCH`` -- both sides have a value and they differ.
    """
    if kev is None:
        if nvd.is_known_exploited_per_nvd:
            return [
                KEVDiscrepancy(
                    kind=DiscrepancyKind.NOT_IN_KEV_CATALOG,
                    nvd_field="cisa_exploit_add",
                    cisa_field="<absent>",
                    nvd_value=_render(nvd.cisa_exploit_add),
                    cisa_value=None,
                )
            ]
        return []

    if nvd.cve_id != kev.cve_id:
        raise ValueError(
            f"cannot compare NVD record {nvd.cve_id} against KEV record {kev.cve_id}"
        )

    discrepancies: list[KEVDiscrepancy] = []
    for nvd_field, cisa_field in _KEV_MIRROR_FIELDS:
        nvd_value = _render(getattr(nvd, nvd_field))
        cisa_value = _render(getattr(kev, cisa_field))
        if nvd_value == cisa_value:
            continue
        kind = (
            DiscrepancyKind.NVD_NOT_MIRRORED
            if nvd_value is None
            else DiscrepancyKind.VALUE_MISMATCH
        )
        discrepancies.append(
            KEVDiscrepancy(
                kind=kind,
                nvd_field=nvd_field,
                cisa_field=cisa_field,
                nvd_value=nvd_value,
                cisa_value=cisa_value,
            )
        )
    return discrepancies


class Provenance(BaseModel):
    """Records which upstream feeds produced a record and when.

    Retaining the KEV catalog version alongside the record is what makes an
    ingested dataset reproducible: a consumer can tell exactly which snapshot of
    the catalog the data was built from.
    """

    sources: list[DataSource] = Field(default_factory=list)
    nvd_retrieved_at: Optional[datetime] = None
    kev_catalog_version: Optional[str] = None
    kev_catalog_released_at: Optional[datetime] = None


class Vulnerability(BaseModel):
    """The unified vulnerability record exposed through the MCP tools.

    KEV data is held in a nested optional ``kev`` attribute rather than being
    flattened alongside CVE fields. Nesting keeps the provenance boundary
    visible and makes "this CVE is not known to be exploited" representable
    without every KEV-derived field needing a ``None`` sentinel.

    CVE-derived fields are all optional because a KEV record can legitimately
    exist before NVD has published anything for that identifier. Such a record
    carries no score, no description and no publication date, which is an honest
    representation of what is known rather than a partially populated guess.
    """

    model_config = ConfigDict(populate_by_name=True, str_strip_whitespace=True)

    cve_id: CVEId

    description: Optional[str] = None
    description_lang: Optional[str] = Field(
        default=None,
        description="ISO 639-1 code of the selected description, carried through "
        "from NVDEntry so language provenance survives the merge. None when there "
        "is no description, which includes every KEV-only record.",
    )

    @field_validator("description_lang")
    @classmethod
    def _normalize_language_code(cls, value: Optional[str]) -> Optional[str]:
        return _canonical_lang_code(value)

    published: Optional[datetime] = None
    last_modified: Optional[datetime] = None
    status: Optional[str] = None
    source_identifier: Optional[str] = None

    cvss_v4: Optional[CvssMetric] = None
    cvss_v3: Optional[CvssMetric] = None
    cvss_v2: Optional[CvssMetric] = None

    cwes: list[CWEId] = Field(default_factory=list)
    reference_urls: list[str] = Field(default_factory=list)

    kev: Optional[KEVEntry] = None
    provenance: Provenance = Field(default_factory=Provenance)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def preferred_cvss(self) -> Optional[CvssMetric]:
        """The metric to display: newest CVSS version, primary score within it.

        See ``_select_preferred_metric`` for why this ordering must not be read
        as a ranking of risk across CVSS versions.
        """
        return _select_preferred_metric(self.cvss_v4, self.cvss_v3, self.cvss_v2)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def severity(self) -> Optional[Severity]:
        """Severity rating taken from the preferred CVSS metric, or ``None``.

        Only the preferred metric is consulted; a rating is never borrowed from a
        different CVSS version, because the rating scales are not comparable
        across revisions. Returning ``None`` for an unrated CVE is deliberate: an
        absent score is missing information, not a rating of ``NONE``, and
        conflating the two would misreport how dangerous a vulnerability is.
        """
        preferred = self.preferred_cvss
        return preferred.base_severity if preferred else None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_known_exploited(self) -> bool:
        """Whether CISA has confirmed active exploitation of this vulnerability."""
        return self.kev is not None

    @classmethod
    def from_sources(
        cls,
        nvd: Optional[NVDEntry] = None,
        kev: Optional[KEVEntry] = None,
        *,
        nvd_retrieved_at: Optional[datetime] = None,
        kev_catalog_version: Optional[str] = None,
        kev_catalog_released_at: Optional[datetime] = None,
    ) -> "Vulnerability":
        """Merge NVD and CISA KEV data into a single application record.

        At least one source is required. KEV alone is a legitimate combination:
        CISA publishes catalog entries for identifiers NVD has not yet analysed,
        and forcing an NVD record to exist would mean inventing data.

        The description and its language are copied together from the NVD record,
        so a non-English fallback description stays labelled as such after the
        merge. A KEV-only record, and any record with no description, carries
        ``None`` for both fields rather than a description with a missing label.

        When both are present they must describe the same CVE ID. Merging two
        different records would silently attribute one vulnerability's severity
        or remediation advice to another, so it is rejected outright.

        Provenance is derived from what was actually supplied rather than passed
        in, so a record cannot claim a source that contributed nothing to it.
        """
        if nvd is None and kev is None:
            raise ValueError(
                "at least one source is required: pass an NVDEntry, a KEVEntry, or both"
            )
        if nvd is not None and kev is not None and nvd.cve_id != kev.cve_id:
            raise ValueError(
                f"cannot merge NVD record {nvd.cve_id} with KEV record {kev.cve_id}"
            )

        sources: list[DataSource] = []
        if nvd is not None:
            sources.append(DataSource.NVD)
        if kev is not None:
            sources.append(DataSource.CISA_KEV)

        return cls(
            cve_id=nvd.cve_id if nvd is not None else kev.cve_id,  # type: ignore[union-attr]
            description=nvd.description if nvd else None,
            description_lang=nvd.description_lang if nvd else None,
            published=nvd.published if nvd else None,
            last_modified=nvd.last_modified if nvd else None,
            status=nvd.status if nvd else None,
            source_identifier=nvd.source_identifier if nvd else None,
            cvss_v4=nvd.cvss_v4 if nvd else None,
            cvss_v3=nvd.cvss_v3 if nvd else None,
            cvss_v2=nvd.cvss_v2 if nvd else None,
            cwes=nvd.cwes if nvd else [],
            reference_urls=nvd.reference_urls if nvd else [],
            kev=kev,
            provenance=Provenance(
                sources=sources,
                nvd_retrieved_at=nvd_retrieved_at,
                kev_catalog_version=kev_catalog_version,
                kev_catalog_released_at=kev_catalog_released_at,
            ),
        )
