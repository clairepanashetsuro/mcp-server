"""Unit tests for the domain models.

Fixtures are structurally faithful to the real upstream payloads -- field names,
value formats and optionality were taken from the live CISA KEV feed and live
NVD CVE 2.0 responses -- but the CVE IDs, descriptions and scores are synthetic.
That keeps the tests deterministic while making no factual claims about real
vulnerabilities.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from secureintel.models import (
    CvssMetric,
    DataSource,
    ForensicTriage,
    KEVEntry,
    NVDEntry,
    Provenance,
    RansomwareCampaignUse,
    Severity,
    Vulnerability,
)

# Minimal field set required by the official CISA KEV schema. Every test that
# needs a valid KEV record starts from this and overrides what it is testing.
KEV_MINIMAL = {
    "cveID": "CVE-2015-5477",
    "vendorProject": "ISC",
    "product": "BIND",
    "vulnerabilityName": "ISC BIND Data Processing Errors Vulnerability",
    "dateAdded": "2026-10-08",
    "shortDescription": "An example description used only for testing.",
    "requiredAction": "Apply vendor mitigations.",
    "dueDate": "2026-10-11",
}


def kev_payload(**overrides: object) -> dict[str, object]:
    """A valid KEV record with optional fields applied on top."""
    return {**KEV_MINIMAL, **overrides}


# Aligned with a real NVD 2.0 response shape: 'id' not 'cveID', naive
# timestamps, and a nested metrics object flattened by the ingestion layer.
NVD_MINIMAL = {
    "id": "CVE-2021-44228",
    "published": "2021-12-10T10:15:09.143",
    "lastModified": "2026-08-11T19:33:44.513",
    "vulnStatus": "Analyzed",
    "sourceIdentifier": "security@example.invalid",
}


def nvd_payload(**overrides: object) -> dict[str, object]:
    return {**NVD_MINIMAL, **overrides}


CVSS_V3_CRITICAL = {
    "version": "3.1",
    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "baseScore": 10.0,
    "baseSeverity": "CRITICAL",
    "source": "nvd@nist.gov",
    "type": "Primary",
}


class TestCveIdValidation:
    """The CVE ID pattern mirrors the official CISA schema."""

    @pytest.mark.parametrize(
        "cve_id",
        [
            "CVE-2021-44228",
            "CVE-2017-1000353",  # sequence exceeds four digits in real catalogs
            "CVE-1999-0001",
        ],
    )
    def test_accepts_valid_ids(self, cve_id: str) -> None:
        entry = KEVEntry(**kev_payload(cveID=cve_id))

        assert entry.cve_id == cve_id

    def test_normalizes_case_and_whitespace(self) -> None:
        """MCP tool arguments arrive as free text, so forgiving input is correct."""
        entry = KEVEntry(**kev_payload(cveID="  cve-2021-44228  "))

        assert entry.cve_id == "CVE-2021-44228"

    @pytest.mark.parametrize(
        "cve_id",
        [
            "CVE-2021-442",  # sequence too short
            "CVE-21-44228",  # year too short
            "2021-44228",  # no prefix
            "CVE-2021-44228-extra",  # trailing junk
            "NOT-A-CVE",
            "",
        ],
    )
    def test_rejects_malformed_ids(self, cve_id: str) -> None:
        with pytest.raises(ValidationError, match="not a valid CVE ID"):
            KEVEntry(**kev_payload(cveID=cve_id))

    def test_rejects_unicode_digits(self) -> None:
        """`\\d` would accept Arabic-Indic digits; the pattern must not.

        Arabic-Indic digits are the literal characters U+0660..U+0669, which
        Python's ``\\d`` matches but ``[0-9]`` does not.
        """
        arabic_indic = "CVE-2021-٤٤٢٢٨"

        with pytest.raises(ValidationError, match="not a valid CVE ID"):
            KEVEntry(**kev_payload(cveID=arabic_indic))


class TestKEVEntry:
    """Valid construction, required fields, and upstream data quirks."""

    def test_constructs_from_upstream_field_names(self) -> None:
        entry = KEVEntry(**kev_payload())

        assert entry.cve_id == "CVE-2015-5477"
        assert entry.vendor_project == "ISC"
        assert entry.date_added == date(2026, 10, 8)
        assert entry.due_date == date(2026, 10, 11)

    def test_strips_surrounding_whitespace(self) -> None:
        """27 of 1739 live catalog records carry a leading space in this field."""
        entry = KEVEntry(**kev_payload(vulnerabilityName=" ISC BIND Data Processing Errors"))

        assert entry.vulnerability_name == "ISC BIND Data Processing Errors"

    @pytest.mark.parametrize(
        "missing_field",
        [
            "cveID",
            "vendorProject",
            "product",
            "vulnerabilityName",
            "dateAdded",
            "shortDescription",
            "requiredAction",
            "dueDate",
        ],
    )
    def test_requires_schema_mandatory_fields(self, missing_field: str) -> None:
        payload = kev_payload()
        del payload[missing_field]

        with pytest.raises(ValidationError) as excinfo:
            KEVEntry(**payload)  # type: ignore[arg-type]

        assert missing_field in str(excinfo.value)

    def test_accepts_alias_and_field_name(self) -> None:
        """populate_by_name lets callers use either spelling."""
        by_alias = KEVEntry(**KEV_MINIMAL)
        by_name = KEVEntry(**{k: v for k, v in KEV_MINIMAL.items()})

        assert by_alias.cve_id == by_name.cve_id

    def test_serializes_back_to_upstream_names(self) -> None:
        dumped = KEVEntry(**KEV_MINIMAL).model_dump(by_alias=True)

        assert dumped["cveID"] == "CVE-2015-5477"
        assert dumped["dateAdded"] == date(2026, 10, 8)

    def test_parses_optional_enum_fields(self) -> None:
        entry = KEVEntry(
            **kev_payload(
                knownRansomwareCampaignUse="Known",
                forensicTriage="Yes",
            )
        )

        assert entry.known_ransomware_campaign_use is RansomwareCampaignUse.KNOWN
        assert entry.forensic_triage is ForensicTriage.REQUIRED

    def test_optional_fields_default_to_none(self) -> None:
        entry = KEVEntry(**KEV_MINIMAL)

        assert entry.known_ransomware_campaign_use is None
        assert entry.forensic_triage is None
        assert entry.notes is None

    def test_rejects_unexpected_enum_value(self) -> None:
        with pytest.raises(ValidationError):
            KEVEntry(**kev_payload(knownRansomwareCampaignUse="Probably"))

    def test_cwes_default_to_empty_list(self) -> None:
        """Roughly 10% of live catalog records omit cwes entirely."""
        entry = KEVEntry(**KEV_MINIMAL)

        assert entry.cwes == []

    def test_cwes_lists_are_not_shared_between_instances(self) -> None:
        """default_factory must not hand out one shared mutable list."""
        first = KEVEntry(**KEV_MINIMAL)
        second = KEVEntry(**KEV_MINIMAL)

        first.cwes.append("CWE-400")

        assert second.cwes == []

    def test_rejects_malformed_date(self) -> None:
        with pytest.raises(ValidationError):
            KEVEntry(**kev_payload(dateAdded="08/10/2026"))

    def test_remediation_overdue_reflects_due_date(self) -> None:
        past = KEVEntry(**kev_payload(dueDate="2001-01-01"))
        future = KEVEntry(**kev_payload(dueDate="2999-01-01"))

        assert past.remediation_overdue is True
        assert future.remediation_overdue is False


class TestNVDEntry:
    """Timestamp normalization and the deliberately partial upstream schema."""

    def test_constructs_from_upstream_field_names(self) -> None:
        entry = NVDEntry(**nvd_payload())

        assert entry.cve_id == "CVE-2021-44228"
        assert entry.status == "Analyzed"

    def test_assumes_utc_for_naive_timestamps(self) -> None:
        """NVD sends no offset designator but documents the value as UTC."""
        entry = NVDEntry(**nvd_payload())

        assert entry.published == datetime(2021, 12, 10, 10, 15, 9, 143000, tzinfo=timezone.utc)
        assert entry.published.tzinfo is not None

    def test_preserves_existing_offset(self) -> None:
        """An offset that is already present must not be overwritten with UTC."""
        entry = NVDEntry(**nvd_payload(published="2021-12-10T10:15:09+02:00"))

        assert entry.published.utcoffset() == timedelta(hours=2)
        assert entry.published == datetime(2021, 12, 10, 8, 15, 9, tzinfo=timezone.utc)

    def test_absent_timestamps_stay_none(self) -> None:
        entry = NVDEntry(id="CVE-2021-44228")

        assert entry.published is None
        assert entry.last_modified is None

    def test_cvss_metrics_default_to_none(self) -> None:
        """An unrated CVE is missing information, not an error."""
        entry = NVDEntry(**nvd_payload())

        assert entry.cvss_v3 is None
        assert entry.cvss_v2 is None

    def test_collection_fields_default_to_empty_lists(self) -> None:
        entry = NVDEntry(**nvd_payload())

        assert entry.cwes == []
        assert entry.reference_urls == []

    def test_accepts_nested_cvss_metric(self) -> None:
        entry = NVDEntry(**nvd_payload(cvss_v3=CVSS_V3_CRITICAL))

        assert entry.cvss_v3 is not None
        assert entry.cvss_v3.base_score == 10.0
        assert entry.cvss_v3.base_severity is Severity.CRITICAL
        assert entry.cvss_v3.metric_type == "Primary"

    def test_description_lang_defaults_to_none(self) -> None:
        entry = NVDEntry(**nvd_payload())

        assert entry.description is None
        assert entry.description_lang is None

    def test_description_lang_is_normalized(self) -> None:
        """ISO 639-1 codes are canonically lower-case."""
        entry = NVDEntry(**nvd_payload(description="Hola.", description_lang="  ES  "))

        assert entry.description_lang == "es"

    @pytest.mark.parametrize("blank", ["", "   "])
    def test_blank_language_code_becomes_none(self, blank: str) -> None:
        entry = NVDEntry(**nvd_payload(description="Hola.", description_lang=blank))

        assert entry.description_lang is None

    def test_description_lang_is_recorded_verbatim_in_serialization(self) -> None:
        entry = NVDEntry(**nvd_payload(description="Hello.", description_lang="en"))

        dumped = entry.model_dump()

        assert dumped["description"] == "Hello."
        assert dumped["description_lang"] == "en"

    def test_cvss_v2_may_omit_severity(self) -> None:
        """CVSS v2 defines no severity rating, so absence is expected."""
        metric = CvssMetric(
            version="2.0",
            vectorString="AV:N/AC:L/Au:N/C:P/C:P/C:P",
            baseScore=7.5,
        )

        assert metric.base_severity is None

    def test_reads_nvds_embedded_cisa_fields(self) -> None:
        entry = NVDEntry(
            **nvd_payload(cisaExploitAdd="2021-12-10", cisaActionDue="2021-12-24")
        )

        assert entry.cisa_exploit_add == date(2021, 12, 10)
        assert entry.cisa_action_due == date(2021, 12, 24)
        assert entry.is_known_exploited_per_nvd is True

    def test_absent_cisa_fields_mean_not_flagged(self) -> None:
        entry = NVDEntry(**nvd_payload())

        assert entry.cisa_exploit_add is None
        assert entry.is_known_exploited_per_nvd is False


class TestCvssScoreBounds:
    """CVSS base scores are defined on a closed 0.0-10.0 interval."""

    @pytest.mark.parametrize("score", [0.0, 0.1, 5.0, 9.8, 10.0])
    def test_accepts_scores_in_range(self, score: float) -> None:
        metric = CvssMetric(
            version="3.1", vectorString="CVSS:3.1/AV:N", baseScore=score, baseSeverity="MEDIUM"
        )

        assert metric.base_score == score

    @pytest.mark.parametrize("score", [-0.1, -1.0, 10.1, 11.0, 100.0])
    def test_rejects_scores_out_of_range(self, score: float) -> None:
        with pytest.raises(ValidationError):
            CvssMetric(version="3.1", vectorString="CVSS:3.1/AV:N", baseScore=score)

    def test_rejects_non_numeric_score(self) -> None:
        with pytest.raises(ValidationError):
            CvssMetric(version="3.1", vectorString="CVSS:3.1/AV:N", baseScore="critical")

    def test_requires_version_and_vector(self) -> None:
        with pytest.raises(ValidationError) as excinfo:
            CvssMetric(baseScore=5.0)

        errors = excinfo.value.errors()
        assert {error["loc"][0] for error in errors} >= {"version", "vectorString"}

    def test_rejects_unknown_severity_label(self) -> None:
        with pytest.raises(ValidationError):
            CvssMetric(
                version="3.1",
                vectorString="CVSS:3.1/AV:N",
                baseScore=5.0,
                baseSeverity="MODERATE",
            )


class TestPreferredCvssSelection:
    """Which metric is presented when a record holds several.

    Version precedence must be absolute. The live sample contained 23 records
    carrying a Secondary v3.1 score next to a Primary v2.0 score; ranking by
    Primary selected the v2 metric and discarded a real CRITICAL rating, since
    CVSS v2 defines no severity field at all.
    """

    @staticmethod
    def _metric(version: str, score: float, metric_type: str, severity: str | None = None):
        return CvssMetric(
            version=version,
            vectorString=f"CVSS:{version}/AV:N",
            baseScore=score,
            baseSeverity=severity,
            type=metric_type,
        )

    def test_v3_secondary_beats_v2_primary(self) -> None:
        v3 = self._metric("3.1", 9.8, "Secondary", "CRITICAL")
        v2 = self._metric("2.0", 7.5, "Primary")
        entry = NVDEntry(id="CVE-1999-0066", cvss_v3=v3, cvss_v2=v2)

        assert entry.preferred_cvss is v3

    def test_v3_secondary_beats_v2_primary_for_severity(self) -> None:
        """The regression that matters: the CRITICAL rating must survive."""
        entry = NVDEntry(
            id="CVE-1999-0066",
            cvss_v3=self._metric("3.1", 9.8, "Secondary", "CRITICAL"),
            cvss_v2=self._metric("2.0", 7.5, "Primary"),
        )

        assert Vulnerability.from_sources(entry).severity is Severity.CRITICAL

    def test_v4_outranks_v3(self) -> None:
        v4 = self._metric("4.0", 8.0, "Secondary", "HIGH")
        v3 = self._metric("3.1", 9.9, "Primary", "CRITICAL")
        entry = NVDEntry(id="CVE-2021-44228", cvss_v4=v4, cvss_v3=v3)

        assert entry.preferred_cvss is v4
        assert Vulnerability.from_sources(entry).severity is Severity.HIGH

    def test_v3_outranks_v2_even_when_v2_scores_higher(self) -> None:
        """Version order, not score order, drives selection."""
        v3 = self._metric("3.1", 4.0, "Secondary", "MEDIUM")
        v2 = self._metric("2.0", 10.0, "Primary")
        entry = NVDEntry(id="CVE-1999-0084", cvss_v3=v3, cvss_v2=v2)

        assert entry.preferred_cvss is v3

    def test_only_v2_available(self) -> None:
        v2 = self._metric("2.0", 7.5, "Primary")
        entry = NVDEntry(id="CVE-1999-0089", cvss_v2=v2)

        assert entry.preferred_cvss is v2
        # CVSS v2 defines no severity rating; none may be invented for it.
        assert Vulnerability.from_sources(entry).severity is None

    def test_no_metrics_at_all(self) -> None:
        entry = NVDEntry(id="CVE-1999-0095")

        assert entry.preferred_cvss is None
        assert Vulnerability.from_sources(entry).severity is None

    def test_is_primary_flag(self) -> None:
        assert self._metric("3.1", 5.0, "Primary").is_primary is True
        assert self._metric("3.1", 5.0, "Secondary").is_primary is False
        assert self._metric("3.1", 5.0, None).is_primary is False


class TestVulnerabilityDescriptionProvenance:
    """Language provenance must survive the merge from NVDEntry.

    Without this, a merged record could hold a Spanish description with nothing
    indicating it was not English.
    """

    def test_english_description_and_language_are_carried_through(self) -> None:
        entry = NVDEntry(
            **nvd_payload(description="An English summary.", description_lang="en")
        )

        merged = Vulnerability.from_sources(entry)

        assert merged.description == "An English summary."
        assert merged.description_lang == "en"

    def test_language_is_not_inferred_from_the_description_text(self) -> None:
        """A description supplied without a label stays unlabelled.

        Guessing English here would mislabel a fallback description, which is the
        failure this field exists to prevent.
        """
        entry = NVDEntry(**nvd_payload(description="Una descripcion en espanol."))

        merged = Vulnerability.from_sources(entry)

        assert entry.description_lang is None
        assert merged.description_lang is None

    def test_non_english_description_keeps_its_own_language(self) -> None:
        """The label must describe the text that was actually kept."""
        entry = NVDEntry(
            **nvd_payload(description="Una descripcion en espanol.", description_lang="es")
        )

        merged = Vulnerability.from_sources(entry)

        assert merged.description == "Una descripcion en espanol."
        assert merged.description_lang == "es"
        assert merged.description_lang != "en"

    def test_language_is_normalized_on_both_models(self) -> None:
        """The merged record cannot disagree with the NVD record it came from."""
        entry = NVDEntry(**nvd_payload(description="Hola.", description_lang="  ES  "))

        assert entry.description_lang == "es"
        assert Vulnerability.from_sources(entry).description_lang == "es"

    def test_blank_language_normalizes_to_none(self) -> None:
        entry = NVDEntry(**nvd_payload(description="Hola.", description_lang="   "))

        merged = Vulnerability.from_sources(entry)

        assert entry.description_lang is None
        assert merged.description_lang is None

    def test_nvd_record_without_description_yields_both_none(self) -> None:
        entry = NVDEntry(**nvd_payload())

        merged = Vulnerability.from_sources(entry)

        assert merged.description is None
        assert merged.description_lang is None

    def test_kev_only_record_has_no_description_or_language(self) -> None:
        """A KEV-only record has no NVD data, so neither field may be invented."""
        kev = KEVEntry(**kev_payload())

        merged = Vulnerability.from_sources(kev=kev)

        assert merged.description is None
        assert merged.description_lang is None

    def test_kev_enriched_record_keeps_the_nvd_language(self) -> None:
        entry = NVDEntry(**nvd_payload(description="Texto en espanol.", description_lang="es"))
        kev = KEVEntry(**kev_payload(cveID=entry.cve_id))

        merged = Vulnerability.from_sources(entry, kev)

        assert merged.description_lang == "es"
        assert merged.is_known_exploited is True

    def test_defaults_to_none_without_any_input(self) -> None:
        vulnerability = Vulnerability(cve_id="CVE-2021-44228")

        assert vulnerability.description is None
        assert vulnerability.description_lang is None

    def test_language_survives_serialization(self) -> None:
        entry = NVDEntry(**nvd_payload(description="Hello.", description_lang="en"))

        dumped = Vulnerability.from_sources(entry).model_dump()

        assert dumped["description"] == "Hello."
        assert dumped["description_lang"] == "en"


class TestVulnerability:
    """The unified record, with and without KEV enrichment."""

    def test_without_kev_enrichment(self) -> None:
        """Most CVEs are not in the KEV catalog, and that is a normal state."""
        entry = NVDEntry(**nvd_payload(cvss_v3=CVSS_V3_CRITICAL))

        vulnerability = Vulnerability.from_sources(entry)

        assert vulnerability.is_known_exploited is False
        assert vulnerability.kev is None
        assert vulnerability.severity is Severity.CRITICAL
        assert vulnerability.provenance.sources == [DataSource.NVD]

    def test_with_kev_enrichment(self) -> None:
        entry = NVDEntry(**nvd_payload(cvss_v3=CVSS_V3_CRITICAL))
        kev = KEVEntry(**kev_payload(cveID=entry.cve_id))

        vulnerability = Vulnerability.from_sources(
            entry,
            kev,
            nvd_retrieved_at=datetime(2026, 10, 11, tzinfo=timezone.utc),
            kev_catalog_version="2026.10.08",
            kev_catalog_released_at=datetime(2026, 10, 8, 20, 9, 18, tzinfo=timezone.utc),
        )

        assert vulnerability.is_known_exploited is True
        assert vulnerability.kev is not None
        assert vulnerability.kev.vendor_project == "ISC"
        assert DataSource.CISA_KEV in vulnerability.provenance.sources
        assert vulnerability.provenance.kev_catalog_version == "2026.10.08"

    def test_severity_is_none_when_unrated(self) -> None:
        """No CVSS data must yield None, never Severity.NONE.

        NONE is a real rating meaning 'no impact'; conflating it with 'unknown'
        would understate risk in search results.
        """
        vulnerability = Vulnerability.from_sources(NVDEntry(**nvd_payload()))

        assert vulnerability.severity is None
        assert vulnerability.severity is not Severity.NONE

    def test_severity_ignores_cvss_v2(self) -> None:
        """CVSS v2 has no severity rating, so it must not be consulted."""
        entry = NVDEntry(**nvd_payload(cvss_v2={"version": "2.0", "vectorString": "AV:N", "baseScore": 7.5}))

        assert Vulnerability.from_sources(entry).severity is None

    def test_kev_date_added_stays_distinct_from_nvd_publication(self) -> None:
        """The two fields come from different sources and mean different things."""
        entry = NVDEntry(**nvd_payload())
        kev = KEVEntry(**kev_payload(cveID=entry.cve_id))

        vulnerability = Vulnerability.from_sources(entry, kev)

        assert isinstance(vulnerability.kev.date_added, date)
        assert not isinstance(vulnerability.kev.date_added, datetime)
        assert isinstance(vulnerability.published, datetime)
        assert vulnerability.kev.date_added != vulnerability.published.date()
        assert vulnerability.published.tzinfo is not None

    def test_provenance_defaults_to_empty(self) -> None:
        vulnerability = Vulnerability(cve_id="CVE-2021-44228")

        assert vulnerability.provenance.sources == []
        assert vulnerability.provenance.kev_catalog_version is None

    def test_rejects_mismatched_source_ids(self) -> None:
        """Merging two different CVEs would attribute one risk to another.

        This guard caught a test fixture that had been silently merging
        CVE-2021-44228 with CVE-2015-5477.
        """
        nvd = NVDEntry(**nvd_payload())
        kev = KEVEntry(**kev_payload())

        assert nvd.cve_id != kev.cve_id
        with pytest.raises(ValueError, match="cannot merge"):
            Vulnerability.from_sources(nvd, kev)

    def test_rejects_merge_with_no_source(self) -> None:
        with pytest.raises(ValueError, match="at least one source is required"):
            Vulnerability.from_sources()

    def test_serializes_computed_fields(self) -> None:
        """Computed properties must survive serialization for MCP responses."""
        vulnerability = Vulnerability(cve_id="CVE-2021-44228", cvss_v3=CvssMetric(**CVSS_V3_CRITICAL))

        dumped = vulnerability.model_dump()

        assert dumped["severity"] == Severity.CRITICAL
        assert dumped["is_known_exploited"] is False

    def test_rejects_malformed_id(self) -> None:
        with pytest.raises(ValidationError, match="not a valid CVE ID"):
            Vulnerability(cve_id="CVE-999")

    def test_collections_default_to_empty(self) -> None:
        vulnerability = Vulnerability(cve_id="CVE-2021-44228")

        assert vulnerability.cwes == []
        assert vulnerability.reference_urls == []
