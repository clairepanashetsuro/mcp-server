"""Deterministic tests for cross-source reconciliation.

Nothing here touches the network. Fixtures are small and synthetic, chosen to
exercise each way the two sources can legitimately disagree. Live-data coverage
lives in ``test_live_schema.py`` and skips when ``data/raw/`` is empty.
"""

from __future__ import annotations

import pytest

from secureintel.data.reconcile import (
    _select_description,
    merge_all,
    project_nvd_record,
    reconcile,
)
from secureintel.models import DiscrepancyKind, KEVCatalog, Severity


def kev_record(cve_id: str, **overrides: object) -> dict:
    record = {
        "cveID": cve_id,
        "vendorProject": "Example Vendor",
        "product": "Example Product",
        "vulnerabilityName": "Example Vulnerability",
        "dateAdded": "2024-01-15",
        "shortDescription": "An example description used only in tests.",
        "requiredAction": "Apply the vendor fix.",
        "dueDate": "2024-02-15",
        "knownRansomwareCampaignUse": "Unknown",
        "forensicTriage": "No",
        "cwes": ["CWE-79"],
    }
    record.update(overrides)
    return record


def catalog(*records: dict) -> KEVCatalog:
    entries = list(records)
    return KEVCatalog.model_validate(
        {
            "catalogVersion": "2026.10.08",
            "dateReleased": "2026-10-08T20:09:18.9833Z",
            "count": len(entries),
            "vulnerabilities": entries,
        }
    )


def nvd_record(cve_id: str, **overrides: object) -> dict:
    record: dict = {
        "id": cve_id,
        "published": "2021-12-10T10:15:09.143",
        "lastModified": "2026-08-11T19:33:44.513",
        "vulnStatus": "Analyzed",
        "sourceIdentifier": "security@example.invalid",
        "descriptions": [
            {"lang": "en", "value": "An English description."},
            {"lang": "es", "value": "Una descripcion en espanol."},
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "baseScore": 7.5,
                        "baseSeverity": "HIGH",
                    },
                }
            ]
        },
        "weaknesses": [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "description": [{"lang": "en", "value": "CWE-79"}],
            }
        ],
        "references": [{"url": "https://example.invalid/advisory"}],
    }
    record.update(overrides)
    return record


class TestDescriptionLanguageProvenance:
    """The language recorded must always belong to the text that was selected."""

    def test_english_first(self) -> None:
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                descriptions=[
                    {"lang": "en", "value": "English text."},
                    {"lang": "es", "value": "Texto en espanol."},
                ],
            )
        )

        assert entry.description == "English text."
        assert entry.description_lang == "en"

    def test_english_after_other_languages(self) -> None:
        """Language, not array position, decides which text is kept."""
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                descriptions=[
                    {"lang": "es", "value": "Texto en espanol."},
                    {"lang": "fr", "value": "Texte en francais."},
                    {"lang": "en", "value": "English text."},
                ],
            )
        )

        assert entry.description == "English text."
        assert entry.description_lang == "en"

    def test_non_english_fallback_records_its_language(self) -> None:
        """The fallback is labelled honestly rather than passed off as English."""
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                descriptions=[
                    {"lang": "es", "value": "Solo descripcion en espanol."},
                    {"lang": "fr", "value": "Une description en francais."},
                ],
            )
        )

        assert entry.description == "Solo descripcion en espanol."
        assert entry.description_lang == "es"
        assert entry.description_lang != "en"

    @pytest.mark.parametrize(
        "descriptions",
        [None, [], [{"lang": "en"}], [{"lang": "en", "value": ""}]],
        ids=["absent", "empty-array", "no-value-key", "empty-value"],
    )
    def test_missing_descriptions_leave_both_fields_none(self, descriptions: object) -> None:
        raw = nvd_record("CVE-2021-44228")
        if descriptions is None:
            raw.pop("descriptions", None)
        else:
            raw["descriptions"] = descriptions

        entry = project_nvd_record(raw)

        assert entry.description is None
        assert entry.description_lang is None

    def test_text_without_a_language_code_yields_unknown_language(self) -> None:
        """An unlabelled entry is reported as unknown rather than guessed."""
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228", descriptions=[{"value": "Unlabelled text."}]
            )
        )

        assert entry.description == "Unlabelled text."
        assert entry.description_lang is None

    def test_language_is_normalized_to_lower_case(self) -> None:
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228", descriptions=[{"lang": " EN ", "value": "English."}]
            )
        )

        assert entry.description_lang == "en"

    def test_select_description_returns_text_and_language_together(self) -> None:
        selected = _select_description([{"lang": "es", "value": "Hola."}])

        assert selected is not None
        assert (selected.text, selected.lang) == ("Hola.", "es")

    def test_select_description_returns_none_when_absent(self) -> None:
        assert _select_description(None) is None
        assert _select_description([]) is None


class TestProjection:
    def test_extracts_english_description(self) -> None:
        """Regression: the code was 'english', but the API emits the ISO code 'en'.

        Every description was silently projected as None. The live-data tests
        could not catch it because none of them asserted on description content.
        """
        entry = project_nvd_record(nvd_record("CVE-2021-44228"))

        assert entry.description == "An English description."
        assert entry.description_lang == "en"

    def test_english_is_preferred_over_other_languages(self) -> None:
        """A non-English description must not be chosen when English exists."""
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                descriptions=[
                    {"lang": "es", "value": "Una descripcion en espanol."},
                    {"lang": "en", "value": "The English text."},
                    {"lang": "fr", "value": "Une description en francais."},
                ],
            )
        )

        assert entry.description == "The English text."
        assert entry.description_lang == "en"

    def test_english_wins_regardless_of_position(self) -> None:
        """Selection is by language, not by array order."""
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                descriptions=[
                    {"lang": "en", "value": "First but English."},
                    {"lang": "es", "value": "Second but Spanish."},
                ],
            )
        )

        assert entry.description == "First but English."
        assert entry.description_lang == "en"

    def test_falls_back_to_first_when_no_english_exists(self) -> None:
        """Documented policy: keep the first description rather than lose it."""
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                descriptions=[
                    {"lang": "es", "value": "Solo descripcion en espanol."},
                    {"lang": "fr", "value": "Une description en francais."},
                ],
            )
        )

        assert entry.description == "Solo descripcion en espanol."
        assert entry.description_lang == "es"

    def test_fallback_skips_entries_without_text(self) -> None:
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                descriptions=[
                    {"lang": "es"},
                    {"lang": "fr", "value": "Une description en francais."},
                ],
            )
        )

        assert entry.description == "Une description en francais."
        assert entry.description_lang == "fr"

    def test_preserves_naive_timestamps_as_utc(self) -> None:
        entry = project_nvd_record(nvd_record("CVE-2021-44228"))

        assert entry.published.tzinfo is not None

    def test_skips_ssvc_block(self) -> None:
        """ssvcV203 is not a CVSS measurement and carries no cvssData."""
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                metrics={
                    "ssvcV203": [{"version": "2.0.3", "timestamp": "2024-01-01"}]
                },
            )
        )

        assert entry.cvss_v3 is None
        assert entry.cvss_v2 is None
        assert entry.cvss_v4 is None
        assert entry.preferred_cvss is None

    def test_prefers_v3_1_over_v3_0(self) -> None:
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                metrics={
                    "cvssMetricV30": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "version": "3.0",
                                "vectorString": "CVSS:3.0/AV:N",
                                "baseScore": 5.0,
                                "baseSeverity": "MEDIUM",
                            },
                        }
                    ],
                    "cvssMetricV31": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N",
                                "baseScore": 9.1,
                                "baseSeverity": "CRITICAL",
                            },
                        }
                    ],
                },
            )
        )

        assert entry.cvss_v3 is not None
        assert entry.cvss_v3.version == "3.1"
        assert entry.cvss_v3.base_severity is Severity.CRITICAL

    def test_prefers_primary_within_a_version(self) -> None:
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                metrics={
                    "cvssMetricV31": [
                        {
                            "type": "Secondary",
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:L",
                                "baseScore": 4.0,
                                "baseSeverity": "MEDIUM",
                            },
                        },
                        {
                            "type": "Primary",
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N",
                                "baseScore": 8.8,
                                "baseSeverity": "HIGH",
                            },
                        },
                    ]
                },
            )
        )

        assert entry.cvss_v3 is not None
        assert entry.cvss_v3.base_score == 8.8

    def test_maps_v4_slot(self) -> None:
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                metrics={
                    "cvssMetricV40": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "version": "4.0",
                                "vectorString": "CVSS:4.0/AV:N",
                                "baseScore": 6.9,
                                "baseSeverity": "MEDIUM",
                            },
                        }
                    ]
                },
            )
        )

        assert entry.cvss_v4 is not None
        assert entry.preferred_cvss is entry.cvss_v4

    def test_retains_cisa_mirror_fields(self) -> None:
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                cisaExploitAdd="2021-12-10",
                cisaActionDue="2021-12-24",
                cisaRequiredAction="Apply updates.",
                cisaVulnerabilityName="Example Vulnerability",
            )
        )

        assert entry.cisa_exploit_add is not None
        assert entry.cisa_required_action == "Apply updates."
        assert entry.is_known_exploited_per_nvd is True

    def test_retains_nvd_cwe_placeholders(self) -> None:
        entry = project_nvd_record(
            nvd_record(
                "CVE-2021-44228",
                weaknesses=[
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "description": [{"lang": "en", "value": "NVD-CWE-Other"}],
                    }
                ],
            )
        )

        assert entry.cwes == ["NVD-CWE-OTHER"]


class TestReconciliation:
    def test_counts_are_reported_per_direction(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"), kev_record("CVE-2021-0002"))
        records = [
            nvd_record(
                "CVE-2021-0001",
                cisaExploitAdd="2024-01-15",
                cisaActionDue="2024-02-15",
                cisaRequiredAction="Apply the vendor fix.",
                cisaVulnerabilityName="Example Vulnerability",
            ),
            nvd_record("CVE-2021-0003"),
        ]

        report = reconcile(cat, records)

        assert report.kev_entry_count == 2
        assert report.nvd_record_count == 2
        assert report.nvd_unique_id_count == 2
        assert report.matched_count == 1
        assert report.only_in_kev_count == 1
        assert report.only_in_kev_sample == ["CVE-2021-0002"]
        assert report.only_in_nvd_count == 1
        assert report.only_in_nvd_sample == ["CVE-2021-0003"]

    def test_perfect_agreement_yields_no_discrepancies(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"))
        records = [
            nvd_record(
                "CVE-2021-0001",
                cisaExploitAdd="2024-01-15",
                cisaActionDue="2024-02-15",
                cisaRequiredAction="Apply the vendor fix.",
                cisaVulnerabilityName="Example Vulnerability",
            )
        ]

        report = reconcile(cat, records)

        assert report.discrepancies == []
        assert report.discrepancy_counts == {}

    def test_detects_value_mismatch_between_sources(self) -> None:
        """Neither source is rewritten; the disagreement is reported instead."""
        cat = catalog(kev_record("CVE-2021-0001"))
        records = [
            nvd_record(
                "CVE-2021-0001",
                cisaExploitAdd="2023-06-01",
                cisaActionDue="2024-02-15",
                cisaRequiredAction="Apply the vendor fix.",
                cisaVulnerabilityName="Example Vulnerability",
            )
        ]

        report = reconcile(cat, records)

        kinds = {d.kind for d in report.discrepancies}
        assert DiscrepancyKind.VALUE_MISMATCH in kinds
        assert all(d.cve_id == "CVE-2021-0001" for d in report.discrepancies)
        mismatch = next(
            d for d in report.discrepancies if d.nvd_field == "cisa_exploit_add"
        )
        assert mismatch.nvd_value == "2023-06-01"
        assert mismatch.cisa_value == "2024-01-15"

    def test_detects_nvd_not_mirroring_a_field(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"))
        records = [nvd_record("CVE-2021-0001", cisaExploitAdd="2024-01-15")]

        report = reconcile(cat, records)

        assert DiscrepancyKind.NVD_NOT_MIRRORED.value in report.discrepancy_counts
        assert report.discrepancy_counts[DiscrepancyKind.NVD_NOT_MIRRORED.value] == 3

    def test_nvd_flagged_but_absent_from_catalog_is_flagged(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"))
        records = [nvd_record("CVE-2021-9999", cisaExploitAdd="2024-01-15")]

        report = reconcile(cat, records)

        assert report.only_in_nvd_count == 1
        assert (
            report.discrepancy_counts[DiscrepancyKind.NOT_IN_KEV_CATALOG.value] == 1
        )

    def test_duplicate_nvd_ids_are_recorded_not_merged(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"))
        records = [nvd_record("CVE-2021-0001"), nvd_record("CVE-2021-0001")]

        report = reconcile(cat, records)

        assert report.nvd_record_count == 2
        assert report.nvd_unique_id_count == 1
        assert report.nvd_duplicate_ids == ["CVE-2021-0001"]

    def test_matching_is_by_exact_id_only(self) -> None:
        """Case and whitespace are normalized; differing digits are not joined."""
        cat = catalog(kev_record("CVE-2021-0001"))
        records = [
            nvd_record("cve-2021-0001"),
            nvd_record("CVE-2021-0002"),
        ]

        report = reconcile(cat, records)

        assert report.matched_count == 1
        assert report.only_in_nvd_sample == ["CVE-2021-0002"]

    def test_empty_nvd_download_reports_all_as_only_in_kev(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"), kev_record("CVE-2021-0002"))

        report = reconcile(cat, [])

        assert report.matched_count == 0
        assert report.only_in_kev_count == 2
        assert report.nvd_record_count == 0

    def test_empty_catalog_reports_all_as_only_in_nvd(self) -> None:
        report = reconcile(catalog(), [nvd_record("CVE-2021-0001")])

        assert report.only_in_kev_count == 0
        assert report.only_in_nvd_count == 1

    def test_samples_are_capped(self) -> None:
        cat = catalog(*[kev_record(f"CVE-2021-{i:04d}") for i in range(10)])

        report = reconcile(cat, [], sample_limit=3)

        assert report.only_in_kev_count == 10
        assert len(report.only_in_kev_sample) == 3

    def test_summary_mentions_both_directions(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"))

        summary = reconcile(cat, [nvd_record("CVE-2021-0002")]).summary()

        assert "Only in KEV" in summary
        assert "Only in NVD" in summary
        assert "Matched exactly" in summary


class TestMerge:
    def test_merged_record_preserves_english_provenance(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"))
        records = [
            nvd_record(
                "CVE-2021-0001",
                descriptions=[{"lang": "en", "value": "English summary."}],
            )
        ]

        merged = merge_all(cat, {r["id"]: project_nvd_record(r) for r in records})

        assert merged[0].description == "English summary."
        assert merged[0].description_lang == "en"

    def test_merged_record_preserves_non_english_provenance(self) -> None:
        """A Spanish fallback stays labelled Spanish through the whole pipeline."""
        cat = catalog(kev_record("CVE-2021-0001"))
        records = [
            nvd_record(
                "CVE-2021-0001",
                descriptions=[{"lang": "es", "value": "Resumen en espanol."}],
            )
        ]

        merged = merge_all(cat, {r["id"]: project_nvd_record(r) for r in records})

        assert merged[0].description == "Resumen en espanol."
        assert merged[0].description_lang == "es"

    def test_merged_record_language_matches_upstream_array(self) -> None:
        """The stored label must identify the exact entry the text came from."""
        cat = catalog(kev_record("CVE-2021-0001"))
        descriptions = [
            {"lang": "en", "value": "English summary."},
            {"lang": "es", "value": "Resumen en espanol."},
        ]
        records = [nvd_record("CVE-2021-0001", descriptions=descriptions)]

        merged = merge_all(cat, {r["id"]: project_nvd_record(r) for r in records})

        expected = next(
            d["value"] for d in descriptions if d["lang"] == merged[0].description_lang
        )
        assert merged[0].description == expected

    def test_union_is_covered(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"), kev_record("CVE-2021-0002"))
        records = [nvd_record("CVE-2021-0002"), nvd_record("CVE-2021-0003")]

        merged = merge_all(cat, {r["id"]: project_nvd_record(r) for r in records})

        assert [v.cve_id for v in merged] == [
            "CVE-2021-0001",
            "CVE-2021-0002",
            "CVE-2021-0003",
        ]

    def test_kev_only_record_survives_the_merge(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"))

        merged = merge_all(cat, {})

        assert merged[0].is_known_exploited is True
        assert merged[0].severity is None

    def test_merged_record_carries_provenance(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"))

        merged = merge_all(cat, {})

        assert merged[0].provenance.kev_catalog_version == "2026.10.08"
