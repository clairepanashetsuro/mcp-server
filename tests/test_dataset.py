"""Tests for the normalized dataset: structure, determinism and safe writing.

All fixtures are synthetic and deterministic, so these tests never depend on
``data/raw/`` or on network access. The live build is exercised separately by
``test_live_schema.py``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from secureintel.data.dataset import (
    DATASET_SCHEMA_VERSION,
    Dataset,
    build_dataset,
    load_kev_catalog,
    load_nvd_kev_records,
    serialize_dataset,
    write_dataset,
)
from secureintel.models import KEVCatalog, Severity

REPO_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = REPO_ROOT / "data" / "raw"


def kev_record(cve_id: str, **overrides: object) -> dict:
    record = {
        "cveID": cve_id,
        "vendorProject": "Example Vendor",
        "product": "Example Product",
        "vulnerabilityName": "Example Vulnerability",
        "dateAdded": "2024-01-15",
        "shortDescription": "Synthetic description for tests.",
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


def nvd_record(cve_id: str, metrics: dict | None = None, **overrides: object) -> dict:
    record: dict = {
        "id": cve_id,
        "published": "2021-12-10T10:15:09.143",
        "lastModified": "2026-08-11T19:33:44.513",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Synthetic English description."}],
        "metrics": metrics if metrics is not None else {},
        "weaknesses": [
            {"type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]}
        ],
        "references": [{"url": "https://example.invalid/advisory"}],
    }
    record.update(overrides)
    return record


def v31(score: float = 9.8, severity: str = "CRITICAL", metric_type: str = "Primary") -> dict:
    return {
        "cvssMetricV31": [
            {
                "type": metric_type,
                "source": "nvd@nist.gov",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "baseScore": score,
                    "baseSeverity": severity,
                },
            }
        ]
    }


def v40(score: float = 6.9, severity: str = "MEDIUM", metric_type: str = "Secondary") -> dict:
    return {
        "cvssMetricV40": [
            {
                "type": metric_type,
                "source": "cna@vuldb.com",
                "cvssData": {
                    "version": "4.0",
                    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L",
                    "baseScore": score,
                    "baseSeverity": severity,
                },
            }
        ]
    }


def v20(score: float = 7.5) -> dict:
    return {
        "cvssMetricV2": [
            {
                "type": "Primary",
                "source": "nvd@nist.gov",
                "cvssData": {
                    "version": "2.0",
                    "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C",
                    "baseScore": score,
                },
            }
        ]
    }


class TestHeadlineCvssPolicy:
    """v4.0 > v3.1 > v3.0 > v2.0, decided by version and never by score."""

    def test_v4_wins_over_v31(self) -> None:
        dataset = build_dataset(catalog(), [nvd_record("CVE-2024-0001", {**v31(), **v40()})])

        record = dataset.records[0]
        assert record.preferred_cvss is not None
        assert record.preferred_cvss.version == "4.0"

    def test_v4_wins_even_when_it_scores_lower(self) -> None:
        """Version decides, not the number -- the scales are not comparable."""
        dataset = build_dataset(catalog(), [nvd_record("CVE-2024-0001", {**v31(9.9), **v40(4.0)})])

        record = dataset.records[0]
        assert record.preferred_cvss is not None
        assert record.preferred_cvss.version == "4.0"
        assert record.preferred_cvss.base_score == 4.0

    def test_v31_wins_over_v20_even_when_v20_is_primary(self) -> None:
        dataset = build_dataset(
            catalog(), [nvd_record("CVE-2021-0001", {**v31(metric_type="Secondary"), **v20()})]
        )

        record = dataset.records[0]
        assert record.preferred_cvss is not None
        assert record.preferred_cvss.version == "3.1"

    def test_v30_is_used_when_it_is_the_only_v3(self) -> None:
        metrics = {
            "cvssMetricV30": [
                {
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.0",
                        "vectorString": "CVSS:3.0/AV:N/AC:L/Au:N/C:C/I:C/A:C",
                        "baseScore": 7.0,
                        "baseSeverity": "HIGH",
                    },
                }
            ]
        }

        record = build_dataset(catalog(), [nvd_record("CVE-2014-0001", metrics)]).records[0]

        assert record.preferred_cvss is not None
        assert record.preferred_cvss.version == "3.0"

    def test_v31_preferred_when_both_v3_revisions_present(self) -> None:
        metrics = {
            **v31(),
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
        }

        record = build_dataset(catalog(), [nvd_record("CVE-2021-0002", metrics)]).records[0]

        assert record.preferred_cvss is not None
        assert record.preferred_cvss.version == "3.1"

    def test_every_metric_retains_its_provenance(self) -> None:
        """Each slot keeps version, source, metric type, score and severity."""
        dataset = build_dataset(
            catalog(), [nvd_record("CVE-2024-0003", {**v31(), **v20(), **v40()})]
        )

        record = dataset.records[0]
        assert record.cvss_v4 is not None
        assert record.cvss_v4.source == "cna@vuldb.com"
        assert record.cvss_v4.metric_type == "Secondary"
        assert record.cvss_v4.base_score == 6.9
        assert record.cvss_v4.base_severity is Severity.MEDIUM
        assert record.cvss_v3 is not None
        assert record.cvss_v3.metric_type == "Primary"
        assert record.cvss_v2 is not None
        assert record.cvss_v2.version == "2.0"

    def test_no_metrics_yields_no_headline(self) -> None:
        record = build_dataset(catalog(), [nvd_record("CVE-2021-0003")]).records[0]

        assert record.preferred_cvss is None
        assert record.severity is None


class TestDatasetContents:
    def test_records_are_sorted_by_cve_id(self) -> None:
        ids = ["CVE-2021-0003", "CVE-2019-0001", "CVE-2022-0002"]
        dataset = build_dataset(
            catalog(*[kev_record(i) for i in ids]),
            [nvd_record(i) for i in ids],
        )

        out = [r.cve_id for r in dataset.records]
        assert out == sorted(out)

    def test_union_of_both_sources_is_kept(self) -> None:
        dataset = build_dataset(
            catalog(kev_record("CVE-2021-0001"), kev_record("CVE-2021-0002")),
            [nvd_record("CVE-2021-0002"), nvd_record("CVE-2021-0003")],
        )

        assert [r.cve_id for r in dataset.records] == [
            "CVE-2021-0001",
            "CVE-2021-0002",
            "CVE-2021-0003",
        ]

    def test_kev_only_record_is_preserved_with_provenance(self) -> None:
        dataset = build_dataset(catalog(kev_record("CVE-2021-0001")), [])

        record = dataset.records[0]
        assert record.is_known_exploited is True
        assert record.kev is not None
        assert record.kev.vendor_project == "Example Vendor"
        assert record.provenance.kev_catalog_version == "2026.10.08"
        assert record.description is None
        assert record.description_lang is None
        assert record.severity is None

    def test_no_cross_cve_merge(self) -> None:
        """Records keyed by different IDs must not share a payload."""
        dataset = build_dataset(
            catalog(kev_record("CVE-2021-0001")),
            [nvd_record("CVE-2021-0001"), nvd_record("CVE-2021-0002")],
        )

        first, second = dataset.records
        assert first.cve_id == "CVE-2021-0001"
        assert first.kev is not None
        assert second.cve_id == "CVE-2021-0002"
        assert second.kev is None

    def test_duplicate_nvd_ids_are_reported_not_merged(self) -> None:
        dataset = build_dataset(
            catalog(kev_record("CVE-2021-0001")),
            [nvd_record("CVE-2021-0001"), nvd_record("CVE-2021-0001")],
        )

        assert dataset.record_count() == 1
        assert dataset.reconciliation.nvd_duplicate_ids == ["CVE-2021-0001"]

    def test_reconciliation_summary_is_embedded(self) -> None:
        dataset = build_dataset(
            catalog(kev_record("CVE-2021-0001")),
            [
                nvd_record(
                    "CVE-2021-0001",
                    v31(),
                    cisaExploitAdd="2024-01-15",
                    cisaActionDue="2024-02-15",
                    cisaRequiredAction="Apply the vendor fix.",
                    cisaVulnerabilityName="Example Vulnerability",
                )
            ],
        )

        summary = dataset.reconciliation
        assert summary.kev_entry_count == 1
        assert summary.matched_count == 1
        assert summary.only_in_kev_count == 0
        assert summary.discrepancy_counts == {}

    def test_missing_nvd_mirror_is_counted(self) -> None:
        """An NVD record with no CISA mirror is a finding, not a clean match."""
        dataset = build_dataset(
            catalog(kev_record("CVE-2021-0001")),
            [nvd_record("CVE-2021-0001", v31())],
        )

        assert dataset.reconciliation.matched_count == 1
        assert dataset.reconciliation.discrepancy_counts == {"nvd_not_mirrored": 4}

    def test_discrepancy_is_recorded_and_values_are_not_overwritten(self) -> None:
        """A conflicting NVD mirror must be reported, not silently resolved."""
        dataset = build_dataset(
            catalog(kev_record("CVE-2021-0001")),
            [
                nvd_record(
                    "CVE-2021-0001",
                    cisaExploitAdd="2020-01-01",
                    cisaActionDue="2024-02-15",
                    cisaRequiredAction="Apply the vendor fix.",
                    cisaVulnerabilityName="Example Vulnerability",
                )
            ],
        )

        assert dataset.reconciliation.discrepancy_counts == {"value_mismatch": 1}
        # The authoritative KEV value survives untouched.
        record = dataset.records[0]
        assert record.kev is not None
        assert record.kev.date_added.isoformat() == "2024-01-15"

    def test_ids_are_normalized_before_matching(self) -> None:
        dataset = build_dataset(
            catalog(kev_record("CVE-2021-0001")),
            [nvd_record("  cve-2021-0001  ")],
        )

        assert dataset.record_count() == 1
        assert dataset.records[0].cve_id == "CVE-2021-0001"
        assert dataset.reconciliation.matched_count == 1


class TestSerialization:
    def test_round_trip_through_the_models(self) -> None:
        dataset = build_dataset(
            catalog(kev_record("CVE-2021-0001")),
            [nvd_record("CVE-2021-0001", {**v31(), **v20()})],
        )

        restored = Dataset.model_validate(json.loads(serialize_dataset(dataset)))

        assert restored.schema_version == DATASET_SCHEMA_VERSION
        assert restored.record_count() == dataset.record_count()
        assert restored.records[0].cve_id == dataset.records[0].cve_id
        assert restored.records[0].severity is Severity.CRITICAL
        assert restored.records[0].kev is not None

    def test_documented_top_level_structure(self) -> None:
        payload = json.loads(
            serialize_dataset(build_dataset(catalog(kev_record("CVE-2021-0001")), []))
        )

        assert set(payload) == {"schema_version", "source", "reconciliation", "records"}
        assert payload["schema_version"] == DATASET_SCHEMA_VERSION
        assert set(payload["source"]) >= {"kev_catalog_version", "nvd_endpoint"}

    def test_volatile_fields_are_not_serialized(self) -> None:
        """remediation_overdue depends on date.today() and would break determinism."""
        payload = json.loads(
            serialize_dataset(build_dataset(catalog(kev_record("CVE-2021-0001")), []))
        )

        assert "remediation_overdue" not in payload["records"][0]["kev"]

    def test_no_wall_clock_timestamp_is_written(self) -> None:
        payload = json.loads(
            serialize_dataset(build_dataset(catalog(kev_record("CVE-2021-0001")), []))
        )

        assert payload["records"][0]["provenance"]["nvd_retrieved_at"] is None
        assert "generated_at" not in payload["source"]
        assert "built_at" not in payload

    def test_serialized_output_is_valid_utf8_json(self) -> None:
        text = serialize_dataset(
            build_dataset(catalog(kev_record("CVE-2021-0001")), [])
        )

        assert text.endswith("\n")
        json.loads(text)


class TestDeterminism:
    def test_repeated_builds_are_byte_identical(self) -> None:
        cat = catalog(kev_record("CVE-2021-0002"), kev_record("CVE-2021-0001"))
        records = [nvd_record("CVE-2021-0002", v31()), nvd_record("CVE-2021-0001", v40())]

        first = serialize_dataset(build_dataset(cat, records))
        second = serialize_dataset(build_dataset(cat, records))

        assert first == second

    def test_record_order_does_not_affect_output(self) -> None:
        cat = catalog(kev_record("CVE-2021-0001"), kev_record("CVE-2021-0002"))
        a = nvd_record("CVE-2021-0001", v31())
        b = nvd_record("CVE-2021-0002", v40())

        assert serialize_dataset(build_dataset(cat, [a, b])) == serialize_dataset(
            build_dataset(cat, [b, a])
        )

    def test_volatile_field_does_not_change_the_output(self) -> None:
        """Two deadlines on opposite sides of today must serialize identically.

        This is the property that would break if remediation_overdue were
        persisted: the same inputs would produce different bytes on different days.
        """
        cat = catalog(kev_record("CVE-2021-0001", dueDate="2001-01-01"))
        records = [nvd_record("CVE-2021-0001", v31())]

        text = serialize_dataset(build_dataset(cat, records))

        assert "remediation_overdue" not in text
        assert '"due_date": "2001-01-01"' in text

    def test_unsorted_records_are_rejected_on_validation(self) -> None:
        payload = json.loads(
            serialize_dataset(
                build_dataset(
                    catalog(kev_record("CVE-2021-0002"), kev_record("CVE-2021-0001")), []
                )
            )
        )
        payload["records"].reverse()

        with pytest.raises(ValueError, match="not sorted"):
            Dataset.model_validate(payload)

    def test_duplicate_ids_are_rejected_on_validation(self) -> None:
        payload = json.loads(
            serialize_dataset(build_dataset(catalog(kev_record("CVE-2021-0001")), []))
        )
        payload["records"].append(json.loads(json.dumps(payload["records"][0])))

        with pytest.raises(ValueError, match="duplicate"):
            Dataset.model_validate(payload)


class TestSafeWriting:
    def test_write_then_read_matches(self, tmp_path: Path) -> None:
        dataset = build_dataset(
            catalog(kev_record("CVE-2021-0001")), [nvd_record("CVE-2021-0001", v31())]
        )
        target = tmp_path / "vulnerabilities.json"

        written = write_dataset(dataset, target)

        assert written == target
        assert Dataset.model_validate(json.loads(target.read_text(encoding="utf-8")))

    def test_no_temporary_file_is_left_behind(self, tmp_path: Path) -> None:
        target = tmp_path / "vulnerabilities.json"
        write_dataset(build_dataset(catalog(kev_record("CVE-2021-0001")), []), target)

        assert [p.name for p in tmp_path.iterdir()] == ["vulnerabilities.json"]

    def test_failed_write_leaves_previous_file_intact(self, tmp_path: Path) -> None:
        """A run that dies mid-write must not truncate the existing dataset."""
        target = tmp_path / "vulnerabilities.json"
        good = build_dataset(catalog(kev_record("CVE-2021-0001")), [])
        write_dataset(good, target)
        original = target.read_text(encoding="utf-8")

        class Unserializable:
            def model_dump(self, **_kwargs: object) -> dict:
                raise RuntimeError("boom")

            def record_count(self) -> int:
                return 0

        with pytest.raises(RuntimeError, match="boom"):
            write_dataset(Unserializable(), target)  # type: ignore[arg-type]

        assert target.read_text(encoding="utf-8") == original
        assert not list(tmp_path.glob("*.tmp"))

    def test_parent_directory_is_created(self, tmp_path: Path) -> None:
        target = tmp_path / "nested" / "deeper" / "vulnerabilities.json"

        write_dataset(build_dataset(catalog(kev_record("CVE-2021-0001")), []), target)

        assert target.exists()


class TestLoaders:
    def test_missing_catalog_raises_a_clear_error(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError, match="fetch_and_reconcile"):
            load_kev_catalog(tmp_path)

    def test_missing_nvd_pages_raise_a_clear_error(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError, match="fetch_and_reconcile"):
            load_nvd_kev_records(tmp_path)

    def test_unfiltered_sample_pages_are_excluded(self, tmp_path: Path) -> None:
        """The 1999 probe sample is not part of this dataset's population."""
        (tmp_path / "nvd_kev_pages").mkdir()
        (tmp_path / "nvd_page_000.json").write_text(
            json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-1999-0095"}}]}),
            encoding="utf-8",
        )
        (tmp_path / "nvd_kev_pages" / "page_000.json").write_text(
            json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2021-0001"}}]}),
            encoding="utf-8",
        )

        records = load_nvd_kev_records(tmp_path)

        assert [r["id"] for r in records] == ["CVE-2021-0001"]


class TestBuildFromDownloadedData:
    """Runs against data/raw/ only when it is present."""

    def test_builds_from_the_downloaded_inputs(self) -> None:
        if not (RAW_DIR / "kev_catalog.json").exists():
            pytest.skip("no downloaded KEV catalog")

        dataset = build_dataset(
            load_kev_catalog(RAW_DIR), load_nvd_kev_records(RAW_DIR)
        )

        assert dataset.record_count() > 0
        ids = [r.cve_id for r in dataset.records]
        assert ids == sorted(ids)
        assert len(set(ids)) == len(ids)
        assert dataset.reconciliation.matched_count > 0, (
            "KEV and NVD inputs do not overlap; reconciliation is unverified"
        )

    def test_shipped_dataset_matches_the_downloaded_inputs(self) -> None:
        """The committed artifact must be reproducible from data/raw/."""
        target = REPO_ROOT / "data" / "vulnerabilities.json"
        if not target.exists() or not (RAW_DIR / "kev_catalog.json").exists():
            pytest.skip("no downloaded inputs or no dataset")

        rebuilt = build_dataset(load_kev_catalog(RAW_DIR), load_nvd_kev_records(RAW_DIR))

        assert serialize_dataset(rebuilt) == target.read_text(encoding="utf-8")

    def test_shipped_dataset_is_valid(self) -> None:
        target = REPO_ROOT / "data" / "vulnerabilities.json"
        if not target.exists():
            pytest.skip("no dataset")

        payload = json.loads(target.read_text(encoding="utf-8"))

        assert payload["schema_version"] == DATASET_SCHEMA_VERSION
        assert len(payload["records"]) == len({r["cve_id"] for r in payload["records"]})
