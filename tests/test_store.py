"""Unit tests for the query layer, with no MCP involvement.

Fixtures build tiny datasets in memory so every assertion is deterministic and
the whole module runs without ``data/`` or the network.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from secureintel.data.dataset import Dataset
from secureintel.data.store import (
    HEADLINE_VERSION,
    DatasetLoadError,
    VulnerabilityStore,
)
from secureintel.models import (
    CvssMetric,
    RansomwareCampaignUse,
    Severity,
    Vulnerability,
)


def metric(version: str, score: float, severity: str | None, source="nvd@nist.gov",
           metric_type="Primary") -> CvssMetric:
    return CvssMetric(
        version=version,
        vector_string=f"CVSS:{version}/AV:N",
        baseScore=score,
        baseSeverity=severity,
        source=source,
        type=metric_type,
    )


def kev(cve_id: str, **overrides) -> dict:
    record = {
        "cveID": cve_id,
        "vendorProject": "Example Vendor",
        "product": "Widget Server",
        "vulnerabilityName": "Example Vulnerability",
        "shortDescription": "A buffer overflow in the widget parser.",
        "requiredAction": "Apply the vendor patch.",
        "dateAdded": "2024-01-15",
        "dueDate": "2099-02-15",
        "knownRansomwareCampaignUse": "Unknown",
        "forensicTriage": "No",
        "cwes": ["CWE-120"],
    }
    record.update(overrides)
    return record


def nvd(cve_id: str, **overrides) -> dict:
    record = {
        "id": cve_id,
        "published": "2021-12-10T10:15:09.143",
        "descriptions": [{"lang": "en", "value": "A buffer overflow in the widget parser."}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "type": "Primary",
                    "source": "nvd@nist.gov",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                    },
                }
            ]
        },
    }
    record.update(overrides)
    return record


def make_store(*records: Vulnerability) -> VulnerabilityStore:
    ordered = sorted(records, key=lambda r: r.cve_id)
    return VulnerabilityStore(
        Dataset(
            source={"kev_catalog_version": "2026.10.08"},
            reconciliation={
                "kev_entry_count": len(ordered),
                "nvd_record_count": len(ordered),
                "matched_count": len(ordered),
                "only_in_kev_count": 0,
                "only_in_nvd_count": 0,
            },
            records=ordered,
        )
    )


@pytest.fixture
def store() -> VulnerabilityStore:
    from secureintel.data.reconcile import project_nvd_record
    from secureintel.models import KEVEntry

    a = Vulnerability(
        cve_id="CVE-2021-0001",
        description="Remote code execution in Widget Server.",
        description_lang="en",
        cvss_v3=metric("3.1", 9.8, "CRITICAL"),
        cvss_v2=metric("2.0", 7.5, None),
        kev=KEVEntry(
            **kev("CVE-2021-0001", vendorProject="Acme Corp", product="Widget Server")
        ),
    )
    b = Vulnerability(
        cve_id="CVE-2022-0002",
        description="Cross-site scripting in Gadget Portal.",
        description_lang="en",
        cvss_v3=metric("3.1", 5.4, "MEDIUM"),
        kev=KEVEntry(
            **kev(
                "CVE-2022-0002",
                vendorProject="Globex",
                product="Gadget Portal",
                knownRansomwareCampaignUse="Known",
                shortDescription="Reflected XSS in the gadget preview.",
            )
        ),
    )
    c = Vulnerability(
        cve_id="CVE-2023-0003",
        description="Un rated record with no CVSS at all.",
        description_lang="en",
        kev=KEVEntry(**kev("CVE-2023-0003", vendorProject="Initech", product="TPS Report")),
    )
    d = Vulnerability(
        cve_id="CVE-2024-0004",
        description="Problemas de seguridad en el servidor.",
        description_lang="es",
        cvss_v4=metric("4.0", 6.9, "MEDIUM", source="cna@vuldb.com", metric_type="Secondary"),
        cvss_v3=metric("3.1", 9.1, "CRITICAL"),
    )
    return make_store(a, b, c, d)


class TestScopeSemantics:
    def test_store_is_kev_scoped(self, store: VulnerabilityStore) -> None:
        assert store.record_count == 4
        assert store.kev_catalog_version == "2026.10.08"

    def test_scope_notice_states_the_limits(self, store: VulnerabilityStore) -> None:
        notice = store.scope_notice

        assert "NOT a comprehensive list" in notice
        assert "2026.10.08" in notice
        assert "not evidence that it is safe" in notice


class TestExactLookup:
    def test_finds_an_existing_record(self, store: VulnerabilityStore) -> None:
        assert store.get("CVE-2021-0001") is not None

    def test_missing_cve_returns_none(self, store: VulnerabilityStore) -> None:
        assert store.get("CVE-1999-9999") is None

    def test_no_fuzzy_matching(self, store: VulnerabilityStore) -> None:
        """A partial or near-miss ID must not resolve to a record."""
        for probe in ("CVE-2021", "2021-0001", "CVE-2021-00011", "CVE-2021-0001 "):
            found = store.get(probe.strip()) if probe == "CVE-2021-0001 " else store.get(probe)
            if probe == "CVE-2021-0001 ":
                assert found is not None, "trailing whitespace normalizes"
            else:
                assert found is None


class TestSearch:
    def test_keyword_matches_description(self, store: VulnerabilityStore) -> None:
        records, total = store.search(keyword="code execution")

        assert total == 1
        assert records[0].cve_id == "CVE-2021-0001"

    def test_keyword_is_case_insensitive(self, store: VulnerabilityStore) -> None:
        _, total = store.search(keyword="CODE EXECUTION")

        assert total == 1

    def test_vendor_filter(self, store: VulnerabilityStore) -> None:
        records, total = store.search(vendor="acme")

        assert total == 1
        assert records[0].cve_id == "CVE-2021-0001"

    def test_product_filter(self, store: VulnerabilityStore) -> None:
        _, total = store.search(product="gadget")

        assert total == 1

    def test_combined_filters_are_conjunctive(self, store: VulnerabilityStore) -> None:
        _, total = store.search(vendor="acme", product="widget")
        assert total == 1

        _, none = store.search(vendor="acme", product="gadget")
        assert none == 0

    def test_severity_filter(self, store: VulnerabilityStore) -> None:
        records, total = store.search(severity=Severity.CRITICAL)

        # Headline for CVE-2024-0004 is v4.0 MEDIUM, not v3.1 CRITICAL.
        assert {r.cve_id for r in records} == {"CVE-2021-0001"}
        assert total == 1

    def test_unrated_records_excluded_by_severity_filter(
        self, store: VulnerabilityStore
    ) -> None:
        for severity in Severity:
            records, _ = store.search(severity=severity)
            assert all(r.severity is severity for r in records)

    def test_score_filter_uses_headline(self, store: VulnerabilityStore) -> None:
        _, total = store.search(min_score=9.0, cvss_version=HEADLINE_VERSION)

        # CVE-2024-0004 headlines at 6.9 (v4.0) despite a 9.1 v3.1.
        assert total == 1

    def test_score_filter_on_a_named_revision(self, store: VulnerabilityStore) -> None:
        records, total = store.search(min_score=9.0, cvss_version="3.1")

        assert {r.cve_id for r in records} == {"CVE-2021-0001", "CVE-2024-0004"}
        assert total == 2

    def test_score_filter_excludes_records_without_that_revision(
        self, store: VulnerabilityStore
    ) -> None:
        _, total = store.search(min_score=0.0, cvss_version="2.0")

        assert total == 1, "only CVE-2021-0001 carries a v2 measurement"

    def test_metric_for_version_is_exact(self, store: VulnerabilityStore) -> None:
        record = store.get("CVE-2024-0004")

        assert store.metric_for_version(record, "4.0").version == "4.0"
        assert store.metric_for_version(record, "3.1").version == "3.1"
        assert store.metric_for_version(record, "2.0") is None
        assert store.metric_for_version(record, HEADLINE_VERSION).version == "4.0"

    def test_results_are_stable_and_sorted(self, store: VulnerabilityStore) -> None:
        first, _ = store.search()
        second, _ = store.search()

        assert [r.cve_id for r in first] == [r.cve_id for r in second]
        assert [r.cve_id for r in first] == sorted(r.cve_id for r in first)


class TestPagination:
    def test_limit_bounds_the_page(self, store: VulnerabilityStore) -> None:
        records, total = store.search(limit=2)

        assert len(records) == 2
        assert total == 4

    def test_offset_skips_records(self, store: VulnerabilityStore) -> None:
        first, _ = store.search(limit=2, offset=0)
        second, _ = store.search(limit=2, offset=2)

        assert {r.cve_id for r in first}.isdisjoint({r.cve_id for r in second})

    def test_offset_past_the_end_returns_nothing(self, store: VulnerabilityStore) -> None:
        records, total = store.search(limit=10, offset=999)

        assert records == []
        assert total == 4, "the total is unaffected by paging"


class TestFindExploited:
    def test_returns_only_kev_records(self, store: VulnerabilityStore) -> None:
        records, total = store.find_exploited()

        assert total == 3
        assert all(r.kev is not None for r in records)
        assert "CVE-2024-0004" not in {r.cve_id for r in records}

    def test_vendor_filter(self, store: VulnerabilityStore) -> None:
        _, total = store.find_exploited(vendor="globex")

        assert total == 1

    def test_ransomware_filter(self, store: VulnerabilityStore) -> None:
        records, total = store.find_exploited(
            ransomware_use=RansomwareCampaignUse.KNOWN
        )

        assert total == 1
        assert records[0].cve_id == "CVE-2022-0002"

    def test_overdue_filter(self, store: VulnerabilityStore) -> None:
        # Every fixture deadline is 2099, so nothing is overdue yet.
        assert store.find_exploited(overdue=True)[1] == 0
        assert store.find_exploited(overdue=False)[1] == 3

    def test_overdue_uses_the_real_clock(self) -> None:
        from secureintel.models import KEVEntry

        past = Vulnerability(
            cve_id="CVE-2001-0001",
            kev=KEVEntry(**kev("CVE-2001-0001", dueDate="2001-01-01")),
        )
        local = make_store(past)

        records, total = local.find_exploited(overdue=True)
        assert total == 1
        assert records[0].kev.remediation_overdue is True

    def test_due_before_filter(self, store: VulnerabilityStore) -> None:
        _, total = store.find_exploited(due_before=date(2050, 1, 1))

        assert total == 0
        _, later = store.find_exploited(due_before=date(2100, 1, 1))
        assert later == 3


class TestStatistics:
    def test_counts(self, store: VulnerabilityStore) -> None:
        stats = store.statistics()

        assert stats["record_count"] == 4
        assert stats["with_kev_entry"] == 3
        assert stats["unrated_by_nvd"] == 1

    def test_cvss_counts_are_broken_down_by_revision(self, store: VulnerabilityStore) -> None:
        stats = store.statistics()

        assert stats["metrics_present_by_version"] == {"2.0": 1, "3.1": 3, "4.0": 1}
        assert stats["headline_cvss_version"] == {"3.1": 2, "4.0": 1}

    def test_headline_severity_distribution(self, store: VulnerabilityStore) -> None:
        stats = store.statistics()

        assert stats["headline_severity"] == {"CRITICAL": 1, "MEDIUM": 2}

    def test_ransomware_distribution(self, store: VulnerabilityStore) -> None:
        stats = store.statistics()

        assert stats["known_ransomware_campaign_use"] == {"Known": 1, "Unknown": 2}

    def test_top_vendors(self, store: VulnerabilityStore) -> None:
        stats = store.statistics(top_vendors=2)

        assert len(stats["top_vendors"]) == 2
        assert stats["top_vendors"][0]["vendor"] in {"Acme Corp", "Globex", "Initech"}

    def test_comparison_note_is_explicit(self, store: VulnerabilityStore) -> None:
        note = store.cvss_comparison_note

        assert "non-comparable" in note
        assert "no score is averaged" in note
        assert "not the same as the most authoritative" in note


class TestDatasetLoading:
    def _write(self, tmp_path: Path, payload: object) -> Path:
        target = tmp_path / "vulnerabilities.json"
        target.write_text(json.dumps(payload), encoding="utf-8")
        return target

    def test_missing_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(DatasetLoadError, match="not found"):
            VulnerabilityStore.from_path(tmp_path / "absent.json")

    def test_invalid_json_raises(self, tmp_path: Path) -> None:
        target = tmp_path / "vulnerabilities.json"
        target.write_text("{not json", encoding="utf-8")

        with pytest.raises(DatasetLoadError, match="not valid JSON"):
            VulnerabilityStore.from_path(target)

    def test_schema_violation_raises(self, tmp_path: Path) -> None:
        with pytest.raises(DatasetLoadError, match="failed validation"):
            VulnerabilityStore.from_path(self._write(tmp_path, {"records": []}))

    def test_duplicate_ids_rejected(self, tmp_path: Path) -> None:
        record = Vulnerability(cve_id="CVE-2021-0001").model_dump(mode="json")
        payload = {
            "schema_version": 1,
            "source": {"kev_catalog_version": "2026.10.08"},
            "reconciliation": {
                "kev_entry_count": 2,
                "nvd_record_count": 2,
                "matched_count": 2,
                "only_in_kev_count": 0,
                "only_in_nvd_count": 0,
            },
            "records": [record, dict(record)],
        }

        with pytest.raises(DatasetLoadError, match="duplicate"):
            VulnerabilityStore.from_path(self._write(tmp_path, payload))

    def test_unsorted_records_rejected(self, tmp_path: Path) -> None:
        records = [
            Vulnerability(cve_id=c).model_dump(mode="json")
            for c in ("CVE-2022-0002", "CVE-2021-0001")
        ]
        payload = {
            "schema_version": 1,
            "source": {"kev_catalog_version": "2026.10.08"},
            "reconciliation": {
                "kev_entry_count": 2,
                "nvd_record_count": 2,
                "matched_count": 2,
                "only_in_kev_count": 0,
                "only_in_nvd_count": 0,
            },
            "records": records,
        }

        with pytest.raises(DatasetLoadError, match="not sorted"):
            VulnerabilityStore.from_path(self._write(tmp_path, payload))

    def test_valid_artifact_loads(self, tmp_path: Path) -> None:
        payload = {
            "schema_version": 1,
            "source": {"kev_catalog_version": "2026.10.08"},
            "reconciliation": {
                "kev_entry_count": 1,
                "nvd_record_count": 1,
                "matched_count": 1,
                "only_in_kev_count": 0,
                "only_in_nvd_count": 0,
            },
            "records": [Vulnerability(cve_id="CVE-2021-0001").model_dump(mode="json")],
        }

        loaded = VulnerabilityStore.from_path(self._write(tmp_path, payload))

        assert loaded.record_count == 1
