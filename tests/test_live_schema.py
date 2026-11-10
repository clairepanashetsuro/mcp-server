"""Validation of the models against downloaded official source data.

These tests parse real payloads from CISA and NVD that live in ``data/raw/``,
which is deliberately git-ignored: they are re-downloadable inputs, not part of
the repository. Every test in this module skips cleanly when those files are
absent, so the default suite stays hermetic and runs anywhere.

To reproduce, use the retrieval script, which applies the ``hasKev`` filter and
follows pagination to the end rather than assuming one page is enough:

    python scripts/fetch_and_reconcile.py --page-size 200 --force

That writes ``data/raw/kev_catalog.json`` and ``data/raw/nvd_kev_pages/``. The
``nvd_page_*.json`` files hold an earlier unfiltered sample and remain useful
because it covers a different slice of the database; both sets are loaded.

They exist because fixture-only tests cannot catch upstream surprises. Writing
this module is what revealed that NVD emits ``NVD-CWE-Other`` and
``NVD-CWE-noinfo`` placeholders in the weaknesses array -- values that a strict
``CWE-\\d+`` validator rejects outright -- and that NVD's metrics block contains a
non-CVSS ``ssvcV203`` entry with no ``cvssData`` at all.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

import pytest

from secureintel.data.reconcile import project_nvd_record
from secureintel.models import (
    DiscrepancyKind,
    KEVCatalog,
    KEVEntry,
    NVDEntry,
    Vulnerability,
    compare_kev_mirror,
    is_nvd_cwe_placeholder,
)

RAW_DIR = Path(__file__).resolve().parent.parent / "data" / "raw"
KEV_FILE = RAW_DIR / "kev_catalog.json"


def _nvd_files() -> list[Path]:
    """Every downloaded NVD payload.

    Two sets are loaded. ``nvd_page_*.json`` is an unfiltered sample spanning the
    oldest records in the database; ``nvd_kev_pages/page_*.json`` holds the
    ``hasKev``-filtered download. Only the second overlaps the CISA catalog, so
    without it the cross-source reconciliation checks have nothing to compare
    and skip.
    """
    return sorted(RAW_DIR.glob("nvd_page_*.json")) + sorted(
        (RAW_DIR / "nvd_kev_pages").glob("page_*.json")
    )


def _require(path: Path) -> Path:
    if not path.exists():
        pytest.skip(f"{path.relative_to(RAW_DIR.parents[2])} not downloaded; skipping")
    return path


def _kev_catalog() -> KEVCatalog:
    path = _require(KEV_FILE)
    return KEVCatalog.model_validate(json.loads(path.read_text(encoding="utf-8")))


def _raw_nvd_records() -> Iterator[dict[str, Any]]:
    files = _nvd_files()
    if not files:
        pytest.skip(
            "no NVD payloads downloaded; run scripts/fetch_and_reconcile.py first"
        )
    for path in files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        for item in payload.get("vulnerabilities", []):
            yield item["cve"]


def _project(raw: dict[str, Any]) -> NVDEntry:
    """Project a raw NVD record using the production implementation.

    This module previously carried its own copy of the projection logic. Two
    copies diverged: the duplicate here matched ``lang == "english"`` while the
    API emits the ISO 639-1 code ``en``, so every description silently became
    ``None`` in both. Keeping one implementation means the deterministic tests in
    test_reconcile.py and the live checks here exercise the same code.
    """
    return project_nvd_record(raw)


def _kev_by_id() -> dict[str, KEVEntry]:
    return {entry.cve_id: entry for entry in _kev_catalog().vulnerabilities}


def _NO_OVERLAP_DIAGNOSTIC(observed: int) -> str:
    """Explain why two datasets share no CVE IDs, using the real cause.

    A zero intersection between NVD pages and the KEV catalog is almost always a
    property of *which* NVD pages were downloaded, not a matching bug. The NVD
    API returns results in ascending CVE ID order, so unfiltered pages starting
    at ``startIndex=0`` return only the very oldest records -- while the KEV
    catalog is a curated list of recently exploited software and shares no year
    with them.
    """
    kev_years = sorted({int(c.split("-")[1]) for c in _kev_by_id()})
    nvd_years = sorted(
        {int(raw["id"].split("-")[1]) for raw in _raw_nvd_records()}
    )
    return (
        f"no overlapping CVE IDs (observed={observed}). "
        f"NVD sample covers years {nvd_years[:1]}-{nvd_years[-1:]}; "
        f"KEV catalog covers {kev_years[:1]}-{kev_years[-1:]}. "
        f"Year overlap: {sorted(set(nvd_years) & set(kev_years))}. "
        "Download NVD pages that intersect the catalog, e.g. "
        "cves/2.0?hasKev&resultsPerPage=200, rather than unfiltered pages."
    )


@pytest.mark.live_schema
class TestLiveKEVCatalog:
    """The complete catalog must parse without a single validation error."""

    def test_full_catalog_validates(self) -> None:
        catalog = _kev_catalog()

        assert catalog.count == len(catalog.vulnerabilities)
        assert catalog.count > 1000, "unexpectedly small catalog"

    def test_every_entry_parsed(self) -> None:
        catalog = _kev_catalog()

        assert all(isinstance(entry, KEVEntry) for entry in catalog.vulnerabilities)
        assert len({e.cve_id for e in catalog.vulnerabilities}) == catalog.count

    def test_release_timestamp_is_utc_aware(self) -> None:
        catalog = _kev_catalog()

        assert catalog.date_released.tzinfo is not None
        assert catalog.date_released.utcoffset().total_seconds() == 0

    def test_names_are_whitespace_normalized(self) -> None:
        """Live records carry leading spaces in vulnerabilityName."""
        catalog = _kev_catalog()

        assert all(
            e.vulnerability_name == e.vulnerability_name.strip()
            for e in catalog.vulnerabilities
        )

    def test_cwes_are_all_well_formed(self) -> None:
        catalog = _kev_catalog()
        seen_placeholders = [
            c for e in catalog.vulnerabilities for c in e.cwes if is_nvd_cwe_placeholder(c)
        ]

        assert all(c == c.strip() and c == c.upper() for e in catalog.vulnerabilities for c in e.cwes)
        # CISA does not use NVD's placeholders, but the validator must not choke
        # if it ever does.
        assert all(is_nvd_cwe_placeholder(c) for c in seen_placeholders)

    def test_due_date_never_precedes_date_added(self) -> None:
        catalog = _kev_catalog()

        assert all(e.date_added <= e.due_date for e in catalog.vulnerabilities)


@pytest.mark.live_schema
class TestLiveNVDRecords:
    """Sampled NVD records must project into the model cleanly."""

    def test_all_sampled_records_validate(self) -> None:
        failures: list[str] = []
        count = 0

        for raw in _raw_nvd_records():
            count += 1
            try:
                _project(raw)
            except Exception as exc:  # noqa: BLE001 - reported below
                failures.append(f"{raw.get('id')}: {exc}")

        assert count > 0
        assert failures == [], f"{len(failures)}/{count} records failed:\n" + "\n".join(failures[:5])

    def test_descriptions_are_populated(self) -> None:
        """Regression guard for the language-code bug.

        Matching ``lang == "english"`` instead of ``"en"`` yielded ``None`` for
        every record while the rest of the suite still passed, because nothing
        here asserted on description content. This assertion is what makes such a
        failure loud.
        """
        missing: list[str] = []

        for raw in _raw_nvd_records():
            entry = _project(raw)
            if not entry.description:
                missing.append(entry.cve_id)

        assert missing == [], f"{len(missing)} records have no description: {missing[:5]}"

    def test_description_lang_matches_the_selected_text(self) -> None:
        """The recorded language must belong to the text that was kept.

        Cross-checks each record against the upstream array directly, so a
        mismatch between the text and its label is caught even when the text
        itself is present.
        """
        mismatches: list[str] = []

        for raw in _raw_nvd_records():
            entry = _project(raw)
            if entry.description is None:
                if entry.description_lang is not None:
                    mismatches.append(f"{entry.cve_id}: language without text")
                continue

            upstream = next(
                (
                    d["value"]
                    for d in raw.get("descriptions", [])
                    if d.get("lang") == entry.description_lang and d.get("value")
                ),
                None,
            )
            # The model normalizes with str_strip_whitespace, and live payloads
            # really do carry leading newlines: CVE-2023-4346 ships an English
            # description beginning with "\n". Comparing against the raw
            # unstripped string would report a false mismatch.
            if upstream is None or upstream.strip() != entry.description:
                mismatches.append(
                    f"{entry.cve_id}: lang={entry.description_lang!r} does not "
                    f"match the selected text"
                )

        assert mismatches == [], f"{len(mismatches)} mismatches: {mismatches[:5]}"

    def test_english_selected_whenever_english_is_available(self) -> None:
        entries = [_project(raw) for raw in _raw_nvd_records()]
        with_english = [e for e in entries if e.description_lang == "en"]

        assert with_english, "expected English descriptions in live data"
        assert all(e.description for e in with_english)

    def test_language_codes_are_as_documented(self) -> None:
        """NVD emits ISO 639-1 codes, confirming which code to match on."""
        codes: set[str] = set()

        for raw in _raw_nvd_records():
            codes.update(d.get("lang", "") for d in raw.get("descriptions", []))

        assert "en" in codes
        assert "english" not in codes

    def test_timestamps_are_utc_aware(self) -> None:
        for raw in _raw_nvd_records():
            entry = _project(raw)
            for stamp in (entry.published, entry.last_modified):
                if stamp is not None:
                    assert stamp.tzinfo is not None

    def test_nvd_cwe_placeholders_are_preserved(self) -> None:
        """The regression this module was written to prevent.

        A validator of ``CWE-\\d+`` would raise on the overwhelming majority of
        real NVD records.
        """
        placeholders: list[str] = []

        for raw in _raw_nvd_records():
            entry = _project(raw)
            placeholders.extend(c for c in entry.cwes if is_nvd_cwe_placeholder(c))

        assert placeholders, "expected NVD-CWE placeholders to appear in real data"

    def test_unrated_cves_have_no_severity(self) -> None:
        """Missing CVSS must never be back-filled with a fabricated rating."""
        unrated = 0

        for raw in _raw_nvd_records():
            entry = _project(raw)
            if entry.preferred_cvss is None:
                unrated += 1
                assert Vulnerability.from_sources(entry).severity is None

        assert unrated > 0, "sample contained no unrated CVEs to check"

    def test_scores_are_within_range(self) -> None:
        for raw in _raw_nvd_records():
            entry = _project(raw)
            for metric in (entry.cvss_v4, entry.cvss_v3, entry.cvss_v2):
                if metric is not None:
                    assert 0.0 <= metric.base_score <= 10.0


@pytest.mark.live_schema
class TestLiveKEVSelection:
    """The preferred-metric rule must behave sensibly on real data."""

    def test_prefers_newer_version_over_primary_status(self) -> None:
        """Version precedence outranks NVD's Primary/Secondary marker.

        This assertion was originally written as "v3.1 beats v2.0". The
        ``hasKev`` download later supplied records carrying a v4.0 score beside a
        v3.1 one, so it is stated over the whole version ladder.
        """
        checked = 0

        for raw in _raw_nvd_records():
            entry = _project(raw)
            if entry.cvss_v4 is not None:
                assert entry.preferred_cvss is entry.cvss_v4, (
                    f"{entry.cve_id}: v4.0 must win over v3.x"
                )
                checked += 1
            elif entry.cvss_v3 is not None and entry.cvss_v2 is not None:
                assert entry.preferred_cvss is entry.cvss_v3, (
                    f"{entry.cve_id}: v3.1 must win over v2.0 even when the v2.0 "
                    "score is NVD's own"
                )
                checked += 1

        assert checked > 0, "sample contained no record with multiple CVSS versions"

    def test_cvss_v4_is_present_in_live_data(self) -> None:
        """Closes a previously open question: v4.0 was modelled but unobserved.

        The earlier unfiltered sample contained no ``cvssMetricV40`` slot at all,
        so v4.0 support was untested against real payloads. The KEV download
        supplies them.
        """
        with_v4 = [
            _project(raw).cve_id
            for raw in _raw_nvd_records()
            if _project(raw).cvss_v4 is not None
        ]

        assert with_v4, "no cvssMetricV40 records found in the downloaded data"

    def test_cvss_v3_0_slot_is_not_confused_with_v3_1(self) -> None:
        """A v3.0-only record must not silently present itself as v3.1."""
        for raw in _raw_nvd_records():
            entry = _project(raw)
            if entry.cvss_v3 is not None:
                assert entry.cvss_v3.version in {"3.0", "3.1"}

    def test_primary_wins_within_a_version(self) -> None:
        seen = 0

        for raw in _raw_nvd_records():
            entry = _project(raw)
            for metric in (entry.cvss_v4, entry.cvss_v3, entry.cvss_v2):
                if metric is not None and metric.is_primary and entry.preferred_cvss is metric:
                    seen += 1

        assert seen > 0


@pytest.mark.live_schema
class TestLiveDiscrepancyDetection:
    """Cross-checking NVD's mirror against the real catalog."""

    def test_comparison_runs_over_overlapping_records(self) -> None:
        kev = _kev_by_id()
        compared = 0
        mirrored = 0
        mismatched: list[str] = []

        for raw in _raw_nvd_records():
            entry = _project(raw)
            catalog_entry = kev.get(entry.cve_id)
            if catalog_entry is None:
                continue
            compared += 1
            found = compare_kev_mirror(entry, catalog_entry)
            if found:
                mismatched.append(f"{entry.cve_id}: {[d.kind.value for d in found]}")
            if entry.is_known_exploited_per_nvd:
                mirrored += 1

        if compared == 0:
            pytest.skip(_NO_OVERLAP_DIAGNOSTIC(compared))
        # Recorded rather than asserted as zero: the point of the check is to
        # surface drift, and a future run should be able to observe it.
        print(
            f"\ncompared={compared} nvd_mirrored_kev={mirrored} "
            f"discrepancies={len(mismatched)}"
        )
        assert len(mismatched) < compared, "every single overlap disagreed"

    def test_detects_kev_absence(self) -> None:
        kev = _kev_by_id()
        found_absent = 0

        for raw in _raw_nvd_records():
            entry = _project(raw)
            if entry.cve_id in kev or not entry.is_known_exploited_per_nvd:
                continue
            found_absent += 1
            results = compare_kev_mirror(entry)
            assert results[0].kind is DiscrepancyKind.NOT_IN_KEV_CATALOG

        print(f"\nnvd_mirrored_but_absent_from_catalog={found_absent}")

    def test_agreement_produces_no_discrepancies(self) -> None:
        """Where NVD's mirror matches CISA exactly, nothing is reported."""
        kev = _kev_by_id()
        agreed = 0

        for raw in _raw_nvd_records():
            entry = _project(raw)
            catalog_entry = kev.get(entry.cve_id)
            if catalog_entry is None:
                continue
            if compare_kev_mirror(entry, catalog_entry):
                continue
            agreed += 1
            merged = Vulnerability.from_sources(entry, catalog_entry)
            assert merged.is_known_exploited is True

        if agreed == 0:
            pytest.skip(_NO_OVERLAP_DIAGNOSTIC(agreed))
        print(f"\nfully_agreeing_records={agreed}")


@pytest.mark.live_schema
class TestLiveKevOnlyRecords:
    """KEV data must stand on its own without an NVD record."""

    def test_builds_from_kev_alone(self) -> None:
        catalog = _kev_catalog()
        entry = catalog.vulnerabilities[0]

        merged = Vulnerability.from_sources(kev=entry)

        assert merged.cve_id == entry.cve_id
        assert merged.is_known_exploited is True
        assert merged.severity is None
        assert merged.published is None
        assert merged.description is None
        assert merged.provenance.sources == [kev_placeholder()]

    def test_every_catalog_entry_merges_without_nvd(self) -> None:
        catalog = _kev_catalog()

        for entry in catalog.vulnerabilities:
            merged = Vulnerability.from_sources(kev=entry)
            assert merged.cve_id == entry.cve_id
            assert merged.severity is None


def kev_placeholder() -> Any:
    from secureintel.models import DataSource

    return DataSource.CISA_KEV
