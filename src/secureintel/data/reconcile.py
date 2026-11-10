"""Cross-source reconciliation between the CISA KEV catalog and NVD.

The two sources are related but independent, and neither is a subset of the
other by construction. CISA publishes the catalog; NVD decides which records
carry the ``hasKev`` flag. They can therefore disagree in both directions:

* an entry CISA has published that NVD has not yet processed, or has marked
  ``REJECTED`` and therefore excluded;
* a record NVD flags as KEV that is absent from the catalog snapshot that was
  downloaded -- typically because the NVD copy was refreshed more recently.

This module reports those differences rather than reconciling them away. Nothing
here rewrites a value from either source, and records are joined only on an
exactly equal, already-normalized CVE ID.
"""

from __future__ import annotations

from datetime import datetime
from typing import NamedTuple, Optional

from pydantic import BaseModel, Field

from secureintel.models import (
    DiscrepancyKind,
    KEVDiscrepancy,
    KEVCatalog,
    KEVEntry,
    NVDEntry,
    Vulnerability,
    compare_kev_mirror,
)

#: Cap on how many example IDs are retained per bucket. A catalog that has drifted
#: far ahead of NVD can produce thousands, and an unbounded list would make the
#: report unreadable without adding information.
SAMPLE_LIMIT = 25


def project_nvd_record(raw: dict) -> NVDEntry:
    """Normalize one raw ``vulnerabilities[].cve`` object into an ``NVDEntry``.

    The upstream payload nests arrays that carry parallel structure:
    ``descriptions`` holds one entry per language, ``weaknesses`` groups entries
    by source, and ``metrics`` groups CVSS measurements by revision. Those are
    collapsed here into single values.

    ``metrics`` also contains ``ssvcV203``, a Stakeholder-Specific Vulnerability
    Categorization block. It is not a CVSS measurement and has no ``cvssData``,
    so it is skipped rather than mis-parsed.

    ``descriptions`` is an array keyed by ISO 639-1 language code; see
    ``_select_description`` for how the text to keep is chosen and how its
    language is recorded on the resulting model.
    """
    metrics = raw.get("metrics", {})

    selected = _select_description(raw.get("descriptions"))

    projected: dict = {
        "id": raw["id"],
        "published": raw.get("published"),
        "lastModified": raw.get("lastModified"),
        "vulnStatus": raw.get("vulnStatus"),
        "sourceIdentifier": raw.get("sourceIdentifier"),
        "description": selected.text if selected else None,
        "description_lang": selected.lang if selected else None,
        "cisaExploitAdd": raw.get("cisaExploitAdd"),
        "cisaActionDue": raw.get("cisaActionDue"),
        "cisaRequiredAction": raw.get("cisaRequiredAction"),
        "cisaVulnerabilityName": raw.get("cisaVulnerabilityName"),
        "cwes": [
            d["value"]
            for w in raw.get("weaknesses", [])
            for d in w.get("description", [])
            if d.get("lang") == "en" or d.get("lang") is None
        ],
        "reference_urls": [r["url"] for r in raw.get("references", [])],
    }

    # Ordered newest revision first. When a record carries both 3.1 and 3.0
    # scores, 3.1 is kept; within one revision, NVD's own analysis is preferred
    # over a CNA-contributed one, which is the one place the two are genuinely
    # comparable.
    for slot, field in (
        ("cvssMetricV40", "cvss_v4"),
        ("cvssMetricV31", "cvss_v3"),
        ("cvssMetricV30", "cvss_v3"),
        ("cvssMetricV2", "cvss_v2"),
    ):
        if field in projected:
            continue
        chosen = _select_metric(metrics.get(slot, []))
        if chosen is not None:
            projected[field] = {
                **chosen["cvssData"],
                "type": chosen.get("type"),
                "source": chosen.get("source"),
            }

    return NVDEntry.model_validate(projected)


def _select_metric(candidates: list[dict]) -> Optional[dict]:
    usable = [m for m in candidates if m.get("cvssData")]
    if not usable:
        return None
    for metric in usable:
        if str(metric.get("type", "")).lower() == "primary":
            return metric
    return usable[0]


#: ISO 639-1 code the NVD API assigns to an English description. Verified against
#: live responses, which emit "en" (600 occurrences in a 600-record sample) and
#: "es"; the spelled-out "english" never appears.
ENGLISH_LANG_CODE = "en"


class SelectedDescription(NamedTuple):
    """A description and the language it is actually written in.

    Keeping the two together makes it impossible to pair a text with the wrong
    language at the call site.
    """

    text: str
    lang: Optional[str]


def _select_description(descriptions: Optional[list]) -> Optional[SelectedDescription]:
    """Choose which description to keep, and record its language.

    The selection policy, in order:

    1. The English description, matched on the ISO 639-1 code ``en``. This holds
       regardless of where it appears in the upstream array.
    2. Failing that, the first description carrying text. Discarding a record's
       only description on the grounds of its language would throw away real
       information, and in a vulnerability tool a Spanish or French description is
       more useful to an analyst than none at all.

    ``None`` is returned only when the record genuinely carries no description.

    ``lang`` is whatever the source labelled the chosen entry with. It is ``None``
    when that entry supplied text without a language code -- an honest "unknown"
    rather than a guess. The caller can therefore tell an English description from
    a fallback one by inspecting the result.
    """
    entries = [
        d for d in (descriptions or []) if isinstance(d, dict) and d.get("value")
    ]
    for entry in entries:
        if entry.get("lang") == ENGLISH_LANG_CODE:
            return SelectedDescription(text=entry["value"], lang=entry["lang"])
    if entries:
        first = entries[0]
        return SelectedDescription(text=first["value"], lang=first.get("lang"))
    return None


class CveDiscrepancy(KEVDiscrepancy):
    """A field-level disagreement, attributed to a specific CVE."""

    cve_id: str


class ReconciliationReport(BaseModel):
    """The outcome of comparing one KEV snapshot against one NVD download."""

    kev_catalog_version: str
    kev_catalog_released_at: Optional[datetime] = None

    kev_entry_count: int
    nvd_record_count: int
    nvd_unique_id_count: int

    matched_count: int

    only_in_kev_count: int
    only_in_kev_sample: list[str] = Field(default_factory=list)

    only_in_nvd_count: int
    only_in_nvd_sample: list[str] = Field(default_factory=list)

    nvd_duplicate_ids: list[str] = Field(default_factory=list)

    discrepancy_counts: dict[str, int] = Field(default_factory=dict)
    discrepancies: list[CveDiscrepancy] = Field(default_factory=list)

    def summary(self) -> str:
        """A compact, human-readable report for a CLI run."""
        lines = [
            f"KEV catalog      : {self.kev_catalog_version} "
            f"({self.kev_entry_count} entries)",
            f"NVD hasKev       : {self.nvd_record_count} records, "
            f"{self.nvd_unique_id_count} unique CVE IDs",
            f"Matched exactly  : {self.matched_count}",
            f"Only in KEV      : {self.only_in_kev_count} "
            f"(e.g. {', '.join(self.only_in_kev_sample[:5]) or 'none'})",
            f"Only in NVD      : {self.only_in_nvd_count} "
            f"(e.g. {', '.join(self.only_in_nvd_sample[:5]) or 'none'})",
        ]
        if self.nvd_duplicate_ids:
            lines.append(f"Duplicate NVD IDs: {len(self.nvd_duplicate_ids)}")
        if self.discrepancy_counts:
            detail = ", ".join(f"{k}={v}" for k, v in sorted(self.discrepancy_counts.items()))
            lines.append(f"Field discrepancies: {detail}")
        else:
            lines.append("Field discrepancies: none")
        return "\n".join(lines)


def index_nvd_records(nvd_records: list[dict]) -> tuple[dict[str, NVDEntry], list[str]]:
    """Project raw NVD records and index them by normalized CVE ID.

    The first record wins for any identifier that appears more than once; the
    repeats are returned rather than merged, because silently collapsing two
    payloads for one CVE would hide a real defect in the source or the download.

    Shared by ``reconcile`` and the dataset builder so both agree on projection
    and duplicate handling.
    """
    by_id: dict[str, NVDEntry] = {}
    duplicates: list[str] = []
    for raw in nvd_records:
        entry = project_nvd_record(raw)
        if entry.cve_id in by_id:
            duplicates.append(entry.cve_id)
            continue
        by_id[entry.cve_id] = entry
    return by_id, duplicates


def reconcile(
    catalog: KEVCatalog,
    nvd_records: list[dict],
    *,
    sample_limit: int = SAMPLE_LIMIT,
) -> ReconciliationReport:
    """Compare a KEV catalog snapshot with NVD ``hasKev`` records.

    Matching is by exact CVE ID taken from the validated models on both sides.
    Both models normalize their identifier through the same rule, so the join
    cannot be defeated by case or surrounding whitespace, and two different
    identifiers can never be treated as one.
    """
    kev_by_id: dict[str, KEVEntry] = {entry.cve_id: entry for entry in catalog.vulnerabilities}

    nvd_by_id, duplicates = index_nvd_records(nvd_records)

    matched = sorted(set(kev_by_id) & set(nvd_by_id))
    only_in_kev = sorted(set(kev_by_id) - set(nvd_by_id))
    only_in_nvd = sorted(set(nvd_by_id) - set(kev_by_id))

    discrepancies: list[CveDiscrepancy] = []
    discrepancy_counts: dict[str, int] = {}

    for cve_id in matched:
        nvd_entry = nvd_by_id[cve_id]
        kev_entry = kev_by_id[cve_id]
        for finding in compare_kev_mirror(nvd_entry, kev_entry):
            discrepancies.append(CveDiscrepancy(cve_id=cve_id, **finding.model_dump()))
            key = finding.kind.value
            discrepancy_counts[key] = discrepancy_counts.get(key, 0) + 1

    # A record NVD flags as KEV but which the catalog snapshot does not contain
    # is itself a reconciliation finding, not an empty result.
    for cve_id in only_in_nvd:
        if nvd_by_id[cve_id].is_known_exploited_per_nvd:
            key = DiscrepancyKind.NOT_IN_KEV_CATALOG.value
            discrepancy_counts[key] = discrepancy_counts.get(key, 0) + 1

    return ReconciliationReport(
        kev_catalog_version=catalog.catalog_version,
        kev_catalog_released_at=catalog.date_released,
        kev_entry_count=len(kev_by_id),
        nvd_record_count=len(nvd_records),
        nvd_unique_id_count=len(nvd_by_id),
        matched_count=len(matched),
        only_in_kev_count=len(only_in_kev),
        only_in_kev_sample=only_in_kev[:sample_limit],
        only_in_nvd_count=len(only_in_nvd),
        only_in_nvd_sample=only_in_nvd[:sample_limit],
        nvd_duplicate_ids=sorted(set(duplicates)),
        discrepancy_counts=discrepancy_counts,
        discrepancies=discrepancies,
    )


def merge_all(
    catalog: KEVCatalog, nvd_by_id: dict[str, NVDEntry]
) -> list[Vulnerability]:
    """Join both sources into unified records, one per CVE.

    Every entry in the union of identifiers is emitted, so a CVE present in only
    one source is not dropped. ``Vulnerability.from_sources`` refuses to merge two
    different identifiers, which is the invariant that keeps this join honest.
    """
    merged: list[Vulnerability] = []
    kev_by_id = {entry.cve_id: entry for entry in catalog.vulnerabilities}
    for cve_id in sorted(set(nvd_by_id) | set(kev_by_id)):
        merged.append(
            Vulnerability.from_sources(
                nvd_by_id.get(cve_id),
                kev_by_id.get(cve_id),
                kev_catalog_version=catalog.catalog_version,
                kev_catalog_released_at=catalog.date_released,
            )
        )
    return merged
