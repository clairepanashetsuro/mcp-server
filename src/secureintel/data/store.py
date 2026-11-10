"""Read-only query access over the normalized vulnerability dataset.

This module is the only place that knows how records are filtered. Tool handlers
delegate here, so the query semantics can be tested directly without constructing
an MCP server or a client.

The dataset is a snapshot of the CISA Known Exploited Vulnerabilities catalog
merged with NVD data. It is emphatically *not* a complete CVE database: a CVE
absent from this store is not evidence that it is safe, only that CISA has not
listed it as exploited. Every tool response repeats that caveat, because a model
reading a tool result has no other way to know it.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Optional

from secureintel.data.dataset import Dataset
from secureintel.models import (
    CvssMetric,
    RansomwareCampaignUse,
    Severity,
    Vulnerability,
)

#: Ceiling on any tool's page size. An LLM client can otherwise ask for the whole
#: dataset in one call and blow past its own context window.
MAX_PAGE_SIZE = 100

#: A version filter selecting the dataset's display pick rather than a revision.
HEADLINE_VERSION = "headline"

#: Selectable CVSS revisions. Scores are only comparable *within* one revision,
#: so a caller filtering by score says which revision they mean.
SUPPORTED_SCORE_VERSIONS = (HEADLINE_VERSION, "4.0", "3.1", "3.0", "2.0")


class DatasetLoadError(RuntimeError):
    """The dataset artifact could not be loaded or violated its schema."""


class VulnerabilityStore:
    """An immutable, indexed view over a validated dataset."""

    def __init__(self, dataset: Dataset) -> None:
        self._dataset = dataset
        # A dict keyed by the already-normalized CVE ID. Lookup is therefore exact:
        # two different identifiers can never collide, and normalization happened
        # once when the dataset was validated.
        self._by_id: dict[str, Vulnerability] = {
            record.cve_id: record for record in dataset.records
        }

    # ------------------------------------------------------------------ loading

    @classmethod
    def from_dataset(cls, dataset: Dataset) -> "VulnerabilityStore":
        return cls(dataset)

    @classmethod
    def from_path(cls, path: Path) -> "VulnerabilityStore":
        """Load the artifact, turning every failure into a clear startup error.

        ``Dataset`` enforces the schema invariants, including the rejection of
        duplicate and unsorted records, so each of those surfaces here as a
        ``DatasetLoadError`` naming the actual problem.
        """
        path = Path(path)
        if not path.exists():
            raise DatasetLoadError(
                f"dataset not found at {path}. Generate it with "
                "'python scripts/fetch_and_reconcile.py' before starting the server."
            )
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise DatasetLoadError(f"could not read dataset at {path}: {exc}") from exc

        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise DatasetLoadError(
                f"dataset at {path} is not valid JSON: {exc}"
            ) from exc

        try:
            dataset = Dataset.model_validate(payload)
        except Exception as exc:
            raise DatasetLoadError(f"dataset at {path} failed validation: {exc}") from exc

        return cls(dataset)

    # ------------------------------------------------------------- descriptors

    @property
    def record_count(self) -> int:
        return len(self._by_id)

    @property
    def kev_catalog_version(self) -> str:
        return self._dataset.source.kev_catalog_version

    @property
    def schema_version(self) -> int:
        return self._dataset.schema_version

    @property
    def reconciliation(self):
        return self._dataset.reconciliation

    @property
    def scope_notice(self) -> str:
        """The caveat attached to every tool response.

        Stating the dataset's bounds is the difference between a model reasoning
        from evidence and a model concluding that an absent CVE is safe.
        """
        return (
            f"SCOPE: these results come from the bundled CISA Known Exploited "
            f"Vulnerabilities snapshot (catalog version {self.kev_catalog_version}, "
            f"{self.record_count} records). This is NOT a comprehensive list of "
            "all published CVEs. It contains only vulnerabilities CISA has "
            "confirmed as exploited in the wild. A CVE absent from these results "
            "is not evidence that it is safe."
        )

    # ----------------------------------------------------------------- lookups

    def get(self, cve_id: str) -> Optional[Vulnerability]:
        """Exact lookup by normalized CVE ID. Returns ``None`` when unknown."""
        return self._by_id.get(cve_id)

    @staticmethod
    def metric_for_version(
        record: Vulnerability, version: str
    ) -> Optional[CvssMetric]:
        """The measurement belonging to one specific CVSS revision.

        Used so a score filter can say which revision it filtered on. Comparing
        a v2 number against a v3.1 number is meaningless, so the caller is never
        left to assume the headline score speaks for every revision.
        """
        if version == HEADLINE_VERSION:
            return record.preferred_cvss
        if version == "4.0":
            metric = record.cvss_v4
        elif version == "2.0":
            metric = record.cvss_v2
        else:  # "3.1" or "3.0" share the v3 slot
            metric = record.cvss_v3
            if metric is not None and metric.version != version:
                return None
        return metric if metric is not None and metric.version == version else None

    # ------------------------------------------------------------------ search

    @staticmethod
    def _matches_text(haystack: Optional[str], needle: str) -> bool:
        return bool(haystack) and needle in haystack.lower()

    def search(
        self,
        *,
        keyword: Optional[str] = None,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        severity: Optional[Severity] = None,
        min_score: Optional[float] = None,
        max_score: Optional[float] = None,
        cvss_version: str = HEADLINE_VERSION,
        limit: int = MAX_PAGE_SIZE,
        offset: int = 0,
    ) -> tuple[list[Vulnerability], int]:
        """Filter records. Returns the matching page and the total match count.

        ``vendor``, ``product`` and ``keyword`` are case-insensitive substring
        matches, which suits an LLM caller that may pass a partial product name.
        A record without a score for ``cvss_version`` is excluded whenever a score
        bound is supplied, since it cannot satisfy the bound.
        """
        needle = keyword.strip().lower() if keyword else None
        vendor_needle = vendor.strip().lower() if vendor else None
        product_needle = product.strip().lower() if product else None
        scoring = min_score is not None or max_score is not None

        matched: list[Vulnerability] = []
        for record in self._by_id.values():
            kev = record.kev

            if needle:
                haystacks = (
                    record.description,
                    kev.short_description if kev else None,
                    kev.vendor_project if kev else None,
                    kev.product if kev else None,
                    kev.vulnerability_name if kev else None,
                )
                if not any(self._matches_text(h, needle) for h in haystacks):
                    continue

            if vendor_needle and not self._matches_text(
                kev.vendor_project if kev else None, vendor_needle
            ):
                continue

            if product_needle and not self._matches_text(
                kev.product if kev else None, product_needle
            ):
                continue

            if severity is not None and record.severity is not severity:
                continue

            if scoring:
                metric = self.metric_for_version(record, cvss_version)
                if metric is None:
                    continue
                if min_score is not None and metric.base_score < min_score:
                    continue
                if max_score is not None and metric.base_score > max_score:
                    continue

            matched.append(record)

        # The dataset is stored sorted by CVE ID, so preserving iteration order
        # keeps every page of a given filter set stable.
        total = len(matched)
        return matched[offset : offset + limit], total

    # ---------------------------------------------------------------- exploited

    def find_exploited(
        self,
        *,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        ransomware_use: Optional[RansomwareCampaignUse] = None,
        overdue: Optional[bool] = None,
        due_before: Optional[date] = None,
        limit: int = MAX_PAGE_SIZE,
        offset: int = 0,
    ) -> tuple[list[Vulnerability], int]:
        """Filter to records carrying a CISA KEV entry, with remediation filters.

        Every record in this dataset is KEV-scoped today, so this tool is
        narrower than ``search`` in intent rather than in result. It stays
        separate because it exposes the CISA remediation fields, which are the
        reason an analyst reaches for the KEV catalog in the first place.
        """
        vendor_needle = vendor.strip().lower() if vendor else None
        product_needle = product.strip().lower() if product else None

        matched: list[Vulnerability] = []
        for record in self._by_id.values():
            kev = record.kev
            if kev is None:
                continue

            if vendor_needle and not self._matches_text(kev.vendor_project, vendor_needle):
                continue
            if product_needle and not self._matches_text(kev.product, product_needle):
                continue
            if (
                ransomware_use is not None
                and kev.known_ransomware_campaign_use is not ransomware_use
            ):
                continue
            if overdue is not None and kev.remediation_overdue is not overdue:
                continue
            if due_before is not None and not kev.due_date < due_before:
                continue

            matched.append(record)

        return matched[offset : offset + limit], len(matched)

    # -------------------------------------------------------------- statistics

    def statistics(self, *, top_vendors: int = 10) -> dict:
        """Aggregate counts over the whole dataset.

        Every CVSS tally is broken down by revision. Aggregating scores into a
        single number across revisions would be meaningless, so none is produced.
        """
        headline_versions: Counter[str] = Counter()
        metrics_present: Counter[str] = Counter()
        headline_severity: Counter[str] = Counter()
        vendors: Counter[str] = Counter()
        ransomware: Counter[str] = Counter()
        unrated = 0
        with_kev = 0
        overdue = 0
        no_description = 0

        for record in self._by_id.values():
            headline = record.preferred_cvss
            if headline is None:
                unrated += 1
            else:
                headline_versions[headline.version] += 1
                headline_severity[headline.base_severity.value if headline.base_severity else "UNRATED"] += 1

            for slot in (record.cvss_v4, record.cvss_v3, record.cvss_v2):
                if slot is not None:
                    metrics_present[slot.version] += 1

            if record.kev is not None:
                with_kev += 1
                if record.kev.remediation_overdue:
                    overdue += 1
                vendors[record.kev.vendor_project] += 1
                ransomware[
                    record.kev.known_ransomware_campaign_use.value
                    if record.kev.known_ransomware_campaign_use
                    else "UNSPECIFIED"
                ] += 1

            if not record.description:
                no_description += 1

        return {
            "record_count": self.record_count,
            "kev_catalog_version": self.kev_catalog_version,
            "dataset_schema_version": self.schema_version,
            "with_kev_entry": with_kev,
            "remediation_overdue": overdue,
            "records_without_description": no_description,
            "unrated_by_nvd": unrated,
            "headline_cvss_version": dict(sorted(headline_versions.items())),
            "metrics_present_by_version": dict(sorted(metrics_present.items())),
            "headline_severity": dict(sorted(headline_severity.items())),
            "known_ransomware_campaign_use": dict(sorted(ransomware.items())),
            "top_vendors": [
                {"vendor": name, "count": count}
                for name, count in vendors.most_common(max(top_vendors, 0))
            ],
        }

    @property
    def cvss_comparison_note(self) -> str:
        return (
            "CVSS v2.0, v3.x and v4.0 are different specifications on "
            "non-comparable scales. Every tally in these statistics is broken "
            "down by revision, and no score is averaged, ranked or compared "
            "across versions. The headline figure is a display pick: the newest "
            "revision present, which is not the same as the most authoritative "
            "analysis, since a vendor-supplied v4.0 may outrank NVD's own v3.1."
        )
