"""Build and persist the normalized vulnerability dataset.

This module turns the downloaded source payloads under ``data/raw/`` into one
distributable artifact, ``data/vulnerabilities.json``.

Headline CVSS selection policy
------------------------------

When several CVSS measurements exist for one CVE, the dataset exposes one of
them as the *headline* via the computed ``preferred_cvss`` field. The order is:

    CVSS v4.0  >  CVSS v3.1  >  CVSS v3.0  >  CVSS v2.0

This is a **display policy, not an assertion about authority**. Three points
matter when reading it:

* Scores from different CVSS versions are never compared, ranked against one
  another, or averaged. The scales are not commensurable: a v2 score of 7.5 and
  a v3.1 score of 7.5 do not describe the same level of risk. Selection is by
  specification version alone, never by numeric value.
* Preferring the newest version does not mean the newest source is more
  authoritative. Observed across the 1,739-record KEV download, all 99 records
  carrying a v4.0 score take it from a CNA as ``Secondary``, while NVD's own
  ``Primary`` analysis for those same records is v3.1. The headline therefore
  prefers a CNA-contributed v4.0 over NVD's own v3.1, purely because v4.0 is the
  current specification.
* Every measurement is retained. ``cvss_v4``, ``cvss_v3`` and ``cvss_v2`` each
  keep their version, source, metric type, score and severity, so a consumer that
  disagrees with the headline order can apply its own. ``cvss_v3`` holds v3.1
  when present and v3.0 otherwise, which is why only three slots exist for four
  revisions; a record carrying both 3.1 and 3.0 keeps the 3.1 measurement.

Determinism
-----------

The same inputs must produce byte-identical output. Three things follow from
that:

* Records are sorted by normalized CVE ID.
* No wall-clock timestamp is written. ``Provenance.nvd_retrieved_at`` is
  therefore left ``None``; it is a property of a fetch, not of the data.
* ``KEVEntry.remediation_overdue`` is excluded. It is computed against
  ``date.today()``, so the same catalog would otherwise serialize differently on
  a different day. It remains available on the model for live use and is
  recomputable from ``kev.due_date``.

Safe writing
------------

``write_dataset`` writes to a temporary file in the destination directory and
renames it into place with ``os.replace``. A run that fails partway therefore
leaves the previous dataset intact rather than a truncated one.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field, model_validator

from secureintel.models import KEVCatalog, Vulnerability
from secureintel.data.reconcile import (
    index_nvd_records,
    merge_all,
    reconcile,
)

#: Bumped when the on-disk shape changes incompatibly. Consumers should check it.
DATASET_SCHEMA_VERSION = 1

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_RAW_DIR = REPO_ROOT / "data" / "raw"
DEFAULT_OUTPUT_PATH = REPO_ROOT / "data" / "vulnerabilities.json"

#: The KEV-scoped download. The sibling ``nvd_page_*.json`` files are an
#: unfiltered probe sample of the oldest CVEs in the database; they are excluded
#: because they are not part of this dataset's population and share no CVE IDs
#: with the catalog.
NVD_KEV_PAGES_GLOB = "nvd_kev_pages/page_*.json"

#: Computed fields whose value depends on the clock and so must not be persisted.
#:
#: The ``records`` / ``__all__`` / ``kev`` path is required. Pydantic v2 does not
#: propagate a nested exclude through a list of models without ``__all__``, and it
#: does so silently: ``exclude={"kev": {...}}`` applied to the Dataset left the
#: field in every record, which would have made the artifact change with the date.
#: ``test_volatile_fields_are_not_serialized`` guards this.
_VOLATILE_FIELDS: dict = {"records": {"__all__": {"kev": {"remediation_overdue"}}}}


class DatasetSource(BaseModel):
    """Which upstream snapshot the dataset was built from."""

    kev_catalog_version: str
    kev_catalog_released_at: Optional[str] = None
    nvd_endpoint: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_filter: str = "hasKev"


class DatasetReconciliation(BaseModel):
    """A compact summary of how the two sources lined up.

    Carried inside the dataset so the artifact is self-describing: a consumer
    can tell whether it was built from consistent inputs without consulting a
    separate report.
    """

    kev_entry_count: int
    nvd_record_count: int
    matched_count: int
    only_in_kev_count: int
    only_in_nvd_count: int
    nvd_duplicate_ids: list[str] = Field(default_factory=list)
    discrepancy_counts: dict[str, int] = Field(default_factory=dict)


class Dataset(BaseModel):
    """The normalized dataset as persisted to ``data/vulnerabilities.json``."""

    schema_version: int = DATASET_SCHEMA_VERSION
    source: DatasetSource
    reconciliation: DatasetReconciliation
    records: list[Vulnerability]

    @model_validator(mode="after")
    def _records_are_sorted_and_unique(self) -> "Dataset":
        """Reject unsorted or duplicated records.

        The file is generated, so a hand-edited reordering is a defect rather
        than an intent. Failing loudly keeps the reproducibility guarantee
        meaningful instead of quietly normalizing it away.
        """
        ids = [record.cve_id for record in self.records]
        if len(set(ids)) != len(ids):
            duplicates = sorted({i for i in ids if ids.count(i) > 1})
            raise ValueError(f"dataset contains duplicate CVE IDs: {duplicates[:5]}")
        if ids != sorted(ids):
            raise ValueError("dataset records are not sorted by CVE ID")
        return self

    def record_count(self) -> int:
        return len(self.records)


def load_kev_catalog(raw_dir: Path = DEFAULT_RAW_DIR) -> KEVCatalog:
    """Load and validate the CISA KEV catalog from disk."""
    path = Path(raw_dir) / "kev_catalog.json"
    if not path.exists():
        raise FileNotFoundError(
            f"{path} not found. Run scripts/fetch_and_reconcile.py to download it."
        )
    return KEVCatalog.model_validate(json.loads(path.read_text(encoding="utf-8")))


def load_nvd_kev_records(raw_dir: Path = DEFAULT_RAW_DIR) -> list[dict]:
    """Load the raw NVD ``hasKev`` page payloads from disk.

    Files are read in filename order so that pagination order is preserved and
    any duplicate identifier is detected identically on every run.
    """
    raw_dir = Path(raw_dir)
    pages = sorted(raw_dir.glob(NVD_KEV_PAGES_GLOB))
    if not pages:
        raise FileNotFoundError(
            f"no files matched {NVD_KEV_PAGES_GLOB} under {raw_dir}. "
            "Run scripts/fetch_and_reconcile.py to download them."
        )
    records: list[dict] = []
    for page in pages:
        payload = json.loads(page.read_text(encoding="utf-8"))
        for item in payload.get("vulnerabilities", []):
            if isinstance(item.get("cve"), dict):
                records.append(item["cve"])
    return records


def build_dataset(catalog: KEVCatalog, nvd_records: list[dict]) -> Dataset:
    """Join both sources into a deterministic, reconciled dataset.

    Reuses the shared projection and indexing from ``reconcile`` so the dataset
    and the reconciliation report are always derived the same way. Records are
    joined on the normalized CVE ID only; ``Vulnerability.from_sources`` refuses
    to merge two different identifiers, so no cross-CVE merge can occur. A CVE
    present in only one source is kept rather than dropped.
    """
    nvd_by_id, duplicates = index_nvd_records(nvd_records)
    report = reconcile(catalog, nvd_records)

    # merge_all emits the union of both sources, sorted by CVE ID.
    records = merge_all(catalog, nvd_by_id)

    return Dataset(
        source=DatasetSource(
            kev_catalog_version=catalog.catalog_version,
            kev_catalog_released_at=catalog.date_released.isoformat(),
        ),
        reconciliation=DatasetReconciliation(
            kev_entry_count=report.kev_entry_count,
            nvd_record_count=report.nvd_record_count,
            matched_count=report.matched_count,
            only_in_kev_count=report.only_in_kev_count,
            only_in_nvd_count=report.only_in_nvd_count,
            nvd_duplicate_ids=sorted(set(duplicates)),
            discrepancy_counts=dict(report.discrepancy_counts),
        ),
        records=records,
    )


def build_dataset_from_disk(raw_dir: Path = DEFAULT_RAW_DIR) -> Dataset:
    """Load the downloaded inputs and build the dataset in one step."""
    return build_dataset(load_kev_catalog(raw_dir), load_nvd_kev_records(raw_dir))


def serialize_dataset(dataset: Dataset) -> str:
    """Render the dataset as the exact text written to disk.

    Separated from writing so the determinism guarantee can be tested without
    touching the filesystem.
    """
    return (
        json.dumps(
            dataset.model_dump(mode="json", exclude=_VOLATILE_FIELDS),
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n"
    )


def write_dataset(dataset: Dataset, path: Path = DEFAULT_OUTPUT_PATH) -> Path:
    """Write the dataset atomically.

    The payload is written to a sibling temporary file and then renamed. On
    POSIX, ``os.replace`` is atomic within a filesystem, so a reader either sees
    the previous file or the complete new one -- never a half-written mixture.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")

    try:
        with temporary.open("w", encoding="utf-8") as handle:
            handle.write(serialize_dataset(dataset))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return path
