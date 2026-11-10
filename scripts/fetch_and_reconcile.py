"""Download KEV and NVD source data, then reconcile the two.

Usage:

    python scripts/fetch_and_reconcile.py                 # skip files already present
    python scripts/fetch_and_reconcile.py --force         # re-download everything
    python scripts/fetch_and_reconcile.py --page-size 200 # exercise pagination

The NVD API key is optional and read from the ``NVD_API_KEY`` environment
variable. It is never printed, never written to disk, and is redacted from every
error message.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from secureintel.data.nvd_client import (  # noqa: E402
    MAX_RESULTS_PER_PAGE,
    NVDAPIError,
    NVDClient,
)
from secureintel.data.dataset import (  # noqa: E402
    DEFAULT_OUTPUT_PATH,
    build_dataset,
    load_kev_catalog,
    load_nvd_kev_records,
    write_dataset,
)
from secureintel.data.reconcile import reconcile  # noqa: E402
from secureintel.models import KEVCatalog  # noqa: E402

RAW_DIR = REPO_ROOT / "data" / "raw"
KEV_PATH = RAW_DIR / "kev_catalog.json"
NVD_PAGES_DIR = RAW_DIR / "nvd_kev_pages"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--page-size",
        type=int,
        default=MAX_RESULTS_PER_PAGE,
        help="NVD resultsPerPage (1-%d). Lower values exercise pagination." % MAX_RESULTS_PER_PAGE,
    )
    parser.add_argument("--force", action="store_true", help="Re-download existing files.")
    parser.add_argument(
        "--skip-download",
        action="store_true",
        help="Reconcile whatever is already in data/raw/ without any network access.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    if not KEV_PATH.exists() or not NVD_PAGES_DIR.exists() or args.skip_download:
        if args.skip_download:
            print("Reconciling existing downloads only; no network calls will be made.")
        else:
            RAW_DIR.mkdir(parents=True, exist_ok=True)
            NVD_PAGES_DIR.mkdir(parents=True, exist_ok=True)

            client = NVDClient(api_key=os.environ.get("NVD_API_KEY"))
            print(
                f"NVD client: authenticated={client.authenticated} "
                "(the key value is never displayed)"
            )

            if args.force or not KEV_PATH.exists():
                print("Downloading CISA KEV catalog ...")
                catalog_payload = client.fetch_kev_catalog()
                KEV_PATH.write_text(
                    json.dumps(catalog_payload, indent=2), encoding="utf-8"
                )
                print(f"  wrote {KEV_PATH.name}")

            if args.force or not any(NVD_PAGES_DIR.glob("page_*.json")):
                print(
                    f"Downloading NVD hasKev records (page size {args.page_size}, "
                    "6s between requests) ..."
                )
                page_number = 0
                total = 0
                for payload in client.iter_kev_pages(args.page_size):
                    records = payload.get("vulnerabilities") or []
                    if not records and page_number:
                        break
                    start = payload.get("startIndex", 0)
                    target = NVD_PAGES_DIR / f"page_{page_number:03d}.json"
                    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                    total += len(records)
                    print(
                        f"  page {page_number}: startIndex={start} "
                        f"records={len(records)} running_total={total}"
                    )
                    page_number += 1
                print(f"  wrote {page_number} page file(s), {total} records")

    if not KEV_PATH.exists():
        print(f"error: {KEV_PATH} not found and was not downloaded", file=sys.stderr)
        return 1

    try:
        catalog = load_kev_catalog(RAW_DIR)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    try:
        nvd_records = load_nvd_kev_records(RAW_DIR)
    except FileNotFoundError as exc:
        print(f"note: {exc}", file=sys.stderr)
        nvd_records = []

    report = reconcile(catalog, nvd_records)
    print("\n--- reconciliation ---")
    print(report.summary())

    output = RAW_DIR.parent / "reconciliation_report.json"
    output.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    print(f"\nfull report: {output.relative_to(REPO_ROOT)}")

    if not nvd_records:
        # Building from the catalog alone would replace a reconciled dataset with
        # a KEV-only one. That is a broken input, not a valid dataset, so the
        # existing file is left untouched rather than overwritten.
        print(
            "\nnote: no NVD KEV records available; leaving the existing dataset "
            "untouched.",
            file=sys.stderr,
        )
        return 1

    dataset = build_dataset(catalog, nvd_records)
    dataset_path = write_dataset(dataset, DEFAULT_OUTPUT_PATH)
    print(f"\n--- dataset ---")
    print(f"records            : {dataset.record_count()}")
    print(f"schema_version     : {dataset.schema_version}")
    print(f"kev matches        : {dataset.reconciliation.matched_count}")
    print(f"discrepancies      : {dataset.reconciliation.discrepancy_counts or 'none'}")
    print(f"written            : {dataset_path.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except NVDAPIError as exc:
        # redact() has already stripped any apiKey from the message.
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
