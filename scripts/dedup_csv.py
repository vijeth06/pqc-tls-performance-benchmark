#!/usr/bin/env python3
"""
Deduplicate raw benchmark CSV to remove duplicate run_ids.
Removes 19 extra duplicate rows, keeping the first occurrence of each run_id.
"""

import csv
import sys
from pathlib import Path

CSV_PATH = Path(__file__).resolve().parent.parent / "data" / "raw" / "benchmark_results.csv"


def deduplicate_csv(csv_path: Path) -> int:
    if not csv_path.exists():
        print(f"CSV not found: {csv_path}")
        return 0

    with open(csv_path, "r", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames
        rows = list(reader)

    before = len(rows)
    seen = set()
    unique_rows = []
    duplicates_removed = 0

    for row in rows:
        run_id = row.get("run_id", "")
        if run_id in seen:
            duplicates_removed += 1
            continue
        seen.add(run_id)
        unique_rows.append(row)

    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(unique_rows)

    print(f"Before: {before} rows")
    print(f"After:  {len(unique_rows)} rows")
    print(f"Removed {duplicates_removed} duplicate rows")
    return duplicates_removed


if __name__ == "__main__":
    removed = deduplicate_csv(CSV_PATH)
    sys.exit(0 if removed >= 0 else 1)
