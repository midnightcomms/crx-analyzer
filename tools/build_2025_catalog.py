"""Build the dated 1,000-entry catalog from the pinned public CSV export.

Usage: python3 tools/build_2025_catalog.py "Mini extension stats-20250105.csv"
"""

import csv
import hashlib
import json
from pathlib import Path
import re
import sys


SOURCE_SHA256 = "0d4703f196a34bdeb82842d2b5f04a273aa39cb9bec8c53cf85eb8c1aee5cd74"
SOURCE_URL = (
    "https://github.com/LikoHD/chrome-extentions-list/blob/"
    "6adc8037be29397103772f5ae69618beecc448fa/data/"
    "Mini%20extension%20stats-20250105.csv"
)
OUTPUT = Path(__file__).resolve().parents[1] / "catalog-snapshots/top-1000-2025-01-05.json"


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: build_2025_catalog.py SOURCE_CSV")
    source = Path(sys.argv[1])
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    if digest != SOURCE_SHA256:
        raise SystemExit(f"Source CSV SHA-256 mismatch: {digest}")

    candidates = []
    with source.open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            extension_id = row["id"]
            name = row["name"].strip()
            publisher = row["author"].strip()
            try:
                users = int(row["userCount"])
            except (TypeError, ValueError):
                continue
            if (
                not re.fullmatch(r"[a-p]{32}", extension_id or "")
                or not name
                or len(name.encode()) > 200
                or len(publisher.encode()) > 200
                or users < 0
            ):
                continue
            candidates.append((users, extension_id, name, publisher))

    candidates.sort(key=lambda row: (-row[0], row[1]))
    selected = candidates[:1000]
    if len(selected) < 1000 or len({row[1] for row in selected}) != 1000:
        raise SystemExit("Source did not yield 1,000 distinct valid extensions")
    items = [
        {"rank": rank, "id": extension_id, "name": name, "users": users,
         "publisher": publisher or None}
        for rank, (users, extension_id, name, publisher) in enumerate(selected, 1)
    ]
    snapshot = {
        "source_url": SOURCE_URL,
        "captured_at": "2025-01-05T00:00:00Z",
        "capture_precision": "day; midnight is a normalized placeholder",
        "source_csv_sha256": SOURCE_SHA256,
        "ranking_method": "descending reported userCount, ID ascending for ties",
        "items": items,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(items)} entries to {OUTPUT}; rank 1000 has {selected[-1][0]} users")


if __name__ == "__main__":
    main()
