"""Capture 1,000 public ranked Chrome listings into a local catalog JSON file.

The script fetches only public ranking pages and the first 64 KiB of each
listing detail page. Its cache makes interrupted collection resumable. The
extension and native analysis host never run this script or query this site.
"""

import argparse
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import html
import json
from pathlib import Path
import re
import time
import urllib.error
import urllib.parse
import urllib.request


BASE = "https://www.pluginstats.com"
RANKING_URL = f"{BASE}/marketplaces/chrome/most-installed"
ID_PATTERN = re.compile(r"https://chromewebstore\.google\.com/detail/[^\"<> ]+/([a-p]{32})")
USER_PATTERN = re.compile(r"([\d,.]+)\s*([KMB]?)", re.IGNORECASE)
DETAIL_BYTES = 65_536


def plain_text(fragment: str) -> str:
    return html.unescape(re.sub(r"<[^>]*>", " ", fragment)).strip()


def parse_users(value: str) -> int | None:
    match = USER_PATTERN.search(value)
    if not match:
        return None
    multiplier = {"": 1, "K": 1_000, "M": 1_000_000, "B": 1_000_000_000}
    return int(Decimal(match[1].replace(",", "")) * multiplier[match[2].upper()])


def ranking_rows(document: str, page: int) -> list[dict]:
    table = re.search(r"<tbody\b[^>]*>(.*?)</tbody>", document, re.DOTALL)
    if not table:
        raise ValueError(f"Ranking page {page} has no table body")
    rows = []
    for row in re.findall(r"<tr\b.*?</tr>", table[1], re.DOTALL):
        cells = re.findall(r"<td\b[^>]*>(.*?)</td>", row, re.DOTALL)
        if len(cells) < 4:
            raise ValueError(f"Ranking page {page} has an incomplete table row")
        rank = int(plain_text(cells[0]))
        links = re.findall(r'<a\b[^>]*href="([^"]+)"[^>]*>(.*?)</a>', cells[1], re.DOTALL)
        extension_links = [(url, plain_text(label)) for url, label in links
                           if url.startswith("/plugins/chrome/")]
        if len(extension_links) != 1:
            raise ValueError(f"Rank {rank} lacks one Chrome listing link")
        detail_path, name = extension_links[0]
        publishers = [plain_text(label) for url, label in links
                      if url.startswith("/companies/")]
        if not name or len(name.encode()) > 200:
            raise ValueError(f"Rank {rank} has an invalid name")
        publisher = publishers[0] if publishers and len(publishers[0].encode()) <= 200 else None
        rows.append({"rank": rank, "name": name, "users": parse_users(plain_text(cells[3])),
                     "publisher": publisher,
                     "detail_url": BASE + urllib.parse.quote(
                         urllib.parse.unquote(html.unescape(detail_path)), safe="/")})
    expected = list(range((page - 1) * 50 + 1, page * 50 + 1))
    if [item["rank"] for item in rows] != expected:
        raise ValueError(f"Ranking page {page} does not contain ranks {expected[0]}–{expected[-1]}")
    return rows


class Fetcher:
    def __init__(self, cache: Path, delay_ms: int):
        self.cache = cache
        self.delay = delay_ms / 1000
        self.last_request = 0.0
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)

    def get(self, url: str, limit: int) -> tuple[bytes, str]:
        key = hashlib.sha256(url.encode()).hexdigest()
        path = self.cache / f"{key}-{limit}.html"
        if path.exists():
            return path.read_bytes(), datetime.fromtimestamp(
                path.stat().st_mtime, timezone.utc).isoformat()
        for attempt in range(4):
            wait = self.delay - (time.monotonic() - self.last_request)
            if wait > 0:
                time.sleep(wait)
            self.last_request = time.monotonic()
            request = urllib.request.Request(
                url, headers={"User-Agent": "Mozilla/5.0 (CRX Local Analyzer catalog research)",
                              "Range": f"bytes=0-{limit - 1}"})
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    body = response.read(limit)
                if not body:
                    raise ValueError(f"Empty response from {url}")
                path.write_bytes(body)
                return body, datetime.now(timezone.utc).isoformat()
            except (urllib.error.URLError, TimeoutError, ValueError):
                if attempt == 3:
                    raise
                time.sleep(2 ** attempt)
        raise AssertionError("unreachable")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--delay-ms", type=int, default=500)
    parser.add_argument("--overrides", type=Path,
                        help="Reviewed Web Store IDs for ranking detail pages that cannot be fetched")
    args = parser.parse_args()
    if args.delay_ms < 0:
        parser.error("delay-ms must be nonnegative")
    fetcher = Fetcher(args.cache_dir, args.delay_ms)
    overrides = json.loads(args.overrides.read_text()) if args.overrides else {}
    retrieved_at = []
    items = []
    ranking_pages = []
    for page in range(1, 21):
        url = RANKING_URL if page == 1 else f"{RANKING_URL}?page={page}"
        body, fetched_at = fetcher.get(url, 2_000_000)
        retrieved_at.append(fetched_at)
        rows = ranking_rows(body.decode("utf-8"), page)
        items.extend(rows)
        ranking_pages.append({"page": page, "url": url,
                              "sha256": hashlib.sha256(body).hexdigest(),
                              "fetched_at": fetched_at})
        print(f"Ranking page {page}/20: {len(rows)} entries", flush=True)
    if len(items) != 1000:
        raise ValueError("Ranking pages did not yield exactly 1,000 entries")

    ids = set()
    for index, item in enumerate(items, 1):
        override = overrides.get(str(index))
        if override:
            if override["name"] != item["name"]:
                raise ValueError(f"Rank {index} override name does not match the ranking")
            match = ID_PATTERN.search(override["webstore_url"])
            if not match or match[1] != override["id"]:
                raise ValueError(f"Rank {index} override lacks a matching Web Store URL")
            extension_id = override["id"]
            item["override_webstore_url"] = override["webstore_url"]
        else:
            body, fetched_at = fetcher.get(item["detail_url"], DETAIL_BYTES)
            retrieved_at.append(fetched_at)
            # The first store link is the listing's schema.org URL. Later links
            # can belong to "similar extensions" and must not identify this item.
            match = ID_PATTERN.search(body.decode("utf-8", "ignore"))
            if not match:
                raise ValueError(f"Rank {index} has no official Web Store ID")
            extension_id = match[1]
            item["detail_prefix_sha256"] = hashlib.sha256(body).hexdigest()
        if extension_id in ids:
            raise ValueError(f"Duplicate Web Store ID at rank {index}: {extension_id}")
        ids.add(extension_id)
        item["id"] = extension_id
        if index % 25 == 0:
            print(f"Resolved IDs: {index}/1000", flush=True)

    started_at = min(retrieved_at)
    finished_at = max(retrieved_at)
    result = {
        "source_url": RANKING_URL,
        "captured_at": finished_at,
        "retrieval_started_at": started_at,
        "retrieval_finished_at": finished_at,
        "source_method": "PluginStats public most-installed ranking, first 20 pages, 50 rows each",
        "source_limitations": [
            "Provider tracks a subset of Chrome Web Store listings; this is the top 1,000 among its tracked listings.",
            "Displayed user counts are rounded; rank order is supplied by the provider.",
            "Listing observations may precede the retrieval time; pages were fetched over a time window.",
        ],
        "ranking_pages": ranking_pages,
        "manual_webstore_overrides": len(overrides),
        "items": items,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    output = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if len(output.encode()) > 800_000:
        raise ValueError("Catalog exceeds the extension UI import limit")
    args.out.write_text(output, encoding="utf-8")
    print(f"Wrote {len(items)} entries to {args.out}", flush=True)


if __name__ == "__main__":
    main()
