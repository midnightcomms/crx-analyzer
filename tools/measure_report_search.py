"""Measure native-host paged report search against a saved benchmark database."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import statistics
import struct
import subprocess
import time

from run_catalog_benchmark import read_exact


ROOT = Path(__file__).resolve().parents[1]
QUERIES = ("", "google", "http", "cookie")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--iterations", type=int, default=5)
    args = parser.parse_args()
    if not 1 <= args.iterations <= 100:
        parser.error("iterations must be 1–100")
    work = args.work_dir.resolve()
    database = work / "home/.local/share/crx-local-analyzer/reports.sqlite3"
    if not database.is_file():
        parser.error(f"Report database not found: {database}")
    profile = "release" if args.release else "debug"
    binary = ROOT / f"target/{profile}/crx-local-host"
    if not binary.is_file():
        parser.error(f"Native host not found: {binary}")
    process = subprocess.Popen(
        [str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env={**os.environ, "HOME": str(work / "home")},
    )
    assert process.stdin is not None and process.stdout is not None
    results = []
    sequence = 0
    try:
        for query in QUERIES:
            durations = []
            response_bytes = 0
            returned = 0
            more = False
            for _ in range(args.iterations):
                sequence += 1
                request = json.dumps({"request_id": str(sequence),
                                      "operation": "list_reports", "query": query,
                                      "data": {"kind": "static_analysis", "limit": 25,
                                               "offset": 0}}).encode()
                started = time.perf_counter()
                process.stdin.write(struct.pack("=I", len(request)) + request)
                process.stdin.flush()
                deadline = time.monotonic() + 30
                length = struct.unpack("=I", read_exact(process.stdout.fileno(), 4, deadline))[0]
                if not 0 < length <= 1024 * 1024:
                    raise ValueError(f"Invalid response length: {length}")
                response = json.loads(read_exact(process.stdout.fileno(), length, deadline))
                durations.append((time.perf_counter() - started) * 1000)
                if response["request_id"] != str(sequence) or not response["ok"]:
                    raise ValueError(f"Native search failed: {response.get('error')}")
                page = response["result"]
                returned = len(page["items"])
                more = page["has_more"]
                response_bytes = length
            results.append({"query": query, "iterations": args.iterations,
                            "median_ms": round(statistics.median(durations), 3),
                            "max_ms": round(max(durations), 3),
                            "returned": returned, "has_more": more,
                            "response_bytes": response_bytes})
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    if process.returncode != 0:
        raise RuntimeError(process.stderr.read().decode(errors="replace")[-500:])
    output = {"measured_at": datetime.now(timezone.utc).isoformat(),
              "build_profile": profile, "sqlite_bytes": database.stat().st_size,
              "results": results}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, indent=2) + "\n")
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
