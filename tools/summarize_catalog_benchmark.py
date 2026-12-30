"""Validate a local catalog batch and write a compact reproducible summary."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import statistics


ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def failure_group(error: str) -> str:
    if error == "Web Store returned no CRX for this extension":
        return "archive_unavailable"
    if error.startswith(("CRX retrieval failed:", "CRX read failed:")):
        return "transport_error"
    if error == "CRX exceeds size limit":
        return "download_size_limit"
    if error.startswith("Static worker was killed (SIGKILL)"):
        return "worker_killed"
    if error == "Archive expanded size exceeds limit":
        return "expanded_size_limit"
    if error == "Archive has too many entries":
        return "entry_count_limit"
    return "other"


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * fraction))]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--events-out", type=Path)
    parser.add_argument("--require-done", action="store_true")
    parser.add_argument("--expected-total", type=int)
    args = parser.parse_args()
    work = args.work_dir.resolve()
    state = json.loads((work / "state.json").read_text())
    runner_summary = json.loads((work / "summary.json").read_text())
    events = [json.loads(line) for line in (work / "events.jsonl").read_text().splitlines()]
    indices = [event["index"] for event in events]
    if len(indices) != len(set(indices)):
        raise ValueError("Benchmark event log repeats an item index")
    event_by_index = {event["index"]: event for event in events}
    durations = [event["seconds"] for event in events]
    database = work / "home/.local/share/crx-local-analyzer/reports.sqlite3"
    profile = state.get("build_profile", "debug")
    host_binary = ROOT / f"target/{profile}/crx-local-host"
    worker_binary = ROOT / f"target/{profile}/crx-static-worker"
    failures = Counter()
    states = Counter()
    ids = set()
    valid_reports = 0
    successful_crx_bytes = 0
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise ValueError(f"SQLite integrity check failed: {integrity}")
        items = connection.execute(
            "SELECT item_index,item_json,report_id,state,error FROM job_items "
            "WHERE job_id=? ORDER BY item_index", (state["job_id"],))
        for expected_index, (index, item_json, report_id, item_state, error) in enumerate(items):
            if index != expected_index:
                raise ValueError("Batch item indexes are not contiguous")
            item = json.loads(item_json)
            event = event_by_index.get(index)
            if event is not None and event["name"] != item["name"]:
                raise ValueError(f"Event for item {index} has a different name")
            if item_state in ("complete", "failed"):
                if event is None:
                    raise ValueError(f"Finished item {index} has no benchmark event")
                if bool(event.get("error")) != (item_state == "failed"):
                    raise ValueError(f"Event for item {index} disagrees with saved state")
                if item_state == "failed" and event["error"] != error:
                    raise ValueError(f"Event for item {index} has a different failure")
                if item_state == "complete" and event["report_id"] != report_id:
                    raise ValueError(f"Event for item {index} has a different report ID")
            if item["id"] in ids:
                raise ValueError("Batch contains a duplicate extension ID")
            ids.add(item["id"])
            states[item_state] += 1
            if item_state == "failed":
                failures[error or "Unspecified failure"] += 1
            if item_state == "complete":
                row = connection.execute(
                    "SELECT report_json FROM reports WHERE id=?", (report_id,)).fetchone()
                if not row:
                    raise ValueError(f"Completed item {index} has no saved report")
                report = json.loads(row[0])
                analysis = report["result"]["analysis"]
                if not (
                    report["kind"] == "static_analysis"
                    and report["report_schema_version"] == 1
                    and report["item"] == item
                    and report["item"]["source"] == state["catalog_source"]
                    and isinstance(report.get("captured_at_ms"), int)
                    and isinstance(report.get("completed_at_ms"), int)
                    and report["captured_at_ms"] <= analysis["analysis_started_at_ms"]
                    <= analysis["analysis_completed_at_ms"] <= report["completed_at_ms"]
                    and analysis["extension_id"] == item["id"]
                    and analysis["signature_verified"]
                    and analysis["webstore_proof_verified"]
                ):
                    raise ValueError(f"Saved report for item {index} failed provenance checks")
                valid_reports += 1
                successful_crx_bytes += report["result"]["acquisition"]["bytes"]
        total = sum(states.values())
        if total != runner_summary["total"]:
            raise ValueError("Saved item count differs from runner summary")
        if args.expected_total is not None and total != args.expected_total:
            raise ValueError(f"Expected {args.expected_total} items, found {total}")
        if any(index < 0 or index >= total for index in indices):
            raise ValueError("Benchmark event index is outside the saved batch")
        if connection.execute("SELECT count(*) FROM reports").fetchone()[0] != valid_reports:
            raise ValueError("Report count differs from completed item count")
    done = states["pending"] + states["running"] == 0
    if args.require_done and not done:
        raise ValueError(f"Batch is incomplete: {states['pending']} pending, {states['running']} running")
    if (states["complete"], states["failed"], states["pending"], states["running"]) != (
        runner_summary["complete"], runner_summary["failed"],
        runner_summary["pending"], runner_summary["running"]
    ):
        raise ValueError("Saved batch counts differ from runner summary")
    failure_groups = Counter()
    for error, count in failures.items():
        failure_groups[failure_group(error)] += count
    result = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "catalog_sha256": state["catalog_sha256"],
        "catalog_source": state["catalog_source"],
        "browser_version": state["browser_version"],
        "build_profile": profile,
        "inputs_sha256": {
            "catalog": state["catalog_sha256"],
            "cargo_lock": sha256(ROOT / "Cargo.lock"),
            "host_binary": sha256(host_binary),
            "worker_binary": sha256(worker_binary),
            "benchmark_runner": sha256(ROOT / "tools/run_catalog_benchmark.py"),
        },
        "total": total,
        "complete": states["complete"],
        "failed": states["failed"],
        "pending": states["pending"],
        "running": states["running"],
        "done": done,
        "failure_categories": dict(failures.most_common()),
        "failure_groups": dict(failure_groups.most_common()),
        "timed_items": len(events),
        "step_seconds_total": round(sum(durations), 3),
        "step_seconds_median": round(statistics.median(durations), 3) if durations else None,
        "step_seconds_p90": percentile(durations, 0.9),
        "step_seconds_p95": percentile(durations, 0.95),
        "step_seconds_max": max(durations) if durations else None,
        "peak_host_and_worker_rss_kib_sampled": runner_summary[
            "peak_host_and_worker_rss_kib_sampled"],
        "sqlite_bytes": database.stat().st_size,
        "sqlite_integrity": integrity,
        "verified_reports": valid_reports,
        "successful_crx_bytes": successful_crx_bytes,
        "notes": [
            "Per-item timings exclude the configured delay and any gaps between invocations.",
            "Sampled RSS can miss short-lived peaks.",
            "Only successful report CRX sizes are counted; total network transfer was not measured.",
        ],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    if args.events_out:
        args.events_out.parent.mkdir(parents=True, exist_ok=True)
        public_events = [
            {"rank": event["index"] + 1, "name": event["name"],
             "seconds": event["seconds"],
             "status": "failed" if event.get("error") else "complete",
             "error": event.get("error")}
            for event in sorted(events, key=lambda value: value["index"])
        ]
        args.events_out.write_text(
            "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in public_events))
    print(f"Validated {total} distinct items: {states['complete']} reports, "
          f"{states['failed']} failures, {states['pending']} pending")


if __name__ == "__main__":
    main()
