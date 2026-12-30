"""Run a sourced catalog through the native host with durable local progress.

Linux only. The work directory holds the SQLite reports, per-item events, and
summary. Reusing the same directory resumes the batch after an interruption.
"""

import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import struct
import subprocess
import threading
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CATALOG = ROOT / "catalog-snapshots/top-1000-2025-01-05.json"
MAX_MESSAGE = 1024 * 1024


def write_json_atomic(path: Path, value: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def recorded_metrics(path: Path) -> tuple[int, float]:
    if not path.exists():
        return 0, 0.0
    data = path.read_bytes()
    if data and not data.endswith(b"\n"):
        boundary = data.rfind(b"\n") + 1
        tail = data[boundary:]
        try:
            json.loads(tail)
        except json.JSONDecodeError:
            with path.open("r+b") as events:
                events.truncate(boundary)
            data = data[:boundary]
        else:
            with path.open("ab") as events:
                events.write(b"\n")
            data += b"\n"
    events = [json.loads(line) for line in data.splitlines()]
    return len(events), sum(event["seconds"] for event in events)


def read_exact(fd: int, length: int, deadline: float) -> bytes:
    result = bytearray()
    while len(result) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise TimeoutError("Native host did not answer before the request deadline")
        chunk = os.read(fd, length - len(result))
        if not chunk:
            raise RuntimeError("Native host closed its output before replying")
        result.extend(chunk)
    return bytes(result)


class NativeHost:
    def __init__(self, home: Path, binary: Path):
        self.process = subprocess.Popen(
            [str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env={**os.environ, "HOME": str(home)},
        )
        self.sequence = 0

    def call(self, operation: str, data: dict | None = None, timeout: int = 180) -> dict:
        self.sequence += 1
        request_id = str(self.sequence)
        body = json.dumps({"request_id": request_id, "operation": operation,
                           "data": data or {}}, ensure_ascii=False).encode()
        if len(body) > MAX_MESSAGE:
            raise ValueError("Native request exceeds the 1 MiB protocol limit")
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(struct.pack("=I", len(body)) + body)
        self.process.stdin.flush()
        deadline = time.monotonic() + timeout
        fd = self.process.stdout.fileno()
        length = struct.unpack("=I", read_exact(fd, 4, deadline))[0]
        if length == 0 or length > MAX_MESSAGE:
            raise RuntimeError(f"Invalid native response length: {length}")
        response = json.loads(read_exact(fd, length, deadline))
        if response.get("request_id") != request_id:
            raise RuntimeError("Native response ID did not match the request")
        if not response.get("ok"):
            raise RuntimeError(f"{operation}: {response.get('error', 'unknown error')}")
        return response["result"]

    def close(self) -> None:
        if self.process.stdin:
            try:
                self.process.stdin.close()
            except BrokenPipeError:
                pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


def rss_kib(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (FileNotFoundError, PermissionError, ValueError):
        pass
    return 0


def process_rss_kib(pid: int) -> int:
    total = rss_kib(pid)
    try:
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    except (FileNotFoundError, PermissionError):
        children = []
    for child in children:
        total += rss_kib(int(child))
    return total


def monitor_rss(pid: int, stop: threading.Event, peak: list[int]) -> None:
    while not stop.is_set():
        peak[0] = max(peak[0], process_rss_kib(pid))
        stop.wait(0.05)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", required=True, type=Path,
                        help="Persistent local directory for reports and benchmark progress")
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--browser-version", required=True,
                        help="Installed Chrome version, e.g. 158.0.0.0")
    parser.add_argument("--max-steps", type=int, default=10,
                        help="Most items to analyze on this invocation (default: 10)")
    parser.add_argument("--delay-ms", type=int, default=500,
                        help="Delay between acquisitions (default: 500 ms)")
    parser.add_argument("--status-only", action="store_true",
                        help="Read the saved batch without acquiring a CRX")
    parser.add_argument("--release", action="store_true",
                        help="Use target/release host and worker instead of debug binaries")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("The static worker is currently contained only on Linux x86-64")
    if args.max_steps < 1 or args.max_steps > 1000 or args.delay_ms < 0:
        parser.error("max-steps must be 1–1000 and delay-ms must be nonnegative")
    profile = "release" if args.release else "debug"
    host_binary = ROOT / f"target/{profile}/crx-local-host"
    worker_binary = ROOT / f"target/{profile}/crx-static-worker"
    if not host_binary.is_file() or not worker_binary.is_file():
        build_command = "cargo build --release --bins" if args.release else "cargo build --bins"
        parser.error(f"Build the host and worker first: {build_command}")
    os.umask(0o077)
    work = args.work_dir.resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_file = (work / "runner.lock").open("a+")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        parser.error("Another benchmark runner is using this work directory")

    catalog_bytes = args.catalog.read_bytes()
    catalog_sha256 = hashlib.sha256(catalog_bytes).hexdigest()
    catalog = json.loads(catalog_bytes)
    if not 1 <= len(catalog["items"]) <= 1000:
        parser.error("Catalog must contain 1–1,000 items")
    captured_at_ms = int(datetime.fromisoformat(
        catalog["captured_at"].replace("Z", "+00:00")).timestamp() * 1000)
    state_path = work / "state.json"
    expected = {"catalog_sha256": catalog_sha256, "catalog_source": catalog["source_url"],
                "browser_version": args.browser_version}
    if state_path.exists():
        state = json.loads(state_path.read_text())
        if any(state.get(key) != value for key, value in expected.items()):
            parser.error("Work directory belongs to a different catalog or browser version")
        if state.get("build_profile", "debug") != profile:
            parser.error("Work directory belongs to a different build profile")
        job_id = str(uuid.UUID(state["job_id"]))
    else:
        if args.status_only:
            parser.error("No saved benchmark batch exists in this work directory")
        job_id = str(uuid.uuid4())
        write_json_atomic(state_path, {**expected,
                                      "job_id": job_id,
                                      "build_profile": profile,
                                      "started_at": datetime.now(timezone.utc).isoformat()})
    expected["job_id"] = job_id
    expected["build_profile"] = profile

    previous_summary = work / "summary.json"
    previous_peak = 0
    if previous_summary.exists():
        previous_peak = json.loads(previous_summary.read_text()).get(
            "peak_host_and_worker_rss_kib_sampled", 0)
    events_path = work / "events.jsonl"
    recorded_steps, recorded_seconds = recorded_metrics(events_path)

    home = work / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    host = NativeHost(home, host_binary)
    stop = threading.Event()
    peak = [previous_peak]
    sampler = threading.Thread(target=monitor_rss, args=(host.process.pid, stop, peak), daemon=True)
    sampler.start()
    invoked_at = time.monotonic()
    steps = 0
    status = None
    try:
        if args.status_only:
            status = host.call("batch_status", {"id": job_id})
            print(json.dumps({key: status[key] for key in
                              ("id", "total", "complete", "failed", "pending", "running", "done")}))
            return
        try:
            status = host.call("batch_status", {"id": job_id})
        except RuntimeError as error:
            if str(error) != "batch_status: Batch not found":
                raise
            host.call("import_catalog", {"source_url": catalog["source_url"],
                                         "captured_at_ms": captured_at_ms,
                                         "items": catalog["items"]})
            status = host.call("start_catalog_batch", {"id": job_id})
        assert status is not None
        if status["total"] != len(catalog["items"]):
            raise RuntimeError("Saved batch size does not match the catalog")

        with events_path.open("a", encoding="utf-8") as events:
            while steps < args.max_steps and not status["done"]:
                started = time.monotonic()
                status = host.call("run_batch_step", {"id": job_id,
                                                       "browser_version": args.browser_version})
                if status.get("busy"):
                    print("An item is still claimed; rerun after its 90-second lease expires.",
                          flush=True)
                    break
                last = status.get("last_item")
                if last is None:
                    break
                elapsed = round(time.monotonic() - started, 3)
                event = {"at": datetime.now(timezone.utc).isoformat(),
                         "index": last["index"], "name": last["name"],
                         "report_id": last["report_id"], "seconds": elapsed,
                         "error": last.get("error")}
                events.write(json.dumps(event, ensure_ascii=False) + "\n")
                events.flush()
                os.fsync(events.fileno())
                steps += 1
                recorded_steps += 1
                recorded_seconds += elapsed
                summary = {**expected, "total": status["total"],
                           "complete": status["complete"], "failed": status["failed"],
                           "pending": status["pending"], "running": status["running"],
                           "done": status["done"], "steps_this_run": steps,
                           "steps_recorded": recorded_steps,
                           "total_step_seconds": round(recorded_seconds, 3),
                           "mean_step_seconds": round(recorded_seconds / recorded_steps, 3),
                           "elapsed_this_run_seconds": round(time.monotonic() - invoked_at, 3),
                           "peak_host_and_worker_rss_kib_sampled": peak[0],
                           "updated_at": datetime.now(timezone.utc).isoformat()}
                write_json_atomic(work / "summary.json", summary)
                print(json.dumps({"index": last["index"], "name": last["name"],
                                  "seconds": elapsed, "error": last.get("error"),
                                  "complete": status["complete"], "failed": status["failed"]},
                                 ensure_ascii=False), flush=True)
                if not status["done"] and steps < args.max_steps:
                    time.sleep(args.delay_ms / 1000)
        print(f"Batch {job_id}: {status['complete']} complete, {status['failed']} failed, "
              f"{status['pending']} pending; files in {work}", flush=True)
    finally:
        stop.set()
        sampler.join(timeout=1)
        host.close()
        lock_file.close()


if __name__ == "__main__":
    main()
