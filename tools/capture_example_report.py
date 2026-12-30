"""Capture one real Web Store CRX report using the local native host.

The host acquires a temporary CRX and discards it after isolated analysis. This
script retains only the report JSON and capture metadata in the output folder.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import uuid

from run_catalog_benchmark import read_exact


ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--id", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--store-url", required=True)
    parser.add_argument("--publisher", help="Publisher label observed on the store listing")
    parser.add_argument("--developer-name", help="Developer name observed on the store listing")
    parser.add_argument("--browser-version", required=True)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    if len(args.id) != 32 or any(letter not in "abcdefghijklmnop" for letter in args.id):
        parser.error("Expected a 32-character Chrome extension ID")
    profile = "release" if args.release else "debug"
    host_binary = ROOT / f"target/{profile}/crx-local-host"
    worker_binary = ROOT / f"target/{profile}/crx-static-worker"
    if not host_binary.is_file() or not worker_binary.is_file():
        parser.error(f"Build target/{profile} host and worker first")

    with tempfile.TemporaryDirectory(prefix="crx-example-capture-") as home:
        process = subprocess.Popen(
            [str(host_binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env={**os.environ, "HOME": home},
        )
        assert process.stdin is not None and process.stdout is not None
        sequence = 0

        def call(operation: str, data: dict, **fields) -> dict:
            nonlocal sequence
            sequence += 1
            request = json.dumps({"request_id": str(sequence), "operation": operation,
                                  "data": data, **fields}, ensure_ascii=False).encode()
            process.stdin.write(struct.pack("=I", len(request)) + request)
            process.stdin.flush()
            # Acquisition + the full worker deadline + framing/finalization.
            deadline = time.monotonic() + 180
            length = struct.unpack("=I", read_exact(process.stdout.fileno(), 4, deadline))[0]
            if not 0 < length <= 1024 * 1024:
                raise ValueError(f"Invalid native response length: {length}")
            response = json.loads(read_exact(process.stdout.fileno(), length, deadline))
            if response.get("request_id") != str(sequence) or not response.get("ok"):
                raise RuntimeError(response.get("error") or "Native response failed")
            return response["result"]

        captured_at_ms = int(time.time() * 1000)
        report_id = str(uuid.uuid4())
        started = time.monotonic()
        item = {"id": args.id, "name": args.name}
        if args.publisher or args.developer_name:
            item.update({"developer_source": args.store_url,
                         "developer_captured_at_ms": captured_at_ms})
            if args.publisher:
                item["publisher"] = args.publisher
            if args.developer_name:
                item["developer_name"] = args.developer_name
        try:
            call("analyze_and_save", {"item": item,
                                      "report_id": report_id,
                                      "captured_at_ms": captured_at_ms},
                 extension_id=args.id, browser_version=args.browser_version)
            report = call("get_report", {"id": report_id})
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.returncode != 0:
            raise RuntimeError(process.stderr.read().decode(errors="replace")[-500:])

    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / "report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    metadata = {
        "captured_at": datetime.fromtimestamp(captured_at_ms / 1000, timezone.utc).isoformat(),
        "store_url": args.store_url,
        "browser_version": args.browser_version,
        "build_profile": profile,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "report_id": report_id,
        "report_sha256": sha256(report_path),
        "host_binary_sha256": sha256(host_binary),
        "worker_binary_sha256": sha256(worker_binary),
        "crx_archive_retained": False,
    }
    (out / "capture.json").write_text(json.dumps(metadata, indent=2) + "\n")
    analysis = report["result"]["analysis"]
    print(json.dumps({"out_dir": str(out), "elapsed_seconds": metadata["elapsed_seconds"],
                      "version": analysis["version"], "urls": len(analysis["urls"]),
                      "permissions": len(analysis["permissions"]),
                      "libraries": len(analysis["libraries"]),
                      "signature_verified": analysis["signature_verified"],
                      "webstore_proof_verified": analysis["webstore_proof_verified"]}))


if __name__ == "__main__":
    main()
