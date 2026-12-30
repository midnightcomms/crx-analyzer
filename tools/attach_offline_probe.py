"""Attach a separately captured Linux offline probe to a matching static example."""

import argparse
import hashlib
import json
from pathlib import Path
import uuid


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--example-dir", type=Path, required=True)
    parser.add_argument("--probe-evidence", type=Path, required=True)
    parser.add_argument("--new-report-id", action="store_true",
                        help="Allocate a new saved-report ID for a refreshed combined example")
    args = parser.parse_args()
    report_path = args.example_dir / "report.json"
    capture_path = args.example_dir / "capture.json"
    report = json.loads(report_path.read_text())
    capture = json.loads(capture_path.read_text())
    evidence = json.loads(args.probe_evidence.read_text())
    probe = evidence.get("probe")
    chrome = evidence.get("chrome_probe")
    archive_hash = report["result"]["acquisition"]["sha256"]
    extension_id = report["item"]["id"]
    if (report["kind"] != "static_analysis"
            or report["result"]["analysis"]["sha256"] != archive_hash
            or report["result"]["analysis"]["extension_id"] != extension_id
            or not report["result"]["analysis"]["signature_verified"]
            or not report["result"]["analysis"]["webstore_proof_verified"]
            or evidence["extension_id"] != extension_id
            or not (probe or chrome)
            or evidence["temporary_crx_retained"] is not False):
        raise ValueError("Static report and offline probe do not share a verified CRX identity")
    if probe:
        if (probe.get("extension_id") != extension_id
                or probe.get("archive_sha256") != archive_hash
                or probe.get("signature_verified") is not True
                or probe.get("webstore_proof_verified") is not True):
            raise ValueError("Stub probe did not match the verified archive")
        probe["captured_at_ms"] = evidence["captured_at_ms"]
        probe["source_host"] = evidence["source_host"]
        probe["crx_bytes"] = evidence["downloaded_bytes"]
        probe["temporary_crx_retained"] = False
        report["result"]["dynamic_probe"] = probe
    if chrome:
        sandbox = chrome.get("chrome_sandbox_status", "")
        if (chrome.get("archive_sha256") != archive_hash
                or chrome.get("source_extension_id") != extension_id
                or chrome.get("extension_id_in_sandbox") != extension_id
                or chrome.get("extension_id_matches_source") is not True
                or chrome.get("signature_verified") is not True
                or chrome.get("webstore_proof_verified") is not True
                or chrome.get("network_interfaces") != ["lo"]
                or chrome.get("network_probe") != {"connected": False, "error": "ENETUNREACH"}
                or "Seccomp-BPF sandbox\tYes" not in sandbox
                or chrome.get("temporary_crx_retained") is not False):
            raise ValueError("Real Chrome probe did not match the verified offline archive")
        chrome["captured_at_ms"] = evidence["captured_at_ms"]
        report["result"]["chrome_probe"] = chrome
    report["completed_at_ms"] = max(report["completed_at_ms"], evidence["completed_at_ms"])
    if args.new_report_id:
        capture["report_id"] = str(uuid.uuid4())
    encoded = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if len(encoded.encode()) > 950_000:
        raise ValueError("Combined report exceeds the local store limit")
    report_path.write_text(encoded)
    capture["report_sha256"] = hashlib.sha256(encoded.encode()).hexdigest()
    if probe:
        capture["offline_probe"] = {
            "captured_at_ms": evidence["captured_at_ms"],
            "completed_at_ms": evidence["completed_at_ms"],
            "archive_sha256": archive_hash,
            "scripts_selected": len(probe["scripts_selected"]),
            "scripts_executed": len(probe["scripts_executed"]),
            "api_attempts": len(probe["attempts"]),
            "crx_archive_retained": False,
        }
    if chrome:
        capture["real_chrome_probe"] = {
            "captured_at_ms": evidence["captured_at_ms"],
            "completed_at_ms": chrome["analysis_completed_at_ms"],
            "archive_sha256": archive_hash,
            "extension_id_preserved": chrome["extension_id_matches_source"],
            "parsed_scripts": len(chrome["extension_scripts_parsed"]),
            "external_http_attempts": len([item for item in chrome["requests"]
                                            if item["url"].startswith(("http://", "https://"))
                                            and not item["url"].startswith("http://127.0.0.1:")]),
            "crx_archive_retained": False,
        }
    capture_path.write_text(json.dumps(capture, indent=2) + "\n")
    preview_path = args.example_dir / "report-preview-data.js"
    preview_path.write_text("// Generated from report.json for the local file preview.\n"
                            + f"window.__CRX_LOCAL_PREVIEW_ID = {json.dumps(capture['report_id'])};\n"
                            + "window.__CRX_LOCAL_PREVIEW_REPORT = "
                            + json.dumps(report, ensure_ascii=True, separators=(",", ":")) + ";\n")
    print(json.dumps({"report_id": capture["report_id"], "archive_sha256": archive_hash,
                      "scripts_executed": len(probe["scripts_executed"]) if probe else None,
                      "api_attempts": len(probe["attempts"]) if probe else None,
                      "real_chrome_requests": len(chrome["requests"]) if chrome else None,
                      "report_bytes": len(encoded.encode())}))


if __name__ == "__main__":
    main()
