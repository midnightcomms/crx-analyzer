"""Opt-in Linux smoke test: acquire a signed CRX, probe offline, then discard it."""

import argparse
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile


ALLOWED_HOSTS = {"clients2.google.com", "clients2.googleusercontent.com"}
ROOT = Path(__file__).resolve().parents[1]


class RestrictedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
            raise RuntimeError("CRX redirect left allowed Google hosts")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def probe(archive: Path, extension_id: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["python3", str(ROOT / "tools/linux_dynamic_probe.py"),
         "--crx", str(archive), "--id", extension_id],
        capture_output=True, text=True, timeout=65, check=False,
    )


def chrome_probe_process(archive: Path, extension_id: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["python3", str(ROOT / "tools/linux_chrome_probe.py"),
         "--crx", str(archive), "--id", extension_id],
        capture_output=True, text=True, timeout=80, check=False,
    )


def chrome_probe(archive: Path, extension_id: str) -> dict:
    process = chrome_probe_process(archive, extension_id)
    if process.returncode:
        raise RuntimeError(f"Real Chrome probe failed: {process.stderr[-1000:]}")
    return json.loads(process.stdout)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--id", default="mgijmajocgfcbeboacabfgobmjgjcoja")
    parser.add_argument("--browser-version", default="158.0.8127.107")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--real-chrome", action="store_true",
                        help="Also run the signed CRX in isolated real Chrome")
    parser.add_argument("--chrome-only", action="store_true",
                        help="Run real Chrome without the limited JavaScript-stub probe")
    args = parser.parse_args()
    if len(args.id) != 32 or any(letter not in "abcdefghijklmnop" for letter in args.id):
        parser.error("Expected a 32-character Chrome extension ID")
    query = urllib.parse.urlencode({
        "response": "redirect", "prodversion": args.browser_version,
        "acceptformat": "crx3", "x": f"id={args.id}&uc",
    })
    url = f"https://clients2.google.com/service/update2/crx?{query}"
    opener = urllib.request.build_opener(RestrictedRedirect)
    capture_started_at_ms = int(time.time() * 1000)
    with tempfile.TemporaryDirectory(prefix="crx-signed-smoke-") as temporary:
        directory = Path(temporary)
        archive = directory / "signed.crx"
        with opener.open(url, timeout=45) as response, archive.open("wb") as target:
            source_host = urllib.parse.urlparse(response.url).hostname
            if source_host not in ALLOWED_HOSTS:
                raise RuntimeError("CRX came from an unexpected host")
            total = 0
            while block := response.read(65536):
                total += len(block)
                if total > 100 * 1024 * 1024:
                    raise RuntimeError("CRX exceeds size limit")
                target.write(block)
        result = None
        if not args.chrome_only:
            successful = probe(archive, args.id)
            if successful.returncode:
                raise RuntimeError(f"Signed CRX probe failed: {successful.stderr[-800:]}")
            result = json.loads(successful.stdout)
            if not result["signature_verified"] or not result["webstore_proof_verified"]:
                raise AssertionError("CRX verification was not confirmed")
            if result["network_probe"]["connected"] or result["network_interfaces"] != ["lo"]:
                raise AssertionError("Offline network containment was not confirmed")
        wrong_id = "a" * 32 if args.id != "a" * 32 else "b" * 32
        if result:
            mismatch = probe(archive, wrong_id)
            if mismatch.returncode == 0 or "CRX verification failed" not in mismatch.stderr:
                raise AssertionError("Wrong extension ID was not rejected")
        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w") as synthetic:
            synthetic.writestr("manifest.json", '{"name":"unsigned","version":"1"}')
        unsigned = directory / "unsigned.crx"
        unsigned.write_bytes(b"Cr24" + struct.pack("<II", 3, 1) + b"\x00" + zip_buffer.getvalue())
        if result:
            rejected = probe(unsigned, args.id)
            if rejected.returncode == 0 or "CRX verification failed" not in rejected.stderr:
                raise AssertionError("Unsigned archive was not rejected")
        chrome_result = chrome_probe(archive, args.id) if args.real_chrome or args.chrome_only else None
        if chrome_result and (result and chrome_result["archive_sha256"] != result["archive_sha256"]
                              or chrome_result["source_extension_id"] != args.id
                              or chrome_result["network_probe"]["connected"]):
            raise AssertionError("Real Chrome result did not match the signed archive and isolation checks")
        if chrome_result:
            chrome_mismatch = chrome_probe_process(archive, wrong_id)
            chrome_unsigned = chrome_probe_process(unsigned, args.id)
            if (chrome_mismatch.returncode == 0 or "CRX verification failed" not in chrome_mismatch.stderr
                    or chrome_unsigned.returncode == 0 or "CRX verification failed" not in chrome_unsigned.stderr):
                raise AssertionError("Real Chrome wrapper did not reject invalid CRX identity")
        evidence = {
            "captured_at": datetime.fromtimestamp(capture_started_at_ms / 1000, timezone.utc).isoformat(),
            "captured_at_ms": capture_started_at_ms,
            "completed_at_ms": int(time.time() * 1000),
            "extension_id": args.id,
            "source_host": source_host,
            "downloaded_bytes": total,
            "temporary_crx_retained": False,
        }
        if result:
            evidence["wrong_id_rejected"] = True
            evidence["unsigned_archive_rejected"] = True
            evidence["probe"] = result
        if chrome_result:
            evidence["chrome_probe"] = chrome_result
            evidence["chrome_wrong_id_rejected"] = True
            evidence["chrome_unsigned_archive_rejected"] = True
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"downloaded_bytes": total,
                      "scripts_executed": result["scripts_executed"] if result else None,
                      "attempts": len(result["attempts"]) if result else None,
                      "wrong_id_rejected": True if result else None,
                      "unsigned_archive_rejected": True if result else None,
                      "temporary_crx_retained": False,
                      "real_chrome_requests": len(chrome_result["requests"]) if chrome_result else None}))


if __name__ == "__main__":
    main()
