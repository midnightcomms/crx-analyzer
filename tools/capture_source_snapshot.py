"""Capture inert UTF-8 source from a signed CRX that matches a saved report.

The archive is held in memory only. A seccomp worker verifies its Web Store
proof, extension ID, paths, and expanded-size bounds before Python reads any
members. The output is JSON data, never an executable script or CRX archive.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import urllib.parse
import urllib.request
import zipfile

MAX_CRX = 100 * 1024 * 1024
MAX_TEXT = 10 * 1024 * 1024
MAX_IMAGE_PREVIEW = 4 * 1024 * 1024
HEX_PAGE_SIZE = 4096
ALLOWED_HOSTS = {"clients2.google.com", "clients2.googleusercontent.com"}
ROOT = Path(__file__).resolve().parents[1]


def image_mime(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith(b"BM"):
        return "image/bmp"
    if data.startswith(b"\0\0\x01\0"):
        return "image/x-icon"
    return None


class RestrictedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
            raise RuntimeError("CRX redirect left allowed Google hosts")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def download(extension_id: str, browser_version: str) -> bytes:
    query = urllib.parse.urlencode({
        "response": "redirect", "prodversion": browser_version,
        "acceptformat": "crx3", "x": f"id={extension_id}&uc",
    })
    opener = urllib.request.build_opener(RestrictedRedirect)
    url = f"https://clients2.google.com/service/update2/crx?{query}"
    with opener.open(url, timeout=45) as response:
        parsed = urllib.parse.urlparse(response.url)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
            raise RuntimeError("CRX came from an unexpected host")
        data = response.read(MAX_CRX + 1)
    if len(data) > MAX_CRX:
        raise RuntimeError("CRX exceeds size limit")
    return data


def list_verified(crx: bytes, extension_id: str) -> list[dict]:
    worker = ROOT / "target/debug/crx-static-worker"
    files = []
    offset = 0
    while True:
        process = subprocess.run(
            [str(worker), "--source", extension_id, "list", str(offset)],
            input=crx, capture_output=True, timeout=40, check=False,
        )
        if process.returncode:
            raise RuntimeError(f"Static worker failed: {process.stderr.decode(errors='replace')[-300:]}")
        result = json.loads(process.stdout)
        if not result.get("ok"):
            raise RuntimeError(result.get("error", "Source verification failed"))
        page = result["source"]
        files.extend(page["files"])
        offset = page["next_offset"]
        if offset is None:
            if len(files) != page["total"]:
                raise RuntimeError("Source file count changed between pages")
            return files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--browser-version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    extension_id = report["item"]["id"]
    expected_sha256 = report["result"]["acquisition"]["sha256"]
    if len(extension_id) != 32 or any(char not in "abcdefghijklmnop" for char in extension_id):
        raise RuntimeError("Invalid extension ID in report")
    crx = download(extension_id, args.browser_version)
    digest = hashlib.sha256(crx).hexdigest()
    if digest != expected_sha256:
        raise RuntimeError("Web Store archive differs from saved report")
    files = list_verified(crx, extension_id)
    if crx[:4] != b"Cr24" or struct.unpack_from("<I", crx, 4)[0] != 3:
        raise RuntimeError("Invalid CRX3 header")
    offset = 12 + struct.unpack_from("<I", crx, 8)[0]
    sources = {}
    binary_previews = {}
    binary_mime = {}
    with zipfile.ZipFile(io.BytesIO(crx[offset:])) as archive:
        index = {item.filename: item for item in archive.infolist() if not item.is_dir()}
        if set(index) != {item["path"] for item in files}:
            raise RuntimeError("ZIP entries differ from verified inventory")
        for file in files:
            path = file["path"]
            item = index[path]
            if item.file_size != file["bytes"]:
                raise RuntimeError("ZIP size differs from verified inventory")
            file["compressed_bytes"] = item.compress_size
            file["compression"] = {zipfile.ZIP_STORED: "Stored", zipfile.ZIP_DEFLATED: "Deflated"}.get(item.compress_type, str(item.compress_type))
            file["crc32"] = f"{item.CRC:08x}"
            if item.file_size > MAX_TEXT:
                sha256 = hashlib.sha256()
                sha512 = hashlib.sha512()
                with archive.open(item) as source:
                    prefix = source.read(HEX_PAGE_SIZE)
                    sha256.update(prefix)
                    sha512.update(prefix)
                    size = len(prefix)
                    while chunk := source.read(64 * 1024):
                        size += len(chunk)
                        if size > item.file_size:
                            raise RuntimeError("ZIP entry expanded beyond verified size")
                        sha256.update(chunk)
                        sha512.update(chunk)
                if size != item.file_size:
                    raise RuntimeError("ZIP entry ended before verified size")
                file["sha256"] = sha256.hexdigest()
                file["sha512"] = sha512.hexdigest()
                binary_previews[path] = prefix.hex()
                continue
            with archive.open(item) as source:
                data = source.read(MAX_TEXT + 1)
                if len(data) > MAX_TEXT or source.read(1):
                    raise RuntimeError("ZIP entry expanded beyond limit")
            if len(data) != item.file_size:
                raise RuntimeError("ZIP entry ended before verified size")
            file["sha256"] = hashlib.sha256(data).hexdigest()
            file["sha512"] = hashlib.sha512(data).hexdigest()
            if b"\0" not in data:
                try:
                    sources[path] = data.decode("utf-8")
                    continue
                except UnicodeDecodeError:
                    pass
            mime = image_mime(data[:16])
            if mime:
                binary_mime[path] = mime
            retained = data if mime and len(data) <= MAX_IMAGE_PREVIEW else data[:HEX_PAGE_SIZE]
            binary_previews[path] = retained.hex()
    snapshot = {"sha256": digest, "extension_id": extension_id,
                "files": files, "sources": sources,
                "binary_previews": binary_previews, "binary_mime": binary_mime}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")))
    print(json.dumps({"files": len(files), "text_files": len(sources),
                      "binary_files": len(binary_previews), "image_previews": len(binary_mime),
                      "snapshot_bytes": args.output.stat().st_size,
                      "crx_retained": False}))


if __name__ == "__main__":
    main()
