"""Exercise isolated extraction with fixed synthetic ZIPs; no network or CRX trust bypass in the probe CLI."""

import io
import json
from pathlib import Path
import shutil
import stat
import struct
import tempfile
import zipfile

from linux_dynamic_probe import EXTRACTOR, HARNESS, runtime, sandbox_result


def synthetic_crx(manifest: dict, script_bytes: bytes, symlink: bool = False) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
        item = zipfile.ZipInfo("worker.js")
        if symlink:
            item.create_system = 3
            item.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(item, script_bytes)
    return b"Cr24" + struct.pack("<II", 3, 1) + b"\x00" + buffer.getvalue()


def isolated_attempt(payload: bytes) -> dict:
    bwrap, node = runtime()
    with tempfile.TemporaryDirectory(prefix="crx-extractor-fixture-") as temporary:
        directory = Path(temporary)
        (directory / "archive.crx").write_bytes(payload)
        shutil.copyfile(HARNESS, directory / "harness.js")
        shutil.copyfile(EXTRACTOR, directory / "extract.py")
        return sandbox_result(bwrap, node, directory, True)


def rejected(payload: bytes, expected: str) -> None:
    try:
        isolated_attempt(payload)
    except RuntimeError as error:
        if expected not in str(error):
            raise AssertionError(f"Unexpected rejection: {error}") from error
    else:
        raise AssertionError(f"Expected isolated extraction rejection: {expected}")


def main() -> None:
    manifest = {"background": {"service_worker": "worker.js"}}
    result = isolated_attempt(synthetic_crx(manifest, b"fetch('https://fixture.example/');"))
    assert result["scripts_executed"] == ["background.service_worker: worker.js"]
    assert result["attempts"][0]["url"] == "https://fixture.example/"
    assert result["network_probe"]["error"] == "ENETUNREACH"
    rejected(synthetic_crx({"background": {"service_worker": "../escape.js"}}, b"x"),
             "Invalid manifest JavaScript path")
    rejected(synthetic_crx(manifest, b"worker.js", symlink=True), "non-regular member")
    rejected(synthetic_crx(manifest, b"x" * (1024 * 1024 + 1)), "exceeds limit")
    print(json.dumps({"isolated_extraction": True, "path_traversal_rejected": True,
                      "symlink_rejected": True, "oversize_script_rejected": True,
                      "network_interfaces": result["network_interfaces"]}))


if __name__ == "__main__":
    main()
