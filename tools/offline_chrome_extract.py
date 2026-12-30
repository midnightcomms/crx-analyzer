"""Extract a verified CRX to tmpfs and run it in real offline Chrome.

This process runs only inside Bubblewrap after the seccomp worker has verified
the exact read-only archive copy, publisher proof, expected ID, and SHA-256.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import zipfile

from archive_utils import bounded_read, valid_path, MAX_FILES, MAX_MANIFEST, MAX_EXPANDED


MAX_EXTRACTED = MAX_EXPANDED
MAX_MEMBER = 20 * 1024 * 1024


def varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for index in range(10):
        if offset >= len(data):
            raise ValueError("Truncated CRX3 header")
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << (7 * index)
        if byte < 128:
            return value, offset
    raise ValueError("Invalid CRX3 header varint")


def protobuf_fields(data: bytes):
    offset = 0
    while offset < len(data):
        tag, offset = varint(data, offset)
        field, wire = tag >> 3, tag & 7
        if field == 0:
            raise ValueError("Invalid CRX3 header field")
        if wire == 2:
            length, offset = varint(data, offset)
            end = offset + length
            if end > len(data):
                raise ValueError("Truncated CRX3 header field")
            yield field, wire, data[offset:end]
            offset = end
        elif wire in (0, 1, 5):
            if wire == 0:
                _, offset = varint(data, offset)
            else:
                offset += 8 if wire == 1 else 4
                if offset > len(data):
                    raise ValueError("Truncated CRX3 header field")
        else:
            raise ValueError("Unsupported CRX3 header wire type")


def developer_key(archive_path: str, expected_id: str) -> bytes:
    with open(archive_path, "rb") as source:
        prefix = source.read(12)
        if len(prefix) != 12 or prefix[:4] != b"Cr24" or int.from_bytes(prefix[4:8], "little") != 3:
            raise ValueError("Expected a CRX3 archive")
        length = int.from_bytes(prefix[8:12], "little")
        if not 0 < length <= 8 * 1024 * 1024:
            raise ValueError("Invalid CRX3 header length")
        header = source.read(length)
        if len(header) != length:
            raise ValueError("Truncated CRX3 header")
    proof_count = 0
    for field, wire, proof in protobuf_fields(header):
        if field not in (2, 3) or wire != 2:
            continue
        proof_count += 1
        if proof_count > 64:
            raise ValueError("Too many CRX3 proofs")
        for proof_field, proof_wire, key in protobuf_fields(proof):
            if proof_field == 1 and proof_wire == 2 and key:
                digest = hashlib.sha256(key).hexdigest()[:32]
                candidate = digest.translate(str.maketrans("0123456789abcdef", "abcdefghijklmnop"))
                if candidate == expected_id:
                    return key
    raise ValueError("CRX3 developer key does not match verified extension ID")


def checked_members(items):
    if len(items) > MAX_FILES:
        raise ValueError("Archive contains too many members")
    names = set()
    total = 0
    manifest_item = None
    for item in items:
        name = item.filename[:-1] if item.is_dir() else item.filename
        if not valid_path(name) or name in names:
            raise ValueError("Archive has an unsafe or duplicate member path")
        names.add(name)
        mode = item.external_attr >> 16
        allowed = (0, stat.S_IFDIR) if item.is_dir() else (0, stat.S_IFREG)
        if stat.S_IFMT(mode) not in allowed:
            raise ValueError("Archive has a non-regular member")
        if item.file_size > MAX_MEMBER:
            raise ValueError(f"Archive member exceeds Chrome extraction limit: {name}")
        total += item.file_size
        if total > MAX_EXTRACTED:
            raise ValueError("Archive exceeds Chrome extraction limit")
        if name == "manifest.json":
            manifest_item = item
    if manifest_item is None or manifest_item.is_dir():
        raise ValueError("CRX has no manifest.json")
    return manifest_item


def main() -> None:
    archive_path, node_path, expected_id = sys.argv[1:4]
    key = developer_key(archive_path, expected_id)
    output = Path("/work/extension")
    with zipfile.ZipFile(archive_path) as archive:
        items = archive.infolist()
        manifest_item = checked_members(items)
        manifest_item_data = bounded_read(archive, manifest_item, MAX_MANIFEST)
        manifest = json.loads(manifest_item_data)
        if not isinstance(manifest, dict) or manifest.get("manifest_version") not in (2, 3):
            raise ValueError("CRX has an unsupported manifest")
        encoded_key = base64.b64encode(key).decode("ascii")
        original_key = manifest.get("key")
        if original_key is not None and original_key != encoded_key:
            raise ValueError("Manifest key conflicts with verified CRX developer key")
        output.mkdir(mode=0o700)
        actual = 0
        for item in items:
            target = output / item.filename
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            data = bounded_read(archive, item, MAX_MEMBER)
            actual += len(data)
            if actual > MAX_EXTRACTED:
                raise ValueError("Archive expanded beyond Chrome extraction limit")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    (output.parent / "original-manifest.json").write_bytes(manifest_item_data)
    if original_key is None:
        manifest["key"] = encoded_key
        (output / "manifest.json").write_text(json.dumps(manifest, separators=(",", ":")))
        Path("/work/manifest-key-injected").touch()
    os.execv(node_path, [node_path, "/input/driver.js", str(output), expected_id])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, zipfile.BadZipFile, json.JSONDecodeError) as error:
        print(f"Isolated Chrome extraction failed: {error}", file=sys.stderr)
        sys.exit(1)
