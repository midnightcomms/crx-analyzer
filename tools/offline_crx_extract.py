"""Select manifest JavaScript from a verified CRX inside the offline namespace.

The parent verifies the CRX signature, publisher proof, ID, and SHA-256 with the
seccomp static worker before this program sees it. This program never runs on
the host filesystem: its archive input is read-only and output is tmpfs.
"""

import json
import os
from pathlib import Path
import stat
import sys
import zipfile


MAX_FILES = 5000
MAX_EXPANDED = 400 * 1024 * 1024
MAX_MANIFEST = 1024 * 1024
MAX_SCRIPTS = 10
MAX_SCRIPT = 1024 * 1024
MAX_SELECTED = 5 * 1024 * 1024


def valid_path(name: str) -> bool:
    return (
        bool(name)
        and len(name) <= 256
        and not name.startswith("/")
        and not name.endswith("/")
        and "\\" not in name
        and ":" not in name
        and "\x00" not in name
        and all(part not in {"", ".", ".."} for part in name.split("/"))
    )


def bounded_read(archive: zipfile.ZipFile, item: zipfile.ZipInfo, limit: int) -> bytes:
    if item.file_size > limit:
        raise ValueError(f"Archive member exceeds limit: {item.filename}")
    with archive.open(item, "r") as member:
        data = member.read(limit + 1)
        if len(data) > limit or member.read(1):
            raise ValueError(f"Archive member expanded beyond limit: {item.filename}")
    return data


def selected_paths(manifest: dict) -> list[tuple[str, str]]:
    selected = []
    background = manifest.get("background", {})
    if isinstance(background, dict):
        worker = background.get("service_worker")
        if isinstance(worker, str):
            selected.append((worker, "background.service_worker"))
        scripts = background.get("scripts", [])
        if isinstance(scripts, list):
            selected.extend((path, "background.scripts") for path in scripts if isinstance(path, str))
    content = manifest.get("content_scripts", [])
    if isinstance(content, list):
        for index, entry in enumerate(content):
            if isinstance(entry, dict) and isinstance(entry.get("js"), list):
                selected.extend((path, f"content_scripts[{index}].js")
                                for path in entry["js"] if isinstance(path, str))
    unique = []
    seen = set()
    for path, role in selected:
        if not valid_path(path) or not path.endswith((".js", ".mjs")):
            raise ValueError(f"Invalid manifest JavaScript path: {path[:100]}")
        if path not in seen:
            seen.add(path)
            unique.append((path, role))
    if len(unique) > MAX_SCRIPTS:
        raise ValueError("Manifest selects more than ten JavaScript files")
    return unique


def main() -> None:
    archive_path, node_path = sys.argv[1:3]
    with zipfile.ZipFile(archive_path) as archive:
        items = archive.infolist()
        if len(items) > MAX_FILES:
            raise ValueError("Archive contains too many members")
        index = {}
        expanded = 0
        for item in items:
            name = item.filename[:-1] if item.is_dir() else item.filename
            if not valid_path(name):
                raise ValueError("Archive contains an unsafe member path")
            if name in index:
                raise ValueError("Archive contains a duplicate member path")
            mode = item.external_attr >> 16
            allowed_modes = (0, stat.S_IFDIR) if item.is_dir() else (0, stat.S_IFREG)
            if stat.S_IFMT(mode) not in allowed_modes:
                raise ValueError("Archive contains a non-regular member")
            expanded += item.file_size
            if expanded > MAX_EXPANDED:
                raise ValueError("Archive exceeds expanded-size limit")
            index[name] = item
        if "manifest.json" not in index:
            raise ValueError("CRX has no manifest.json")
        manifest = json.loads(bounded_read(archive, index["manifest.json"], MAX_MANIFEST))
        if not isinstance(manifest, dict):
            raise ValueError("CRX manifest must be an object")
        selected = selected_paths(manifest)
        output = Path("/work/scripts")
        output.mkdir(mode=0o700)
        specification = []
        selected_bytes = 0
        for number, (path, role) in enumerate(selected):
            if path not in index:
                raise ValueError(f"Manifest JavaScript is missing: {path}")
            data = bounded_read(archive, index[path], MAX_SCRIPT)
            selected_bytes += len(data)
            if selected_bytes > MAX_SELECTED:
                raise ValueError("Selected JavaScript exceeds total-size limit")
            name = f"script-{number}.js"
            (output / name).write_bytes(data)
            specification.append({"file": name, "label": f"{role}: {path}"})
    Path("/work/spec.json").write_text(json.dumps({"scripts": specification}))
    os.execv(node_path, [node_path, "--max-old-space-size=256", "/input/harness.js",
                         "/work/spec.json", "/work/scripts"])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, zipfile.BadZipFile, json.JSONDecodeError) as error:
        print(f"Isolated extraction failed: {error}", file=sys.stderr)
        sys.exit(1)
