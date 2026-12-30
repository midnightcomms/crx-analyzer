#!/usr/bin/env python3
"""Audit actual Git index bytes before committing; never print matched secrets."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
EXIF_ARCHIVE = 'vendor-sources/exiftool/Image-ExifTool-13.68.tar.gz'
EXIF_SHA256 = '5924f8d1c12f1ac2327eaa0fc59516506d3ae14fdaf5e691b025a0946c2453ef'
PUBLIC_BINARY_KEYS = {
    'packaging/debian/keys/chrome-extension.der': '8ebf34bb5ce967a26c350db44e0e745014de9b628d6229cc56c6a1b3df926a95',
    'packaging/debian/keys/midnightcomms.gpg': '78026637492494aa86fcc8a27588e784976bc807096b87b862e77c6005d0f9e0',
    'packaging/debian/verification/keyrings/86D1B58B31AC5E73/midnightcomms.gpg': '78026637492494aa86fcc8a27588e784976bc807096b87b862e77c6005d0f9e0',
}
EXCLUDED_ROOTS = {
    'target', 'dist', 'benchmarks', 'benchmark-data', 'catalog-snapshots',
    'reports', 'archives', 'profiles', 'vendor', '.cargo',
}
PRIVATE_DIRS = {'.aws', '.codex', '.agents', '.ssh', 'gnupg', 'private-keys-v1.d', '__pycache__', 'node_modules', '.venv'}
PRIVATE_SUFFIXES = {'.crx', '.crxbackup', '.deb', '.sqlite', '.sqlite3', '.db', '.log', '.pem', '.key', '.p12', '.pfx', '.jks', '.keystore', '.dmp', '.core'}
IMAGES = {'.png', '.jpg', '.jpeg', '.webp', '.avif', '.gif', '.bmp', '.tif', '.tiff', '.mp4', '.webm'}
PATTERNS = [
    ('private-key armor', re.compile(rb'(?m)^-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----\r?$')),
    ('GitHub credential format', re.compile(rb'\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b')),
    ('AWS access-key format', re.compile(rb'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b')),
    ('personal Linux home path', re.compile(rb'/home/(?!(?:reviewer|fixture|test|user|username)(?:[/\s\'"<>]|$))[A-Za-z0-9_.-]+/')),
    ('personal macOS home path', re.compile(rb'/Users/(?!(?:fixture|test|user|username|Shared)(?:[/\s\'"<>]|$))[A-Za-z0-9_.-]+/')),
    ('personal Windows home path', re.compile(rb'[A-Za-z]:[\\/]+Users[\\/]+(?!(?:fixture|test|user|username|Public)(?:[\\/\s\'"<>]|$))[A-Za-z0-9_.-]+[\\/]')),
]


def git(repo, *args, data=None):
    return subprocess.check_output(['git', '-C', str(repo), *args], input=data)


def audit(repo):
    entries = []
    issues = []
    for record in git(repo, 'ls-files', '--stage', '-z').split(b'\0'):
        if not record:
            continue
        header, raw_path = record.split(b'\t', 1)
        mode, oid, stage = header.decode('ascii').split()
        path = raw_path.decode('utf-8', errors='strict')
        entries.append((path, mode, oid, stage))
    if not entries:
        return [], [{'path': '(index)', 'reason': 'No staged or tracked source files'}]
    raw = git(repo, 'cat-file', '--batch', data=''.join(oid + '\n' for _, _, oid, _ in entries).encode())
    offset = 0
    inventory = []
    for name, mode, oid, stage in entries:
        end = raw.index(b'\n', offset)
        returned_oid, kind, size = raw[offset:end].decode('ascii').split()
        size = int(size)
        content = raw[end + 1:end + 1 + size]
        offset = end + 2 + size
        assert returned_oid == oid and kind == 'blob' and len(content) == size
        path = PurePosixPath(name)
        def issue(reason, line=None):
            item = {'path': name, 'reason': reason}
            if line is not None:
                item['line'] = line
            issues.append(item)
        if mode not in {'100644', '100755'} or stage != '0':
            issue('Link, submodule, special file or unmerged index entry')
        if path.is_absolute() or '..' in path.parts:
            issue('Unsafe repository path')
        if path.parts[0] in EXCLUDED_ROOTS or set(path.parts) & PRIVATE_DIRS:
            issue('Local output or private directory')
        if name.startswith('examples/') and not (len(path.parts) == 2 and path.suffix == '.rs'):
            issue('Captured example instead of a Rust fixture helper')
        if name.startswith('vendor-sources/perl/'):
            issue('Local dependency kit outside source distribution')
        if path.suffix.lower() in PRIVATE_SUFFIXES or path.name == 'unlock' or path.name.startswith('.env') and path.name != '.env.example':
            issue('Report, capture, credentials or generated output')
        if path.suffix.lower() in IMAGES and not (name.startswith('extension/icons/') or name in {'resources/image-metadata/health.png', 'resources/image-metadata/health.jpg'}):
            issue('Unreviewed image, screenshot or recording')
        if size > 10 * 1024 * 1024:
            issue('File exceeds the 10 MiB source-file limit')
        if name == EXIF_ARCHIVE:
            if hashlib.sha256(content).hexdigest() != EXIF_SHA256:
                issue('Bundled ExifTool source differs from its reviewed checksum')
        elif name.endswith(('.tar.gz', '.tar', '.tgz', '.zip')):
            issue('Unreviewed source or data archive')
        binary = b'\0' in content
        if name in PUBLIC_BINARY_KEYS and hashlib.sha256(content).hexdigest() != PUBLIC_BINARY_KEYS[name]:
            issue('Public verification key differs from the reviewed public key')
        if binary:
            allowed = (name in PUBLIC_BINARY_KEYS or name.startswith('extension/icons/') and path.suffix.lower() in {'.png'} or
                       name.startswith('extension/vendor/ubuntu/') and path.suffix.lower() == '.ttf' or
                       name in {'resources/image-metadata/health.png', 'resources/image-metadata/health.jpg', EXIF_ARCHIVE})
            if not allowed:
                issue('Unexpected binary file')
        else:
            for label, pattern in PATTERNS:
                match = pattern.search(content)
                if match:
                    issue(label, content.count(b'\n', 0, match.start()) + 1)
            actual_home = str(Path.home()).encode()
            if actual_home not in {b'/', b'/root'} and actual_home + b'/' in content:
                issue('Current account home path')
        inventory.append({'path': name, 'bytes': size, 'sha256': hashlib.sha256(content).hexdigest()})
    return inventory, issues


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=ROOT)
    parser.add_argument('--output', type=Path, help='Optional local audit JSON; keep it out of Git')
    args = parser.parse_args()
    inventory, issues = audit(args.repo)
    result = {'passed': not issues, 'scope': 'Exact Git index blobs', 'files': len(inventory),
              'bytes': sum(item['bytes'] for item in inventory), 'issues': issues}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps({**result, 'inventory': inventory}, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
