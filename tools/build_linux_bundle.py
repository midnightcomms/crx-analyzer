#!/usr/bin/env python3
"""Stage the Linux development installer from already built release binaries.

No acquisition, package installation, or browser configuration is performed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import tempfile
from vendor_exiftool import stage as stage_exiftool

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='New output directory; must not exist')
    args = parser.parse_args()
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise SystemExit('This bundle currently supports Linux x86-64 only')
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        raise SystemExit('Output already exists; choose a new directory')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.crx-package-',dir=output.parent) as temporary:
        staging = Path(temporary)
        staging.chmod(0o700)
        for name in ('crx-setup','crx-local-host','crx-static-worker'):
            source = ROOT/'target/release'/name
            if not source.is_file() or source.is_symlink():
                raise SystemExit(f'Build release binaries first: missing {name}')
            shutil.copyfile(source,staging/name)
            (staging/name).chmod(0o755)
        shutil.copytree(ROOT/'extension',staging/'extension',symlinks=True)
        stage_exiftool(ROOT,staging/'setup-ui/exiftool')
        for path in (staging/'extension').rglob('*'):
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise SystemExit('Refusing links or special files in extension assets')
            path.chmod(0o755 if path.is_dir() else 0o644)
        (staging/'INSTALL.txt').write_text('''CRX Local Analyzer — Linux x86-64 development package

1. Run ./crx-setup install (as your own user; no sudo).
2. In its JSON output, find the release directory. In Chrome open
   chrome://extensions, enable Developer mode, and Load unpacked from that
   release's extension directory. The development ID is fixed by manifest.key.
3. Open Options > System health. Run Check setup, then offline diagnostics.

CLI: ~/.local/share/crx-local-analyzer/crx-setup doctor --deep --json
Repair: crx-setup repair --dry-run; crx-setup repair --action native-registration
Rollback: crx-setup rollback

Reports stay in ~/.local/share/crx-local-analyzer/reports.sqlite3.
Runtime dependencies: Google Chrome at /opt/google/chrome, Python 3,
Node under /usr (resolved from PATH), Bubblewrap, systemd user services with
memory cgroup support and Perl 5.38+. ExifTool and its complete module tree are
bundled. No dependencies are downloaded by installation or health checks.

This is an unsigned development bundle, not the production .deb or Store
release. Local SHA-256 inventory detects changes; it is not publisher signing.
Windows and macOS native analysis remain disabled pending their own tests.
Bundled fonts are local Ubuntu/Ubuntu Mono files and work on all three OSes.
Their license is in extension/vendor/ubuntu/LICENSE.txt.
''')
        inventory = {str(p.relative_to(staging)):{'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
                     for p in sorted(staging.rglob('*')) if p.is_file()}
        (staging/'bundle-inventory.json').write_text(json.dumps({'schema_version':1,'platform':'linux-x86_64','files':inventory},indent=2)+'\n')
        os.rename(staging,output)
    print(json.dumps({'bundle':str(output),'files':len(inventory),'command':str(output/'crx-setup')+' install'}))

if __name__ == '__main__':
    main()
