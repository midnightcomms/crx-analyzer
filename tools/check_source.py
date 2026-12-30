#!/usr/bin/env python3
"""Run source checks with a disposable home and the existing toolchain cache."""
import argparse
import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline', action='store_true', help='Forbid Cargo network resolution')
    args = parser.parse_args()
    cargo = ['--locked'] + (['--offline'] if args.offline else [])
    original_home = Path.home()
    env = dict(os.environ)
    env.setdefault('CARGO_HOME', str(original_home / '.cargo'))
    env.setdefault('RUSTUP_HOME', str(original_home / '.rustup'))
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    with tempfile.TemporaryDirectory(prefix='crx-source-checks-') as home:
        env['HOME'] = home
        commands = [
            ['cargo', 'test', '--all-targets', *cargo],
            ['cargo', 'clippy', '--all-targets', *cargo, '--', '-D', 'warnings'],
            *[['node', str(path.relative_to(ROOT))] for path in sorted((ROOT / 'tests').glob('*.test.js'))],
            [sys.executable, 'tests/release_versions_test.py'],
            [sys.executable, 'tests/public_tree_test.py'],
            [sys.executable, 'tests/release_privacy_test.py'],
        ]
        for command in commands:
            print('+ ' + ' '.join(command), flush=True)
            subprocess.run(command, cwd=ROOT, env=env, check=True, timeout=600)
        count = 0
        for folder in ['tools', 'tests', 'packaging', 'installer']:
            for path in (ROOT / folder).rglob('*.py'):
                if '__pycache__' in path.parts:
                    continue
                ast.parse(path.read_text(), filename=str(path.relative_to(ROOT)))
                count += 1
        print(f'Source checks passed; {count} Python files parsed. Test home discarded.')


if __name__ == '__main__':
    main()
