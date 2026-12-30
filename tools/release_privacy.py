"""Remove build-machine paths and reject private data in public release inputs."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import shlex
import socket
import subprocess
import tarfile
import tempfile
from check_public_tree import PATTERNS

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_ROOTS = {'benchmarks', 'benchmark-data', 'dist', 'reports', 'archives', 'profiles', 'catalog-snapshots'}


def build_environment(root, epoch, original=None):
    env = dict(os.environ if original is None else original)
    flags = env.get('CARGO_ENCODED_RUSTFLAGS')
    flags = flags.split('\x1f') if flags else shlex.split(env.get('RUSTFLAGS', ''))
    mappings = {str(Path(env.get('HOME', str(Path.home())))): '/build/user',
                str(root): '/usr/src/crx-local-analyzer'}
    for variable, target in [('CARGO_HOME', '/usr/src/cargo'), ('RUSTUP_HOME', '/usr/lib/rustup')]:
        if env.get(variable):
            mappings[env[variable]] = target
    cflags = []
    for source, target in sorted(mappings.items(), key=lambda pair: len(pair[0])):
        if source not in {'', '/'}:
            flags.append('--remap-path-prefix=' + source + '=' + target)
            cflags.extend(['-ffile-prefix-map=' + source + '=' + target,
                           '-fdebug-prefix-map=' + source + '=' + target])
    env.pop('RUSTFLAGS', None)
    env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(flags)
    for variable in ['CFLAGS', 'CXXFLAGS']:
        env[variable] = shlex.join(shlex.split(env.get(variable, '')) + cflags)
    env['SOURCE_DATE_EPOCH'] = str(epoch)
    env.setdefault('CARGO_BUILD_JOBS', '2')
    return env


def assert_public_bytes(data, name, project=True):
    roots = {str(ROOT), str(Path.home()), os.environ.get('CARGO_HOME', ''), os.environ.get('RUSTUP_HOME', '')}
    parts = ROOT.parts
    if len(parts) > 2 and parts[1] in {'home', 'Users'}:
        roots.add(str(Path(*parts[:3])))
    for value in roots:
        if value and value not in {'/', '/tmp', '/root'} and len(value) > 4 and value.encode() in data:
            raise ValueError('Private build-machine path in ' + name)
    hostname = socket.gethostname()
    if hostname not in {'localhost', 'localhost.localdomain', 'ubuntu', 'debian', 'hostname'} and len(hostname) > 5 and hostname.encode() in data:
        raise ValueError('Build-machine hostname in ' + name)
    if project:
        for label, pattern in PATTERNS:
            if pattern.search(data):
                raise ValueError('Publication check failed for ' + name + ': ' + label)


def audit_source_archive(path):
    count = 0
    expanded = 0
    with tarfile.open(path) as package:
        for member in package:
            name = PurePosixPath(member.name)
            if name.is_absolute() or '..' in name.parts or not name.parts or name.parts[0] != 'crx-local-analyzer-source':
                raise ValueError('Unsafe source archive entry')
            if not (member.isfile() or member.isdir()):
                raise ValueError('Linked or special source entry')
            if not member.isfile():
                continue
            count += 1
            expanded += member.size
            if count > 100000 or expanded > 2 * 1024**3 or member.size > 96 * 1024**2:
                raise ValueError('Source archive exceeds review limits')
            relative = PurePosixPath(*name.parts[1:])
            upstream = relative.parts[0] in {'vendor', 'vendor-sources'}
            if not upstream:
                if relative.parts[0] in PRIVATE_ROOTS or (relative.parts[0] == 'examples' and relative.suffix != '.rs'):
                    raise ValueError('Local capture directory in source archive')
                if relative.suffix in {'.sqlite', '.sqlite3', '.crx', '.crxbackup', '.deb', '.pem', '.key'}:
                    raise ValueError('Private data or archive in project source')
            data = package.extractfile(member).read()
            assert_public_bytes(data, str(relative), project=not upstream)
            if not upstream and relative.suffix == '.json':
                value = json.loads(data)
                if isinstance(value, dict) and 'report_schema_version' in value and 'result' in value:
                    raise ValueError('Captured analysis report in source archive')
    return {'passed': True, 'files_reviewed': count, 'local_reports_present': False, 'private_machine_paths_present': False}


def audit_package(path):
    count = 0
    sources = []
    with tempfile.TemporaryDirectory(prefix='crx-public-package-review-') as temporary:
        subprocess.run(['dpkg-deb', '--extract', str(path), temporary], check=True)
        base = Path(temporary)
        for item in base.rglob('*'):
            if item.is_symlink() or not item.is_file():
                continue
            name = str(item.relative_to(base))
            count += 1
            if item.name.endswith('-sources.tar.gz'):
                sources.append(audit_source_archive(item))
            elif item.suffix != '.crx':
                assert_public_bytes(item.read_bytes(), name, project=False)
            if item.suffix in {'.sqlite', '.sqlite3', '.crxbackup'}:
                raise ValueError('User library data in installer')
        if len(sources) != 1:
            raise ValueError('Expected one complete source archive in installer')
    return {'passed': True, 'package_sha256': hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            'files_reviewed': count, 'embedded_source': sources[0], 'private_machine_paths_present': False,
            'user_library_data_present': False}
