#!/usr/bin/env python3
"""Build a deterministic signed .deb from the locked local Rust build.

This command neither downloads dependencies nor installs/activates the package.
"""
import argparse
import base64
import gzip
from email.utils import formatdate
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import shlex
import struct
import subprocess
import tempfile
import tomllib
from package_chrome_extension import build as build_chrome_extension
from vendor_exiftool import stage as stage_exiftool
from release_sources import build as build_release_sources
from release_versions import resolve as release_versions
from release_privacy import build_environment, assert_public_bytes, audit_package

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / 'packaging/debian/baseline.json'
BINS = ('crx-local-host', 'crx-static-worker', 'crx-setup')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extension_id(manifest):
    raw = hashlib.sha256(base64.b64decode(manifest['key'], validate=True)).digest()[:16]
    return ''.join(chr(ord('a') + int(c, 16)) for c in raw.hex())


def source_files():
    files = [ROOT/'Cargo.toml', ROOT/'Cargo.lock', ROOT/'catalog.json', ROOT/'extension-id.txt', ROOT/'packaged-extension-id.txt', BASELINE,
             Path(__file__).resolve(), ROOT/'tools/build_linux_bundle.py', ROOT/'LICENSE', ROOT/'NOTICE', ROOT/'THIRD_PARTY.md']
    files += list((ROOT/'src').rglob('*.rs'))
    files += [p for p in (ROOT/'tools').glob('*') if p.suffix in ('.js', '.py')]
    files += [p for p in (ROOT/'extension').rglob('*') if p.is_file()]
    files += [p for p in (ROOT/'resources').rglob('*') if p.is_file()]
    files += [ROOT/'vendor-sources/exiftool/source.json',ROOT/'vendor-sources/exiftool/Image-ExifTool-13.68.tar.gz']
    files += [p for p in (ROOT/'packaging/debian').rglob('*') if p.is_file() and '__pycache__' not in p.parts]
    files += [p for p in (ROOT/'installer').rglob('*') if p.is_file() and '__pycache__' not in p.parts]
    files += [p for p in (ROOT/'tests/fixtures/chrome_behavior_extension').rglob('*') if p.is_file()]
    files += [ROOT/'.gitignore', ROOT/'.gitattributes']
    files += [p for p in (ROOT/'.github').rglob('*') if p.is_file()]
    files += list((ROOT/'examples').glob('*.rs'))
    return sorted(set(files))


def sign(path, signing_home, baseline):
    subprocess.run(['/usr/bin/gpg', '--homedir', str(signing_home), '--batch',
        '--no-auto-key-retrieve', '--faked-system-time', str(baseline['source_date_epoch'])+'!',
        '--local-user', baseline['publisher_fingerprint'], '--armor', '--detach-sign',
        '--output', str(path)+'.asc', str(path)], check=True, stdout=subprocess.DEVNULL)


def verify_detached(path, baseline):
    with tempfile.TemporaryDirectory(prefix='crx-package-verify-') as home:
        process = subprocess.run(['/usr/bin/gpgv', '--homedir', home, '--keyring',
            str(ROOT/'packaging/debian/keys/midnightcomms.gpg'), '--status-fd=1',
            str(path)+'.asc', str(path)], capture_output=True, text=True, check=True)
        assert '[GNUPG:] VALIDSIG '+baseline['publisher_fingerprint']+' ' in process.stdout


def sign_deb(output, signing_home, baseline):
    # Debian's debsigs accepts --gpgopts but some releases never use it. Give
    # its fixed `gpg` invocation a private wrapper so identity and timestamp
    # options reach GnuPG on every supported distro.
    with tempfile.TemporaryDirectory(prefix='crx-sign-tools-') as tools:
        shim=Path(tools)/'gpg'
        shim.write_text('#!/bin/sh\nexec '+shlex.join(['/usr/bin/gpg','--homedir',str(signing_home),
            '--batch','--no-auto-key-retrieve','--faked-system-time',str(baseline['source_date_epoch'])+'!'])+' "$@"\n')
        shim.chmod(0o700)
        subprocess.run(['/usr/bin/debsigs','--sign=origin','--default-key='+baseline['publisher_fingerprint'],
                        str(output)],check=True,env=dict(os.environ,GNUPGHOME=str(signing_home),PATH=tools+':/usr/bin:/bin'))
    # debsigs uses an ar timestamp for _gpgorigin. Preserve its standard signed
    # content, while normalizing ar headers for byte-for-byte reproducibility.
    with tempfile.TemporaryDirectory(prefix='.crx-deb-ar-',dir=output.parent)as temporary:
        members=['debian-binary','control.tar.xz','data.tar.xz','_gpgorigin']
        assert subprocess.check_output(['/usr/bin/ar','t',str(output)],text=True).splitlines()==members
        for member in members:
            (Path(temporary)/member).write_bytes(subprocess.check_output(['/usr/bin/ar','p',str(output),member]))
        canonical=Path(temporary)/'signed.deb'
        subprocess.run(['/usr/bin/ar','qcD',str(canonical),*members],cwd=temporary,check=True)
        os.replace(canonical,output)
    verify_embedded(output)
    sign(output,signing_home,baseline)
    verify_detached(output,baseline)


def verify_embedded(path):
    with tempfile.TemporaryDirectory(prefix='crx-debsig-verify-')as home:
        subprocess.run(['/usr/bin/debsig-verify','--policies-dir',
            str(ROOT/'packaging/debian/verification/policies'),'--keyrings-dir',
            str(ROOT/'packaging/debian/verification/keyrings'),str(path)],
            env=dict(os.environ,GNUPGHOME=home),check=True)


def validate_binary(path, baseline):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'Missing regular release binary: {path.name}')
    assert_public_bytes(path.read_bytes(), path.name)
    header = subprocess.check_output(['/usr/bin/readelf', '-h', str(path)], text=True)
    if 'Advanced Micro Devices X86-64' not in header or 'ELF64' not in header:
        raise ValueError('Only Linux ELF amd64 binaries may enter this package')
    version = subprocess.check_output(['/usr/bin/readelf', '--version-info', str(path)], text=True)
    versions = {m for m in re.findall(r'Name: GLIBC_(\d+(?:\.\d+)+)', version)}
    if any(tuple(map(int, v.split('.'))) > (2, 39) for v in versions):
        raise ValueError(f'{path.name} requires a newer glibc than the frozen baseline')
    dynamic = subprocess.check_output(['/usr/bin/readelf', '-d', str(path)], text=True)
    needed = re.findall(r'\(NEEDED\).*\[(.*?)\]', dynamic)
    if set(needed) - {'libgcc_s.so.1', 'libc.so.6', 'libm.so.6', 'ld-linux-x86-64.so.2'}:
        raise ValueError(f'Undeclared binary dependencies in {path.name}: {needed}')
    return {'glibc_versions': sorted(versions, key=lambda v: tuple(map(int, v.split('.')))),
            'shared_libraries': needed, 'sha256': digest(path), 'bytes': path.stat().st_size}


def notices(destination):
    metadata = json.loads(subprocess.check_output(
        ['cargo', 'metadata', '--locked', '--offline', '--format-version', '1'], cwd=ROOT))
    result = []
    for item in sorted(metadata['packages'], key=lambda p: (p['name'], p['version'])):
        if item['name'] == 'crx-local-host':
            continue
        folder = Path(item['manifest_path']).parent
        candidates = {p for p in folder.rglob('*') if p.is_file() and
                      (p.name.upper().startswith(('LICENSE', 'LICENCE', 'COPYING', 'NOTICE')))}
        if item.get('license_file'):
            candidates.add(folder/item['license_file'])
        copied = []
        for index, p in enumerate(sorted(candidates)):
            if p.is_symlink() or not p.is_file() or p.stat().st_size > 1024*1024:
                raise ValueError('Unsafe or oversized dependency notice')
            name = f"{item['name']}-{item['version']}/{p.relative_to(folder)}"
            target = destination/name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, target)
            copied.append(name)
        result.append({'name': item['name'], 'version': item['version'],
                       'license': item.get('license'), 'notice_files': copied,
                       'source': item.get('source'), 'authors': item.get('authors', []),
                       'repository':item.get('repository'),'notice_status':'original_notices' if copied else 'upstream_declaration_and_complete_source'})
    (destination/'components.json').write_text(json.dumps(result, indent=2)+'\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='New .deb file; must not exist')
    parser.add_argument('--revision', default='1', help='Numeric Debian packaging revision')
    parser.add_argument('--no-build', action='store_true', help='Use already verified release binaries')
    parser.add_argument('--signing-home', type=Path, required=True, help='Private midnightcomms GnuPG directory, outside this project')
    parser.add_argument('--crx-key', type=Path, required=True, help='Dedicated encrypted Chrome CRX signing key, outside this project')
    args = parser.parse_args()
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        parser.error('Build this package on Linux x86-64')
    if not re.fullmatch(r'[1-9][0-9]{0,5}', args.revision):
        parser.error('Revision must be a positive integer with at most six digits')
    baseline = json.loads(BASELINE.read_text())
    versions = release_versions(baseline,args.revision)
    if baseline.get('previous_debian_version'):
        subprocess.run(['dpkg','--compare-versions',versions['debian'],'gt',baseline['previous_debian_version']],check=True)
    signing_home=args.signing_home.resolve(strict=True)
    if signing_home.is_relative_to(ROOT) or signing_home.stat().st_mode & 0o077:
        raise ValueError('Use a private signing directory outside the project')
    public=subprocess.check_output(['/usr/bin/gpg','--homedir',str(signing_home),'--batch',
        '--export',baseline['publisher_fingerprint']])
    if public != (ROOT/'packaging/debian/keys/midnightcomms.gpg').read_bytes():
        raise ValueError('Signing identity differs from the pinned midnightcomms public key')
    cargo = tomllib.loads((ROOT/'Cargo.toml').read_text())
    manifest = json.loads((ROOT/'extension/manifest.json').read_text())
    if (cargo['package']['version'] != baseline['upstream_version'] or
        manifest['version'] != versions['source_chrome'] or
        (versions['channel']=='beta' and manifest.get('version_name')!=versions['display']) or
        manifest['minimum_chrome_version'] != baseline['minimum_chrome_version'] or
        extension_id(manifest) != baseline['extension_id'] or
        (ROOT/'extension-id.txt').read_text().strip() != baseline['extension_id']):
        raise ValueError('Source, extension identity and frozen release baseline disagree')
    output = args.output.absolute()
    if any(p.exists() or p.is_symlink() for p in [output,Path(str(output)+'.asc'),output.with_suffix('.build.json'),output.with_suffix('.deb.sha256')]):
        raise ValueError('Output exists; choose a new package file')
    if not args.no_build:
        subprocess.run(['cargo', 'build', '--release', '--locked', '--offline'], cwd=ROOT,
                       env=build_environment(ROOT, baseline['source_date_epoch']), check=True)
    binaries = {name: validate_binary(ROOT/'target/release'/name, baseline) for name in BINS}
    reported_id = subprocess.check_output([str(ROOT/'target/release/crx-local-host'), '--print-dev-id'], text=True).strip()
    if reported_id != baseline['extension_id']:
        raise ValueError('Compiled host authorizes a different development extension')
    request=json.dumps({'request_id':'package-baseline','operation':'ping'},separators=(',',':')).encode()
    response=subprocess.run([str(ROOT/'target/release/crx-local-host')],input=struct.pack('=I',len(request))+request,
                            capture_output=True,timeout=5,check=True).stdout
    if len(response)<4 or struct.unpack('=I',response[:4])[0]!=len(response)-4:
        raise ValueError('Compiled native protocol frame is invalid')
    handshake=json.loads(response[4:])
    if (not handshake.get('ok') or handshake['result']['protocol_version']!=baseline['native_protocol_version'] or
        handshake['result']['host_version']!=baseline['upstream_version']):
        raise ValueError('Compiled host protocol/version differs from the release baseline')
    worker_check=json.loads(subprocess.check_output([str(ROOT/'target/release/crx-static-worker'),'--self-test-no-network'],text=True))
    if worker_check.get('worker_version')!=versions['host'] or not all(worker_check.get(k) for k in ['tcp_blocked','udp_blocked','local_socket_blocked','file_read_blocked','file_create_blocked','child_process_blocked']):
        raise ValueError('Worker version or containment differs from the release baseline')
    version = versions['debian']
    output.parent.mkdir(parents=True, exist_ok=True)
    epoch = baseline['source_date_epoch']
    with tempfile.TemporaryDirectory(prefix='.crx-deb-', dir=output.parent) as temporary:
        staging = Path(temporary)/'package'
        payload = staging/'usr/lib/crx-local-analyzer'
        payload.mkdir(parents=True)
        for name in BINS:
            shutil.copyfile(ROOT/'target/release'/name, payload/name)
            (payload/name).chmod(0o755)
        shutil.copytree(ROOT/'extension', payload/'extension', symlinks=True)
        shutil.copytree(ROOT/'installer',payload/'setup-ui',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        exiftool=stage_exiftool(ROOT,payload/'setup-ui/exiftool')
        if exiftool['version']!=baseline['image_metadata_tool']['version'] or exiftool['sha256']!=baseline['image_metadata_tool']['source_sha256']:
            raise ValueError('Bundled ExifTool differs from the frozen release baseline')
        (payload/'setup-ui/remove-package.py').chmod(0o755)
        policy=staging/'usr/share/polkit-1/actions/org.midnightcomms.crx-local-analyzer.policy'
        policy.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/'packaging/debian/org.midnightcomms.crx-local-analyzer.policy',policy)
        shutil.copyfile(ROOT/'packaging/debian/keys/midnightcomms.gpg',payload/'publisher-key.gpg')
        identity=build_chrome_extension(ROOT,payload/'chrome-package',args.crx_key,baseline,int(args.revision))
        (payload/'crx-packaged-host').write_text('#!/bin/sh\nset -eu\nexec /usr/lib/crx-local-analyzer/crx-local-host --packaged-native "$@"\n')
        (payload/'crx-packaged-host').chmod(0o755)
        external_registration={'external_crx':'/usr/lib/crx-local-analyzer/chrome-package/extension.crx','external_version':identity['version']}
        native_registration={'name':baseline['packaged_host_name'],'description':'CRX Local Analyzer by midnightcomms',
            'path':'/usr/lib/crx-local-analyzer/crx-packaged-host','type':'stdio',
            'allowed_origins':['chrome-extension://'+baseline['packaged_extension_id']+'/']}
        external=staging/'usr/share/google-chrome/extensions'/(identity['extension_id']+'.json')
        native=staging/'etc/opt/chrome/native-messaging-hosts'/(baseline['packaged_host_name']+'.json')
        for path,value in [(external,external_registration),(native,native_registration)]:
            path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value,indent=2)+'\n')
        update_url=baseline['chrome_policy_update_url']
        if update_url != 'file:///usr/lib/crx-local-analyzer/chrome-package/updates.xml':
            raise ValueError('Chrome policy update source must remain local')
        policy_registration={'ExtensionSettings':{identity['extension_id']:{'installation_mode':'force_installed',
            'update_url':update_url,'override_update_url':True,'minimum_version_required':identity['version']}}}
        chrome_policy=staging/'etc/opt/chrome/policies/managed/midnightcomms-crx-local-analyzer.json'
        chrome_policy.parent.mkdir(parents=True,exist_ok=True);chrome_policy.write_text(json.dumps(policy_registration,indent=2)+'\n')
        codebase=update_url.rsplit('/',1)[0]+'/extension.crx'
        (payload/'chrome-package/updates.xml').write_text('<?xml version="1.0"?><gupdate xmlns="http://www.google.com/update2/response" protocol="2.0"><app appid="'+identity['extension_id']+'"><updatecheck codebase="'+codebase+'" version="'+identity['version']+'"/></app></gupdate>\n')
        platform_files=[chrome_policy]
        payload_files={str(p.relative_to(payload)):{'sha256':digest(p),'bytes':p.stat().st_size}
                       for p in sorted(payload.rglob('*'))if p.is_file()}
        files = {str(p.relative_to(ROOT)): digest(p) for p in source_files()}
        release = {**baseline, 'package_version': version, 'binary_inventory': binaries,
                   'source_inventory': files, 'source_inventory_sha256': hashlib.sha256(
                       json.dumps(files, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
                   'rustc': subprocess.check_output(['rustc', '-Vv'], text=True),
                   'cargo_lock_sha256': digest(ROOT/'Cargo.lock'),
                   'signature': 'openpgp-detached-manifest', 'payload_inventory':payload_files,
                   'chrome_extension_version':identity['version'],'chrome_external_registration':external_registration,
                   'chrome_native_registration':native_registration,'chrome_policy_registration':policy_registration,
                   'chrome_policy_minimum_version':identity['version'],
                   'platform_inventory':{'/'+str(p.relative_to(staging)):{'sha256':digest(p),'bytes':p.stat().st_size}for p in platform_files},
                   'bundled_exiftool':exiftool}
        (payload/'package-baseline.json').write_text(json.dumps(release, indent=2)+'\n')
        sign(payload/'package-baseline.json',signing_home,baseline)
        verify_detached(payload/'package-baseline.json',baseline)
        bindir = staging/'usr/bin'
        bindir.mkdir(parents=True)
        (bindir/'crx-setup').symlink_to('../lib/crx-local-analyzer/crx-setup')
        (bindir/'crx-local-analyzer').write_text('#!/bin/sh\nset -eu\nexec /usr/bin/python3 -I -B /usr/lib/crx-local-analyzer/setup-ui/setup.py "$@"\n')
        (bindir/'crx-local-analyzer').chmod(0o755)
        desktop = staging/'usr/share/applications/crx-local-analyzer.desktop'
        desktop.parent.mkdir(parents=True)
        desktop.write_text('[Desktop Entry]\nType=Application\nName=CRX Local Analyzer\nComment=Local extension analysis by midnightcomms\nExec=/usr/bin/crx-local-analyzer\nIcon=crx-local-analyzer\nTerminal=false\nCategories=Utility;Security;\nStartupNotify=true\nStartupWMClass=org.midnightcomms.CrxLocalAnalyzer.Setup\n')
        icon = staging/'usr/share/icons/hicolor/scalable/apps/crx-local-analyzer.svg'
        icon.parent.mkdir(parents=True)
        shutil.copyfile(ROOT/'extension/icons/crx-analyzer.svg',icon)
        doc = staging/'usr/share/doc/crx-local-analyzer'
        doc.mkdir(parents=True)
        shutil.copyfile(ROOT/'packaging/debian/README.Debian', doc/'README.Debian')
        shutil.copytree(ROOT/'packaging/debian/keys',doc/'publisher')
        shutil.copytree(ROOT/'packaging/debian/verification',doc/'verification')
        components = notices(doc/'third-party')
        exif_notices=doc/'third-party/exiftool';exif_notices.mkdir()
        for name in ['README','LICENSE.Artistic','LICENSE.GPL-1','META.json','provenance.json']:
            shutil.copyfile(payload/'setup-ui/exiftool'/name,exif_notices/name)
        components.append({'name':'Image-ExifTool','version':exiftool['version'],'license':'perl_5','source':exiftool['source_url']})
        (doc/'third-party/components.json').write_text(json.dumps(components,indent=2)+'\n')
        for name in ['LICENSE','NOTICE','THIRD_PARTY.md','RELEASE_NOTES.md','BETA_RELEASE.md']:
            shutil.copyfile(ROOT/name,doc/name)
        source_record=build_release_sources(ROOT,doc/'source',baseline,source_files())
        (doc/'copyright').write_text('Publisher: midnightcomms (self-signed OpenPGP identity)\nProject-owned code: Apache-2.0; see LICENSE and NOTICE.\nThird-party license declarations and original notices: third-party/.\nComplete project, locked dependency and ExifTool sources: source/.\nBundled font and formatter licenses accompany their assets; see THIRD_PARTY.md.\n')
        changelog = f'crx-local-analyzer ({version}) unstable; urgency=medium\n\n  * Initial Linux beta: offline analysis, report library and signed Chrome setup.\n\n -- midnightcomms <maintainer@localhost>  {formatdate(epoch,usegmt=True)}\n'
        (doc/'changelog.gz').write_bytes(gzip.compress(changelog.encode(), mtime=0))
        control = staging/'DEBIAN'
        control.mkdir()
        scripts=['preinst']
        for script in scripts:shutil.copyfile(ROOT/'packaging/debian'/script,control/script)
        suggests_line=('Suggests: '+', '.join(baseline['suggests'])+'\n')if baseline['suggests']else''
        size = sum(p.stat().st_size for p in staging.rglob('*') if p.is_file() and not p.is_symlink())
        (control/'control').write_text(f"Package: {baseline['package']}\nVersion: {version}\nSection: utils\nPriority: optional\nArchitecture: amd64\nMaintainer: midnightcomms <maintainer@localhost>\nInstalled-Size: {(size+1023)//1024}\nPre-Depends: python3 (>= 3.11)\nDepends: {', '.join(baseline['depends'])}\nRecommends: {', '.join(baseline['recommends'])}\n{suggests_line}Description: Local Chrome extension archive analysis and report library\n Reviews extension source and records isolated offline Chrome behavior.\n Includes a native setup wizard by midnightcomms and local runtime.\n Reports remain on the device.\n")
        members = []
        for path in [staging, *sorted(staging.rglob('*'))]:
            if path.is_symlink():
                if path != bindir/'crx-setup':
                    raise ValueError('Unexpected symbolic link in package')
                continue
            if not (path.is_file() or path.is_dir()):
                raise ValueError('Special files are not allowed in package')
            path.chmod(0o755 if path.is_dir() or path.name in (*BINS,'crx-packaged-host') or path in (bindir/'crx-local-analyzer',payload/'setup-ui/remove-package.py') or path in [control/name for name in scripts] else 0o644)
            os.utime(path, (epoch, epoch))
            if path.is_file() and control not in path.parents:
                members.append(f"{hashlib.md5(path.read_bytes(), usedforsecurity=False).hexdigest()}  {path.relative_to(staging)}")
        (control/'md5sums').write_text('\n'.join(sorted(members))+'\n')
        (control/'md5sums').chmod(0o644)
        os.utime(control/'md5sums', (epoch, epoch))
        os.utime(bindir/'crx-setup', (epoch, epoch), follow_symlinks=False)
        environment = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch))
        artifact=Path(temporary)/output.name
        subprocess.run(['/usr/bin/dpkg-deb', '--root-owner-group', '--uniform-compression', '-Zxz', '-z6', '--build', str(staging), str(artifact)], env=environment, check=True)
        sign_deb(artifact,signing_home,baseline)
        # Publish only a verified artifact, without overwriting an existing one.
        os.link(str(artifact)+'.asc',str(output)+'.asc')
        os.link(artifact,output)
    audit_package(output)
    record = {'package': output.name, 'version': version, 'architecture': 'amd64',
              'sha256': digest(output), 'bytes': output.stat().st_size,
              'binary_inventory': binaries, 'baseline': baseline,
              'source_inventory_sha256': release['source_inventory_sha256'],
              'dependency_notice_components': len(components),'source_archive':source_record,'signature_verified':True,
              'publisher':baseline['publisher'],'fingerprint':baseline['publisher_fingerprint'],
              'self_signed':True,'embedded_signature':'debsigs origin',
              'detached_signature':output.name+'.asc'}
    record['packaged_extension']=identity
    output.with_suffix('.build.json').write_text(json.dumps(record, indent=2)+'\n')
    output.with_suffix('.deb.sha256').write_text(digest(output)+'  '+output.name+'\n')
    print(json.dumps(record))


if __name__ == '__main__':
    main()
