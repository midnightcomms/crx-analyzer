"""Offline system integration and frozen-runtime tests in disposable containers."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import fcntl
import json
import io
import zipfile
import os
from pathlib import Path
import struct
import subprocess

ROOT=Path('/usr/lib/crx-local-analyzer');ID='iolpdellfmojghkcgmdfanleeoaohefa'
ORIGIN='chrome-extension://'+ID+'/'


def process(origin=ORIGIN):
    return subprocess.Popen(['runuser','-u','reviewer','--',str(ROOT/'crx-packaged-host'),origin],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)


def raw_call(p,operation):
    body=json.dumps({'request_id':'offline-runtime','operation':operation,'data':{'mode':'quick'}}).encode()
    p.stdin.write(struct.pack('=I',len(body))+body);p.stdin.flush()
    size=p.stdout.read(4);assert len(size)==4,p.stderr.read().decode()[-1000:]
    return json.loads(p.stdout.read(struct.unpack('=I',size)[0]))


def call(p,operation):
    result=raw_call(p,operation);assert result['ok'],result
    return result['result']


def ping(_):
    p=process()
    try:assert call(p,'ping')['protocol_version']==2
    finally:p.stdin.close();assert p.wait(timeout=20)==0
    return True


def check(*args,good=True):
    p=subprocess.run(['runuser','-u','reviewer','--','/usr/bin/crx-setup',*args],capture_output=True,timeout=30)
    assert(p.returncode==0)==good,(p.stdout,p.stderr)
    return p


def main():
    assert os.geteuid()==0 and os.listdir('/sys/class/net')==['lo']
    status=json.loads(check('package-status').stdout)
    recovery=Path(status['recovery_extension'])
    assert recovery==ROOT/'chrome-package/unpacked'
    assert status['managed_chrome_install']is True
    policy=Path(status['chrome_policy']);original_policy=policy.read_bytes()
    try:
        policy.write_text('{}\n');check('verify-package',good=False);check('package-status',good=False)
    finally:policy.write_bytes(original_policy)
    archive=(ROOT/'chrome-package/extension.crx').read_bytes()
    offset=12+int.from_bytes(archive[8:12],'little')
    with zipfile.ZipFile(io.BytesIO(archive[offset:]))as zipped:
        assert sorted(zipped.namelist())==sorted(str(p.relative_to(recovery))for p in recovery.rglob('*')if p.is_file())
        for name in zipped.namelist():
            target=recovery/name
            assert target.read_bytes()==zipped.read(name)
            assert target.stat().st_uid==0 and target.stat().st_mode&0o022==0
    changed=recovery/'upgrade.js';original=changed.read_bytes()
    try:
        changed.write_bytes(original+b'/* changed recovery source */')
        check('package-status',good=False)
    finally:changed.write_bytes(original)
    with ThreadPoolExecutor(max_workers=8)as pool:assert all(pool.map(ping,range(16)))
    # A verified browser handover holds the same lock as setup/analysis. Closing
    # its native connection releases the lease without disabling anything.
    migration=process();ready=call(migration,'begin_extension_handover')
    assert ready['library_readable']and ready['extension_id']==ID
    other=process()
    try:
        blocked=raw_call(other,'list_source');assert not blocked['ok']and 'running'in blocked['error'],blocked
        assert call(migration,'finish_extension_handover')['released']
        unblocked=raw_call(other,'list_source');assert not unblocked['ok']and 'running'not in unblocked['error'],unblocked
    finally:
        for p in [migration,other]:p.stdin.close();assert p.wait(timeout=20)==0
    migration=process();call(migration,'begin_extension_handover');migration.stdin.close();assert migration.wait(timeout=20)==0
    with Path('/home/reviewer/.local/share/crx-local-analyzer/setup.lock').open('rb')as lock:
        fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
        migration=process()
        try:
            blocked=raw_call(migration,'begin_extension_handover');assert not blocked['ok']and 'running'in blocked['error'],blocked
        finally:migration.stdin.close();assert migration.wait(timeout=20)==0
    for bad in ['chrome-extension://lfjkjihnfdfmkjpedohcfncaplbkckch/','chrome-extension://'+'a'*32+'/','https://example.test/']:
        p=process(bad);out,err=p.communicate(timeout=20);assert p.returncode!=0 and not out
    cache=json.loads(Path('/home/reviewer/.local/share/crx-local-analyzer/packaged-runtime.json').read_text())
    release=Path(cache['host']).parent;worker=release/'crx-static-worker';digest=hashlib.sha256(worker.read_bytes()).hexdigest()
    p=process();assert call(p,'ping')['protocol_version']==2
    system=ROOT/'crx-static-worker';original=system.read_bytes()
    try:
        system.write_bytes(b'not a worker')
        check('verify-package',good=False)
        health=call(p,'health_check')
        assert health['features']['static_analysis']=='ready',health
        assert hashlib.sha256(worker.read_bytes()).hexdigest()==digest
    finally:system.write_bytes(original);p.stdin.close();assert p.wait(timeout=20)==0
    baseline=json.loads((ROOT/'package-baseline.json').read_text())
    for path in [Path('/usr/share/google-chrome/extensions')/(ID+'.json'),Path('/etc/opt/chrome/native-messaging-hosts/org.crx_local_analyzer.packaged.json')]:
        original=path.read_bytes()
        try:path.write_text('{}\n');check('package-status',good=False)
        finally:path.write_bytes(original)
    crx=ROOT/'chrome-package/extension.crx';original=crx.read_bytes()
    try:
        changed=bytearray(original);changed[-16]^=1;crx.write_bytes(changed)
        check('verify-package',good=False)
        verifier=subprocess.run([str(ROOT/'crx-local-host'),'--verify-package-crx',str(crx)],capture_output=True)
        assert verifier.returncode!=0
    finally:crx.write_bytes(original)
    check('verify-package');check('package-status')
    print(json.dumps({'passed':True,'offline':True,'concurrent_native_startups':16,'origin_allowlist_enforced':True,
        'signed_system_registrations_checked':True,'signed_chrome_policy_checked':True,'crx_signature_checked':True,'recovery_source_matches_signed_archive':True,'changed_recovery_source_rejected':True,'frozen_worker_survives_system_replacement':True,
        'handover_lock_excludes_analysis':True,'handover_blocked_during_analysis':True,'handover_disconnect_releases_lock':True}))


if __name__=='__main__':main()
