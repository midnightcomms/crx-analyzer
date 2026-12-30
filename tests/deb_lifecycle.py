"""Offline dpkg lifecycle acceptance in a fresh disposable distro container.

The container has no network, host home, Docker socket or writable host report
mount. Its report snapshot is read-only input; only the private copy is used.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess

APP = Path('/home/reviewer/.local/share/crx-local-analyzer')
DB = APP/'reports.sqlite3'
MANIFEST = Path('/home/reviewer/.config/google-chrome/NativeMessagingHosts/org.crx_local_analyzer.host.json')
ID = 'lfjkjihnfdfmkjpedohcfncaplbkckch'


def run(*args, user=False, good=True):
    prefix = ['runuser', '-u', 'reviewer', '--'] if user else []
    process = subprocess.run(prefix+list(map(str,args)), capture_output=True, timeout=45)
    if good:
        assert process.returncode == 0, (args, process.stdout.decode(errors='replace')[-1500:], process.stderr.decode(errors='replace')[-1500:])
    else:
        assert process.returncode != 0, args
    return process


def setup(*args):
    return json.loads(run('/usr/bin/crx-setup', *args, user=True).stdout)


def payloads():
    with sqlite3.connect(DB.as_uri()+'?mode=ro', uri=True) as connection:
        return {row[0]:hashlib.sha256(row[1].encode()).hexdigest() for row in connection.execute('SELECT id,report_json FROM reports')}


def fingerprint():
    return hashlib.sha256(DB.read_bytes()).hexdigest()


def native(host, operation, **fields):
    body = json.dumps({'request_id':'deb-offline-test','operation':operation,**fields}, separators=(',',':')).encode()
    proc = subprocess.Popen(['runuser','-u','reviewer','--',str(host)], stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    output, errors = proc.communicate(struct.pack('=I',len(body))+body,timeout=15)
    assert proc.returncode==0 and len(output)>=4,(proc.returncode,errors.decode(errors='replace'))
    size=struct.unpack('=I',output[:4])[0]
    assert size==len(output)-4 and size<=1024*1024
    response=json.loads(output[4:]);assert response['ok'],response
    return response['result']


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first',type=Path)
    parser.add_argument('upgrade',type=Path)
    parser.add_argument('--missing-dependency',action='store_true')
    args=parser.parse_args()
    assert os.geteuid()==0
    assert os.listdir('/sys/class/net')==['lo'],'Package tests require --network none'
    run('mkdir','-p',APP,user=True)
    shutil.copyfile('/reports/reference.sqlite3', DB)
    os.chown(DB,19001,19001);DB.chmod(0o600)
    original=payloads();before=fingerprint();assert original
    archive_dir=APP/'archives';archive_dir.mkdir(mode=0o700,exist_ok=True);os.chown(archive_dir,19001,19001)
    archive_bytes=b'Preserved local CRX sentinel\x00from before package installation'
    archive=archive_dir/(hashlib.sha256(archive_bytes).hexdigest()+'.crx');archive.write_bytes(archive_bytes);archive.chmod(0o600);os.chown(archive,19001,19001)
    if args.missing_dependency:
        run('dpkg','--force-depends','--remove','nodejs')
        failed=run('dpkg','--install',args.first,good=False)
        assert b'nodejs' in failed.stderr
        assert not MANIFEST.exists() and fingerprint()==before and archive.read_bytes()==archive_bytes
        print(json.dumps({'passed':True,'mode':'missing_dependency','dpkg_refused_configuration':True,
                          'user_activation_not_run':True,'reports_preserved':len(original),'saved_crx_preserved':archive.read_bytes()==archive_bytes,'offline':True}))
        return
    run('dpkg','--unpack',args.first)
    assert not MANIFEST.exists() and fingerprint()==before
    run('dpkg','--configure','crx-local-analyzer')
    root=run('/usr/bin/crx-setup','install',good=False)
    assert b'without sudo' in root.stderr and not Path('/root/.local/share/crx-local-analyzer').exists()
    assert not MANIFEST.exists() and fingerprint()==before
    run('desktop-file-validate','/usr/share/applications/crx-local-analyzer.desktop')
    first=setup('install');assert fingerprint()==before and first['extension_id']==ID
    assert setup('inspect')['files_verified']>=30
    registration=json.loads(MANIFEST.read_text());assert registration['allowed_origins']==[f'chrome-extension://{ID}/']
    assert MANIFEST.stat().st_mode & 0o777==0o600
    first_release=Path(first['release']);assert first_release.is_relative_to(APP/'releases')
    assert (first_release/'package-baseline.json').exists()
    plan=setup('setup-page');assert plan['installed']['release']==first['release']
    page=Path(plan['setup_page']).read_text();assert '<script'not in page and str(first_release/'extension')in page
    assert fingerprint()==before
    # Even hostile PATH/NODE_OPTIONS cannot choose the editor runtime.
    run('runuser','-u','reviewer','--','/usr/bin/python3','/input/tests/deb_runtime_test.py')
    for test in ['upgrade.test.js','lookup.test.js','owasp_dataflow.test.js','guidance_policy.test.js','source_evidence_viewer.test.js',
                 'entry_sampling_observer.test.js','computed_selection_observer.test.js','callsite_setup_budget.js']:
        run('/usr/bin/node','/input/tests/'+test,user=True)
    worker=json.loads(run(first_release/'crx-static-worker','--self-test-no-network',user=True).stdout)
    assert all(worker[k]for k in ['tcp_blocked','udp_blocked','local_socket_blocked','file_read_blocked','file_create_blocked','child_process_blocked'])
    assert native(first['host'],'ping')['protocol_version']==2
    listed=native(first['host'],'list_reports',query='Urban VPN',data={'limit':50})
    assert listed['items']
    saved_id=listed['items'][0]['id'];saved=native(first['host'],'get_report',data={'id':saved_id})
    # Native history access can update its search index; setup must never do so.
    assert payloads()==original
    before=fingerprint()
    bad=Path('/usr/lib/crx-local-analyzer/crx-static-worker');mode=bad.stat().st_mode&0o777
    bad.chmod(0o777)
    try:
        failed=run('/usr/bin/crx-setup','install',user=True,good=False)
        assert b'unsafe' in failed.stderr or b'trusted source'in failed.stderr
        assert json.loads(MANIFEST.read_text())==registration and fingerprint()==before
    finally:
        bad.chmod(mode)
    lock=APP/'setup.lock'
    with lock.open('r')as handle:
        fcntl.flock(handle,fcntl.LOCK_SH|fcntl.LOCK_NB)
        run('dpkg','--install',args.upgrade)
        assert json.loads(MANIFEST.read_text())==registration and fingerprint()==before
        run('/usr/bin/crx-setup','install',user=True,good=False)
    second=setup('install');assert second['release']!=first['release'] and fingerprint()==before
    signed=setup('verify-package');assert signed['signature_verified']and signed['publisher']=='midnightcomms'
    policy_preflight=json.loads(run('/usr/bin/python3','/input/tests/chrome_policy_preflight.py').stdout)
    assert policy_preflight['passed']and fingerprint()==before
    packaged_runtime=json.loads(run('/usr/bin/python3','/input/tests/packaged_runtime_test.py').stdout)
    assert packaged_runtime['passed']and fingerprint()==before
    assert 'signed midnightcomms' in setup('inspect')['integrity']
    # The installed manifest and files are checked before any account activation.
    target=Path('/usr/lib/crx-local-analyzer/setup-ui/style.css');original_css=target.read_bytes()
    target.write_bytes(original_css+b'\n/* tamper test */\n')
    try:
        assert b'Signed package file changed' in run('/usr/bin/crx-setup','verify-package',user=True,good=False).stderr
        run('/usr/bin/crx-setup','install',user=True,good=False)
        assert json.loads(MANIFEST.read_text())['path']==second['host']and fingerprint()==before
    finally:target.write_bytes(original_css)
    assert native(second['host'],'get_report',data={'id':saved_id})==saved
    before=fingerprint()
    rolled=setup('rollback');assert rolled['host']==first['host'] and fingerprint()==before
    run('dpkg','--install',args.upgrade)
    assert json.loads(MANIFEST.read_text())['path']==first['host'] and fingerprint()==before
    second=setup('install');assert second['release']!=first['release']
    run('dpkg','--verify','crx-local-analyzer')
    assert fingerprint()==before and payloads()==original
    # Package removal cannot infer users or delete private runtime/report files.
    run('dpkg','--purge','crx-local-analyzer')
    assert not Path('/usr/bin/crx-setup').exists() and not Path('/usr/lib/crx-local-analyzer').exists()
    assert MANIFEST.exists() and Path(second['host']).exists() and fingerprint()==before
    alias=APP/'crx-setup'
    removed=json.loads(run(alias,'uninstall','--keep-reports',user=True).stdout)
    assert removed['reports_preserved']and not MANIFEST.exists()
    assert not alias.exists()and not Path(second['host']).exists()
    assert fingerprint()==before and payloads()==original
    assert archive.read_bytes()==archive_bytes
    print(json.dumps({'passed':True,'saved_crx_preserved':True,'mode':'lifecycle','offline':True,'reports_preserved':len(original),
        'root_activation_refused':True,'package_hooks_do_not_enter_homes':True,
        'protected_package_source_required':True,'native_protocol_verified':True,
        'distro_node':run('/usr/bin/node','--version').stdout.decode().strip(),
        'worker_isolation':worker,'install_configure_reinstall_upgrade_rollback_purge':True,
        'active_analysis_lock_preserved':True,'setup_guide_verified':True,
        'user_uninstall_preserves_reports':True,'report_database_bytes_preserved':True,
        'canonical_report_payloads_unchanged':True,'desktop_entry_valid':True,
        'publisher_signature_verified':signed,'tampered_payload_activation_refused':True,
        'automatic_chrome_runtime':packaged_runtime,'chrome_policy_preflight':policy_preflight,
        'dynamic_container_scope':'Chrome/user-cgroup execution requires separate native desktop acceptance'}))


if __name__=='__main__':
    main()
