#!/usr/bin/env python3
"""Run real Polkit/PAM GUI removal tests in a disposable offline Linux VM.

Requires the prepared local crx-deb-vm image and genuine installed Polkit,
MATE and GNOME authentication binaries. No dependencies or images are fetched.
The host installation is never removed; reports enter through a private backup.
"""
from pathlib import Path
import argparse,hashlib,io,json,re,sqlite3,subprocess,tarfile,tempfile

def main():
    root=Path(__file__).resolve().parents[1]
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True,help='New local evidence directory')
    parser.add_argument('--package',type=Path,help='Local signed .deb; defaults to dist/LATEST_INSTALLER.json')
    parser.add_argument('--previous-package',type=Path,help='Also test recovery after removing this earlier package extension in Chrome')
    parser.add_argument('--automatic-recovery',action='store_true',help='Verify direct-file policy recovery without Developer mode or managed-page debugging')
    parser.add_argument('--metadata-upgrade',action='store_true',help='Check old cached metadata status is refreshed after an automatic package update')
    parser.add_argument('--reports',type=Path,default=Path.home()/'.local/share/crx-local-analyzer/reports.sqlite3')
    parser.add_argument('--login-preflight-only',action='store_true',help='Check the test VM PAM/console fixture before the full desktop suite')
    parser.add_argument('--library-archive',type=Path,help='Already local, signed CRX for offline backup/restore and scan-cancellation checks')
    parser.add_argument('--library-id',help='Chrome ID of the local library fixture')
    parser.add_argument('--image',default='crx-deb-vm:debian13-midnight',help='Already prepared local VM image; never pulled')
    args=parser.parse_args()
    if args.automatic_recovery and not args.previous_package:parser.error('--automatic-recovery requires --previous-package')
    if args.metadata_upgrade and not args.automatic_recovery:parser.error('--metadata-upgrade requires --automatic-recovery')
    if bool(args.library_archive)!=bool(args.library_id)or(args.library_id and not re.fullmatch('[a-p]{32}',args.library_id)):parser.error('Supply both --library-archive and its valid --library-id')
    base=args.output.expanduser().resolve();base.mkdir(parents=True,exist_ok=False)
    source=args.reports.expanduser().resolve();image=args.image
    package=(args.package or root/'dist'/json.loads((root/'dist/LATEST_INSTALLER.json').read_text())['package']).resolve()
    programs=['/usr/bin/pkexec','/usr/bin/pkaction','/usr/lib/polkit-1/polkitd','/usr/lib/polkit-1/polkit-agent-helper-1',
     '/usr/libexec/polkit-mate-authentication-agent-1','/usr/lib/policykit-1-gnome/polkit-gnome-authentication-agent-1']
    assets={p:Path(p)for p in programs}
    for p in ['/usr/share/dbus-1/system.d/org.freedesktop.PolicyKit1.conf','/usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service',
     '/usr/lib/systemd/system/polkit.service','/usr/lib/sysusers.d/polkit.conf','/usr/lib/tmpfiles.d/polkitd.conf',
     '/usr/lib/pam.d/polkit-1','/usr/share/polkit-1/actions/org.freedesktop.policykit.policy','/usr/share/polkit-1/rules.d/49-ubuntu-admin.rules','/usr/share/polkit-1/rules.d/50-default.rules']:
     assets[p]=Path(p)
    libs={}
    for program in programs:
     for line in subprocess.check_output(['ldd',program],text=True).splitlines():
      m=re.match(r'\s*(\S+) => (/\S+)',line)
      if m:libs['/usr/lib/x86_64-linux-gnu/'+m[1]]=Path(m[2])
    libs['/usr/lib/x86_64-linux-gnu/libXtst.so.6']=Path('/usr/lib/x86_64-linux-gnu/libXtst.so.6')
    check="from pathlib import Path;import json,sys;print(json.dumps({p:Path('/guest-root'+p).exists()for p in json.loads(sys.argv[1])}))"
    exists=json.loads(subprocess.check_output(['docker','run','--rm','--pull','never','--network','none','--memory','512m','--pids-limit','128','--security-opt','no-new-privileges','--entrypoint','python3',image,'-c',check,json.dumps(list(libs))],text=True))
    for destination,path in libs.items():
     if not exists[destination]:assets[destination]=path
    versions=subprocess.check_output(['dpkg-query','-W','-f=${Package} ${Version}\n','pkexec','polkitd','mate-polkit','policykit-1-gnome'],text=True).strip().splitlines()
    name='crx-real-polkit-vm-'+hashlib.sha256(str(base).encode()).hexdigest()[:10]
    with tempfile.TemporaryDirectory(prefix='crx-real-polkit-')as temporary:
     folder=Path(temporary);reference=folder/'reference.sqlite3'
     with sqlite3.connect(source.as_uri()+'?mode=ro',uri=True)as db,sqlite3.connect(reference)as copy:
      original={i:hashlib.sha256(v.encode()).hexdigest()for i,v in db.execute('SELECT id,report_json FROM reports')};db.backup(copy)
     reference.chmod(0o600)
     (base/'reports-before.json').write_text(json.dumps({'count':len(original),'payload_hashes':original},indent=2)+'\n')
     manifest={'scope':'Genuine locally installed distro binaries; no authentication stand-in','host_packages':versions,'files':{}}
     tarpath=folder/'assets.tar'
     with tarfile.open(tarpath,'w')as archive:
      for destination,path in sorted(assets.items()):
       data=path.read_bytes();mode=path.stat().st_mode&0o7777
       info=tarfile.TarInfo(destination.lstrip('/'));info.mode=0o644;info.size=len(data);info.uid=0;info.gid=0
       archive.addfile(info,io.BytesIO(data))
       manifest['files'][info.name]={'sha256':hashlib.sha256(data).hexdigest(),'guest_mode':mode,'source_path':str(path)}
     manifest_path=folder/'manifest.json';manifest_path.write_text(json.dumps(manifest,indent=2)+'\n')
     (base/'polkit-provenance.json').write_text(manifest_path.read_text())
     out=base/'vm';out.mkdir(exist_ok=False)
     mounts={package:'/package.deb',root/'tools/deb_vm_runner.py':'/base_vm_runner.py',
     root/'tests/real_polkit_vm_runner.py':'/real_vm_runner.py',root/'tests/real_polkit_guest.py':'/guest_acceptance.py',
     root/'tests/real_polkit_ui.py':'/real_polkit_ui.py',reference:'/reference.sqlite3',tarpath:'/polkit-assets.tar',manifest_path:'/polkit-manifest.json'}
     if args.login_preflight_only:
      marker=folder/'login-preflight-only';marker.touch();mounts[marker]='/login-preflight-only'
     if args.library_archive:
      marker=folder/'library-id.txt';marker.write_text(args.library_id+'\n')
      mounts[args.library_archive.resolve()]='/library-fixture.crx';mounts[marker]='/library-id.txt'
      mounts[root/'tests/library_tools_linux.py']='/library_tools_linux.py'
     if args.previous_package:
      mounts[args.previous_package.resolve()]='/legacy.deb'
      mounts[root/'tests/chrome_reinstall_smoke.py']='/reinstall_smoke.py'
      mounts[root/'tests/chrome_restore_setup_smoke.py']='/restore_setup_smoke.py'
      mounts[root/'tests/chrome_ui_smoke.py']='/ui_smoke.py'
     if args.automatic_recovery:mounts[root/'tests/chrome_policy_smoke.py']='/policy_smoke.py'
     if args.metadata_upgrade:mounts[root/'resources/image-metadata/health.png']='/metadata-upgrade-marker'
     cmd=['docker','run','--rm','--pull','never','--name',name,'--network','none','--memory','6g','--pids-limit','512','--cap-drop','ALL','--cap-add','CHOWN','--cap-add','DAC_OVERRIDE','--cap-add','FOWNER']
     for src,dst in mounts.items():assert src.is_file(),str(src);cmd+=['--mount',f'type=bind,src={src},dst={dst},readonly']
     cmd+=['--mount',f'type=bind,src={out},dst=/out','--entrypoint','python3',image,'/real_vm_runner.py']
     try:
      with(out/'runner.stdout.log').open('w')as stdout,(out/'runner.stderr.log').open('w')as stderr:
       run=subprocess.run(cmd,stdout=stdout,stderr=stderr,timeout=700)
      if(out/'result.json').exists():
       result=json.loads((out/'result.json').read_text());print(json.dumps(result,indent=2));assert result['passed'],result.get('error')
      else:print((out/'runner.stderr.log').read_text()[-2500:])
      assert run.returncode==0,run.returncode
     finally:subprocess.run(['docker','rm','--force',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    print('Discarded VM credentials, VM disk and private report snapshot.')

if __name__=='__main__':main()
