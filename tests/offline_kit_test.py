"""Exercise signed local APT installation in a disposable offline filesystem.

Run inside the prepared test container. The optional guest-root uses the
unbooted VM filesystem, which has only perl-base before installation.
"""
from pathlib import Path
import argparse,hashlib,json,os,shutil,sqlite3,subprocess,tarfile

def main():
 p=argparse.ArgumentParser();p.add_argument('--guest-root',action='store_true');p.add_argument('--tamper',choices=['index','package']);args=p.parse_args()
 assert os.geteuid()==0 and os.listdir('/sys/class/net')==['lo']
 root=Path('/guest-root')if args.guest_root else Path('/')
 prefix=['chroot',str(root)]if args.guest_root else[]
 def run(command,good=True):
  result=subprocess.run(prefix+command,text=True,capture_output=True,timeout=180)
  if good:assert result.returncode==0,(command,result.returncode,result.stdout[-1800:],result.stderr[-2000:])
  return result
 dest=root/'opt/crx-offline-kit-test';dest.mkdir()
 with tarfile.open('/kit.tar.gz')as archive:archive.extractall(dest,filter='data')
 kit=next(dest.iterdir());distro='debian13'if args.guest_root else'ubuntu24'
 if not args.guest_root:run(['dpkg','--remove','debsigs','perl'])
 state=run(['dpkg-query','-W','-f=${db:Status-Status}','perl'],False)
 assert state.stdout!='installed'
 db=root/'home/reviewer/.local/share/crx-local-analyzer/reports.sqlite3';db.parent.mkdir(parents=True,exist_ok=True)
 shutil.copyfile('/reference.sqlite3',db);before=hashlib.sha256(db.read_bytes()).hexdigest()
 with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)as connection:count=connection.execute('SELECT count(*) FROM reports').fetchone()[0]
 assert count>0
 sources=root/'etc/apt';source_hashes={str(path.relative_to(sources)):hashlib.sha256(path.read_bytes()).hexdigest()for path in sources.rglob('*')if path.is_file()}
 if args.tamper:
  if args.tamper=='index':
   # APT can choose either index format. Corrupt both while retaining signed
   # Release metadata, so neither can authenticate.
   for name in ['Packages','Packages.gz']:
    path=kit/'repos'/distro/name;data=bytearray(path.read_bytes());data[-1]^=1;path.write_bytes(data)
  else:
   path=next((kit/'repos'/distro/'pool').glob('crx-local-analyzer*.deb'));data=bytearray(path.read_bytes());data[len(data)//2]^=1;path.write_bytes(data)
 installer='/'+str((kit/'install.py').relative_to(root))
 result=run(['/usr/bin/python3','-I',installer,'--yes'],False)
 if args.tamper:
  assert result.returncode!=0,(result.stdout,result.stderr)
  assert any(word in result.stdout+result.stderr for word in ['Hash Sum mismatch','Hash mismatch','Hashes of expected file']),result.stderr
  assert not(root/'usr/lib/crx-local-analyzer/package-baseline.json').exists()
 else:
  assert result.returncode==0,(result.stdout,result.stderr)
  run(['/usr/bin/perl','-MCompress::Zlib','-MEncode','-e','print qq(ready\\n)'])
  version=run(['/usr/bin/perl','/usr/lib/crx-local-analyzer/setup-ui/exiftool/exiftool','-ver']).stdout.strip();assert version=='13.68',version
  payload=root/'usr/lib/crx-local-analyzer';baseline=payload/'package-baseline.json'
  # The unbooted guest has no procfs or user session. Check its signed payload
  # directly; the booted VM separately exercises the native runtime and UI.
  manifest='/usr/lib/crx-local-analyzer/package-baseline.json'
  verified=run(['gpgv','--keyring','/usr/lib/crx-local-analyzer/publisher-key.gpg',manifest+'.asc',manifest])
  assert verified.returncode==0,verified.stderr
  for name,expected in json.loads(baseline.read_text())['payload_inventory'].items():
   path=payload/name;assert hashlib.sha256(path.read_bytes()).hexdigest()==expected['sha256'],name
 assert hashlib.sha256(db.read_bytes()).hexdigest()==before
 after={str(path.relative_to(sources)):hashlib.sha256(path.read_bytes()).hexdigest()for path in sources.rglob('*')if path.is_file()}
 assert after==source_hashes
 print(json.dumps({'passed':True,'offline':True,'distro':distro,'perl_initially_missing':True,'reports_preserved':count,'database_bytes_preserved':True,'system_apt_sources_and_trust_unchanged':True,'tampered_'+args.tamper+'_rejected':True}if args.tamper else{'passed':True,'offline':True,'distro':distro,'perl_initially_missing':True,'perl_and_compression_installed':True,'bundled_exiftool_version':version,'reports_preserved':count,'database_bytes_preserved':True,'system_apt_sources_and_trust_unchanged':True}))
if __name__=='__main__':main()
