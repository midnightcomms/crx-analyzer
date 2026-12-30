#!/usr/bin/env python3
"""Build signed offline APT repositories from previously acquired dependency files."""
from pathlib import Path
import argparse,gzip,hashlib,json,os,shutil,subprocess,tarfile,tempfile
from email.utils import formatdate
ROOT=Path(__file__).resolve().parents[2]
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--package',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--signing-home',type=Path,required=True);args=p.parse_args()
 package=args.package.resolve(strict=True);output=args.output.absolute();baseline=json.loads((ROOT/'packaging/debian/baseline.json').read_text());epoch=baseline['source_date_epoch']
 if output.exists()or Path(str(output)+'.asc').exists():raise ValueError('Offline archive already exists')
 version=subprocess.check_output(['dpkg-deb','-f',str(package),'Version'],text=True).strip()
 def sign(source,destination,clear=False):
  subprocess.run(['gpg','--homedir',str(args.signing_home),'--batch','--no-auto-key-retrieve','--faked-system-time',str(epoch)+'!',
   '--local-user',baseline['publisher_fingerprint'],'--armor','--output',str(destination),'--clearsign'if clear else'--detach-sign',str(source)],check=True)
 with tempfile.TemporaryDirectory(prefix='.crx-offline-',dir=output.parent)as temporary:
  root=Path(temporary)/('crx-local-analyzer-offline-'+version);root.mkdir()
  shutil.copyfile(ROOT/'packaging/offline/install.py',root/'install.py')
  shutil.copyfile(ROOT/'packaging/debian/keys/midnightcomms.gpg',root/'publisher.gpg')
  record={'version':version,'main_package':package.name,'main_sha256':sha(package),'publisher':baseline['publisher'],'repositories':{},'builder_sha256':sha(Path(__file__))}
  for distro in ['ubuntu24','debian13']:
   source=ROOT/'vendor-sources/perl'/distro;metadata=json.loads((source/'manifest.json').read_text());repo=root/'repos'/distro;pool=repo/'pool';pool.mkdir(parents=True)
   inputs=[]
   for item in metadata['packages']:
    path=source/item['file']
    if sha(path)!=item['sha256']:raise ValueError('Perl dependency checksum differs from acquisition record')
    inputs.append(path)
   inputs.append(package);stanzas=[];files=[]
   for path in inputs:
    name=path.name.replace('%3a',':');target=pool/name;shutil.copyfile(path,target)
    control=subprocess.check_output(['dpkg-deb','-f',str(path)],text=True).rstrip()
    digest=sha(target);size=target.stat().st_size
    stanzas.append(control+'\nFilename: pool/'+name+'\nSize: '+str(size)+'\nSHA256: '+digest+'\n')
    files.append({'file':'pool/'+name,'sha256':digest,'bytes':size})
   (repo/'Packages').write_text('\n'.join(stanzas)+'\n');(repo/'Packages.gz').write_bytes(gzip.compress((repo/'Packages').read_bytes(),mtime=0))
   release='Origin: midnightcomms\nLabel: CRX Local Analyzer offline dependencies\nDate: '+formatdate(epoch,usegmt=True)+'\nArchitectures: amd64 all\nDescription: Signed local installer and Perl dependencies\nSHA256:\n'
   for name in ['Packages','Packages.gz']:
    path=repo/name;release+=' '+sha(path)+' '+str(path.stat().st_size)+' '+name+'\n'
   (repo/'Release').write_text(release);sign(repo/'Release',repo/'InRelease',True)
   record['repositories'][distro]={'packages':files,'acquisition':metadata['acquisition']}
  (root/'bundle.json').write_text(json.dumps(record,indent=2)+'\n')
  (root/'README.txt').write_text('CRX Local Analyzer offline installation\n\nThe main .deb includes ExifTool and its modules. This kit also carries the Perl\nruntime dependency closure for Ubuntu 24.04/Mint 22 and Debian 13. Other existing\napplication prerequisites (Chrome, GTK, Node, Bubblewrap, systemd) must already\nbe available, as with earlier installers.\n\nIf Perl is already installed, use the main .deb normally. Otherwise run:\n    sudo python3 -I install.py\n\nThe installer uses only a temporary signed file:// APT source. It does not alter\nsystem APT sources or trust, download packages, start a server, or open reports.\nAPT verifies the repository and package hashes against the pinned midnightcomms\npublic key. Normal package installation prompts still apply. Exit and reopen\nChrome afterward. Uninstall in the Linux app or package manager keeps reports.\n')
  output.parent.mkdir(parents=True,exist_ok=True)
  raw=Path(temporary)/'bundle.tar'
  with tarfile.open(raw,'w')as tar:
   for path in [root,*sorted(root.rglob('*'))]:
    relative=str(path.relative_to(root.parent));info=tar.gettarinfo(str(path),arcname=relative);info.uid=0;info.gid=0;info.uname='root';info.gname='root';info.mtime=epoch;info.mode=0o755 if path.is_dir()else 0o644
    if path.is_file():
     with path.open('rb')as stream:tar.addfile(info,stream)
    else:tar.addfile(info)
  with output.open('xb')as destination,gzip.GzipFile(fileobj=destination,mode='wb',mtime=0,filename='')as compressed:
   with raw.open('rb')as stream:shutil.copyfileobj(stream,compressed)
  sign(output,Path(str(output)+'.asc'))
  output.with_suffix('.build.json').write_text(json.dumps({**record,'archive':output.name,'archive_sha256':sha(output)},indent=2)+'\n')
  print(json.dumps({'offline_installer':str(output),'sha256':sha(output),'bytes':output.stat().st_size}))
if __name__=='__main__':main()
