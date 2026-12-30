#!/usr/bin/python3 -I
"""Install this signed local repository without configuring any remote source."""
from pathlib import Path
import argparse,hashlib,json,os,shutil,subprocess,tempfile
KEY_SHA256='78026637492494aa86fcc8a27588e784976bc807096b87b862e77c6005d0f9e0'

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--yes',action='store_true');args=p.parse_args()
 if os.geteuid()!=0:p.error('Run this installer with sudo. Saved reports are preserved.')
 source=Path(__file__).resolve().parent;record=json.loads((source/'bundle.json').read_text())
 release={}
 for line in Path('/etc/os-release').read_text().splitlines():
  if'='in line:
   k,v=line.split('=',1);release[k]=v.strip('"')
 if release.get('ID')=='debian'and release.get('VERSION_ID')=='13':distro='debian13'
 elif release.get('ID')=='ubuntu'and release.get('VERSION_ID')=='24.04'or release.get('ID')=='linuxmint'and release.get('UBUNTU_CODENAME')=='noble':distro='ubuntu24'
 else:p.error('This offline kit supports Ubuntu 24.04/Mint 22 and Debian 13 only.')
 key=source/'publisher.gpg'
 if key.is_symlink()or hashlib.sha256(key.read_bytes()).hexdigest()!=KEY_SHA256:raise ValueError('Publisher key differs from the pinned midnightcomms key')
 repository=source/'repos'/distro
 for path in [repository,*repository.rglob('*')]:
  if path.is_symlink()or not(path.is_file()or path.is_dir()):raise ValueError('Repository contains a link or special file')
 with tempfile.TemporaryDirectory(prefix='crx-offline-install-')as temp:
  root=Path(temp);root.chmod(0o755)
  copied=root/'repo';shutil.copytree(repository,copied)
  copied_key=root/'publisher.gpg';shutil.copyfile(key,copied_key);copied_key.chmod(0o644)
  for path in [copied,*copied.rglob('*')]:path.chmod(0o755 if path.is_dir()else 0o644)
  for name in ['lists','archives','empty-config']:(root/name).mkdir(mode=0o755)
  (root/'sources.list').write_text('deb [signed-by='+str(copied_key)+'] '+copied.as_uri()+' ./\n')
  common=['/usr/bin/apt-get','-o','Dir::Etc::sourcelist='+str(root/'sources.list'),'-o','Dir::Etc::sourceparts='+str(root/'empty-config'),
   '-o','Dir::Etc::main=/dev/null','-o','Dir::Etc::parts='+str(root/'empty-config'),'-o','Dir::State::lists='+str(root/'lists'),
   '-o','Dir::Cache::archives='+str(root/'archives')]
  env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'}
  if args.yes:env['DEBIAN_FRONTEND']='noninteractive'
  # APT verifies the signed InRelease and Packages digests using only our pinned
  # public key. All configured source URLs are file:// paths in this temp tree.
  subprocess.run(common+['update'],env=env,check=True)
  # Let APT acquire each archive through its authenticated file method, rather
  # than treating user-provided files as an already trusted download cache.
  # The only source is the local repository above; no network source exists.
  command=common+(['--yes']if args.yes else[])+['--no-install-recommends','install','crx-local-analyzer='+record['version']]
  subprocess.run(command,env=env,check=True)
 print('Installed from local files. Exit and reopen Chrome. Saved reports were kept.')
if __name__=='__main__':main()
