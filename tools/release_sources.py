"""Package exact local source inputs and locked vendored crates without a network."""
from pathlib import Path
import gzip,hashlib,json,os,shutil,subprocess,tarfile,tempfile
from release_privacy import assert_public_bytes, audit_source_archive

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def build(root,destination,baseline,project_files):
 destination.mkdir(parents=True,exist_ok=False)
 with tempfile.TemporaryDirectory(prefix='crx-release-source-')as temporary:
  stage=Path(temporary)/'crx-local-analyzer-source';stage.mkdir()
  files=set(project_files)|set(root.glob('*.md'))|{root/'LICENSE',root/'NOTICE'}
  files|={p for p in(root/'tests').rglob('*')if p.is_file()and '__pycache__'not in p.parts and p.suffix!='.pyc'}
  for p in sorted(files):
   if not p.is_relative_to(root)or p.is_symlink()or not p.is_file():raise ValueError('Unsafe release source input: '+str(p))
   relative=p.relative_to(root);target=stage/relative;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,target)
   assert_public_bytes(target.read_bytes(),str(relative))
  vendor=stage/'vendor'
  config=subprocess.check_output(['cargo','vendor','--locked','--offline','--versioned-dirs',str(vendor)],cwd=root,text=True)
  config=config.replace(str(vendor),'vendor');(stage/'.cargo').mkdir();(stage/'.cargo/config.toml').write_text(config)
  (stage/'SOURCE_BUILD.md').write_text('Offline source build\n\nUse Rust/Cargo and a C toolchain on Linux x86-64. All locked crate sources are\nin vendor/. No registry or network is required:\n\n    cargo build --release --locked --offline\n\nThe installer additionally needs the distro packaging/signing tools described\nin LINUX_DEB.md. Release signing keys are intentionally absent. Build with your\nown identities for redistribution; do not replace pins in an installed release.\n\nThe source contains no user reports, saved CRXs, browser profiles or private keys.\nTests requiring captured reports are explicitly ignored; their local fixtures are\nnot distributed. The normal tests and every build target compile without them.\n')
  inventory={str(p.relative_to(stage)):sha(p)for p in sorted(stage.rglob('*'))if p.is_file()}
  (stage/'SOURCE_INVENTORY.json').write_text(json.dumps(inventory,indent=2)+'\n')
  output=destination/f"crx-local-analyzer-{baseline['upstream_version']}-sources.tar.gz"
  with output.open('xb')as raw,gzip.GzipFile(fileobj=raw,filename='',mode='wb',mtime=0)as gz,tarfile.open(fileobj=gz,mode='w|')as tar:
   for p in [stage,*sorted(stage.rglob('*'))]:
    if p.is_symlink():raise ValueError('Linked source input')
    info=tar.gettarinfo(str(p),arcname=str(p.relative_to(stage.parent)));info.uid=info.gid=0;info.uname=info.gname='root';info.mtime=baseline['source_date_epoch'];info.mode=0o755 if p.is_dir()else 0o644
    if p.is_file():
     with p.open('rb')as f:tar.addfile(info,f)
    else:tar.addfile(info)
  audit_source_archive(output)
  record={'schema_version':1,'file':output.name,'sha256':sha(output),'bytes':output.stat().st_size,'project_license':'Apache-2.0','files':len(inventory),'vendored_packages':len([p for p in vendor.iterdir()if p.is_dir()]),'network_downloads':0}
  (destination/'source.json').write_text(json.dumps(record,indent=2)+'\n')
  return record
