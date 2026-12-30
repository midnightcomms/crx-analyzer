"""Add verified local Polkit binaries to a disposable VM, then boot with no NIC.

All additions are test assets. No library or authentication policy is installed
on the host. Existing guest libraries are never replaced by host copies.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import shutil
import tarfile

root=Path('/guest-root')
manifest=json.loads(Path('/polkit-manifest.json').read_text())
with tarfile.open('/polkit-assets.tar','r')as archive:
    for member in archive:
        relative=Path(member.name)
        assert member.isfile()and not relative.is_absolute()and '..'not in relative.parts
        info=manifest['files'][member.name]
        data=archive.extractfile(member).read();assert hashlib.sha256(data).hexdigest()==info['sha256']
        target=root/relative;target.parent.mkdir(parents=True,exist_ok=True)
        assert not target.exists(),str(target)
        target.write_bytes(data);os.chown(target,0,0);target.chmod(info['guest_mode'])
shutil.copyfile('/polkit-manifest.json',root/'opt/crx-test/polkit-provenance.json')
for source,target in [('real_polkit_ui.py','opt/crx-test/real_polkit_ui.py')]:
    shutil.copyfile('/'+source,root/target)
if Path('/reinstall_smoke.py').is_file():
    shutil.copyfile('/reinstall_smoke.py',root/'opt/crx-test/chrome_reinstall_smoke.py')
if Path('/restore_setup_smoke.py').is_file():
    shutil.copyfile('/restore_setup_smoke.py',root/'opt/crx-test/chrome_restore_setup_smoke.py')
if Path('/policy_smoke.py').is_file():
    shutil.copyfile('/policy_smoke.py',root/'opt/crx-test/chrome_policy_smoke.py')
if Path('/metadata-upgrade-marker').is_file():
    (root/'opt/crx-test/metadata-upgrade-marker').touch()
if Path('/login-preflight-only').is_file():
    (root/'opt/crx-test/login-preflight-only').touch()
if Path('/library-fixture.crx').is_file():
    for source,target in [('library-fixture.crx','library-fixture.crx'),('library-id.txt','library-id.txt'),('library_tools_linux.py','repo/tests/library_tools_linux.py')]:
        shutil.copyfile('/'+source,root/'opt/crx-test'/target)
spec=importlib.util.spec_from_file_location('base_runner','/base_vm_runner.py')
runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner);runner.main()
