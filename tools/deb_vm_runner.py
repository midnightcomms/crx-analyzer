"""Run a disposable systemd VM without a NIC, privileges or host-home mounts."""
import json
import os
from pathlib import Path
import shutil
import subprocess


def main():
    root=Path('/guest-root');output=Path('/out');disk=Path('/tmp/crx-guest.img')
    if Path('/package.deb').is_file():
        shutil.copyfile('/package.deb',root/'opt/crx-test/package.deb')
    if Path('/guest_acceptance.py').is_file():
        shutil.copyfile('/guest_acceptance.py',root/'opt/crx-test/guest_acceptance.py')
    if Path('/acceptance.service').is_file():
        shutil.copyfile('/acceptance.service',root/'etc/systemd/system/crx-package-acceptance.service')
    if Path('/ui_smoke.py').is_file():
        shutil.copyfile('/ui_smoke.py',root/'opt/crx-test/repo/tests/chrome_ui_smoke.py')
    if Path('/setup_ui_smoke.py').is_file():
        shutil.copyfile('/setup_ui_smoke.py',root/'opt/crx-test/repo/tests/setup_ui_smoke.py')
    for incoming, target in [('upgrade.deb','opt/crx-test/upgrade.deb'),('legacy.deb','opt/crx-test/legacy.deb'),
        ('reference.sqlite3','opt/crx-test/reference.sqlite3'),('auto_smoke.py','opt/crx-test/repo/tests/chrome_package_lifecycle.py'),
        ('auto_guest_helper.py','opt/crx-test/deb_auto_guest.py')]:
        if Path('/'+incoming).is_file():shutil.copyfile('/'+incoming,root/target)
    for incoming,target in [('upgrade_smoke.py','opt/crx-test/repo/tests/chrome_upgrade_smoke.py'),
                            ('authorization-fixture','opt/crx-test/authorization-fixture')]:
        if Path('/'+incoming).is_file():shutil.copyfile('/'+incoming,root/target)
    for path in [root/'.dockerenv',root/'run/systemd/container']:
        if path.is_file():path.unlink()
    subprocess.run(['/usr/sbin/mkfs.ext4','-q','-F','-b','4096','-d',str(root),str(disk),'1048576'],check=True)
    kernels=list((root/'boot').glob('vmlinuz-*'));assert len(kernels)==1
    initrd=root/'boot'/kernels[0].name.replace('vmlinuz-','initrd.img-');assert initrd.is_file()
    command=['/usr/bin/qemu-system-x86_64','-machine','accel=tcg','-cpu','max','-smp','4','-m','4096',
        '-display','none','-monitor','none','-serial','stdio','-no-reboot','-nic','none',
        '-drive',f'file={disk},if=virtio,format=raw',
        '-kernel',str(kernels[0]),'-initrd',str(initrd),
        '-append','root=/dev/vda rw console=ttyS0 quiet loglevel=3 systemd.show_status=no panic=1']
    with (output/'console.log').open('w')as log:
        try:
            p=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,timeout=600)
        except subprocess.TimeoutExpired:
            (output/'runner-error.json').write_text(json.dumps({'error':'VM acceptance exceeded 600 seconds','passed':False}))
            raise
    subprocess.run(['/usr/sbin/debugfs','-R',f'dump /root/crx-deb-vm-result.json {output}/result.json',str(disk)],check=True)
    (output/'ui').mkdir(exist_ok=True)
    subprocess.run(['/usr/sbin/debugfs','-R',f'rdump /home/reviewer/acceptance-ui {output}/ui',str(disk)],check=False)
    owner=output.stat()
    for path in output.rglob('*'):
        if not path.is_symlink():os.chown(path,owner.st_uid,owner.st_gid)
    result=json.loads((output/'result.json').read_text())
    print(json.dumps({k:v for k,v in result.items()if k!='doctor'}))
    assert result['passed'],result.get('error')


if __name__=='__main__':main()
