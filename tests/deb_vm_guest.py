"""Trusted offline package acceptance under a real systemd guest kernel."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import traceback


def command(args,user=False,timeout=90):
    prefix=['runuser','-u','reviewer','--']if user else[]
    env=dict(os.environ,XDG_RUNTIME_DIR='/run/user/19001',DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/19001/bus')
    p=subprocess.run(prefix+args,capture_output=True,text=True,timeout=timeout,env=env)
    if p.returncode:
        if any(str(arg).endswith('chrome_ui_smoke.py')for arg in args):
            Path('/home/reviewer/acceptance-ui/browser-smoke.stderr.log').write_text(p.stderr)
            Path('/home/reviewer/acceptance-ui/browser-smoke.stdout.log').write_text(p.stdout)
        raise RuntimeError(json.dumps({'command':args,'exit':p.returncode,'stderr':p.stderr[-2000:],'stdout':p.stdout[-3000:]}))
    return p.stdout


def main():
    result={'passed':False,'scope':'Booted Debian 13 VM; emulated CPU; no network device','archive_downloads':0}
    started=time.monotonic()
    try:
        assert os.listdir('/sys/class/net')==['lo']
        command(['ip','link','set','lo','up'])
        command(['systemctl','start','user@19001.service'])
        command(['dpkg','--install','/opt/crx-test/package.deb'])
        result['publisher_signature']=json.loads(command(['/usr/bin/crx-setup','verify-package'],user=True))
        assert result['publisher_signature']['signature_verified']
        installed=json.loads(command(['/usr/bin/crx-setup','install'],user=True))
        result['package_sha256']=hashlib.sha256(Path('/opt/crx-test/package.deb').read_bytes()).hexdigest()
        result['node_version']=command(['/usr/bin/node','--version'],user=True).strip()
        doctor=json.loads(command(['/usr/bin/crx-setup','doctor','--deep','--json'],user=True,timeout=180))
        result['doctor']=doctor
        assert doctor['features']['offline_chrome']=='ready',doctor
        fixture=next(c['detail']for c in doctor['checks']if c['id']=='chrome_fixture')
        assert fixture['network_interfaces']==['lo']and fixture['host_home_visible']is False
        assert not fixture['network_probe']['connected']
        assert 'Seccomp-BPF sandbox\tYes'in fixture['chrome_sandbox_status']
        result['chrome_sandbox_verified']=True
        result['offline_chrome_fixture_passed']=True
        command(['mkdir','-p','/home/reviewer/acceptance-ui'],user=True)
        setup_output=command(['/usr/bin/env','GSK_RENDERER=cairo','GTK_A11Y=none',
            '/usr/bin/xvfb-run','--auto-servernum','--server-args=-screen 0 1200x900x24 -nolisten tcp',
            '/usr/bin/python3','/opt/crx-test/repo/tests/setup_ui_smoke.py',
            '--output','/home/reviewer/acceptance-ui/setup'],user=True,timeout=100)
        result['native_setup_ui']=json.loads(Path('/home/reviewer/acceptance-ui/setup/result.json').read_text())
        assert result['native_setup_ui']['passed']
        output=command(['/usr/bin/xvfb-run','--auto-servernum','--server-args=-screen 0 1440x1080x24 -nolisten tcp',
            '/usr/bin/python3','/opt/crx-test/repo/tests/chrome_ui_smoke.py',
            '--installed-bundle','/usr/lib/crx-local-analyzer',
            '--sample-report','/opt/crx-test/report.json',
            '--screenshots-dir','/home/reviewer/acceptance-ui'],user=True,timeout=420)
        assert 'Chrome UI smoke passed'in output
        result['installed_extension_ui_passed']=True
        result['ui_summary']=output.strip()
        result['passed']=True
    except Exception as error:
        result['error']=str(error)[-6000:]
        result['traceback']=traceback.format_exc()[-2500:]
    finally:
        result['seconds']=round(time.monotonic()-started,3)
        result['network_interfaces']=os.listdir('/sys/class/net')
        with Path('/root/crx-deb-vm-result.json').open('w')as output:
            output.write(json.dumps(result,indent=2)+'\n');output.flush();os.fsync(output.fileno())
        # Serial getty can own ttyS0; completion must not block on that terminal.
        subprocess.run(['systemctl','--no-block','poweroff'],check=False,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


if __name__=='__main__':main()
