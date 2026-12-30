"""Offline native Chrome acceptance for the Debian package's external CRX."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import traceback


def command(args,user=False,timeout=120):
    env=dict(os.environ,XDG_RUNTIME_DIR='/run/user/19001',DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/19001/bus')
    p=subprocess.run((['runuser','-u','reviewer','--']if user else[])+args,capture_output=True,text=True,env=env,timeout=timeout)
    if p.returncode:
        out=Path('/home/reviewer/acceptance-ui');out.mkdir(parents=True,exist_ok=True)
        (out/'failure.stderr.log').write_text(p.stderr);(out/'failure.stdout.log').write_text(p.stdout)
        raise RuntimeError(json.dumps({'args':args,'exit':p.returncode,'stderr':p.stderr[:2500],'stdout':p.stdout[-1000:]}))
    return p.stdout


def main():
    result={'passed':False,'scope':'Booted Debian 13; no network device; automatic Chrome local-CRX installation','archive_downloads':0};started=time.monotonic()
    try:
        assert os.listdir('/sys/class/net')==['lo']
        command(['ip','link','set','lo','up']);command(['systemctl','start','user@19001.service'])
        command(['dpkg','--install','/opt/crx-test/package.deb'])
        result['package_sha256']=hashlib.sha256(Path('/opt/crx-test/package.deb').read_bytes()).hexdigest()
        status=json.loads(command(['/usr/bin/crx-setup','package-status'],user=True));assert status['automatic_chrome_install']
        result['package_status']=status
        command(['mkdir','-p','/home/reviewer/acceptance-ui'],user=True)
        output=command(['/usr/bin/xvfb-run','--auto-servernum','--server-args=-screen 0 1440x1080x24 -nolisten tcp',
            '/usr/bin/python3','/opt/crx-test/repo/tests/chrome_ui_smoke.py','--installed-package',
            '--sample-report','/opt/crx-test/report.json','--screenshots-dir','/home/reviewer/acceptance-ui'],user=True,timeout=440)
        result['automatic_extension_ui_passed']='Chrome UI smoke passed'in output;assert result['automatic_extension_ui_passed']
        result['passed']=True
    except Exception as error:
        result['error']=str(error)[-5000:];result['traceback']=traceback.format_exc()[-2500:]
    finally:
        result['seconds']=round(time.monotonic()-started,3);result['network_interfaces']=os.listdir('/sys/class/net')
        with Path('/root/crx-deb-vm-result.json').open('w')as f:f.write(json.dumps(result,indent=2)+'\n');f.flush();os.fsync(f.fileno())
        subprocess.run(['systemctl','--no-block','poweroff'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


if __name__=='__main__':main()
