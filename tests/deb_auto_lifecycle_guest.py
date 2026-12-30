"""Full offline package/Chrome lifecycle with a private copy of saved reports."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import time
import traceback
from deb_auto_guest import command

APP=Path('/home/reviewer/.local/share/crx-local-analyzer')
DB=APP/'reports.sqlite3'
LEGACY=Path('/home/reviewer/.config/google-chrome/NativeMessagingHosts/org.crx_local_analyzer.host.json')


def hashes():
    with sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True)as c:return{i:hashlib.sha256(v.encode()).hexdigest()for i,v in c.execute('select id,report_json from reports')}


def browser(version=None,phase='install',profile='package-profile',absent=False,opt_out=False):
    args=['/usr/bin/xvfb-run','--auto-servernum','--server-args=-screen 0 1440x1080x24 -nolisten tcp',
        '/usr/bin/python3','/opt/crx-test/repo/tests/chrome_package_lifecycle.py',
        '--profile','/home/reviewer/'+profile,'--output','/home/reviewer/acceptance-ui/'+profile,
        '--reports',str(len(hashes())),'--phase',phase]
    if absent:args.append('--absent')
    else:args+=['--version',version]
    if opt_out:args.append('--opt-out')
    return json.loads(command(args,user=True,timeout=180))


def main():
    started=time.monotonic();result={'passed':False,'scope':'Booted Debian 13; no NIC; automatic local CRX installation and lifecycle','archive_downloads':0}
    try:
        assert os.listdir('/sys/class/net')==['lo']
        command(['ip','link','set','lo','up']);command(['systemctl','start','user@19001.service'])
        command(['mkdir','-p',str(APP),'/home/reviewer/acceptance-ui'],user=True)
        shutil.copyfile('/opt/crx-test/reference.sqlite3',DB);os.chown(DB,19001,19001);DB.chmod(0o600)
        original=hashes();assert original
        # Preserve a pre-existing development registration and runtime.
        command(['dpkg','--install','/opt/crx-test/legacy.deb'])
        legacy=json.loads(command(['/usr/bin/crx-setup','install'],user=True));legacy_manifest=LEGACY.read_bytes()
        command(['dpkg','--install','/opt/crx-test/package.deb'])
        first=json.loads(command(['/usr/bin/crx-setup','package-status'],user=True))
        result['first_install']=browser(first['extension_version'])
        assert LEGACY.read_bytes()==legacy_manifest and hashes()==original
        command(['dpkg','--install','/opt/crx-test/upgrade.deb'])
        status=json.loads(command(['/usr/bin/crx-setup','package-status'],user=True))
        result['upgrade']=browser(status['extension_version'],phase='upgrade')
        assert LEGACY.read_bytes()==legacy_manifest and Path(legacy['host']).is_file()and hashes()==original
        upgrade_script=Path('/opt/crx-test/repo/tests/chrome_upgrade_smoke.py')
        if upgrade_script.is_file():
            result['prototype_handover']=json.loads(command(['/usr/bin/xvfb-run','--auto-servernum',
                '--server-args=-screen 0 1440x1080x24 -nolisten tcp','/usr/bin/python3',str(upgrade_script),
                '--prototype',str(Path(legacy['release'])/'extension'),'--version',status['extension_version'],
                '--reports',str(len(original)),'--output','/home/reviewer/acceptance-ui/prototype-handover'],user=True,timeout=160))
            assert result['prototype_handover']['passed']and hashes()==original
        result['user_opt_out_request']=browser(status['extension_version'],profile='opt-out-profile',opt_out=True)
        result['user_opt_out_respected']=browser(profile='opt-out-profile',absent=True)
        # The complete existing UI suite now uses only automatic CRX installation.
        output=command(['/usr/bin/xvfb-run','--auto-servernum','--server-args=-screen 0 1440x1080x24 -nolisten tcp',
            '/usr/bin/python3','/opt/crx-test/repo/tests/chrome_ui_smoke.py','--installed-package',
            '--sample-report','/opt/crx-test/report.json','--screenshots-dir','/home/reviewer/acceptance-ui/full-ui'],user=True,timeout=440)
        assert'Chrome UI smoke passed'in output;result['full_automatic_extension_ui_passed']=True
        doctor=json.loads(command(['/usr/bin/crx-setup','doctor','--packaged','--deep','--json'],user=True,timeout=180))
        assert doctor['features']['offline_chrome']=='ready',doctor
        fixture=next(c['detail']for c in doctor['checks']if c['id']=='chrome_fixture')
        assert fixture['network_interfaces']==['lo']and not fixture['host_home_visible']and not fixture['network_probe']['connected']
        assert'Seccomp-BPF sandbox\tYes'in fixture['chrome_sandbox_status']
        result['chrome_sandbox_verified']=True;result['doctor']=doctor
        command(['/usr/bin/env','GSK_RENDERER=cairo','GTK_A11Y=none','/usr/bin/xvfb-run','--auto-servernum',
            '--server-args=-screen 0 1200x900x24 -nolisten tcp','/usr/bin/python3','/opt/crx-test/repo/tests/setup_ui_smoke.py',
            '--output','/home/reviewer/acceptance-ui/setup'],user=True,timeout=100)
        result['native_setup_ui']=json.loads(Path('/home/reviewer/acceptance-ui/setup/result.json').read_text())
        assert result['native_setup_ui']['passed']and hashes()==original
        result['package_sha256']=hashlib.sha256(Path('/opt/crx-test/upgrade.deb').read_bytes()).hexdigest()
        authorizer=Path('/opt/crx-test/authorization-fixture')
        if authorizer.is_file():
            shutil.copyfile(authorizer,'/usr/bin/pkexec');os.chmod('/usr/bin/pkexec',0o4755)
            command(['/usr/bin/env','GSK_RENDERER=cairo','GTK_A11Y=none','/usr/bin/xvfb-run','--auto-servernum',
                '--server-args=-screen 0 1200x900x24 -nolisten tcp','/usr/bin/python3','/opt/crx-test/repo/tests/setup_ui_smoke.py',
                '--uninstall','--output','/home/reviewer/acceptance-ui/uninstall'],user=True,timeout=180)
            result['native_uninstall_ui']=json.loads(Path('/home/reviewer/acceptance-ui/uninstall/result.json').read_text())
            assert result['native_uninstall_ui']['passed']
        else:command(['dpkg','--purge','crx-local-analyzer'])
        assert not Path('/usr/share/google-chrome/extensions/iolpdellfmojghkcgmdfanleeoaohefa.json').exists()
        assert not Path('/etc/opt/chrome/native-messaging-hosts/org.crx_local_analyzer.packaged.json').exists()
        result['removed_from_chrome']=browser(absent=True)
        assert LEGACY.read_bytes()==legacy_manifest and Path(legacy['host']).is_file()and hashes()==original
        result.update(passed=True,reports_preserved=len(original),legacy_development_installation_preserved=True,
            no_unpacked_loading=True,no_enterprise_force_install_policy=True,no_chrome_profile_edits=True)
    except Exception as e:
        result['error']=str(e)[-5000:];result['traceback']=traceback.format_exc()[-3000:]
    finally:
        result['seconds']=round(time.monotonic()-started,3);result['network_interfaces']=os.listdir('/sys/class/net')
        with Path('/root/crx-deb-vm-result.json').open('w')as f:f.write(json.dumps(result,indent=2)+'\n');f.flush();os.fsync(f.fileno())
        subprocess.run(['systemctl','--no-block','poweroff'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


if __name__=='__main__':main()
