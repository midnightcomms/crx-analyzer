"""Booted Linux acceptance using genuine pkexec, polkitd, PAM and GTK agents."""
import grp
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import termios
import shutil
import sqlite3
import subprocess
import time
import traceback

HOME=Path('/home/reviewer');APP=HOME/'.local/share/crx-local-analyzer';DB=APP/'reports.sqlite3';OUT=HOME/'acceptance-ui'

def run(args,**kwargs):
    p=subprocess.run(args,capture_output=True,text=True,timeout=kwargs.pop('timeout',60),**kwargs)
    if p.returncode:raise RuntimeError(json.dumps({'command':args,'exit':p.returncode,'stderr':p.stderr[-2500:],'stdout':p.stdout[-1500:]}))
    return p.stdout

def hashes():
    with sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True)as c:return{i:hashlib.sha256(v.encode()).hexdigest()for i,v in c.execute('SELECT id,report_json FROM reports')}

def login_session(name):
    # A PTY has no local seat. Exercise the same local-seat policy as a desktop
    # login, using an actual active virtual console provided by the VM kernel.
    control=os.open('/dev/tty0',os.O_RDWR|os.O_NOCTTY)
    try:fcntl.ioctl(control,0x5606,9);fcntl.ioctl(control,0x5607,9) # VT_ACTIVATE / VT_WAITACTIVE
    finally:os.close(control)
    pid=os.fork()
    if pid==0:
        output=os.open(OUT/(name+'-session.stdout.log'),os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o644)
        try:
            os.setsid();terminal=os.open('/dev/tty9',os.O_RDWR)
            fcntl.ioctl(terminal,termios.TIOCSCTTY,0)
            for descriptor in [0,1,2]:os.dup2(terminal,descriptor)
            os.execl('/bin/login','login','-f','reviewer')
        except BaseException:
            os.write(output,traceback.format_exc().encode());os._exit(127)
    started=time.monotonic();finished=False;last_diagnostic=0
    try:
        while time.monotonic()-started<220:
            time.sleep(.3)
            child,status=os.waitpid(pid,os.WNOHANG)
            if child:finished=True;return os.waitstatus_to_exitcode(status)
            if time.monotonic()-last_diagnostic>5:
                last_diagnostic=time.monotonic()
                diagnostic='\n'.join(p.name+' '+(p/'comm').read_text().strip()for p in Path('/proc').iterdir()if p.name.isdigit()and(p/'comm').exists())
                with (OUT/(name+'-processes.log')).open('w')as f:f.write(diagnostic);f.flush();os.fsync(f.fileno())
            if time.monotonic()-started>45 and not(OUT/name/'progress.json').exists():
                raise AssertionError('The PAM login did not start the graphical test; see session and process logs.')
        raise AssertionError('The real graphical authorization test exceeded 220 seconds')
    finally:
        if not finished:
            try:os.killpg(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            os.waitpid(pid,0)

def main():
    result={'passed':False,'scope':'Real Polkit and graphical agent in a booted Linux VM with no NIC','network_interfaces':os.listdir('/sys/class/net'),'authorization_stand_in':False};started=time.monotonic()
    try:
        result['os_release']=Path('/etc/os-release').read_text();result['kernel']=run(['uname','-r']).strip();result['systemd_version']=run(['/usr/lib/systemd/systemd','--version']).splitlines()[0]
        assert result['network_interfaces']==['lo'];run(['ip','link','set','lo','up'])
        APP.mkdir(parents=True,exist_ok=True);OUT.mkdir(exist_ok=True)
        for p in [HOME/'.local',HOME/'.local/share',APP,OUT]:os.chown(p,19001,19001)
        shutil.copyfile('/opt/crx-test/reference.sqlite3',DB);os.chown(DB,19001,19001);DB.chmod(0o600)
        archives=APP/'archives';archives.mkdir(mode=0o700,exist_ok=True);os.chown(archives,19001,19001)
        sentinel=archives/(hashlib.sha256(b'release preservation sentinel').hexdigest()+'.crx');sentinel.write_bytes(b'release preservation sentinel');sentinel.chmod(0o600);os.chown(sentinel,19001,19001);saved_hash=hashlib.sha256(sentinel.read_bytes()).hexdigest()
        original=hashes();before=hashlib.sha256(DB.read_bytes()).hexdigest();assert original
        provenance=json.loads(Path('/opt/crx-test/polkit-provenance.json').read_text());result['polkit_packages']=provenance['host_packages']
        for name in ['usr/bin/pkexec','usr/lib/polkit-1/polkitd','usr/lib/polkit-1/polkit-agent-helper-1']:
            p=Path('/')/name;assert hashlib.sha256(p.read_bytes()).hexdigest()==provenance['files'][name]['sha256']
        assert Path('/usr/bin/pkexec').stat().st_mode&0o7777==0o4755
        common_auth=Path('/etc/pam.d/common-auth').read_text()
        assert'pam_unix.so'in common_auth and'pam_deny.so'in common_auth
        (OUT/'pam-common-auth.txt').write_text(common_auth)
        result['standard_unix_password_authentication']=True
        run(['systemd-sysusers']);run(['systemd-tmpfiles','--create','/usr/lib/tmpfiles.d/polkitd.conf'])
        run(['systemctl','daemon-reload']);run(['systemctl','start','systemd-logind.service','polkit.service'])
        run(['systemctl','start','user@19001.service'])
        result['daemon_status']=run(['systemctl','is-active','polkit.service']).strip()
        result['pkexec_version']=run(['/usr/bin/pkexec','--version']).strip()
        # Attach all three standard descriptors to the controlling console.
        # Check the genuine PAM session before longer browser tests, keeping
        # authentication policy intact.
        run(['/usr/sbin/chpasswd'],input='reviewer:'+secrets.token_hex(16)+'\n')
        profile=HOME/'.profile';profile.write_text('printf \"%s\\n\" \"$XDG_SESSION_ID\" > /home/reviewer/acceptance-ui/preflight-session.txt\nexit 0\n');os.chown(profile,19001,19001);profile.chmod(0o600)
        preflight=login_session('preflight')
        assert preflight==0 and (OUT/'preflight-session.txt').read_text().strip(),('PAM login preflight failed',preflight)
        result['console_pam_preflight_passed']=True
        if Path('/opt/crx-test/login-preflight-only').exists():
            result.update(passed=True,login_preflight_only=True);return
        automatic=Path('/opt/crx-test/chrome_policy_smoke.py').is_file()
        metadata_upgrade=Path('/opt/crx-test/metadata-upgrade-marker').is_file()
        if automatic:
            # Keep the fixture user's bus alive between the real PAM sessions
            # and subsequent noninteractive Chrome checks. Authorization still
            # uses each actual active console login and the standard agent.
            run(['loginctl','enable-linger','reviewer'])
            result['test_user_linger_enabled']=True
        def managed_chrome(name,absent=False,metadata_state='ready'):
            with sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True)as c:sample=c.execute('SELECT name FROM reports ORDER BY completed_at_ms DESC,id DESC LIMIT 1').fetchone()[0]
            cmd=['runuser','-u','reviewer','--','env','XDG_RUNTIME_DIR=/run/user/19001','DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/19001/bus','GSK_RENDERER=cairo',
                'xvfb-run','--auto-servernum','--server-args=-screen 0 1280x1000x24 -nolisten tcp','python3','/opt/crx-test/chrome_policy_smoke.py',
                '--reports',str(len(original)),'--sample-name',sample,'--output',str(OUT/name)]
            if absent:cmd+=['--absent']
            else:
                state=json.loads(run(['runuser','-u','reviewer','--','/usr/bin/crx-setup','package-status']))
                assert state['managed_chrome_install']is True,state
                cmd+=['--version',state['extension_version']]
                if metadata_upgrade:cmd+=['--metadata-state',metadata_state]
            return json.loads(run(cmd,timeout=150))
        if Path('/opt/crx-test/chrome_reinstall_smoke.py').is_file():
            def chrome(phase,folder=None,version=None):
                cmd=['runuser','-u','reviewer','--','env','XDG_RUNTIME_DIR=/run/user/19001','DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/19001/bus',
                    'xvfb-run','--auto-servernum','--server-args=-screen 0 1280x1000x24 -nolisten tcp','python3','/opt/crx-test/chrome_reinstall_smoke.py',
                    '--phase',phase,'--reports',str(len(original)),'--output',str(OUT/('chrome-'+phase))]
                if folder:cmd+=['--folder',str(folder)]
                if version:cmd+=['--version',version]
                return json.loads(run(cmd,timeout=150))
            run(['dpkg','--install','/opt/crx-test/legacy.deb'])
            if metadata_upgrade:
                result['previous_metadata_health']=managed_chrome('previous-metadata-health',metadata_state='unavailable')
            else:result['chrome_removal']=chrome('seed')
            run(['dpkg','--install','/opt/crx-test/package.deb'])
            status=json.loads(run(['runuser','-u','reviewer','--','env','XDG_CONFIG_HOME=/home/reviewer/chrome-test-config','/usr/bin/crx-setup','package-status']))
            if not metadata_upgrade:
                assert any(p['status']=='removed_in_chrome'for p in status['chrome_profiles']),status
                result['chrome_removed_state_detected']=True
            result['chrome_restore_setup']=json.loads(run(['runuser','-u','reviewer','--','env','XDG_CONFIG_HOME=/home/reviewer/chrome-test-config','GSK_RENDERER=cairo','GTK_A11Y=none',
                'xvfb-run','--auto-servernum','--server-args=-screen 0 1280x1000x24 -nolisten tcp','python3','/opt/crx-test/chrome_restore_setup_smoke.py',
                '--output',str(OUT/'chrome-setup')],timeout=60))
            if automatic:
                result['automatic_chrome_recovery']=managed_chrome('automatic-chrome-recovery')
                doctor=json.loads(run(['runuser','-u','reviewer','--','env','XDG_RUNTIME_DIR=/run/user/19001','DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/19001/bus',
                    '/usr/bin/crx-setup','doctor','--packaged','--deep','--json'],timeout=150))
                (OUT/'deep-packaged-health.json').write_text(json.dumps(doctor,indent=2)+'\n')
                assert doctor['features']['static_analysis']=='ready'and doctor['features']['offline_chrome']=='ready',doctor
                if metadata_upgrade:
                    assert doctor['features']['image_metadata']=='ready',doctor
                    image=next(c for c in doctor['checks']if c['id']=='image_metadata')
                    assert image['status']=='pass'and image['detail']['execution_tested']is True,image
                    assert all(f['source']=='bundled'and f['version']=='13.68'for f in image['detail']['fixtures']),image
                    result['bundled_metadata_extraction_passed']=True
                fixture=next(c for c in doctor['checks']if c['id']=='chrome_fixture')
                assert fixture['status']=='pass'
                result['deep_offline_health_passed']=True
            else:
                result['chrome_restore']=chrome('restore',Path(status['recovery_extension']))
                result['chrome_update_after_restore']=chrome('check',version=status['extension_version'])
            assert hashes()==original and hashlib.sha256(DB.read_bytes()).hexdigest()==before
            assert hashlib.sha256(sentinel.read_bytes()).hexdigest()==saved_hash
        if Path('/opt/crx-test/library-fixture.crx').is_file():
            library=json.loads(run(['runuser','-u','reviewer','--','env','XDG_RUNTIME_DIR=/run/user/19001','DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/19001/bus','python3','/opt/crx-test/repo/tests/library_tools_linux.py','--host','/usr/lib/crx-local-analyzer/crx-local-host','--archive','/opt/crx-test/library-fixture.crx','--id',Path('/opt/crx-test/library-id.txt').read_text().strip(),'--dynamic','--output',str(OUT/'library-tools')],timeout=180))
            assert library['passed'];result['library_tools']=library
        try:grp.getgrnam('sudo')
        except KeyError:run(['groupadd','sudo'])
        run(['usermod','-aG','sudo','reviewer'])
        password=secrets.token_hex(16)
        run(['/usr/sbin/chpasswd'],input='reviewer:'+password+'\n')
        credential=HOME/'polkit-test-password';credential.write_text(password);credential.chmod(0o600);os.chown(credential,19001,19001)
        profile=HOME/'.profile'
        agents={'mate':'/usr/libexec/polkit-mate-authentication-agent-1','gnome':'/usr/lib/policykit-1-gnome/polkit-gnome-authentication-agent-1'}
        result['agents']={}
        for name,agent in agents.items():
            run(['dpkg','--install','/opt/crx-test/package.deb'])
            if automatic and name=='gnome':result['automatic_reinstall']=managed_chrome('automatic-reinstall')
            policy=run(['/usr/bin/pkaction','--action-id','org.midnightcomms.crx-local-analyzer.remove','--verbose'])
            assert'auth_admin'in policy and'org.midnightcomms.crx-local-analyzer.remove'in policy
            (OUT/(name+'-policy.txt')).write_text(policy)
            command=['/usr/bin/env','LANG=C.UTF-8','GSK_RENDERER=cairo','GTK_A11Y=none','/usr/bin/dbus-run-session','--','/usr/bin/xvfb-run',
                '--auto-servernum','--server-args=-screen 0 1280x1000x24 -nolisten tcp','/usr/bin/python3','/opt/crx-test/real_polkit_ui.py','--agent',agent,'--output',str(OUT/name)]
            import shlex
            profile.write_text('exec '+shlex.join(command)+'\n');os.chown(profile,19001,19001);profile.chmod(0o600)
            (OUT/'root-progress.json').write_text(json.dumps({'agent':name,'stage':'starting_pam_login'})+'\n')
            exit_code=login_session(name)
            output=OUT/name/'result.json'
            if output.is_file():
                state=json.loads(output.read_text());result['agents'][name]=state
                assert state['passed'],state.get('error')
            else:
                for device in ['/dev/vcs9','/run/nologin','/etc/nologin']:
                    if Path(device).is_file()or device.startswith('/dev/'):
                        try:(OUT/(name+'-'+Path(device).name+'.txt')).write_text(Path(device).read_bytes().decode(errors='replace'))
                        except OSError:pass
                raise AssertionError('No graphical test result: exit='+str(exit_code)+' '+(OUT/(name+'-session.stdout.log')).read_text()[-1500:])
            assert exit_code==0,(exit_code,(OUT/(name+'-session.stdout.log')).read_text()[-1000:])
            assert hashes()==original and hashlib.sha256(DB.read_bytes()).hexdigest()==before
            assert hashlib.sha256(sentinel.read_bytes()).hexdigest()==saved_hash
            if automatic:
                assert not Path('/etc/opt/chrome/policies/managed/midnightcomms-crx-local-analyzer.json').exists()
                result['chrome_after_'+name+'_uninstall']=managed_chrome('after-'+name+'-uninstall',absent=True)
        rules=[]
        for directory in ['/etc/polkit-1/rules.d','/usr/share/polkit-1/rules.d','/var/lib/polkit-1/rules.d']:
            for p in Path(directory).glob('*.rules'):
                assert p.name in ['49-ubuntu-admin.rules','50-default.rules','systemd-networkd.rules'];rules.append(str(p))
        result.update(passed=True,reports_preserved=len(original),database_bytes_preserved=True,
            all_report_payloads_preserved=True,saved_crx_preserved=True,only_standard_admin_rules=rules,
            package_sha256=hashlib.sha256(Path('/opt/crx-test/package.deb').read_bytes()).hexdigest())
    except Exception as error:result['error']=str(error)[-5000:];result['traceback']=traceback.format_exc()[-5000:]
    finally:
        try:
            (OUT/'polkit-journal.log').write_text(run(['journalctl','-u','polkit.service','--no-pager','-o','short-precise']))
            (OUT/'logind-journal.log').write_text(run(['journalctl','-u','systemd-logind.service','--no-pager','-o','short-precise']))
            (OUT/'login-journal.log').write_text(run(['journalctl','-t','login','--no-pager','-o','short-precise']))
            (OUT/'sessions-journal.log').write_text(run(['journalctl','-u','systemd-user-sessions.service','--no-pager','-o','short-precise']))
        except Exception:pass
        for p in [HOME/'polkit-test-password',HOME/'.profile']:p.unlink(missing_ok=True)
        result['seconds']=round(time.monotonic()-started,3)
        with Path('/root/crx-deb-vm-result.json').open('w')as f:json.dump(result,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
        subprocess.run(['systemctl','--no-block','poweroff'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
if __name__=='__main__':main()
