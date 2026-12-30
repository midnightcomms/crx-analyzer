"""Exercise root policy-conflict checks only inside a disposable container."""
from pathlib import Path
import hashlib,json,os,subprocess,tempfile
DIRECTORY=Path('/etc/opt/chrome/policies/managed');OWN=DIRECTORY/'midnightcomms-crx-local-analyzer.json'
SCRIPT='/var/lib/dpkg/info/crx-local-analyzer.preinst'
assert os.geteuid()==0 and os.listdir('/sys/class/net')==['lo']
assert Path('/input/tests/chrome_policy_preflight.py').is_file(),'Requires the test container mount'
def check(good=True):
 r=subprocess.run(['/usr/bin/python3','-I','-B',SCRIPT,'upgrade','0.2.0'],capture_output=True,text=True,timeout=10)
 assert(r.returncode==0)==good,(r.returncode,r.stderr[-1200:])
original=OWN.read_bytes();names=set(p.name for p in DIRECTORY.iterdir());check()
with tempfile.TemporaryDirectory(prefix='crx-preinst-python-')as temporary:
 folder=Path(temporary);marker=folder/'injected'
 (folder/'sitecustomize.py').write_text('from pathlib import Path;Path('+repr(str(marker))+').write_text("injected")')
 environment=dict(os.environ,PYTHONPATH=str(folder))
 subprocess.run([SCRIPT,'upgrade','0.2.0'],env=environment,check=True,capture_output=True,timeout=10)
 assert not marker.exists()
case=DIRECTORY/'crx-test-unrelated.json';assert not case.exists()
try:
 case.write_text('{"HomepageLocation":"about:blank"}\n');case.chmod(0o644)
 before=case.read_bytes();check();assert case.read_bytes()==before
finally:case.unlink(missing_ok=True)
for key in ['ExtensionSettings','ExtensionInstallForcelist','ExtensionInstallBlocklist']:
 try:
  value={'*':{'installation_mode':'blocked'}}if key=='ExtensionSettings'else['a'*32]
  case.write_text(json.dumps({key:value})+'\n');case.chmod(0o644);before=case.read_bytes()
  check(False);assert case.read_bytes()==before and OWN.read_bytes()==original
 finally:case.unlink(missing_ok=True)
try:
 OWN.write_text('{"ExtensionSettings":{},"HomepageLocation":"about:blank"}\n');before=OWN.read_bytes()
 check(False);assert OWN.read_bytes()==before
finally:OWN.write_bytes(original)
try:
 OWN.chmod(0o664);check(False)
finally:OWN.chmod(0o644)
try:
 case.symlink_to(OWN);check(False);assert OWN.read_bytes()==original
finally:case.unlink(missing_ok=True)
check();assert set(p.name for p in DIRECTORY.iterdir())==names
print(json.dumps({'passed':True,'own_policy_update_allowed':True,'unrelated_policy_preserved':True,
 'conflicting_extension_policy_refused':True,'customized_own_policy_preserved':True,'writable_or_linked_policy_refused':True,
 'python_startup_injection_ignored':True,'original_policy_sha256':hashlib.sha256(original).hexdigest()}))
