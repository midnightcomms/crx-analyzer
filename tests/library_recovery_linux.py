"""Interrupt real host filesystem operations in disposable homes, without product hooks.

LD_PRELOAD belongs only to the test process. It injects SIGKILL or ENOSPC at a
selected SQLite WAL write / manifest rename. No untrusted extension is executed.
"""
from pathlib import Path
import argparse,ctypes as C,hashlib,json,os,shutil,signal,sqlite3,subprocess,tempfile,uuid
from library_tools_linux import Native,seed,snapshot,upload
ROOT=Path(__file__).resolve().parents[1]
class FaultNative(Native):
 def __init__(self,home,host,env):
  self.home=home;self.p=subprocess.Popen([str(host)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={**os.environ,'HOME':str(home),**env})
def assert_integrity(home,original):
 app=home/'.local/share/crx-local-analyzer'
 with sqlite3.connect((app/'reports.sqlite3').as_uri()+'?mode=ro',uri=True)as c:
  assert c.execute('pragma integrity_check').fetchone()[0]=='ok'
  assert not c.execute('pragma foreign_key_check').fetchall()
 assert all(snapshot(home).get(k)==v for k,v in original.items())
def environment(shim,base,target,op,action,when='before'):
 marker=base/(str(uuid.uuid4())+'.fault')
 return {'LD_PRELOAD':str(shim),'CRX_TEST_TARGET':str(target),'CRX_TEST_IO':op,'CRX_TEST_ACTION':action,'CRX_TEST_MARKER':str(marker),'CRX_TEST_WHEN':when},marker
def killed(n,marker):
 assert n.p.wait(timeout=90)==-9,(n.p.returncode,n.p.stderr.read().decode()[-2000:]);assert marker.read_text()=='fault reached\n';assert not n.p.stdout.read()
def interrupt_registration(host,env,target,when,base):
 # Trace only this test-owned child. Rust's atomic rename uses a direct syscall,
 # which bypasses LD_PRELOAD. Stop at the actual rename syscall boundary.
 libc=C.CDLL(None,use_errno=True);libc.ptrace.argtypes=[C.c_uint,C.c_int,C.c_void_p,C.c_void_p];libc.ptrace.restype=C.c_long
 fields='r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs'.split()
 class Registers(C.Structure):_fields_=[(name,C.c_ulonglong)for name in fields]
 output=base/(str(uuid.uuid4())+'.install-log');fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);pid=os.fork()
 if pid==0:
  os.dup2(fd,1);os.dup2(fd,2);os.close(fd)
  if libc.ptrace(0,0,None,None)!=0:os._exit(120)
  os.kill(os.getpid(),signal.SIGSTOP);os.execve(str(host),[str(host),'--install'],env)
 os.close(fd);stopped=False;pending=False;found=False
 def trace(request,data=None):
  if libc.ptrace(request,pid,None,data)==-1:raise OSError(C.get_errno(),'ptrace')
 try:
  _,status=os.waitpid(pid,0);assert os.WIFSTOPPED(status);trace(0x4200,C.c_void_p(0x100001));trace(24)
  while True:
   _,status=os.waitpid(pid,0)
   if os.WIFEXITED(status)or os.WIFSIGNALED(status):stopped=True;raise AssertionError(('Registration fault not reached',status,output.read_text()[-2000:]))
   if os.WSTOPSIG(status)==(signal.SIGTRAP|0x80):
    regs=Registers();trace(12,C.cast(C.byref(regs),C.c_void_p));entry=C.c_longlong(regs.rax).value==-38
    if entry and regs.orig_rax in [82,264,316]:
     address=regs.rsi if regs.orig_rax==82 else regs.r10
     with open('/proc/'+str(pid)+'/mem','rb',buffering=0)as memory:path=os.pread(memory.fileno(),4096,address).split(b'\0',1)[0].decode(errors='replace')
     if path==str(target):pending=True
     if pending and when=='before':found=True;break
    elif not entry and pending:
     if regs.rax==0:found=True;break
     pending=False
   trace(24)
  os.kill(pid,signal.SIGKILL);_,status=os.waitpid(pid,0);stopped=True;assert os.WIFSIGNALED(status)and os.WTERMSIG(status)==signal.SIGKILL
 finally:
  if not stopped:
   try:os.kill(pid,signal.SIGKILL);os.waitpid(pid,0)
   except ProcessLookupError:pass
 assert found
def checks(base,host,previous,archive,id):
 shim=base/'io-fault.so';subprocess.run(['cc','-shared','-fPIC','-Wall','-Wextra','-Werror','-o',str(shim),str(ROOT/'tests/fixtures/io_fault.c'),'-ldl'],check=True)
 source=base/'source';rid,report,_=seed(source,host,archive,id);old=snapshot(source);n=Native(source,host)
 added=str(uuid.uuid4());n.call('import_report',{'id':added,'report':report});backup=n.call('create_backup',{'include_archives':True});raw=Path(backup['path']).read_bytes();n.close()
 cases=[]
 for action in ['kill','enospc']:
  home=base/('restore-'+action);shutil.copytree(source,home);app=home/'.local/share/crx-local-analyzer'
  # Model an older library missing the new record, retaining its saved archive.
  with sqlite3.connect(app/'reports.sqlite3')as c:c.execute('delete from reports where id=?',(added,))
  before=snapshot(home);crxs={p.name:hashlib.sha256(p.read_bytes()).hexdigest()for p in(app/'archives').glob('*.crx')}
  normal=Native(home,host);token=upload(normal,raw);plan=normal.call('restore_preview',{'id':token});normal.close()
  env,marker=environment(shim,base,app/'reports.sqlite3-wal','write',action)
  fault=FaultNative(home,host,env);data={'id':token,'preview_hash':plan['preview_hash']}
  if action=='kill':fault.send('restore_apply',data);killed(fault,marker)
  else:
   error=fault.call('restore_apply',data,False);assert marker.exists()and 'full'in error.lower(),error;fault.close()
  assert_integrity(home,before)
  assert {p.name:hashlib.sha256(p.read_bytes()).hexdigest()for p in(app/'archives').glob('*.crx')}==crxs
  normal=Native(home,host);plan=normal.call('restore_preview',{'id':token});normal.call('restore_apply',{'id':token,'preview_hash':plan['preview_hash']});normal.close();assert snapshot(home)==snapshot(source)
  cases.append({'operation':'restore','fault':action,'original_reports_and_crxs_preserved':True,'retry_passed':True})
 # Start from a genuine v1 schema; interrupt the v1->v4 SQLite transaction.
 for action in ['kill','enospc']:
  home=base/('migration-'+action);home.mkdir(mode=0o700);app=home/'.local/share/crx-local-analyzer';app.mkdir(parents=True,mode=0o700);db=app/'reports.sqlite3'
  with sqlite3.connect(source/'.local/share/crx-local-analyzer/reports.sqlite3')as src,sqlite3.connect(db)as c:
   c.execute(src.execute("select sql from sqlite_master where name='reports'").fetchone()[0]);rows=src.execute('select * from reports').fetchall();c.executemany('insert into reports values('+','.join('?'*len(rows[0]))+')',rows)
   c.executescript("CREATE TABLE jobs(id TEXT PRIMARY KEY,created_at_ms INTEGER NOT NULL);CREATE TABLE job_items(job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,item_index INTEGER NOT NULL,item_json TEXT NOT NULL,report_id TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'pending',error TEXT,PRIMARY KEY(job_id,item_index));PRAGMA user_version=1;")
  db.chmod(0o600);before=snapshot(home);env,marker=environment(shim,base,app/'reports.sqlite3-wal','write',action);fault=FaultNative(home,host,env)
  if action=='kill':fault.send('list_reports');killed(fault,marker)
  else:error=fault.call('list_reports',ok=False);assert marker.exists()and 'full'in error.lower(),error;fault.close()
  assert_integrity(home,before);snapshots=list((app/'backups').glob('migration-v1-*.sqlite3'));assert snapshots
  with sqlite3.connect(snapshots[0].as_uri()+'?mode=ro',uri=True)as c:assert c.execute('pragma integrity_check').fetchone()[0]=='ok'and c.execute('pragma user_version').fetchone()[0]==1
  normal=Native(home,host);assert len(normal.call('list_reports')['items'])==len(before);normal.close();assert_integrity(home,before)
  with sqlite3.connect(db)as c:assert c.execute('pragma user_version').fetchone()[0]==4
  cases.append({'operation':'migration','fault':action,'recovery_snapshot_valid':True,'original_reports_preserved':True,'retry_passed':True})
 # Kill either side of the atomic native registration switch. Matched releases
 # remain usable, and reinstall repairs aliases without changing report bytes.
 for when in ['before','after']:
  home=base/('upgrade-'+when);shutil.copytree(source,home);app=home/'.local/share/crx-local-analyzer';before=snapshot(home);env={**os.environ,'HOME':str(home)}
  old_install=json.loads(subprocess.check_output([str(previous),'--install'],env=env,text=True,timeout=180));manifest=home/'.config/google-chrome/NativeMessagingHosts/org.crx_local_analyzer.host.json';original=json.loads(manifest.read_text());assert old_install['host']==original['path']
  interrupt_registration(host,env,manifest,when,base)
  registered=json.loads(manifest.read_text());assert registered['path']==original['path']if when=='before'else registered['path']!=original['path']
  registered_host=Path(registered['path']);state=json.loads(subprocess.check_output([str(registered_host),'--inspect-install'],env=env,text=True,timeout=90));assert state['installed'];assert_integrity(home,before)
  installed=json.loads(subprocess.check_output([str(host),'--install'],env=env,text=True,timeout=180));assert installed['cli_aliases_ready'];assert_integrity(home,before)
  assert (app/'crx-local-host').resolve()==Path(installed['host']);assert (app/'crx-static-worker').resolve()==Path(installed['host']).with_name('crx-static-worker')
  cases.append({'operation':'upgrade','fault':'kill_'+when+'_registration_switch','matched_runtime_verified':True,'original_reports_preserved':True,'retry_passed':True})
 return {'passed':True,'offline':True,'product_fault_hooks_added':False,'real_user_library_used':False,'cases':cases}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--host',type=Path,required=True);p.add_argument('--previous-host',type=Path,required=True);p.add_argument('--archive',type=Path,required=True);p.add_argument('--id',required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 with tempfile.TemporaryDirectory(prefix='crx-recovery-test-')as t:result=checks(Path(t),a.host.resolve(),a.previous_host.resolve(),a.archive.resolve(),a.id)
 (a.output/'acceptance.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
