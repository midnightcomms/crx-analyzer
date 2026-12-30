"""Offline library round trips, destructive-action previews, and real scan cancellation.
All mutations use disposable homes. The supplied CRX is already local.
"""
from pathlib import Path
import select
import argparse,base64,hashlib,json,os,shutil,sqlite3,struct,subprocess,tempfile,time,uuid,zipfile
ROOT=Path(__file__).resolve().parents[1]
class Native:
 def __init__(self,home,host):self.home=home;self.p=subprocess.Popen([str(host)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={**os.environ,'HOME':str(home)})
 def send(self,op,data=None):
  body=json.dumps({'request_id':'library-test','operation':op,'data':data or{}}).encode();self.p.stdin.write(struct.pack('=I',len(body))+body);self.p.stdin.flush()
 def read(self):
  header=self.p.stdout.read(4);assert len(header)==4,self.p.stderr.read().decode()[-2000:];size=struct.unpack('=I',header)[0];assert size<=1024*1024
  raw=b''
  while len(raw)<size:raw+=self.p.stdout.read(size-len(raw))
  return json.loads(raw)
 def call(self,op,data=None,ok=True):
  self.send(op,data);r=self.read();assert r['ok']is ok,r;return r['result']if ok else r['error']
 def close(self):self.p.stdin.close();assert self.p.wait(timeout=10)==0

def snapshot(home):
 p=home/'.local/share/crx-local-analyzer/reports.sqlite3'
 with sqlite3.connect(p)as db:return {i:hashlib.sha256(t.encode()).hexdigest()for i,t in db.execute('SELECT id,report_json FROM reports')}
def seed(home,host,archive,id):
 home.mkdir(mode=0o700);now=int(time.time()*1000);result=json.loads(subprocess.check_output([str(host),'--analyze-static-local-crx',str(archive),id,'--keep-archive'],env={**os.environ,'HOME':str(home)},text=True,timeout=180));report_id=str(uuid.uuid4());report={'report_schema_version':1,'kind':'static_analysis','item':{'id':id,'name':'Offline library fixture','version':result['analysis']['version']},'captured_at_ms':now,'completed_at_ms':int(time.time()*1000),'result':result};n=Native(home,host);n.call('import_report',{'id':report_id,'report':report});n.call('import_catalog',{'source_url':'https://example.test/local-catalog','captured_at_ms':now,'items':[{'rank':1,'id':id,'name':'Cached fixture','users':100}]});batch=str(uuid.uuid4());n.call('start_batch',{'id':batch,'items':[report['item']]});n.close();return report_id,report,batch

def upload(n,raw):
 start=n.call('restore_start',{'bytes':len(raw)});offset=0
 while offset<len(raw):
  chunk=raw[offset:offset+start['chunk_bytes']];r=n.call('restore_chunk',{'id':start['id'],'offset':offset,'base64':base64.b64encode(chunk).decode()});offset+=len(chunk);assert r['received']==offset
 return start['id']
def rewrite_zip(raw,transform):
 import io
 result=io.BytesIO()
 with zipfile.ZipFile(io.BytesIO(raw))as original,zipfile.ZipFile(result,'w',compression=zipfile.ZIP_STORED)as new:
  entries={info.filename:original.read(info.filename)for info in original.infolist()};transform(entries)
  for name,data in entries.items():new.writestr(name,data)
 return result.getvalue()

def checks(base,host,archive,id,dynamic):
 a=base/'source';report_id,report,batch=seed(a,host,archive,id);old=snapshot(a);saved=a/'.local/share/crx-local-analyzer'/report['result']['archive_storage']['relative_path'];crx=saved.read_bytes();native=Native(a,host)
 backup=native.call('create_backup',{'include_archives':True,'preferences':{'reportView':'technical','dateFormat':'utc'}});raw=Path(backup['path']).read_bytes();assert backup['reports']==1 and backup['archives']==1 and hashlib.sha256(raw).hexdigest()==backup['sha256']
 copied=bytearray();offset=0
 while offset<len(raw):
  page=native.call('backup_chunk',{'id':backup['id'],'offset':offset});copied.extend(base64.b64decode(page['base64']));offset=page['next_offset']
 assert copied==raw
 b=base/'destination';b.mkdir(mode=0o700);dest=Native(b,host);token=upload(dest,raw);preview=dest.call('restore_preview',{'id':token});assert preview['counts']['reports_to_add']==1 and preview['archives']==1,preview
 assert 'preview'in dest.call('restore_apply',{'id':token,'preview_hash':'bad'},False).lower()
 restored=dest.call('restore_apply',{'id':token,'preview_hash':preview['preview_hash']});assert restored['reports_overwritten']==0 and restored['archives_added']==1
 assert snapshot(b)==old;assert(b/'.local/share/crx-local-analyzer'/report['result']['archive_storage']['relative_path']).read_bytes()==crx
 assert dest.call('get_report',{'id':report_id})==report;assert dest.call('batch_status',{'id':batch})['pending']==1;assert dest.call('catalog_status')['imported'];assert restored['preferences']=={'reportView':'technical','dateFormat':'utc'}
 again=dest.call('restore_preview',{'id':token});assert again['counts']['identical_reports_kept']==1;dest.call('restore_apply',{'id':token,'preview_hash':again['preview_hash']});assert snapshot(b)==old
 # Manifest/path/hash tampering is rejected without touching the destination library.
 def badhash(entries):
  manifest=json.loads(entries['manifest.json']);manifest['files'][0]['sha256']='0'*64;entries['manifest.json']=json.dumps(manifest).encode()
 def traversal(entries):entries['../outside.txt']=b'never extract me'
 def duplicate(entries):entries['unknown.bin']=b'unlisted'
 for change in [badhash,traversal,duplicate]:
  bad=upload(dest,rewrite_zip(raw,change));error=dest.call('restore_preview',{'id':bad},False);assert error;assert snapshot(b)==old
 # A valid bundle containing a colliding report ID cannot overwrite or relink old evidence.
 def conflict(entries):
  name='reports/'+report_id+'.json';changed=json.loads(entries[name]);changed['item']['name']='Conflicting backup name';entries[name]=json.dumps(changed).encode();manifest=json.loads(entries['manifest.json'])
  for f in manifest['files']:
   if f['name']==name:f.update(bytes=len(entries[name]),sha256=hashlib.sha256(entries[name]).hexdigest())
  entries['manifest.json']=json.dumps(manifest).encode()
 clash=upload(dest,rewrite_zip(raw,conflict));plan=dest.call('restore_preview',{'id':clash});assert plan['counts']['conflicting_reports_kept']==1;assert 'blocked'in dest.call('restore_apply',{'id':clash,'preview_hash':plan['preview_hash']},False).lower();assert snapshot(b)==old
 # Cleanup is explicit, stale previews fail, and linked reports survive CRX removal.
 h=report['result']['acquisition']['sha256'];summary=dest.call('storage_summary');assert summary['totals']['archives']['count']==1;plan=dest.call('storage_preview',{'kind':'archive','id':h});assert plan['references']['count']==1 and plan['references']['items'][0]['id']==report_id
 assert 'protected'in dest.call('storage_remove',{'kind':'archive','id':h,'preview_hash':'bad'},False)
 linked=str(uuid.uuid4());dest.call('import_report',{'id':linked,'report':report});with_link=snapshot(b)
 assert 'changed'in dest.call('storage_remove',{'kind':'archive','id':h,'preview_hash':plan['preview_hash']},False)
 plan=dest.call('storage_preview',{'kind':'archive','id':h});assert plan['references']['count']==2
 dest.call('storage_policy',{'archive_limit_bytes':1});assert(b/'.local/share/crx-local-analyzer'/report['result']['archive_storage']['relative_path']).read_bytes()==crx
 # This deletion touches only the disposable restored copy, never the source CRX.
 dest.call('storage_remove',{'kind':'archive','id':h,'preview_hash':plan['preview_hash']});assert snapshot(b)==with_link;assert not(b/'.local/share/crx-local-analyzer'/report['result']['archive_storage']['relative_path']).exists();assert saved.read_bytes()==crx
 p=dest.call('storage_preview',{'kind':'restore','id':clash});dest.call('storage_remove',{'kind':'restore','id':clash,'preview_hash':p['preview_hash']});assert snapshot(b)==with_link
 quota_plan=dest.call('restore_preview',{'id':token});assert 'storage limit'in dest.call('restore_apply',{'id':token,'preview_hash':quota_plan['preview_hash']},False);assert snapshot(b)==with_link
 # Cancellation runs against a real worker and, optionally, the real offline Chrome scope.
 cancellation=[]
 for mode in ['static']+(['dynamic']if dynamic else[]):
  request_id=str(uuid.uuid4());runner=Native(a,host);runner.send('analyze_saved_crx_and_save',{'source_report_id':report_id,'report_id':request_id,'mode':mode});seen=[]
  for _ in range(4000):
   jobs=native.call('list_scans')['items'];job=next((v for v in jobs if v['id']==request_id),None)
   if job:
    seen.append(job['stage'])
    if job['stage']==('chrome_run'if mode=='dynamic'else'source_scan'):break
    if job['state']not in ['running','cancelling']:raise AssertionError(job)
   time.sleep(.01)
  else:
   if select.select([runner.p.stdout],[],[],0)[0]:raise AssertionError(('Analysis ended before a stage could be observed',runner.read(),jobs,mode))
   raise AssertionError(('No cancellable analysis stage was observed',jobs,mode))
  native.call('cancel_analysis',{'id':request_id});reply=runner.read();assert not reply['ok']and reply['error']=='Analysis cancelled',reply;runner.close();state=native.call('scan_status',{'id':request_id});assert state['state']=='cancelled',state
  assert snapshot(a)==old and saved.read_bytes()==crx
  if dynamic:
   units=subprocess.run(['systemctl','--user','list-units','--all','--plain','--no-legend',f'crx-native-{runner.p.pid}-*'],capture_output=True,text=True,timeout=10);assert not any(' running 'in line for line in units.stdout.splitlines()),units.stdout
  cancellation.append({'mode':mode,'cancelled':True,'seen_stages':sorted(set(seen)),'old_reports_and_archive_preserved':True})
 # A successful scan still produces a new report and a completed progress record.
 complete=str(uuid.uuid4());native.call('analyze_saved_crx_and_save',{'source_report_id':report_id,'report_id':complete,'mode':'static'});assert native.call('scan_status',{'id':complete})['state']=='complete';assert native.call('get_report',{'id':report_id})==report
 assert all(snapshot(a)[k]==v for k,v in old.items());native.close();dest.close()
 return {'passed':True,'network_downloads':0,'backup_restores_reports_archives_preferences_catalog_and_batches':True,'same_backup_restore_is_idempotent':True,'tampered_and_unsafe_backups_refused':True,'conflicting_report_ids_block_restore':True,'cleanup_requires_current_preview':True,'archive_removal_keeps_linked_reports':True,'storage_limit_keeps_existing_archives':True,'temporary_restore_cleanup_tested':True,'source_reports_and_crxs_preserved':True,'scan_cancellation':cancellation,'completed_scan_progress_tested':True,'normal_user_library_used':False}

def main():
 p=argparse.ArgumentParser();p.add_argument('--archive',type=Path,required=True);p.add_argument('--id',required=True);p.add_argument('--host',type=Path,default=ROOT/'target/release/crx-local-host');p.add_argument('--dynamic',action='store_true');p.add_argument('--output',type=Path,required=True);args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='crx-library-tools-')as temporary:result=checks(Path(temporary),args.host.resolve(),args.archive,args.id,args.dynamic)
 (args.output/'acceptance.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
