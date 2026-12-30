"""Exercise saved-CRX native reruns. Takes a local CRX; never acquires one online."""
from pathlib import Path
import argparse,hashlib,json,os,shutil,sqlite3,struct,subprocess,tempfile,time,uuid
ROOT=Path(__file__).resolve().parents[1]

def run(home,host,archive,extension_id,dynamic=False,output=None):
 env={**os.environ,'HOME':str(home)};original=home/'original-input.crx';shutil.copyfile(archive,original)
 captured=int(time.time()*1000)
 result=json.loads(subprocess.check_output([str(host),'--analyze-static-local-crx',str(original),extension_id,'--keep-archive'],env=env,text=True,timeout=180))
 source_id=str(uuid.uuid4());parent={'report_schema_version':1,'kind':'static_analysis','item':{'id':extension_id,'name':result['analysis']['name'][:200],'version':result['analysis']['version'],'developer_captured_at_ms':123456},'captured_at_ms':captured,'completed_at_ms':int(time.time()*1000),'result':result}
 def call(operation,data,ok=True):
  body=json.dumps({'request_id':'saved-rerun-test','operation':operation,'data':data}).encode()
  value=subprocess.run([str(host)],input=struct.pack('=I',len(body))+body,env=env,capture_output=True,timeout=420)
  assert value.returncode==0,value.stderr.decode();raw=value.stdout
  size=struct.unpack('=I',raw[:4])[0];reply=json.loads(raw[4:size+4]);assert reply['ok']is ok,reply
  return reply['result']if ok else reply['error']
 call('import_report',{'id':source_id,'report':parent});original.unlink()
 app=home/'.local/share/crx-local-analyzer';saved=app/result['archive_storage']['relative_path'];snapshot=saved.read_bytes();mtime=saved.stat().st_mtime_ns
 assert call('saved_archive_status',{'id':source_id})['available']
 assert call('saved_archive_status',{'id':source_id})['download_allowed']is False
 def hashes():
  with sqlite3.connect(app/'reports.sqlite3')as db:return {i:hashlib.sha256(t.encode()).hexdigest()for i,t in db.execute('SELECT id,report_json FROM reports')}
 baseline=hashes();reports=[]
 for mode in ['static']+(['dynamic']if dynamic else[]):
  report_id=str(uuid.uuid4());started=time.monotonic();ack=call('analyze_saved_crx_and_save',{'source_report_id':source_id,'report_id':report_id,'mode':mode})
  assert ack['archive_source']=='saved_archive'and ack['new_archive_download']is False and ack['source_report_id']==source_id and ack['id']==report_id
  report=call('get_report',{'id':report_id});assert report['item']==parent['item']and report['analysis_rerun']['archive_original_captured_at_ms']==captured
  assert report['result']['acquisition']['sha256']==result['acquisition']['sha256']and report['result']['acquisition']['source_host']=='saved_archive'
  assert report['result']['analysis']['signature_verified']and report['result']['analysis']['webstore_proof_verified']
  assert call('get_report',{'id':source_id})==parent
  assert any(row['id']==report_id for row in call('list_reports',{'limit':25})['items'])
  assert any(row['id']==report_id for row in call('list_reports',{'limit':25,'kind':report['kind']})['items'])
  assert call('list_source',{'id':report_id,'offset':0})['total']>0
  if mode=='dynamic':
   probe=report['result']['chrome_probe'];assert probe['network_interfaces']==['lo']and probe['network_probe']['connected']is False
   assert probe['archive_sha256']==result['acquisition']['sha256']and probe['extension_enabled']
  if output:(output/('report-'+mode+'.json')).write_text(json.dumps(report,indent=2)+'\n')
  reports.append({'mode':mode,'id':report_id,'seconds':round(time.monotonic()-started,3),'source_sha256':result['acquisition']['sha256']})
 assert saved.read_bytes()==snapshot and saved.stat().st_mtime_ns==mtime
 assert all(hashes().get(i)==v for i,v in baseline.items())
 stable=hashes();same_id_error=call('analyze_saved_crx_and_save',{'source_report_id':source_id,'report_id':source_id,'mode':'static'},False);assert 'new report ID'in same_id_error
 existing_error=call('analyze_saved_crx_and_save',{'source_report_id':source_id,'report_id':reports[0]['id'],'mode':'static'},False);assert 'new report ID'in existing_error
 bad_mode=call('analyze_saved_crx_and_save',{'source_report_id':source_id,'report_id':str(uuid.uuid4()),'mode':'online'},False);assert 'Choose code'in bad_mode
 moved=saved.with_suffix('.held');saved.rename(moved)
 try:
  assert call('saved_archive_status',{'id':source_id})['available']is False
  missing=call('analyze_saved_crx_and_save',{'source_report_id':source_id,'report_id':str(uuid.uuid4()),'mode':'static'},False);assert 'No download was attempted'in missing
  # A rerun report's forensic viewer also refuses a download fallback.
  absent_source=call('list_source',{'id':reports[0]['id'],'offset':0},False);assert 'No download was attempted'in absent_source
 finally:moved.rename(saved)
 saved.write_bytes(b'corrupted saved archive')
 try:
  assert call('saved_archive_status',{'id':source_id})['available']is False
  corrupt=call('analyze_saved_crx_and_save',{'source_report_id':source_id,'report_id':str(uuid.uuid4()),'mode':'static'},False);assert 'hash does not match'in corrupt
 finally:saved.write_bytes(snapshot)
 assert hashes()==stable and call('get_report',{'id':source_id})==parent
 return {'passed':True,'downloads':0,'original_input_removed':True,'source_report_unchanged':True,'saved_archive_bytes_and_mtime_unchanged_by_scans':True,'missing_and_corrupt_archives_refused':True,'viewer_download_fallback_refused':True,'existing_report_ids_refused':True,'failed_reruns_created_no_reports':True,'old_metadata_and_capture_time_preserved':True,'reports':reports,'host_sha256':hashlib.sha256(host.read_bytes()).hexdigest(),'worker_sha256':hashlib.sha256(host.with_name('crx-static-worker').read_bytes()).hexdigest(),'live_report_library_used':False}

def reject_untrusted(home,host,untrusted):
 # A caller can import report JSON, so stored booleans must never replace the worker's signature verification.
 home.mkdir(parents=True,mode=0o700);env={**os.environ,'HOME':str(home)};raw=untrusted.read_bytes();sha=hashlib.sha256(raw).hexdigest();app=home/'.local/share/crx-local-analyzer';directory=app/'archives';directory.mkdir(parents=True,mode=0o700)
 saved=directory/(sha+'.crx');saved.write_bytes(raw);saved.chmod(0o600)
 source=str(uuid.uuid4());new=str(uuid.uuid4());now=int(time.time()*1000);extension_id='iolpdellfmojghkcgmdfanleeoaohefa'
 parent={'report_schema_version':1,'kind':'static_analysis','item':{'id':extension_id,'name':'Untrusted signature fixture'},'captured_at_ms':now,'completed_at_ms':now,'result':{'analysis':{'schema_version':4,'extension_id':extension_id,'sha256':sha,'signature_verified':True,'webstore_proof_verified':True},'acquisition':{'sha256':sha,'bytes':len(raw)}}}
 def call(operation,data):
  body=json.dumps({'request_id':'signature-regression','operation':operation,'data':data}).encode();value=subprocess.check_output([str(host)],input=struct.pack('=I',len(body))+body,env=env,timeout=45);return json.loads(value[4:4+struct.unpack('=I',value[:4])[0]])
 assert call('import_report',{'id':source,'report':parent})['ok']
 reply=call('analyze_saved_crx_and_save',{'source_report_id':source,'report_id':new,'mode':'static'})
 assert not reply['ok']and 'signature verification failed'in reply['error'],reply
 assert call('get_report',{'id':source})['result']==parent
 assert not call('get_report',{'id':new})['ok']
 assert saved.read_bytes()==raw
 return {'passed':True,'imported_verification_flags_not_trusted':True,'actual_worker_signature_rejection':True,'source_report_and_archive_unchanged':True,'no_failed_report_saved':True}

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--archive',type=Path,required=True);parser.add_argument('--id',required=True);parser.add_argument('--dynamic',action='store_true');parser.add_argument('--untrusted-archive',type=Path);parser.add_argument('--host',type=Path,default=ROOT/'target/release/crx-local-host');parser.add_argument('--output',type=Path);args=parser.parse_args()
 if args.output:args.output.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='crx-saved-rerun-acceptance-')as temporary:
  result=run(Path(temporary),args.host.resolve(),args.archive,args.id,args.dynamic,args.output)
  if args.untrusted_archive:result['signature_regression']=reject_untrusted(Path(temporary)/'signature-fixture',args.host.resolve(),args.untrusted_archive)
 if args.output:(args.output/'acceptance.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps(result))
if __name__=='__main__':main()
