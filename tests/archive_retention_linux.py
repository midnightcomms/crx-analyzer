"""Keep a verified local CRX, then browse it with the original input removed.
Run inside a network-disabled disposable container; never uses the user's library.
"""
from pathlib import Path
import argparse,hashlib,json,os,shutil,struct,subprocess,tempfile,time,uuid
ROOT=Path(__file__).resolve().parents[1]
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--archive',type=Path,required=True);parser.add_argument('--id',required=True);args=parser.parse_args()
 with tempfile.TemporaryDirectory(prefix='crx-retention-integration-')as temporary:
  home=Path(temporary);env={**os.environ,'HOME':str(home)};host=ROOT/'target/release/crx-local-host'
  local=home/'original.crx';shutil.copyfile(args.archive,local);captured=int(time.time()*1000)
  result=json.loads(subprocess.check_output([str(host),'--analyze-static-local-crx',str(local),args.id,'--keep-archive'],env=env,text=True,timeout=180))
  storage=result['archive_storage'];assert storage['retained']is True
  app=home/'.local/share/crx-local-analyzer';saved=app/storage['relative_path']
  assert saved.stat().st_mode&0o777==0o600 and saved.parent.stat().st_mode&0o777==0o700
  assert hashlib.sha256(saved.read_bytes()).hexdigest()==result['acquisition']['sha256']
  local.unlink();report_id=str(uuid.uuid4())
  report={'report_schema_version':1,'kind':'static_analysis','item':{'id':args.id,'name':'Local archive retention control'},'captured_at_ms':captured,'completed_at_ms':int(time.time()*1000),'result':result}
  def call(operation,data):
   # A new host for every request also rules out its anonymous in-memory source cache.
   body=json.dumps({'request_id':'retention-test','operation':operation,'data':data}).encode()
   raw=subprocess.check_output([str(host)],input=struct.pack('=I',len(body))+body,env=env,timeout=45)
   length=struct.unpack('=I',raw[:4])[0];return json.loads(raw[4:4+length])
  assert call('import_report',{'id':report_id,'report':report})['ok']
  for operation,data in [('list_source',{'offset':0}),('get_source_chunk',{'path':'manifest.json','offset':0}),('get_source_file_hash',{'path':'manifest.json'})]:
   response=call(operation,{'id':report_id,**data});assert response['ok'],response
  saved.write_bytes(b'corrupted archive')
  rejected=call('list_source',{'id':report_id,'offset':0});assert not rejected['ok']and 'hash does not match'in rejected['error'],rejected
  # An unchecked flag on an invalid request must be rejected before acquisition.
  rejected=call('start_batch',{'id':str(uuid.uuid4()),'items':[report['item']],'keep_archive':'yes'});assert not rejected['ok']and 'true or false'in rejected['error'],rejected
  print(json.dumps({'passed':True,'network_disabled_by_runner':True,'saved_private_original':True,'original_input_removed':True,'fresh_host_source_list_text_and_hash_passed':True,'corrupt_archive_rejected':True,'invalid_choice_rejected':True,'user_report_library_used':False}))
if __name__=='__main__':main()
