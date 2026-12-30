"""Opt-in live Store/download acceptance; extension execution remains offline.

Uses a private home, typed native operations and two public Google extensions.
No normal report library, profile inventory or saved CRX is sent to Google.
"""
from pathlib import Path
import argparse,hashlib,json,os,select,signal,sqlite3,struct,subprocess,tempfile,time,uuid
ROOT=Path(__file__).resolve().parents[1]
CASES=[('Google Translate','aapbdbdomjkkjkaonfhkkikfgjllcleb'),('Google Docs Offline','ghbmnnjooekpmoecnnnilnnbdlolhkhi')]
ALLOWED={'clients2.google.com','clients2.googleusercontent.com'}
class Client:
 def __init__(self,host,home):
  home.mkdir(mode=0o700,exist_ok=True);self.process=subprocess.Popen([str(host)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={**os.environ,'HOME':str(home)},start_new_session=True)
 def exact(self,size,deadline):
  raw=b''
  while len(raw)<size:
   wait=deadline-time.monotonic();assert wait>0 and select.select([self.process.stdout],[],[],wait)[0],'Native request timed out'
   chunk=os.read(self.process.stdout.fileno(),size-len(raw));assert chunk,'Native host disconnected';raw+=chunk
  return raw
 def call(self,op,data=None,ok=True,**fields):
  body=json.dumps({'request_id':str(uuid.uuid4()),'operation':op,'data':data or{},**fields}).encode();self.process.stdin.write(struct.pack('=I',len(body))+body);self.process.stdin.flush();deadline=time.monotonic()+360
  size=struct.unpack('=I',self.exact(4,deadline))[0];assert size<=1024*1024;reply=json.loads(self.exact(size,deadline));assert reply['ok']is ok,reply;return reply['result']if ok else reply['error']
 def close(self):
  self.process.stdin.close()
  try:assert self.process.wait(timeout=10)==0
  except subprocess.TimeoutExpired:os.killpg(self.process.pid,signal.SIGKILL);self.process.wait();raise

def route(meta):
 hosts=meta['download_hosts'];assert 1<=len(hosts)<=3 and hosts[0]=='clients2.google.com'and hosts[-1]==meta['source_host']and all(h in ALLOWED for h in hosts)

def check(host,output,version):
 with tempfile.TemporaryDirectory(prefix='crx-live-store-')as temporary:
  base=Path(temporary);home=base/'home';client=Client(host,home);now=int(time.time()*1000)
  try:
   client.call('import_catalog',{'source_url':'https://example.test/local-fixture-never-requested','captured_at_ms':now,'items':[{'rank':1,'id':'a'*32,'name':'Google Translate local fixture'}]})
   local=client.call('lookup_local',query='Google Translate');assert any(x['id']=='a'*32 for x in local)
   queries=[];items={}
   for name,id in CASES:
    by_id=client.call('search_store',query=id);assert len(by_id)==1 and by_id[0]['id']==id and by_id[0]['name']==name;items[id]=by_id[0];queries.append({'kind':'id','query':id,'matched_id':id,'name':by_id[0]['name']})
    named=client.call('search_store',query=name);assert named and all(x['source_type']=='chrome_web_store'and x['id']!='a'*32 for x in named)
    if name=='Google Translate':assert any(x['id']==id for x in named)
    queries.append({'kind':'name','query':name,'returned':len(named),'ids':[x['id']for x in named]})
   id=CASES[0][1]
   for query in [id.upper(),f'https://chromewebstore.google.com/detail/google-translate/{id}?hl=en',f'https://chrome.google.com/webstore/detail/name/{id}']:
    values=client.call('search_store',query=query);assert len(values)==1 and values[0]['id']==id;queries.append({'kind':'normalized','query':query,'matched_id':id})
   unavailable=client.call('search_store',query='a'*32,ok=False);assert unavailable and 'local fixture'not in unavailable
   assert client.call('list_reports')['items']==[]
   downloads=[]
   for name,id in CASES:
    response=subprocess.run([str(host),'--download-archive',id,version],env={**os.environ,'HOME':str(home)},capture_output=True,timeout=55);assert response.returncode==0,response.stderr.decode()[-1000:]
    size=struct.unpack('<I',response.stdout[:4])[0];assert size<=8192;meta=json.loads(response.stdout[4:4+size]);raw=response.stdout[4+size:];assert raw[:4]==b'Cr24'and len(raw)==meta['bytes']and hashlib.sha256(raw).hexdigest()==meta['sha256'];route(meta)
    archive=base/(id+'.crx');archive.write_bytes(raw);archive.chmod(0o600)
    # Real downloaded bytes are analyzed in a container without a network device.
    cmd=['docker','run','--rm','--pull','never','--network','none','--user','1000:1000','--memory','2g','--pids-limit','128','--cap-drop','ALL','--security-opt','no-new-privileges','--mount',f'type=bind,src={host.parent},dst=/payload,readonly','--mount',f'type=bind,src={archive},dst=/archive.crx,readonly','--env','HOME=/tmp/offline-home','crx-deb-test:ubuntu24-midnight','python3','-c',"import os;os.mkdir('/tmp/offline-home',0o700);os.execv('/payload/crx-local-host',['crx-local-host','--analyze-static-local-crx','/archive.crx',"+repr(id)+"])"]
    analyzed=subprocess.run(cmd,capture_output=True,text=True,timeout=180);assert analyzed.returncode==0,analyzed.stderr[-1500:];result=json.loads(analyzed.stdout);assert result['analysis']['signature_verified']and result['analysis']['webstore_proof_verified']and result['analysis']['extension_id']==id and result['analysis']['sha256']==meta['sha256'];(output/(id+'-offline-static.json')).write_text(json.dumps(result,indent=2)+'\n')
    downloads.append({'id':id,'name':name,'metadata':meta,'complete_stream_verified':True,'offline_static_signature_and_source_analysis_passed':True})
   reports=[]
   for name,id,mode in [(CASES[0][0],CASES[0][1],'static'),(CASES[1][0],CASES[1][1],'dynamic')]:
    report_id=str(uuid.uuid4());operation='analyze_and_save'if mode=='static'else'dynamic_analyze_and_save';start=time.monotonic();client.call(operation,{'item':items[id],'report_id':report_id,'captured_at_ms':int(time.time()*1000),'keep_archive':True},extension_id=id,browser_version=version)
    report=client.call('get_report',{'id':report_id});result=report['result'];route(result['acquisition']);assert result['analysis']['extension_id']==id and result['analysis']['signature_verified']and result['analysis']['webstore_proof_verified'];assert result['archive_storage']['retained'];assert client.call('scan_status',{'id':report_id})['state']=='complete'
    if mode=='dynamic':
     probe=result['chrome_probe'];assert probe['extension_enabled']and probe['network_interfaces']==['lo']and probe['host_home_visible']is False and probe['network_probe']['connected']is False;assert 'Seccomp-BPF sandbox\tYes'in probe['chrome_sandbox_status']
    (output/(id+'-'+mode+'-report.json')).write_text(json.dumps(report,indent=2)+'\n');reports.append({'id':id,'mode':mode,'report_id':report_id,'seconds':round(time.monotonic()-start,3),'download_hosts':result['acquisition']['download_hosts'],'saved_in_private_library':True,'analysis_offline':True})
   assert len(client.call('list_reports')['items'])==2
  finally:client.close()
  result={'passed':True,'queries':queries,'nonexistent_id_failed_closed':True,'local_catalog_not_used_as_store_fallback':True,'downloads':downloads,'supervised_acquisition_and_saved_reports':reports,'google_hosts_only':True,'analysis_offline':True,'normal_library_used':False,'temporary_downloads_and_reports_discarded_after_tests':True,'host_sha256':hashlib.sha256(host.read_bytes()).hexdigest()}
 (output/'acceptance.json').write_text(json.dumps(result,indent=2)+'\n');return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--allow-google-network',action='store_true',required=True);p.add_argument('--host',type=Path,default=ROOT/'target/release/crx-local-host');p.add_argument('--browser-version',default='159.0.8154.112');p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);result=check(a.host.resolve(),a.output.resolve(),a.browser_version);print(json.dumps({'passed':True,'store_queries':len(result['queries']),'verified_downloads':len(result['downloads']),'completed_reports':len(result['supervised_acquisition_and_saved_reports']),'google_hosts_only':True,'analysis_offline':True}))
if __name__=='__main__':main()
