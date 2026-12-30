"""Ordinary page callers, origin guards and primitive-value spoof resistance; offline."""
import hashlib,json,sys,shutil,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run,FIXTURE

def main():
 with tempfile.TemporaryDirectory(prefix='crx-real-callers-')as temporary:
  folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
  source='''(()=>{'use strict';
if(window.top!==window){const deadline=Date.now()+180;while(Date.now()<deadline){}}
const box=document.createElement('div'),other=document.createElement('div'),fixed=document.createElement('div');
function paint(value){box.innerHTML=value;}
let registered;
function register(callback){registered=callback;}
register(function unrelated(value){paint(value);});
register(paint);
window.addEventListener('message',function incoming(event){if(event.source!==window||event.data.kind!=='paint')return;registered(event.data.html);});
function guarded(value){other.innerHTML=value;}
window.addEventListener('message',function protectedInput(event){if(event.origin!=='https://trusted.example.test'||event.data.kind!=='guarded')return;guarded(event.data.html);});
function unusedParameter(value){const fixedValue='fixed';fixed.innerHTML=fixedValue;}
window.addEventListener('message',function unusedInput(event){if(event.data.kind!=='unused')return;unusedParameter(event.data.html);});
function constantOnly(value){fixed.innerHTML=value;}
window.addEventListener('message',function spoofedPreview(event){if(event.data.kind!=='fake')return;const leaked=event.data.html;String.prototype.slice=function(){return leaked;};constantOnly('fixed');});
})();'''
  file='renamed-caller-source.js';(folder/file).write_text(source);sha=hashlib.sha256(source.encode()).hexdigest()
  manifest=json.loads((folder/'manifest.json').read_text());manifest['content_scripts'][0]['js'].append(file)
  manifest['web_accessible_resources']=[{'resources':['/caller-public.html'],'matches':['<all_urls>']}]
  for page in ['caller-public.html','caller-private.html']:(folder/page).write_text('<!doctype html><script src="'+file+'"></script>')
  (folder/'manifest.json').write_text(json.dumps(manifest))
  def point(offset):
   p=source[:offset];return {'line':p.count('\n'),'column':len(p.rsplit('\n',1)[-1].encode('utf-16-le'))//2}
  def span(fragment):
   start=source.index(fragment);return {'start':point(start),'end':point(start+len(fragment))}
  checks=[]
  for name,expr in [('paint','box.innerHTML=value'),('guarded','other.innerHTML=value'),('constantOnly','fixed.innerHTML=value'),('unusedParameter','fixed.innerHTML=fixedValue')]:
   start=source.index('function '+name);end=source.index('}',start)+1
   context={'source_site':span(expr),'function':{'start':point(start),'end':point(end)},'sample_expressions':['value'],'input_expression':'fixedValue'if name=='unusedParameter'else'value'}
   routes=[{'kind':'callback_store','expression':'callback','source_site':span('registered=callback')}] if name=='paint'else[]
   p=span(expr)['start'];checks.append({'rule_id':'html_sink','evidence':{'file':file,'line':p['line']+1,'column':p['column']+1},'validation':{'analyzed_text_sha256':sha,'recipe':{'kind':'html_boundary_probe'},'source_context':context,'caller_trust':{'model_version':'caller-trust-v1','routes':{'model_version':'caller-routes-v1','runtime_edges':routes}}}})
  probes=[]
  for handler,kind in [('incoming','paint'),('protectedInput','guarded'),('spoofedPreview','fake'),('unusedInput','unused')]:
   start=source.index('function '+handler);body=source.index('{',start)+1;end=source.index('});',body)
   probes.append({'model_version':'page-caller-probe-v1','file':file,'source_sha256':sha,'event_parameter':'event','handler':{'start':point(body),'end':point(end)},'fields':[['kind'],['html'],['origin']],'constraints':[{'path':['kind'],'value':kind},{'path':['origin'],'value':'https://trusted.example.test'}]})
  (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':checks,'caller_probes':probes}))
  result=run(None,None,fixture_path=folder,perform_comparison=False)
  original=result['security_validation']['original_sites'];records=original['checks'];actors=result['security_validation']['caller_probes']
  resources=[p for p in actors['probes']if p['kind']=='page_resource_iframe']
  if not resources or not resources[0]['executed']:
   print(json.dumps({'resources':resources,'requests':[p for p in result.get('requests',[])+result['security_validation'].get('request_events',[])if'caller-public'in p.get('url','')],'routes':records[0]['route_observations']}))
  assert len(resources)==1 and resources[0]['executed']and resources[0]['path']=='caller-public.html',resources
  assert resources[0]['document_load_observed'],resources
  iframe_messages=[p for p in actors['probes']if p.get('delivery')=='iframe.postMessage'];assert iframe_messages and any(p['executed']for p in iframe_messages),actors
  assert records[0]['caller_witnesses'],records[0]
  transfers=records[0]['route_observations'];assert transfers and all(t['function_source_matched']and t['phase']in('baseline','ordinary_caller_probe')and t['function_source_sha256']==sha for t in transfers),records[0]
  assert any(t['phase']=='baseline'for t in transfers)and len({(t['session_id'],t['function_location']['scriptId'])for t in transfers})==len(transfers),transfers
  assert all(t['function_location']['lineNumber']==point(source.index('function paint'))['line']for t in transfers),transfers
  for witness in records[0]['caller_witnesses']:
   actor=next(p for p in actors['probes']if p['id']==witness['probe_id']);assert actor['mode']=='ordinary_page_event'and actor['executed']and actor['origin_verified']
   assert actor.get('delivery')!='iframe.postMessage',actor
   assert actor['marker']in witness['value']and hashlib.sha256(witness['value'].encode()).hexdigest()==witness['value_sha256']
   assert all(frame['verified']for frame in witness['stack'])
  assert not records[1]['caller_witnesses'],records[1]
  assert not records[2]['caller_witnesses'],records[2]
  assert not records[3]['caller_witnesses'],records[3]
  assert any(s.get('prefix','').startswith('crx_caller_')for h in records[3]['hits']for s in h['samples']if s['expression']=='value'),records[3]
  assert any(s.get('prefix')=='fixed'for h in records[2]['hits']for s in h['samples']),records[2]
  assert original['handler_observations']and any(h['verified_scripts']for h in original['handler_observations'])
  evidence={'passed':True,'ordinary_page_value_reached_original_sink':True,'callback_registration_observed':True,'different_callback_source_rejected':True,'declared_resource_iframe_loaded':True,'delayed_resource_native_load_verified':True,'private_resource_not_selected':True,'native_message_source_guard_preserved':True,'origin_guard_not_bypassed':True,'forged_preview_rejected':True,'unused_parameter_does_not_taint_sink':True,'verified_caller_frames':True,'offline':result['network_interfaces']==['lo'],'probe':result}
  (ROOT/'benchmarks/caller-trust-linux-2026-12-24.json').write_text(json.dumps(evidence,indent=2)+'\n');print(json.dumps({k:v for k,v in evidence.items()if k!='probe'}))
if __name__=='__main__':main()
