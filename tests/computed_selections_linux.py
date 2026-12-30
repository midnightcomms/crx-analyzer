"""Offline computed data-property snapshots, callback flow and refusal controls."""
import hashlib,json,shutil,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run,FIXTURE

def main():
 with tempfile.TemporaryDirectory(prefix='crx-selection-control-')as temporary:
  folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
  source="""(()=>{'use strict';
const output=document.createElement('div');let getterReads=0,coercions=0;
function receive(payload){output.innerHTML=payload;}
function protectedReceive(payload){output.innerHTML=payload;}
function proxyReceive(payload){output.innerHTML=payload;}
function oddReceive(payload){output.innerHTML=payload;}
function projectedReceive(payload){output.innerHTML=payload;}
function projectionGuardReceive(payload){output.innerHTML=payload;}
function measure(payload){output.innerHTML=payload;}
const method='live',callbacks={live:receive};
callbacks[method]('packaged');
window.addEventListener('message',function incoming(event){if(event.source!==window||event.data.kind!=='selection-control')return;callbacks[method](event.data.payload);});
const guarded={get live(){getterReads++;return protectedReceive;}};
guarded[method]('protected');
const proxied=new Proxy({live:proxyReceive},{get(target,key){coercions++;return target[key];}});
proxied[method]('proxy');
const odd={live:oddReceive},objectKey={toString(){coercions++;return 'live';}};
odd[objectKey]('coercion');
const models=[{type:{template:'projected'}}],slot=0;
const projected=models[slot];
projectedReceive(projected.type.template);
const guardedModels=[{type:{get template(){getterReads++;return 'protected';}}}],guardedSlot=0;
const guardedProjection=guardedModels[guardedSlot];
projectionGuardReceive(guardedProjection.type.template);
measure(`${getterReads}:${coercions}`);
})();"""
  file='renamed-selection-source.js';(folder/file).write_text(source);sha=hashlib.sha256(source.encode()).hexdigest()
  manifest=json.loads((folder/'manifest.json').read_text());manifest['content_scripts'][0]['js'].append(file);(folder/'manifest.json').write_text(json.dumps(manifest))
  def point(offset):
   prefix=source[:offset];return {'line':prefix.count('\n'),'column':len(prefix.rsplit('\n',1)[-1].encode('utf-16-le'))//2}
  def span(fragment,last=False):
   offset=source.rindex(fragment)if last else source.index(fragment);return {'start':point(offset),'end':point(offset+len(fragment))}
  checks=[]
  for name,owner,identifier,last,path in [('receive','callbacks','method',True,[]),('protectedReceive','guarded','method',False,[]),('proxyReceive','proxied','method',False,[]),('oddReceive','odd','objectKey',False,[]),('projectedReceive','models','slot',False,['type','template']),('projectionGuardReceive','guardedModels','guardedSlot',False,['type','template']),('measure',None,None,False,[])]:
   start=source.index('function '+name);end=source.index('}',start)+1;target='output.innerHTML=payload';offset=source.index(target,start);location=point(offset)
   selections=[]if owner is None else [{'model_version':'computed-selection-monitor-v1','owner_expression':owner,'key_expression':identifier,'property_path':path,'source_site':span(f'{owner}[{identifier}]',last)}]
   checks.append({'rule_id':'html_sink','evidence':{'file':file,'line':location['line']+1,'column':location['column']+1},'validation':{'analyzed_text_sha256':sha,'recipe':{'kind':'html_boundary_probe'},'source_context':{'source_site':{'start':location,'end':point(offset+len(target))},'function':{'start':point(start),'end':point(end)},'input_expression':'payload','sample_expressions':['payload']},'caller_trust':{'routes':{'computed_selection_recipes':selections}}}})
  start=source.index('function incoming');body=source.index('{',start)+1;end=source.index('});',body)
  probe={'file':file,'source_sha256':sha,'handler':{'start':point(body),'end':point(end)},'event_parameter':'event','fields':[['kind'],['payload']],'constraints':[{'path':['kind'],'value':'selection-control'}]}
  (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':checks,'caller_probes':[probe]}))
  result=run(None,None,fixture_path=folder,perform_comparison=False);sites=result['security_validation']['original_sites']['checks']
  normal=sites[0];assert normal['selection_observations'],normal
  assert all(o['property']=='live'and o['selected']['value_type']=='function'and o['selected']['lookup_kind']=='own_data'and o['source_sha256']==sha and o['side_effect_check']and not o['accessors_invoked']for o in normal['selection_observations']),normal
  assert normal['caller_witnesses'],'Computed callback did not deliver the fresh page nonce to the original sink'
  for index,status in [(1,'accessor_refused'),(2,'owner_inspection_refused'),(3,'key_inspection_refused')]:
   assert not sites[index]['selection_observations']and any(a['status']==status for a in sites[index]['selection_attempts']),sites[index]
  assert all(o['callback_target']and o['callback_target']['matches_original_function']for o in normal['selection_observations']),normal
  projected=sites[4]['selection_observations'];assert projected and all(o['projection_status']=='complete'and [step['property']for step in o['property_chain']]==['type','template']and o['property_chain'][-1]['state']['string_length']==9 for o in projected),sites[4]
  refused=sites[5]['selection_observations'];assert refused and all(o['projection_status']=='accessor_refused'and len(o['property_chain'])==1 for o in refused),sites[5]
  samples=[s.get('prefix')for h in sites[-1]['hits']if h['phase']=='baseline'for s in h['samples']if s['expression']=='payload'];assert samples and all(sample=='2:2'for sample in samples),samples
  assert result['network_interfaces']==['lo']
  evidence={'passed':True,'native_computed_function_property_observed':True,'ordinary_page_nonce_reached_original_sink':True,'accessor_refused':True,'proxy_refused':True,'object_key_coercion_refused':True,'getter_and_coercion_counters_unchanged':True,'counter_samples':len(samples),'selected_property_path_observed':True,'projection_getter_refused':True,'callback_target_source_matched':True,'offline':True,'probe':result}
  (ROOT/'benchmarks/computed-selections-linux-2026-12-23.json').write_text(json.dumps(evidence,indent=2)+'\n');print(json.dumps({k:v for k,v in evidence.items()if k!='probe'}))
if __name__=='__main__':main()
