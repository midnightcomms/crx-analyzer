"""Offline source-bound property-owner equality, with an unrelated-owner control."""
import hashlib,json,shutil,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run,FIXTURE

def main():
 with tempfile.TemporaryDirectory(prefix='crx-owner-control-')as temporary:
  folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
  source="""(()=>{'use strict';
const output=document.createElement('div');
function receive(payload){output.innerHTML=payload;}
const active=receive;
function route(model){if(active&&!model.ready){receive(model.template);}}
const component={},container=document.createElement('section'),decoy={};
component.template=container.innerHTML;route(component);
decoy.template='other';route({template:'unrelated'});
let getterReads=0;
const protectedOwner={get template(){getterReads++;throw new Error('getter ran');}};
function receiveProtected(payload){output.innerHTML=payload;}
try{protectedOwner.template='attempt';}catch{}
receiveProtected(getterReads===0?'unread':'read');
})();"""
  file='renamed-owner-source.js';(folder/file).write_text(source);sha=hashlib.sha256(source.encode()).hexdigest()
  manifest=json.loads((folder/'manifest.json').read_text());manifest['content_scripts'][0]['js'].append(file);(folder/'manifest.json').write_text(json.dumps(manifest))
  def point(offset):
   prefix=source[:offset];return {'line':prefix.count('\n'),'column':len(prefix.rsplit('\n',1)[-1].encode('utf-16-le'))//2}
  def span(fragment):
   offset=source.index(fragment);return {'start':point(offset),'end':point(offset+len(fragment))}
  target='output.innerHTML=payload';start=source.index('function receive');end=source.index('}',start)+1;p=span(target)['start']
  guard={'model_version':'caller-guard-v1','owner_expression':'model','property':'ready','required':'falsy','pure_conjunction':True,'condition':'(active&&!model.ready)','source_site':span('if(active&&!model.ready)'),'call_site':span('receive(model.template)')}
  writes=[{'model_version':'property-write-monitor-v1','owner_expression':owner,'property':'template','value_expression':value,'value_owner_expression':rhs_owner,'source_site':span(f'{owner}.template={value}')}for owner,value,rhs_owner in [('component','container.innerHTML','container'),('decoy',"'other'",None)]]
  check={'rule_id':'html_sink','evidence':{'file':file,'line':p['line']+1,'column':p['column']+1},'validation':{'analyzed_text_sha256':sha,'recipe':{'kind':'html_boundary_probe'},'source_context':{'source_site':span(target),'function':{'start':point(start),'end':point(end)},'input_expression':'payload','sample_expressions':['payload']},'caller_trust':{'routes':{'guard_recipes':[guard],'property_write_recipes':writes}}}}
  protected_start=source.index('function receiveProtected');protected_end=source.index('}',protected_start)+1;protected_target=source.index(target,protected_start);protected_point=point(protected_target)
  protected_check={'rule_id':'html_sink','evidence':{'file':file,'line':protected_point['line']+1,'column':protected_point['column']+1},'validation':{'analyzed_text_sha256':sha,'recipe':{'kind':'html_boundary_probe'},'source_context':{'source_site':{'start':protected_point,'end':point(protected_target+len(target))},'function':{'start':point(protected_start),'end':point(protected_end)},'input_expression':'payload','sample_expressions':['payload']},'caller_trust':{'routes':{'property_write_recipes':[{'model_version':'property-write-monitor-v1','owner_expression':'protectedOwner','property':'template','value_expression':"'attempt'",'source_site':span("protectedOwner.template='attempt'")}]}}}}
  (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':[check,protected_check]}))
  result=run(None,None,fixture_path=folder,perform_comparison=False);site=result['security_validation']['original_sites']['checks'][0]
  matches=site['owner_matches'];observations=site['write_observations'];assert len(observations)==2,site
  assert len(matches)==1 and matches[0]['write_index']==0,site
  assert matches[0]['same_object']and matches[0]['current']['value_type']=='string'and matches[0]['current']['string_length']==0,site
  assert observations[0]['native_value_owner']=={'node_type':1,'node_name':'SECTION','child_count':0},observations
  assert all(v['phase']=='baseline'and v['side_effect_check']and not v['accessors_invoked']for v in observations+matches)
  protected=result['security_validation']['original_sites']['checks'][1]
  assert not protected['write_observations']and any(a['status']=='accessor_refused'for a in protected['write_attempts']),protected
  assert any(sample.get('prefix')=='unread'for hit in protected['hits']for sample in hit['samples']),protected
  assert result['network_interfaces']==['lo']
  evidence={'passed':True,'same_owner_matched':True,'unrelated_owner_not_joined':True,'empty_property_measured':True,'native_dom_node_observed':True,'accessor_refused':True,'getter_counter_unchanged':True,'getters_not_invoked':True,'offline':True,'probe':result}
  (ROOT/'benchmarks/property-ownership-linux-2026-12-23.json').write_text(json.dumps(evidence,indent=2)+'\n');print(json.dumps({k:v for k,v in evidence.items()if k!='probe'}))
if __name__=='__main__':main()
