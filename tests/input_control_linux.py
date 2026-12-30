"""Offline native guard observations, counterfactual flow and getter refusal."""
import argparse,hashlib,json,shutil,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run,FIXTURE

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,default=ROOT/'benchmarks/input-control-linux-2026-12-22.json');args=parser.parse_args()
 with tempfile.TemporaryDirectory(prefix='crx-input-control-')as temporary:
  folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
  source='''(()=>{'use strict';
const output=document.createElement('div'),counter=document.createElement('div');
function receive(value){output.innerHTML=value;}
function measure(value){counter.innerHTML=value;}
let active=receive;
function dispatch(model,skip=false){if(!model.committed){const view=model.type||model;if(!skip&&active&&!view.prepared){active(view.value);}}}
function packaged(){}
let getterReads=0;
const accessor=Object.create({get prepared(){getterReads++;return packaged;}});accessor.value='getter';dispatch(accessor);
measure(String(getterReads));
const inherited=Object.create({committed:packaged});inherited.value='fixed';dispatch(inherited);
dispatch({committed:null,type:{prepared:packaged,value:'nested-fixed'}});
window.addEventListener('message',function incoming(event){if(event.source!==window||event.data.kind!=='control')return;dispatch({value:event.data.html});});
})();'''
  file='renamed-input-controller.js';(folder/file).write_text(source);sha=hashlib.sha256(source.encode()).hexdigest()
  manifest=json.loads((folder/'manifest.json').read_text());manifest['content_scripts'][0]['js'].append(file);(folder/'manifest.json').write_text(json.dumps(manifest))
  def point(offset):
   prefix=source[:offset];return {'line':prefix.count('\n'),'column':len(prefix.rsplit('\n',1)[-1].encode('utf-16-le'))//2}
  def span(fragment):
   offset=source.index(fragment);return {'start':point(offset),'end':point(offset+len(fragment))}
  guards=[{'model_version':'caller-guard-v1','owner_expression':owner,'property':prop,'required':'falsy','pure_conjunction':True,'condition':condition[2:],'source_site':span(condition),'call_site':span('active(view.value)')}for owner,prop,condition in [('view','prepared','if(!skip&&active&&!view.prepared)'),('model','committed','if(!model.committed)')]]
  checks=[]
  for name,expr in [('receive','output.innerHTML=value'),('measure','counter.innerHTML=value')]:
   start=source.index('function '+name);end=source.index('}',start)+1;p=span(expr)['start']
   checks.append({'rule_id':'html_sink','evidence':{'file':file,'line':p['line']+1,'column':p['column']+1},'validation':{'analyzed_text_sha256':sha,'recipe':{'kind':'html_boundary_probe'},'source_context':{'source_site':span(expr),'function':{'start':point(start),'end':point(end)},'input_expression':'value','sample_expressions':['value']},'caller_trust':{'routes':{'guard_recipes':guards if name=='receive'else[]}}}})
  start=source.index('function incoming');body=source.index('{',start)+1;end=source.index('});',body)
  probe={'file':file,'source_sha256':sha,'handler':{'start':point(body),'end':point(end)},'event_parameter':'event','fields':[['kind'],['html']],'constraints':[{'path':['kind'],'value':'control'}]}
  (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':checks,'caller_probes':[probe]}))
  result=run(None,None,fixture_path=folder,perform_comparison=False);records=result['security_validation']['original_sites']['checks']
  references=[c['original_site_ref']for c in result['security_validation']['checks']if'original_site_ref'in c]
  assert references and all(sum(s['check_key']==ref['check_key']and s['source_sha256']==ref['source_sha256']for s in records)==1 for ref in references)
  assert all('original_site'not in c for c in result['security_validation']['checks'])
  observed=records[0]['guard_observations'];assert observed,records[0]
  assert any(o['owner_expression']=='view'and o['property']=='prepared'for o in observed),records[0]
  assert any(o['lookup_kind']=='absent'and o['prototype_chain_complete']for o in observed),observed
  assert any(o['lookup_kind']=='prototype_data'and o['value_type']=='function'for o in observed),observed
  assert any(o['value_subtype']=='null'and o['clause_satisfied']for o in observed),observed
  assert any(o.get('value_function_source',{}).get('file')==file and o['value_function_source']['source_sha256']==sha for o in observed),observed
  assert any(a['status']=='accessor_refused'for a in records[0]['guard_attempts']),records[0]
  assert all(not o['accessors_invoked']and o['phase']in('baseline','ordinary_caller_probe')for o in observed),observed
  assert records[0]['caller_witnesses'],'Counterfactual own-property absence did not reach original sink'
  counters=[s.get('prefix')for hit in records[1]['hits']for s in hit['samples']if s['expression']=='value']
  assert counters and all(v=='1'for v in counters),counters
  assert result['network_interfaces']==['lo']
  evidence={'passed':True,'own_function_guard_observed':True,'nested_guard_with_negated_flag_observed':True,'null_outer_property_measured':True,'native_inherited_and_absent_properties_verified':True,'counterfactual_input_reached_original_sink':True,'getter_not_invoked_by_monitor':True,'normal_origin_source_guards_preserved':True,'offline':True,'probe':result}
  args.output.write_text(json.dumps(evidence,indent=2)+'\n');print(json.dumps({k:v for k,v in evidence.items()if k!='probe'}))
if __name__=='__main__':main()
