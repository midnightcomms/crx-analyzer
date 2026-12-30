"""Passive lexical branch measurements and an ordinary-input positive control."""
import hashlib,json,shutil,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run,FIXTURE

def main():
 with tempfile.TemporaryDirectory(prefix='crx-predicate-control-')as temporary:
  folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
  source='''(()=>{'use strict';
const output=document.createElement('div');
function receive(payload){output.innerHTML=payload;}
function route(model){const input=model.template;if(input){receive(input);}}
route({});route({template:'fixed'});
window.addEventListener('message',function incoming(event){if(event.source!==window||event.data.kind!=='route')return;route({template:event.data.template});});
})();'''
  file='unrelated-predicate-source.js';(folder/file).write_text(source);sha=hashlib.sha256(source.encode()).hexdigest()
  manifest=json.loads((folder/'manifest.json').read_text());manifest['content_scripts'][0]['js'].append(file);(folder/'manifest.json').write_text(json.dumps(manifest))
  def point(offset):
   prefix=source[:offset];return {'line':prefix.count('\n'),'column':len(prefix.rsplit('\n',1)[-1].encode('utf-16-le'))//2}
  def span(fragment):
   offset=source.index(fragment);return {'start':point(offset),'end':point(offset+len(fragment))}
  expression='output.innerHTML=payload';start=source.index('function receive');end=source.index('}',start)+1;p=span(expression)['start']
  recipe={'model_version':'caller-predicate-v1','expression':'input','required_truthy':True,'condition':'(input)','initialization':'model.template','source_site':span('if(input)'),'call_site':span('receive(input)')}
  check={'rule_id':'html_sink','evidence':{'file':file,'line':p['line']+1,'column':p['column']+1},'validation':{'analyzed_text_sha256':sha,'recipe':{'kind':'html_boundary_probe'},'source_context':{'source_site':span(expression),'function':{'start':point(start),'end':point(end)},'input_expression':'payload','sample_expressions':['payload']},'caller_trust':{'routes':{'predicate_recipes':[recipe]}}}}
  start=source.index('function incoming');body=source.index('{',start)+1;end=source.index('});',body)
  probe={'file':file,'source_sha256':sha,'handler':{'start':point(body),'end':point(end)},'event_parameter':'event','fields':[['kind'],['template']],'constraints':[{'path':['kind'],'value':'route'}]}
  (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':[check],'caller_probes':[probe]}))
  result=run(None,None,fixture_path=folder,perform_comparison=False);site=result['security_validation']['original_sites']['checks'][0];values=site['predicate_observations']
  assert any(v['value_type']=='undefined'and not v['condition_satisfied']for v in values),site
  assert any(v['value_type']=='string'and v['condition_satisfied']for v in values),site
  assert all(v['phase']in('baseline','ordinary_caller_probe')and v['side_effect_check']for v in values)
  assert site['caller_witnesses'],'The ordinary positive control failed to reach the sink'
  assert result['network_interfaces']==['lo']
  evidence={'passed':True,'undefined_input_excludes_call_branch':True,'nonempty_input_allows_call_branch':True,'ordinary_positive_control_reaches_sink':True,'source_identity_and_positions_verified':True,'offline':True,'probe':result}
  (ROOT/'benchmarks/caller-predicates-linux-2026-12-23.json').write_text(json.dumps(evidence,indent=2)+'\n');print(json.dumps({k:v for k,v in evidence.items()if k!='probe'}))
if __name__=='__main__':main()
