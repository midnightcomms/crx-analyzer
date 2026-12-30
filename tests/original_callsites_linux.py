"""Offline Chrome acceptance for original-function capture and synthetic replay."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run,FIXTURE


def main():
 with tempfile.TemporaryDirectory(prefix='crx-original-sites-') as temporary:
  folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
  helper='function(value,attribute=false){return cache||(cache=document.createElement("div")),attribute?(cache.innerHTML=`<span data-label="${value.replace(/"/g,"&quot;")}">`,cache.children[0].getAttribute("data-label")):(cache.innerHTML=value,cache.textContent)}'
  source='let cache;const codec={decode:'+helper+'};const decoderReady=true;\n'
  source+='const builder={compile:template=>({code:template})};function transform(template,options){if(typeof template!=="string")template=template.innerHTML;if(template[0]==="#")template=document.querySelector(template).innerHTML;const {code:generated}=builder.compile(template);return new Function("context",generated);}\nconst compilerReady=true;\n'
  source+='class Reader{static inspect(doc,options){const nodes=doc.querySelectorAll("noscript");for(const node of nodes){const target=doc.createElement("div");target.innerHTML=node.innerText;return target.textContent;}}}\nconst methodReady=true;\n'
  source+='class BoundedFailure{static wait(doc){while(true){} const el=doc.createElement("div");el.innerHTML=doc.body.innerText;}}\nconst stalledReady=true;\n'
  replaced_method='static parse(doc){const replaced=doc.createElement("div");replaced.innerHTML=doc.body.innerText;}'
  source+='class Rebound{'+replaced_method+'static{this.parse=function unrelatedReplacement(){return "not original";};}}\nconst reboundReady=true;\n'
  source+='Object.defineProperty(globalThis,"danger",{get(){globalThis.unwantedGetterEffect=1;return "bad";}});codec.decode("plain",true);setTimeout(()=>{throw new Error("offline-replay-fixture");},10);'
  (folder/'different-source.js').write_text(source)
  with (folder/'popup.html').open('a')as out:out.write('<script src="different-source.js"></script>')
  def point(offset):
   prefix=source[:offset];return {'line':prefix.count('\n'),'column':len(prefix.rsplit('\n',1)[-1].encode('utf-16-le'))//2}
  def span(fragment):
   start=source.index(fragment);return {'start':point(start),'end':point(start+len(fragment))}
  checks=[]
  def add(rule,fragment,recipe,capture,anchor,samples):
   start=source.index(fragment);p=point(start)
   checks.append({'rule_id':rule,'evidence':{'file':'different-source.js','line':p['line']+1,'column':p['column']+1},'validation':{'analyzed_text_sha256':hashlib.sha256(source.encode()).hexdigest(),'recipe':recipe,'source_context':{'source_site':span(fragment),'sample_expressions':samples,'capture':{'expression':capture,**span(anchor)}}}})
  add('html_sink','cache.innerHTML=`<span data-label="${value.replace(/"/g,"&quot;")}">`',{'kind':'dom_decoder_replay','helper_source':helper,'cache_binding':'cache','attribute_boundary':{'tag':'span','attribute':'data-label'}},'codec.decode','const decoderReady=true;',['value','danger'])
  add('dynamic_code','new Function("context",generated)',{'kind':'code_generation_policy'},'transform','const compilerReady=true;',['template','generated'])
  add('html_sink','target.innerHTML=node.innerText',{'kind':'dom_text_to_html','input_property':'innerText'},'Reader.inspect','const methodReady=true;',['node.innerText'])
  add('html_sink','el.innerHTML=doc.body.innerText',{'kind':'dom_text_to_html','input_property':'innerText'},'BoundedFailure.wait','const stalledReady=true;',['doc.body.innerText'])
  add('html_sink','replaced.innerHTML=doc.body.innerText',{'kind':'dom_text_to_html','input_property':'innerText'},'Rebound.parse','const reboundReady=true;',['doc.body.innerText'])
  function_fragments=[helper,source[source.index('function transform'):source.index('\nconst compilerReady')],source[source.index('static inspect'):source.index('\nconst methodReady')-1],source[source.index('static wait'):source.index('\nconst stalledReady')-1],replaced_method]
  for check,fragment in zip(checks,function_fragments):check['validation']['source_context']['function']=span(fragment)
  (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':checks}))
  result=run(None,None,fixture_path=folder,perform_comparison=True)
  comparison=result['comparison_run'];assert comparison['status']=='completed',comparison
  assert comparison['mode']=='runtime_error_replay_only' and comparison['probe']['security_followup_performed'] is False,comparison
  records=result['security_validation']['original_sites']['checks']
  for record in records[:3]:
   assert record['verified_scripts']>0,record
   assert record['captures']>0,record
   assert record['replays'] and all(not case.get('unavailable') for case in record['replays']),record
  constructor=records[1]
  assert len(constructor['replays'])==3 and all(c['exception']['name']=='EvalError' for c in constructor['replays']),constructor
  assert records[0]['original_call_observed'],records[0]
  assert any(s.get('unavailable') for h in records[0]['hits'] for s in h['samples'] if s['expression']=='danger'),records[0]
  assert all(not c['exception'] for c in records[0]['replays']),records[0]
  assert records[2]['replays'][0]['result']['value']=='marker',records[2]
  assert records[3]['replays'] and records[3]['replays'][0].get('unavailable'),records[3]
  assert records[4]['captures']==0 and 'AST function location' in records[4]['capture_unavailable'],records[4]
  evidence={'runtime_error_comparison_completed':True,'replaced_function_rejected':True,'original_hanging_call_terminated':True,'passed':True,'original_functions_captured':3,'real_constructor_csp_blocked':True,'DOM_and_selector_inputs_tested':True,'getter_inspection_refused':True,'network_disabled':result['network_interfaces']==['lo'],'original_sites':records}
  (ROOT/'benchmarks/original-callsites-linux-2026-12-24.json').write_text(json.dumps(evidence,indent=2)+'\n')
  print(json.dumps({k:v for k,v in evidence.items()if k!='original_sites'}))
if __name__=='__main__':main()
