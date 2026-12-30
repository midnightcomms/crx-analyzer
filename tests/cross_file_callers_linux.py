"""An ordinary page marker must survive an otherwise unreviewed caller file."""
from pathlib import Path
import hashlib,json,shutil,sys,tempfile
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run,FIXTURE

def main():
 with tempfile.TemporaryDirectory(prefix='crx-cross-file-')as temporary:
  folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
  sources={'sink-renamed.js':"'use strict';const box=document.createElement('div');function acceptText(value){box.innerHTML=value;}globalThis.acceptText=acceptText;",
   'support-renamed.js':"'use strict';function forwardText(value){globalThis.acceptText(value);}globalThis.forwardText=forwardText;",
   'event-renamed.js':"'use strict';const ticket=crypto.randomUUID();window.addEventListener('message',function receive(event){if(event.source!==window||event.data.kind!=='forward'||event.data.ticket!==ticket)return;globalThis.forwardText(event.data.text);});window.postMessage({kind:'forward',ticket,text:'initial public value'},'*');"}
  for file,source in sources.items():(folder/file).write_text(source)
  manifest=json.loads((folder/'manifest.json').read_text());manifest['content_scripts'][0]['js'].extend(sources);(folder/'manifest.json').write_text(json.dumps(manifest))
  def span(source,text):
   start=source.index(text);return {'start':{'line':0,'column':start},'end':{'line':0,'column':start+len(text)}}
  source=sources['sink-renamed.js'];site=span(source,'box.innerHTML=value');function=span(source,'function acceptText(value){box.innerHTML=value;}')
  check={'rule_id':'html_sink','evidence':{'file':'sink-renamed.js','line':1,'column':site['start']['column']+1},'validation':{'analyzed_text_sha256':hashlib.sha256(source.encode()).hexdigest(),'recipe':{'kind':'html_boundary_probe'},'source_context':{'source_site':site,'function':function,'input_expression':'value','sample_expressions':['value']}}}
  handler=sources['event-renamed.js'];body=span(handler,"if(event.source!==window||event.data.kind!=='forward'||event.data.ticket!==ticket)return;globalThis.forwardText(event.data.text);")
  probe={'file':'event-renamed.js','source_sha256':hashlib.sha256(handler.encode()).hexdigest(),'handler':body,'event_parameter':'event','fields':[['kind'],['text'],['ticket']],'comparison_fields':[['kind'],['ticket']],'constraints':[{'path':['kind'],'value':'forward'}]}
  hashes={file:hashlib.sha256(source.encode()).hexdigest()for file,source in sources.items()}
  (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':[check],'caller_probes':[probe],'script_hashes':hashes}))
  result=run(None,None,fixture_path=folder,perform_comparison=False);site=result['security_validation']['original_sites']['checks'][0]
  witnesses=site['caller_witnesses'];assert witnesses,site
  assert any(any(frame['file']=='support-renamed.js'and frame['source_sha256']==hashes['support-renamed.js']and frame['verified']for frame in witness['stack'])for witness in witnesses),witnesses
  assert all(all(frame['verified']for frame in witness['stack'])for witness in witnesses)
  probes=result['security_validation']['caller_probes']['probes']
  assert any(probe.get('control')=='source_matched_public_message'and any(witness['probe_id']==probe['id']for witness in witnesses)for probe in probes),{'witnesses':witnesses,'probes':probes,'caller':result['security_validation']['caller_probes']}
  assert not any(probe.get('control')=='wrong_discriminator'and any(witness['probe_id']==probe['id']for witness in witnesses)for probe in probes)
  assert result['network_interfaces']==['lo']and result['network_probe']['connected']is False
  out={'passed':True,'offline':True,'ordinary_marker_reached_original_sink':True,'supporting_file_without_finding_verified':True,'original_cross_file_stack_retained':True,'public_correlation_field_preserved':True,'probe':result}
  (ROOT/'benchmarks/open-checks-2026-12-28/cross-file-native.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items()if k!='probe'}))
if __name__=='__main__':main()
