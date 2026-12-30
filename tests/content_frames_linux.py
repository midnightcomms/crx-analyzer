"""Exercise real all_frames content-script callers in a local HTTP child frame."""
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
 with tempfile.TemporaryDirectory(prefix='crx-frame-input-') as temporary:
  folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
  source="""'use strict';
const output=document.createElement('div');document.body.appendChild(output);
function draw(value){output.innerHTML=value;}
function childStartup(){if(window===window.top)return;draw(document.title);}
childStartup();
"""
  file='renamed-subframe-caller.js';(folder/file).write_text(source)
  manifest=json.loads((folder/'manifest.json').read_text());manifest['content_scripts'][0]['js'].append(file);manifest['content_scripts'][0]['all_frames']=True;(folder/'manifest.json').write_text(json.dumps(manifest))
  def point(offset):
   prefix=source[:offset];return {'line':prefix.count('\n'),'column':len(prefix.rsplit('\n',1)[-1].encode('utf-16-le'))//2}
  def span(fragment):
   start=source.index(fragment);return {'start':point(start),'end':point(start+len(fragment))}
  function_start=source.index('function draw');body=source.index('{',function_start);end=source.index('}',body)+1;site=span('output.innerHTML=value');recipe={'model_version':'caller-entry-monitor-v1','role':'reviewed_function','call_depth':0,'source_site':site,'function_header':{'start':point(function_start),'end':point(body)},'function_range':{'start':point(function_start),'end':point(end)},'call_site':None}
  check={'rule_id':'html_sink','evidence':{'file':file,'line':site['start']['line']+1,'column':site['start']['column']+1},'validation':{'analyzed_text_sha256':hashlib.sha256(source.encode()).hexdigest(),'recipe':{'kind':'html_boundary_probe'},'source_context':{'source_site':site,'function':recipe['function_range'],'sample_expressions':['value'],'input_expression':'value'},'caller_trust':{'model_version':'caller-trust-v1','routes':{'model_version':'caller-routes-v1','caller_entry_recipes':[recipe]}}}}
  (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':[check],'caller_probes':[]}))
  result=run(None,None,fixture_path=folder,perform_comparison=False)
  (ROOT/'benchmarks/content-frames-debug.json').write_text(json.dumps(result,indent=2)+'\n')
  coverage=result['content_frame_coverage'];assert coverage['requested'] and coverage['verified'],coverage
  assert len(coverage['frames'])==1 and coverage['frames'][0]['loaded'],coverage
  record=result['security_validation']['original_sites']['checks'][0];probes={p['id']:p for p in result['security_validation']['caller_probes']['probes']}
  assert any(probes[w['probe_id']]['kind']=='page_dom' for w in record['caller_witnesses']),record
  assert any(e.get('call_depth')==0 and e['phase']=='ordinary_caller_probe' for e in record['entry_observations']),record
  assert result['network_interfaces']==['lo'] and not result['network_probe']['connected']
  evidence={'passed':True,'native_http_child_loaded':True,'child_only_original_sink_reached':True,'ordinary_marker_witness_verified':True,'entry_depth_recorded':True,'offline':True,'probe':result}
  (ROOT/'benchmarks/content-frames-linux-2026-12-23.json').write_text(json.dumps(evidence,indent=2)+'\n');print(json.dumps({k:v for k,v in evidence.items()if k!='probe'}))
if __name__=='__main__':main()
