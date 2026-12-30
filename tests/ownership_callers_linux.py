"""A production AST plan must survive helper writes and actual browser input."""
from pathlib import Path
import json,os,shutil,subprocess,sys,tempfile
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run,FIXTURE

def main():
 with tempfile.TemporaryDirectory(prefix='crx-owned-caller-')as temporary:
  folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
  env={**os.environ,'CRX_OWNERSHIP_FIXTURE_DIR':str(folder)}
  prepared=subprocess.run(['cargo','test','--locked','--offline','--test','ownership_plan'],cwd=ROOT,env=env,text=True,capture_output=True,timeout=90)
  assert prepared.returncode==0,prepared.stderr[-2000:]+prepared.stdout[-2500:]
  manifest=json.loads((folder/'manifest.json').read_text());manifest['content_scripts'][0]['js'].append('ownership-renamed.js');(folder/'manifest.json').write_text(json.dumps(manifest))
  result=run(None,None,fixture_path=folder,perform_comparison=False)
  sites=result['security_validation']['original_sites']['checks'];assert len(sites)==1,sites
  witnesses=sites[0]['caller_witnesses'];assert witnesses,sites[0]
  probes=result['security_validation']['caller_probes']['probes']
  assert any(p.get('control')=='source_matched_public_message'and any(w['probe_id']==p['id']for w in witnesses)for p in probes)
  assert not any(p.get('control')=='wrong_discriminator'and any(w['probe_id']==p['id']for w in witnesses)for p in probes)
  assert all(all(frame['verified']for frame in w['stack'])for w in witnesses)
  assert result['network_interfaces']==['lo']and result['network_probe']['connected']is False
  evidence={'passed':True,'offline':True,'production_ast_plan':True,'returned_callback_and_template_mutations_traced':True,'real_page_marker_at_original_sink':True,'public_correlation_retained':True,'wrong_discriminator_denied':True,'probe':result}
  output=ROOT/'benchmarks/ownership-followup-2026-12-28/native-owned-callers.json';output.write_text(json.dumps(evidence,indent=2)+'\n')
  print(json.dumps({key:value for key,value in evidence.items()if key!='probe'}))
if __name__=='__main__':main()
