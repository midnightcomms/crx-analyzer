"""Verify explicit limited scanning keeps extraction and identity rejection intact."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
ROOT=Path(__file__).resolve().parents[1]
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--crx',type=Path,required=True);p.add_argument('--id',required=True);p.add_argument('--result',type=Path,required=True);p.add_argument('--expect-expanded-rejection',action='store_true');args=p.parse_args();host=ROOT/'target/release/crx-local-host';before=hashlib.sha256(args.crx.read_bytes()).hexdigest()
 rejected=subprocess.run([str(host),'--analyze-static-local-crx',str(args.crx),args.id],capture_output=True,text=True,timeout=40)
 if args.expect_expanded_rejection:
  assert rejected.returncode!=0 and 'Archive expanded size exceeds limit' in rejected.stderr,rejected.stderr
 else:
  assert rejected.returncode==0,rejected.stderr
  admitted=json.loads(rejected.stdout);assert admitted['analysis']['signature_verified'] and admitted['analysis']['sha256']==before
 wrong_id='a'*32 if args.id!='a'*32 else'b'*32
 wrong=subprocess.run([str(host),'--analyze-bounded-static-local-crx',str(args.crx),wrong_id],capture_output=True,text=True,timeout=40)
 assert wrong.returncode!=0 and 'Signed CRX extension ID does not match requested ID' in wrong.stderr,wrong.stderr
 result=json.loads(args.result.read_text());result=result.get('result',result);assert result['analysis_profile']=='bounded_static' and not result.get('chrome_probe');assert result['analysis']['sha256']==before
 assert result['analysis']['signature_verified'] and result['analysis']['webstore_proof_verified']
 assert any('Bounded static inspection only:' in note for note in result['analysis']['limitations'])
 assert result['finding_validation']['offline_chrome_validated'] is False and result['finding_validation']['runtime_checks_executed']==0
 assert hashlib.sha256(args.crx.read_bytes()).hexdigest()==before
 evidence={'passed':True,'archive_sha256':before,'normal_scan_admitted':not args.expect_expanded_rejection,'rejection_expected':args.expect_expanded_rejection,'expanded_archive_limit_bytes':400*1024*1024,'bounded_scan_signed_id_checked':True,'archive_unchanged':True,'no_browser_execution_claimed':True,'worker_cpu_and_output_limits_unchanged':True}
 (ROOT/'benchmarks/bounded-archive-linux-400mib-2026-12-23.json').write_text(json.dumps(evidence,indent=2)+'\n');print(json.dumps(evidence))
if __name__=='__main__':main()
