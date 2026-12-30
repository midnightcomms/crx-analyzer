"""Reject a corpus report that lost identity, containment or test accounting."""
import copy
import json
from pathlib import Path
import sys
import unittest
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from review_extension_corpus import audit

class CorpusReviewTests(unittest.TestCase):
 def fixture(self):
  result=json.loads((ROOT/'examples/urban-vpn-real-caller-paths-2026-12-23/report.json').read_text())['result']
  result['chrome_probe']['security_validation']['original_sites']['entry_sampling']={'per_recipe':2,'baseline':1,'ordinary_caller_probe':1}
  item={'id':result['analysis']['extension_id'],'sha256':result['acquisition']['sha256']}
  return result,item
 def test_historical_complete_result_preserves_questions(self):
  result,item=self.fixture();checked=audit(result,item)
  self.assertEqual(checked['caller_inputs_unknown'],13);self.assertEqual(checked['confirmed_findings'],0)
 def test_changed_identity_or_lost_test_never_passes(self):
  for change in ['identity','accounting','containment','sampling']:
   result,item=self.fixture()
   if change=='identity':result['analysis']['sha256']='0'*64
   elif change=='accounting':result['finding_validation']['tested_checks']-=1
   elif change=='containment':result['chrome_probe']['network_probe']['connected']=True
   else:result['chrome_probe']['security_validation']['original_sites']['entry_sampling']['baseline']=2
   with self.assertRaises(AssertionError,msg=change):audit(result,item)
 def test_unknown_check_cannot_be_promoted_to_finding(self):
  result,item=self.fixture();result['analysis']['security_findings'].append(copy.deepcopy(result['analysis']['code_observations'][0]));result['finding_validation']['confirmed_findings']=1
  with self.assertRaises(AssertionError):audit(result,item)
if __name__=='__main__':unittest.main()
