"""Offline release ordering and cross-format version validation."""
from pathlib import Path
import sys,subprocess,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from release_versions import resolve,chrome_tuple
class Versions(unittest.TestCase):
 def fixture(self):return {'upstream_version':'0.2.1-beta.1','release_channel':'beta','chrome_extension_version':'0.2.1.1','previous_chrome_version':'0.2.0.28'}
 def test_beta_orders_after_existing_development_installs(self):
  v=resolve(self.fixture(),'1');self.assertEqual(v['debian'],'0.2.1~beta1-1');self.assertEqual(v['chrome'],'0.2.1.1');self.assertEqual(v['host'],'0.2.1-beta.1')
  for previous in ['0.2.0~dev20261229.28','0.2.0']:
   subprocess.run(['dpkg','--compare-versions',v['debian'],'gt',previous],check=True)
  subprocess.run(['dpkg','--compare-versions',v['debian'],'lt','0.2.1-1'],check=True)
  self.assertGreater(chrome_tuple(v['chrome']),chrome_tuple('0.2.0.28'))
 def test_inconsistent_or_nonadvancing_chrome_versions_are_rejected(self):
  for change in [{'chrome_extension_version':'0.2.0.29'},{'previous_chrome_version':'0.2.1.1'},{'upstream_version':'0.2.1-beta.0'},{'upstream_version':'0.2.1-beta.65536','chrome_extension_version':'0.2.1.65536'}]:
   with self.assertRaises(ValueError):resolve({**self.fixture(),**change},'1')
 def test_development_builds_remain_supported(self):
  v=resolve({'upstream_version':'0.2.0','release_date':'20261229'},'28');self.assertEqual(v['debian'],'0.2.0~dev20261229.28');self.assertEqual(v['chrome'],'0.2.0.28')
if __name__=='__main__':unittest.main()
