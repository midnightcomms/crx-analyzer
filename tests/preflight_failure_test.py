"""Preflight errors remain visible when the service-manager cleanup also fails."""
import subprocess,sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import linux_chrome_probe as probe

class PreflightFailure(unittest.TestCase):
 def invoke(self,effects):
  with patch.object(probe,'runtime',return_value=('/usr/bin/bwrap','/usr/bin/node')),patch.object(probe.os,'access',return_value=True),patch.object(probe.subprocess,'run',side_effect=effects):
   return probe.dependencies()
 def test_primary_timeout_survives_failed_cleanup(self):
  with self.assertRaisesRegex(RuntimeError,'preflight timed out'):
   self.invoke([subprocess.TimeoutExpired('systemd-run',3),subprocess.TimeoutExpired('systemctl',2)])
 def test_cleanup_timeout_cannot_establish_readiness(self):
  with self.assertRaisesRegex(RuntimeError,'cleanup timed out'):
   self.invoke([subprocess.CompletedProcess('systemd-run',0),subprocess.TimeoutExpired('systemctl',2)])
if __name__=='__main__':unittest.main()
