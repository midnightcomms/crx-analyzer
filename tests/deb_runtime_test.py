"""Run inside an offline distro test container with its actual /usr/bin/node."""
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import linux_dynamic_probe as runtime


class DistroRuntime(unittest.TestCase):
    def test_fixed_distro_path_ignores_environment(self):
        with patch.dict(os.environ, {'PATH': '/missing-codex-runtime', 'NODE_OPTIONS': '--invalid-option'}):
            self.assertEqual(runtime.runtime(), ('/usr/bin/bwrap', '/usr/bin/node'))

    def test_old_version_is_rejected(self):
        with patch.object(runtime.subprocess, 'run', return_value=subprocess.CompletedProcess('node', 0, stdout=b'v18.18.2\n')):
            with self.assertRaisesRegex(RuntimeError, '18.19'):
                runtime.runtime()

    def test_forged_version_is_rejected(self):
        with patch.object(runtime.subprocess, 'run', return_value=subprocess.CompletedProcess('node', 0, stdout=b'unknown runtime\n')):
            with self.assertRaisesRegex(RuntimeError, '18.19'):
                runtime.runtime()


if __name__ == '__main__':
    unittest.main()
