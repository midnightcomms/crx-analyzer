"""Exercise privacy checks against exact staged bytes in a disposable Git repo."""
from pathlib import Path
import importlib.util
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('public_tree', ROOT / 'tools/check_public_tree.py')
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class PublicTree(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='crx-public-index-test-')
        self.repo = Path(self.temp.name)
        subprocess.run(['git', 'init', '-q', str(self.repo)], check=True)

    def tearDown(self):
        self.temp.cleanup()

    def stage(self, name, data):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        subprocess.run(['git', '-C', str(self.repo), 'add', '--', name], check=True)

    def test_clean_source_and_trusted_rust_helpers_are_allowed(self):
        self.stage('src/lib.rs', b'pub fn fixture() {}\n')
        self.stage('examples/fixture.rs', b'fn main() {}\n')
        inventory, issues = checker.audit(self.repo)
        self.assertEqual(len(inventory), 2)
        self.assertEqual(issues, [])

    def test_staged_secrets_are_rejected_even_after_worktree_is_replaced(self):
        self.stage('src/fixture.txt', b'-----BEGIN PRIVATE KEY-----\nsynthetic-invalid-key\n')
        (self.repo / 'src/fixture.txt').write_text('clean replacement\n')
        _, issues = checker.audit(self.repo)
        self.assertTrue(any(item['reason'] == 'private-key armor' for item in issues))

    def test_captures_profiles_and_personal_paths_are_rejected(self):
        for name, data in [
            ('reports/fixture.json', b'{}'),
            ('examples/fixture/report.json', b'{}'),
            ('profiles/Default/Preferences', b'{}'),
            ('fixture.crx', b'archive fixture'),
            ('fixture.png', b'image fixture'),
            ('src/fixture.txt', b'/home/' + b'private-account/Documents/fixture'),
        ]:
            with self.subTest(name=name):
                self.stage(name, data)
        _, issues = checker.audit(self.repo)
        self.assertTrue({item['path'] for item in issues} >= {
            'reports/fixture.json', 'examples/fixture/report.json', 'profiles/Default/Preferences',
            'fixture.crx', 'fixture.png', 'src/fixture.txt',
        })


if __name__ == '__main__':
    unittest.main()
