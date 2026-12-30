"""Publication checks reject machine paths and captured reports before signing."""
from pathlib import Path
import io
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from release_privacy import build_environment, assert_public_bytes, audit_source_archive


class ReleasePrivacy(unittest.TestCase):
    def archive(self, name, data):
        self.temp = tempfile.TemporaryDirectory(prefix='crx-source-privacy-test-')
        self.addCleanup(self.temp.cleanup)
        path = Path(self.temp.name) / 'source.tar.gz'
        with tarfile.open(path, 'w:gz') as archive:
            member = tarfile.TarInfo('crx-local-analyzer-source/' + name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        return path

    def test_remaps_preserve_existing_flags_and_paths_with_spaces(self):
        env = build_environment(Path('/build/source tree'), 123,
                                {'HOME': '/build/person', 'CARGO_HOME': '/cache with spaces', 'RUSTFLAGS': '-C opt-level=2'})
        flags = env['CARGO_ENCODED_RUSTFLAGS'].split('\x1f')
        self.assertEqual(flags[:2], ['-C', 'opt-level=2'])
        self.assertIn('--remap-path-prefix=/build/source tree=/usr/src/crx-local-analyzer', flags)
        self.assertIn('--remap-path-prefix=/cache with spaces=/usr/src/cargo', flags)
        self.assertNotIn('RUSTFLAGS', env)
        self.assertEqual(env['SOURCE_DATE_EPOCH'], '123')

    def test_machine_path_in_binary_is_rejected(self):
        raw = b'\x7fELF\0' + str(Path.home()).encode() + b'/private-build/source.rs'
        with self.assertRaises(ValueError):
            assert_public_bytes(raw, 'fixture-worker')

    def test_reports_and_personal_source_paths_are_rejected(self):
        for name, content in [
            ('reports/capture.json', b'{}'),
            ('fixture.json', b'{"report_schema_version":1,"result":{}}'),
            ('src/fixture.rs', str(Path.home()).encode() + b'/private-build/source.rs'),
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                audit_source_archive(self.archive(name, content))

    def test_clean_source_and_fixture_helpers_are_allowed(self):
        result = audit_source_archive(self.archive('examples/fixture.rs', b'fn main() {}\n'))
        self.assertTrue(result['passed'])
        self.assertFalse(result['local_reports_present'])


if __name__ == '__main__':
    unittest.main()
