"""Archive admission checks exercise exact total and per-file boundaries."""
import importlib.util
from pathlib import Path
import stat
import sys
import unittest
import zipfile
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
utils=load('archive_utils',ROOT/'tools/offline_crx_extract.py')
chrome=load('chrome_extract_limits',ROOT/'tools/offline_chrome_extract.py')
def item(name,size):
 entry=zipfile.ZipInfo(name);entry.file_size=size;return entry
class ArchiveLimits(unittest.TestCase):
 def members(self):return [item('manifest.json',2)]+[item(f'rules/{i}',20*1024*1024)for i in range(19)]+[item('rules/last',20*1024*1024-2)]
 def test_exact_400_mib_is_admitted_and_one_byte_over_is_refused(self):
  self.assertEqual(chrome.MAX_EXTRACTED,400*1024*1024);self.assertEqual(utils.MAX_EXPANDED,chrome.MAX_EXTRACTED)
  members=self.members();self.assertEqual(chrome.checked_members(members).filename,'manifest.json')
  with self.assertRaisesRegex(ValueError,'Chrome extraction limit'):chrome.checked_members(members+[item('overflow',1)])
 def test_member_limit_paths_and_file_types_still_apply(self):
  for changed in [item('large',20*1024*1024+1),item('../outside',1)]:
   with self.assertRaises(ValueError):chrome.checked_members([item('manifest.json',2),changed])
  link=item('link',1);link.external_attr=stat.S_IFLNK<<16
  with self.assertRaisesRegex(ValueError,'non-regular'):chrome.checked_members([item('manifest.json',2),link])
 def test_missing_manifest_and_duplicate_paths_still_apply(self):
  with self.assertRaisesRegex(ValueError,'no manifest'):chrome.checked_members([item('rules/data',1)])
  with self.assertRaisesRegex(ValueError,'duplicate'):chrome.checked_members([item('manifest.json',2),item('manifest.json',2)])
if __name__=='__main__':unittest.main()
