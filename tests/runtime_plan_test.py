"""The Chrome execution plan keeps recipes without copying source diagnostics."""
import copy
import base64
import gzip
import hashlib
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from linux_dynamic_probe import runtime_validation, runtime_checks, runtime_script_hashes, RUNTIME_RULES

class RuntimePlan(unittest.TestCase):
    def test_supporting_hashes_come_from_original_source_metadata(self):
        good={"model_version":"owasp-data-flow-v1","file":"support.js","source_sha256":"a"*64}
        report={"owasp_data_flow":[good,{**good,"file":"changed.js","source_sha256":"not-a-hash"},{**good,"file":"unknown.js","model_version":"unknown"}]}
        self.assertEqual(runtime_script_hashes(report),{"support.js":"a"*64})
    def test_compressed_routes_keep_exact_instructions_and_reject_damage(self):
        routes={"caller_entry_recipes":[{"role":"callback_setup","call_depth":None}],"input_control":{"note":"inert "*1000}}
        raw=json.dumps(routes,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
        key=hashlib.sha256(raw).hexdigest()
        stored={"model_version":"source-evidence-gzip-v1","uncompressed_bytes":len(raw),"data":base64.b64encode(gzip.compress(raw)).decode()}
        value={"caller_trust":{"routes":{"model_version":"source-evidence-ref-v1","sha256":key}}}
        self.assertEqual(runtime_validation(value,{key:stored})["caller_trust"]["routes"],{"caller_entry_recipes":routes["caller_entry_recipes"]})
        for field,replacement in [("data","bad!"),("uncompressed_bytes",len(raw)-1)]:
            changed=copy.deepcopy(stored);changed[field]=replacement
            with self.assertRaises((ValueError,OSError)):runtime_validation(value,{key:changed})
        with self.assertRaises(ValueError):runtime_validation(value,{key:{"changed":True}})
        with self.assertRaises(ValueError):runtime_validation(value,{})
    def test_execution_fields_preserved_and_input_not_modified(self):
        routes = {key: [{"identity": key}] for key in ("runtime_edges", "guard_recipes", "predicate_recipes", "property_write_recipes", "computed_selection_recipes", "producer_value_recipes", "caller_entry_recipes")}
        routes["input_control"] = {"diagnostics": "x" * 600000}
        value = {"analyzed_text_sha256": "a" * 64, "recipe": {"kind": "test"}, "source_context": {"source_site": {}}, "caller_trust": {"routes": routes}}
        original = copy.deepcopy(value)
        result = runtime_validation(value)
        self.assertEqual(value, original)
        self.assertEqual(set(result["caller_trust"]["routes"]), set(routes) - {"input_control"})
        for key in ("analyzed_text_sha256", "recipe", "source_context"):
            self.assertEqual(result[key], value[key])

class RequestedRuleCoverage(unittest.TestCase):
    def test_every_known_rule_is_sent_even_if_replay_is_unsupported(self):
        findings=[{"rule_id":rule,"evidence":{"file":"different.js","line":1,"column":1},"validation":{"status":"unverified","recipe":{"kind":"unsupported"}}}for rule in RUNTIME_RULES]
        checks=runtime_checks({"security_findings":findings})
        self.assertEqual({check["rule_id"]for check in checks},RUNTIME_RULES)
        self.assertIn("manifest_main_world",{check["rule_id"]for check in checks})
        self.assertTrue(all(check["validation"]["recipe"]["kind"]=="unsupported"for check in checks))
    def test_literal_resolutions_are_not_replayed(self):
        self.assertEqual(runtime_checks({"security_findings":[{"rule_id":"html_sink","evidence":{},"validation":{"status":"resolved_input"}}]}),[])

if __name__ == "__main__":
    unittest.main()
