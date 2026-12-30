"""A page-controlled resource URL must reach an original sink without replay."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from linux_chrome_probe import run, FIXTURE

def main():
    with tempfile.TemporaryDirectory(prefix="crx-query-control-") as temporary:
        folder = Path(temporary) / "fixture"
        shutil.copytree(FIXTURE, folder)
        (folder / "assets").mkdir()
        source = "'use strict';const box=document.createElement('div');function sink(payload){box.innerHTML=payload;}const input=new URLSearchParams(location.search).get('payload');if(input){const data=JSON.parse(input);sink(data.html);}"
        file = "assets/query-input.js"
        (folder / file).write_text(source)
        (folder / "index.html").write_text('<!doctype html><script src="assets/query-input.js"></script>')
        manifest = json.loads((folder / "manifest.json").read_text())
        manifest["web_accessible_resources"] = [{"resources": ["index.html"], "matches": ["<all_urls>"]}]
        (folder / "manifest.json").write_text(json.dumps(manifest))
        sha = hashlib.sha256(source.encode()).hexdigest()
        offset = source.index("box.innerHTML=payload")
        point = lambda n: {"line": 0, "column": n}
        span = lambda a, b: {"start": point(a), "end": point(b)}
        start = source.index("function sink")
        check = {"rule_id": "html_sink", "evidence": {"file": file, "line": 1, "column": offset + 1}, "validation": {
            "analyzed_text_sha256": sha, "recipe": {"kind": "html_boundary_probe"},
            "source_context": {"source_site": span(offset, offset + len("box.innerHTML=payload")), "function": span(start, source.index("}", start) + 1), "input_expression": "payload", "sample_expressions": ["payload"]},
        }}
        probe = {"model_version": "page-query-input-v1", "file": file, "source_sha256": sha, "parameter": "payload"}
        (folder / "validator-fixture-plan.json").write_text(json.dumps({"model_version": "security-validators-v1", "checks": [check], "caller_probes": [probe]}))
        result = run(None, None, fixture_path=folder, perform_comparison=False)
        site = result["security_validation"]["original_sites"]["checks"][0]
        resources = [p for p in result["security_validation"]["caller_probes"]["probes"] if p["kind"] == "page_resource_iframe"]
        assert resources and resources[0]["executed"] and resources[0]["origin_verified"] and resources[0]["query_inputs"], resources
        witnesses = site["caller_witnesses"]
        assert witnesses and any(w["probe_id"] == resources[0]["id"] and resources[0]["marker"] in w["value"] for w in witnesses), site
        assert result["network_interfaces"] == ["lo"] and not result["network_probe"]["connected"]
        evidence = {"passed": True, "source_named_query_delivered": True, "page_created_resource_verified": True, "ordinary_nonce_reached_original_sink": True, "offline": True, "probe": result}
        (ROOT / "benchmarks/query-inputs-linux-2026-12-23.json").write_text(json.dumps(evidence, indent=2) + "\n")
        print(json.dumps({k: v for k, v in evidence.items() if k != "probe"}))

if __name__ == "__main__":
    main()
