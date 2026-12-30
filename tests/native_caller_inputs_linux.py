"""Native page/extension input, typed query candidates and original caller entries."""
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
    with tempfile.TemporaryDirectory(prefix="crx-native-input-") as temporary:
        folder = Path(temporary) / "fixture"
        shutil.copytree(FIXTURE, folder)
        source = """'use strict';
const output=document.createElement('div');document.body.appendChild(output);
function paint(payload){output.innerHTML=payload;}
function route(event){if(!event.isTrusted)return;paint(document.querySelector('input').value);}
document.addEventListener('click',route);
const raw=new URLSearchParams(location.search).get('record');
if(raw){const data=JSON.parse(raw);if(typeof data.delay!=='number'||data.delay<1000)throw new Error('numeric delay required');paint(data.caption);setTimeout(()=>document.getElementById('native-input')?.remove(),data.delay);}
"""
        filename = "renamed-native-caller.js"
        (folder / filename).write_text(source)
        html = '<!doctype html><input id="native-input"><button id="native-action" style="display:block;margin-top:1400px">Local action</button><script src="' + filename + '"></script>'
        (folder / "public.html").write_text(html)
        (folder / "depart.html").write_text(html + '<script src="depart.js"></script>')
        (folder / "depart.js").write_text("document.querySelector('button').addEventListener('click',event=>{if(event.isTrusted)top.location.href='about:blank';});")
        (folder / "popup.html").write_text(html)
        (folder / "empty.html").write_text("<!doctype html><p>No controls</p>")
        manifest = json.loads((folder / "manifest.json").read_text())
        manifest["content_scripts"][0]["js"].append(filename)
        manifest["options_ui"]["page"] = "empty.html"
        manifest["web_accessible_resources"] = [{"resources": ["depart.html", "public.html"], "matches": ["<all_urls>"]}]
        (folder / "manifest.json").write_text(json.dumps(manifest))
        sha = hashlib.sha256(source.encode()).hexdigest()

        def point(offset):
            prefix = source[:offset]
            return {"line": prefix.count("\n"), "column": len(prefix.rsplit("\n", 1)[-1])}

        def span(fragment):
            offset = source.index(fragment)
            return {"start": point(offset), "end": point(offset + len(fragment))}

        def entry(name, role, call=None):
            start = source.index("function " + name)
            body = source.index("{", start)
            end = source.index("}", body) + 1
            return {"model_version": "caller-entry-monitor-v1", "role": role,
                    "source_site": {"start": point(body + 1), "end": point(end - 1)},
                    "function_header": {"start": point(start), "end": point(body)},
                    "function_range": {"start": point(start), "end": point(end)},
                    "call_site": span(call) if call else None}

        site = span("output.innerHTML=payload")
        check = {"rule_id": "html_sink", "evidence": {"file": filename, "line": site["start"]["line"] + 1, "column": site["start"]["column"] + 1}, "validation": {
            "analyzed_text_sha256": sha, "recipe": {"kind": "html_boundary_probe"},
            "source_context": {"source_site": site, "function": entry("paint", "reviewed_function")["function_range"], "input_expression": "payload", "sample_expressions": ["payload"]},
            "caller_trust": {"routes": {"caller_entry_recipes": [entry("paint", "reviewed_function"), entry("route", "source_caller", "paint(document.querySelector('input').value)")]}}}}
        query = {"model_version": "page-query-input-v1", "file": filename, "source_sha256": sha, "parameter": "record", "input_kind": "json", "candidate_fields": [{"name": "delay", "value_kind": "timer_delay"}, {"name": "caption", "value_kind": "text"}]}
        (folder / "validator-fixture-plan.json").write_text(json.dumps({"model_version": "security-validators-v1", "checks": [check], "caller_probes": [query]}))
        result = run(None, None, fixture_path=folder, perform_comparison=False)
        runtime = result["security_validation"]
        probes = runtime["caller_probes"]["probes"]
        site = runtime["original_sites"]["checks"][0]
        witnesses = site["caller_witnesses"]
        by_id = {probe["id"]: probe for probe in probes}
        assert any(by_id[w["probe_id"]]["kind"] == "page_resource_iframe" for w in witnesses), site
        assert any(by_id[w["probe_id"]]["kind"] == "page_ui" for w in witnesses), site
        assert any(by_id[w["probe_id"]]["kind"] == "extension_ui" for w in witnesses), {"probes": probes, "witnesses": witnesses}
        assert all(p["mode"] == "ordinary_extension_event" for p in probes if p["kind"] == "extension_ui"), probes
        resources = [p for p in probes if p["kind"] == "page_resource_iframe"]
        assert len(resources) == 2 and all(p["executed"] and p["independent_holder"] for p in resources), resources
        assert all(p["holder_closed"] for p in resources) and not runtime["caller_probes"]["resource_cleanup_stopped"], resources
        assert any(p.get("path") == "public.html" and p["executed"] and p["origin_verified"] for p in probes if p["kind"] == "extension_ui"), probes
        assert any(e["role"] == "source_caller" and e["phase"] == "ordinary_caller_probe" for e in site["entry_observations"]), site
        assert any(e["role"] == "reviewed_function" for e in site["entry_observations"]), site
        assert any(a.get("scrolled_into_view") and a["executed"] for p in probes if p["kind"] == "extension_ui" for a in p.get("actions", [])), probes
        assert any(p["path"] == "empty.html" and p["document_verified"] and p["selected_controls"] == 0 and p.get("unavailable") for p in runtime["caller_probes"]["ui_page_coverage"]), runtime["caller_probes"]
        assert result["network_interfaces"] == ["lo"] and not result["network_probe"]["connected"]
        evidence = {"passed": True, "native_trusted_input_reaches_original_sink": True,
                    "extension_ui_not_labeled_page_origin": True, "source_json_timer_fields_delivered": True,
                    "original_caller_and_function_entries_observed": True, "one_ui_navigation_does_not_stop_other_pages": True, "offline": True, "probe": result}
        (ROOT / "benchmarks/native-caller-inputs-linux-2026-12-23.json").write_text(json.dumps(evidence, indent=2) + "\n")
        print(json.dumps({k: v for k, v in evidence.items() if k != "probe"}))


if __name__ == "__main__":
    main()
