"""Measure opaque producer locals without calling them or reading accessors."""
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
    with tempfile.TemporaryDirectory(prefix="crx-producer-control-") as temporary:
        folder = Path(temporary) / "fixture"
        shutil.copytree(FIXTURE, folder)
        source = """(()=>{'use strict';
const box=document.createElement('div');let calls=0,getters=0;
const memo=new Map([['key',{template:'cached'}]]);
function cached(){calls++;const result=memo.get('key');return result;}
function guarded(){calls++;const result=opaqueGetter();return result;}
function proxied(){calls++;const result=opaqueProxy();return result;}
function opaqueGetter(){return {get template(){getters++;return 'guarded';}};}
function opaqueProxy(){return new Proxy({template:'proxy'},{get(t,p){getters++;return t[p];}});}
function receive(payload){box.innerHTML=payload;}
function guardReceive(payload){box.innerHTML=payload;}
function proxyReceive(payload){box.innerHTML=payload;}
function measure(payload){box.innerHTML=payload;}
receive(cached().template);
guardReceive(guarded().template);
proxyReceive(proxied().template);
measure(`${calls}:${getters}`);
})();"""
        file = "renamed-producer-source.js"
        (folder / file).write_text(source)
        sha = hashlib.sha256(source.encode()).hexdigest()
        manifest = json.loads((folder / "manifest.json").read_text())
        manifest["content_scripts"][0]["js"].append(file)
        (folder / "manifest.json").write_text(json.dumps(manifest))

        def point(offset):
            prefix = source[:offset]
            return {"line": prefix.count("\n"), "column": len(prefix.rsplit("\n", 1)[-1].encode("utf-16-le")) // 2}

        def span(start, end):
            return {"start": point(start), "end": point(end)}

        checks = []
        for name, producer, expression in [
            ("receive", "cached", "memo.get('key')"),
            ("guardReceive", "guarded", "opaqueGetter()"),
            ("proxyReceive", "proxied", "opaqueProxy()"),
            ("measure", None, None),
        ]:
            start = source.index("function " + name)
            end = source.index("}", start) + 1
            offset = source.index("box.innerHTML=payload", start)
            recipes = []
            if producer:
                f = source.index("function " + producer)
                body = source.index("{", f)
                call = source.index(expression, body)
                returned = source.index("return result;", call)
                recipes.append({
                    "model_version": "producer-value-monitor-v1",
                    "result_expression": "result", "producer_expression": expression,
                    "producer_site": span(call, call + len(expression)),
                    "source_site": span(returned, returned + len("return result;")),
                    "function_header": span(f, body), "property_path": ["template"],
                })
            checks.append({"rule_id": "html_sink", "evidence": {"file": file, "line": point(offset)["line"] + 1, "column": point(offset)["column"] + 1}, "validation": {
                "analyzed_text_sha256": sha, "recipe": {"kind": "html_boundary_probe"},
                "source_context": {"source_site": span(offset, offset + len("box.innerHTML=payload")), "function": span(start, end), "input_expression": "payload", "sample_expressions": ["payload"]},
                "caller_trust": {"routes": {"producer_value_recipes": recipes}},
            }})
        (folder / "validator-fixture-plan.json").write_text(json.dumps({"model_version": "security-validators-v1", "checks": checks, "caller_probes": []}))
        result = run(None, None, fixture_path=folder, perform_comparison=False)
        sites = result["security_validation"]["original_sites"]["checks"]
        values = sites[0]["producer_observations"]
        assert values and all(o["source_sha256"] == sha and o["property_chain"][-1]["state"]["string_length"] == 6 and o["projection_status"] == "complete" for o in values), sites[0]
        assert sites[1]["producer_observations"] and all(o["projection_status"] == "accessor_refused" for o in sites[1]["producer_observations"]), sites[1]
        assert not sites[2]["producer_observations"] and any(a["status"] == "value_inspection_refused" for a in sites[2]["producer_attempts"]), sites[2]
        samples = [s.get("prefix") for hit in sites[-1]["hits"] if hit["phase"] == "baseline" for s in hit["samples"] if s["expression"] == "payload"]
        assert samples and all(s == "3:2" for s in samples), samples
        assert result["network_interfaces"] == ["lo"] and not result["network_probe"]["connected"]
        evidence = {"passed": True, "cached_return_value_observed": True, "producer_not_reinvoked": True, "getter_and_proxy_refused": True, "counters_unchanged": True, "offline": True, "probe": result}
        (ROOT / "benchmarks/producer-values-linux-2026-12-23.json").write_text(json.dumps(evidence, indent=2) + "\n")
        print(json.dumps({k: v for k, v in evidence.items() if k != "probe"}))


if __name__ == "__main__":
    main()
