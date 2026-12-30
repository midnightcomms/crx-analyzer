"""Trusted offline fixture for generic runtime attribution and delayed replay."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from linux_chrome_probe import FIXTURE, run


def main():
    with tempfile.TemporaryDirectory(prefix="crx-auto-attribution-test-") as temporary:
        fixture=Path(temporary)/"extension"
        shutil.copytree(FIXTURE,fixture)
        with (fixture/"background.js").open("a") as source:
            source.write('''
class ReadinessFixture {
  #state = null;
  initialize() { this.#state = {value: true}; }
  read() { return this.#state.value; }
}
const readinessFixture = new ReadinessFixture();
setTimeout(() => readinessFixture.initialize(), 2000);
chrome.runtime.onMessage.addListener((message, _sender, respond) => {
  if (message.type === "offline-readiness-ready") respond({ready:true});
  if (message.type === "offline-readiness-check") {
    (async () => readinessFixture.read())();
    respond({queued:true});
  }
});
''')
        with (fixture/"content.js").open("a") as source:
            source.write('''
(async () => {
  for (let retry=0;retry<30;retry++) {
    try {
      const ready=await chrome.runtime.sendMessage({type:"offline-readiness-ready"});
      if(ready?.ready) {await chrome.runtime.sendMessage({type:"offline-readiness-check"});break;}
    } catch {}
    await new Promise(resolve=>setTimeout(resolve,20));
  }
})();
''')
        expected_hash=hashlib.sha256((fixture/"background.js").read_bytes()).hexdigest()
        result=run(None,None,fixture_path=fixture)
        errors=[error for error in result["runtime_errors"] if "reading 'value'" in error["message"]]
        assert errors,"The trusted startup error was not observed"
        assert all(error["origin"]=="extension" and error["source"]["sha256"]==expected_hash for error in errors)
        assert all(error["target_id"] for error in errors)
        assert all(request["target_id"] for request in result["requests"])
        observations=[item for item in result["exception_observations"] if "reading 'value'" in item["summary"]]
        assert any(any(field["name"]=="#state" and field["state"]=="null" for field in item["receiver_fields"]) for item in observations)
        comparison=result["comparison_run"]
        assert comparison["status"]=="completed",comparison
        peer=comparison["probe"]
        assert not any("reading 'value'" in error["message"] for error in peer["runtime_errors"])
        for probe in (result,peer):
            assert probe["network_interfaces"]==["lo"]
            assert probe["network_probe"]=={"connected":False,"error":"ENETUNREACH"}
            assert probe["network_checks"]["udp_literal_ip"]["sent"] is False
        evidence={"fixture":"generic delayed readiness","baseline_errors":len(errors),"delayed_replay_errors":0,
                  "source_hash_verified":True,"null_receiver_captured":True,"both_runs_offline":True,
                  "baseline":result}
    destination=ROOT/"benchmarks/automatic-runtime-attribution-fixture-2026-12-22.json"
    destination.write_text(json.dumps(evidence,indent=2)+"\n")
    print(json.dumps({key:value for key,value in evidence.items() if key!="baseline"}))


if __name__=="__main__":main()
