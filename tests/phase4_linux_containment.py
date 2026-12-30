"""Adversarial Linux runner checks; runs only trusted synthetic fixtures offline."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from linux_chrome_probe import FIXTURE, run, sandbox_command
from linux_dynamic_probe import bounded_command, chrome_resource_limits, runtime


def stopped(unit):
    result = subprocess.run(["/usr/bin/systemctl", "--user", "is-active", unit],
                            capture_output=True, timeout=5, check=False)
    return result.stdout.strip() != b"active"


def main():
    evidence = {"checked_at_ms": int(time.time() * 1000)}
    bwrap, node = runtime()
    for name, script, expected in [
        ("output", "process.stdout.write('x'.repeat(600000));", ValueError),
        ("descendant", "require('node:child_process').spawn('/usr/bin/setsid',['/usr/bin/sleep','60'],{stdio:'ignore'}); setInterval(()=>{},1000);", TimeoutError),
    ]:
        with tempfile.TemporaryDirectory(prefix="crx-adversarial-") as temporary:
            directory = Path(temporary)
            (directory / "driver.js").write_text(script)
            unit = f"crx-acceptance-{os.getpid()}-{name}.scope"
            command = ["/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--collect", f"--unit={unit}",
                       "-p", "MemoryMax=2G", "-p", "MemorySwapMax=0", "-p", "TasksMax=256",
                       *sandbox_command(bwrap,node,directory,True,None)]
            try:
                bounded_command(command, deadline_seconds=2, limits=chrome_resource_limits)
                raise AssertionError(f"{name} fixture unexpectedly succeeded")
            except expected:
                evidence[f"{name}_bounded"] = True
            finally:
                subprocess.run(["/usr/bin/systemctl", "--user", "stop",unit],
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5,check=False)
            assert stopped(unit), "Sandbox descendants remained in the scope"
            evidence[f"{name}_scope_stopped"] = True
        assert not directory.exists()

    # A hung module worker must fail the run and remove its profile and inputs.
    with tempfile.TemporaryDirectory(prefix="crx-hung-worker-") as temporary:
        root = Path(temporary)
        fixture = root / "fixture"
        shutil.copytree(FIXTURE, fixture)
        (fixture / "background.js").write_text("while (true) {}")
        workspace = root / "runs"
        workspace.mkdir()
        unit = f"crx-acceptance-{os.getpid()}-hung.scope"
        try:
            result = run(None,None,workspace=workspace,fixture_path=fixture,unit_name=unit)
            assert any(context["status"] == "unresponsive" for context in result["context_health"]), "Hung worker was not reported"
            assert result["execution_status"].startswith("partial")
            evidence["hung_worker_bounded_and_reported"] = True
        except (RuntimeError,TimeoutError,ValueError):
            evidence["hung_worker_failed_closed"] = True
        assert not list(workspace.iterdir()), "Failed run retained its temporary input/profile directory"
        assert stopped(unit), "Failed Chrome scope remained active"
        evidence["failed_run_workspace_removed"] = True
        evidence["failed_run_scope_stopped"] = True
    output = ROOT / "benchmarks/phase4-linux-adversarial-containment-2026-12-22.json"
    output.write_text(json.dumps(evidence,indent=2)+"\n")
    print(json.dumps(evidence))


if __name__ == "__main__":
    main()
