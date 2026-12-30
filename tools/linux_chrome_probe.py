"""Run a verified Chrome Web Store CRX in a disposable, offline real Chrome profile."""

import argparse
import json
from pathlib import Path
import shutil
import os
import signal
import sys
import subprocess
import tempfile
import time

from linux_dynamic_probe import (
    ROOT, bounded_command, chrome_resource_limits, runtime, verified_crx_copy,
)


DRIVER = Path(__file__).with_name("offline_chrome_driver.js")
EXTRACTOR = Path(__file__).with_name("offline_chrome_extract.py")
ARCHIVE_UTILS = Path(__file__).with_name("offline_crx_extract.py")
VALIDATORS = Path(__file__).with_name("offline_security_validators.js")
CALLSITES = Path(__file__).with_name("offline_callsite_observer.js")
CALLER_PROBES = Path(__file__).with_name("offline_caller_probes.js")
FIXTURE = Path(__file__).with_name("health-fixture")
if not FIXTURE.is_dir():
    FIXTURE = ROOT / "tests/fixtures/chrome_behavior_extension"


CHROME_WORKSPACE_BYTES = 768 * 1024**2

def scope_resources(unit: str) -> dict:
    """Read only this run's counters; no host process or profile inventory."""
    if not isinstance(unit,str) or not unit.startswith('crx-') or not unit.endswith('.scope') or len(unit)>200 or any(not(c.isalnum()or c in '-_.')for c in unit):
        return {"available":False}
    try:
        status=subprocess.run(["/usr/bin/systemctl","--user","show",unit,
            "-p","Result","-p","MemoryPeak","-p","MemoryMax","-p","CPUUsageNSec"],capture_output=True,text=True,timeout=1,check=False)
        if status.returncode:
            return {"available":False}
        values=dict(line.split("=",1)for line in status.stdout.splitlines()if"="in line)
        return {key:values[key][:40]for key in ["Result","MemoryPeak","MemoryMax","CPUUsageNSec"]if key in values}
    except (OSError,subprocess.TimeoutExpired):
        return {"available":False}


def sandbox_command(bwrap: str, node: str, input_dir: Path, fixture: bool,
                    extension_id: str | None) -> list[str]:
    entry = ([node, "/input/driver.js", "/input/extension"] if fixture else
             ["/usr/bin/python3", "-B", "/input/extract.py", "/input/archive.crx", node,
              extension_id or ""])
    return [
        bwrap, "--die-with-parent", "--unshare-user", "--unshare-pid",
        "--unshare-net", "--unshare-ipc", "--unshare-uts", "--cap-drop", "ALL",
        "--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "HOME", "/work",
        "--ro-bind", "/usr", "/usr", "--dir", "/opt", "--dir", "/opt/google",
        "--ro-bind", "/opt/google/chrome", "/opt/google/chrome",
        "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
        "--ro-bind", "/bin", "/bin", "--ro-bind", str(input_dir), "/input",
        "--size", str(CHROME_WORKSPACE_BYTES), "--tmpfs", "/work",
        "--size", "268435456", "--tmpfs", "/tmp",
        "--proc", "/proc", "--dev", "/dev", "--chdir", "/work", "--", *entry,
    ]


def dependencies() -> dict:
    bwrap, node = runtime()
    for path in ("/opt/google/chrome/chrome", "/usr/bin/python3", "/usr/bin/systemd-run", "/usr/bin/systemctl", "/usr/bin/timeout"):
        if not os.access(path, os.X_OK):
            raise RuntimeError(f"Required dynamic runtime is unavailable: {path}")
    unit = f"crx-runtime-check-{os.getpid()}-{time.monotonic_ns()}.scope"
    try:
        with tempfile.TemporaryDirectory(prefix="crx-runtime-check-") as temporary:
            command = sandbox_command(bwrap,node,Path(temporary),True,None)
            command = command[:command.index("--")+1] + ["/usr/bin/true"]
            checked = subprocess.run(["/usr/bin/systemd-run","--user","--scope","--quiet","--collect",f"--unit={unit}",
                                      "-p","MemoryMax=2G","-p","MemorySwapMax=0","-p","TasksMax=256",*command],
                                     capture_output=True,timeout=3,check=False)
            if checked.returncode:
                raise RuntimeError("Linux namespace or user memory controller is unavailable: " + checked.stderr.decode(errors="replace")[-300:])
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("Linux dynamic runtime preflight timed out") from error
    finally:
        primary=sys.exc_info()[1]
        try:
            subprocess.run(["/usr/bin/systemctl","--user","stop",unit],stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,timeout=2,check=False)
        except subprocess.TimeoutExpired as cleanup:
            if primary is None:
                raise RuntimeError("Linux dynamic runtime cleanup timed out; isolation readiness was not confirmed") from cleanup
            if hasattr(primary,"add_note"):
                primary.add_note("The user service manager also timed out during preflight cleanup.")
    return {"available": True, "platform": "linux-x86_64", "node": node,
            "reason": "Linux namespace and memory controller preflight passed. Chrome isolation is verified for each run."}


def _run_once(path: Path | None, extension_id: str | None, worker_path: Path | None = None,
        workspace: Path | None = None, fixture_path: Path | None = None,
        unit_name: str | None = None, stimulus_delay_ms: int = 0,
        security_followup: bool = True, verification_cache: dict | None = None) -> dict:
    started_at_ms = int(time.time() * 1000)
    dependencies()
    bwrap, node = runtime()
    if not Path("/opt/google/chrome/chrome").is_file():
        raise RuntimeError("Google Chrome binary is unavailable under /opt/google/chrome")
    systemd_run = shutil.which("systemd-run")
    if not systemd_run:
        raise RuntimeError("User cgroup memory controller is unavailable; real Chrome probing is disabled")
    with tempfile.TemporaryDirectory(prefix="crx-offline-chrome-", dir=workspace) as temporary:
        input_dir = Path(temporary)
        shutil.copyfile(DRIVER, input_dir / "driver.js")
        shutil.copyfile(Path(__file__).with_name("offline_target_sessions.js"), input_dir / "target-sessions.js")
        shutil.copyfile(VALIDATORS, input_dir / "validators.js")
        shutil.copyfile(Path(__file__).with_name("offline_native_api_validators.js"), input_dir / "offline_native_api_validators.js")
        shutil.copyfile(CALLSITES, input_dir / "callsites.js")
        shutil.copyfile(CALLER_PROBES, input_dir / "caller-probes.js")
        (input_dir / "run-settings.json").write_text(json.dumps({"stimulus_delay_ms":stimulus_delay_ms,"security_followup":security_followup}))
        if path is None:
            shutil.copytree(fixture_path or FIXTURE, input_dir / "extension")
            archive_hash = None
        else:
            if not extension_id:
                raise ValueError("A Chrome extension ID is required")
            archive_hash = verified_crx_copy(path, extension_id, input_dir, worker_path, verification_cache)
            shutil.copyfile(EXTRACTOR, input_dir / "extract.py")
            shutil.copyfile(ARCHIVE_UTILS, input_dir / "archive_utils.py")
        unit = unit_name or f"crx-offline-{os.getpid()}-{time.monotonic_ns()}.scope"
        command = [systemd_run, "--user", "--scope", "--quiet", f"--unit={unit}",
                   "-p", "MemoryMax=2G", "-p", "MemorySwapMax=0", "-p", "TasksMax=256",
                   *sandbox_command(bwrap, node, input_dir, path is None, extension_id)]
        try:
            result = json.loads(bounded_command(command, deadline_seconds=40, limits=chrome_resource_limits))
        except (RuntimeError,TimeoutError,ValueError) as error:
            counters=scope_resources(unit)
            detail=' '.join(str(error).splitlines())
            raise RuntimeError(f"Sandbox counters {json.dumps(counters,separators=(',',':'))}; {detail}") from error
        finally:
            # A scope can outlive its launching process. Stop the entire cgroup,
            # including descendants which changed process group or session.
            primary=sys.exc_info()[1]
            for action,seconds in [("stop",5),("reset-failed",1)]:
                try:
                    subprocess.run(["/usr/bin/systemctl","--user",action,unit],
                        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=seconds,check=False)
                except (OSError,subprocess.TimeoutExpired) as cleanup:
                    if primary is None:
                        raise RuntimeError("Offline Chrome sandbox cleanup did not complete") from cleanup
                    if hasattr(primary,"add_note"):
                        primary.add_note("Sandbox service-manager cleanup also failed: "+type(cleanup).__name__)
        if (result.get("mode") != "offline_real_chrome" or result.get("extension_enabled") is not True
                or result.get("network_interfaces") != ["lo"]
                or result.get("network_probe") != {"connected": False, "error": "ENETUNREACH"}
                or result.get("host_home_visible") is not False
                or result.get("system_write_blocked") is not True
                or result.get("network_checks", {}).get("udp_literal_ip") != {"sent": False, "error": "ENETUNREACH"}
                or result.get("network_checks", {}).get("external_dns", {}).get("resolved") is not False):
            raise RuntimeError("Real Chrome isolation or extension loading was not confirmed")
        sandbox_status = result.get("chrome_sandbox_status", "")
        if not all(marker in sandbox_status for marker in (
                "PID namespaces\tYes", "Network namespaces\tYes",
                "Seccomp-BPF sandbox\tYes", "You are adequately sandboxed.")):
            raise RuntimeError("Chrome did not confirm its own namespace and Seccomp sandbox")
        if path is None:
            if result.get("content_fixture_marker") != "injected":
                raise RuntimeError("Real Chrome fixture content script did not execute")
            attempts = [request for request in result.get("requests", [])
                        if request.get("url", "").startswith("https://target.example.test/")]
            if not {"POST", "PUT"}.issubset({request.get("method") for request in attempts}):
                raise RuntimeError("Real Chrome fixture requests were not observed")
            if any(request.get("status") is not None or not request.get("error") for request in attempts):
                raise RuntimeError("Real Chrome fixture outbound requests were not blocked")
            if fixture_path is None:
                parsed = {script["url"].rsplit("/", 1)[-1] for script in result.get("extension_scripts_parsed", [])}
                if not {"background.js", "worker-module.js", "content.js", "popup.js", "options.js"}.issubset(parsed):
                    raise RuntimeError("Module worker or packaged page coverage was not confirmed")
                if not any(item.get("url", "").startswith("http://203.0.113.1/") and item.get("status") is None
                           and item.get("error") for item in result.get("requests", [])):
                    raise RuntimeError("Extension literal-IP attempt was not observed blocked")
            result["trusted_fixture"] = True
        else:
            result["source_extension_id"] = extension_id
            result["archive_sha256"] = archive_hash
            result["signature_verified"] = True
            result["webstore_proof_verified"] = True
        result["analysis_started_at_ms"] = started_at_ms
        result["analysis_completed_at_ms"] = int(time.time() * 1000)
        if result.get("workspace",{}).get("total_bytes") != CHROME_WORKSPACE_BYTES:
            raise RuntimeError("Chrome workspace size was not confirmed")
        result["workspace_cap_bytes"] = CHROME_WORKSPACE_BYTES
        result["memory_cap_bytes"] = 2 * 1024**3
        result["runner_version"] = "offline-original-sites-2"
        result["temporary_crx_retained"] = False
        return result


def run(path: Path | None, extension_id: str | None, worker_path: Path | None = None,
        workspace: Path | None = None, fixture_path: Path | None = None,
        unit_name: str | None = None, perform_comparison: bool = True) -> dict:
    verification_cache = {}
    result = _run_once(path,extension_id,worker_path,workspace,fixture_path,unit_name,
                       verification_cache=verification_cache)
    if perform_comparison and any(error.get("origin") != "monitor" for error in result.get("runtime_errors", [])):
        try:
            peer = _run_once(path,extension_id,worker_path,workspace,fixture_path,unit_name,2500,False,
                             verification_cache=verification_cache)
            retained = ["schema_version","mode","source_extension_id","extension_id_in_sandbox","extension_id_matches_source",
                        "archive_sha256","signature_verified","webstore_proof_verified","extension_enabled","network_interfaces",
                        "network_probe","network_checks","host_home_visible","system_write_blocked","chrome_sandbox_status",
                        "analysis_started_at_ms","analysis_completed_at_ms","memory_cap_bytes","temporary_crx_retained",
                        "runtime_errors","runtime_errors_truncated","requests","requests_truncated","stimulus_delay_ms",
                        "runner_version","context_health","execution_status","targets","security_followup_performed"]
            result["comparison_run"] = {"status":"completed","stimulus_delay_ms":2500,"mode":"runtime_error_replay_only","probe":{key:peer[key] for key in retained if key in peer}}
        except (RuntimeError, ValueError, TimeoutError, subprocess.TimeoutExpired) as error:
            result["comparison_run"] = {"status":"failed","stimulus_delay_ms":2500,"error":str(error)[-600:]}
    else:
        result["comparison_run"] = {"status":"not_needed","reason":"No extension runtime errors were observed."}
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crx", type=Path, help="Signed local CRX to execute offline")
    parser.add_argument("--id", help="Expected Chrome extension ID")
    parser.add_argument("--self-test", action="store_true", help="Run fixed trusted extension fixture")
    parser.add_argument("--check", action="store_true", help="Check local runtime dependencies")
    parser.add_argument("--worker", type=Path, help="Trusted static worker supplied by the native host")
    parser.add_argument("--workspace", type=Path, help="Private native-host temporary workspace")
    parser.add_argument("--unit", help="Private native-host scope name")
    args = parser.parse_args()
    if args.check:
        try:
            result = dependencies()
        except RuntimeError as error:
            result = {"available": False, "reason": str(error)}
        print(json.dumps(result))
        return
    if args.self_test == bool(args.crx) or (args.crx and not args.id) or (args.id and not args.crx):
        parser.error("Use --self-test or --crx PATH --id EXTENSION_ID")
    print(json.dumps(run(None if args.self_test else args.crx, args.id, args.worker, args.workspace,
                         unit_name=args.unit), separators=(",",":")))


if __name__ == "__main__":
    def stopped(*_):
        raise TimeoutError("Native host stopped dynamic analysis")
    signal.signal(signal.SIGTERM, stopped)
    main()
