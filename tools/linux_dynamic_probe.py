"""Run selected JavaScript or a verified CRX in a disposable Linux namespace."""

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import resource
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
HARNESS = Path(__file__).with_name("offline_dynamic_harness.js")
EXTRACTOR = Path(__file__).with_name("offline_crx_extract.py")
FIXTURE = ROOT / "tests/fixtures/offline_dynamic_probe.js"
ADVERSARIAL_FIXTURES = [
    ROOT / "tests/fixtures/offline_dynamic_escape.js",
    ROOT / "tests/fixtures/offline_dynamic_hang.js",
]
MAX_SCRIPTS = 10
MAX_SCRIPT_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 5 * 1024 * 1024
MAX_OUTPUT_BYTES = 512 * 1024
MAX_CRX_BYTES = 100 * 1024 * 1024
# Matches FULL_ANALYSIS_LIMITS.wall_seconds in worker_sandbox.rs.
FULL_STATIC_WALL_SECONDS = 120


def resource_limits() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (6, 6))
    resource.setrlimit(resource.RLIMIT_AS, (3 * 1024**3, 3 * 1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2, 8 * 1024**2))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def kill_group(process: subprocess.Popen) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def chrome_resource_limits() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024**2, 64 * 1024**2))
    resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def bounded_command(command: list[str], deadline_seconds: int = 10,
                    limits=resource_limits) -> bytes:
    process = subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True, preexec_fn=limits,
    )
    selector = selectors.DefaultSelector()
    assert process.stdout is not None and process.stderr is not None
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    output = bytearray()
    errors = bytearray()
    deadline = time.monotonic() + deadline_seconds
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Offline runner exceeded its {deadline_seconds}-second deadline")
            for key, _ in selector.select(min(remaining, 0.1)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                target = output if key.data == "stdout" else errors
                target.extend(chunk)
                if len(output) > MAX_OUTPUT_BYTES or len(errors) > 4096:
                    raise ValueError("Offline runner exceeded its output limit")
        status = process.wait(timeout=1)
        if status != 0:
            raise RuntimeError(f"Offline runner failed ({status}): {errors.decode(errors='replace')[:500]}")
        return bytes(output)
    except TimeoutError as error:
        kill_group(process)
        raise TimeoutError(str(error)+'; '+errors.decode(errors='replace')[-1600:]) from error
    except (ValueError, subprocess.TimeoutExpired):
        kill_group(process)
        raise
    finally:
        selector.close()
        if process.poll() is None:
            kill_group(process)


def runtime() -> tuple[str, str]:
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("Offline dynamic probe is available only on Linux x86-64")
    # Distro-managed paths only: do not resolve an editor-bundled runtime from PATH.
    bwrap, node = "/usr/bin/bwrap", "/usr/bin/node"
    for executable in (bwrap, node):
        path = Path(executable)
        if not path.is_file() or not os.access(path, os.X_OK):
            raise RuntimeError("Install distro packages bubblewrap and nodejs (>= 18.19); offline Chrome is disabled")
        resolved = path.resolve()
        if not resolved.is_relative_to("/usr"):
            raise RuntimeError("Runtime executables must remain under the read-only /usr mount")
        for entry in [resolved, *resolved.parents]:
            info = entry.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError("Runtime executables and ancestors must be root-owned and not group/world writable")
    result = subprocess.run([node, "--version"], env={"PATH": "/usr/bin"},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=2, check=True)
    version = result.stdout.decode("ascii").strip().removeprefix("v").split(".")
    if len(version) != 3 or not all(part.isdigit() for part in version) or tuple(map(int, version)) < (18, 19, 0):
        raise RuntimeError("Distro Node.js 18.19 or newer is required")
    return bwrap, node


def sandbox_command(bwrap: str, node: str, input_dir: Path, crx_mode: bool) -> list[str]:
    entry = (["/usr/bin/python3", "-B", "/input/extract.py", "/input/archive.crx", node]
             if crx_mode else [node, "--max-old-space-size=256", "/input/harness.js"])
    return [
        bwrap, "--die-with-parent", "--unshare-user", "--unshare-pid",
        "--unshare-net", "--unshare-ipc", "--unshare-uts", "--disable-userns",
        "--cap-drop", "ALL",
        "--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "HOME", "/work",
        "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64", "--ro-bind", "/bin", "/bin",
        "--ro-bind", str(input_dir), "/input", "--size", "67108864", "--tmpfs", "/tmp",
        "--size", "67108864", "--tmpfs", "/work", "--proc", "/proc", "--dev", "/dev",
        "--chdir", "/work", "--", *entry,
    ]


def sandbox_result(bwrap: str, node: str, input_dir: Path, crx_mode: bool) -> dict:
    result = json.loads(bounded_command(sandbox_command(bwrap, node, input_dir, crx_mode)))
    if result.get("network_probe", {}).get("connected") is not False:
        raise RuntimeError("Offline network probe did not confirm isolation")
    if any(name != "lo" for name in result.get("network_interfaces", [])):
        raise RuntimeError("Offline namespace contains an unexpected network interface")
    if result.get("host_home_visible") is not False or result.get("system_write_blocked") is not True:
        raise RuntimeError("Offline filesystem containment was not confirmed")
    return result


def run(scripts: list[Path]) -> dict:
    bwrap, node = runtime()
    if not 1 <= len(scripts) <= MAX_SCRIPTS:
        raise ValueError(f"Supply 1–{MAX_SCRIPTS} JavaScript files")

    with tempfile.TemporaryDirectory(prefix="crx-offline-dynamic-") as temporary:
        input_dir = Path(temporary)
        specification = []
        total = 0
        for index, path in enumerate(scripts):
            if path.is_symlink() or not path.is_file() or path.suffix not in {".js", ".mjs"}:
                raise ValueError(f"Invalid JavaScript input: {path}")
            size = path.stat().st_size
            total += size
            if size > MAX_SCRIPT_BYTES or total > MAX_TOTAL_BYTES:
                raise ValueError("JavaScript input exceeds the offline probe limit")
            name = f"script-{index}.js"
            (input_dir / name).write_bytes(path.read_bytes())
            specification.append({"file": name, "label": path.name})
        shutil.copyfile(HARNESS, input_dir / "harness.js")
        (input_dir / "spec.json").write_text(json.dumps({"scripts": specification}))
        return sandbox_result(bwrap, node, input_dir, False)


def restore_source_routes(value, pool, budget=None, active=None, depth=0):
    """Expand only bounded, canonical, content-addressed inert diagnostics."""
    budget = budget if budget is not None else [200000, 8 * 1024 * 1024]
    active = active if active is not None else set()
    budget[0] -= 1
    if budget[0] < 0 or depth > 64:
        raise ValueError("Source route expansion exceeded its work or nesting limit")
    budget[1] -= len(value.encode()) if isinstance(value, str) else 1
    if budget[1] < 0:
        raise ValueError("Source route expansion exceeded its byte limit")
    if isinstance(value, dict):
        if value.get("model_version") == "source-evidence-ref-v1":
            key = value.get("sha256")
            if set(value) != {"model_version", "sha256"} or not isinstance(key, str) or len(key) != 64 or any(c not in "0123456789abcdef" for c in key) or key in active or key not in pool:
                raise ValueError("Invalid source route reference")
            fragment = pool[key]
            if isinstance(fragment, dict) and fragment.get("model_version") == "source-evidence-gzip-v1":
                size = fragment.get("uncompressed_bytes")
                encoded = fragment.get("data")
                if set(fragment) != {"model_version", "uncompressed_bytes", "data"} or type(size) is not int or not 0 <= size <= 850000 or not isinstance(encoded, str) or len(encoded) > 1700000:
                    raise ValueError("Invalid compressed source route")
                with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(encoded, validate=True))) as stream:
                    raw = stream.read(size + 1)
                if len(raw) != size:
                    raise ValueError("Compressed source route length mismatch")
                fragment = json.loads(raw)
                if json.dumps(fragment, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode() != raw:
                    raise ValueError("Noncanonical compressed source route")
            canonical = json.dumps(fragment, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
            if hashlib.sha256(canonical).hexdigest() != key:
                raise ValueError("Source route hash mismatch")
            return restore_source_routes(fragment, pool, budget, active | {key}, depth + 1)
        budget[1] -= sum(len(key.encode()) for key in value)
        if budget[1] < 0:
            raise ValueError("Source route expansion exceeded its byte limit")
        return {key: restore_source_routes(child, pool, budget, active, depth + 1) for key, child in value.items()}
    if isinstance(value, list):
        return [restore_source_routes(child, pool, budget, active, depth + 1) for child in value]
    return value


def runtime_validation(validation: dict, pool=None, budget=None) -> dict:
    """Project execution instructions; full source diagnostics stay in the report."""
    selected = {key: validation[key] for key in ("analyzed_text_sha256", "recipe", "source_context") if key in validation}
    routes = validation.get("caller_trust", {}).get("routes", {})
    if pool or routes.get("model_version") == "source-evidence-ref-v1":
        if pool is not None and not isinstance(pool, dict):
            raise ValueError("Invalid source route pool")
        routes = restore_source_routes(routes, pool or {}, budget)
    runtime_routes = {key: routes[key] for key in ("runtime_edges", "guard_recipes", "predicate_recipes", "property_write_recipes", "computed_selection_recipes", "producer_value_recipes", "caller_entry_recipes") if key in routes}
    if runtime_routes:
        selected["caller_trust"] = {"routes": runtime_routes}
    return selected


RUNTIME_RULES = frozenset({"html_sink", "dynamic_code", "traffic_control", "broad_required_hosts", "broad_content_scripts", "broad_web_resources", "manifest_main_world", "main_world", "external_message", "page_message_bridge", "debugger_attach", "broad_external_connectable", "relaxed_extension_csp", "plaintext_request", "insecure_update_url", "sensitive_network", "sensitive_storage", "sensitive_dom", "sensitive_page_objects"})

def runtime_script_hashes(report: dict) -> dict:
    return {item['file']:item['source_sha256'] for item in report.get('owasp_data_flow',[])[:100]
            if item.get('model_version')=='owasp-data-flow-v1' and isinstance(item.get('file'),str)
            and isinstance(item.get('source_sha256'),str) and re.fullmatch('[0-9a-f]{64}',item['source_sha256'])}

def runtime_checks(report: dict) -> list:
    # Unsupported source shapes still receive a source-bound attempted/unavailable
    # record. A missing recipe never silently removes a requested test.
    budget = [200000, 8 * 1024 * 1024]
    return [{"rule_id":item["rule_id"],"evidence":item["evidence"],"validation":runtime_validation(item.get("validation",{}),report.get("source_evidence_pool"),budget)}
            for item in report.get("security_findings",[])[:150]
            if item.get("rule_id") in RUNTIME_RULES and item.get("validation",{}).get("status")!="resolved_input"]

def verified_crx_copy(path: Path, extension_id: str, input_dir: Path, worker_path: Path | None = None,
                      verification_cache: dict | None = None) -> str:
    if len(extension_id) != 32 or any(letter not in "abcdefghijklmnop" for letter in extension_id):
        raise ValueError("Expected a 32-character Chrome extension ID")
    worker = worker_path or ROOT / "target/release/crx-static-worker"
    if not worker.is_file() and worker_path is None:
        worker = ROOT / "target/debug/crx-static-worker"
    if not worker.is_file():
        raise RuntimeError("Build crx-static-worker before dynamic CRX probing")
    destination = input_dir / "archive.crx"
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    digest = hashlib.sha256()
    total = 0
    with os.fdopen(descriptor, "rb") as source, destination.open("wb") as target:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("CRX input must be a regular file")
        while chunk := source.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_CRX_BYTES:
                raise ValueError("CRX exceeds 100 MiB limit")
            digest.update(chunk)
            target.write(chunk)
    if total == 0:
        raise ValueError("CRX is empty")
    destination.chmod(0o400)
    # This cache belongs to one Chrome run and its optional error comparison.
    # Copy and hash the archive again before reuse; never share it across jobs.
    with worker.open("rb") as binary:
        worker_sha256 = hashlib.file_digest(binary, "sha256").hexdigest()
    key = (str(worker.resolve()), worker_sha256, extension_id, digest.hexdigest())
    raw = verification_cache.get(key) if verification_cache is not None else None
    if raw is None:
        with destination.open("rb") as verified_input:
            checked = subprocess.run([str(worker), extension_id], stdin=verified_input,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     timeout=FULL_STATIC_WALL_SECONDS, check=False)
        if checked.returncode != 0:
            raise RuntimeError(f"Static worker failed: {checked.stderr.decode(errors='replace')[:300]}")
        raw = checked.stdout
    if not isinstance(raw, bytes) or len(raw) > 900_000:
        raise RuntimeError("Static worker output exceeded its limit")
    verification = json.loads(raw)
    if not verification.get("ok"):
        raise ValueError(f"CRX verification failed: {verification.get('error', 'unknown error')}")
    report = verification["report"]
    if (report.get("sha256") != digest.hexdigest()
            or report.get("extension_id") != extension_id
            or report.get("signature_verified") is not True
            or report.get("webstore_proof_verified") is not True):
        raise RuntimeError("Static worker did not confirm this signed CRX and ID")
    checks = runtime_checks(report)
    script_hashes = runtime_script_hashes(report)
    plan = json.dumps({"model_version":"security-validators-v1", "archive_sha256":digest.hexdigest(),"extension_id":extension_id,"checks":checks,"caller_probes":report.get("caller_probes",[])[:20],"script_hashes":script_hashes}, separators=(",", ":"))
    if len(plan.encode()) > 512000:
        raise ValueError("Execution recipes exceed the offline validation-plan limit")
    (input_dir / "validation-plan.json").write_text(plan)
    if verification_cache is not None:
        verification_cache.clear()
        verification_cache[key] = raw
    return digest.hexdigest()


def run_crx(path: Path, extension_id: str) -> dict:
    started_at_ms = int(time.time() * 1000)
    bwrap, node = runtime()
    with tempfile.TemporaryDirectory(prefix="crx-offline-dynamic-") as temporary:
        input_dir = Path(temporary)
        archive_hash = verified_crx_copy(path, extension_id, input_dir)
        shutil.copyfile(HARNESS, input_dir / "harness.js")
        shutil.copyfile(EXTRACTOR, input_dir / "extract.py")
        result = sandbox_result(bwrap, node, input_dir, True)
        result["archive_sha256"] = archive_hash
        result["extension_id"] = extension_id
        result["signature_verified"] = True
        result["webstore_proof_verified"] = True
        result["analysis_started_at_ms"] = started_at_ms
        result["analysis_completed_at_ms"] = int(time.time() * 1000)
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--script", type=Path, action="append", default=[],
                        help="Selected local JavaScript file (repeat up to 10 times)")
    parser.add_argument("--crx", type=Path, help="Signed local CRX archive to probe")
    parser.add_argument("--id", help="Expected Chrome extension ID for --crx")
    parser.add_argument("--self-test", action="store_true",
                        help="Run the trusted network and browser API attempt fixture")
    parser.add_argument("--adversarial-self-test", action="store_true",
                        help="Confirm dynamic code generation and an infinite loop are stopped")
    args = parser.parse_args()
    if args.self_test and args.adversarial_self_test:
        parser.error("Choose one self-test")
    if args.crx and (args.script or args.self_test or args.adversarial_self_test or not args.id):
        parser.error("--crx requires --id and cannot be combined with script inputs")
    if args.id and not args.crx:
        parser.error("--id requires --crx")
    if args.crx:
        print(json.dumps(run_crx(args.crx, args.id), indent=2))
        return
    scripts = [FIXTURE] if args.self_test else ADVERSARIAL_FIXTURES if args.adversarial_self_test else args.script
    result = run(scripts)
    if args.self_test:
        attempts = result["attempts"]
        expected = {"fetch", "XMLHttpRequest", "WebSocket", "sendBeacon", "chrome.tabs.create"}
        observed = {attempt["api"] for attempt in attempts}
        if not expected.issubset(observed):
            raise AssertionError(f"Missing expected offline attempts: {expected - observed}")
        if result["errors"]:
            raise AssertionError(f"Trusted fixture failed: {result['errors']}")
    if args.adversarial_self_test:
        messages = " ".join(item["message"] for item in result["errors"])
        if "Code generation from strings disallowed" not in messages or "Script execution timed out" not in messages:
            raise AssertionError(f"Adversarial scripts were not stopped as expected: {result['errors']}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
