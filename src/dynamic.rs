//! Linux-only broker for the offline Chrome runner. Browser callers supply an
//! extension ID, never a command, file path, URL, or sandbox configuration.
use crate::{acquisition, worker};
use serde_json::{json, Value};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ASSETS: &[(&str, &str)] = &[
    (
        "offline_native_api_validators.js",
        include_str!("../tools/offline_native_api_validators.js"),
    ),
    (
        "offline_target_sessions.js",
        include_str!("../tools/offline_target_sessions.js"),
    ),
    (
        "offline_caller_probes.js",
        include_str!("../tools/offline_caller_probes.js"),
    ),
    (
        "offline_callsite_observer.js",
        include_str!("../tools/offline_callsite_observer.js"),
    ),
    (
        "offline_security_validators.js",
        include_str!("../tools/offline_security_validators.js"),
    ),
    (
        "linux_chrome_probe.py",
        include_str!("../tools/linux_chrome_probe.py"),
    ),
    (
        "linux_dynamic_probe.py",
        include_str!("../tools/linux_dynamic_probe.py"),
    ),
    (
        "offline_chrome_driver.js",
        include_str!("../tools/offline_chrome_driver.js"),
    ),
    (
        "offline_chrome_extract.py",
        include_str!("../tools/offline_chrome_extract.py"),
    ),
    (
        "offline_crx_extract.py",
        include_str!("../tools/offline_crx_extract.py"),
    ),
];

fn assets(directory: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    for (name, contents) in ASSETS {
        std::fs::write(directory.join(name), contents).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn command(directory: &Path) -> Command {
    let mut command = Command::new("/usr/bin/python3");
    command
        .args(["-E", "-s", "-S", "-B"])
        .arg(directory.join("linux_chrome_probe.py"))
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command
}

fn stop_scope(unit: &str) -> bool {
    let _ = Command::new("/usr/bin/timeout")
        .args(["5s", "/usr/bin/systemctl", "--user", "stop", unit])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let checked = Command::new("/usr/bin/timeout")
        .args([
            "3s",
            "/usr/bin/systemctl",
            "--user",
            "show",
            unit,
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    checked.is_ok_and(|out| {
        let value = String::from_utf8_lossy(&out.stdout);
        value.lines().any(|s| {
            matches!(
                s,
                "LoadState=not-found" | "ActiveState=inactive" | "ActiveState=failed"
            )
        })
    })
}

pub(crate) fn execute(
    mut command: Command,
    timeout: Duration,
    unit: Option<&str>,
) -> Result<Value, String> {
    let mut child = command
        .spawn()
        .map_err(|e| format!("Cannot start offline Chrome runner: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or("Dynamic runner stdout unavailable")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("Dynamic runner stderr unavailable")?;
    let output = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(524_289).read_to_end(&mut bytes).map(|_| bytes)
    });
    let errors = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.take(16_385).read_to_end(&mut bytes).map(|_| bytes)
    });
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let mut cancelled = false;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if Instant::now() >= deadline || crate::analysis_job::check().is_err() {
            cancelled = crate::analysis_job::check().is_err();
            timed_out = !cancelled;
            #[cfg(unix)]
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGTERM);
            }
            if let Some(unit) = unit {
                stop_scope(unit);
            }
            std::thread::sleep(Duration::from_millis(500));
            #[cfg(unix)]
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.kill();
            break child.wait().map_err(|e| e.to_string())?;
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let cleanup_confirmed = unit.is_none_or(stop_scope);
    let output = output
        .join()
        .map_err(|_| "Dynamic output reader failed")?
        .map_err(|e| e.to_string())?;
    let errors = errors
        .join()
        .map_err(|_| "Dynamic error reader failed")?
        .map_err(|e| e.to_string())?;
    if !cleanup_confirmed {
        return Err("Sandbox cleanup could not be confirmed. Run System health before starting another scan.".into());
    }
    if cancelled {
        return Err("Analysis cancelled".into());
    }
    if timed_out {
        return Err("Offline Chrome analysis exceeded its time limit".into());
    }
    if output.len() > 524_288 || errors.len() > 16_384 {
        return Err("Dynamic runner exceeded output limit".into());
    }
    if !status.success() {
        let errors = String::from_utf8_lossy(&errors);
        return Err(format!(
            "Offline Chrome analysis failed ({status}): {}",
            runner_failure_detail(&errors)
        ));
    }
    serde_json::from_slice(&output).map_err(|_| "Dynamic runner returned invalid JSON".into())
}

fn runner_failure_detail(errors: &str) -> String {
    errors
        .lines()
        .rev()
        .find(|line| {
            line.contains("Offline Chrome driver failed:")
                || ["RuntimeError:", "TimeoutError:", "ValueError:"]
                    .iter()
                    .any(|prefix| line.trim_start().starts_with(prefix))
        })
        .or_else(|| errors.lines().rev().find(|line| !line.trim().is_empty()))
        .unwrap_or("Runner terminated without evidence")
        .chars()
        .take(500)
        .collect()
}

pub fn status() -> Result<Value, String> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Ok(
            json!({"available":false,"reason":"Offline Chrome analysis is supported on Linux x86-64 only."}),
        );
    }
    let directory = tempfile::tempdir().map_err(|e| e.to_string())?;
    assets(directory.path())?;
    let mut check = command(directory.path());
    check.arg("--check");
    match execute(check, Duration::from_secs(8), None) {
        Ok(value) => Ok(value),
        Err(reason) => Ok(json!({"available":false,"reason":reason})),
    }
}

/// Runs only our compiled-in fixture. No acquisition path is reachable here.
pub fn self_test() -> Result<Value, String> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("Offline Chrome diagnostics require Linux x86-64".into());
    }
    let directory = tempfile::Builder::new()
        .prefix("crx-health-chrome-")
        .tempdir()
        .map_err(|error| error.to_string())?;
    assets(directory.path())?;
    let fixture = directory.path().join("health-fixture");
    std::fs::create_dir(&fixture).map_err(|error| error.to_string())?;
    for (name, contents) in [
        (
            "manifest.json",
            include_str!("../tests/fixtures/chrome_behavior_extension/manifest.json"),
        ),
        (
            "background.js",
            include_str!("../tests/fixtures/chrome_behavior_extension/background.js"),
        ),
        (
            "worker-module.js",
            include_str!("../tests/fixtures/chrome_behavior_extension/worker-module.js"),
        ),
        (
            "content.js",
            include_str!("../tests/fixtures/chrome_behavior_extension/content.js"),
        ),
        (
            "popup.html",
            include_str!("../tests/fixtures/chrome_behavior_extension/popup.html"),
        ),
        (
            "popup.js",
            include_str!("../tests/fixtures/chrome_behavior_extension/popup.js"),
        ),
        (
            "options.html",
            include_str!("../tests/fixtures/chrome_behavior_extension/options.html"),
        ),
        (
            "options.js",
            include_str!("../tests/fixtures/chrome_behavior_extension/options.js"),
        ),
    ] {
        std::fs::write(fixture.join(name), contents).map_err(|error| error.to_string())?;
    }
    let _lock = crate::report_store::dynamic_lock()?;
    let unit = format!(
        "crx-health-{}-{}.scope",
        std::process::id(),
        directory.path().file_name().unwrap().to_string_lossy()
    );
    let mut run = command(directory.path());
    run.arg("--self-test")
        .arg("--workspace")
        .arg(directory.path())
        .arg("--unit")
        .arg(&unit);
    let result = execute(run, Duration::from_secs(65), Some(&unit))?;
    if result["trusted_fixture"] != true
        || result["network_interfaces"] != json!(["lo"])
        || result["network_probe"] != json!({"connected":false,"error":"ENETUNREACH"})
        || result["network_checks"]["udp_literal_ip"] != json!({"sent":false,"error":"ENETUNREACH"})
        || result["network_checks"]["external_dns"]["resolved"] != false
        || result["host_home_visible"] != false
        || result["system_write_blocked"] != true
        || result["temporary_crx_retained"] != false
        || !result["chrome_sandbox_status"]
            .as_str()
            .is_some_and(|status| {
                [
                    "PID namespaces\tYes",
                    "Network namespaces\tYes",
                    "Seccomp-BPF sandbox\tYes",
                    "You are adequately sandboxed.",
                ]
                .iter()
                .all(|part| status.contains(part))
            })
    {
        return Err("Trusted Chrome diagnostic failed containment checks".into());
    }
    Ok(result)
}

pub fn validate(probe: &Value, id: &str, sha256: &str) -> Result<(), String> {
    let sandbox = probe["chrome_sandbox_status"].as_str().unwrap_or("");
    if probe["schema_version"] != 1
        || probe["mode"] != "offline_real_chrome"
        || probe["source_extension_id"] != id
        || probe["extension_id_in_sandbox"] != id
        || probe["archive_sha256"] != sha256
        || probe["extension_id_matches_source"] != true
        || probe["extension_enabled"] != true
        || probe["signature_verified"] != true
        || probe["webstore_proof_verified"] != true
        || probe["temporary_crx_retained"] != false
        || probe["network_interfaces"] != json!(["lo"])
        || probe["network_probe"] != json!({"connected":false,"error":"ENETUNREACH"})
        || probe["host_home_visible"] != false
        || probe["system_write_blocked"] != true
        || probe["network_checks"]["udp_literal_ip"] != json!({"sent":false,"error":"ENETUNREACH"})
        || probe["network_checks"]["external_dns"]["resolved"] != false
        || probe["memory_cap_bytes"] != 2_147_483_648u64
        || ![
            "PID namespaces\tYes",
            "Network namespaces\tYes",
            "Seccomp-BPF sandbox\tYes",
            "You are adequately sandboxed.",
        ]
        .iter()
        .all(|marker| sandbox.contains(marker))
    {
        return Err("Dynamic evidence failed archive identity or containment checks".into());
    }
    let start = probe["analysis_started_at_ms"]
        .as_i64()
        .ok_or("Missing dynamic start time")?;
    let end = probe["analysis_completed_at_ms"]
        .as_i64()
        .ok_or("Missing dynamic completion time")?;
    if start <= 0 || end < start {
        return Err("Invalid dynamic timestamps".into());
    }
    let requests = probe["requests"]
        .as_array()
        .ok_or("Missing dynamic request evidence")?;
    if requests.len() > 200 {
        return Err("Dynamic requests exceed evidence limit".into());
    }
    let validation_requests = probe["security_validation"]["request_events"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if validation_requests.len() > 200 {
        return Err("Validation requests exceed evidence limit".into());
    }
    for request in requests.iter().chain(validation_requests) {
        let url = url::Url::parse(request["url"].as_str().ok_or("Missing request URL")?)
            .map_err(|_| "Invalid dynamic request URL")?;
        let local = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if matches!(url.scheme(), "http" | "https" | "ws" | "wss")
            && !local
            && !request["status"].is_null()
        {
            return Err("Offline Chrome reported an external network response".into());
        }
    }
    if probe["comparison_run"]["status"] == "completed" {
        if probe["comparison_run"]["probe"]["comparison_run"]["status"] == "completed" {
            return Err("Nested offline comparisons are not supported".into());
        }
        validate(&probe["comparison_run"]["probe"], id, sha256)?;
        if probe["comparison_run"]["probe"]["analysis_started_at_ms"]
            .as_i64()
            .unwrap_or(0)
            < end
        {
            return Err("Offline comparison preceded baseline completion".into());
        }
    }
    Ok(())
}

pub fn analyze_local(path: &Path, id: &str) -> Result<Value, String> {
    let available = status()?;
    if available["available"] != true {
        return Err(available["reason"]
            .as_str()
            .unwrap_or("Dynamic runtime unavailable")
            .into());
    }
    let archive = acquisition::local_archive(path)?;
    analyze_acquired(id, &archive)
}

pub(crate) fn analyze_acquired(
    id: &str,
    download: &acquisition::Download,
) -> Result<Value, String> {
    let _lock = crate::report_store::dynamic_lock()?;
    let result = worker::analyze_download(id, download)?;
    crate::analysis_job::stage("chrome_run", "Preparing and running offline Chrome")?;
    let directory = tempfile::Builder::new()
        .prefix("crx-dynamic-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    assets(directory.path())?;
    let archive_path = directory.path().join("archive.crx");
    let mut archive = download.archive.try_clone().map_err(|e| e.to_string())?;
    archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| e.to_string())?;
    let mut copy = std::fs::File::create(&archive_path).map_err(|e| e.to_string())?;
    std::io::copy(&mut archive, &mut copy).map_err(|e| e.to_string())?;
    drop(copy);
    let worker_path = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("crx-static-worker");
    let unit = format!(
        "crx-native-{}-{}.scope",
        std::process::id(),
        directory.path().file_name().unwrap().to_string_lossy()
    );
    let mut run = command(directory.path());
    run.arg("--crx")
        .arg(&archive_path)
        .arg("--id")
        .arg(id)
        .arg("--worker")
        .arg(worker_path)
        .arg("--workspace")
        .arg(directory.path())
        .arg("--unit")
        .arg(&unit);
    // One full verification (120 s), two 40 s Chrome runs, and bounded setup/
    // cleanup. The optional comparison reuses only the matching worker result.
    let probe = execute(run, Duration::from_secs(240), Some(&unit))?;
    crate::analysis_job::stage(
        "runtime_review",
        "Reviewing browser events and validating findings",
    )?;
    combine_result(result, probe)
}

fn combine_result(mut result: Value, probe: Value) -> Result<Value, String> {
    let id = result["analysis"]["extension_id"]
        .as_str()
        .ok_or("Missing static analysis identity")?;
    let hash = result["acquisition"]["sha256"]
        .as_str()
        .ok_or("Missing archive hash")?;
    validate(&probe, id, hash)?;
    result["dynamic_schema_version"] = json!(1);
    result["chrome_probe"] = probe;
    result["runtime_error_review"] = crate::runtime_attribution::review(&result);
    crate::assessment::finalize(&mut result);
    fit_static_lists(&mut result, 920_000)?;
    Ok(result)
}

// Only bounded display inventories may be shortened. Every source observation,
// caller diagnostic, and native proof remains intact. Apply the same gate after
// attribution adds its records; the output cap never changes.
fn fit_static_lists(result: &mut Value, limit: usize) -> Result<(), String> {
    while serde_json::to_vec(&result)
        .map_err(|e| e.to_string())?
        .len()
        > limit
    {
        let list = [
            ("files", "file_results_truncated"),
            ("urls", "url_results_truncated"),
            ("permissions", "permissions_truncated"),
            ("manifest_details", "manifest_details_truncated"),
            ("site_scopes", "site_scopes_truncated"),
            ("api_uses", "api_uses_truncated"),
            ("entry_points", "entry_points_truncated"),
            ("network_rules", "network_rules_truncated"),
            ("libraries", "libraries_truncated"),
            ("components", "components_truncated"),
        ]
        .into_iter()
        .filter(|(key, _)| {
            result["analysis"][key]
                .as_array()
                .is_some_and(|values| !values.is_empty())
        })
        .max_by_key(|(key, _)| {
            serde_json::to_vec(&result["analysis"][key]).map_or(0, |bytes| bytes.len())
        });
        let (key, flag) = list.ok_or_else(||{
            let bytes=|value:&Value|serde_json::to_vec(value).map_or(0,|v|v.len());
            format!("Combined dynamic report exceeds local report limit (source checks {} B; export audits {} B; packed diagnostics {} B; Chrome evidence {} B; error review {} B; assessment {} B; source restore error: {})",
                bytes(&result["analysis"]["code_observations"]),bytes(&result["analysis"]["reference_audits"]),bytes(&result["analysis"]["source_evidence_pool"]),bytes(&result["chrome_probe"]),bytes(&result["runtime_error_review"]),bytes(&result["security_assessment"]),result["analysis"]["source_evidence_error"].as_str().unwrap_or("none"))
        })?;
        let values = result["analysis"][key]
            .as_array_mut()
            .ok_or("Invalid static list")?;
        values.truncate(values.len() / 2);
        result["analysis"][flag] = json!(true);
        if result["security_assessment"]["guidance"].is_object() {
            result["security_assessment"]["guidance"]["scan_limited"] = json!(true);
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn size_fitting_cannot_discard_confirmed_findings() {
        let finding = json!({"rule_id":"demonstrated","evidence":"x".repeat(4096)});
        let mut result =
            json!({"analysis":{"security_findings":[finding],"files":[{"path":"y".repeat(4096)}]}});
        let original = result["analysis"]["security_findings"].clone();
        assert!(fit_static_lists(&mut result, 2000).is_err());
        assert_eq!(result["analysis"]["security_findings"], original);
    }

    #[test]
    #[ignore = "requires local captured-report fixtures, excluded from public sources"]
    fn complete_caller_diagnostics_fit_without_dropping_questions_or_native_proof() {
        let load = |name: &str| -> Value {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
        };
        let static_report = load("examples/urban-vpn-computed-callbacks-2026-12-23/report.json");
        let previous = load("examples/urban-vpn-component-owners-2026-12-23/report.json");
        let mut input = static_report["result"].clone();
        input.as_object_mut().unwrap().remove("dynamic_attempt");
        let count = input["analysis"]["code_observations"]
            .as_array()
            .unwrap()
            .len();
        let probe = previous["result"]["chrome_probe"].clone();
        let mut combined = combine_result(input, probe.clone()).unwrap();
        assert!(serde_json::to_vec(&combined).unwrap().len() <= 920_000);
        assert_eq!(combined["chrome_probe"], probe);
        assert_eq!(
            combined["analysis"]["code_observations"]
                .as_array()
                .unwrap()
                .len(),
            count
        );
        assert_eq!(combined["finding_validation"]["caller_trust_questions"], 13);
        crate::source_evidence::expand(&mut combined).unwrap();
        let controls = combined["analysis"]["code_observations"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["validation"]["caller_trust"]["routes"].get("input_control"))
            .collect::<Vec<_>>();
        assert_eq!(controls.len(), 13);
        assert!(controls.iter().all(|c| c["truncated"] == false));
        assert_eq!(
            controls
                .iter()
                .map(|c| c["api_inputs"].as_array().unwrap().len())
                .sum::<usize>(),
            72
        );
    }

    fn script(source: &str) -> Command {
        let mut command = Command::new("/usr/bin/python3");
        command
            .args(["-c", source])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        use std::os::unix::process::CommandExt;
        command.process_group(0);
        command
    }
    #[test]
    #[ignore = "requires CRX_REPORT_DEBUG_DIR with locally generated worker and Chrome JSON"]
    fn local_report_size_probe() {
        let directory = std::path::PathBuf::from(
            std::env::var_os("CRX_REPORT_DEBUG_DIR").expect("explicit diagnostic directory"),
        );
        let read = |name: &str| -> Value {
            let path = directory.join(name);
            assert!(std::fs::metadata(&path).unwrap().len() <= 1_048_576);
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        };
        let worker = read("worker-result.json");
        assert_eq!(worker["ok"], true);
        let archive = read("acquisition.json");
        let probe = read("chrome-result.json");
        let mut result = json!({"analysis":worker["report"],"acquisition":{"sha256":archive["sha256"],"bytes":archive["bytes"],"source_host":"local_archive"}});
        let source_count = result["analysis"]["security_findings"]
            .as_array()
            .unwrap()
            .len();
        let native = probe["security_validation"]["original_sites"].clone();
        crate::assessment::finalize(&mut result);
        let combined = combine_result(result, probe).unwrap();
        assert_eq!(
            combined["analysis"]["code_observations"]
                .as_array()
                .unwrap()
                .len(),
            source_count
        );
        assert_eq!(
            combined["chrome_probe"]["security_validation"]["original_sites"],
            native
        );
        let bytes = serde_json::to_vec(&combined).unwrap();
        assert!(bytes.len() <= 920_000);
        std::fs::write(directory.join("combined-report.json"), &bytes).unwrap();
        println!(
            "{}",
            json!({"bytes":bytes.len(),"score":combined["security_assessment"]["score"],"source_checks":source_count})
        );
    }

    #[test]
    fn driver_failure_reason_survives_following_browser_shutdown_messages() {
        let errors="Traceback\nRuntimeError: Offline runner failed (1): Offline Chrome driver failed: Chrome exited before CDP response (null)\n[9:9] zygote shutdown error\n\n";
        assert!(runner_failure_detail(errors).contains("Chrome exited before CDP response"));
        assert!(!runner_failure_detail(errors).contains("zygote"));
        assert_eq!(
            runner_failure_detail("\n\n"),
            "Runner terminated without evidence"
        );
        assert_eq!(runner_failure_detail(&"x".repeat(900)).len(), 500);
    }
    #[test]
    fn runner_output_flood_is_rejected() {
        assert!(
            execute(script("print('x'*600000)"), Duration::from_secs(2), None)
                .unwrap_err()
                .contains("output limit")
        );
    }

    #[test]
    fn stalled_runner_is_terminated() {
        let start = Instant::now();
        assert!(execute(
            script("import time; time.sleep(60)"),
            Duration::from_millis(100),
            None
        )
        .unwrap_err()
        .contains("time limit"));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
