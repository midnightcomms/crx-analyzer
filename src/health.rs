//! Local diagnostics only. This module never calls CRX acquisition or a remote
//! package/reputation/update endpoint.
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn record(
    id: &str,
    status: &str,
    message: impl Into<String>,
    started: Instant,
    detail: Value,
) -> Value {
    json!({"id":id,"status":status,"message":message.into(),"duration_ms":started.elapsed().as_millis(),"detail":detail})
}
fn available(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        fs::metadata(path).is_ok_and(|meta| {
            meta.is_file()
                && meta.permissions().mode() & 0o111 != 0
                && meta.permissions().mode() & 0o002 == 0
                && (meta.uid() == 0 || meta.uid() == unsafe { libc::geteuid() })
        })
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}
fn command(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd
}
fn static_check(worker: &Path) -> Result<Value, String> {
    if !available(worker) {
        return Err("Static worker is missing or cannot be executed safely".into());
    }
    let mut cmd = command(worker);
    cmd.arg("--self-test-no-network");
    let result = crate::dynamic::execute(cmd, Duration::from_secs(6), None)?;
    if result["worker_version"] != env!("CARGO_PKG_VERSION") {
        return Err("Host and worker versions differ. Reinstall both components.".into());
    }
    for key in [
        "tcp_blocked",
        "udp_blocked",
        "local_socket_blocked",
        "file_read_blocked",
        "file_create_blocked",
        "child_process_blocked",
    ] {
        if result[key] != true {
            return Err(format!("Static worker isolation check failed: {key}"));
        }
    }
    Ok(result)
}
fn storage_check() -> Result<Value, String> {
    let path = crate::report_store::db_path()?;
    let parent = path.parent().ok_or("Invalid report directory")?;
    if !parent.exists() {
        return Err("Report directory has not been installed yet".into());
    }
    let probe = tempfile::Builder::new()
        .prefix(".health-write-")
        .tempfile_in(parent)
        .map_err(|e| format!("Report directory is not writable: {e}"))?;
    probe.close().map_err(|e| e.to_string())?;
    if !path.exists() {
        return Ok(
            json!({"initialized":false,"path":path,"message":"Report database will be created when the first report is saved."}),
        );
    }
    let connection = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| e.to_string())?;
    connection
        .busy_timeout(Duration::from_millis(200))
        .map_err(|e| e.to_string())?;
    let tables: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name IN ('reports','report_search')",
            [],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    if tables != 2 {
        return Err("Report database schema is incomplete".into());
    }
    Ok(json!({"initialized":true,"path":path,"schema_readable":true}))
}
fn temporary_database() -> Result<Value, String> {
    let temporary = tempfile::Builder::new()
        .prefix("crx-health-storage-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let path = temporary.path().join("diagnostic.sqlite3");
    let store = crate::report_store::ReportStore::open_at(&path)?;
    store.list("", "", 1, 0)?;
    drop(store);
    let connection = rusqlite::Connection::open(&path).map_err(|e| e.to_string())?;
    connection.execute_batch("CREATE TABLE health_probe(value TEXT); BEGIN; INSERT INTO health_probe VALUES ('trusted local fixture'); ROLLBACK;").map_err(|e|e.to_string())?;
    let count: i64 = connection
        .query_row("SELECT count(*) FROM health_probe", [], |row| row.get(0))
        .map_err(|e| e.to_string())?;
    if count != 0 {
        return Err("Diagnostic SQLite rollback failed".into());
    }
    drop(connection);
    temporary.close().map_err(|e| e.to_string())?;
    Ok(
        json!({"schema_created":true,"transaction_rolled_back":true,"temporary_database_removed":true}),
    )
}
fn state(checks: &[Value], id: &str) -> bool {
    checks
        .iter()
        .any(|check| check["id"] == id && check["status"] == "pass")
}

pub fn check(mode: &str, native_session: bool) -> Result<Value, String> {
    if !matches!(mode, "quick" | "deep") {
        return Err("Health mode must be quick or deep".into());
    }
    let started = Instant::now();
    let mut checks = Vec::new();
    let platform = cfg!(all(target_os = "linux", target_arch = "x86_64"));
    checks.push(record(
        "platform",
        if platform { "pass" } else { "unsupported" },
        if platform {
            "Linux x86-64"
        } else {
            "Native analysis is not supported on this platform"
        },
        started,
        json!({"os":std::env::consts::OS,"architecture":std::env::consts::ARCH}),
    ));
    #[cfg(target_os = "linux")]
    let lock_result = if crate::linux_setup::paths()?.app.exists() {
        crate::linux_setup::operation_lock(false).map(Some)
    } else {
        Ok(None)
    };
    #[cfg(target_os = "linux")]
    let _lock = match lock_result {
        Ok(lock) => lock,
        Err(error) => {
            checks.push(record(
                "installation_lock",
                "fail",
                error,
                Instant::now(),
                json!(null),
            ));
            return Ok(
                json!({"schema_version":1,"mode":mode,"checked_at_ms":crate::report_store::now_ms(),"duration_ms":started.elapsed().as_millis(),
                "host_version":env!("CARGO_PKG_VERSION"),"protocol_version":2,"overall":"blocked","summary":"Setup paths or an active setup operation need attention",
                "features":{"report_library":"blocked","static_analysis":"blocked","offline_chrome":"blocked","source_viewer":"blocked","image_metadata":"not_checked"},
                "checks":checks,"network_access":"No network request was made."}),
            );
        }
    };
    let next = Instant::now();
    #[cfg(target_os = "linux")]
    let installed = if crate::packaged_mode() { crate::linux_setup::inspect_package_install() } else { crate::linux_setup::inspect() };
    #[cfg(not(target_os = "linux"))]
    let installed: Result<Value, String> = Err("Installer diagnostics require Linux".into());
    checks.push(match installed {
        Ok(info) => record(
            "installation",
            "pass",
            "Installed release and native registration verified",
            next,
            info,
        ),
        Err(error) => record("installation", "fail", error, next, json!(null)),
    });
    checks.push(record(
        "browser_connection",
        if native_session { "pass" } else { "not_run" },
        if native_session {
            "Native session from the authorized extension origin"
        } else {
            "Open System health in the extension to verify its connection"
        },
        Instant::now(),
        json!({"origin":crate::expected_origin(),"protocol_version":2}),
    ));
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let next = Instant::now();
    let worker = executable.with_file_name(if cfg!(windows) {
        "crx-static-worker.exe"
    } else {
        "crx-static-worker"
    });
    let worker_result = if platform {
        static_check(&worker)
    } else {
        Err("Static containment has not been implemented for this platform".into())
    };
    checks.push(match worker_result {
        Ok(info) => record(
            "static_isolation",
            "pass",
            "Worker version and file, socket and process restrictions passed",
            next,
            info,
        ),
        Err(error) => record(
            "static_isolation",
            if platform { "fail" } else { "unsupported" },
            error,
            next,
            json!(null),
        ),
    });
    let next = Instant::now();
    checks.push(match storage_check() {
        Ok(info) => record(
            "report_storage",
            "pass",
            "Report storage is available; saved reports were not changed",
            next,
            info,
        ),
        Err(error) => record("report_storage", "fail", error, next, json!(null)),
    });
    let next = Instant::now();
    let dependencies = [
        "/opt/google/chrome/chrome",
        "/usr/bin/python3",
        "/usr/bin/node",
        "/usr/bin/bwrap",
        "/usr/bin/systemd-run",
        "/usr/bin/systemctl",
        "/usr/bin/timeout",
    ];
    let missing = dependencies
        .iter()
        .filter(|path| !available(Path::new(path)))
        .copied()
        .collect::<Vec<_>>();
    checks.push(record(
        "chrome_dependencies",
        if platform && missing.is_empty() {
            "pass"
        } else if platform {
            "fail"
        } else {
            "unsupported"
        },
        if missing.is_empty() {
            "Chrome launcher dependencies found; runtime checks follow".into()
        } else {
            format!("Missing runtime dependencies: {}", missing.join(", "))
        },
        next,
        json!({"missing":missing}),
    ));
    let next = Instant::now();
    let runtime = if platform && state(&checks, "chrome_dependencies") {
        crate::dynamic::status()
    } else {
        Ok(
            json!({"available":false,"reason":"Required Chrome runtime dependencies are unavailable"}),
        )
    };
    checks.push(match runtime {
        Ok(info) if info["available"] == true => record(
            "chrome_isolation",
            "pass",
            "Namespace and user memory controller preflight passed",
            next,
            info,
        ),
        Ok(info) => record(
            "chrome_isolation",
            if platform { "fail" } else { "unsupported" },
            info["reason"].as_str().unwrap_or("Runtime unavailable"),
            next,
            info.clone(),
        ),
        Err(error) => record("chrome_isolation", "fail", error, next, json!(null)),
    });
    let next = Instant::now();
    let metadata=if platform {crate::image_metadata::self_test()}else{json!({"passed":false,"execution_tested":false,"error":"Image metadata isolation is not supported on this platform"})};
    let image=metadata["passed"]==true;
    let message=if image {"PNG and JPEG metadata extraction passed".to_owned()}else{metadata["error"].as_str().unwrap_or("Image metadata check failed").to_owned()};
    checks.push(record("image_metadata",if image{"pass"}else if platform{"fail"}else{"unsupported"},message,next,metadata));
    if mode == "deep" {
        let next = Instant::now();
        checks.push(match temporary_database() {
            Ok(info) => record(
                "database_transaction",
                "pass",
                "Temporary report schema and SQLite transaction passed",
                next,
                info,
            ),
            Err(error) => record("database_transaction", "fail", error, next, json!(null)),
        });
        let next = Instant::now();
        if state(&checks, "chrome_isolation") {
            checks.push(match crate::dynamic::self_test() {
                Ok(info) => record(
                    "chrome_fixture",
                    "pass",
                    "Trusted Chrome fixture passed; external requests stayed blocked",
                    next,
                    info,
                ),
                Err(error) => record("chrome_fixture", "fail", error, next, json!(null)),
            });
        } else {
            checks.push(record(
                "chrome_fixture",
                "not_run",
                "Fix the Chrome runtime checks before running the fixture",
                next,
                json!(null),
            ));
        }
    }
    let storage = state(&checks, "report_storage")
        && (mode != "deep" || state(&checks, "database_transaction"));
    let static_ready = platform && storage && state(&checks, "static_isolation");
    let chrome = static_ready
        && state(&checks, "chrome_isolation")
        && (mode != "deep" || state(&checks, "chrome_fixture"));
    let installed = state(&checks, "installation");
    let overall = if !static_ready {
        "blocked"
    } else if !installed || !native_session {
        "setup_incomplete"
    } else if !chrome || !image {
        "degraded"
    } else {
        "ready"
    };
    let summary = match overall {
        "ready" => "Ready for local analysis",
        "degraded" if !image && chrome => "Image metadata needs attention",
        "degraded" if !image => "Offline Chrome and image metadata need attention",
        "degraded" => "Static analysis is ready; offline Chrome needs attention",
        "setup_incomplete" if !installed => "Complete the native host installation",
        "setup_incomplete" => "Host ready; waiting for Chrome",
        _ => "Analysis setup needs attention",
    };
    Ok(
        json!({"schema_version":1,"mode":mode,"checked_at_ms":crate::report_store::now_ms(),"duration_ms":started.elapsed().as_millis(),"host_version":env!("CARGO_PKG_VERSION"),"protocol_version":2,"overall":overall,"summary":summary,"features":{"report_library":if storage{"ready"}else{"blocked"},"static_analysis":if static_ready{"ready"}else{"blocked"},"offline_chrome":if chrome{"ready"}else if platform{"blocked"}else{"unsupported"},"source_viewer":if static_ready{"ready"}else{"blocked"},"image_metadata":if image{"ready"}else if platform{"blocked"}else{"unsupported"}},"checks":checks,"network_access":"No CRX acquisition, package lookup or update request was made."}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_arbitrary_diagnostic_modes() {
        assert!(check("https://example.test", false).is_err());
    }
    #[test]
    fn only_a_pass_enables_a_feature() {
        let checks = vec![json!({"id":"fixture","status":"warning"})];
        assert!(!state(&checks, "fixture"));
        assert!(!state(&checks, "absent"));
    }
}
