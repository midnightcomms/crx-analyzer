use crate::acquisition;
use crx_local_host::worker_sandbox::{WorkerLimits, FULL_ANALYSIS_LIMITS, SOURCE_OPERATION_LIMITS};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_OUTPUT: u64 = 950_000;
static SOURCE_CACHE: OnceLock<Mutex<Option<SourceCache>>> = OnceLock::new();
static SOURCE_OPERATION_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

struct SourceCache {
    id: String,
    sha256: String,
    archive: File,
}

fn source_archive(
    id: &str,
    expected_sha256: &str,
    browser_version: &str,
    offline_required: bool,
) -> Result<File, String> {
    let cache = SOURCE_CACHE.get_or_init(|| Mutex::new(None));
    let mut cached = cache.lock().map_err(|_| "Source cache is unavailable")?;
    if let Some(entry) = cached.as_ref() {
        if entry.id == id && entry.sha256 == expected_sha256 {
            let mut archive = entry.archive.try_clone().map_err(|e| e.to_string())?;
            archive
                .seek(SeekFrom::Start(0))
                .map_err(|e| e.to_string())?;
            return Ok(archive);
        }
    }
    *cached = None;
    let saved = crate::archive_store::open(expected_sha256)?;
    let original = if let Some(file) = saved {
        file
    } else {
        if offline_required {
            return Err("Saved CRX archive is missing. No download was attempted.".into());
        }
        let download = acquisition::download(id, browser_version)?;
        if download.sha256 != expected_sha256 {
            return Err(
                "Web Store archive changed since this report; original source is unavailable"
                    .into(),
            );
        }
        download.archive
    };
    let mut archive = original.try_clone().map_err(|e| e.to_string())?;
    archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| e.to_string())?;
    *cached = Some(SourceCache {
        id: id.into(),
        sha256: expected_sha256.into(),
        archive: original,
    });
    Ok(archive)
}

fn supervise(
    mut child: Child,
    mut archive: File,
    timeout: Duration,
    limits: WorkerLimits,
) -> Result<Vec<u8>, String> {
    let stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Worker stdout unavailable".into());
        }
    };
    let output_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_OUTPUT + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let mut worker_stdin = match child.stdin.take() {
        Some(stdin) => stdin,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = output_reader.join();
            return Err("Worker stdin unavailable".into());
        }
    };
    let transfer = std::thread::spawn(move || {
        let result = io::copy(&mut archive, &mut worker_stdin);
        drop(worker_stdin);
        result
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Err(error) = crate::analysis_job::check() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = transfer.join();
            let _ = output_reader.join();
            return Err(error);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = transfer.join();
                let _ = output_reader.join();
                return Err(format!("Cannot monitor static worker: {error}"));
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = transfer.join();
            let _ = output_reader.join();
            return Err("Static worker timed out".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let transfer = transfer
        .join()
        .map_err(|_| "Worker input transfer failed")?;
    let output = output_reader
        .join()
        .map_err(|_| "Worker output reader failed")?
        .map_err(|e| e.to_string())?;
    if !status.success() {
        if status.code() == Some(3) {
            return Err("Static worker containment is unavailable".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if status.signal() == Some(libc::SIGXCPU) {
                return Err(format!(
                    "Static worker exceeded its {}-second CPU limit",
                    limits.cpu_seconds
                ));
            }
            if status.signal() == Some(libc::SIGKILL) {
                return Err("Static worker was killed (SIGKILL); a resource limit or system termination may be responsible".into());
            }
        }
        return Err(format!("Static worker failed with status {status}"));
    }
    transfer.map_err(|error| format!("Cannot send CRX to worker: {error}"))?;
    if output.len() as u64 > MAX_OUTPUT {
        return Err("Static report exceeds output limit".into());
    }
    Ok(output)
}

pub fn analyze(id: &str, browser_version: &str) -> Result<Value, String> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("Static worker containment is not implemented on this platform".into());
    }
    let download = acquisition::download(id, browser_version)?;
    analyze_download(id, &download)
}

pub fn analyze_download(id: &str, download: &acquisition::Download) -> Result<Value, String> {
    analyze_download_mode(id, download, false)
}
pub fn analyze_bounded_download(
    id: &str,
    download: &acquisition::Download,
) -> Result<Value, String> {
    analyze_download_mode(id, download, true)
}
fn analyze_download_mode(
    id: &str,
    download: &acquisition::Download,
    bounded: bool,
) -> Result<Value, String> {
    crate::analysis_job::stage(
        "source_scan",
        "Verifying signatures and scanning source code",
    )?;
    let mut archive = download.archive.try_clone().map_err(|e| e.to_string())?;
    archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| e.to_string())?;
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let worker_name = if cfg!(windows) {
        "crx-static-worker.exe"
    } else {
        "crx-static-worker"
    };
    let worker = executable.with_file_name(worker_name);
    if !worker.is_file() {
        return Err("Static worker is not installed".into());
    }
    let mut command = Command::new(worker);
    if bounded {
        command.arg("--bounded-static");
    }
    let child = command
        .arg(id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot start static worker: {e}"))?;
    let limits = if bounded {
        SOURCE_OPERATION_LIMITS
    } else {
        FULL_ANALYSIS_LIMITS
    };
    let output = supervise(
        child,
        archive,
        Duration::from_secs(limits.wall_seconds),
        limits,
    )?;
    let message: Value =
        serde_json::from_slice(&output).map_err(|_| "Static worker returned invalid JSON")?;
    if !message["ok"].as_bool().unwrap_or(false) {
        return Err(message["error"]
            .as_str()
            .unwrap_or("Static analysis failed")
            .into());
    }
    let report = &message["report"];
    if report["extension_id"] != id || report["sha256"] != download.sha256 {
        return Err("Worker result does not match acquired CRX".into());
    }
    let mut result = json!({ "acquisition": download.metadata(), "analysis": report });
    if bounded {
        result["analysis_profile"] = json!("bounded_static");
    }
    crate::assessment::finalize(&mut result);
    Ok(result)
}

pub enum SourceMode {
    Text,
    Binary { image: bool },
    Hash,
}

pub fn source(
    id: &str,
    expected_sha256: &str,
    browser_version: &str,
    path: Option<&str>,
    offset: u64,
    mode: SourceMode,
    offline_required: bool,
) -> Result<Value, String> {
    let _serial = SOURCE_OPERATION_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| "Source viewer lock is unavailable")?;
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("Static worker containment is not implemented on this platform".into());
    }
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Report has no valid archive hash".into());
    }
    let archive = source_archive(id, expected_sha256, browser_version, offline_required)?;
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let worker = executable.with_file_name("crx-static-worker");
    if !worker.is_file() {
        return Err("Static worker is not installed".into());
    }
    let mut command = Command::new(worker);
    command.arg("--source").arg(id);
    if let Some(path) = path {
        if path.len() > 256 {
            return Err("Invalid source path".into());
        }
        let (operation, image) = match mode {
            SourceMode::Hash => ("hash", false),
            SourceMode::Binary { image } => ("binary", image),
            SourceMode::Text => ("chunk", false),
        };
        command
            .arg(operation)
            .arg(json!({"path":path,"offset":offset,"image":image}).to_string());
    } else {
        command.arg("list").arg(offset.to_string());
    }
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot start static worker: {e}"))?;
    let limits = SOURCE_OPERATION_LIMITS;
    let output = supervise(
        child,
        archive,
        Duration::from_secs(limits.wall_seconds),
        limits,
    )?;
    let message: Value =
        serde_json::from_slice(&output).map_err(|_| "Static worker returned invalid JSON")?;
    if !message["ok"].as_bool().unwrap_or(false) {
        return Err(message["error"]
            .as_str()
            .unwrap_or("Source retrieval failed")
            .into());
    }
    Ok(message["source"].clone())
}

fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err("Invalid binary worker output".into());
    }
    input
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = (pair[0] as char)
                .to_digit(16)
                .ok_or("Invalid binary worker output")?;
            let low = (pair[1] as char)
                .to_digit(16)
                .ok_or("Invalid binary worker output")?;
            Ok(((high << 4) | low) as u8)
        })
        .collect()
}

pub fn image_metadata(
    id: &str,
    expected_sha256: &str,
    browser_version: &str,
    path: &str,
    offline_required: bool,
) -> Result<Value, String> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("Image metadata isolation is not implemented on this platform".into());
    }
    let mut bytes = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = source(
            id,
            expected_sha256,
            browser_version,
            Some(path),
            offset,
            SourceMode::Binary { image: true },
            offline_required,
        )?;
        let total = page["bytes"].as_u64().ok_or("Invalid image size")?;
        if total > crx_local_host::source_view::MAX_IMAGE_PREVIEW {
            return Err("Image is too large for metadata inspection".into());
        }
        let chunk = decode_hex(page["hex"].as_str().ok_or("Invalid image bytes")?)?;
        if page["offset"].as_u64() != Some(offset) || chunk.is_empty() && total > offset {
            return Err("Invalid image chunk sequence".into());
        }
        bytes.extend_from_slice(&chunk);
        offset += chunk.len() as u64;
        if offset > total {
            return Err("Image bytes exceed declared size".into());
        }
        if page["next_offset"].is_null() {
            if offset != total {
                return Err("Image bytes are incomplete".into());
            }
            break;
        }
        if page["next_offset"].as_u64() != Some(offset) {
            return Err("Invalid image chunk offset".into());
        }
    }
    crate::image_metadata::extract(bytes)
}

pub fn verify_archive(path: &std::path::Path) -> Result<Value, String> {
    let archive = crate::library_fs::file(path, false, false)?;
    let child = Command::new(
        std::env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name("crx-static-worker"),
    )
    .arg("--verify-crx")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .map_err(|e| e.to_string())?;
    let output = supervise(
        child,
        archive,
        Duration::from_secs(SOURCE_OPERATION_LIMITS.wall_seconds),
        SOURCE_OPERATION_LIMITS,
    )?;
    let reply: Value = serde_json::from_slice(&output).map_err(|e| e.to_string())?;
    if reply["ok"] != true {
        return Err(reply["error"]
            .as_str()
            .unwrap_or("Saved archive verification failed")
            .into());
    }
    Ok(reply["source"].clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[cfg(target_os = "linux")]
    #[test]
    fn cpu_failure_reports_the_selected_worker_budget() {
        for limits in [FULL_ANALYSIS_LIMITS, SOURCE_OPERATION_LIMITS] {
            let archive = tempfile::tempfile().unwrap();
            let child = Command::new("sh")
                .args(["-c", "kill -XCPU $$"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let error = supervise(child, archive, Duration::from_secs(2), limits).unwrap_err();
            assert_eq!(
                error,
                format!(
                    "Static worker exceeded its {}-second CPU limit",
                    limits.cpu_seconds
                )
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stalled_input_transfer_is_stopped_by_deadline() {
        let mut archive = tempfile::tempfile().unwrap();
        archive.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
        archive.seek(SeekFrom::Start(0)).unwrap();
        let child = Command::new("sleep")
            .arg("5")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let error = supervise(
            child,
            archive,
            Duration::from_millis(100),
            SOURCE_OPERATION_LIMITS,
        )
        .unwrap_err();
        assert!(error.contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
