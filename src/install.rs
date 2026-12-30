#[cfg(any(not(target_os = "linux"), test))]
use serde_json::json;
#[cfg(not(target_os = "linux"))]
use std::env;
#[cfg(any(not(target_os = "linux"), test))]
use std::fs;
#[cfg(any(not(target_os = "linux"), test))]
use std::path::Path;
#[cfg(not(target_os = "linux"))]
use std::path::PathBuf;
#[cfg(target_os = "windows")]
use std::process::Command;

#[cfg(any(not(target_os = "linux"), test))]
const HOST_NAME: &str = "org.crx_local_analyzer.host";

#[cfg(not(target_os = "linux"))]
fn user_home() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is unset".into())
}

#[cfg(target_os = "macos")]
fn install_paths() -> Result<(PathBuf, PathBuf), String> {
    let base = user_home()?.join("Library/Application Support");
    Ok((
        base.join("CRX Local Analyzer/crx-local-host"),
        base.join("Google/Chrome/NativeMessagingHosts")
            .join(format!("{HOST_NAME}.json")),
    ))
}

#[cfg(target_os = "windows")]
fn install_paths() -> Result<(PathBuf, PathBuf), String> {
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or("LOCALAPPDATA is unset".to_string())?
        .join("CRX Local Analyzer");
    Ok((
        base.join("crx-local-host.exe"),
        base.join(format!("{HOST_NAME}.json")),
    ))
}

#[cfg(any(not(target_os = "linux"), test))]
fn write_manifest(path: &Path, host_path: &Path, extension_id: &str) -> Result<(), String> {
    let data = json!({
        "name": HOST_NAME,
        "description": "Local CRX acquisition and analysis host",
        "path": host_path,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")]
    });
    fs::create_dir_all(path.parent().ok_or("Invalid manifest path")?).map_err(|e| e.to_string())?;
    fs::write(
        path,
        serde_json::to_vec_pretty(&data).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

#[cfg(target_os = "windows")]
fn register_manifest(path: &Path) -> Result<(), String> {
    let key = format!(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}");
    let status = Command::new("reg.exe")
        .args(["add", &key, "/ve", "/t", "REG_SZ", "/d"])
        .arg(path)
        .arg("/f")
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err("Windows registry registration failed".into());
    }
    Ok(())
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn register_manifest(_: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(any(not(target_os = "linux"), test))]
fn install_files(
    source: &Path,
    worker_source: &Path,
    host_path: &Path,
    manifest_path: &Path,
    extension_id: &str,
) -> Result<(), String> {
    if !worker_source.is_file() {
        return Err("Build crx-static-worker before installation".into());
    }
    fs::create_dir_all(host_path.parent().ok_or("Invalid host path")?)
        .map_err(|e| e.to_string())?;
    let worker_target =
        host_path.with_file_name(worker_source.file_name().ok_or("Invalid worker path")?);
    if worker_source != worker_target {
        fs::copy(worker_source, worker_target).map_err(|e| e.to_string())?;
    }
    if source != host_path {
        fs::copy(source, host_path).map_err(|e| e.to_string())?;
    }
    fs::write(
        host_path.with_file_name("authorized-extension-id.txt"),
        extension_id,
    )
    .map_err(|e| e.to_string())?;
    write_manifest(manifest_path, host_path, extension_id)?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn install(extension_id: &str) -> Result<(), String> {
    let result = crate::linux_setup::install(extension_id)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn install(extension_id: &str) -> Result<(), String> {
    if !crate::valid_extension_id(extension_id) {
        return Err("Invalid extension ID".into());
    }
    let source = env::current_exe().map_err(|e| e.to_string())?;
    let (host_path, manifest_path) = install_paths()?;
    let worker_name = if cfg!(windows) {
        "crx-static-worker.exe"
    } else {
        "crx-static-worker"
    };
    let worker_source = source.with_file_name(worker_name);
    install_files(
        &source,
        &worker_source,
        &host_path,
        &manifest_path,
        extension_id,
    )?;
    register_manifest(&manifest_path)?;
    println!("Installed host: {}", host_path.display());
    println!("Chrome manifest: {}", manifest_path.display());
    println!("Allowed extension ID: {extension_id}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifest_has_exact_origin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host.json");
        write_manifest(
            &path,
            Path::new("/tmp/host"),
            "lfjkjihnfdfmkjpedohcfncaplbkckch",
        )
        .unwrap();
        let data: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(
            data["allowed_origins"][0],
            "chrome-extension://lfjkjihnfdfmkjpedohcfncaplbkckch/"
        );
    }

    #[test]
    fn installer_copies_host_and_origin_config() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source-host");
        let worker_source = dir.path().join("crx-static-worker");
        let host = dir.path().join("app/host");
        let manifest = dir.path().join("chrome/host.json");
        fs::write(&source, b"host binary").unwrap();
        fs::write(&worker_source, b"worker binary").unwrap();
        install_files(
            &source,
            &worker_source,
            &host,
            &manifest,
            crate::DEV_EXTENSION_ID.trim(),
        )
        .unwrap();
        assert_eq!(fs::read(&host).unwrap(), b"host binary");
        assert_eq!(
            fs::read(host.with_file_name("crx-static-worker")).unwrap(),
            b"worker binary"
        );
        assert_eq!(
            fs::read_to_string(host.with_file_name("authorized-extension-id.txt")).unwrap(),
            crate::DEV_EXTENSION_ID.trim()
        );
        let data: serde_json::Value = serde_json::from_slice(&fs::read(manifest).unwrap()).unwrap();
        assert_eq!(
            data["allowed_origins"][0],
            format!("chrome-extension://{}/", crate::DEV_EXTENSION_ID.trim())
        );
    }
}
