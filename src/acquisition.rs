use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_CRX_BYTES: u64 = 100 * 1024 * 1024;
const MAX_HEADER_BYTES: u64 = 8 * 1024 * 1024;

pub struct Download {
    pub archive: File,
    pub source_host: String,
    pub bytes: u64,
    pub sha256: String,
    pub crx_version: u32,
    pub download_hosts: Vec<String>,
}

impl Download {
    pub fn metadata(&self) -> Value {
        json!({
            "source_host": self.source_host,
            "crx_version": self.crx_version,
            "bytes": self.bytes,
            "sha256": self.sha256,
            "signature_verified": false,
            "archive_parsed": false,
            "download_hosts": self.download_hosts
        })
    }
}

fn valid_browser_version(version: &str) -> bool {
    version.len() <= 32
        && !version.is_empty()
        && version.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        && version.bytes().any(|c| c.is_ascii_digit())
}

fn allowed_download_host(host: &str) -> bool {
    matches!(
        host,
        "clients2.google.com" | "clients2.googleusercontent.com"
    )
}

fn allowed_download_url(url: &url::Url) -> bool {
    url.scheme() == "https"
        && url.host_str().is_some_and(allowed_download_host)
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
}

pub fn probe(id: &str, browser_version: &str) -> Result<Value, String> {
    Ok(download(id, browser_version)?.metadata())
}

/// CLI-only local intake. No client, URL construction or network request is
/// reachable here. Signature and ZIP handling still run in the locked worker.
pub fn local_archive(path: &std::path::Path) -> Result<Download, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut source = options.open(path).map_err(|e| e.to_string())?;
    if !source.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("Local CRX must be a regular file".into());
    }
    let mut archive = tempfile::tempfile().map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut bytes = 0u64;
    let mut chunk = [0u8; 65536];
    loop {
        let count = source.read(&mut chunk).map_err(|e| e.to_string())?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        if bytes > MAX_CRX_BYTES {
            return Err("Local CRX exceeds size limit".into());
        }
        hasher.update(&chunk[..count]);
        archive
            .write_all(&chunk[..count])
            .map_err(|e| e.to_string())?;
    }
    archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| e.to_string())?;
    let mut header = [0u8; 12];
    archive
        .read_exact(&mut header)
        .map_err(|_| "Local CRX header is truncated")?;
    if &header[..4] != b"Cr24" || u32::from_le_bytes(header[4..8].try_into().unwrap()) != 3 {
        return Err("Expected a local CRX3 archive".into());
    }
    archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| e.to_string())?;
    Ok(Download {
        archive,
        source_host: "local_archive".into(),
        bytes,
        sha256: format!("{:x}", hasher.finalize()),
        crx_version: 3,
        download_hosts: vec![],
    })
}

pub fn download(id: &str, browser_version: &str) -> Result<Download, String> {
    crate::analysis_job::check()?;
    if crate::analysis_job::context().is_none() {
        return download_direct(id, browser_version);
    }
    let child = std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
        .args(["--download-archive", id, browser_version])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    supervise_download(child)
}
fn supervise_download(mut child: std::process::Child) -> Result<Download, String> {
    let mut stdout = child.stdout.take().ok_or("Download output unavailable")?;
    let reader = std::thread::spawn(move || -> Result<Download, String> {
        let mut size = [0u8; 4];
        stdout.read_exact(&mut size).map_err(|e| e.to_string())?;
        let size = u32::from_le_bytes(size) as usize;
        if size > 8192 {
            return Err("Download metadata exceeds limit".into());
        }
        let mut metadata = vec![0u8; size];
        stdout
            .read_exact(&mut metadata)
            .map_err(|e| e.to_string())?;
        let meta: Value = serde_json::from_slice(&metadata).map_err(|e| e.to_string())?;
        let mut archive = tempfile::tempfile().map_err(|e| e.to_string())?;
        let mut hash = Sha256::new();
        let mut bytes = 0u64;
        let mut chunk = [0u8; 65536];
        loop {
            let n = stdout.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            bytes += n as u64;
            if bytes > MAX_CRX_BYTES {
                return Err("CRX exceeds size limit".into());
            }
            hash.update(&chunk[..n]);
            archive.write_all(&chunk[..n]).map_err(|e| e.to_string())?;
        }
        let sha256 = format!("{:x}", hash.finalize());
        let host = meta["source_host"]
            .as_str()
            .filter(|h| allowed_download_host(h))
            .ok_or("Invalid archive source")?;
        if meta["bytes"] != bytes || meta["sha256"] != sha256 || meta["crx_version"] != 3 {
            return Err("Download metadata does not match its bytes".into());
        }
        archive
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        let hosts = meta["download_hosts"]
            .as_array()
            .ok_or("Missing archive download route")?;
        if hosts.is_empty()
            || hosts.len() > 3
            || hosts.first().and_then(Value::as_str) != Some("clients2.google.com")
            || hosts.last().and_then(Value::as_str) != Some(host)
            || !hosts
                .iter()
                .all(|h| h.as_str().is_some_and(allowed_download_host))
        {
            return Err("Invalid archive download route".into());
        }
        Ok(Download {
            archive,
            sha256,
            bytes,
            source_host: host.into(),
            crx_version: 3,
            download_hosts: hosts.iter().map(|h| h.as_str().unwrap().into()).collect(),
        })
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(50);
    let mut aborted = None;
    let status = loop {
        if let Err(e) = crate::analysis_job::check() {
            aborted = Some(e);
            let _ = child.kill();
            break child.wait().map_err(|e| e.to_string())?;
        }
        if std::time::Instant::now() >= deadline {
            aborted = Some("Archive download timed out".into());
            let _ = child.kill();
            break child.wait().map_err(|e| e.to_string())?;
        }
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let value = reader.join().map_err(|_| "Archive transfer failed")?;
    if let Some(e) = aborted {
        return Err(e);
    }
    if !status.success() {
        return Err("Archive download failed; no analysis was run".into());
    }
    value
}
pub fn write_download(id: &str, browser_version: &str) -> Result<(), String> {
    let download = download_direct(id, browser_version)?;
    write_download_to(download, &mut std::io::stdout().lock())
}
fn write_download_to(mut download: Download, out: &mut impl Write) -> Result<(), String> {
    let metadata = serde_json::to_vec(&download.metadata()).map_err(|e| e.to_string())?;
    // Header inspection advances the file cursor. The transport always sends
    // the entire original archive, including its CRX3 signature and ZIP header.
    download
        .archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| e.to_string())?;
    out.write_all(&(metadata.len() as u32).to_le_bytes())
        .map_err(|e| e.to_string())?;
    out.write_all(&metadata).map_err(|e| e.to_string())?;
    let copied = std::io::copy(&mut download.archive, out).map_err(|e| e.to_string())?;
    if copied != download.bytes {
        return Err("Archive transfer was incomplete".into());
    }
    out.flush().map_err(|e| e.to_string())
}
fn download_direct(id: &str, browser_version: &str) -> Result<Download, String> {
    if !valid_browser_version(browser_version) {
        return Err("Invalid browser version".into());
    }
    if !crate::valid_extension_id(id) {
        return Err("Invalid Chrome extension ID".into());
    }
    let route = Arc::new(Mutex::new(vec!["clients2.google.com".to_string()]));
    let redirects = Arc::clone(&route);
    let client = Client::builder()
        .redirect(Policy::custom(move |attempt| {
            if attempt.previous().len() < 3 && allowed_download_url(attempt.url()) {
                redirects
                    .lock()
                    .unwrap()
                    .push(attempt.url().host_str().unwrap().to_string());
                attempt.follow()
            } else {
                attempt.error("CRX redirect left allowed Google hosts")
            }
        }))
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let mut response = client
        .get("https://clients2.google.com/service/update2/crx")
        .query(&[
            ("response", "redirect"),
            ("prodversion", browser_version),
            ("acceptformat", "crx3"),
            ("x", &format!("id={id}&uc")),
        ])
        .send()
        .map_err(|e| format!("CRX retrieval failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("CRX retrieval returned an error: {e}"))?;
    let source_host = response.url().host_str().unwrap_or("").to_string();
    if !allowed_download_url(response.url()) {
        return Err("CRX response came from an unexpected host".into());
    }
    if response.content_length().is_some_and(|n| n > MAX_CRX_BYTES) {
        return Err("CRX exceeds size limit".into());
    }

    // tempfile() is removed when closed. No downloaded CRX path is exposed to the extension.
    let mut archive = tempfile::tempfile().map_err(|e| format!("Temporary file error: {e}"))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let read = response
            .read(&mut chunk)
            .map_err(|e| format!("CRX read failed: {e}"))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > MAX_CRX_BYTES {
            return Err("CRX exceeds size limit".into());
        }
        hasher.update(&chunk[..read]);
        archive
            .write_all(&chunk[..read])
            .map_err(|e| format!("Temporary file write failed: {e}"))?;
    }
    if total == 0 {
        return Err("Web Store returned no CRX for this extension".into());
    }
    if total < 12 {
        return Err(format!("CRX response is truncated ({total} bytes)"));
    }

    archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| e.to_string())?;
    let mut prefix = [0u8; 12];
    archive
        .read_exact(&mut prefix)
        .map_err(|e| format!("Cannot read CRX header: {e}"))?;
    if &prefix[..4] != b"Cr24" {
        return Err("Download is not a CRX archive".into());
    }
    let version = u32::from_le_bytes(prefix[4..8].try_into().unwrap());
    if version != 3 {
        return Err(format!("Unsupported CRX version {version}"));
    }
    let header_len = u32::from_le_bytes(prefix[8..12].try_into().unwrap()) as u64;
    if header_len == 0 || header_len > MAX_HEADER_BYTES || 12 + header_len + 4 > total {
        return Err("CRX3 header length is invalid".into());
    }
    archive
        .seek(SeekFrom::Start(12 + header_len))
        .map_err(|e| e.to_string())?;
    let mut zip_magic = [0u8; 4];
    archive
        .read_exact(&mut zip_magic)
        .map_err(|e| e.to_string())?;
    if zip_magic != [b'P', b'K', 3, 4] {
        return Err("CRX payload is not a ZIP archive".into());
    }

    let download_hosts = route
        .lock()
        .map_err(|_| "Download route unavailable")?
        .clone();
    Ok(Download {
        archive,
        source_host,
        bytes: total,
        sha256: format!("{:x}", hasher.finalize()),
        crx_version: version,
        download_hosts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_download_hosts() {
        assert!(allowed_download_host("clients2.googleusercontent.com"));
        assert!(!allowed_download_host("example.com"));
        assert!(!allowed_download_host(
            "clients2.googleusercontent.com.example.com"
        ));
    }
    #[test]
    fn download_urls_reject_other_origins_credentials_and_ports() {
        for value in [
            "https://clients2.google.com/service/update2/crx",
            "https://clients2.googleusercontent.com/crx/file",
        ] {
            assert!(allowed_download_url(&url::Url::parse(value).unwrap()));
        }
        for value in [
            "http://clients2.google.com/file",
            "https://clients2.google.com:4443/file",
            "https://user:pass@clients2.google.com/file",
            "https://clients2.google.com.evil.example/file",
            "https://accounts.google.com/file",
            "file:///tmp/file",
        ] {
            assert!(
                !allowed_download_url(&url::Url::parse(value).unwrap()),
                "{value}"
            );
        }
    }
    #[test]
    fn download_transport_preserves_header_after_intake_inspection() {
        let bytes = b"Cr24\x03\0\0\0signature-header-PK\x03\x04complete-payload";
        let mut archive = tempfile::tempfile().unwrap();
        archive.write_all(bytes).unwrap();
        archive.seek(SeekFrom::Start(18)).unwrap();
        let mut wire = Vec::new();
        write_download_to(
            Download {
                archive,
                source_host: "clients2.googleusercontent.com".into(),
                bytes: bytes.len() as u64,
                sha256: format!("{:x}", Sha256::digest(bytes)),
                crx_version: 3,
                download_hosts: vec![
                    "clients2.google.com".into(),
                    "clients2.googleusercontent.com".into(),
                ],
            },
            &mut wire,
        )
        .unwrap();
        let size = u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
        let meta: Value = serde_json::from_slice(&wire[4..4 + size]).unwrap();
        assert_eq!(&wire[4 + size..], bytes);
        assert_eq!(meta["bytes"], bytes.len());
        assert_eq!(
            meta["sha256"],
            format!("{:x}", Sha256::digest(&wire[4 + size..]))
        );
    }
    #[test]
    fn checks_browser_version() {
        assert!(valid_browser_version("158.0.0.0"));
        assert!(!valid_browser_version("158&x=evil"));
    }
    #[test]
    fn local_intake_is_bounded_and_does_not_construct_a_network_client() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("sample.crx");
        let bytes = b"Cr24\x03\0\0\0\x01\0\0\0local fixture";
        std::fs::write(&path, bytes).unwrap();
        let result = local_archive(&path).unwrap();
        assert_eq!(result.source_host, "local_archive");
        assert_eq!(result.sha256, format!("{:x}", Sha256::digest(bytes)));
        std::fs::write(&path, b"not an archive").unwrap();
        assert!(local_archive(&path).is_err());
        #[cfg(unix)]
        {
            let link = root.path().join("link.crx");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(local_archive(&link).is_err());
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod cancellation_test {
    #[test]
    fn stalled_acquisition_is_killed_without_network_access() {
        let id = crate::library_fs::token().unwrap();
        let guard = crate::analysis_job::Guard::start(&id, "Download control").unwrap();
        let child = std::process::Command::new("/bin/sleep")
            .arg("20")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let cancel = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(60));
            crate::analysis_job::cancel(&id).unwrap();
        });
        let start = std::time::Instant::now();
        let result = super::supervise_download(child);
        cancel.join().unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert!(result.is_err());
        guard.finish(&result.map(|_| serde_json::json!({})));
    }
}
