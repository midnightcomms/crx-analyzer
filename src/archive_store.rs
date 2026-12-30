//! Optional original archives. Never unpack or execute in this process.
use crate::{acquisition::Download, report_store};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
const MAX_BYTES: u64 = 100 * 1024 * 1024;

pub fn requested(data: &Value) -> Result<bool, String> {
    match data.get("keep_archive") {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err("Keep CRX archive must be true or false".into()),
    }
}
fn directory() -> Result<PathBuf, String> {
    Ok(report_store::db_path()?.with_file_name("archives"))
}
fn filename(hash: &str) -> Result<String, String> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("Invalid archive hash".into());
    }
    Ok(format!("{hash}.crx"))
}
fn private_directory(dir: &Path, create: bool) -> Result<bool, String> {
    if create {
        match fs::create_dir(dir) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(format!("Cannot create archive storage: {e}")),
        }
    }
    let info = match fs::symlink_metadata(dir) {
        Ok(info) => info,
        Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.to_string()),
    };
    if !info.is_dir() || info.file_type().is_symlink() {
        return Err("Archive storage must be a real directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if info.uid() != unsafe { libc::geteuid() } {
            return Err("Archive storage belongs to another account".into());
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    Ok(true)
}
fn verified_copy(mut input: File, expected: &str, output: &mut File) -> Result<u64, String> {
    input.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut digest = Sha256::new();
    let mut bytes = 0;
    let mut chunk = [0u8; 65536];
    loop {
        crate::analysis_job::check()?;
        let count = input.read(&mut chunk).map_err(|e| e.to_string())?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        if bytes > MAX_BYTES {
            return Err("Saved CRX exceeds size limit".into());
        }
        digest.update(&chunk[..count]);
        output
            .write_all(&chunk[..count])
            .map_err(|e| e.to_string())?;
    }
    if format!("{:x}", digest.finalize()) != expected {
        return Err("Saved CRX hash does not match the report".into());
    }
    output.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    Ok(bytes)
}
fn open_at(dir: &Path, hash: &str) -> Result<Option<File>, String> {
    let name = filename(hash)?;
    if !private_directory(dir, false)? {
        return Ok(None);
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let input = match options.open(dir.join(name)) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot read saved CRX: {e}")),
    };
    let info = input.metadata().map_err(|e| e.to_string())?;
    if !info.is_file() {
        return Err("Saved CRX is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0 {
            return Err("Saved CRX must be private to this account".into());
        }
    }
    let mut copy = tempfile::tempfile().map_err(|e| e.to_string())?;
    verified_copy(input, hash, &mut copy)?;
    Ok(Some(copy))
}
pub fn open(hash: &str) -> Result<Option<File>, String> {
    open_at(&directory()?, hash)
}
/// Reuse only our private, hash-checked blob. This path has no HTTP client.
pub fn acquire(hash: &str) -> Result<Download, String> {
    let mut archive =
        open(hash)?.ok_or("Saved CRX archive is missing. No download was attempted.")?;
    let bytes = archive.metadata().map_err(|e| e.to_string())?.len();
    let mut header = [0u8; 12];
    archive
        .read_exact(&mut header)
        .map_err(|_| "Saved CRX header is truncated")?;
    if &header[..4] != b"Cr24" || u32::from_le_bytes(header[4..8].try_into().unwrap()) != 3 {
        return Err("Saved archive is not a CRX3 file".into());
    }
    archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| e.to_string())?;
    Ok(Download {
        archive,
        source_host: "saved_archive".into(),
        bytes,
        sha256: hash.into(),
        crx_version: 3,
        download_hosts: vec![],
    })
}

fn retain_at(dir: &Path, download: &Download, result: &Value) -> Result<Value, String> {
    let name = filename(&download.sha256)?;
    if result["analysis"]["signature_verified"] != true
        || result["analysis"]["webstore_proof_verified"] != true
        || result["analysis"]["sha256"] != download.sha256
        || result["acquisition"]["sha256"] != download.sha256
    {
        return Err("Only verified analysis archives can be kept".into());
    }
    let _archive_lock = if dir == directory()?.as_path() {
        Some(crate::library_fs::lock(
            &crate::library_fs::root()?.join("archive-storage.lock"),
            true,
            false,
        )?)
    } else {
        None
    };
    if dir == directory()?.as_path() {
        crate::storage_manager::check_archive_capacity(&download.sha256, download.bytes)?;
    }
    private_directory(dir, true)?;
    // Check an existing blob before deduplication; never overwrite corrupt or foreign files.
    if open_at(dir, &download.sha256)?.is_none() {
        let mut staged = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
        let bytes = verified_copy(
            download.archive.try_clone().map_err(|e| e.to_string())?,
            &download.sha256,
            staged.as_file_mut(),
        )?;
        if bytes != download.bytes {
            return Err("CRX size changed before storage".into());
        }
        staged.as_file().sync_all().map_err(|e| e.to_string())?;
        if let Err(error) = staged.persist_noclobber(dir.join(&name)) {
            if error.error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error.to_string());
            }
            open_at(dir, &download.sha256)?.ok_or("Saved CRX disappeared")?;
        }
    }
    Ok(
        json!({"retained":true,"sha256":download.sha256,"bytes":download.bytes,
        "relative_path":format!("archives/{name}"),"saved_at_ms":report_store::now_ms()}),
    )
}
pub fn retain(download: &Download, result: &Value) -> Result<Value, String> {
    retain_at(&directory()?, download, result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Download, Value) {
        let data = b"unparsed archive fixture";
        let mut archive = tempfile::tempfile().unwrap();
        archive.write_all(data).unwrap();
        let hash = format!("{:x}", Sha256::digest(data));
        (
            Download {
                archive,
                source_host: "test".into(),
                bytes: data.len() as u64,
                sha256: hash.clone(),
                crx_version: 3,
                download_hosts: vec![],
            },
            json!({"analysis":{"signature_verified":true,"webstore_proof_verified":true,"sha256":hash},"acquisition":{"sha256":hash}}),
        )
    }
    #[test]
    fn opt_in_is_explicit_and_strict() {
        assert!(!requested(&json!({})).unwrap());
        assert!(!requested(&json!({"keep_archive":false})).unwrap());
        assert!(requested(&json!({"keep_archive":true})).unwrap());
        for value in [json!(null), json!(1), json!("true")] {
            assert!(requested(&json!({"keep_archive":value})).is_err());
        }
    }
    #[test]
    fn stores_deduplicates_and_verifies_every_read() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("archives");
        let (d, r) = fixture();
        assert!(open_at(&dir, &d.sha256).unwrap().is_none());
        assert_eq!(retain_at(&dir, &d, &r).unwrap()["retained"], true);
        assert_eq!(retain_at(&dir, &d, &r).unwrap()["retained"], true);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert!(open_at(&dir, &d.sha256).unwrap().is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(dir.join(filename(&d.sha256).unwrap()))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::write(dir.join(filename(&d.sha256).unwrap()), b"corrupt").unwrap();
        assert!(open_at(&dir, &d.sha256).is_err());
        assert!(retain_at(&dir, &d, &r).is_err());
        assert!(filename("../../outside").is_err());
    }
    #[test]
    fn refuses_unverified_and_mismatched_inputs() {
        let temp = tempfile::tempdir().unwrap();
        let (d, mut r) = fixture();
        r["analysis"]["signature_verified"] = json!(false);
        assert!(retain_at(temp.path(), &d, &r).is_err());
        r["analysis"]["signature_verified"] = json!(true);
        r["analysis"]["sha256"] = json!("0".repeat(64));
        assert!(retain_at(temp.path(), &d, &r).is_err());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    }
    #[cfg(unix)]
    #[test]
    fn refuses_symlinks() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let (d, r) = fixture();
        let dir = temp.path().join("archives");
        symlink(temp.path(), &dir).unwrap();
        assert!(retain_at(&dir, &d, &r).is_err());
        fs::remove_file(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
        symlink("/dev/null", dir.join(filename(&d.sha256).unwrap())).unwrap();
        assert!(open_at(&dir, &d.sha256).is_err());
        assert!(retain_at(&dir, &d, &r).is_err());
    }
}
