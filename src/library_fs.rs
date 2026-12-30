//! Private local-library paths and short, cross-process maintenance locks.
use serde_json::Value;
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::{
    fd::AsRawFd,
    unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};
pub fn root() -> Result<PathBuf, String> {
    let p = crate::report_store::db_path()?
        .parent()
        .ok_or("Invalid library path")?
        .to_path_buf();
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&p).map_err(|e| e.to_string())?;
    private_dir(&p)?;
    Ok(p)
}
pub fn private_dir(p: &Path) -> Result<(), String> {
    match fs::create_dir(p) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.to_string()),
    };
    let m = fs::symlink_metadata(p).map_err(|e| e.to_string())?;
    if !m.is_dir() || m.file_type().is_symlink() {
        return Err("Library directory must not be a link".into());
    }
    #[cfg(unix)]
    {
        if m.uid() != unsafe { libc::geteuid() } {
            return Err("Library directory belongs to another account".into());
        }
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    Ok(())
}
pub fn area(name: &str) -> Result<PathBuf, String> {
    let p = root()?.join(name);
    private_dir(&p)?;
    Ok(p)
}
pub fn file(p: &Path, write: bool, create: bool) -> Result<File, String> {
    let mut o = OpenOptions::new();
    o.read(true).write(write).create(create).truncate(false);
    #[cfg(unix)]
    o.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = o.open(p).map_err(|e| e.to_string())?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() {
        return Err("Expected a regular library file".into());
    }
    #[cfg(unix)]
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err("Library file must be private to this account".into());
    }
    Ok(f)
}
pub fn lock(p: &Path, exclusive: bool, nonblocking: bool) -> Result<File, String> {
    let f = file(p, true, true)?;
    #[cfg(unix)]
    if unsafe {
        libc::flock(
            f.as_raw_fd(),
            (if exclusive {
                libc::LOCK_EX
            } else {
                libc::LOCK_SH
            }) | if nonblocking { libc::LOCK_NB } else { 0 },
        )
    } != 0
    {
        return Err(
            "The library is busy. Wait for active analysis or maintenance to finish.".into(),
        );
    }
    Ok(f)
}
pub fn library_lock(exclusive: bool) -> Result<File, String> {
    let path = root()?.join("library.lock");
    for attempt in 0..100 {
        match lock(&path, exclusive, true) {
            Ok(file) => return Ok(file),
            Err(error) => {
                if !error.contains("library is busy") || attempt == 99 {
                    return Err(error);
                }
                if exclusive
                    && attempt == 0
                    && crate::analysis_job::list().ok().is_some_and(|v| {
                        v["items"].as_array().is_some_and(|items| {
                            items.iter().any(|j| {
                                matches!(j["state"].as_str(), Some("running" | "cancelling"))
                            })
                        })
                    })
                {
                    return Err(error);
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
    Err("The library is busy".into())
}
pub fn atomic_json(p: &Path, v: &Value) -> Result<(), String> {
    let mut t = tempfile::NamedTempFile::new_in(p.parent().ok_or("Invalid library path")?)
        .map_err(|e| e.to_string())?;
    serde_json::to_writer(&mut t, v).map_err(|e| e.to_string())?;
    t.flush().map_err(|e| e.to_string())?;
    t.as_file().sync_all().map_err(|e| e.to_string())?;
    t.persist(p).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    File::open(p.parent().ok_or("Invalid library path")?)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(())
}
pub fn read_json(p: &Path, max: u64) -> Result<Value, String> {
    use std::io::Read;
    let f = file(p, false, false)?;
    if f.metadata().map_err(|e| e.to_string())?.len() > max {
        return Err("Library metadata exceeds limit".into());
    }
    serde_json::from_reader(f.take(max + 1)).map_err(|e| e.to_string())
}
pub fn token() -> Result<String, String> {
    let t = tempfile::Builder::new()
        .rand_bytes(32)
        .tempfile()
        .map_err(|e| e.to_string())?;
    let h = Sha256::digest(t.path().to_string_lossy().as_bytes());
    Ok(h[..16].iter().map(|b| format!("{b:02x}")).collect())
}
pub fn valid_token(s: &str) -> Result<(), String> {
    if !crate::report_store::valid_id(s) {
        return Err("Invalid local operation ID".into());
    }
    Ok(())
}
pub fn free_bytes() -> Result<u64, String> {
    #[cfg(unix)]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let p = CString::new(root()?.as_os_str().as_bytes()).map_err(|_| "Invalid library path")?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(p.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err("Cannot determine free disk space".into());
        }
        let s = unsafe { stat.assume_init() };
        Ok(s.f_bavail.saturating_mul(s.f_frsize))
    }
    #[cfg(not(unix))]
    {
        Err("Storage checks are not implemented on this platform".into())
    }
}
pub fn require_space(bytes: u64) -> Result<(), String> {
    if free_bytes()? < bytes.saturating_add(16 * 1024 * 1024) {
        return Err("Not enough free disk space. No existing data was removed.".into());
    }
    Ok(())
}
