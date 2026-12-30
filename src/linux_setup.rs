//! Per-user Linux deployment. A verified version directory is published before
//! the native messaging manifest is atomically switched to that exact pair.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const HOST_NAME: &str = "org.crx_local_analyzer.host";
const MAX_FILE: u64 = 256 * 1024 * 1024;
const PUBLISHER_FINGERPRINT: &str = "5A193FFF58345432D92CD9DB86D1B58B31AC5E73";
const PUBLISHER_KEY_SHA256: &str = "78026637492494aa86fcc8a27588e784976bc807096b87b862e77c6005d0f9e0";
const PACKAGE_ROOT: &str = "/usr/lib/crx-local-analyzer";
pub const PACKAGED_HOST: &str = "org.crx_local_analyzer.packaged";
pub const CHROME_POLICY: &str = "/etc/opt/chrome/policies/managed/midnightcomms-crx-local-analyzer.json";

fn chrome_install_policy(url: &str, minimum_version: Option<&str>) -> Result<Value, String> {
    if url != "file:///usr/lib/crx-local-analyzer/chrome-package/updates.xml" {
        return Err("Chrome installation must use this package's offline update source".into());
    }
    let mut policy=json!({"ExtensionSettings":{crate::PACKAGED_EXTENSION_ID.trim():{
        "installation_mode":"force_installed","update_url":url,"override_update_url":true
    }}});
    if let Some(version)=minimum_version {
        let parts:Vec<_>=version.split('.').collect();
        if parts.len()!=4 || parts.iter().any(|part|part.is_empty() || !part.bytes().all(|b|b.is_ascii_digit()) || part.parse::<u16>().is_err()) {
            return Err("Invalid packaged Chrome minimum version".into());
        }
        policy["ExtensionSettings"][crate::PACKAGED_EXTENSION_ID.trim()]["minimum_version_required"]=json!(version);
    }
    Ok(policy)
}

pub fn verify_packaged_crx(path: &Path) -> Result<Value, String> {
    let mut data = Vec::new();
    File::open(path).map_err(|e| e.to_string())?.take(16 * 1024 * 1024 + 1).read_to_end(&mut data).map_err(|e| e.to_string())?;
    if data.len() > 16 * 1024 * 1024 { return Err("Packaged CRX exceeds its size limit".into()); }
    let verified = crx3::verify(&data, &crx3::Policy::new()).map_err(|e| e.to_string())?;
    if verified.id != crate::PACKAGED_EXTENSION_ID.trim()
        || verified.public_key != include_bytes!("../packaging/debian/keys/chrome-extension.der").as_slice()
    { return Err("CRX does not match the pinned packaged extension identity".into()); }
    Ok(json!({"signature_verified":true,"extension_id":verified.id}))
}

fn root_bytes(path: &Path) -> Result<Vec<u8>, String> {
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|e| e.to_string())?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.file_type().is_symlink() {
            return Err("Chrome package registration has unsafe ownership, permissions or links".into());
        }
    }
    let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e|e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > 16_384 { return Err("Invalid Chrome registration file".into()); }
    let mut bytes=Vec::new();Read::by_ref(&mut file).take(16_385).read_to_end(&mut bytes).map_err(|e|e.to_string())?;
    if bytes.len()>16_384{return Err("Chrome registration file exceeds its limit".into());}
    Ok(bytes)
}

fn root_json(path: &Path) -> Result<Value, String> {
    serde_json::from_slice(&root_bytes(path)?).map_err(|e| e.to_string())
}

pub fn inspect_package_install() -> Result<Value, String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let source = executable.parent().ok_or("Invalid package location")?;
    let verification = verify_package_at(source)?;
    let baseline = read_json(&source.join("package-baseline.json"))?;
    if baseline["packaged_extension_id"] != crate::PACKAGED_EXTENSION_ID.trim() {
        return Err("This release has no automatic Chrome installation".into());
    }
    let external = PathBuf::from(format!("/usr/share/google-chrome/extensions/{}.json", crate::PACKAGED_EXTENSION_ID.trim()));
    let native = PathBuf::from(format!("/etc/opt/chrome/native-messaging-hosts/{PACKAGED_HOST}.json"));
    if root_json(&external)? != baseline["chrome_external_registration"] || root_json(&native)? != baseline["chrome_native_registration"] {
        return Err("Chrome package registration differs from the signed release; reinstall the package".into());
    }
    let managed = if let Some(url)=baseline["chrome_policy_update_url"].as_str() {
        let expected=chrome_install_policy(url,baseline["chrome_policy_minimum_version"].as_str())?;
        if baseline["chrome_policy_registration"]!=expected || root_json(Path::new(CHROME_POLICY))?!=expected {
            return Err("Chrome installation policy differs from the signed release; reinstall the package".into());
        }
        true
    } else {false};
    let profiles = chrome_profile_snapshots(&paths()?);
    Ok(json!({"installed":true,"automatic_chrome_install":true,"extension_id":crate::PACKAGED_EXTENSION_ID.trim(),
        "extension_version":baseline["chrome_extension_version"],"host":format!("{PACKAGE_ROOT}/crx-packaged-host"),
        "release":source,"manifest":native,"external_registration":external,"signature":verification,
        "extension_enabled":null,"chrome_profiles":profiles,"profile_check":"read_only_snapshot",
        "signed_crx":format!("{PACKAGE_ROOT}/chrome-package/extension.crx"),
        "recovery_extension":format!("{PACKAGE_ROOT}/chrome-package/unpacked"),
        "managed_chrome_install":managed,"chrome_policy":if managed{Some(CHROME_POLICY)}else{None},
        "chrome_policy_update_url":baseline["chrome_policy_update_url"],
        "reports_preserved":true,"requires_chrome_restart":true}))
}

fn chrome_profile_record(name: &str, preferences: &Value, secure: &Value) -> Value {
    let id = crate::PACKAGED_EXTENSION_ID.trim();
    let removed = [preferences, secure].iter().any(|value| value["extensions"]["external_uninstalls"]
        .as_array().is_some_and(|items| items.iter().any(|item| item.as_str() == Some(id))));
    let setting = [&secure["extensions"]["settings"][id], &preferences["extensions"]["settings"][id]]
        .into_iter().find(|value| value["manifest"]["version"].as_str().is_some()
            || (value["path"].as_str().is_some_and(|path|!path.is_empty()) && value["location"].is_number()));
    let state = match (removed, setting.is_some()) {
        (true, false) => "removed_in_chrome",
        (true, true) => "conflicting_snapshot",
        (false, true) => "recorded_in_chrome",
        (false, false) => "not_detected",
    };
    json!({"profile_directory":name,"status":state,"removed_in_chrome":removed,
        "recorded_version":setting.and_then(|value| value["manifest"]["version"].as_str())
            .filter(|version|version.len()<=64 && version.bytes().all(|b|b.is_ascii_digit()||b==b'.')),
        "browser_connection_verified":false})
}

fn chrome_snapshot_json(paths: &Paths, path: &Path) -> Result<Value, String> {
    let relative = path.strip_prefix(&paths.home).map_err(|_|"Chrome profile is outside this account")?;
    let mut current = paths.home.clone();
    let parts: Vec<_> = relative.components().collect();
    for (index, part) in parts.iter().enumerate() {
        if !matches!(part, std::path::Component::Normal(_)) {return Err("Invalid Chrome profile path".into());}
        current.push(part);
        let info=fs::symlink_metadata(&current).map_err(|e|e.to_string())?;
        if info.file_type().is_symlink() || info.uid()!=unsafe{libc::geteuid()} || info.is_dir()!=(index+1!=parts.len()) {
            return Err("Chrome snapshot path has unexpected ownership, type or links".into());
        }
    }
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e|e.to_string())?;
    let info=file.metadata().map_err(|e|e.to_string())?;
    // Preferences are untrusted data, not executable release files. Ordinary
    // group-writable Chrome directories must remain readable by their owner.
    if !info.is_file() || info.uid()!=unsafe{libc::geteuid()} || info.len()>32*1024*1024 {
        return Err("Chrome profile snapshot is unsafe or exceeds 32 MiB".into());
    }
    let mut bytes=Vec::new();file.take(32*1024*1024+1).read_to_end(&mut bytes).map_err(|e|e.to_string())?;
    if bytes.len()>32*1024*1024{return Err("Chrome profile snapshot exceeds 32 MiB".into());}
    serde_json::from_slice(&bytes).map_err(|_|"Chrome profile snapshot is not valid JSON".into())
}

fn chrome_profile_snapshots(paths: &Paths) -> Vec<Value> {
    let Some(base)=paths.manifest.parent().and_then(Path::parent)else{return vec![]};
    if !base.exists(){return vec![];}
    let entries=match fs::read_dir(base){Ok(entries)=>entries,Err(_)=>return vec![json!({"status":"unavailable"})]};
    let mut names:Vec<String>=entries.take(4096).filter_map(Result::ok).filter_map(|entry| {
        let name=entry.file_name().into_string().ok()?;
        (name=="Default" || name.strip_prefix("Profile ").is_some_and(|suffix|!suffix.is_empty()&&suffix.len()<=6&&suffix.bytes().all(|b|b.is_ascii_digit()))).then_some(name)
    }).collect();names.sort();names.truncate(128);
    names.into_iter().map(|name| {
        let profile=base.join(&name);
        let read=|file:&str|if profile.join(file).exists(){chrome_snapshot_json(paths,&profile.join(file))}else{Ok(Value::Null)};
        match(read("Preferences"),read("Secure Preferences")) {
            (Ok(preferences),Ok(secure))=>chrome_profile_record(&name,&preferences,&secure),
            _=>json!({"profile_directory":name,"status":"unreadable","browser_connection_verified":false}),
        }
    }).collect()
}

pub fn chrome_status() -> Result<Value, String> {
    Ok(json!({"extension_id":crate::PACKAGED_EXTENSION_ID.trim(),
        "profiles":chrome_profile_snapshots(&paths()?),"profile_check":"read_only_snapshot",
        "browser_connection_verified":false}))
}

/// User-requested package removal. Root runs only the fixed dpkg helper; the
/// setup window and report library remain in the desktop user's process.
pub fn remove_package() -> Result<Value, String> {
    let paths = paths()?;
    let _guard = operation_lock(true)?;
    let package = inspect_package_install()?;
    if !Path::new("/usr/bin/pkexec").is_file() {
        return Err("System authorization (pkexec) is unavailable. Remove crx-local-analyzer with your system package manager. Saved reports will be kept.".into());
    }
    let helper = Path::new(PACKAGE_ROOT).join("setup-ui/remove-package.py");
    source_file(&helper)?;
    let status = std::process::Command::new("/usr/bin/timeout")
        .args(["--foreground", "--kill-after=5", "150", "/usr/bin/pkexec", "--disable-internal-agent"])
        .arg(&helper).stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .status().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(match status.code() {
            Some(126) => "Uninstall was cancelled. The package was kept.",
            Some(124 | 137) => "System authorization timed out. Check the package status before trying again.",
            _ => "The system package manager did not remove the package. No saved reports were deleted.",
        }.into());
    }
    if Path::new(PACKAGE_ROOT).exists()
        || Path::new(package["manifest"].as_str().ok_or("Missing native registration path")?).exists()
        || Path::new(package["external_registration"].as_str().ok_or("Missing extension registration path")?).exists()
        || package["chrome_policy"].as_str().is_some_and(|path|Path::new(path).exists()) {
        return Err("Package removal left installation files behind. Check your system package manager.".into());
    }
    Ok(json!({"removed":true,"reports_preserved":true,"report_library":paths.app.join("reports.sqlite3"),
        "requires_chrome_restart":true,"private_backups_kept":true}))
}

/// Chrome's system registration starts here as the desktop user. Stage a
/// complete private release before serving, so dpkg cannot replace its worker
/// or scripts in the middle of an analysis. No root package hook enters homes.
pub fn prepare_packaged_command(arguments: &[&str]) -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let source = executable.parent().ok_or("Invalid native host location")?;
    if source == Path::new(PACKAGE_ROOT) {
        inspect_package_install()?;
        let paths = paths()?;
        directory(&paths, &paths.app)?;
        let source_hash = hash(&source.join("package-baseline.json"))?;
        let cache = paths.app.join("packaged-runtime.json");
        let cached = || -> Option<PathBuf> {
            owned(&cache, false).ok()?;
            let value = read_json(&cache).ok()?;
            if value["source_sha256"] != source_hash { return None; }
            let host = PathBuf::from(value["host"].as_str()?);
            let release = registered_release(&paths, &host).ok()?;
            verify_release(&release, crate::DEV_EXTENSION_ID.trim()).ok()?;
            if hash(&release.join("package-baseline.json")).ok()? != source_hash { return None; }
            Some(release)
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let release = loop {
            if let Some(release) = cached() { break release; }
            if let Ok(guard) = lock_at(&paths, true) {
                let release = publish(&paths, source, crate::DEV_EXTENSION_ID.trim())?;
                atomic_json(&cache, &json!({"source_sha256":source_hash,"host":release.join("crx-local-host")}))?;
                drop(guard);
                break release;
            }
            if std::time::Instant::now() >= deadline { return Err("An analysis or setup operation is running. Retry after it finishes.".into()); }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        use std::os::unix::process::CommandExt;
        return Err(std::process::Command::new(release.join("crx-local-host")).args(arguments).exec().to_string());
    }
    let paths = paths()?;
    registered_release(&paths, &executable)?;
    verify_release(source, crate::DEV_EXTENSION_ID.trim())?;
    Ok(())
}

/// Verify the signed release manifest against the public key pinned in this
/// build, then compare every shipped payload file. No keyserver or user GPG
/// configuration is used. This authenticates a self-asserted publisher key.
fn verify_package_at(source: &Path) -> Result<Value, String> {
    verify_package_at_version(source, env!("CARGO_PKG_VERSION"))
}

fn verify_package_at_version(source: &Path, host_version: &str) -> Result<Value, String> {
    use std::process::{Command, Stdio};
    let baseline_path = source.join("package-baseline.json");
    let baseline = read_json(&baseline_path)?;
    if baseline["publisher_signing"] != "openpgp-origin-self-signed-v1"
        || baseline["publisher"] != "midnightcomms"
        || baseline["publisher_fingerprint"] != PUBLISHER_FINGERPRINT
        || baseline["extension_id"] != crate::DEV_EXTENSION_ID.trim()
        || baseline["upstream_version"] != host_version
    {
        return Err("Package publisher or release identity does not match this build".into());
    }
    let key = source.join("publisher-key.gpg");
    let signature = source.join("package-baseline.json.asc");
    for path in [&key, &signature] {
        source_file(path)?;
        if fs::metadata(path).map_err(|e| e.to_string())?.len() > 16_384 {
            return Err("Publisher key or signature exceeds its size limit".into());
        }
    }
    if hash(&key)? != PUBLISHER_KEY_SHA256 {
        return Err("Package public key differs from the pinned midnightcomms key".into());
    }
    let home = tempfile::Builder::new().prefix("crx-verify-").tempdir().map_err(|e| e.to_string())?;
    let output = Command::new("/usr/bin/timeout")
        .args(["--kill-after=2", "15", "/usr/bin/gpgv", "--homedir"])
        .arg(home.path()).arg("--keyring").arg(&key)
        .arg("--status-fd=1").arg(&signature).arg(&baseline_path)
        .env_clear().env("PATH", "/usr/bin:/bin").env("LANG", "C")
        .stdin(Stdio::null()).output().map_err(|e| format!("Cannot verify package signature: {e}"))?;
    let expected = format!("[GNUPG:] VALIDSIG {PUBLISHER_FINGERPRINT} ");
    if !output.status.success()
        || !String::from_utf8_lossy(&output.stdout).lines().any(|line| line.starts_with(&expected))
    {
        return Err("Package manifest signature verification failed".into());
    }
    let expected = baseline["payload_inventory"].as_object().ok_or("Signed payload inventory is missing")?;
    if expected.len() > 5000 || !expected.contains_key("crx-setup")
        || !expected.contains_key("setup-ui/setup.py") || !expected.contains_key("publisher-key.gpg")
    {
        return Err("Signed payload inventory is incomplete".into());
    }
    let mut actual = BTreeMap::new();
    for name in ["crx-local-host", "crx-static-worker", "crx-setup", "publisher-key.gpg"] {
        let file = source.join(name); source_file(&file)?; actual.insert(name.to_string(), file);
    }
    for name in ["extension", "setup-ui"] { collect(source, &source.join(name), &mut actual)?; }
    if source.join("chrome-package").exists() {
        collect(source, &source.join("chrome-package"), &mut actual)?;
        let file = source.join("crx-packaged-host"); source_file(&file)?;
        actual.insert("crx-packaged-host".into(), file);
        if baseline["packaged_extension_id"] != crate::PACKAGED_EXTENSION_ID.trim() { return Err("Packaged extension identity differs from this build".into()); }
        verify_packaged_crx(&source.join("chrome-package/extension.crx"))?;
    }
    if actual.len() != expected.len() {
        return Err("Package contains missing or unlisted payload files".into());
    }
    for (name, file) in &actual {
        let info = expected.get(name).ok_or("Package contains an unlisted payload file")?;
        if info["sha256"] != hash(file)? || info["bytes"] != fs::metadata(file).map_err(|e| e.to_string())?.len() {
            return Err(format!("Signed package file changed: {name}"));
        }
    }
    if let Some(inventory)=baseline.get("platform_inventory") {
        let inventory=inventory.as_object().ok_or("Invalid platform file inventory")?;
        let url=baseline["chrome_policy_update_url"].as_str().ok_or("Missing offline Chrome update source")?;
        chrome_install_policy(url,baseline["chrome_policy_minimum_version"].as_str())?;
        if inventory.len()!=1 || !inventory.contains_key(CHROME_POLICY) {
            return Err("Unexpected or incomplete platform file inventory".into());
        }
        // A retained private runtime must stay usable after system removal or
        // replacement. Its own signed files are checked above; only the system
        // package's verifier checks the current system installation policy.
        if source==Path::new(PACKAGE_ROOT) {
            for (name,info)in inventory {
                let bytes=root_bytes(Path::new(name))?;
                if info["sha256"]!=format!("{:x}",Sha256::digest(&bytes)) || info["bytes"]!=bytes.len() {
                    return Err(format!("Signed platform file changed: {name}"));
                }
            }
        }
    }
    Ok(json!({"signature_verified":true,"publisher":"midnightcomms","fingerprint":PUBLISHER_FINGERPRINT,
        "self_signed":true,"package_version":baseline["package_version"],"files_verified":actual.len(),
        "packaged_extension_id":baseline["packaged_extension_id"]}))
}

pub fn verify_current_package() -> Result<Value, String> {
    let source = std::env::current_exe().map_err(|e| e.to_string())?;
    verify_package_at(source.parent().ok_or("Invalid package location")?)
}

#[derive(Clone)]
pub struct Paths {
    pub home: PathBuf,
    pub app: PathBuf,
    pub manifest: PathBuf,
}

pub fn paths() -> Result<Paths, String> {
    if unsafe { libc::geteuid() } == 0 {
        return Err("Run per-user setup as your desktop user, without sudo. The Debian package installs system files separately.".into());
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is unset")?;
    let home = home.canonicalize().map_err(|e| e.to_string())?;
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    if !config.is_absolute() || !config.starts_with(&home) {
        return Err(
            "Chrome configuration must be an absolute directory inside the user's home".into(),
        );
    }
    Ok(Paths {
        app: home.join(".local/share/crx-local-analyzer"),
        manifest: config
            .join("google-chrome/NativeMessagingHosts")
            .join(format!("{HOST_NAME}.json")),
        home,
    })
}

fn owned(path: &Path, directory: bool) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if metadata.file_type().is_symlink()
        || metadata.is_dir() != directory
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(format!(
            "Refusing unsafe ownership, permissions or type: {} (owner {}, expected {}, mode {:o})",
            path.display(),
            metadata.uid(),
            unsafe { libc::geteuid() },
            metadata.mode()
        ));
    }
    Ok(())
}

fn directory(paths: &Paths, path: &Path) -> Result<(), String> {
    let relative = path
        .strip_prefix(&paths.home)
        .map_err(|_| "Installation path is outside the user's home")?;
    let mut current = paths.home.clone();
    owned(&current, true)?;
    for part in relative.components() {
        if !matches!(part, std::path::Component::Normal(_)) {
            return Err("Invalid installation path".into());
        }
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(_) => owned(&current, true)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|e| e.to_string())?;
                fs::set_permissions(&current, fs::Permissions::from_mode(0o700))
                    .map_err(|e| e.to_string())?;
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

pub fn operation_lock(exclusive: bool) -> Result<File, String> {
    let paths = paths()?;
    directory(&paths, &paths.app)?;
    lock_at(&paths, exclusive)
}
fn lock_at(paths: &Paths, exclusive: bool) -> Result<File, String> {
    let path = paths.app.join("setup.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| e.to_string())?;
    owned(&path, false)?;
    if unsafe {
        libc::flock(
            file.as_raw_fd(),
            (if exclusive {
                libc::LOCK_EX
            } else {
                libc::LOCK_SH
            }) | libc::LOCK_NB,
        )
    } != 0
    {
        return Err("Setup or analysis is running. Retry when it finishes.".into());
    }
    Ok(file)
}

pub fn hash(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    if file.metadata().map_err(|e| e.to_string())?.len() > MAX_FILE {
        return Err("Installed component exceeds size limit".into());
    }
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let count = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(format!("{:x}", digest.finalize()))
}
fn read_json(path: &Path) -> Result<Value, String> {
    source_file(path)?;
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(512_001)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 512_000 {
        return Err("Installation metadata exceeds size limit".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}
fn atomic_json(path: &Path, value: &Value) -> Result<(), String> {
    if fs::symlink_metadata(path).is_ok() {
        source_file(path)?;
    }
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().ok_or("Invalid metadata path")?)
        .map_err(|e| e.to_string())?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    temp.write_all(&serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    temp.persist(path).map_err(|e| e.to_string())?;
    File::open(path.parent().unwrap())
        .and_then(|dir| dir.sync_all())
        .map_err(|e| e.to_string())
}

fn collect(root: &Path, path: &Path, files: &mut BTreeMap<String, PathBuf>) -> Result<(), String> {
    if fs::symlink_metadata(path)
        .map_err(|e| e.to_string())?
        .file_type()
        .is_symlink()
    {
        return Err("Extension payload contains a symbolic link".into());
    }
    for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if metadata.file_type().is_symlink() {
            return Err("Extension payload contains a symbolic link".into());
        }
        if metadata.is_dir() {
            collect(root, &path, files)?;
        } else if metadata.is_file() {
            if files.len() >= 5000 {
                return Err("Extension payload has too many files".into());
            }
            source_file(&path)?;
            let relative = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_str()
                .ok_or("Non-UTF8 payload path")?
                .to_string();
            files.insert(relative, path);
        } else {
            return Err("Extension payload contains a special file".into());
        }
    }
    Ok(())
}
fn source_file(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    let package_file = path.starts_with("/usr/lib/crx-local-analyzer") && meta.uid() == 0;
    if package_file {
        // dpkg supplies this read-only source; activation still creates a private
        // matched release as the desktop user. Never trust writable ancestors.
        for ancestor in path.ancestors() {
            let info = fs::symlink_metadata(ancestor).map_err(|e| e.to_string())?;
            if info.file_type().is_symlink() || info.uid() != 0 || info.mode() & 0o022 != 0 {
                return Err("Debian package source has unsafe ownership, permissions or links".into());
            }
        }
    }
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || (!package_file && meta.uid() != unsafe { libc::geteuid() })
        || meta.mode() & 0o002 != 0
    {
        return Err(
            "Installer payload must contain owned, non-writable regular files from a trusted source".into(),
        );
    }
    Ok(())
}
fn publish(paths: &Paths, source: &Path, id: &str) -> Result<PathBuf, String> {
    let mut sources = BTreeMap::new();
    for name in ["crx-local-host", "crx-static-worker", "crx-setup", "crx-packaged-host", "package-baseline.json", "package-baseline.json.asc", "publisher-key.gpg"] {
        let file = source.join(name);
        if matches!(name, "crx-local-host" | "crx-static-worker") || file.exists() {
            source_file(&file)?;
            sources.insert(name.to_string(), file);
        }
    }
    let extension = source.join("extension");
    if fs::symlink_metadata(&extension).is_ok() {
        collect(source, &extension, &mut sources)?;
    }
    if source.join("setup-ui").exists() { collect(source, &source.join("setup-ui"), &mut sources)?; }
    if source.join("chrome-package").exists() { collect(source, &source.join("chrome-package"), &mut sources)?; }
    let mut inventory = BTreeMap::new();
    let mut total_bytes = 0u64;
    for (name, path) in &sources {
        total_bytes =
            total_bytes.saturating_add(fs::metadata(path).map_err(|e| e.to_string())?.len());
        if total_bytes > 512 * 1024 * 1024 {
            return Err("Installer payload exceeds total size limit".into());
        }
        inventory.insert(name.clone(),json!({"sha256":hash(path)?,"bytes":fs::metadata(path).map_err(|e|e.to_string())?.len()}));
    }
    if source.starts_with("/usr/lib/crx-local-analyzer")
        && !sources.contains_key("package-baseline.json")
    {
        return Err("Package baseline is missing; wait for the package operation to finish".into());
    }
    if let Some(baseline) = sources.get("package-baseline.json") {
        let baseline = read_json(baseline)?;
        if baseline["publisher_signing"] == "openpgp-origin-self-signed-v1" {
            verify_package_at(source)?;
        } else if source.starts_with("/usr/lib/crx-local-analyzer") {
            return Err("This package requires a signed midnightcomms release manifest".into());
        }
        if baseline["schema_version"] != 1
            || baseline["extension_id"] != id
            || baseline["upstream_version"] != env!("CARGO_PKG_VERSION")
        {
            return Err("Package release identity differs from this host or extension".into());
        }
        for name in ["crx-local-host", "crx-static-worker", "crx-setup"] {
            let expected = &baseline["binary_inventory"][name];
            if !inventory.contains_key(name)
                || expected["sha256"] != inventory[name]["sha256"]
                || expected["bytes"] != inventory[name]["bytes"]
            {
                return Err("Package binaries changed or an upgrade is incomplete; retry after dpkg finishes".into());
            }
        }
        let expected = baseline["source_inventory"].as_object().ok_or("Package source inventory is missing")?;
        for (name, info) in &inventory {
            if name.starts_with("extension/") && expected.get(name) != Some(&info["sha256"]) {
                return Err("Package extension files differ from the release baseline".into());
            }
        }
        if expected.keys().filter(|name| name.starts_with("extension/")).any(|name| !inventory.contains_key(name)) {
            return Err("Package extension payload is incomplete".into());
        }
    }
    let authorization = format!("{id}\n");
    inventory.insert("authorized-extension-id.txt".into(),json!({"sha256":format!("{:x}",Sha256::digest(authorization.as_bytes())),"bytes":authorization.len()}));
    let identity = serde_json::to_vec(&json!({"extension_id":id,"files":inventory}))
        .map_err(|e| e.to_string())?;
    let release_id = format!("{:x}", Sha256::digest(identity));
    let releases = paths.app.join("releases");
    directory(paths, &releases)?;
    let destination = releases.join(&release_id[..24]);
    if destination.exists() {
        verify_release(&destination, id)?;
        return Ok(destination);
    }
    let staging = tempfile::Builder::new()
        .prefix(".staging-")
        .tempdir_in(&releases)
        .map_err(|e| e.to_string())?;
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    for (name, source) in &sources {
        let target = staging.path().join(name);
        fs::create_dir_all(target.parent().unwrap()).map_err(|e| e.to_string())?;
        let mut parent = target.parent().unwrap();
        while parent != staging.path() {
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
            parent = parent.parent().ok_or("Invalid staging path")?;
        }
        fs::copy(source, &target).map_err(|e| e.to_string())?;
        fs::set_permissions(
            &target,
            fs::Permissions::from_mode(if name.starts_with("crx-") {
                0o755
            } else {
                0o644
            }),
        )
        .map_err(|e| e.to_string())?;
        if hash(&target)? != inventory[name]["sha256"] {
            return Err("Payload changed during installation".into());
        }
        File::open(&target)
            .and_then(|file| file.sync_all())
            .map_err(|e| e.to_string())?;
    }
    fs::write(
        staging.path().join("authorized-extension-id.txt"),
        authorization,
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(
        staging.path().join("authorized-extension-id.txt"),
        fs::Permissions::from_mode(0o600),
    )
    .map_err(|e| e.to_string())?;
    atomic_json(
        &staging.path().join("release.json"),
        &json!({"schema_version":1,"version":env!("CARGO_PKG_VERSION"),"extension_id":id,"files":inventory}),
    )?;
    verify_release(staging.path(), id)?;
    fs::rename(staging.path(), &destination).map_err(|e| e.to_string())?;
    File::open(&releases)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(destination)
}

pub fn verify_release(release: &Path, id: &str) -> Result<Value, String> {
    owned(release, true)?;
    let metadata = read_json(&release.join("release.json"))?;
    if metadata["schema_version"] != 1 || metadata["extension_id"] != id {
        return Err("Release metadata identity mismatch".into());
    }
    let files = metadata["files"]
        .as_object()
        .ok_or("Release inventory is missing")?;
    if !files.contains_key("crx-local-host")
        || !files.contains_key("crx-static-worker")
        || !files.contains_key("authorized-extension-id.txt")
        || files.len() > 5000
    {
        return Err("Release inventory is incomplete".into());
    }
    for (name, info) in files {
        let relative = Path::new(name);
        if relative.is_absolute()
            || relative
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return Err("Unsafe release inventory path".into());
        }
        let file = release.join(relative);
        let mut parent = file.parent().ok_or("Invalid inventory path")?;
        while parent != release {
            owned(parent, true)?;
            parent = parent.parent().ok_or("Invalid inventory ancestor")?;
        }
        owned(&file, false)?;
        if hash(&file)? != info["sha256"] {
            return Err(format!("Installed file changed: {name}"));
        }
    }
    if fs::read_to_string(release.join("authorized-extension-id.txt"))
        .map_err(|e| e.to_string())?
        .trim()
        != id
    {
        return Err("Release authorization mismatch".into());
    }
    if files.contains_key("package-baseline.json") {
        let baseline = read_json(&release.join("package-baseline.json"))?;
        if baseline["publisher_signing"] == "openpgp-origin-self-signed-v1" {
            // Retained signed releases are verified against their own recorded
            // version so an upgrade or explicit rollback can cross versions.
            // Signature, publisher pins, paired payload hashes and origin stay
            // mandatory. New package activation still requires this build.
            let version = metadata["version"].as_str().ok_or("Release version is missing")?;
            verify_package_at_version(release, version)?;
        }
    }
    Ok(metadata)
}
fn registration(release: &Path, id: &str) -> Value {
    json!({"name":HOST_NAME,"description":"Local CRX analysis host","path":release.join("crx-local-host"),"type":"stdio","allowed_origins":[format!("chrome-extension://{id}/")]})
}
fn registered_release(paths: &Paths, host: &Path) -> Result<PathBuf, String> {
    let base = paths.app.join("releases");
    let relative = host
        .strip_prefix(&base)
        .map_err(|_| "Host path is outside installed releases")?;
    let parts = relative.components().collect::<Vec<_>>();
    if parts.len() != 2
        || parts
            .iter()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
        || host.file_name().and_then(|name| name.to_str()) != Some("crx-local-host")
    {
        return Err("Invalid installed release path".into());
    }
    owned(&paths.app, true)?;
    owned(&base, true)?;
    Ok(host.parent().ok_or("Invalid release path")?.to_path_buf())
}
fn aliases(paths: &Paths, release: &Path) -> Result<(), String> {
    let temporary = tempfile::Builder::new()
        .prefix(".links-")
        .tempdir_in(&paths.app)
        .map_err(|e| e.to_string())?;
    for name in ["crx-local-host", "crx-static-worker", "crx-setup"] {
        if !release.join(name).is_file() {
            continue;
        }
        let target = paths.app.join(name);
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.uid() != unsafe { libc::geteuid() } || meta.is_dir() {
                return Err("Unsafe CLI alias destination".into());
            }
        }
        symlink(release.join(name), temporary.path().join(name)).map_err(|e| e.to_string())?;
        fs::rename(temporary.path().join(name), target).map_err(|e| e.to_string())?;
    }
    Ok(())
}
fn manifest_identity(manifest: &Value) -> Result<&str, String> {
    if manifest["name"] != HOST_NAME || manifest["type"] != "stdio" {
        return Err("Native registration type mismatch".into());
    }
    let origins = manifest["allowed_origins"]
        .as_array()
        .ok_or("Missing native origins")?;
    if origins.len() != 1 {
        return Err("Native registration must allow exactly one extension".into());
    }
    let id = origins[0]
        .as_str()
        .and_then(|v| v.strip_prefix("chrome-extension://"))
        .and_then(|v| v.strip_suffix('/'))
        .filter(|id| crate::valid_extension_id(id))
        .ok_or("Invalid native extension origin")?;
    Ok(id)
}

pub fn install_from(paths: &Paths, source: &Path, id: &str) -> Result<Value, String> {
    if !crate::valid_extension_id(id) {
        return Err("Invalid extension ID".into());
    }
    directory(paths, &paths.app)?;
    directory(
        paths,
        paths.manifest.parent().ok_or("Invalid manifest path")?,
    )?;
    let _lock = lock_at(paths, true)?;
    let mut previous = if paths.manifest.exists() {
        Some(read_json(&paths.manifest)?)
    } else {
        None
    };
    if let Some(old) = previous.as_mut() {
        let old_id = manifest_identity(old)?.to_owned();
        let old_path = PathBuf::from(old["path"].as_str().ok_or("Missing native host path")?);
        if old_path == paths.app.join("crx-local-host")
            && !fs::symlink_metadata(&old_path)
                .map_err(|e| e.to_string())?
                .file_type()
                .is_symlink()
        {
            let legacy = publish(paths, &paths.app, &old_id)?;
            *old = registration(&legacy, &old_id);
        } else {
            let parent = registered_release(paths, &old_path)?;
            verify_release(&parent, &old_id)?;
        }
    }
    let release = publish(paths, source, id)?;
    let manifest = registration(&release, id);
    if let Some(old) = previous.filter(|old| *old != manifest) {
        atomic_json(&paths.app.join("previous-native-host.json"), &old)?;
    }
    atomic_json(&paths.manifest, &manifest)?;
    let alias_result = aliases(paths, &release);
    Ok(
        json!({"installed":true,"release":release,"host":manifest["path"],"manifest":paths.manifest,
        "extension_id":id,"extension_files":release.join("extension").is_dir(),"extension_enabled":null,
        "cli_aliases_ready":alias_result.is_ok(),"cli_alias_error":alias_result.err(),"reports_preserved":true}),
    )
}

pub fn install(id: &str) -> Result<Value, String> {
    let source = std::env::current_exe().map_err(|e| e.to_string())?;
    install_from(
        &paths()?,
        source.parent().ok_or("Invalid installer location")?,
        id,
    )
}

pub fn inspect() -> Result<Value, String> {
    let paths = paths()?;
    let manifest = read_json(&paths.manifest)?;
    let id = manifest_identity(&manifest)?;
    let host = PathBuf::from(
        manifest["path"]
            .as_str()
            .ok_or("Missing registered host path")?,
    );
    let release = registered_release(&paths, &host)
        .map_err(|_| "Installation uses a legacy or invalid layout; rerun the current installer")?;
    owned(&paths.manifest, false)?;
    let metadata = verify_release(&release, id)?;
    Ok(
        json!({"installed":true,"manifest":paths.manifest,"host":host,"release":release,"extension_id":id,
        "version":metadata["version"],"files_verified":metadata["files"].as_object().map_or(0,|files|files.len()),
        "extension_files":release.join("extension").is_dir(),"integrity":if release.join("package-baseline.json.asc").exists(){"signed midnightcomms manifest and file inventory"}else{"local file inventory; legacy unsigned release"}}),
    )
}

pub fn rollback() -> Result<Value, String> {
    let paths = paths()?;
    directory(&paths, &paths.app)?;
    let _lock = lock_at(&paths, true)?;
    let previous = read_json(&paths.app.join("previous-native-host.json"))?;
    let id = manifest_identity(&previous)?;
    let host = PathBuf::from(previous["path"].as_str().ok_or("Missing rollback host")?);
    let release = registered_release(&paths, &host)?;
    verify_release(&release, id)?;
    let current = read_json(&paths.manifest)?;
    atomic_json(&paths.manifest, &previous)?;
    atomic_json(&paths.app.join("previous-native-host.json"), &current)?;
    aliases(&paths, &release)?;
    Ok(json!({"rolled_back":true,"host":host,"reports_preserved":true}))
}

pub fn repair_registration(dry_run: bool) -> Result<Value, String> {
    // Never infer a new allowed origin from caller data. The current installed
    // release and its authorization file are the only repair source.
    let paths = paths()?;
    let _lock = lock_at(&paths, !dry_run)?;
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let release = registered_release(&paths, &executable)?;
    let id = fs::read_to_string(release.join("authorized-extension-id.txt"))
        .map_err(|e| e.to_string())?;
    verify_release(&release, id.trim())?;
    if let Ok(existing) = read_json(&paths.manifest) {
        if let Some(path) = existing["path"].as_str() {
            let path = Path::new(path);
            if let Ok(active) = registered_release(&paths, path) {
                if active != release
                    && manifest_identity(&existing)
                        .is_ok_and(|id| verify_release(&active, id).is_ok())
                {
                    return Err(
                        "The active release changed. Restart System health before repairing."
                            .into(),
                    );
                }
            }
        }
    }
    let proposed = registration(&release, id.trim());
    if !dry_run {
        directory(&paths, paths.manifest.parent().unwrap())?;
        atomic_json(&paths.manifest, &proposed)?;
    }
    Ok(
        json!({"dry_run":dry_run,"action":"native-registration","path":paths.manifest,"proposed":proposed,"repaired":!dry_run}),
    )
}

pub fn uninstall() -> Result<Value, String> {
    uninstall_from(&paths()?)
}

fn uninstall_from(paths: &Paths) -> Result<Value, String> {
    directory(paths, &paths.app)?;
    let _lock = lock_at(paths, true)?;
    let releases = paths.app.join("releases");
    let mut verified = Vec::new();
    if releases.exists() {
        owned(&releases, true)?;
        for entry in fs::read_dir(&releases).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let name = path.file_name().and_then(|s| s.to_str()).ok_or("Invalid release name")?;
            if name.len() != 24 || !name.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("Unrecognized release directory; no files were removed".into());
            }
            let metadata = read_json(&path.join("release.json"))?;
            let id = metadata["extension_id"].as_str().filter(|id| crate::valid_extension_id(id)).ok_or("Invalid release identity")?;
            let metadata = verify_release(&path, id)?;
            let mut actual = BTreeMap::new();
            collect(&path, &path, &mut actual)?;
            let files = metadata["files"].as_object().ok_or("Missing release inventory")?;
            if actual.len() != files.len() + 1 || actual.keys().any(|name| name != "release.json" && !files.contains_key(name)) {
                return Err("Untracked release files found; no files were removed".into());
            }
            verified.push(path);
        }
    }
    let check_manifest = |path: &Path| -> Result<(), String> {
        let value = read_json(path)?;
        let id = manifest_identity(&value)?;
        let host = PathBuf::from(value["path"].as_str().ok_or("Missing host path")?);
        let release = registered_release(paths, &host)?;
        verify_release(&release, id)?;
        if !verified.contains(&release) {
            return Err("Registration is not owned by this installation".into());
        }
        Ok(())
    };
    let previous = paths.app.join("previous-native-host.json");
    let mut manifests = Vec::new();
    for path in [&paths.manifest, &previous] {
        if fs::symlink_metadata(path).is_ok() {
            check_manifest(path)?;
            manifests.push(path);
        }
    }
    let mut links = Vec::new();
    for name in ["crx-local-host", "crx-static-worker", "crx-setup"] {
        let link = paths.app.join(name);
        if let Ok(info) = fs::symlink_metadata(&link) {
            let target = fs::read_link(&link).map_err(|_| "CLI alias is not a symbolic link; no files were removed")?;
            if info.uid() != unsafe { libc::geteuid() } || !verified.iter().any(|r| target == r.join(name)) {
                return Err("CLI alias is not owned by this installation; no files were removed".into());
            }
            links.push(link);
        }
    }
    // Validate the whole removal plan first. Reports, batch history, catalog,
    // settings and unknown application files are deliberately outside it.
    for path in manifests {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    for link in links {
        fs::remove_file(link).map_err(|e| e.to_string())?;
    }
    for path in &verified {
        fs::remove_dir_all(path).map_err(|e| e.to_string())?;
    }
    Ok(json!({"uninstalled":true,"releases_removed":verified.len(),"reports_preserved":true,
        "report_directory":paths.app,"system_package_removed":false,
        "message":"Per-user runtime and registration removed. Saved reports remain. Use your package manager to remove the system package."}))
}

fn html_escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn write_setup_page(paths: &Paths, installed: &Value) -> Result<PathBuf, String> {
    let release = PathBuf::from(installed["release"].as_str().ok_or("Missing installed release")?);
    let id = installed["extension_id"].as_str().ok_or("Missing extension ID")?;
    verify_release(&release, id)?;
    let extension = html_escape(&release.join("extension").display().to_string());
    let reports = html_escape(&paths.app.join("reports.sqlite3").display().to_string());
    let html = format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Set up CRX Local Analyzer</title><style>
body{{font:17px/1.6 "Ubuntu",sans-serif;background:#101c20;color:#e8f0ed;margin:0}}main{{max-width:800px;margin:48px auto;padding:32px}}h1{{font-size:40px;line-height:1.2}}li{{margin:24px 0}}code{{display:block;padding:12px;background:#16272a;border:1px solid #314c40;border-radius:12px;overflow-wrap:anywhere}}.status{{background:#1a302b;padding:18px;border-radius:14px;color:#b8f4ca}}small{{color:#90aba0}}</style></head><body><main>
<p>MIDNIGHTCOMMS / CRX LOCAL ANALYZER</p><h1>Finish setup in Chrome</h1>
<p class="status">The local analyzer is installed for this account. Your saved reports are preserved.</p>
<ol><li>Open <strong>chrome://extensions</strong> in Google Chrome Stable.</li>
<li>Enable Developer mode, choose <strong>Load unpacked</strong>, and select this folder:<code>{extension}</code></li>
<li>Open CRX Local Analyzer’s <strong>Options → System health</strong>. Run <strong>Check setup</strong>, then <strong>Run offline diagnostics</strong>.</li>
<li>Open <strong>Saved reports</strong> from the extension. Existing reports stay in:<code>{reports}</code></li></ol>
<p>Extension ID: <strong>{id}</strong>. This development package does not enable the extension automatically.</p>
<p>Analysis and diagnostics run locally. Only an explicitly requested CRX download uses Google’s archive service.</p>
<h2>Local commands</h2><code>crx-setup doctor --deep --json</code><p>Remove this account’s runtime and registration while keeping reports:</p><code>crx-setup uninstall --keep-reports</code>
<small>The package manager owns the system files. Per-user activation, repair, upgrade and rollback run without sudo. Use crx-setup verify-package to check a signed release. Public Store distribution is separate.</small>
</main></body></html>"#);
    let page = paths.app.join("setup.html");
    if fs::symlink_metadata(&page).is_ok() {
        owned(&page, false)?;
    }
    let mut temp = tempfile::NamedTempFile::new_in(&paths.app).map_err(|e| e.to_string())?;
    temp.as_file().set_permissions(fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    temp.write_all(html.as_bytes()).map_err(|e| e.to_string())?;
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    temp.persist(&page).map_err(|e| e.to_string())?;
    Ok(page)
}

pub fn setup_page(launch: bool) -> Result<Value, String> {
    let installed = install(crate::DEV_EXTENSION_ID.trim())?;
    let page = write_setup_page(&paths()?, &installed)?;
    let url = url::Url::from_file_path(&page).map_err(|_| "Invalid setup page path")?;
    if launch {
        use std::process::{Command, Stdio};
        Command::new("/opt/google/chrome/google-chrome")
            .args(["--new-tab", url.as_str()])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|e| format!("Setup page saved at {}. Open it in Chrome: {e}", page.display()))?;
    }
    Ok(json!({"setup_page":page,"url":url.as_str(),"browser_started":launch,"installed":installed}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_policy_is_limited_to_this_extension_and_offline_source() {
        let url="file:///usr/lib/crx-local-analyzer/chrome-package/updates.xml";
        let policy=chrome_install_policy(url,Some("0.2.0.14")).unwrap();
        let settings=policy["ExtensionSettings"].as_object().unwrap();
        assert_eq!(settings.len(),1);
        let own=&settings[crate::PACKAGED_EXTENSION_ID.trim()];
        assert_eq!(own["installation_mode"],"force_installed");
        assert_eq!(own["update_url"],url);
        assert_eq!(own["override_update_url"],true);
        assert_eq!(own["minimum_version_required"],"0.2.0.14");
        assert!(chrome_install_policy(url,None).unwrap()["ExtensionSettings"][crate::PACKAGED_EXTENSION_ID.trim()].get("minimum_version_required").is_none());
        for version in ["", "1.2", "1.2.3.65536", "1.2.3.x", "1.2.3.-1"] {assert!(chrome_install_policy(url,Some(version)).is_err());}
        for url in ["https://example.test/updates.xml", "http://localhost:48739/updates.xml", "file:///tmp/updates.xml", "http://127.0.0.1:48739/updates.xml"] {
            assert!(chrome_install_policy(url,Some("0.2.0.14")).is_err());
        }
    }
    #[test]
    fn chrome_snapshot_detects_removal_without_claiming_a_live_connection() {
        let id=crate::PACKAGED_EXTENSION_ID.trim();
        let preferences=json!({"extensions":{"external_uninstalls":[id]}});
        let found=chrome_profile_record("Default",&preferences,&Value::Null);
        assert_eq!(found["status"],"removed_in_chrome");
        assert_eq!(found["browser_connection_verified"],false);
        let ghost=json!({"extensions":{"external_uninstalls":[id],"settings":{(id):{}}}});
        assert_eq!(chrome_profile_record("Default",&ghost,&Value::Null)["status"],"removed_in_chrome");
        let secure=json!({"extensions":{"settings":{(id):{"manifest":{"version":"0.2.0.12"}}}}});
        assert_eq!(chrome_profile_record("Default",&Value::Null,&secure)["recorded_version"],"0.2.0.12");
        assert_eq!(chrome_profile_record("Default",&preferences,&secure)["status"],"conflicting_snapshot");
        assert_eq!(chrome_profile_record("Default",&json!({"extensions":{"external_uninstalls":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}}),&Value::Null)["status"],"not_detected");
    }
    #[test]
    fn chrome_snapshot_is_read_only_and_rejects_links() {
        let (_root,paths,_source)=fixture();
        let profile=paths.manifest.parent().unwrap().parent().unwrap().join("Default");
        fs::create_dir_all(&profile).unwrap();
        let file=profile.join("Preferences");
        let original=json!({"extensions":{"external_uninstalls":[crate::PACKAGED_EXTENSION_ID.trim()]}}).to_string();
        fs::write(&file,&original).unwrap();
        assert_eq!(chrome_profile_snapshots(&paths)[0]["status"],"removed_in_chrome");
        assert_eq!(fs::read_to_string(&file).unwrap(),original);
        fs::rename(&file,profile.join("original.json")).unwrap();
        symlink("original.json",&file).unwrap();
        assert_eq!(chrome_profile_snapshots(&paths)[0]["status"],"unreadable");
    }
    fn fixture() -> (tempfile::TempDir, Paths, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let paths = Paths {
            home: root.path().to_path_buf(),
            app: root.path().join("app"),
            manifest: root.path().join("chrome/native/host.json"),
        };
        let source = root.path().join("payload");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("crx-local-host"), b"host-one").unwrap();
        fs::write(source.join("crx-static-worker"), b"worker-one").unwrap();
        fs::create_dir_all(source.join("extension/nested")).unwrap();
        fs::write(source.join("extension/nested/manifest.json"), b"{}").unwrap();
        (root, paths, source)
    }
    #[test]
    fn publishes_matched_versions_preserves_reports_and_keeps_previous_release() {
        let (_root, paths, source) = fixture();
        let id = crate::DEV_EXTENSION_ID.trim();
        let first = install_from(&paths, &source, id).unwrap();
        let release = PathBuf::from(first["release"].as_str().unwrap());
        assert!(verify_release(&release, id).is_ok());
        assert!(release.join("extension/nested/manifest.json").is_file());
        fs::write(paths.app.join("reports.sqlite3"), b"preserved user data").unwrap();
        fs::write(source.join("crx-local-host"), b"host-two").unwrap();
        let second = install_from(&paths, &source, id).unwrap();
        assert_ne!(first["release"], second["release"]);
        assert_eq!(
            fs::read(paths.app.join("reports.sqlite3")).unwrap(),
            b"preserved user data"
        );
        let previous = read_json(&paths.app.join("previous-native-host.json")).unwrap();
        assert_eq!(previous["path"], first["host"]);
        assert_eq!(
            fs::read(release.join("crx-local-host")).unwrap(),
            b"host-one"
        );
        let current = read_json(&paths.manifest).unwrap();
        assert_eq!(current["path"], second["host"]);
        assert_eq!(
            current["allowed_origins"],
            json!([format!("chrome-extension://{id}/")])
        );
    }
    #[test]
    fn rejects_symlinks_and_changed_payload_without_switching_registration() {
        let (_root, paths, source) = fixture();
        let id = crate::DEV_EXTENSION_ID.trim();
        let first = install_from(&paths, &source, id).unwrap();
        let original = fs::read(&paths.manifest).unwrap();
        fs::remove_file(source.join("crx-static-worker")).unwrap();
        symlink("crx-local-host", source.join("crx-static-worker")).unwrap();
        assert!(install_from(&paths, &source, id).is_err());
        assert_eq!(fs::read(&paths.manifest).unwrap(), original);
        let release = PathBuf::from(first["release"].as_str().unwrap());
        fs::write(release.join("crx-local-host"), b"changed").unwrap();
        assert!(verify_release(&release, id).is_err());
        assert!(registered_release(
            &paths,
            &paths.app.join("releases/../../outside/crx-local-host")
        )
        .is_err());
    }
    #[test]
    fn setup_lock_prevents_overlapping_activation() {
        let (_root, paths, source) = fixture();
        directory(&paths, &paths.app).unwrap();
        let _shared = lock_at(&paths, false).unwrap();
        assert!(
            install_from(&paths, &source, crate::DEV_EXTENSION_ID.trim())
                .unwrap_err()
                .contains("running")
        );
    }
    #[test]
    fn migrates_legacy_pair_before_replacing_compatibility_links() {
        let (_root, paths, source) = fixture();
        let id = crate::DEV_EXTENSION_ID.trim();
        directory(&paths, &paths.app).unwrap();
        directory(&paths, paths.manifest.parent().unwrap()).unwrap();
        fs::write(paths.app.join("crx-local-host"), b"legacy-host").unwrap();
        fs::write(paths.app.join("crx-static-worker"), b"legacy-worker").unwrap();
        atomic_json(&paths.manifest, &registration(&paths.app, id)).unwrap();
        install_from(&paths, &source, id).unwrap();
        let previous = read_json(&paths.app.join("previous-native-host.json")).unwrap();
        let old = PathBuf::from(previous["path"].as_str().unwrap());
        assert_ne!(old, paths.app.join("crx-local-host"));
        assert_eq!(fs::read(old).unwrap(), b"legacy-host");
    }
    #[test]
    fn uninstall_preserves_reports_and_rejects_unknown_files_before_removal() {
        let (_root, paths, source) = fixture();
        let first = install_from(&paths, &source, crate::DEV_EXTENSION_ID.trim()).unwrap();
        let db = paths.app.join("reports.sqlite3");
        fs::write(&db, b"saved reports and batch history").unwrap();
        let archives=paths.app.join("archives");fs::create_dir(&archives).unwrap();
        fs::write(archives.join("kept.crx"),b"saved original archive").unwrap();
        let release = PathBuf::from(first["release"].as_str().unwrap());
        let extra = release.join("untracked.txt");
        fs::write(&extra, b"keep this").unwrap();
        assert!(uninstall_from(&paths).unwrap_err().contains("Untracked"));
        assert!(paths.manifest.exists());
        assert!(release.exists());
        fs::remove_file(extra).unwrap();
        let result = uninstall_from(&paths).unwrap();
        assert_eq!(result["releases_removed"], 1);
        assert!(!paths.manifest.exists());
        assert!(!release.exists());
        assert_eq!(fs::read(db).unwrap(), b"saved reports and batch history");
        assert_eq!(fs::read(archives.join("kept.crx")).unwrap(),b"saved original archive");
        assert_eq!(uninstall_from(&paths).unwrap()["releases_removed"], 0);
    }
    #[test]
    fn uninstall_does_not_follow_foreign_aliases_or_run_during_analysis() {
        let (_root, paths, source) = fixture();
        install_from(&paths, &source, crate::DEV_EXTENSION_ID.trim()).unwrap();
        let _shared = lock_at(&paths, false).unwrap();
        assert!(uninstall_from(&paths).unwrap_err().contains("running"));
        drop(_shared);
        let link = paths.app.join("crx-static-worker");
        fs::remove_file(&link).unwrap();
        symlink("/etc/passwd", link).unwrap();
        assert!(uninstall_from(&paths).is_err());
        assert!(paths.manifest.exists());
    }
    #[test]
    fn setup_guide_is_inert_and_escapes_local_paths() {
        let (_root, mut paths, source) = fixture();
        paths.app = paths.home.join("app<&\"'");
        let installed = install_from(&paths, &source, crate::DEV_EXTENSION_ID.trim()).unwrap();
        let page = write_setup_page(&paths, &installed).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(html.contains("app&lt;&amp;&quot;&#39;"));
        assert!(!html.contains("<script"));
        assert!(html.contains("default-src 'none'"));
        assert_eq!(fs::metadata(page).unwrap().mode() & 0o777, 0o600);
    }
    #[test]
    fn package_baseline_rejects_mixed_upgrade_files_before_switching_registration() {
        let (_root, paths, source) = fixture();
        let id = crate::DEV_EXTENSION_ID.trim();
        fs::write(source.join("crx-setup"), b"setup-one").unwrap();
        let mut binaries = serde_json::Map::new();
        for name in ["crx-local-host", "crx-static-worker", "crx-setup"] {
            let file = source.join(name);
            binaries.insert(name.into(),json!({"sha256":hash(&file).unwrap(),"bytes":fs::metadata(file).unwrap().len()}));
        }
        let baseline=json!({"schema_version":1,"extension_id":id,"upstream_version":env!("CARGO_PKG_VERSION"),
            "binary_inventory":binaries,"source_inventory":{"extension/nested/manifest.json":hash(&source.join("extension/nested/manifest.json")).unwrap()}});
        fs::write(source.join("package-baseline.json"),serde_json::to_vec(&baseline).unwrap()).unwrap();
        install_from(&paths,&source,id).unwrap();
        let registered=fs::read(&paths.manifest).unwrap();
        fs::write(source.join("crx-static-worker"),b"worker-two").unwrap();
        assert!(install_from(&paths,&source,id).unwrap_err().contains("upgrade is incomplete"));
        assert_eq!(fs::read(&paths.manifest).unwrap(),registered);
        fs::write(source.join("crx-static-worker"),b"worker-one").unwrap();
        fs::write(source.join("extension/untracked.js"),b"unexpected").unwrap();
        assert!(install_from(&paths,&source,id).unwrap_err().contains("extension files differ"));
        assert_eq!(fs::read(&paths.manifest).unwrap(),registered);
    }
}
