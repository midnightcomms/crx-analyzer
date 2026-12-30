//! Versioned offline bundles. ZIP/JSON restoration is validated in a networkless
//! process with only its private staging directory writable; live data is merged later.
use crate::{
    library_fs as local,
    report_store::{self, ReportStore},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};
const MAX_BUNDLE: u64 = 4 * 1024 * 1024 * 1024;
const MAX_EXPANDED: u64 = 8 * 1024 * 1024 * 1024;
const CHUNK: usize = 192 * 1024;
const TABLES: &[(&str, &str)] = &[
    (
        "catalog_meta",
        "id,source_url,captured_at_ms,imported_at_ms,item_count",
    ),
    ("catalog_items", "rank,extension_id,name,users,publisher"),
    ("jobs", "id,created_at_ms"),
    (
        "job_items",
        "job_id,item_index,item_json,report_id,state,error,claimed_at_ms",
    ),
];
fn hash_file(p: &Path) -> Result<(String, u64), String> {
    let mut f = local::file(p, false, false)?;
    let mut h = Sha256::new();
    let mut n = 0;
    let mut b = [0u8; 65536];
    loop {
        let c = f.read(&mut b).map_err(|e| e.to_string())?;
        if c == 0 {
            break;
        }
        n += c as u64;
        h.update(&b[..c]);
    }
    Ok((format!("{:x}", h.finalize()), n))
}
fn prefs(v: &Value) -> Value {
    json!({"reportView":if v["reportView"]=="technical"{"technical"}else{"overview"},"dateFormat":if v["dateFormat"]=="utc"{"utc"}else{"local"}})
}
fn entry<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    name: &str,
    mut source: impl Read,
    manifest: &mut Vec<Value>,
    remaining: &mut u64,
) -> Result<(), String> {
    if manifest.len() >= 100_000 {
        return Err("Backup exceeds the 100,000-entry limit".into());
    }
    zip.start_file(
        name,
        SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(0o600),
    )
    .map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    let mut n = 0u64;
    let mut b = [0u8; 65536];
    loop {
        let c = source.read(&mut b).map_err(|e| e.to_string())?;
        if c == 0 {
            break;
        }
        *remaining = remaining
            .checked_sub(c as u64)
            .ok_or("Backup exceeds the 4 GiB streaming limit")?;
        n += c as u64;
        h.update(&b[..c]);
        zip.write_all(&b[..c]).map_err(|e| e.to_string())?;
    }
    manifest.push(json!({"name":name,"bytes":n,"sha256":format!("{:x}",h.finalize())}));
    Ok(())
}
pub fn create(data: &Value) -> Result<Value, String> {
    let include = data["include_archives"]
        .as_bool()
        .ok_or("Choose whether to include saved CRXs")?;
    let store = ReportStore::open_default()?;
    let area = local::area("backups")?;
    let id = local::token()?;
    let destination = area.join(format!("{id}.crxbackup"));
    let raw: i64 = store
        .connection()
        .query_row(
            "SELECT coalesce(sum(length(CAST(report_json AS BLOB))),0) FROM reports",
            [],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let history:i64=store.connection().query_row("SELECT coalesce(sum(length(CAST(item_json AS BLOB))+length(CAST(coalesce(error,'') AS BLOB))+160),0) FROM job_items",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    let mut estimate = (raw as u64)
        .saturating_add((history as u64).saturating_mul(2))
        .saturating_add(16 * 1024 * 1024);
    let mut archives = Vec::new();
    if include {
        let dir = local::root()?.join("archives");
        if dir.exists() {
            local::private_dir(&dir)?;
            for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
                let e = e.map_err(|e| e.to_string())?;
                let name = e.file_name().to_string_lossy().to_string();
                if let Some(h) = name.strip_suffix(".crx") {
                    if valid_hash(h) {
                        let file =
                            crate::archive_store::open(h)?.ok_or("Saved archive disappeared")?;
                        let bytes = file.metadata().map_err(|e| e.to_string())?.len();
                        estimate = estimate.checked_add(bytes).ok_or("Backup size overflow")?;
                        archives.push((h.to_string(), file));
                    }
                }
            }
        }
    }
    if estimate > MAX_BUNDLE - 16 * 1024 * 1024 {
        return Err("Backup exceeds the 4 GiB bundle limit. Create a report-only backup or free selected archives first.".into());
    }
    local::require_space(estimate)?;
    let mut temp = tempfile::NamedTempFile::new_in(&area).map_err(|e| e.to_string())?;
    let mut z = ZipWriter::new(temp.as_file_mut());
    let mut files = Vec::new();
    let mut remaining = MAX_BUNDLE - 64 * 1024 * 1024;
    let conn = store.connection();
    conn.execute_batch("BEGIN").map_err(|e| e.to_string())?;
    let output: Result<(i64, usize), String> = (|| {
        let mut stmt = conn
            .prepare("SELECT id,report_json FROM reports ORDER BY id")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut reports = 0;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let id: String = row.get(0).map_err(|e| e.to_string())?;
            let raw: String = row.get(1).map_err(|e| e.to_string())?;
            entry(
                &mut z,
                &format!("reports/{id}.json"),
                raw.as_bytes(),
                &mut files,
                &mut remaining,
            )?;
            reports += 1;
        }
        for (table, cols) in TABLES {
            let mut state = tempfile::tempfile().map_err(|e| e.to_string())?;
            let mut stmt = conn
                .prepare(&format!("SELECT {cols} FROM {table} ORDER BY 1,2"))
                .map_err(|e| e.to_string())?;
            let width = stmt.column_count();
            let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
            while let Some(row) = rows.next().map_err(|e| e.to_string())? {
                let mut values = Vec::new();
                for i in 0..width {
                    use rusqlite::types::ValueRef;
                    values.push(match row.get_ref(i).map_err(|e| e.to_string())? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(v) => json!(v),
                        ValueRef::Text(v) => {
                            json!(std::str::from_utf8(v).map_err(|e| e.to_string())?)
                        }
                        _ => return Err("Unsupported library state value".into()),
                    });
                }
                serde_json::to_writer(&mut state, &values).map_err(|e| e.to_string())?;
                state.write_all(b"\n").map_err(|e| e.to_string())?;
            }
            if state.metadata().map_err(|e| e.to_string())?.len() > 64 * 1024 * 1024 {
                return Err("Batch/catalog history exceeds the 64 MiB backup table limit".into());
            }
            state.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            entry(
                &mut z,
                &format!("state/{table}.jsonl"),
                state,
                &mut files,
                &mut remaining,
            )?;
        }
        entry(
            &mut z,
            "storage-policy.json",
            serde_json::to_vec(&crate::storage_manager::policy(&json!({}))?)
                .map_err(|e| e.to_string())?
                .as_slice(),
            &mut files,
            &mut remaining,
        )?;
        entry(
            &mut z,
            "preferences.json",
            serde_json::to_vec(&prefs(&data["preferences"]))
                .map_err(|e| e.to_string())?
                .as_slice(),
            &mut files,
            &mut remaining,
        )?;
        for (h, mut file) in archives {
            file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            entry(
                &mut z,
                &format!("archives/{h}.crx"),
                file,
                &mut files,
                &mut remaining,
            )?;
        }
        let manifest = json!({"format":"crx-local-library","schema_version":1,"created_at_ms":report_store::now_ms(),"include_archives":include,"reports":reports,"files":files});
        let size = files
            .iter()
            .map(|v| v["bytes"].as_u64().unwrap_or(MAX_EXPANDED))
            .sum::<u64>();
        if size > MAX_BUNDLE - 16 * 1024 * 1024 {
            return Err("Backup exceeds 4 GiB limit".into());
        }
        z.start_file(
            "manifest.json",
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
        )
        .map_err(|e| e.to_string())?;
        let manifest_raw = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
        if manifest_raw.len() > 32 * 1024 * 1024 {
            return Err("Backup inventory exceeds limit".into());
        }
        z.write_all(&manifest_raw).map_err(|e| e.to_string())?;
        Ok((
            reports,
            manifest["files"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|v| {
                    v["name"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("archives/"))
                })
                .count(),
        ))
    })();
    let _ = conn.execute_batch("ROLLBACK");
    let (reports, archive_count) = output?;
    z.finish().map_err(|e| e.to_string())?;
    if temp.as_file().metadata().map_err(|e| e.to_string())?.len() > MAX_BUNDLE {
        return Err("Backup exceeds 4 GiB limit".into());
    }
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    temp.persist_noclobber(&destination)
        .map_err(|e| e.to_string())?;
    std::fs::File::open(destination.parent().ok_or("Invalid backup path")?)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| e.to_string())?;
    let (hash, bytes) = hash_file(&destination)?;
    Ok(
        json!({"id":id,"filename":destination.file_name().unwrap().to_string_lossy(),"path":destination,"sha256":hash,"bytes":bytes,"reports":reports,"archives":archive_count}),
    )
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn incoming(id: &str) -> Result<PathBuf, String> {
    local::valid_token(id)?;
    Ok(local::area("restore-staging")?.join(id))
}
pub fn upload_start(data: &Value) -> Result<Value, String> {
    let bytes = data["bytes"]
        .as_u64()
        .filter(|n| *n > 0 && *n <= MAX_BUNDLE)
        .ok_or("Backup must be between 1 byte and 4 GiB")?;
    local::require_space(bytes.saturating_mul(2))?;
    let id = local::token()?;
    let p = incoming(&id)?;
    fs::create_dir(&p).map_err(|e| format!("Cannot create a new restore workspace: {e}"))?;
    local::private_dir(&p)?;
    local::file(&p.join("bundle.crxbackup"), true, true)?;
    local::atomic_json(
        &p.join("upload.json"),
        &json!({"bytes":bytes,"received":0,"complete":false,"created_at_ms":report_store::now_ms()}),
    )?;
    Ok(json!({"id":id,"chunk_bytes":CHUNK}))
}
pub fn upload_status(data: &Value) -> Result<Value, String> {
    let p = incoming(data["id"].as_str().ok_or("Missing restore ID")?)?;
    local::read_json(&p.join("upload.json"), 4096)
}
pub fn upload_chunk(data: &Value) -> Result<Value, String> {
    let id = data["id"].as_str().ok_or("Missing restore ID")?;
    let p = incoming(id)?;
    let _lock = local::lock(&p.join("transfer.lock"), true, false)?;
    let mut meta = local::read_json(&p.join("upload.json"), 4096)?;
    if meta["complete"] == true {
        return Err("This backup upload is already complete".into());
    }
    let text = data["base64"]
        .as_str()
        .filter(|s| s.len() <= CHUNK * 4 / 3 + 4)
        .ok_or("Invalid backup chunk")?;
    let bytes = STANDARD
        .decode(text)
        .map_err(|_| "Invalid base64 backup chunk")?;
    let offset = data["offset"].as_u64().ok_or("Missing chunk offset")?;
    let mut file = local::file(&p.join("bundle.crxbackup"), true, false)?;
    if bytes.is_empty()
        || bytes.len() > CHUNK
        || offset != file.metadata().map_err(|e| e.to_string())?.len()
        || offset != meta["received"].as_u64().unwrap_or(u64::MAX)
        || offset + bytes.len() as u64 > meta["bytes"].as_u64().unwrap_or(0)
    {
        return Err("Backup chunk does not match the expected offset or size".into());
    }
    file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    meta["received"] = json!(offset + bytes.len() as u64);
    local::atomic_json(&p.join("upload.json"), &meta)?;
    Ok(json!({"received":meta["received"]}))
}
pub fn preview(data: &Value) -> Result<Value, String> {
    let id = data["id"].as_str().ok_or("Missing restore ID")?;
    let p = incoming(id)?;
    let _lock = local::lock(&p.join("transfer.lock"), true, false)?;
    let mut meta = local::read_json(&p.join("upload.json"), 4096)?;
    if meta["received"] != meta["bytes"] {
        return Err("Backup upload is incomplete".into());
    }
    meta["complete"] = json!(true);
    local::atomic_json(&p.join("upload.json"), &meta)?;
    let host = std::env::current_exe().map_err(|e| e.to_string())?;
    let worker = host.with_file_name("crx-static-worker");
    let mut command = Command::new("/usr/bin/bwrap");
    command
        .args([
            "--die-with-parent",
            "--unshare-all",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--dir",
            "/input",
            "--ro-bind",
        ])
        .arg(host)
        .arg("/input/crx-local-host")
        .arg("--ro-bind")
        .arg(worker)
        .args(["/input/crx-static-worker", "--bind"])
        .arg(&p)
        .args([
            "/work",
            "--tmpfs",
            "/tmp",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--setenv",
            "HOME",
            "/work",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--chdir",
            "/work",
            "--",
            "/input/crx-local-host",
            "--validate-backup",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            command.process_group(0);
            command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 1024 * 1024 * 1024,
                    rlim_max: 1024 * 1024 * 1024,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let cpu = libc::rlimit {
                    rlim_cur: 180,
                    rlim_max: 181,
                };
                if libc::setrlimit(libc::RLIMIT_CPU, &cpu) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let _ = crate::dynamic::execute(command, Duration::from_secs(240), None).map_err(|e| {
        e.replace("Offline Chrome analysis", "Backup validation")
            .replace("Dynamic runner", "Backup validator")
    })?;
    let staged = ReportStore::open_at(&p.join("staged.sqlite3"))?;
    let live = ReportStore::open_default()?;
    let counts = merge_counts(&live, &staged)?;
    let validated = local::read_json(&p.join("validated.json"), 32 * 1024 * 1024)?;
    let token = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&json!({"counts":counts,"bundle":validated["bundle_sha256"]}))
                .map_err(|e| e.to_string())?
        )
    );
    let plan = json!({"id":id,"preview_hash":token,"counts":counts,"include_archives":validated["include_archives"],"archives":validated["archives"].as_array().map_or(0,|v|v.len()),"preferences":validated["preferences"],"bundle_sha256":validated["bundle_sha256"]});
    local::atomic_json(&p.join("preview.json"), &plan)?;
    Ok(plan)
}
fn merge_counts(live: &ReportStore, stage: &ReportStore) -> Result<Value, String> {
    let mut add = 0;
    let mut same = 0;
    let mut conflict = 0;
    let mut q = stage
        .connection()
        .prepare("SELECT id,report_json FROM reports")
        .map_err(|e| e.to_string())?;
    let mut rows = q.query([]).map_err(|e| e.to_string())?;
    while let Some(r) = rows.next().map_err(|e| e.to_string())? {
        let id: String = r.get(0).map_err(|e| e.to_string())?;
        let text: String = r.get(1).map_err(|e| e.to_string())?;
        if live.has(&id)? {
            if serde_json::from_str::<Value>(&text).map_err(|e| e.to_string())? == live.get(&id)? {
                same += 1
            } else {
                conflict += 1
            }
        } else {
            add += 1
        }
    }
    Ok(
        json!({"reports_to_add":add,"identical_reports_kept":same,"conflicting_reports_kept":conflict}),
    )
}
fn read_entry(zip: &mut ZipArchive<File>, name: &str, limit: u64) -> Result<Vec<u8>, String> {
    let mut f = zip.by_name(name).map_err(|e| e.to_string())?;
    if f.size() > limit {
        return Err(format!("Backup entry exceeds limit: {name}"));
    }
    let mut data = Vec::new();
    Read::by_ref(&mut f)
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > limit {
        return Err("Backup entry exceeds its read limit".into());
    }
    Ok(data)
}
fn state_rows(zip: &mut ZipArchive<File>, name: &str) -> Result<Vec<Vec<Value>>, String> {
    let file = zip.by_name(name).map_err(|e| e.to_string())?;
    if file.size() > 64 * 1024 * 1024 {
        return Err("Backup job history exceeds the 64 MiB table limit".into());
    }
    let mut reader = BufReader::new(file);
    let mut rows = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take(65537)
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if n > 65536 || !line.ends_with('\n') {
            return Err("Backup state row exceeds limit".into());
        }
        rows.push(serde_json::from_str(&line).map_err(|e| e.to_string())?);
        if rows.len() > 1_000_000 {
            return Err("Backup contains too much batch history".into());
        }
    }
    Ok(rows)
}
fn text(v: &Value, max: usize) -> Result<&str, String> {
    v.as_str()
        .filter(|s| !s.is_empty() && s.len() <= max)
        .ok_or("Invalid backup state text".into())
}
fn id(v: &Value) -> Result<&str, String> {
    let s = text(v, 36)?;
    local::valid_token(s)?;
    Ok(s)
}
/// Only invoked as a CLI inside the restricted restore process, never with a browser path.
pub fn validate_inside() -> Result<Value, String> {
    let work = Path::new("/work");
    if std::env::var("HOME").unwrap_or_default() != "/work"
        || !fs::read_to_string("/proc/net/dev")
            .map_err(|e| e.to_string())?
            .lines()
            .filter(|s| s.contains(':'))
            .all(|s| s.trim().starts_with("lo:"))
    {
        return Err("Restore validation requires the offline workspace".into());
    }
    let path = work.join("bundle.crxbackup");
    let (bundle_sha, _) = hash_file(&path)?;
    let mut zip = ZipArchive::new(local::file(&path, false, false)?).map_err(|e| e.to_string())?;
    if zip.len() > 200_010 {
        return Err("Backup has too many entries".into());
    }
    let mut names = HashSet::new();
    let mut total = 0u64;
    for i in 0..zip.len() {
        let f = zip.by_index(i).map_err(|e| e.to_string())?;
        let name = f.name().map_err(|e| e.to_string())?.into_owned();
        if !names.insert(name.clone())
            || name.contains("..")
            || name.contains('\\')
            || name.starts_with('/')
            || f.is_dir()
            || f.unix_mode()
                .is_some_and(|m| !matches!(m & 0o170000, 0 | 0o100000))
        {
            return Err("Unsafe or duplicate backup path".into());
        }
        total = total.checked_add(f.size()).ok_or("Backup size overflow")?;
        if total > MAX_EXPANDED {
            return Err("Backup expands beyond 8 GiB".into());
        }
    }
    let manifest: Value =
        serde_json::from_slice(&read_entry(&mut zip, "manifest.json", 32 * 1024 * 1024)?)
            .map_err(|e| e.to_string())?;
    if manifest["format"] != "crx-local-library" || manifest["schema_version"] != 1 {
        return Err("Unsupported backup format".into());
    }
    if !manifest["include_archives"].is_boolean() {
        return Err("Invalid backup archive option".into());
    }
    let files = manifest["files"]
        .as_array()
        .ok_or("Missing backup inventory")?;
    if files.len() + 1 != zip.len() {
        return Err("Backup contains unlisted files".into());
    }
    let mut listed = HashSet::new();
    for item in files {
        let name = text(&item["name"], 150)?;
        if !listed.insert(name.to_string())
            || !names.contains(name)
            || !valid_hash(text(&item["sha256"], 64)?)
        {
            return Err("Invalid backup inventory".into());
        }
        let limit = if name.starts_with("archives/") {
            100 * 1024 * 1024
        } else if name.starts_with("reports/") {
            950_000
        } else if name.starts_with("state/") {
            64 * 1024 * 1024
        } else {
            65536
        };
        let mut f = zip.by_name(name).map_err(|e| e.to_string())?;
        if f.size() > limit || Some(f.size()) != item["bytes"].as_u64() {
            return Err("Backup inventory size mismatch".into());
        }
        let mut hash = Sha256::new();
        let mut b = [0u8; 65536];
        let mut actual = 0u64;
        loop {
            let n = f.read(&mut b).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            actual += n as u64;
            if actual > limit || Some(actual) > item["bytes"].as_u64() {
                return Err("Backup entry expands beyond its declared size".into());
            }
            hash.update(&b[..n]);
        }
        if Some(actual) != item["bytes"].as_u64() {
            return Err("Backup actual size differs from its inventory".into());
        }
        if format!("{:x}", hash.finalize()) != item["sha256"] {
            return Err("Backup integrity check failed".into());
        }
    }
    for suffix in ["staged.sqlite3", "staged.sqlite3-wal", "staged.sqlite3-shm"] {
        let p = work.join(suffix);
        if p.exists() {
            fs::remove_file(p).map_err(|e| e.to_string())?;
        }
    }
    let mut stage = ReportStore::open_at(&work.join("staged.sqlite3"))?;
    let archives = work.join("verified-archives");
    local::private_dir(&archives)?;
    let mut inventory = Vec::new();
    let mut reports = 0;
    for name in &names {
        if let Some(report_id) = name
            .strip_prefix("reports/")
            .and_then(|s| s.strip_suffix(".json"))
        {
            local::valid_token(report_id)?;
            let raw = read_entry(&mut zip, name, 950_000)?;
            let report: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            stage.save(report_id, &report)?;
            stage
                .connection()
                .execute(
                    "UPDATE reports SET report_json=?1 WHERE id=?2",
                    rusqlite::params![
                        std::str::from_utf8(&raw).map_err(|e| e.to_string())?,
                        report_id
                    ],
                )
                .map_err(|e| e.to_string())?;
            reports += 1;
        } else if let Some(h) = name
            .strip_prefix("archives/")
            .and_then(|s| s.strip_suffix(".crx"))
        {
            if !valid_hash(h) {
                return Err("Invalid saved archive name".into());
            }
            let target = archives.join(format!("{h}.crx"));
            let mut source = zip.by_name(name).map_err(|e| e.to_string())?;
            let mut f = local::file(&target, true, true)?;
            f.set_len(0).map_err(|e| e.to_string())?;
            std::io::copy(&mut source, &mut f).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            let (hash, bytes) = hash_file(&target)?;
            if hash != h {
                return Err("Saved archive hash differs from its name".into());
            }
            let proof = crate::worker::verify_archive(&target)?;
            inventory.push(json!({"sha256":h,"bytes":bytes,"extension_id":proof["extension_id"]}));
        } else if name != "manifest.json"
            && name != "preferences.json"
            && name != "storage-policy.json"
            && !TABLES
                .iter()
                .any(|(table, _)| name == &format!("state/{table}.jsonl"))
        {
            return Err("Unsupported backup entry".into());
        }
    }
    if manifest["include_archives"] == false && !inventory.is_empty() {
        return Err("Backup contains undeclared saved archives".into());
    }
    if manifest["reports"] != reports {
        return Err("Backup report count mismatch".into());
    }
    let metas = state_rows(&mut zip, "state/catalog_meta.jsonl")?;
    let items = state_rows(&mut zip, "state/catalog_items.jsonl")?;
    if metas.len() > 1 || items.len() > 1000 {
        return Err("Invalid backup catalog size".into());
    }
    if let Some(meta) = metas.first() {
        if meta.len() != 5 || meta[0] != 1 {
            return Err("Invalid catalog metadata".into());
        }
        let mut catalog = Vec::new();
        for row in items {
            if row.len() != 5 {
                return Err("Invalid catalog row".into());
            }
            catalog.push(
                json!({"rank":row[0],"id":row[1],"name":row[2],"users":row[3],"publisher":row[4]}),
            );
        }
        if meta[4] != catalog.len() {
            return Err("Catalog count differs from metadata".into());
        }
        if meta[3].as_i64().is_none_or(|n| n <= 0) {
            return Err("Invalid catalog import timestamp".into());
        }
        stage.import_catalog(
            text(&meta[1], 2048)?,
            meta[2].as_i64().ok_or("Invalid catalog timestamp")?,
            &catalog,
        )?;
        stage
            .connection()
            .execute(
                "UPDATE catalog_meta SET imported_at_ms=?1 WHERE id=1",
                [meta[3].as_i64()],
            )
            .map_err(|e| e.to_string())?;
    } else if !items.is_empty() {
        return Err("Catalog metadata missing".into());
    }
    for row in state_rows(&mut zip, "state/jobs.jsonl")? {
        if row.len() != 2 || row[1].as_i64().is_none_or(|n| n <= 0) {
            return Err("Invalid batch row".into());
        }
        stage
            .connection()
            .execute(
                "INSERT INTO jobs(id,created_at_ms) VALUES(?1,?2)",
                rusqlite::params![id(&row[0])?, row[1].as_i64()],
            )
            .map_err(|e| e.to_string())?;
    }
    for row in state_rows(&mut zip, "state/job_items.jsonl")? {
        if row.len() != 7
            || row[1].as_i64().is_none_or(|n| !(0..1000).contains(&n))
            || !matches!(
                row[4].as_str(),
                Some("pending" | "running" | "complete" | "failed")
            )
            || (!row[5].is_null() && row[5].as_str().is_none_or(|s| s.len() > 32768))
            || (!row[6].is_null() && !row[6].is_i64())
        {
            return Err("Invalid batch item".into());
        }
        let item_text = text(&row[2], 2000)?;
        let item: Value = serde_json::from_str(item_text).map_err(|e| e.to_string())?;
        if !crate::valid_extension_id(text(&item["id"], 32)?) || text(&item["name"], 200).is_err() {
            return Err("Invalid batch extension".into());
        }
        stage.connection().execute("INSERT INTO job_items(job_id,item_index,item_json,report_id,state,error,claimed_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7)",rusqlite::params![id(&row[0])?,row[1].as_i64(),item_text,id(&row[3])?,row[4].as_str(),row[5].as_str(),row[6].as_i64()]).map_err(|e|e.to_string())?;
    }
    let preferences: Value =
        serde_json::from_slice(&read_entry(&mut zip, "preferences.json", 65536)?)
            .map_err(|e| e.to_string())?;
    let storage_policy: Value =
        serde_json::from_slice(&read_entry(&mut zip, "storage-policy.json", 4096)?)
            .map_err(|e| e.to_string())?;
    if storage_policy["archive_limit_bytes"]
        .as_u64()
        .is_none_or(|n| n > 8 * 1024u64.pow(4))
    {
        return Err("Invalid backup storage policy".into());
    }
    let validated = json!({"storage_policy":storage_policy,"bundle_sha256":bundle_sha,"include_archives":manifest["include_archives"],"archives":inventory,"preferences":prefs(&preferences),"reports":reports});
    local::atomic_json(&work.join("validated.json"), &validated)?;
    Ok(json!({"validated":true,"reports":reports,"archives":inventory.len()}))
}
pub fn apply(data: &Value) -> Result<Value, String> {
    let token = data["id"].as_str().ok_or("Missing restore ID")?;
    let p = incoming(token)?;
    let plan = local::read_json(&p.join("preview.json"), 65536)?;
    if plan["preview_hash"] != data["preview_hash"] {
        return Err("Preview this backup before restoring it".into());
    }
    let validated = local::read_json(&p.join("validated.json"), 32 * 1024 * 1024)?;
    if hash_file(&p.join("bundle.crxbackup"))?.0 != validated["bundle_sha256"] {
        return Err("Backup changed after validation".into());
    }
    let stage = ReportStore::open_at(&p.join("staged.sqlite3"))?;
    let live = ReportStore::open_default()?;
    if merge_counts(&live, &stage)? != plan["counts"] {
        return Err("The library changed. Preview this restore again.".into());
    }
    if plan["counts"]["conflicting_reports_kept"]
        .as_u64()
        .unwrap_or(0)
        > 0
    {
        return Err("This backup has report IDs with different contents. Restore was blocked; existing reports and CRXs were kept.".into());
    }
    let archives = validated["archives"]
        .as_array()
        .ok_or("Missing archive inventory")?;
    let target = local::area("archives")?;
    let mut required = 0u64;
    for item in archives {
        let h = text(&item["sha256"], 64)?;
        if crate::archive_store::open(h)?.is_none() {
            required =
                required.saturating_add(item["bytes"].as_u64().ok_or("Invalid archive size")?);
        }
    }
    crate::storage_manager::reserve_archives_bytes(required)?;
    let mut added = 0;
    let mut preserved = 0;
    for item in archives {
        let h = text(&item["sha256"], 64)?;
        if !valid_hash(h) {
            return Err("Invalid archive hash".into());
        }
        let source = p.join("verified-archives").join(format!("{h}.crx"));
        if hash_file(&source)?.0 != h {
            return Err("Validated archive changed".into());
        }
        if crate::archive_store::open(h)?.is_some() {
            preserved += 1;
            continue;
        }
        local::require_space(item["bytes"].as_u64().ok_or("Invalid archive size")?)?;
        let mut temporary = tempfile::NamedTempFile::new_in(&target).map_err(|e| e.to_string())?;
        std::io::copy(&mut local::file(&source, false, false)?, &mut temporary)
            .map_err(|e| e.to_string())?;
        temporary.as_file().sync_all().map_err(|e| e.to_string())?;
        temporary
            .persist_noclobber(target.join(format!("{h}.crx")))
            .map_err(|e| e.to_string())?;
        added += 1;
    }
    // Make newly retained archive names durable before committing reports that
    // reference them. Interrupted restores can be previewed and retried safely.
    std::fs::File::open(&target)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| e.to_string())?;
    let conn = live.connection();
    conn.execute(
        "ATTACH DATABASE ?1 AS restored",
        [p.join("staged.sqlite3").to_string_lossy().as_ref()],
    )
    .map_err(|e| e.to_string())?;
    let result = conn.execute_batch("BEGIN IMMEDIATE; CREATE TEMP TABLE new_jobs(id TEXT PRIMARY KEY); INSERT INTO new_jobs SELECT id FROM restored.jobs WHERE id NOT IN (SELECT id FROM main.jobs); INSERT INTO main.reports SELECT * FROM restored.reports WHERE id NOT IN (SELECT id FROM main.reports); INSERT INTO main.jobs SELECT * FROM restored.jobs WHERE id IN (SELECT id FROM new_jobs); INSERT INTO main.job_items SELECT job_id,item_index,item_json,report_id,CASE WHEN state='running' THEN 'pending' ELSE state END,error,CASE WHEN state='running' THEN NULL ELSE claimed_at_ms END FROM restored.job_items WHERE job_id IN (SELECT id FROM new_jobs); CREATE TEMP TABLE catalog_restore(flag INTEGER); INSERT INTO catalog_restore SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM main.catalog_meta); INSERT INTO main.catalog_meta SELECT * FROM restored.catalog_meta WHERE EXISTS(SELECT 1 FROM catalog_restore); INSERT INTO main.catalog_items SELECT * FROM restored.catalog_items WHERE EXISTS(SELECT 1 FROM catalog_restore); COMMIT;").map_err(|e|e.to_string());
    if result.is_err() {
        let _ = conn.execute_batch("ROLLBACK");
    }
    let _ = conn.execute_batch("DETACH DATABASE restored");
    result?;
    let policy_path = local::root()?.join("storage-policy.json");
    if !policy_path.exists() {
        local::atomic_json(&policy_path, &validated["storage_policy"])?;
    }
    Ok(
        json!({"restored":true,"counts":plan["counts"],"archives_added":added,"existing_archives_kept":preserved,"preferences":validated["preferences"],"reports_overwritten":0,"catalog_policy":"Keep existing catalog when present","batch_policy":"Keep existing batches; restored running items become pending"}),
    )
}
pub fn backup_chunk(data: &Value) -> Result<Value, String> {
    let id = data["id"].as_str().ok_or("Missing backup ID")?;
    local::valid_token(id)?;
    let mut f = local::file(
        &local::area("backups")?.join(format!("{id}.crxbackup")),
        false,
        false,
    )?;
    let bytes = f.metadata().map_err(|e| e.to_string())?.len();
    let offset = data["offset"]
        .as_u64()
        .filter(|o| *o <= bytes)
        .ok_or("Invalid backup offset")?;
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut chunk = vec![0u8; CHUNK.min((bytes - offset) as usize)];
    f.read_exact(&mut chunk).map_err(|e| e.to_string())?;
    Ok(
        json!({"offset":offset,"next_offset":offset+chunk.len()as u64,"bytes":bytes,"base64":STANDARD.encode(chunk)}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn export_stream_budget_is_enforced_before_writing_payload() {
        let mut output = ZipWriter::new(std::io::Cursor::new(Vec::<u8>::new()));
        let mut files = Vec::new();
        let mut remaining = 2;
        assert!(entry(
            &mut output,
            "reports/test.json",
            &b"oversized"[..],
            &mut files,
            &mut remaining
        )
        .is_err());
        assert!(files.is_empty());
    }
}
