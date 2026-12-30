//! Storage changes are explicit and preview-bound. Report records are never deleted here.
use crate::{library_fs as local, report_store::ReportStore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
};
fn regular_size(p: &Path) -> Result<u64, String> {
    Ok(local::file(p, false, false)?
        .metadata()
        .map_err(|e| e.to_string())?
        .len())
}
fn tree_size(p: &Path) -> Result<u64, String> {
    let mut size = 0u64;
    for e in fs::read_dir(p).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        let ty = e.file_type().map_err(|e| e.to_string())?;
        if ty.is_symlink() {
            return Err("Storage entry contains a symbolic link".into());
        }
        size = size
            .checked_add(if ty.is_dir() {
                tree_size(&e.path())?
            } else {
                regular_size(&e.path())?
            })
            .ok_or("Storage size overflow")?;
    }
    Ok(size)
}
fn hash(p: &Path) -> Result<String, String> {
    let mut f = local::file(p, false, false)?;
    let mut h = Sha256::new();
    let mut b = [0u8; 65536];
    loop {
        let n = f.read(&mut b).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn migration_id(s: &str) -> bool {
    s.strip_prefix("migration-v")
        .and_then(|s| s.split_once('-'))
        .is_some_and(|(v, id)| matches!(v, "1" | "2" | "3") && local::valid_token(id).is_ok())
}
fn archive_bytes() -> Result<u64, String> {
    let p = local::root()?.join("archives");
    if !p.exists() {
        return Ok(0);
    }
    local::private_dir(&p)?;
    let mut n = 0u64;
    for e in fs::read_dir(p).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        if e.file_name()
            .to_str()
            .and_then(|s| s.strip_suffix(".crx"))
            .is_some_and(valid_hash)
        {
            n = n.saturating_add(regular_size(&e.path())?);
        }
    }
    Ok(n)
}
pub fn check_archive_capacity(h: &str, bytes: u64) -> Result<(), String> {
    if crate::archive_store::open(h)?.is_some() {
        return Ok(());
    }
    reserve_archives_bytes(bytes)
}
pub fn reserve_archives_bytes(bytes: u64) -> Result<(), String> {
    local::require_space(bytes)?;
    let p = local::root()?.join("storage-policy.json");
    if p.exists() {
        let policy = local::read_json(&p, 4096)?;
        let limit = policy["archive_limit_bytes"].as_u64().unwrap_or(0);
        if limit > 0 && archive_bytes()?.saturating_add(bytes) > limit {
            return Err("Saved CRX storage limit reached. Existing archives were kept. Change the limit or remove an archive in Options.".into());
        }
    }
    Ok(())
}
pub fn policy(data: &Value) -> Result<Value, String> {
    let p = local::root()?.join("storage-policy.json");
    if let Some(value) = data.get("archive_limit_bytes") {
        let n = value
            .as_u64()
            .filter(|n| *n <= 8 * 1024u64.pow(4))
            .ok_or("Invalid saved archive limit")?;
        local::atomic_json(&p, &json!({"archive_limit_bytes":n}))?;
    }
    if p.exists() {
        local::read_json(&p, 4096)
    } else {
        Ok(json!({"archive_limit_bytes":0}))
    }
}
fn references(h: &str, offset: u32) -> Result<Value, String> {
    let store = ReportStore::open_default()?;
    let conn = store.connection();
    let count: i64 = conn
        .query_row("SELECT count(*) FROM reports WHERE sha256=?1", [h], |r| {
            r.get(0)
        })
        .map_err(|e| e.to_string())?;
    let mut q=conn.prepare("SELECT id,name,completed_at_ms FROM reports WHERE sha256=?1 ORDER BY completed_at_ms DESC,id LIMIT 50 OFFSET ?2").map_err(|e|e.to_string())?;
    let rows=q.query_map(rusqlite::params![h,offset],|r|Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"completed_at_ms":r.get::<_,i64>(2)?}))).map_err(|e|e.to_string())?.collect::<Result<Vec<_>,_>>().map_err(|e|e.to_string())?;
    Ok(
        json!({"count":count,"next_offset":offset+rows.len()as u32,"has_more":(offset as i64+rows.len()as i64)<count,"items":rows}),
    )
}
#[cfg(target_os = "linux")]
fn runtime_rows(verify: bool) -> Result<Vec<Value>, String> {
    let app = local::root()?;
    let releases = app.join("releases");
    if !releases.exists() {
        return Ok(Vec::new());
    }
    local::private_dir(&releases)?;
    let mut protected = HashSet::<PathBuf>::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent() {
            protected.insert(p.to_path_buf());
        }
    }
    for name in ["crx-local-host", "crx-static-worker", "crx-setup"] {
        if let Ok(target) = fs::read_link(app.join(name)) {
            protected.insert(target.parent().ok_or("Invalid release link")?.to_path_buf());
        }
    }
    for p in [
        app.join("previous-native-host.json"),
        crate::linux_setup::paths()?.manifest,
    ] {
        if p.exists() {
            let v = local::read_json(&p, 16384)?;
            if let Some(s) = v["path"].as_str() {
                if let Some(parent) = Path::new(s).parent() {
                    protected.insert(parent.to_path_buf());
                }
            }
        }
    }
    if let Ok(processes) = fs::read_dir("/proc") {
        for process in processes.flatten() {
            if process
                .file_name()
                .to_str()
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
            {
                if let Ok(exe) = fs::read_link(process.path().join("exe")) {
                    if exe.starts_with(&releases) {
                        if let Some(parent) = exe.parent() {
                            protected.insert(parent.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    let mut rows = Vec::new();
    for e in fs::read_dir(&releases).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        let id = e.file_name().to_string_lossy().to_string();
        if id.len() != 24
            || !id.bytes().all(|c| c.is_ascii_hexdigit())
            || !e.file_type().map_err(|e| e.to_string())?.is_dir()
        {
            continue;
        }
        let p = e.path();
        let meta = local::read_json(&p.join("release.json"), 4 * 1024 * 1024)?;
        let extension = meta["extension_id"]
            .as_str()
            .filter(|s| crate::valid_extension_id(s))
            .ok_or("Invalid release identity")?;
        let mut safe = true;
        let mut reason = String::new();
        if verify {
            if let Err(e) = crate::linux_setup::verify_release(&p, extension) {
                safe = false;
                reason = e;
            }
        }
        let bytes = match tree_size(&p) {
            Ok(n) => n,
            Err(e) => {
                safe = false;
                reason = e;
                0
            }
        };
        let modified = fs::metadata(&p)
            .map_err(|e| e.to_string())?
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |t| t.as_millis() as u64);
        rows.push(json!({"kind":"runtime","id":id,"bytes":bytes,"extension_id":extension,"modified_at_ms":modified,"protected":protected.contains(&p)||!safe,"reason":if !safe{reason}else if protected.contains(&p){"Active or registered runtime".into()}else{String::new()}}));
    }
    rows.sort_by_key(|v| std::cmp::Reverse(v["modified_at_ms"].as_u64().unwrap_or(0)));
    let mut kept = std::collections::HashMap::<String, usize>::new();
    for row in &mut rows {
        let count = kept
            .entry(row["extension_id"].as_str().unwrap_or("").into())
            .or_default();
        if *count < 2 {
            row["protected"] = json!(true);
            row["reason"] = json!("Current/recent runtime kept for rollback");
        }
        *count += 1;
    }
    Ok(rows)
}
#[cfg(not(target_os = "linux"))]
fn runtime_rows(_: bool) -> Result<Vec<Value>, String> {
    Ok(Vec::new())
}
pub fn summary() -> Result<Value, String> {
    let app = local::root()?;
    let store = ReportStore::open_default()?;
    let mut items = Vec::new();
    let mut totals = serde_json::Map::new();
    for (area, suffix, kind) in [
        ("archives", ".crx", "archive"),
        ("backups", ".crxbackup", "backup"),
        ("backups", ".sqlite3", "migration"),
    ] {
        let dir = app.join(area);
        let mut total = 0;
        let mut count = 0;
        if dir.exists() {
            local::private_dir(&dir)?;
            for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
                let e = e.map_err(|e| e.to_string())?;
                let name = e.file_name().to_string_lossy().to_string();
                if let Some(id) = name.strip_suffix(suffix) {
                    if (kind == "archive" && valid_hash(id))
                        || (kind == "backup" && local::valid_token(id).is_ok())
                        || (kind == "migration" && migration_id(id))
                    {
                        let bytes = regular_size(&e.path())?;
                        total += bytes;
                        count += 1;
                        if items.len() < 1000 {
                            let refs = if kind == "archive" {
                                references(id, 0)?["count"].as_i64().unwrap_or(0)
                            } else {
                                0
                            };
                            items.push(
                                json!({"kind":kind,"id":id,"bytes":bytes,"report_count":refs}),
                            );
                        }
                    }
                }
            }
        }
        let old = totals
            .get(area)
            .cloned()
            .unwrap_or_else(|| json!({"bytes":0,"count":0}));
        totals.insert(area.into(), json!({"bytes":total+old["bytes"].as_u64().unwrap_or(0),"count":count+old["count"].as_u64().unwrap_or(0)}));
    }
    let runtimes = runtime_rows(false)?;
    totals.insert("runtimes".into(),json!({"bytes":runtimes.iter().map(|v|v["bytes"].as_u64().unwrap_or(0)).sum::<u64>(),"count":runtimes.len()}));
    items.extend(runtimes);
    let mut db = 0;
    for name in [
        "reports.sqlite3",
        "reports.sqlite3-wal",
        "reports.sqlite3-shm",
    ] {
        let p = app.join(name);
        if p.exists() {
            db += regular_size(&p)?;
        }
    }
    totals.insert(
        "reports".into(),
        json!({"bytes":db,"count":store.report_count()?}),
    );
    let staging = app.join("restore-staging");
    let staging_bytes = if staging.exists() {
        local::private_dir(&staging)?;
        for e in fs::read_dir(&staging).map_err(|e| e.to_string())? {
            let e = e.map_err(|e| e.to_string())?;
            let id = e.file_name().to_string_lossy().to_string();
            if local::valid_token(&id).is_ok()
                && e.file_type().map_err(|e| e.to_string())?.is_dir()
                && items.len() < 1000
            {
                items.push(json!({"kind":"restore","id":id,"bytes":tree_size(&e.path())?}));
            }
        }
        tree_size(&staging)?
    } else {
        0
    };
    totals.insert("restore_staging".into(), json!({"bytes":staging_bytes}));
    Ok(
        json!({"path":app,"free_bytes":local::free_bytes()?,"totals":totals,"items":items,"items_limited":items.len()>=1000,"policy":policy(&json!({}))?}),
    )
}
fn target(data: &Value) -> Result<(String, PathBuf), String> {
    let kind = data["kind"].as_str().ok_or("Missing storage item kind")?;
    let id = data["id"].as_str().ok_or("Missing storage item ID")?;
    let app = local::root()?;
    let path = match kind {
        "archive" if valid_hash(id) => app.join("archives").join(format!("{id}.crx")),
        "backup" if local::valid_token(id).is_ok() => {
            app.join("backups").join(format!("{id}.crxbackup"))
        }
        "migration" if migration_id(id) => app.join("backups").join(format!("{id}.sqlite3")),
        "restore" if local::valid_token(id).is_ok() => app.join("restore-staging").join(id),
        "runtime" if id.len() == 24 && id.bytes().all(|c| c.is_ascii_hexdigit()) => {
            app.join("releases").join(id)
        }
        _ => return Err("Unsupported storage item".into()),
    };
    Ok((kind.into(), path))
}
fn reference_digest(hash: &str) -> Result<String, String> {
    let store = ReportStore::open_default()?;
    let mut q = store
        .connection()
        .prepare("SELECT id FROM reports WHERE sha256=?1 ORDER BY id")
        .map_err(|e| e.to_string())?;
    let mut rows = q.query([hash]).map_err(|e| e.to_string())?;
    let mut digest = Sha256::new();
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let id: String = row.get(0).map_err(|e| e.to_string())?;
        digest.update((id.len() as u64).to_le_bytes());
        digest.update(id.as_bytes());
    }
    Ok(format!("{:x}", digest.finalize()))
}
pub fn preview(data: &Value) -> Result<Value, String> {
    let (kind, path) = target(data)?;
    let id = data["id"].as_str().unwrap();
    let mut v = if kind == "restore" {
        let meta = local::read_json(&path.join("upload.json"), 4096)?;
        json!({"kind":kind,"id":id,"bytes":tree_size(&path)?,"upload":meta,"protected":false,"warning":"Removes only this temporary restore copy. Saved reports and CRXs are kept."})
    } else if kind == "runtime" {
        runtime_rows(true)?
            .into_iter()
            .find(|v| v["id"] == id)
            .ok_or("Runtime not found")?
    } else {
        json!({"kind":kind,"id":id,"bytes":regular_size(&path)?,"content_sha256":hash(&path)?,"protected":false})
    };
    if kind == "migration" {
        v["warning"]=json!("Raw pre-migration recovery snapshot. Saved reports are kept; copy this recovery file elsewhere before removing it.");
    }
    if kind == "archive" {
        v["reference_set_sha256"] = json!(reference_digest(id)?);
        v["references"] = references(
            id,
            u32::try_from(data["offset"].as_u64().unwrap_or(0))
                .map_err(|_| "Invalid reference offset")?,
        )?;
        v["warning"]=json!("Reports are kept. Removing this CRX disables offline source viewing and reruns for reports that use it.");
    }
    let mut binding = v.clone();
    if let Some(fields) = binding.as_object_mut() {
        fields.remove("references");
    }
    if kind == "runtime" {
        binding["release_metadata_sha256"] = json!(hash(&path.join("release.json"))?);
    }
    v["preview_hash"] = json!(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&binding).map_err(|e| e.to_string())?)
    ));
    Ok(v)
}
pub fn remove(data: &Value) -> Result<Value, String> {
    let preview = preview(data)?;
    if preview["preview_hash"] != data["preview_hash"] || preview["protected"] == true {
        return Err(
            "Storage item changed or is protected. Refresh its preview before removing anything."
                .into(),
        );
    }
    let (kind, path) = target(data)?;
    if kind == "restore" {
        let _lock = local::lock(&path.join("transfer.lock"), true, true)?;
        tree_size(&path)?;
        fs::remove_dir_all(path).map_err(|e| e.to_string())?;
    } else if kind == "runtime" {
        #[cfg(target_os = "linux")]
        {
            let meta = local::read_json(&path.join("release.json"), 4 * 1024 * 1024)?;
            let expected = meta["files"]
                .as_object()
                .ok_or("Invalid release inventory")?;
            fn collect(p: &Path, base: &Path, keys: &mut HashSet<String>) -> Result<(), String> {
                for e in fs::read_dir(p).map_err(|e| e.to_string())? {
                    let e = e.map_err(|e| e.to_string())?;
                    let t = e.file_type().map_err(|e| e.to_string())?;
                    if t.is_symlink() {
                        return Err("Linked release file".into());
                    }
                    if t.is_dir() {
                        collect(&e.path(), base, keys)?
                    } else {
                        keys.insert(
                            e.path()
                                .strip_prefix(base)
                                .map_err(|e| e.to_string())?
                                .to_string_lossy()
                                .to_string(),
                        );
                    }
                }
                Ok(())
            }
            let mut keys = HashSet::new();
            collect(&path, &path, &mut keys)?;
            if keys.len() != expected.len() + 1
                || keys
                    .iter()
                    .any(|k| k != "release.json" && !expected.contains_key(k))
            {
                return Err("Runtime contains untracked files; nothing was removed".into());
            }
            fs::remove_dir_all(path).map_err(|e| e.to_string())?;
        }
    } else {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(json!({"removed":true,"reports_deleted":0,"bytes_reclaimed":preview["bytes"]}))
}
