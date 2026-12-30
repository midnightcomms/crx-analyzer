use rusqlite::{params, Connection, Error, ErrorCode, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const REPORT_SCHEMA_VERSION: i64 = 1;
const MAX_REPORT_BYTES: usize = 950_000;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis() as i64
}

pub fn valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (bytes.len() == 32 && bytes.iter().all(u8::is_ascii_hexdigit))
        || (bytes.len() == 36
            && bytes.iter().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    *b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            }))
}

pub(crate) fn db_path() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or("LOCALAPPDATA is unset")?
        .join("CRX Local Analyzer");
    #[cfg(target_os = "macos")]
    let base = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is unset")?
        .join("Library/Application Support/CRX Local Analyzer");
    #[cfg(target_os = "linux")]
    let base = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is unset")?
        .join(".local/share/crx-local-analyzer");
    Ok(base.join("reports.sqlite3"))
}

pub fn dynamic_lock() -> Result<std::fs::File, String> {
    let path = db_path()?.with_file_name("dynamic-analysis.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(
                "Another offline Chrome analysis is running. Wait for it to finish.".into(),
            );
        }
    }
    Ok(file)
}

pub struct ReportStore {
    conn: Connection,
}

impl ReportStore {
    pub(crate) fn connection(&self) -> &Connection {
        &self.conn
    }
    pub fn open_default() -> Result<Self, String> {
        Self::open_at(&db_path()?)
    }

    pub fn open_at(path: &Path) -> Result<Self, String> {
        let parent = path.parent().ok_or("Invalid report database path")?;
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
            // The native host owns this process. SQLite sidecar files inherit this mask.
            unsafe { libc::umask(0o077) };
        }
        let mut conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.busy_timeout(Duration::from_secs(30))
            .map_err(|e| e.to_string())?;
        let mut journal_ready = false;
        for attempt in 0..120 {
            match conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;") {
                Ok(()) => {
                    journal_ready = true;
                    break;
                }
                Err(Error::SqliteFailure(error, _))
                    if attempt < 119
                        && matches!(
                            error.code,
                            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
                        ) =>
                {
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(error) => return Err(error.to_string()),
            }
        }
        if !journal_ready {
            return Err("Could not open report journal".into());
        }
        let version_before: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if (1..4).contains(&version_before) {
            let backups = parent.join("backups");
            crate::library_fs::private_dir(&backups)?;
            let recovery = backups.join(format!(
                "migration-v{version_before}-{}.sqlite3",
                crate::library_fs::token()?
            ));
            if recovery.exists() {
                return Err("Recovery snapshot already exists".into());
            }
            if let Err(error) =
                conn.execute("VACUUM INTO ?1", [recovery.to_string_lossy().as_ref()])
            {
                let _ = fs::remove_file(&recovery);
                return Err(format!("Cannot make the pre-migration recovery snapshot; the database was not migrated: {error}"));
            }
        }
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let version: i64 = tx
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if version > 4 {
            return Err("Report database was created by a newer host".into());
        }
        if version == 0 {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS reports (
                   id TEXT PRIMARY KEY,
                   kind TEXT NOT NULL,
                   extension_id TEXT NOT NULL,
                   name TEXT NOT NULL,
                   captured_at_ms INTEGER NOT NULL,
                   completed_at_ms INTEGER NOT NULL,
                   report_schema_version INTEGER NOT NULL,
                   analysis_schema_version INTEGER,
                   sha256 TEXT,
                   search_text TEXT NOT NULL,
                   report_json TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS reports_recent
                   ON reports(completed_at_ms DESC, id DESC);
                 CREATE INDEX IF NOT EXISTS reports_extension
                   ON reports(extension_id, completed_at_ms DESC);
                 CREATE TABLE IF NOT EXISTS jobs (
                   id TEXT PRIMARY KEY,
                   created_at_ms INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS job_items (
                   job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
                   item_index INTEGER NOT NULL,
                   item_json TEXT NOT NULL,
                   report_id TEXT NOT NULL,
                   state TEXT NOT NULL DEFAULT 'pending',
                   error TEXT,
                   PRIMARY KEY(job_id, item_index)
                 );
                 CREATE INDEX IF NOT EXISTS job_items_next
                   ON job_items(job_id, state, item_index);
                 PRAGMA user_version=1;",
            )
            .map_err(|e| e.to_string())?;
        }
        if version <= 1 {
            tx.execute_batch(
                "CREATE VIRTUAL TABLE report_search USING fts5(
                   search_text, content='reports', content_rowid='rowid', tokenize='trigram'
                 );
                 CREATE TRIGGER reports_search_insert AFTER INSERT ON reports BEGIN
                   INSERT INTO report_search(rowid,search_text) VALUES(new.rowid,new.search_text);
                 END;
                 CREATE TRIGGER reports_search_delete AFTER DELETE ON reports BEGIN
                   INSERT INTO report_search(report_search,rowid,search_text)
                   VALUES('delete',old.rowid,old.search_text);
                 END;
                 INSERT INTO report_search(report_search) VALUES('rebuild');
                 PRAGMA user_version=2;",
            )
            .map_err(|e| e.to_string())?;
        }
        if version <= 2 {
            tx.execute_batch(
                "ALTER TABLE job_items ADD COLUMN claimed_at_ms INTEGER;
                 UPDATE job_items SET claimed_at_ms=0 WHERE state='running';
                 PRAGMA user_version=3;",
            )
            .map_err(|e| e.to_string())?;
        }
        if version <= 3 {
            tx.execute_batch(
                "CREATE TABLE catalog_meta (
                   id INTEGER PRIMARY KEY CHECK(id=1),
                   source_url TEXT NOT NULL,
                   captured_at_ms INTEGER NOT NULL,
                   imported_at_ms INTEGER NOT NULL,
                   item_count INTEGER NOT NULL
                 );
                 CREATE TABLE catalog_items (
                   rank INTEGER PRIMARY KEY,
                   extension_id TEXT NOT NULL UNIQUE,
                   name TEXT NOT NULL,
                   search_name TEXT NOT NULL,
                   users INTEGER,
                   publisher TEXT
                 );
                 PRAGMA user_version=4;",
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        Ok(Self { conn })
    }

    pub fn save(&self, id: &str, report: &Value) -> Result<Value, String> {
        if !valid_id(id) {
            return Err("Invalid report ID".into());
        }
        let encoded = serde_json::to_string(report).map_err(|e| e.to_string())?;
        if encoded.len() > MAX_REPORT_BYTES {
            return Err("Report exceeds local store limit".into());
        }
        let kind = report["kind"].as_str().ok_or("Missing report kind")?;
        if report["report_schema_version"].as_i64() != Some(REPORT_SCHEMA_VERSION) {
            return Err("Unsupported report schema version".into());
        }
        if !matches!(
            kind,
            "static_analysis" | "dynamic_analysis" | "acquisition_check"
        ) {
            return Err("Unsupported report kind".into());
        }
        let item = report["item"].as_object().ok_or("Missing report item")?;
        let extension_id = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| crate::valid_extension_id(id))
            .ok_or("Invalid report extension ID")?;
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 200)
            .ok_or("Invalid report name")?;
        let captured = report["captured_at_ms"].as_i64().unwrap_or(0);
        let completed = report["completed_at_ms"].as_i64().unwrap_or(0);
        if captured <= 0 || completed < captured {
            return Err("Invalid report timestamps".into());
        }
        let analysis_version = report["result"]["analysis"]["schema_version"].as_i64();
        if matches!(kind, "static_analysis" | "dynamic_analysis")
            && report["result"]["analysis"]["extension_id"].as_str() != Some(extension_id)
        {
            return Err("Report analysis identity does not match extension ID".into());
        }
        let sha256 = report["result"]["acquisition"]["sha256"]
            .as_str()
            .or_else(|| report["result"]["sha256"].as_str());
        if kind == "dynamic_analysis" {
            let hash = sha256
                .filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or("Dynamic report has no valid archive hash")?;
            if report["result"]["dynamic_schema_version"] != 1
                || report["result"]["analysis"]["sha256"] != hash
                || report["result"]["analysis"]["signature_verified"] != true
                || report["result"]["analysis"]["webstore_proof_verified"] != true
            {
                return Err("Dynamic report has invalid static verification or schema".into());
            }
            crate::dynamic::validate(&report["result"]["chrome_probe"], extension_id, hash)?;
            if report["result"]["chrome_probe"]["analysis_started_at_ms"]
                .as_i64()
                .unwrap_or(0)
                < captured
                || report["result"]["chrome_probe"]["analysis_completed_at_ms"]
                    .as_i64()
                    .unwrap_or(i64::MAX)
                    > completed
                || (report["result"]["chrome_probe"]["comparison_run"]["status"] == "completed"
                    && report["result"]["chrome_probe"]["comparison_run"]["probe"]
                        ["analysis_completed_at_ms"]
                        .as_i64()
                        .unwrap_or(i64::MAX)
                        > completed)
            {
                return Err("Dynamic evidence timestamps are outside report capture".into());
            }
        }
        let mut search = format!(
            "{name} {extension_id} {} {} {} {} {} ",
            sha256.unwrap_or(""),
            item.get("publisher").and_then(Value::as_str).unwrap_or(""),
            item.get("developer_name")
                .and_then(Value::as_str)
                .unwrap_or(""),
            report["result"]["analysis"]["manifest_author"]
                .as_str()
                .unwrap_or(""),
            report["result"]["analysis"]["manifest_homepage_url"]
                .as_str()
                .unwrap_or("")
        );
        for key in [
            "urls",
            "manifest_details",
            "site_scopes",
            "api_uses",
            "entry_points",
            "network_rules",
            "components",
            "libraries",
            "permissions",
            "code_observations",
            "caller_probes",
            "owasp_data_flow",
            "main_world_scripts",
        ] {
            if let Some(values) = report["result"]["analysis"][key].as_array() {
                for value in values {
                    append_strings(value, &mut search);
                }
            }
        }
        append_strings(
            &report["result"]["analysis"]["reference_audits"],
            &mut search,
        );
        append_strings(&report["result"]["dynamic_attempt"], &mut search);
        append_strings(&report["analysis_rerun"], &mut search);
        if let Some(pool) = report["result"]["analysis"]["source_evidence_pool"].as_object() {
            if pool
                .values()
                .any(|v| v["model_version"] == "source-evidence-gzip-v1")
            {
                search.push_str(" source-evidence-gzip-v1 compressed source diagnostics ");
            }
            for fragment in pool.values() {
                if fragment["model_version"] != "source-evidence-gzip-v1" {
                    append_strings(fragment, &mut search);
                }
            }
            let mut expanded = report["result"].clone();
            crate::source_evidence::expand(&mut expanded)?;
            if let Some(observations) = expanded["analysis"]["code_observations"].as_array() {
                for observation in observations {
                    append_strings(
                        &observation["validation"]["caller_trust"]["routes"],
                        &mut search,
                    );
                }
            }
            append_strings(&expanded["analysis"]["owasp_data_flow"], &mut search);
            append_strings(&expanded["analysis"]["reference_audits"], &mut search);
        }
        if let Some(findings) = report["result"]["analysis"]["security_findings"].as_array() {
            for finding in findings {
                for key in ["rule_id", "title", "category", "priority"] {
                    if let Some(value) = finding[key].as_str() {
                        search.push_str(value);
                        search.push(' ');
                    }
                }
                if let Some(file) = finding["evidence"]["file"].as_str() {
                    search.push_str(file);
                    search.push(' ');
                }
            }
        }
        if kind == "dynamic_analysis" {
            search.push_str(" dynamic analysis offline chrome ");
            for key in [
                "requests",
                "extension_scripts_parsed",
                "stimuli",
                "entry_point_coverage",
                "runtime_errors",
                "context_health",
                "execution_status",
            ] {
                append_strings(&report["result"]["chrome_probe"][key], &mut search);
            }
            append_strings(&report["result"]["runtime_error_review"], &mut search);
            append_strings(
                &report["result"]["chrome_probe"]["security_validation"]["caller_probes"],
                &mut search,
            );
            append_strings(
                &report["result"]["chrome_probe"]["security_validation"]["original_sites"],
                &mut search,
            );
        }
        append_strings(&report["result"]["finding_validation"], &mut search);
        append_strings(&report["result"]["security_assessment"], &mut search);
        let search = search.to_lowercase();
        self.conn.execute(
            "INSERT OR IGNORE INTO reports
             (id,kind,extension_id,name,captured_at_ms,completed_at_ms,report_schema_version,analysis_schema_version,sha256,search_text,report_json)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![id, kind, extension_id, name, captured, completed, REPORT_SCHEMA_VERSION, analysis_version, sha256, search, encoded],
        ).map_err(|e| e.to_string())?;
        Ok(
            json!({"id":id,"name":name,"extension_id":extension_id,"kind":kind,"completed_at_ms":completed}),
        )
    }

    pub fn get(&self, id: &str) -> Result<Value, String> {
        if !valid_id(id) {
            return Err("Invalid report ID".into());
        }
        let text: Option<String> = self
            .conn
            .query_row("SELECT report_json FROM reports WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| e.to_string())?;
        match text {
            Some(text) => serde_json::from_str(&text).map_err(|e| e.to_string()),
            None => Err("Report not found".into()),
        }
    }

    pub fn has(&self, id: &str) -> Result<bool, String> {
        if !valid_id(id) {
            return Err("Invalid report ID".into());
        }
        self.conn
            .query_row("SELECT 1 FROM reports WHERE id=?1", [id], |r| {
                r.get::<_, i64>(0)
            })
            .optional()
            .map(|row| row.is_some())
            .map_err(|e| e.to_string())
    }

    pub fn report_count(&self) -> Result<u64, String> {
        let count: i64 = self
            .conn
            .query_row("SELECT count(*) FROM reports", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        u64::try_from(count).map_err(|e| e.to_string())
    }

    pub fn list(&self, query: &str, kind: &str, limit: u32, offset: u32) -> Result<Value, String> {
        if query.len() > 100
            || !matches!(
                kind,
                "" | "static_analysis" | "dynamic_analysis" | "acquisition_check"
            )
            || limit == 0
            || limit > 50
            || offset > 100_000
        {
            return Err("Invalid report search parameters".into());
        }
        let needle = query.trim().to_lowercase();
        let sql = if needle.chars().count() >= 3 {
            "SELECT reports.id,reports.kind,reports.extension_id,reports.name,reports.captured_at_ms,
                    reports.completed_at_ms,reports.analysis_schema_version,reports.sha256,
                    CASE WHEN json_extract(reports.report_json,'$.result.security_assessment.model_version') IN ('validated-concerns-v2','validated-concerns-v3','evidence-concerns-v1','extension-guidance-v1','extension-guidance-v2','extension-guidance-v3') AND json_extract(reports.report_json,'$.result.security_assessment.available')=1 THEN json_extract(reports.report_json,'$.result.security_assessment.score') END,
                    CASE WHEN json_extract(reports.report_json,'$.result.security_assessment.model_version') IN ('validated-concerns-v2','validated-concerns-v3','evidence-concerns-v1','extension-guidance-v1','extension-guidance-v2','extension-guidance-v3') AND json_extract(reports.report_json,'$.result.security_assessment.available')=1 THEN json_extract(reports.report_json,'$.result.security_assessment.band') END
             FROM report_search JOIN reports ON reports.rowid=report_search.rowid
             WHERE report_search.search_text LIKE ?1
               AND instr(lower(reports.search_text),lower(?2)) > 0
               AND (?3='' OR reports.kind=?3)
             ORDER BY reports.completed_at_ms DESC,reports.id DESC LIMIT ?4 OFFSET ?5"
        } else {
            "SELECT id,kind,extension_id,name,captured_at_ms,completed_at_ms,analysis_schema_version,sha256,
                    CASE WHEN json_extract(report_json,'$.result.security_assessment.model_version') IN ('validated-concerns-v2','validated-concerns-v3','evidence-concerns-v1','extension-guidance-v1','extension-guidance-v2','extension-guidance-v3') AND json_extract(report_json,'$.result.security_assessment.available')=1 THEN json_extract(report_json,'$.result.security_assessment.score') END,
                    CASE WHEN json_extract(report_json,'$.result.security_assessment.model_version') IN ('validated-concerns-v2','validated-concerns-v3','evidence-concerns-v1','extension-guidance-v1','extension-guidance-v2','extension-guidance-v3') AND json_extract(report_json,'$.result.security_assessment.available')=1 THEN json_extract(report_json,'$.result.security_assessment.band') END
             FROM reports WHERE instr(lower(search_text),lower(?2)) > 0
             AND (?3='' OR kind=?3)
             ORDER BY completed_at_ms DESC,id DESC LIMIT ?4 OFFSET ?5"
        };
        let mut statement = self.conn.prepare(sql).map_err(|e| e.to_string())?;
        let pattern = format!("%{needle}%");
        let rows = statement.query_map(params![pattern, needle, kind, limit + 1, offset], |r| {
            Ok(json!({"id":r.get::<_,String>(0)?,"kind":r.get::<_,String>(1)?,
              "extension_id":r.get::<_,String>(2)?,"name":r.get::<_,String>(3)?,
              "captured_at_ms":r.get::<_,i64>(4)?,"completed_at_ms":r.get::<_,i64>(5)?,
              "analysis_schema_version":r.get::<_,Option<i64>>(6)?,"sha256":r.get::<_,Option<String>>(7)?,
              "assessment_score":r.get::<_,Option<i64>>(8)?,"assessment_band":r.get::<_,Option<String>>(9)?}))
        }).map_err(|e| e.to_string())?;
        let mut items = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let has_more = items.len() > limit as usize;
        items.truncate(limit as usize);
        Ok(json!({"items":items,"has_more":has_more,"next_offset":offset + items.len() as u32}))
    }

    pub fn delete(&self, id: &str) -> Result<Value, String> {
        if !valid_id(id) {
            return Err("Invalid report ID".into());
        }
        let deleted = self
            .conn
            .execute("DELETE FROM reports WHERE id=?1", [id])
            .map_err(|e| e.to_string())?;
        Ok(json!({"deleted":deleted}))
    }

    pub fn prune(&self, keep_newest: u32) -> Result<Value, String> {
        if keep_newest > 100_000 {
            return Err("Invalid retention limit".into());
        }
        let deleted = self
            .conn
            .execute(
                "DELETE FROM reports WHERE id IN (
               SELECT id FROM reports ORDER BY completed_at_ms DESC,id DESC LIMIT -1 OFFSET ?1
             )",
                [keep_newest],
            )
            .map_err(|e| e.to_string())?;
        Ok(json!({"deleted":deleted,"keep_newest":keep_newest}))
    }

    #[cfg(test)]
    pub fn create_job(&mut self, id: &str, items: &[Value]) -> Result<Value, String> {
        self.create_job_with_options(id, items, false)
    }
    pub fn create_job_with_options(
        &mut self,
        id: &str,
        items: &[Value],
        keep_archive: bool,
    ) -> Result<Value, String> {
        if !valid_id(id) || items.is_empty() || items.len() > 1000 {
            return Err("Batch must contain 1–1,000 extensions and a valid ID".into());
        }
        let tx = self.conn.transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO jobs(id,created_at_ms) VALUES (?1,?2)",
            params![id, now_ms()],
        )
        .map_err(|e| e.to_string())?;
        for (index, item) in items.iter().enumerate() {
            let extension_id = item["id"].as_str().ok_or("Missing extension ID")?;
            let name = item["name"].as_str().ok_or("Missing extension name")?;
            if !crate::valid_extension_id(extension_id) || name.is_empty() || name.len() > 200 {
                return Err("Invalid batch item".into());
            }
            let mut item = item.clone();
            let fields = item.as_object_mut().ok_or("Invalid batch item")?;
            fields.remove("_analysis_keep_archive");
            if keep_archive {
                fields.insert("_analysis_keep_archive".into(), json!(true));
            }
            let item_json = serde_json::to_string(&item).map_err(|e| e.to_string())?;
            if item_json.len() > 2000 {
                return Err("Batch item too large".into());
            }
            let report_id: String = tx
                .query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO job_items(job_id,item_index,item_json,report_id) VALUES (?1,?2,?3,?4)",
                params![id, index as i64, item_json, report_id],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        let mut status = self.job_status(id)?;
        status["keep_archive"] = json!(keep_archive);
        Ok(status)
    }

    pub fn next_job_item(&mut self, id: &str) -> Result<Option<(i64, Value, String)>, String> {
        if !valid_id(id) {
            return Err("Invalid batch ID".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        // Do not reclaim an archive while its full worker is still running.
        // Acquisition has a 45 s deadline; allow 15 s for framing/finalization.
        let lease_ms =
            (45 + crx_local_host::worker_sandbox::FULL_ANALYSIS_LIMITS.wall_seconds + 15) * 1000;
        let cutoff = now_ms() - lease_ms as i64;
        let row: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT item_index,item_json,report_id FROM job_items
             WHERE job_id=?1 AND (state='pending' OR (state='running' AND claimed_at_ms<=?2))
             ORDER BY CASE state WHEN 'pending' THEN 0 ELSE 1 END,item_index LIMIT 1",
                params![id, cutoff],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match row {
            Some((index, text, report_id)) => {
                tx.execute("UPDATE job_items SET state='running',claimed_at_ms=?3 WHERE job_id=?1 AND item_index=?2",params![id,index,now_ms()])
                    .map_err(|e| e.to_string())?;
                tx.commit().map_err(|e| e.to_string())?;
                Ok(Some((
                    index,
                    serde_json::from_str(&text).map_err(|e| e.to_string())?,
                    report_id,
                )))
            }
            None => {
                tx.commit().map_err(|e| e.to_string())?;
                Ok(None)
            }
        }
    }

    pub fn finish_job_item(&self, id: &str, index: i64, error: Option<&str>) -> Result<(), String> {
        self.conn.execute(
            "UPDATE job_items SET state=?3,error=?4,claimed_at_ms=NULL WHERE job_id=?1 AND item_index=?2",
            params![id,index,if error.is_some() {"failed"} else {"complete"},error]
        ).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn job_status(&self, id: &str) -> Result<Value, String> {
        if !valid_id(id) {
            return Err("Invalid batch ID".into());
        }
        let created: i64 = self
            .conn
            .query_row("SELECT created_at_ms FROM jobs WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| e.to_string())?
            .ok_or("Batch not found")?;
        let mut statement = self
            .conn
            .prepare("SELECT state,count(*) FROM job_items WHERE job_id=?1 GROUP BY state")
            .map_err(|e| e.to_string())?;
        let counts = statement
            .query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| e.to_string())?;
        let mut pending = 0;
        let mut running = 0;
        let mut complete = 0;
        let mut failed = 0;
        for count in counts {
            let (state, n) = count.map_err(|e| e.to_string())?;
            match state.as_str() {
                "pending" => pending = n,
                "running" => running = n,
                "complete" => complete = n,
                "failed" => failed = n,
                _ => (),
            }
        }
        let mut errors = self.conn.prepare(
            "SELECT item_json,error FROM job_items WHERE job_id=?1 AND state='failed' ORDER BY item_index LIMIT 20"
        ).map_err(|e| e.to_string())?;
        let failures = errors.query_map([id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))
            .map_err(|e| e.to_string())?.map(|row| {
                let (item,error)=row.map_err(|e|e.to_string())?;
                Ok(json!({"item":serde_json::from_str::<Value>(&item).map_err(|e|e.to_string())?,"error":error}))
            }).collect::<Result<Vec<_>,String>>()?;
        Ok(
            json!({"id":id,"created_at_ms":created,"total":pending+running+complete+failed,
            "pending":pending,"running":running,"complete":complete,"failed":failed,
            "done":pending+running==0,"failures":failures}),
        )
    }

    pub fn latest_job(&self) -> Result<Value, String> {
        let id: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM jobs ORDER BY created_at_ms DESC,id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match id {
            Some(id) => self.job_status(&id),
            None => Ok(Value::Null),
        }
    }

    pub fn list_jobs(&self, limit: u32, offset: u32) -> Result<Value, String> {
        if limit == 0 || limit > 50 || offset > 100_000 {
            return Err("Invalid batch page parameters".into());
        }
        let mut statement = self
            .conn
            .prepare(
                "WITH page AS (
               SELECT id,created_at_ms FROM jobs
               ORDER BY created_at_ms DESC,id DESC LIMIT ?1 OFFSET ?2
             )
             SELECT page.id,page.created_at_ms,count(items.item_index),
               sum(CASE WHEN items.state='pending' THEN 1 ELSE 0 END),
               sum(CASE WHEN items.state='running' THEN 1 ELSE 0 END),
               sum(CASE WHEN items.state='complete' THEN 1 ELSE 0 END),
               sum(CASE WHEN items.state='failed' THEN 1 ELSE 0 END)
             FROM page LEFT JOIN job_items AS items ON items.job_id=page.id
             GROUP BY page.id ORDER BY page.created_at_ms DESC,page.id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = statement
            .query_map(params![limit + 1, offset], |r| {
                Ok(
                    json!({"id":r.get::<_,String>(0)?,"created_at_ms":r.get::<_,i64>(1)?,
              "total":r.get::<_,i64>(2)?,"pending":r.get::<_,i64>(3)?,
              "running":r.get::<_,i64>(4)?,"complete":r.get::<_,i64>(5)?,
              "failed":r.get::<_,i64>(6)?}),
                )
            })
            .map_err(|e| e.to_string())?;
        let mut items = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let has_more = items.len() > limit as usize;
        items.truncate(limit as usize);
        Ok(json!({"items":items,"has_more":has_more,"next_offset":offset+items.len() as u32}))
    }

    pub fn import_catalog(
        &mut self,
        source_url: &str,
        captured_at_ms: i64,
        items: &[Value],
    ) -> Result<Value, String> {
        let source = url::Url::parse(source_url).map_err(|_| "Invalid catalog source URL")?;
        if source_url.len() > 500
            || source.scheme() != "https"
            || source.host_str().is_none()
            || !source.username().is_empty()
            || source.password().is_some()
        {
            return Err("Catalog source must be a public HTTPS URL".into());
        }
        if captured_at_ms <= 0 || captured_at_ms > now_ms() + 86_400_000 {
            return Err("Invalid catalog capture time".into());
        }
        if items.is_empty() || items.len() > 1000 {
            return Err("Catalog must contain 1–1,000 extensions".into());
        }
        let mut seen_ids = HashSet::new();
        let mut seen_ranks = HashSet::new();
        for item in items {
            let id = item["id"].as_str().ok_or("Missing catalog extension ID")?;
            let name = item["name"]
                .as_str()
                .ok_or("Missing catalog extension name")?;
            let rank = item["rank"].as_u64().ok_or("Missing catalog rank")?;
            let users = item["users"].as_i64();
            let publisher = item["publisher"].as_str();
            if !crate::valid_extension_id(id)
                || name.is_empty()
                || name.len() > 200
                || rank == 0
                || rank > items.len() as u64
                || item["users"] != Value::Null && users.is_none_or(|n| n < 0)
                || item["publisher"] != Value::Null && publisher.is_none()
                || publisher.is_some_and(|s| s.len() > 200)
                || !seen_ids.insert(id)
                || !seen_ranks.insert(rank)
            {
                return Err("Invalid or duplicate catalog entry".into());
            }
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM catalog_items", [])
            .map_err(|e| e.to_string())?;
        for item in items {
            let name = item["name"].as_str().unwrap();
            tx.execute(
                "INSERT INTO catalog_items(rank,extension_id,name,search_name,users,publisher)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    item["rank"].as_i64(),
                    item["id"].as_str(),
                    name,
                    name.to_lowercase(),
                    item["users"].as_i64(),
                    item["publisher"].as_str()
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.execute(
            "INSERT INTO catalog_meta(id,source_url,captured_at_ms,imported_at_ms,item_count)
             VALUES (1,?1,?2,?3,?4)
             ON CONFLICT(id) DO UPDATE SET source_url=excluded.source_url,
               captured_at_ms=excluded.captured_at_ms,
               imported_at_ms=excluded.imported_at_ms,item_count=excluded.item_count",
            params![source_url, captured_at_ms, now_ms(), items.len() as i64],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        self.catalog_status()
    }

    pub fn catalog_status(&self) -> Result<Value, String> {
        let row: Option<(String,i64,i64,i64)> = self.conn.query_row(
            "SELECT source_url,captured_at_ms,imported_at_ms,item_count FROM catalog_meta WHERE id=1",
            [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
        ).optional().map_err(|e| e.to_string())?;
        Ok(match row {
            Some((source_url, captured_at_ms, imported_at_ms, count)) => {
                json!({"imported":true,"source_url":source_url,"captured_at_ms":captured_at_ms,
                    "imported_at_ms":imported_at_ms,"count":count})
            }
            None => json!({"imported":false,"count":1,"source_url":"Bundled manual seed"}),
        })
    }

    pub fn catalog_lookup(&self, query: &str) -> Result<Option<Value>, String> {
        let status = self.catalog_status()?;
        if status["imported"] != true {
            return Ok(None);
        }
        let mut statement = self
            .conn
            .prepare(
                "SELECT rank,extension_id,name,users,publisher FROM catalog_items
             WHERE instr(search_name,?1)>0 OR extension_id=?1 ORDER BY rank LIMIT 20",
            )
            .map_err(|e| e.to_string())?;
        let rows = statement
            .query_map([query.to_lowercase()], |r| {
                Ok(json!({"rank":r.get::<_,i64>(0)?,"id":r.get::<_,String>(1)?,
                "name":r.get::<_,String>(2)?,"users":r.get::<_,Option<i64>>(3)?,
                "publisher":r.get::<_,Option<String>>(4)?,
                "source":status["source_url"],"catalog_captured_at_ms":status["captured_at_ms"]}))
            })
            .map_err(|e| e.to_string())?;
        Ok(Some(Value::Array(
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?,
        )))
    }

    /// Search only captured extension names/IDs, not arbitrary report evidence.
    /// Newest metadata wins for repeated captures of the same extension.
    pub fn extension_lookup(&self, query: &str) -> Result<Vec<Value>, String> {
        let needle = query.to_lowercase();
        let mut statement = self.conn.prepare(
            "SELECT extension_id,name,captured_at_ms FROM (
                SELECT extension_id,name,completed_at_ms,captured_at_ms,
                ROW_NUMBER() OVER (PARTITION BY extension_id ORDER BY completed_at_ms DESC,id DESC) AS position
                FROM reports) WHERE position=1 ORDER BY completed_at_ms DESC,extension_id"
        ).map_err(|e| e.to_string())?;
        let rows = statement
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut result = Vec::new();
        for row in rows {
            let (id, name, captured) = row.map_err(|e| e.to_string())?;
            if id == needle || name.to_lowercase().contains(&needle) {
                result.push(json!({"id":id,"name":name,"source_type":"saved_report","metadata_captured_at_ms":captured}));
                if result.len() == 20 {
                    break;
                }
            }
        }
        Ok(result)
    }

    pub fn catalog_item_by_id(&self, extension_id: &str) -> Result<Option<Value>, String> {
        if !crate::valid_extension_id(extension_id) {
            return Err("Invalid catalog extension ID".into());
        }
        let status = self.catalog_status()?;
        if status["imported"] != true {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT rank,users,publisher FROM catalog_items WHERE extension_id=?1",
                [extension_id],
                |row| {
                    Ok(json!({
                        "rank": row.get::<_, i64>(0)?,
                        "users": row.get::<_, Option<i64>>(1)?,
                        "publisher": row.get::<_, Option<String>>(2)?,
                        "source": status["source_url"],
                        "catalog_captured_at_ms": status["captured_at_ms"]
                    }))
                },
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    #[cfg(test)]
    pub fn start_catalog_job(&mut self, id: &str) -> Result<Value, String> {
        self.start_catalog_job_with_options(id, false)
    }
    pub fn start_catalog_job_with_options(
        &mut self,
        id: &str,
        keep_archive: bool,
    ) -> Result<Value, String> {
        let status = self.catalog_status()?;
        if status["imported"] != true {
            return Err("Import a catalog snapshot before starting a catalog batch".into());
        }
        let mut statement = self
            .conn
            .prepare(
                "SELECT rank,extension_id,name,users,publisher FROM catalog_items ORDER BY rank",
            )
            .map_err(|e| e.to_string())?;
        let items = statement
            .query_map([], |r| {
                Ok(json!({"rank":r.get::<_,i64>(0)?,"id":r.get::<_,String>(1)?,
                "name":r.get::<_,String>(2)?,"users":r.get::<_,Option<i64>>(3)?,
                "publisher":r.get::<_,Option<String>>(4)?,
                "source":status["source_url"],"catalog_captured_at_ms":status["captured_at_ms"]}))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        drop(statement);
        self.create_job_with_options(id, &items, keep_archive)
    }

    pub fn job_failures(&self, id: &str, offset: u32) -> Result<Value, String> {
        if !valid_id(id) || offset > 100_000 {
            return Err("Invalid batch query".into());
        }
        let mut statement = self
            .conn
            .prepare(
                "SELECT item_index,item_json,error FROM job_items
             WHERE job_id=?1 AND state='failed' ORDER BY item_index LIMIT 51 OFFSET ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = statement
            .query_map(params![id, offset], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut items = Vec::new();
        for row in rows {
            let (index, item, error) = row.map_err(|e| e.to_string())?;
            items.push(json!({"index":index,"item":serde_json::from_str::<Value>(&item).map_err(|e|e.to_string())?,"error":error}));
        }
        let has_more = items.len() > 50;
        items.truncate(50);
        Ok(json!({"items":items,"has_more":has_more,"next_offset":offset+items.len() as u32}))
    }
}

fn append_strings(value: &Value, output: &mut String) {
    match value {
        Value::String(s) => {
            output.push_str(&s.chars().take(500).collect::<String>());
            output.push(' ');
        }
        Value::Array(items) => {
            for item in items {
                append_strings(item, output);
            }
        }
        Value::Object(fields) => {
            for item in fields.values() {
                append_strings(item, output);
            }
        }
        _ => (),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_retention_is_job_owned_and_survives_reopening() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("reports.sqlite3");
        let mut store = ReportStore::open_at(&path).unwrap();
        let item = json!({"id":"a".repeat(32),"name":"Test","_analysis_keep_archive":true});
        let plain = "1".repeat(32);
        let kept = "2".repeat(32);
        store
            .create_job_with_options(&plain, std::slice::from_ref(&item), false)
            .unwrap();
        store.create_job_with_options(&kept, &[item], true).unwrap();
        drop(store);
        let mut store = ReportStore::open_at(&path).unwrap();
        assert!(store
            .next_job_item(&plain)
            .unwrap()
            .unwrap()
            .1
            .get("_analysis_keep_archive")
            .is_none());
        assert_eq!(
            store.next_job_item(&kept).unwrap().unwrap().1["_analysis_keep_archive"],
            true
        );
    }
    #[test]
    fn compressed_diagnostics_are_searchable_without_changing_saved_bytes() {
        let temporary = tempfile::tempdir().unwrap();
        let store = ReportStore::open_at(&temporary.path().join("reports.sqlite3")).unwrap();
        let mut report = sample(77);
        report["result"]["analysis"]["code_observations"] = json!([{"validation":{"caller_trust":{"routes":{"topic":"unique_compressed_source_topic","padding":"x".repeat(8000)}}}}]);
        report["result"]["analysis"]["owasp_data_flow"] = json!([{"file":"ledger.js","inputs":[{"ownership":{"kind":"unique_compressed_owner_topic","padding":"scope ".repeat(1000)}}]}]);
        crate::source_evidence::compact(&mut report["result"]);
        assert!(report["result"]["analysis"]["source_evidence_pool"]
            .as_object()
            .unwrap()
            .values()
            .any(|v| v["model_version"] == "source-evidence-gzip-v1"));
        let id = "00000000-0000-0000-0000-00000000cafe";
        store.save(id, &report).unwrap();
        assert_eq!(
            store
                .list("unique_compressed_source_topic", "static_analysis", 25, 0)
                .unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.get(id).unwrap(), report);
        assert_eq!(
            store
                .list("unique_compressed_owner_topic", "static_analysis", 25, 0)
                .unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    fn sample(index: usize) -> Value {
        json!({"report_schema_version":1,"kind":"static_analysis","item":{"id":"mgijmajocgfcbeboacabfgobmjgjcoja","name":format!("Sample {index}")},
          "captured_at_ms":1000+index as i64,"completed_at_ms":2000+index as i64,
          "result":{"acquisition":{"sha256":"abc"},"analysis":{"schema_version":4,
            "extension_id":"mgijmajocgfcbeboacabfgobmjgjcoja",
            "urls":[{"domain":"example.org"}],"libraries":[{"name":"Mustache"}]}}})
    }

    #[test]
    fn offline_extension_lookup_uses_latest_names_ids_and_capture_time_without_changing_reports() {
        let dir = tempfile::tempdir().unwrap();
        let store = ReportStore::open_at(&dir.path().join("lookup.db")).unwrap();
        let mut old = sample(0);
        old["item"]["name"] = json!("Old extension name");
        let mut newest = sample(1);
        newest["item"]["name"] = json!("Ünicode Tool");
        store
            .save("00000000-0000-0000-0000-000000000001", &old)
            .unwrap();
        store
            .save("00000000-0000-0000-0000-000000000002", &newest)
            .unwrap();
        let found = store.extension_lookup("ÜNI").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["name"], "Ünicode Tool");
        assert_eq!(
            found[0]["metadata_captured_at_ms"],
            newest["captured_at_ms"]
        );
        assert_eq!(
            store
                .extension_lookup("mgijmajocgfcbeboacabfgobmjgjcoja")
                .unwrap()
                .len(),
            1
        );
        assert!(store
            .extension_lookup("Old extension name")
            .unwrap()
            .is_empty());
        assert!(store.extension_lookup("example.org").unwrap().is_empty());
        assert_eq!(
            store.get("00000000-0000-0000-0000-000000000001").unwrap(),
            old
        );
        assert_eq!(
            store.get("00000000-0000-0000-0000-000000000002").unwrap(),
            newest
        );
    }

    #[test]
    fn dynamic_reports_are_searchable_and_require_matching_isolation_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let store = ReportStore::open_at(&directory.path().join("reports.sqlite3")).unwrap();
        let mut report = sample(0);
        let hash = "a".repeat(64);
        let extension_id = report["item"]["id"].clone();
        report["kind"] = json!("dynamic_analysis");
        report["result"]["acquisition"]["sha256"] = json!(hash);
        report["result"]["analysis"]["sha256"] = json!(hash);
        report["result"]["analysis"]["signature_verified"] = json!(true);
        report["result"]["analysis"]["webstore_proof_verified"] = json!(true);
        report["result"]["dynamic_schema_version"] = json!(1);
        report["result"]["chrome_probe"] = json!({
            "schema_version":1,"mode":"offline_real_chrome","source_extension_id":extension_id,
            "extension_id_in_sandbox":extension_id,"archive_sha256":hash,
            "extension_id_matches_source":true,"extension_enabled":true,"signature_verified":true,
            "webstore_proof_verified":true,"temporary_crx_retained":false,"network_interfaces":["lo"],
            "network_probe":{"connected":false,"error":"ENETUNREACH"},
            "network_checks":{"udp_literal_ip":{"sent":false,"error":"ENETUNREACH"},"external_dns":{"resolved":false}},
            "host_home_visible":false,"system_write_blocked":true,"memory_cap_bytes":2147483648u64,
            "chrome_sandbox_status":"PID namespaces\tYes Network namespaces\tYes Seccomp-BPF sandbox\tYes You are adequately sandboxed.",
            "analysis_started_at_ms":1100,"analysis_completed_at_ms":1900,
            "requests":[{"method":"POST","url":"https://dynamic-only.example.test/upload","status":null,"error":"net::ERR_INTERNET_DISCONNECTED"}],
            "entry_point_coverage":[{"path":"module-worker.js","status":"parsed"}]
        });
        let id = "00000000-0000-0000-0000-00000000abcd";
        report["result"]["runtime_error_review"] =
            json!({"schema_version":1,"summary":"Configuration readiness race"});
        report["result"]["security_assessment"] = json!({"model_version":"extension-guidance-v3","available":true,"score":23,"band":"Review suggested"});
        report["result"]["chrome_probe"]["security_validation"]["caller_probes"] = json!({"model_version":"ordinary-caller-probes-v1","scope":"Unique caller probe search fixture"});
        report["result"]["chrome_probe"]["security_validation"]["original_sites"] = json!({"checks":[{"model_version":"caller-predicate-observation-v1","condition":"unique_branch_condition","value_type":"string"}]});
        store.save(id, &report).unwrap();
        for query in [
            "dynamic-only.example.test",
            "POST",
            "module-worker.js",
            "INTERNET_DISCONNECTED",
            "Configuration readiness race",
            "extension-guidance-v3",
            "ordinary-caller-probes-v1",
            "Unique caller probe search fixture",
            "caller-predicate-observation-v1",
            "unique_branch_condition",
        ] {
            assert_eq!(
                store.list(query, "dynamic_analysis", 25, 0).unwrap()["items"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        }
        assert!(store
            .list("dynamic-only.example.test", "static_analysis", 25, 0)
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(store.get(id).unwrap(), report);
        for query in ["", "extension-guidance-v3"] {
            let listed = store.list(query, "dynamic_analysis", 25, 0).unwrap();
            assert_eq!(listed["items"][0]["assessment_score"], 23);
            assert_eq!(listed["items"][0]["assessment_band"], "Review suggested");
        }
        let mut legacy = report.clone();
        legacy["result"]["security_assessment"]["model_version"] = json!("suspicion-v1");
        let legacy_id = "00000000-0000-0000-0000-00000000abce";
        store.save(legacy_id, &legacy).unwrap();
        let legacy_rows = store
            .list("suspicion-v1", "dynamic_analysis", 25, 0)
            .unwrap();
        assert_eq!(legacy_rows["items"].as_array().unwrap().len(), 1);
        assert!(legacy_rows["items"][0]["assessment_score"].is_null());
        assert_eq!(
            store.get(legacy_id).unwrap()["result"]["security_assessment"]["score"],
            23
        );
        for (key, value) in [
            ("archive_sha256", json!("b".repeat(64))),
            ("source_extension_id", json!("a".repeat(32))),
            ("network_interfaces", json!(["lo", "eth0"])),
            ("temporary_crx_retained", json!(true)),
            ("chrome_sandbox_status", json!("sandbox unavailable")),
        ] {
            let mut invalid = report.clone();
            invalid["result"]["chrome_probe"][key] = value;
            assert!(
                store
                    .save("00000000-0000-0000-0000-00000000abce", &invalid)
                    .is_err(),
                "{key}"
            );
        }
        let mut compared = report.clone();
        let mut peer = report["result"]["chrome_probe"].clone();
        peer["analysis_started_at_ms"] = json!(1900);
        peer["analysis_completed_at_ms"] = json!(1950);
        compared["result"]["chrome_probe"]["comparison_run"] =
            json!({"status":"completed","probe":peer});
        store
            .save("00000000-0000-0000-0000-00000000abcf", &compared)
            .unwrap();
        for (key, value) in [
            ("archive_sha256", json!("b".repeat(64))),
            ("analysis_started_at_ms", json!(1800)),
            ("analysis_completed_at_ms", json!(2100)),
            ("comparison_run", json!({"status":"completed"})),
            (
                "requests",
                json!([{"url":"https://external.example.test/","status":200}]),
            ),
        ] {
            let mut invalid = compared.clone();
            invalid["result"]["chrome_probe"]["comparison_run"]["probe"][key] = value;
            assert!(
                store
                    .save("00000000-0000-0000-0000-00000000abd0", &invalid)
                    .is_err(),
                "peer {key}"
            );
        }
        report["result"]["chrome_probe"]["requests"][0]["status"] = json!(200);
        assert!(store
            .save("00000000-0000-0000-0000-00000000abce", &report)
            .is_err());
    }

    fn catalog_id(mut index: usize) -> String {
        let mut bytes = [b'a'; 32];
        for place in (0..32).rev() {
            bytes[place] = b'a' + (index % 16) as u8;
            index /= 16;
        }
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn catalog_items(count: usize) -> Vec<Value> {
        (0..count)
            .map(|index| {
                json!({"rank":index+1,"id":catalog_id(index),
            "name":format!("Catalog Item {index}"),"users":1000-index as i64,
            "publisher":"Fixture Publisher"})
            })
            .collect()
    }

    #[test]
    fn imports_thousand_ranked_items_for_lookup_and_batch() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ReportStore::open_at(&dir.path().join("reports.db")).unwrap();
        let captured = now_ms();
        let status = store
            .import_catalog(
                "https://example.test/catalog",
                captured,
                &catalog_items(1000),
            )
            .unwrap();
        assert_eq!(status["count"], 1000);
        let found = store.catalog_lookup("Item 999").unwrap().unwrap();
        assert_eq!(found[0]["rank"], 1000);
        assert_eq!(found[0]["source"], "https://example.test/catalog");
        let by_lookup_id = store.catalog_lookup(&catalog_id(999)).unwrap().unwrap();
        assert_eq!(by_lookup_id[0]["id"], catalog_id(999));
        let by_id = store.catalog_item_by_id(&catalog_id(999)).unwrap().unwrap();
        assert_eq!(by_id["publisher"], "Fixture Publisher");
        assert_eq!(by_id["catalog_captured_at_ms"], captured);
        let batch = store
            .start_catalog_job("12345678-1234-1234-1234-123456789abc")
            .unwrap();
        assert_eq!(batch["total"], 1000);
        assert_eq!(store.list_jobs(20, 0).unwrap()["items"][0]["pending"], 1000);
    }

    #[test]
    fn invalid_catalog_import_preserves_previous_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ReportStore::open_at(&dir.path().join("reports.db")).unwrap();
        let captured = now_ms();
        store
            .import_catalog("https://example.test/first", captured, &catalog_items(2))
            .unwrap();
        let mut invalid = catalog_items(2);
        invalid[1]["rank"] = json!(1);
        assert!(store
            .import_catalog("https://example.test/bad", captured, &invalid)
            .is_err());
        assert_eq!(
            store.catalog_status().unwrap()["source_url"],
            "https://example.test/first"
        );
        assert_eq!(
            store
                .catalog_lookup("Item 1")
                .unwrap()
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        store
            .import_catalog(
                "https://example.test/replacement",
                captured,
                &catalog_items(1),
            )
            .unwrap();
        assert!(store
            .catalog_lookup("Item 1")
            .unwrap()
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn thousand_reports_are_paged_and_searchable() {
        let dir = tempfile::tempdir().unwrap();
        let store = ReportStore::open_at(&dir.path().join("reports.db")).unwrap();
        for i in 0..1000 {
            store.save(&format!("{i:032x}"), &sample(i)).unwrap();
        }
        let first = store.list("Mustache", "", 50, 0).unwrap();
        assert_eq!(first["items"].as_array().unwrap().len(), 50);
        assert_eq!(first["has_more"], true);
        assert_eq!(
            store.list("Sample 999", "static_analysis", 50, 0).unwrap()["items"][0]["name"],
            "Sample 999"
        );
        assert_eq!(store.prune(100).unwrap()["deleted"], 900);
        assert_eq!(
            store.list("", "", 50, 100).unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert!(store.list("Sample 0", "", 50, 0).unwrap()["items"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(
            store.list("%", "", 50, 0).unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn searches_international_extension_names() {
        let dir = tempfile::tempdir().unwrap();
        let store = ReportStore::open_at(&dir.path().join("reports.db")).unwrap();
        let mut report = sample(0);
        report["item"]["name"] = json!("Überprüfung");
        store
            .save("12345678-1234-1234-1234-123456789abc", &report)
            .unwrap();
        assert_eq!(
            store.list("ÜBER", "", 25, 0).unwrap()["items"][0]["name"],
            "Überprüfung"
        );
    }

    #[test]
    fn shared_namespace_audits_and_failed_preflight_are_searchable() {
        let dir = tempfile::tempdir().unwrap();
        let store = ReportStore::open_at(&dir.path().join("reports.db")).unwrap();
        let mut report = sample(0);
        report["result"]["analysis"]["reference_audits"] = json!({"hash":{"model_version":"export-reference-audit-v1","unmodeled_uses":[{"expression":"namespaceTransferMarker"}]}});
        report["result"]["dynamic_attempt"] =
            json!({"status":"unavailable","reason":"namespace_memory_preflight"});
        report["result"]["analysis"]["source_evidence_pool"] = json!({"hash":{"model_version":"source-evidence-ref-v1","scope":"sharedSourceDiagnosticMarker"}});
        store
            .save("12345678-1234-1234-1234-123456789abc", &report)
            .unwrap();
        for query in [
            "export-reference-audit-v1",
            "namespaceTransferMarker",
            "namespace_memory_preflight",
            "sharedSourceDiagnosticMarker",
        ] {
            assert_eq!(
                store.list(query, "", 25, 0).unwrap()["items"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        }
    }
    #[test]
    fn source_flow_coverage_is_searchable_even_without_a_matched_finding() {
        let directory = tempfile::tempdir().unwrap();
        let store = ReportStore::open_at(&directory.path().join("reports.sqlite3")).unwrap();
        let mut report = sample(0);
        let id = "12345678-1234-1234-1234-123456789abc";
        report["result"]["analysis"]["owasp_data_flow"] = json!([{"model_version":"owasp-data-flow-v1","file":"coverage-only.js","checks":{"sensitive_network":{"inputs_checked":5,"unresolved_inputs":5,"matched_paths":0}}}]);
        store.save(id, &report).unwrap();
        for query in ["owasp-data-flow-v1", "coverage-only.js"] {
            assert_eq!(
                store.list(query, "", 25, 0).unwrap()["items"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        }
        assert_eq!(store.get(id).unwrap(), report);
    }
    #[test]
    fn searches_developer_metadata_without_indexing_icon_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let store = ReportStore::open_at(&dir.path().join("reports.db")).unwrap();
        let mut report = sample(0);
        report["item"]["developer_name"] = json!("Example Developer Group");
        report["result"]["analysis"]["manifest_author"] = json!("Archive Author");
        report["result"]["analysis"]["icon"] =
            json!({"data_url":"data:image/png;base64,U2VjcmV0SWNvblBheWxvYWQ="});
        store
            .save("12345678-1234-1234-1234-123456789abc", &report)
            .unwrap();
        assert_eq!(
            store.list("Developer Group", "", 25, 0).unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.list("Archive Author", "", 25, 0).unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(store.list("SecretIconPayload", "", 25, 0).unwrap()["items"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn live_full_archive_claim_is_not_reclaimed_at_the_old_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ReportStore::open_at(&dir.path().join("reports.db")).unwrap();
        let id = "12345678-1234-1234-1234-123456789abc";
        store.create_job(id, &[sample(0)["item"].clone()]).unwrap();
        let (index, _, _) = store.next_job_item(id).unwrap().unwrap();
        store
            .conn
            .execute(
                "UPDATE job_items SET claimed_at_ms=?3 WHERE job_id=?1 AND item_index=?2",
                params![id, index, now_ms() - 100_000],
            )
            .unwrap();
        assert!(store.next_job_item(id).unwrap().is_none());
        store
            .conn
            .execute(
                "UPDATE job_items SET claimed_at_ms=?3 WHERE job_id=?1 AND item_index=?2",
                params![id, index, now_ms() - 300_000],
            )
            .unwrap();
        assert_eq!(store.next_job_item(id).unwrap().unwrap().0, index);
    }

    #[test]
    fn batch_state_survives_reopen_and_failures() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reports.db");
        let id = "12345678-1234-1234-1234-123456789abc";
        let mut store = ReportStore::open_at(&path).unwrap();
        store
            .create_job(id, &[sample(0)["item"].clone(), sample(1)["item"].clone()])
            .unwrap();
        let (index, _, _) = store.next_job_item(id).unwrap().unwrap();
        drop(store);
        let mut store = ReportStore::open_at(&path).unwrap();
        assert_ne!(store.next_job_item(id).unwrap().unwrap().0, index);
        store
            .conn
            .execute(
                "UPDATE job_items SET claimed_at_ms=0 WHERE job_id=?1 AND item_index=?2",
                params![id, index],
            )
            .unwrap();
        assert_eq!(store.next_job_item(id).unwrap().unwrap().0, index);
        store
            .finish_job_item(id, index, Some("archive unavailable"))
            .unwrap();
        assert_eq!(store.job_status(id).unwrap()["failed"], 1);
    }

    #[test]
    fn batch_history_is_paged_with_failure_counts() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ReportStore::open_at(&dir.path().join("reports.db")).unwrap();
        for index in 1..=3 {
            store
                .create_job(&format!("{index:032x}"), &[sample(index)["item"].clone()])
                .unwrap();
        }
        let (item_index, _, _) = store
            .next_job_item(&format!("{:032x}", 2))
            .unwrap()
            .unwrap();
        store
            .finish_job_item(
                &format!("{:032x}", 2),
                item_index,
                Some("archive unavailable"),
            )
            .unwrap();
        let first = store.list_jobs(2, 0).unwrap();
        assert_eq!(first["items"].as_array().unwrap().len(), 2);
        assert_eq!(first["has_more"], true);
        let second = store.list_jobs(2, 2).unwrap();
        assert_eq!(second["items"].as_array().unwrap().len(), 1);
        let mut all = first["items"].as_array().unwrap().clone();
        all.extend(second["items"].as_array().unwrap().iter().cloned());
        assert_eq!(
            all.iter()
                .find(|job| job["id"] == format!("{:032x}", 2))
                .unwrap()["failed"],
            1
        );
    }

    #[test]
    fn upgrades_existing_reports_and_running_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reports.db");
        let id = "12345678-1234-1234-1234-123456789abc";
        let mut store = ReportStore::open_at(&path).unwrap();
        store.save(id, &sample(7)).unwrap();
        store.create_job(id, &[sample(7)["item"].clone()]).unwrap();
        store.next_job_item(id).unwrap().unwrap();
        store
            .conn
            .execute_batch(
                "DROP TRIGGER reports_search_insert;
             DROP TRIGGER reports_search_delete;
             DROP TABLE report_search;
             ALTER TABLE job_items DROP COLUMN claimed_at_ms;
             DROP TABLE catalog_items;
             DROP TABLE catalog_meta;
             PRAGMA user_version=1;",
            )
            .unwrap();
        drop(store);
        let mut store = ReportStore::open_at(&path).unwrap();
        let recoveries = fs::read_dir(dir.path().join("backups"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recoveries.len(), 1);
        let recovery = Connection::open(recoveries[0].path()).unwrap();
        assert_eq!(
            recovery
                .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        let raw: String = recovery
            .query_row("SELECT report_json FROM reports WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(serde_json::from_str::<Value>(&raw).unwrap(), sample(7));
        assert_eq!(
            store.list("example.org", "", 25, 0).unwrap()["items"][0]["id"],
            id
        );
        assert_eq!(store.next_job_item(id).unwrap().unwrap().0, 0);
    }

    #[test]
    fn concurrent_batch_claims_choose_different_items() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reports.db");
        let id = "12345678-1234-1234-1234-123456789abc";
        let mut store = ReportStore::open_at(&path).unwrap();
        store
            .create_job(id, &[sample(0)["item"].clone(), sample(1)["item"].clone()])
            .unwrap();
        drop(store);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let handles = (0..2)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let mut store = ReportStore::open_at(&path).unwrap();
                    barrier.wait();
                    store.next_job_item(id).unwrap().unwrap().0
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        let indices = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>();
        assert_ne!(indices[0], indices[1]);
    }

    #[test]
    fn concurrent_first_open_migrates_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reports.db");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let handles = (0..2)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let store = ReportStore::open_at(&path).unwrap();
                    store.list("", "", 25, 0).unwrap();
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        for handle in handles {
            handle.join().unwrap();
        }
        let store = ReportStore::open_at(&path).unwrap();
        let version: i64 = store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 4);
    }

    #[test]
    fn thousand_item_batch_is_bounded_and_resumable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reports.db");
        let id = "12345678-1234-1234-1234-123456789abc";
        let items = (0..1000)
            .map(|i| sample(i)["item"].clone())
            .collect::<Vec<_>>();
        let started = std::time::Instant::now();
        let mut store = ReportStore::open_at(&path).unwrap();
        store.create_job(id, &items).unwrap();
        drop(store);
        let mut store = ReportStore::open_at(&path).unwrap();
        for _ in 0..1000 {
            let (index, _, _) = store.next_job_item(id).unwrap().unwrap();
            store.finish_job_item(id, index, None).unwrap();
        }
        let status = store.job_status(id).unwrap();
        assert_eq!(status["complete"], 1000);
        assert_eq!(status["done"], true);
        assert!(store.next_job_item(id).unwrap().is_none());
        eprintln!(
            "1,000-item batch state: {:?}; db: {} bytes",
            started.elapsed(),
            fs::metadata(path).unwrap().len()
        );
    }

    #[test]
    #[ignore = "run explicitly for the Phase 3 storage scale check"]
    fn phase3_scale_benchmark() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reports.db");
        let store = ReportStore::open_at(&path).unwrap();
        let started = std::time::Instant::now();
        for i in 0..1000 {
            let mut report = sample(i);
            report["result"]["analysis"]["urls"]=json!((0..100).map(|n| {
                json!({"url":format!("https://host{n}.example.org/long/path/for/extension/{i}/resource/{n}"),
                    "domain":format!("host{n}.example.org"),"interaction":"fetch call argument"})
            }).collect::<Vec<_>>());
            store.save(&format!("{i:032x}"), &report).unwrap();
        }
        let ingest = started.elapsed();
        let search_started = std::time::Instant::now();
        let page = store
            .list("host99.example.org", "static_analysis", 50, 0)
            .unwrap();
        let search = search_started.elapsed();
        assert_eq!(page["items"].as_array().unwrap().len(), 50);
        assert_eq!(page["has_more"], true);
        let response_bytes = serde_json::to_vec(&page).unwrap().len();
        #[cfg(target_os = "linux")]
        let rss = fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find(|line| line.starts_with("VmHWM:"))
            .unwrap()
            .to_owned();
        #[cfg(not(target_os = "linux"))]
        let rss = String::from("not measured");
        eprintln!("phase3 benchmark: ingest={ingest:?}, search={search:?}, page={response_bytes} bytes, db={} bytes, {rss}",
            fs::metadata(path).unwrap().len());
    }
}
