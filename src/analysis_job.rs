//! Cancellation is a private flag; clients never supply a PID or command.
use crate::{library_fs as local, report_store};
use serde_json::{json, Value};
use std::{cell::RefCell, fs::File, path::PathBuf};
#[derive(Clone)]
pub struct Context {
    folder: PathBuf,
}
thread_local! {static CURRENT:RefCell<Option<Context>>=const{RefCell::new(None)};}
pub struct Guard {
    context: Context,
    _owner: File,
    finished: bool,
}
fn folder(id: &str) -> Result<PathBuf, String> {
    local::valid_token(id)?;
    Ok(local::area("scans")?.join(id))
}
impl Guard {
    pub fn start(id: &str, name: &str) -> Result<Self, String> {
        let p = folder(id)?;
        local::private_dir(&p)?;
        let owner = local::lock(&p.join("owner.lock"), true, true)?;
        let _control = local::lock(&p.join("control.lock"), true, false)?;
        if p.join("cancel.json").exists() {
            std::fs::remove_file(p.join("cancel.json")).map_err(|e| e.to_string())?;
        }
        local::atomic_json(
            &p.join("status.json"),
            &json!({"id":id,"name":name.chars().take(200).collect::<String>(),"state":"running","stage":"preparing","message":"Preparing analysis","started_at_ms":report_store::now_ms(),"updated_at_ms":report_store::now_ms(),"cancellable":true}),
        )?;
        let index = local::area("scans")?.join("index.json");
        {
            let _index = local::lock(&index.with_extension("lock"), true, false)?;
            let mut ids = if index.exists() {
                local::read_json(&index, 65536)?
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            ids.retain(|v| v != id);
            ids.insert(0, json!(id));
            ids.truncate(1000);
            local::atomic_json(&index, &json!(ids))?;
        }
        let c = Context { folder: p };
        CURRENT.with(|v| *v.borrow_mut() = Some(c.clone()));
        Ok(Self {
            context: c,
            _owner: owner,
            finished: false,
        })
    }
    pub fn finish(mut self, result: &Result<Value, String>) {
        let _ = self.context.finish(result);
        self.finished = true;
        CURRENT.with(|v| *v.borrow_mut() = None);
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        CURRENT.with(|v| *v.borrow_mut() = None);
        if !self.finished {
            let _ = self.context.finish(&Err("Analysis interrupted".into()));
        }
    }
}
impl Context {
    pub fn stage(&self, stage: &str, message: &str) -> Result<(), String> {
        let _lock = local::lock(&self.folder.join("control.lock"), true, false)?;
        self.check()?;
        let mut v = local::read_json(&self.folder.join("status.json"), 8192)?;
        v["stage"] = json!(stage);
        v["message"] = json!(message.chars().take(200).collect::<String>());
        v["updated_at_ms"] = json!(report_store::now_ms());
        v["cancellable"] = json!(stage != "saving_report");
        local::atomic_json(&self.folder.join("status.json"), &v)
    }
    pub fn check(&self) -> Result<(), String> {
        if self.folder.join("cancel.json").exists() {
            return Err("Analysis cancelled".into());
        }
        Ok(())
    }
    fn finish(&self, r: &Result<Value, String>) -> Result<(), String> {
        let _lock = local::lock(&self.folder.join("control.lock"), true, false)?;
        let mut v = local::read_json(&self.folder.join("status.json"), 8192)?;
        let cancelled = r.as_ref().err().is_some_and(|e| e == "Analysis cancelled")
            && self.folder.join("cancel.json").exists();
        v["state"] = json!(if r.is_ok() {
            "complete"
        } else if cancelled {
            "cancelled"
        } else {
            "failed"
        });
        v["message"] = json!(match r {
            Ok(_) => "Report saved".to_string(),
            Err(e) => e.chars().take(500).collect(),
        });
        v["cancellable"] = json!(false);
        v["updated_at_ms"] = json!(report_store::now_ms());
        local::atomic_json(&self.folder.join("status.json"), &v)
    }
}
pub fn context() -> Option<Context> {
    CURRENT.with(|v| v.borrow().clone())
}
pub fn check() -> Result<(), String> {
    context().map_or(Ok(()), |c| c.check())
}
pub fn stage(stage: &str, message: &str) -> Result<(), String> {
    context().map_or(Ok(()), |c| c.stage(stage, message))
}
pub fn status(id: &str) -> Result<Value, String> {
    let p = folder(id)?;
    let mut v = local::read_json(&p.join("status.json"), 8192)?;
    if matches!(v["state"].as_str(), Some("running" | "cancelling")) {
        if let Ok(_owner) = local::lock(&p.join("owner.lock"), true, true) {
            let _control = local::lock(&p.join("control.lock"), true, false)?;
            v = local::read_json(&p.join("status.json"), 8192)?;
            if matches!(v["state"].as_str(), Some("running" | "cancelling")) {
                v["state"] = json!("interrupted");
                v["message"]=json!("The analysis process stopped. You can start a new scan; saved reports are unchanged.");
                v["cancellable"] = json!(false);
                local::atomic_json(&p.join("status.json"), &v)?;
            }
        }
    }
    v["elapsed_ms"] = json!(
        (if matches!(v["state"].as_str(), Some("running" | "cancelling")) {
            report_store::now_ms()
        } else {
            v["updated_at_ms"]
                .as_i64()
                .unwrap_or(report_store::now_ms())
        })
        .saturating_sub(
            v["started_at_ms"]
                .as_i64()
                .unwrap_or(report_store::now_ms())
        )
    );
    Ok(v)
}
pub fn cancel(id: &str) -> Result<Value, String> {
    let p = folder(id)?;
    let _control = local::lock(&p.join("control.lock"), true, false)?;
    let mut v = local::read_json(&p.join("status.json"), 8192)?;
    if matches!(v["state"].as_str(), Some("running" | "cancelling"))
        && v["cancellable"] == true
        && local::lock(&p.join("owner.lock"), true, true).is_err()
    {
        local::atomic_json(
            &p.join("cancel.json"),
            &json!({"requested_at_ms":report_store::now_ms()}),
        )?;
        v["state"] = json!("cancelling");
        v["message"] = json!("Stopping analysis and cleaning up its sandbox…");
        local::atomic_json(&p.join("status.json"), &v)?;
    }
    Ok(v)
}
pub fn list() -> Result<Value, String> {
    let dir = local::area("scans")?;
    let index = dir.join("index.json");
    let mut jobs = Vec::new();
    if index.exists() {
        for id in local::read_json(&index, 65536)?
            .as_array()
            .ok_or("Invalid scan index")?
            .iter()
            .take(1000)
            .filter_map(Value::as_str)
        {
            if let Ok(v) = status(id) {
                jobs.push(v);
                if jobs.len() >= 50 {
                    break;
                }
            }
        }
    }
    Ok(json!({"items":jobs}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancellation_and_commit_boundary_are_explicit() {
        let id = local::token().unwrap();
        let guard = Guard::start(&id, "Fixture").unwrap();
        stage("source_scan", "Scanning fixture").unwrap();
        assert_eq!(status(&id).unwrap()["stage"], "source_scan");
        cancel(&id).unwrap();
        assert_eq!(check().unwrap_err(), "Analysis cancelled");
        guard.finish(&Err("Analysis cancelled".into()));
        assert_eq!(status(&id).unwrap()["state"], "cancelled");
        let next = local::token().unwrap();
        let guard = Guard::start(&next, "Commit fixture").unwrap();
        stage("saving_report", "Saving report").unwrap();
        assert_eq!(cancel(&next).unwrap()["cancellable"], false);
        assert!(check().is_ok());
        guard.finish(&Ok(json!({})));
        assert_eq!(status(&next).unwrap()["state"], "complete");
    }
    #[test]
    fn abandoned_owner_is_detected_and_client_ids_are_closed() {
        let id = local::token().unwrap();
        {
            let guard = Guard::start(&id, "Stale fixture").unwrap();
            guard.finish(&Err("interrupted".into()));
        }
        let p = folder(&id).unwrap();
        let mut v = local::read_json(&p.join("status.json"), 8192).unwrap();
        v["state"] = json!("running");
        local::atomic_json(&p.join("status.json"), &v).unwrap();
        assert_eq!(status(&id).unwrap()["state"], "interrupted");
        assert!(cancel("../../other-process").is_err());
    }
}
