//! Offline reruns accept a report ID, never a client-supplied path or URL.
use crate::{
    acquisition::Download,
    archive_store, dynamic,
    report_store::{self, ReportStore},
    worker,
};
use serde_json::{json, Value};

fn identity(report: &Value) -> Result<(&str, &str), String> {
    if !matches!(
        report["kind"].as_str(),
        Some("static_analysis" | "dynamic_analysis")
    ) {
        return Err("This report has no verified CRX archive".into());
    }
    let analysis = &report["result"]["analysis"];
    let id = analysis["extension_id"]
        .as_str()
        .filter(|id| crate::valid_extension_id(id))
        .ok_or("Invalid report extension ID")?;
    let hash = report["result"]["acquisition"]["sha256"]
        .as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
        .ok_or("Invalid report archive hash")?;
    if report["item"]["id"] != id
        || analysis["sha256"] != hash
        || analysis["signature_verified"] != true
        || analysis["webstore_proof_verified"] != true
    {
        return Err("Report archive identity or signature verification is incomplete".into());
    }
    Ok((id, hash))
}

pub fn status(report: &Value) -> Result<Value, String> {
    identity(report)?;
    let hash = report["result"]["acquisition"]["sha256"].as_str().unwrap();
    match archive_store::acquire(hash) {
        Ok(archive) => Ok(
            json!({"available":true,"sha256":hash,"bytes":archive.bytes,"download_allowed":false}),
        ),
        Err(reason) => Ok(json!({"available":false,"reason":reason,"download_allowed":false})),
    }
}

pub fn analyze_and_save(data: &Value) -> Result<Value, String> {
    let store = ReportStore::open_default()?;
    rerun(
        &store,
        data,
        archive_store::acquire,
        |id, archive, dynamic_mode| {
            if dynamic_mode {
                let status = dynamic::status()?;
                if status["available"] != true {
                    return Err(status["reason"]
                        .as_str()
                        .unwrap_or("Offline Chrome sandbox unavailable")
                        .into());
                }
                dynamic::analyze_acquired(id, archive)
            } else {
                worker::analyze_download(id, archive)
            }
        },
    )
}

fn rerun(
    store: &ReportStore,
    data: &Value,
    open: impl FnOnce(&str) -> Result<Download, String>,
    analyze: impl FnOnce(&str, &Download, bool) -> Result<Value, String>,
) -> Result<Value, String> {
    let source_id = data["source_report_id"]
        .as_str()
        .ok_or("Missing source report ID")?;
    let report_id = data["report_id"].as_str().ok_or("Missing new report ID")?;
    if !report_store::valid_id(report_id) || source_id == report_id || store.has(report_id)? {
        return Err("Use a new report ID to preserve existing reports".into());
    }
    let dynamic_mode = match data["mode"].as_str() {
        Some("static") => false,
        Some("dynamic") => true,
        _ => return Err("Choose code only or code with offline Chrome".into()),
    };
    let original = store.get(source_id)?;
    let (id, hash) = identity(&original)?;
    let captured = report_store::now_ms();
    // No download function or source-viewer fallback is reachable here.
    crate::analysis_job::stage("archive_check", "Checking the saved CRX archive")?;
    let archive = open(hash)?;
    if archive.sha256 != hash
        || original["result"]["acquisition"]["bytes"]
            .as_u64()
            .is_some_and(|n| n != archive.bytes)
    {
        return Err("Saved archive does not match the source report".into());
    }
    let mut result = analyze(id, &archive, dynamic_mode)?;
    if result["analysis"]["extension_id"] != id
        || result["analysis"]["sha256"] != hash
        || result["analysis"]["signature_verified"] != true
        || result["analysis"]["webstore_proof_verified"] != true
    {
        return Err("Reanalysis did not verify the original signed archive".into());
    }
    result["acquisition"] = archive.metadata();
    let reused_at = report_store::now_ms();
    result["archive_storage"] = json!({"retained":true,"sha256":hash,"bytes":archive.bytes,
        "relative_path":format!("archives/{hash}.crx"),"reused_at_ms":reused_at});
    let previous = &original["result"]["archive_storage"];
    if previous["retained"] == true && previous["sha256"] == hash {
        if let Some(saved) = previous["saved_at_ms"].as_i64().filter(|n| *n > 0) {
            result["archive_storage"]["saved_at_ms"] = json!(saved);
        }
    }
    let first_capture = original["analysis_rerun"]["archive_original_captured_at_ms"]
        .as_i64()
        .or_else(|| original["captured_at_ms"].as_i64());
    let report = json!({"report_schema_version":1,"kind":if dynamic_mode {"dynamic_analysis"}else{"static_analysis"},
        "item":original["item"],"captured_at_ms":captured,"completed_at_ms":report_store::now_ms().max(captured),"result":result,
        "analysis_rerun":{"source_report_id":source_id,"input":"saved_crx","archive_sha256":hash,
            "archive_original_captured_at_ms":first_capture,"new_archive_download":false}});
    crate::analysis_job::stage("saving_report", "Saving report")?;
    let mut saved = store.save(report_id, &report)?;
    saved["archive_source"] = json!("saved_archive");
    saved["source_report_id"] = json!(source_id);
    saved["new_archive_download"] = json!(false);
    saved["archive_retained"] = json!(true);
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    const SOURCE: &str = "11111111-1111-1111-1111-111111111111";
    const NEW: &str = "22222222-2222-2222-2222-222222222222";
    fn fixture() -> (tempfile::TempDir, ReportStore, Value, Download) {
        let dir = tempfile::tempdir().unwrap();
        let store = ReportStore::open_at(&dir.path().join("reports.sqlite3")).unwrap();
        let bytes = b"inert saved-archive test fixture";
        let hash = format!("{:x}", Sha256::digest(bytes));
        let mut archive = tempfile::tempfile().unwrap();
        archive.write_all(bytes).unwrap();
        let result = json!({"analysis":{"schema_version":4,"extension_id":"a".repeat(32),"sha256":hash,"signature_verified":true,"webstore_proof_verified":true},"acquisition":{"sha256":hash,"bytes":bytes.len()},"archive_storage":{"retained":true,"sha256":hash,"saved_at_ms":1234}});
        let original = json!({"report_schema_version":1,"kind":"static_analysis","item":{"id":"a".repeat(32),"name":"Saved version","version":"1","developer_captured_at_ms":999},"captured_at_ms":1000,"completed_at_ms":2000,"result":result});
        store.save(SOURCE, &original).unwrap();
        (
            dir,
            store,
            original,
            Download {
                archive,
                source_host: "saved_archive".into(),
                sha256: hash,
                bytes: bytes.len() as u64,
                crx_version: 3,
                download_hosts: vec![],
            },
        )
    }
    fn request() -> Value {
        json!({"source_report_id":SOURCE,"report_id":NEW,"mode":"static"})
    }
    #[test]
    fn rerun_creates_a_separate_report_without_refreshing_metadata() {
        let (_dir, store, original, archive) = fixture();
        let result = original["result"].clone();
        let reply = rerun(
            &store,
            &request(),
            |hash| {
                assert_eq!(hash, archive.sha256);
                Ok(archive)
            },
            |id, _, dynamic| {
                assert_eq!(id, "a".repeat(32));
                assert!(!dynamic);
                Ok(result)
            },
        )
        .unwrap();
        assert_eq!(reply["new_archive_download"], false);
        assert_eq!(reply["archive_source"], "saved_archive");
        let saved = store.get(NEW).unwrap();
        assert_eq!(store.get(SOURCE).unwrap(), original);
        assert_eq!(store.report_count().unwrap(), 2);
        assert_eq!(saved["item"], original["item"]);
        assert_eq!(saved["analysis_rerun"]["source_report_id"], SOURCE);
        assert_eq!(
            saved["analysis_rerun"]["archive_original_captured_at_ms"],
            1000
        );
        assert_eq!(saved["result"]["archive_storage"]["saved_at_ms"], 1234);
        assert!(saved["captured_at_ms"].as_i64().unwrap() > 2000);
        assert!(rerun(
            &store,
            &request(),
            |_| panic!("Existing ID must fail before intake"),
            |_, _, _| panic!("must not run")
        )
        .is_err());
        assert_eq!(store.get(SOURCE).unwrap(), original);
    }
    #[test]
    fn missing_or_changed_archives_never_reach_analysis() {
        let (_dir, store, original, mut archive) = fixture();
        assert!(rerun(
            &store,
            &request(),
            |_| Err("Missing saved archive; no download".into()),
            |_, _, _| panic!("must not run")
        )
        .unwrap_err()
        .contains("no download"));
        archive.sha256 = "b".repeat(64);
        assert!(rerun(
            &store,
            &request(),
            |_| Ok(archive),
            |_, _, _| panic!("must not run")
        )
        .is_err());
        assert!(!store.has(NEW).unwrap());
        assert_eq!(store.get(SOURCE).unwrap(), original);
    }
    #[test]
    fn rejects_overwrites_and_unrecognized_modes_before_reading_archive() {
        let (_dir, store, original, _archive) = fixture();
        for data in [
            json!({"source_report_id":SOURCE,"report_id":SOURCE,"mode":"static"}),
            json!({"source_report_id":SOURCE,"report_id":NEW,"mode":"online"}),
            json!({"source_report_id":SOURCE,"report_id":"../outside","mode":"static"}),
        ] {
            assert!(rerun(
                &store,
                &data,
                |_| panic!("must not open"),
                |_, _, _| panic!("must not run")
            )
            .is_err());
        }
        assert_eq!(store.get(SOURCE).unwrap(), original);
    }
    #[test]
    fn source_verification_and_new_signature_verification_are_required() {
        let (_dir, store, original, archive) = fixture();
        let mut invalid = original.clone();
        invalid["result"]["analysis"]["signature_verified"] = json!(false);
        assert!(identity(&invalid).is_err());
        invalid = original.clone();
        invalid["result"]["analysis"]["sha256"] = json!("b".repeat(64));
        assert!(identity(&invalid).is_err());
        invalid = original.clone();
        invalid["item"]["id"] = json!("b".repeat(32));
        assert!(identity(&invalid).is_err());
        let mut changed = original["result"].clone();
        changed["analysis"]["webstore_proof_verified"] = json!(false);
        assert!(rerun(&store, &request(), |_| Ok(archive), |_, _, _| Ok(changed)).is_err());
        assert!(!store.has(NEW).unwrap());
    }
    #[test]
    fn chrome_failure_is_an_error_without_a_static_fallback() {
        let (_dir, store, original, archive) = fixture();
        let mut data = request();
        data["mode"] = json!("dynamic");
        let error = rerun(
            &store,
            &data,
            |_| Ok(archive),
            |_, _, dynamic| {
                assert!(dynamic);
                Err("Offline Chrome unavailable".into())
            },
        )
        .unwrap_err();
        assert!(error.contains("Chrome unavailable"));
        assert!(!store.has(NEW).unwrap());
        assert_eq!(store.get(SOURCE).unwrap(), original);
    }
}
