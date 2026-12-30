mod acquisition;
mod analysis_job;
mod archive_store;
mod assessment;
mod dynamic;
#[cfg(target_os = "linux")]
mod extension_handover;
mod finding_validation;
mod guidance;
mod health;
mod image_metadata;
mod install;
mod library_backup;
mod library_fs;
#[cfg(target_os = "linux")]
mod linux_setup;
mod report_store;
mod runtime_attribution;
mod saved_analysis;
mod storage_manager;
mod store_lookup;
use crx_local_host::source_evidence;
mod worker;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, Read, Write};

const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const DEV_EXTENSION_ID: &str = include_str!("../extension-id.txt");
const PACKAGED_EXTENSION_ID: &str = include_str!("../packaged-extension-id.txt");

fn packaged_mode() -> bool {
    std::env::args().nth(1).is_some_and(|arg| {
        arg == "--packaged-native"
            || arg == "--doctor-packaged"
            || arg == "--inspect-package-install"
    })
}

#[derive(Deserialize)]
struct Request {
    request_id: String,
    operation: String,
    query: Option<String>,
    extension_id: Option<String>,
    browser_version: Option<String>,
    data: Option<Value>,
}

#[derive(Serialize)]
struct Response {
    request_id: String,
    ok: bool,
    result: Option<Value>,
    error: Option<String>,
}

fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

fn process(request: Request) -> Response {
    let data = request.data.as_ref().unwrap_or(&Value::Null);
    #[cfg(target_os = "linux")]
    let _setup_guard = if matches!(
        request.operation.as_str(),
        "analyze_crx"
            | "analyze_and_save"
            | "dynamic_analyze_and_save"
            | "analyze_saved_crx_and_save"
            | "saved_archive_status"
            | "run_batch_step"
            | "list_source"
            | "get_source_chunk"
            | "get_source_file_hash"
            | "get_source_binary_chunk"
            | "get_source_image_metadata"
            | "create_backup"
            | "restore_preview"
            | "restore_apply"
            | "storage_remove"
    ) {
        match linux_setup::operation_lock(false) {
            Ok(lock) => Some(lock),
            Err(error) => {
                return Response {
                    request_id: request.request_id,
                    ok: false,
                    result: None,
                    error: Some(error),
                }
            }
        }
    } else {
        None
    };
    let _library_guard = if matches!(
        request.operation.as_str(),
        "scan_status" | "cancel_analysis" | "list_scans"
    ) {
        None
    } else {
        match library_fs::library_lock(matches!(
            request.operation.as_str(),
            "create_backup"
                | "restore_apply"
                | "storage_remove"
                | "prune_runtimes"
                | "storage_policy"
        )) {
            Ok(lock) => Some(lock),
            Err(error) => {
                return Response {
                    request_id: request.request_id,
                    ok: false,
                    result: None,
                    error: Some(error),
                }
            }
        }
    };
    let _scan_guard = if matches!(
        request.operation.as_str(),
        "analyze_and_save" | "dynamic_analyze_and_save" | "analyze_saved_crx_and_save"
    ) {
        let start = || {
            let id = data["report_id"].as_str().ok_or("Missing report ID")?;
            if report_store::ReportStore::open_default()?.has(id)? {
                return Err("Use a new report ID to preserve existing reports".into());
            }
            let name = data["item"]["name"]
                .as_str()
                .map(str::to_string)
                .or_else(|| {
                    data["source_report_id"].as_str().and_then(|source| {
                        report_store::ReportStore::open_default()
                            .ok()?
                            .get(source)
                            .ok()?["item"]["name"]
                            .as_str()
                            .map(str::to_string)
                    })
                })
                .unwrap_or_else(|| "Saved CRX analysis".into());
            analysis_job::Guard::start(id, &name)
        };
        match start() {
            Ok(guard) => Some(guard),
            Err(error) => {
                return Response {
                    request_id: request.request_id,
                    ok: false,
                    result: None,
                    error: Some(error),
                }
            }
        }
    } else {
        None
    };
    let result: Result<Value, String> = match request.operation.as_str() {
        "open_backup_folder" => {
            let path = library_fs::area("backups");
            path.and_then(|p| {
                std::process::Command::new("/usr/bin/xdg-open")
                    .arg(p)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .map(|_| json!({"opened":true}))
                    .map_err(|e| e.to_string())
            })
        }
        "create_backup" => library_backup::create(data),
        "backup_chunk" => library_backup::backup_chunk(data),
        "restore_start" => library_backup::upload_start(data),
        "restore_status" => library_backup::upload_status(data),
        "restore_chunk" => library_backup::upload_chunk(data),
        "restore_preview" => library_backup::preview(data),
        "restore_apply" => library_backup::apply(data),
        "storage_summary" => storage_manager::summary(),
        "storage_preview" => storage_manager::preview(data),
        "storage_remove" => storage_manager::remove(data),
        "storage_policy" => storage_manager::policy(data),
        "scan_status" => analysis_job::status(data["id"].as_str().unwrap_or("")),
        "cancel_analysis" => analysis_job::cancel(data["id"].as_str().unwrap_or("")),
        "list_scans" => analysis_job::list(),
        "ping" => Ok(json!({
            "host_version": env!("CARGO_PKG_VERSION"),
            "protocol_version": 2,
            "capabilities": ["library_backup", "library_restore", "storage_management", "analysis_progress", "scan_status", "cancel_analysis", "list_scans", "saved_archive_status", "analyze_saved_crx_and_save", "retain_crx_archive", "begin_extension_handover", "search_store", "lookup_local", "health_check", "repair_registration", "dynamic_status", "dynamic_analyze_and_save", "lookup_name", "catalog_status", "import_catalog", "start_catalog_batch", "probe_crx", "analyze_crx", "analyze_and_save", "list_reports", "get_report", "list_source", "get_source_chunk", "get_source_binary_chunk", "get_source_file_hash", "get_source_image_metadata", "delete_report", "prune_reports", "start_batch", "run_batch_step", "batch_status", "batch_failures", "list_batches", "latest_batch", "import_report"]
        })),
        "lookup_name" => lookup(request.query.as_deref().unwrap_or("")),
        "lookup_local" => lookup(request.query.as_deref().unwrap_or("")),
        "search_store" => store_lookup::search(request.query.as_deref().unwrap_or("")),
        "catalog_status" => {
            report_store::ReportStore::open_default().and_then(|store| store.catalog_status())
        }
        "import_catalog" => report_store::ReportStore::open_default().and_then(|mut store| {
            store.import_catalog(
                data["source_url"]
                    .as_str()
                    .ok_or("Missing catalog source URL")?,
                data["captured_at_ms"]
                    .as_i64()
                    .ok_or("Missing catalog capture time")?,
                data["items"].as_array().ok_or("Missing catalog items")?,
            )
        }),
        "start_catalog_batch" => report_store::ReportStore::open_default().and_then(|mut store| {
            store.start_catalog_job_with_options(
                data["id"].as_str().unwrap_or(""),
                archive_store::requested(data)?,
            )
        }),
        "probe_crx" => match request.extension_id.as_deref() {
            Some(id) if valid_extension_id(id) => acquisition::probe(
                id,
                request.browser_version.as_deref().unwrap_or("120.0.0.0"),
            ),
            _ => Err("Invalid Chrome extension ID".into()),
        },
        "analyze_crx" => match request.extension_id.as_deref() {
            Some(id) if valid_extension_id(id) => worker::analyze(
                id,
                request.browser_version.as_deref().unwrap_or("120.0.0.0"),
            ),
            _ => Err("Invalid Chrome extension ID".into()),
        },
        "dynamic_status" => dynamic::status(),
        "health_check" => health::check(
            data["mode"].as_str().unwrap_or("quick"),
            std::env::args().skip(1).any(|arg| authorized_origin(&arg)),
        ),
        #[cfg(target_os = "linux")]
        "repair_registration" if data["action"] == "native-registration" => {
            if packaged_mode() {
                Err("This Chrome registration belongs to the Debian package. Reinstall the package to repair it.".into())
            } else {
                linux_setup::repair_registration(data["dry_run"].as_bool().unwrap_or(true))
            }
        }
        "saved_archive_status" => report_store::ReportStore::open_default().and_then(|store| {
            saved_analysis::status(&store.get(data["id"].as_str().unwrap_or(""))?)
        }),
        "analyze_saved_crx_and_save" => saved_analysis::analyze_and_save(data),
        "analyze_and_save" | "dynamic_analyze_and_save" => analyze_and_save(&request, data),
        "list_reports" => report_store::ReportStore::open_default().and_then(|store| {
            store.list(
                request.query.as_deref().unwrap_or(""),
                data["kind"].as_str().unwrap_or(""),
                u32::try_from(data["limit"].as_u64().unwrap_or(25))
                    .map_err(|_| "Invalid page size")?,
                u32::try_from(data["offset"].as_u64().unwrap_or(0))
                    .map_err(|_| "Invalid page offset")?,
            )
        }),
        "get_report" => report_store::ReportStore::open_default()
            .and_then(|store| store.get(data["id"].as_str().unwrap_or(""))),
        "reassess_report" => report_store::ReportStore::open_default().and_then(|store| {
            let source_id = data["id"].as_str().ok_or("Missing source report ID")?;
            let new_id = data["report_id"].as_str().ok_or("Missing new report ID")?;
            if !report_store::valid_id(new_id) || source_id == new_id || store.has(new_id)? {
                return Err("Use a new report ID to preserve the original report".into());
            }
            let mut report = store.get(source_id)?;
            if !matches!(
                report["kind"].as_str(),
                Some("static_analysis" | "dynamic_analysis")
            ) {
                return Err("This report has no security analysis to reassess".into());
            }
            assessment::finalize(&mut report["result"]);
            report["assessment_revision"] = json!({"source_report_id":source_id,
                "reassessed_at_ms":report_store::now_ms(),"mode":"saved_evidence_only",
                "new_archive_download":false,"new_chrome_execution":false});
            store.save(new_id, &report)
        }),
        "list_source"
        | "get_source_chunk"
        | "get_source_binary_chunk"
        | "get_source_file_hash"
        | "get_source_image_metadata" => {
            source_from_report(&request.operation, data, request.browser_version.as_deref())
        }
        "delete_report" => report_store::ReportStore::open_default()
            .and_then(|store| store.delete(data["id"].as_str().unwrap_or(""))),
        "prune_reports" => report_store::ReportStore::open_default().and_then(|store| {
            store.prune(
                u32::try_from(
                    data["keep_newest"]
                        .as_u64()
                        .ok_or("Missing retention limit")?,
                )
                .map_err(|_| "Invalid retention limit")?,
            )
        }),
        "import_report" => report_store::ReportStore::open_default()
            .and_then(|store| store.save(data["id"].as_str().unwrap_or(""), &data["report"])),
        "start_batch" => report_store::ReportStore::open_default().and_then(|mut store| {
            store.create_job_with_options(
                data["id"].as_str().unwrap_or(""),
                data["items"].as_array().ok_or("Missing batch items")?,
                archive_store::requested(data)?,
            )
        }),
        "run_batch_step" => run_batch_step(data),
        "batch_status" => report_store::ReportStore::open_default()
            .and_then(|store| store.job_status(data["id"].as_str().unwrap_or(""))),
        "batch_failures" => report_store::ReportStore::open_default().and_then(|store| {
            store.job_failures(
                data["id"].as_str().unwrap_or(""),
                u32::try_from(data["offset"].as_u64().unwrap_or(0))
                    .map_err(|_| "Invalid page offset")?,
            )
        }),
        "list_batches" => report_store::ReportStore::open_default().and_then(|store| {
            store.list_jobs(
                u32::try_from(data["limit"].as_u64().unwrap_or(20))
                    .map_err(|_| "Invalid page size")?,
                u32::try_from(data["offset"].as_u64().unwrap_or(0))
                    .map_err(|_| "Invalid page offset")?,
            )
        }),
        "latest_batch" => {
            report_store::ReportStore::open_default().and_then(|store| store.latest_job())
        }
        _ => Err("Unknown operation".into()),
    };
    if let Some(guard) = _scan_guard {
        guard.finish(&result);
    }
    match result {
        Ok(value) => Response {
            request_id: request.request_id,
            ok: true,
            result: Some(value),
            error: None,
        },
        Err(error) => Response {
            request_id: request.request_id,
            ok: false,
            result: None,
            error: Some(error),
        },
    }
}

fn source_from_report(
    operation: &str,
    data: &Value,
    browser_version: Option<&str>,
) -> Result<Value, String> {
    let report_id = data["id"].as_str().ok_or("Missing report ID")?;
    let report = report_store::ReportStore::open_default()?.get(report_id)?;
    if !matches!(
        report["kind"].as_str(),
        Some("static_analysis" | "dynamic_analysis")
    ) {
        return Err("Report has no verified source archive".into());
    }
    let id = report["result"]["analysis"]["extension_id"]
        .as_str()
        .ok_or("Report has no extension ID")?;
    if !valid_extension_id(id)
        || report["item"]["id"] != id
        || report["result"]["analysis"]["signature_verified"] != true
        || report["result"]["analysis"]["webstore_proof_verified"] != true
    {
        return Err("Report has no verified source archive".into());
    }
    let sha256 = report["result"]["acquisition"]["sha256"]
        .as_str()
        .ok_or("Report has no archive hash")?;
    if report["result"]["analysis"]["sha256"] != sha256 {
        return Err("Report archive hashes do not match".into());
    }
    let offline_source = matches!(
        report["result"]["acquisition"]["source_host"].as_str(),
        Some("local_archive" | "saved_archive")
    ) || report["result"]["archive_storage"]["retained"] == true;
    let path = if operation != "list_source" {
        Some(data["path"].as_str().ok_or("Missing source path")?)
    } else {
        None
    };
    if operation == "get_source_image_metadata" {
        return worker::image_metadata(
            id,
            sha256,
            browser_version.unwrap_or("120.0.0.0"),
            path.ok_or("Missing source path")?,
            offline_source,
        );
    }
    let offset = if operation == "get_source_file_hash" {
        0
    } else {
        data["offset"].as_u64().ok_or("Missing source offset")?
    };
    let mode = match operation {
        "get_source_file_hash" => worker::SourceMode::Hash,
        "get_source_binary_chunk" => worker::SourceMode::Binary {
            image: data["image"].as_bool().unwrap_or(false),
        },
        _ => worker::SourceMode::Text,
    };
    worker::source(
        id,
        sha256,
        browser_version.unwrap_or("120.0.0.0"),
        path,
        offset,
        mode,
        offline_source,
    )
}

fn add_catalog_developer_metadata(item: &mut Value, catalog: &Value) {
    if let Some(fields) = item.as_object_mut() {
        for key in [
            "publisher",
            "source",
            "catalog_captured_at_ms",
            "rank",
            "users",
        ] {
            if fields.get(key).is_none_or(Value::is_null) && !catalog[key].is_null() {
                fields.insert(key.into(), catalog[key].clone());
            }
        }
    }
}

fn analyze_and_save(request: &Request, data: &Value) -> Result<Value, String> {
    let id = request
        .extension_id
        .as_deref()
        .ok_or("Missing extension ID")?;
    if !valid_extension_id(id) || data["item"]["id"].as_str() != Some(id) {
        return Err("Report item does not match requested extension ID".into());
    }
    let report_id = data["report_id"].as_str().ok_or("Missing report ID")?;
    if !report_store::valid_id(report_id) {
        return Err("Invalid report ID".into());
    }
    let name = data["item"]["name"]
        .as_str()
        .ok_or("Missing extension name")?;
    if name.is_empty() || name.len() > 200 {
        return Err("Invalid extension name".into());
    }
    let captured_at_ms = data["captured_at_ms"]
        .as_i64()
        .ok_or("Missing capture time")?;
    let store = report_store::ReportStore::open_default()?;
    let mut item = data["item"].clone();
    if let Some(catalog) = store.catalog_item_by_id(id)? {
        add_catalog_developer_metadata(&mut item, &catalog);
    }
    let keep_archive = archive_store::requested(data)?;
    let dynamic_mode = request.operation == "dynamic_analyze_and_save";
    let result = analyze_with_options(
        id,
        request.browser_version.as_deref().unwrap_or("120.0.0.0"),
        dynamic_mode,
        keep_archive,
    )?;
    let report = json!({"report_schema_version":1,"kind":if dynamic_mode {"dynamic_analysis"} else {"static_analysis"},
        "item":item,"captured_at_ms":captured_at_ms,
        "completed_at_ms":report_store::now_ms().max(captured_at_ms),"result":result});
    analysis_job::stage("saving_report", "Saving report")?;
    let mut saved = store.save(report_id, &report)?;
    saved["archive_retained"] = json!(keep_archive);
    Ok(saved)
}

fn analyze_with_options(
    id: &str,
    browser_version: &str,
    dynamic_mode: bool,
    keep_archive: bool,
) -> Result<Value, String> {
    // Check runtime availability before downloading anything.
    if dynamic_mode {
        let status = dynamic::status()?;
        if status["available"] != true {
            return Err(status["reason"]
                .as_str()
                .unwrap_or("Chrome sandbox unavailable")
                .into());
        }
    }
    analysis_job::stage("acquisition", "Obtaining the selected CRX archive")?;
    let download = acquisition::download(id, browser_version)?;
    if keep_archive {
        storage_manager::check_archive_capacity(&download.sha256, download.bytes)?;
    }
    let mut result = if dynamic_mode {
        dynamic::analyze_acquired(id, &download)
    } else {
        worker::analyze_download(id, &download)
    }?;
    result["archive_storage"] = if keep_archive {
        archive_store::retain(&download, &result)?
    } else {
        json!({"retained":false})
    };
    Ok(result)
}

fn run_batch_step(data: &Value) -> Result<Value, String> {
    let id = data["id"].as_str().ok_or("Missing batch ID")?;
    let mut store = report_store::ReportStore::open_default()?;
    if let Some((index, mut item, report_id)) = store.next_job_item(id)? {
        if store.has(&report_id)? {
            store.finish_job_item(id, index, None)?;
            let mut status = store.job_status(id)?;
            status["last_item"] = json!({"index":index,"name":item["name"],"report_id":report_id});
            return Ok(status);
        }
        let extension_id = item["id"].as_str().ok_or("Invalid batch item")?.to_string();
        if let Some(catalog) = store.catalog_item_by_id(&extension_id)? {
            add_catalog_developer_metadata(&mut item, &catalog);
        }
        let keep_archive = item
            .as_object_mut()
            .and_then(|fields| fields.remove("_analysis_keep_archive"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let captured_at_ms = report_store::now_ms();
        let guard = analysis_job::Guard::start(
            &report_id,
            item["name"].as_str().unwrap_or("Batch analysis"),
        )?;
        let outcome = analyze_with_options(&extension_id, data["browser_version"].as_str().unwrap_or("120.0.0.0"), false, keep_archive)
            .and_then(|result| {
                let report=json!({"report_schema_version":1,"kind":"static_analysis","item":item,
                    "captured_at_ms":captured_at_ms,"completed_at_ms":report_store::now_ms().max(captured_at_ms),"result":result});
                analysis_job::stage("saving_report","Saving report")?;
                store.save(&report_id,&report)
            });
        let cancelled = outcome
            .as_ref()
            .err()
            .is_some_and(|e| e == "Analysis cancelled");
        guard.finish(&outcome);
        store.finish_job_item(id, index, outcome.as_ref().err().map(String::as_str))?;
        let mut status = store.job_status(id)?;
        status["last_item"] = json!({"index":index,"name":item["name"],"report_id":report_id,
            "error":outcome.err(),"cancelled":cancelled});
        Ok(status)
    } else {
        let mut status = store.job_status(id)?;
        if status["done"] == false {
            status["busy"] = json!(true);
        }
        Ok(status)
    }
}

fn lookup(query: &str) -> Result<Value, String> {
    let query = normalize_lookup(query)?;
    lookup_at(&report_store::ReportStore::open_default()?, &query)
}

fn normalize_lookup(query: &str) -> Result<String, String> {
    let mut query = query.trim().to_string();
    if query.len() > 512 {
        return Err("Search term or Store link is too long".into());
    }
    if let Ok(url) = url::Url::parse(&query) {
        if url.scheme() == "https"
            && matches!(
                url.host_str(),
                Some("chromewebstore.google.com" | "chrome.google.com")
            )
        {
            if let Some(id) = url
                .path_segments()
                .and_then(|mut parts| parts.rfind(|part| !part.is_empty()))
            {
                if valid_extension_id(&id.to_ascii_lowercase()) {
                    query = id.to_ascii_lowercase();
                }
            }
        }
    }
    if query.is_empty() || query.chars().count() > 100 {
        return Err(
            "Enter a name of 1–100 characters, an extension ID, or a Chrome Web Store link".into(),
        );
    }
    if valid_extension_id(&query.to_ascii_lowercase()) {
        query.make_ascii_lowercase();
    }
    Ok(query)
}

fn lookup_at(store: &report_store::ReportStore, query: &str) -> Result<Value, String> {
    let query = normalize_lookup(query)?;
    let mut result = store.extension_lookup(&query)?;
    let mut extra = store
        .catalog_lookup(&query)?
        .unwrap_or_else(|| json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    extra.extend(lookup_seed(&query)?.as_array().cloned().unwrap_or_default());
    for mut item in extra {
        if !result.iter().any(|old| old["id"] == item["id"]) {
            item["source_type"] = json!("local_catalog");
            result.push(item);
        }
    }
    if result.is_empty() && valid_extension_id(&query) {
        result.push(json!({"id":query,"name":format!("ID: {query}"),"source_type":"entered_id","name_is_identifier":true}));
    }
    result.truncate(20);
    Ok(json!(result))
}

fn lookup_seed(query: &str) -> Result<Value, String> {
    let catalog: Vec<Value> = serde_json::from_str(include_str!("../catalog.json"))
        .map_err(|_| "Bundled catalog is invalid".to_string())?;
    let needle = query.to_lowercase();
    let matches: Vec<_> = catalog
        .into_iter()
        .filter(|item| {
            item["name"]
                .as_str()
                .unwrap_or("")
                .to_lowercase()
                .contains(&needle)
                || item["id"].as_str() == Some(needle.as_str())
        })
        .take(20)
        .collect();
    Ok(json!(matches))
}

fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    if reader.read(&mut length[..1])? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut length[1..])?;
    let len = u32::from_ne_bytes(length) as usize;
    if len == 0 || len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native message length",
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

fn write_frame<W: Write>(writer: &mut W, response: &Response) -> io::Result<()> {
    let body = serde_json::to_vec(response)?;
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Response too large",
        ));
    }
    writer.write_all(&(body.len() as u32).to_ne_bytes())?;
    writer.write_all(&body)?;
    writer.flush()
}

fn run_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    #[cfg(target_os = "linux")]
    let mut input = {
        use std::os::fd::AsFd;
        std::fs::File::from(stdin.as_fd().try_clone_to_owned()?)
    };
    #[cfg(not(target_os = "linux"))]
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    while let Some(body) = read_frame(&mut input)? {
        let response = match serde_json::from_slice::<Request>(&body) {
            #[cfg(target_os = "linux")]
            Ok(request) if request.operation == "begin_extension_handover" => {
                extension_handover::serve(request, &mut input, &mut output)?;
                continue;
            }
            Ok(request) => process(request),
            Err(_) => Response {
                request_id: String::new(),
                ok: false,
                result: None,
                error: Some("Invalid request JSON".into()),
            },
        };
        write_frame(&mut output, &response)?;
    }
    Ok(())
}

fn expected_origin() -> String {
    if packaged_mode() {
        return format!("chrome-extension://{}", PACKAGED_EXTENSION_ID.trim());
    }
    let installed_id = std::env::current_exe().ok().and_then(|path| {
        std::fs::read_to_string(path.with_file_name("authorized-extension-id.txt")).ok()
    });
    let id = installed_id
        .as_deref()
        .map(str::trim)
        .filter(|id| valid_extension_id(id))
        .unwrap_or(DEV_EXTENSION_ID.trim());
    format!("chrome-extension://{id}")
}

fn authorized_origin(origin: &str) -> bool {
    origin.trim_end_matches('/') == expected_origin()
}

fn print_value(result: Result<Value, String>) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(&result?).map_err(|e| e.to_string())?
    );
    Ok(())
}
fn print_diagnostics(mode: &str, as_json: bool) -> Result<(), String> {
    let result = health::check(mode, false)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "{}",
            result["summary"]
                .as_str()
                .unwrap_or("Health check complete")
        );
        for check in result["checks"].as_array().into_iter().flatten() {
            println!(
                "{:<11} {:<23} {}",
                check["status"].as_str().unwrap_or("unknown"),
                check["id"].as_str().unwrap_or(""),
                check["message"].as_str().unwrap_or("")
            );
        }
        println!("{} ms · all checks local", result["duration_ms"]);
    }
    if result["overall"] == "blocked" {
        std::process::exit(2);
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match args.as_slice() {
        [command] if command == "--print-dev-id" => {
            println!("{}", DEV_EXTENSION_ID.trim());
            Ok(())
        }
        #[cfg(target_os = "linux")]
        [command, path] if command == "--verify-package-crx" => {
            print_value(linux_setup::verify_packaged_crx(std::path::Path::new(path)))
        }
        #[cfg(target_os = "linux")]
        [command] if command == "--inspect-package-install" => {
            print_value(linux_setup::inspect_package_install())
        }
        #[cfg(target_os = "linux")]
        [command] if command == "--inspect-chrome-status" => {
            print_value(linux_setup::chrome_status())
        }
        #[cfg(target_os = "linux")]
        [command] if command == "--remove-package" => print_value(linux_setup::remove_package()),
        #[cfg(target_os = "linux")]
        [command, origin] if command == "--packaged-native" && authorized_origin(origin) => {
            linux_setup::prepare_packaged_command(&["--packaged-native", origin])
                .and_then(|_| run_stdio().map_err(|e| e.to_string()))
        }
        #[cfg(target_os = "linux")]
        [command] if command == "--doctor-packaged" => {
            linux_setup::prepare_packaged_command(&["--doctor-packaged"])
                .and_then(|_| print_diagnostics("quick", true))
        }
        #[cfg(target_os = "linux")]
        [command, deep] if command == "--doctor-packaged" && deep == "--deep" => {
            linux_setup::prepare_packaged_command(&["--doctor-packaged", "--deep"])
                .and_then(|_| print_diagnostics("deep", true))
        }
        [command] if command == "--install" => install::install(DEV_EXTENSION_ID.trim()),
        [command, id] if command == "--install" => install::install(id),
        [command, path, id]
            if matches!(
                command.as_str(),
                "--analyze-static-local-crx" | "--analyze-bounded-static-local-crx"
            ) && valid_extension_id(id) =>
        {
            let local = || {
                #[cfg(target_os = "linux")]
                let _guard = linux_setup::operation_lock(false)?;
                let _library = library_fs::library_lock(false)?;
                let archive = acquisition::local_archive(std::path::Path::new(path))?;
                if command == "--analyze-bounded-static-local-crx" {
                    worker::analyze_bounded_download(id, &archive)
                } else {
                    worker::analyze_download(id, &archive)
                }
            };
            print_value(local())
        }
        [command, path, id, flag]
            if matches!(
                command.as_str(),
                "--analyze-local-crx" | "--analyze-static-local-crx"
            ) && valid_extension_id(id)
                && flag == "--keep-archive" =>
        {
            let local = || {
                #[cfg(target_os = "linux")]
                let _guard = linux_setup::operation_lock(false)?;
                let _library = library_fs::library_lock(false)?;
                let _store = report_store::ReportStore::open_default()?;
                let archive = acquisition::local_archive(std::path::Path::new(path))?;
                let mut result = if command == "--analyze-local-crx" {
                    dynamic::analyze_acquired(id, &archive)
                } else {
                    worker::analyze_download(id, &archive)
                }?;
                result["archive_storage"] = archive_store::retain(&archive, &result)?;
                Ok(result)
            };
            print_value(local())
        }
        [command] if command == "--validate-backup" => {
            print_value(library_backup::validate_inside())
        }
        [command, id, version] if command == "--download-archive" && valid_extension_id(id) => {
            acquisition::write_download(id, version)
        }
        [command, path, id] if command == "--analyze-local-crx" && valid_extension_id(id) => {
            let local = || {
                #[cfg(target_os = "linux")]
                let _guard = linux_setup::operation_lock(false)?;
                let _library = library_fs::library_lock(false)?;
                dynamic::analyze_local(std::path::Path::new(path), id)
            };
            print_value(local())
        }
        [command] if command == "--doctor" => print_diagnostics("quick", false),
        [command, flag] if command == "--doctor" && flag == "--json" => {
            print_diagnostics("quick", true)
        }
        [command, flag] if command == "--doctor" && flag == "--deep" => {
            print_diagnostics("deep", false)
        }
        [command, deep, json] if command == "--doctor" && deep == "--deep" && json == "--json" => {
            print_diagnostics("deep", true)
        }
        #[cfg(target_os = "linux")]
        [command] if command == "--inspect-install" => print_value(linux_setup::inspect()),
        #[cfg(target_os = "linux")]
        [command] if command == "--self-test-image-metadata" => {
            print_value(Ok(image_metadata::self_test()))
        }
        [command] if command == "--verify-package" => {
            print_value(linux_setup::verify_current_package())
        }
        #[cfg(target_os = "linux")]
        [command] if command == "--rollback" => print_value(linux_setup::rollback()),
        #[cfg(target_os = "linux")]
        [command] if command == "--uninstall-keep-reports" => print_value(linux_setup::uninstall()),
        #[cfg(target_os = "linux")]
        [command] if command == "--setup-page" => print_value(linux_setup::setup_page(false)),
        #[cfg(target_os = "linux")]
        [command] if command == "--launch-setup" => print_value(linux_setup::setup_page(true)),
        #[cfg(target_os = "linux")]
        [command] if command == "--repair-registration" => {
            print_value(linux_setup::repair_registration(false))
        }
        #[cfg(target_os = "linux")]
        [command, flag] if command == "--repair-registration" && flag == "--dry-run" => {
            print_value(linux_setup::repair_registration(true))
        }
        [] => run_stdio().map_err(|e| e.to_string()),
        [origin] if authorized_origin(origin) => run_stdio().map_err(|e| e.to_string()),
        [origin, parent]
            if authorized_origin(origin)
                && parent
                    .strip_prefix("--parent-window=")
                    .is_some_and(|handle| {
                        !handle.is_empty() && handle.bytes().all(|b| b.is_ascii_digit())
                    }) =>
        {
            run_stdio().map_err(|e| e.to_string())
        }
        _ => Err("Unexpected arguments or extension origin".into()),
    };
    if let Err(error) = outcome {
        eprintln!("crx-local-host: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_developer_metadata_preserves_installed_identity() {
        let mut item = json!({"id":"mgijmajocgfcbeboacabfgobmjgjcoja", "name":"Installed name", "version":"4.2.6"});
        let catalog = json!({"publisher":"Catalog publisher", "source":"https://example.test/snapshot", "catalog_captured_at_ms":1234, "rank":12, "users":3000});
        add_catalog_developer_metadata(&mut item, &catalog);
        assert_eq!(item["name"], "Installed name");
        assert_eq!(item["publisher"], "Catalog publisher");
        assert_eq!(item["source"], "https://example.test/snapshot");
        item["publisher"] = json!("User supplied publisher");
        add_catalog_developer_metadata(&mut item, &catalog);
        assert_eq!(item["publisher"], "User supplied publisher");
    }
    use std::io::Cursor;

    #[test]
    fn native_frame_round_trip() {
        let response = process(Request {
            request_id: "one".into(),
            operation: "ping".into(),
            query: None,
            extension_id: None,
            browser_version: None,
            data: None,
        });
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &response).unwrap();
        let payload = read_frame(&mut Cursor::new(bytes)).unwrap().unwrap();
        let parsed: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(parsed["request_id"], "one");
        assert_eq!(parsed["result"]["protocol_version"], 2);
    }

    #[test]
    fn rejects_oversized_frame() {
        let mut bytes = ((MAX_MESSAGE_BYTES + 1) as u32).to_ne_bytes().to_vec();
        bytes.extend_from_slice(b"x");
        assert!(read_frame(&mut Cursor::new(bytes)).is_err());
    }

    #[test]
    fn lookup_is_local_and_bounded() {
        let found = lookup_seed("dictionary").unwrap();
        assert_eq!(found.as_array().unwrap().len(), 1);
        assert!(lookup("").is_err());
        assert_eq!(
            lookup_seed("MGIJMAJOCGFCBEBOACABFGOBMJGJCOJA").unwrap()[0]["name"],
            "Google Dictionary (by Google)"
        );
    }

    #[test]
    fn lookup_accepts_ids_store_links_and_empty_catalog_without_guessing_names() {
        let dir = tempfile::tempdir().unwrap();
        let store = report_store::ReportStore::open_at(&dir.path().join("lookup.db")).unwrap();
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab";
        let by_id = lookup_at(&store, &id.to_uppercase()).unwrap();
        assert_eq!(by_id[0]["id"], id);
        assert_eq!(by_id[0]["source_type"], "entered_id");
        assert_eq!(by_id[0]["name_is_identifier"], true);
        assert_eq!(
            normalize_lookup(&format!(
                "https://chromewebstore.google.com/detail/example/{id}?hl=en"
            ))
            .unwrap(),
            id
        );
        assert!(lookup_at(&store, "unrecorded extension name")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty());
        assert!(lookup_at(&store, &"x".repeat(101)).is_err());
        assert!(
            normalize_lookup("https://example.test/detail/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab")
                .unwrap()
                .starts_with("https://example.test")
        );
    }

    #[test]
    fn validates_extension_ids() {
        assert!(valid_extension_id("mgijmajocgfcbeboacabfgobmjgjcoja"));
        assert!(!valid_extension_id("https://example.com"));
    }

    #[test]
    fn accepts_only_registered_origin() {
        assert!(authorized_origin(
            "chrome-extension://lfjkjihnfdfmkjpedohcfncaplbkckch"
        ));
        assert!(authorized_origin(
            "chrome-extension://lfjkjihnfdfmkjpedohcfncaplbkckch/"
        ));
        assert!(!authorized_origin(
            "chrome-extension://mgijmajocgfcbeboacabfgobmjgjcoja"
        ));
    }
}
