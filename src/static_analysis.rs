use crate::security_analysis::{self, SecurityFinding};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Cursor, Read, Seek};
use std::time::{SystemTime, UNIX_EPOCH};
use tree_sitter::{Node, Parser};
use url::Url;
use zip::ZipArchive;

const MAX_CRX: usize = 100 * 1024 * 1024;
const MAX_FILES: usize = 5_000;
const MAX_REPORTED_FILES: usize = 500;
const MAX_PATH: usize = 256;
pub(crate) const MAX_EXPANDED: u64 = 400 * 1024 * 1024;
const MAX_TEXT: u64 = 10 * 1024 * 1024;
const MAX_URLS: usize = 500;
const MAX_URL_LEN: usize = 512;
const MAX_LIMITATIONS: usize = 100;
const MAX_LIBRARIES: usize = 100;
const MAX_PERMISSIONS: usize = 100;
const MAX_SITE_SCOPES: usize = 200;
const MAX_API_USES: usize = 300;
const MAX_ENTRY_POINTS: usize = 300;
const MAX_DNR_RULES: usize = 500;
const MAX_COMPONENTS: usize = 100;
const MAX_MANIFEST_DETAILS: usize = 200;
const MAX_ICON_BYTES: u64 = 96 * 1024;
const MAX_SECURITY_FINDINGS: usize = 150;

#[derive(Serialize)]
pub struct Evidence {
    pub file: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Serialize)]
pub struct UrlFinding {
    pub url: String,
    pub domain: Option<String>,
    pub scheme: String,
    pub path: String,
    pub query_keys: Vec<String>,
    pub interaction: String,
    pub method: Option<String>,
    pub request_detail: Option<String>,
    pub confidence: String,
    pub evidence: Evidence,
}

#[derive(Serialize)]
pub struct ManifestDetailFinding {
    pub category: String,
    pub value: String,
    pub evidence: Evidence,
}

#[derive(Serialize)]
pub struct IconFinding {
    pub path: String,
    pub mime_type: &'static str,
    pub data_url: String,
}

#[derive(Serialize)]
pub struct PermissionFinding {
    pub permission: String,
    pub level: String,
    pub reason: String,
    pub evidence: Evidence,
}

#[derive(Serialize)]
pub struct SiteScopeFinding {
    pub pattern: String,
    pub domain_pattern: String,
    pub scope_kind: String,
    pub evidence: Evidence,
}

#[derive(Serialize)]
pub struct ApiUseFinding {
    pub api: String,
    pub related_permission: Option<String>,
    pub confidence: String,
    pub evidence: Evidence,
}

#[derive(Serialize)]
pub struct EntryPointFinding {
    pub path: String,
    pub role: String,
    pub evidence: Evidence,
}

#[derive(Serialize)]
pub struct NetworkRuleFinding {
    pub rule_id: Option<u64>,
    pub action: String,
    pub condition: String,
    pub action_detail: String,
    pub enabled_in_manifest: bool,
    pub detail_truncated: bool,
    pub evidence: Evidence,
}

#[derive(Serialize)]
pub struct LibraryFinding {
    pub name: String,
    pub version: String,
    pub license: Option<String>,
    pub confidence: String,
    pub evidence: Evidence,
}

#[derive(Serialize)]
pub struct FileFinding {
    pub path: String,
    pub bytes: u64,
}

#[derive(Serialize)]
pub struct ComponentFinding {
    pub path: String,
    pub kind: String,
    pub bytes: u64,
    pub confidence: String,
    pub evidence: Evidence,
}

#[derive(Serialize)]
pub struct StaticReport {
    pub schema_version: u32,
    pub analyzer_version: &'static str,
    pub security_rules_version: &'static str,
    pub main_world_scripts: Vec<String>,
    pub owasp_data_flow: Vec<Value>,
    pub owasp_data_flow_truncated: bool,
    pub source_evidence_pool: serde_json::Map<String, Value>,
    pub analysis_started_at_ms: u128,
    pub analysis_completed_at_ms: u128,
    pub extension_id: String,
    pub sha256: String,
    pub signature_verified: bool,
    pub webstore_proof_verified: bool,
    pub name: String,
    pub version: String,
    pub manifest_author: Option<String>,
    pub manifest_homepage_url: Option<String>,
    pub icon: Option<IconFinding>,
    pub manifest_version: Option<u64>,
    pub files: Vec<FileFinding>,
    pub file_count: usize,
    pub file_results_truncated: bool,
    pub components: Vec<ComponentFinding>,
    pub components_truncated: bool,
    pub urls: Vec<UrlFinding>,
    pub permissions: Vec<PermissionFinding>,
    pub manifest_details: Vec<ManifestDetailFinding>,
    pub manifest_details_truncated: bool,
    pub site_scopes: Vec<SiteScopeFinding>,
    pub site_scopes_truncated: bool,
    pub api_uses: Vec<ApiUseFinding>,
    pub api_uses_truncated: bool,
    pub security_findings: Vec<SecurityFinding>,
    pub security_findings_truncated: bool,
    pub caller_probes: Vec<Value>,
    pub caller_probes_truncated: bool,
    pub entry_points: Vec<EntryPointFinding>,
    pub entry_points_truncated: bool,
    pub network_rules: Vec<NetworkRuleFinding>,
    pub network_rules_truncated: bool,
    pub libraries: Vec<LibraryFinding>,
    pub libraries_truncated: bool,
    pub permissions_truncated: bool,
    pub limitations: Vec<String>,
    pub limitations_truncated: bool,
    pub url_results_truncated: bool,
    pub verdict: &'static str,
}

pub fn fit_report_size(report: &mut StaticReport, max_bytes: usize) -> Result<(), String> {
    // Pack diagnostics before shortening display inventories. Reconstruction
    // verifies the content hash and expansion bounds in both host and browser.
    if serde_json::to_vec(&report)
        .map_err(|e| e.to_string())?
        .len()
        > max_bytes
    {
        for finding in &mut report.security_findings {
            if let Some(routes) = finding.validation.pointer_mut("/caller_trust/routes") {
                if let Some((key, stored, reference)) = crate::source_evidence::compressed(routes) {
                    report.source_evidence_pool.insert(key, stored);
                    *routes = reference;
                }
            }
        }
        for file in &mut report.owasp_data_flow {
            if let Some(inputs) = file.get_mut("inputs") {
                if let Some((key, stored, reference)) = crate::source_evidence::compressed(inputs) {
                    report.source_evidence_pool.insert(key, stored);
                    *inputs = reference;
                }
            }
        }
    }
    loop {
        let bytes = serde_json::to_vec(&report).map_err(|error| error.to_string())?;
        if bytes.len() <= max_bytes {
            return Ok(());
        }
        let sizes = [
            (
                0,
                serde_json::to_vec(&report.files)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.files.len(),
            ),
            (
                1,
                serde_json::to_vec(&report.urls)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.urls.len(),
            ),
            (
                2,
                serde_json::to_vec(&report.permissions)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.permissions.len(),
            ),
            (
                3,
                serde_json::to_vec(&report.site_scopes)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.site_scopes.len(),
            ),
            (
                4,
                serde_json::to_vec(&report.api_uses)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.api_uses.len(),
            ),
            (
                5,
                serde_json::to_vec(&report.entry_points)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.entry_points.len(),
            ),
            (
                6,
                serde_json::to_vec(&report.network_rules)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.network_rules.len(),
            ),
            (
                7,
                serde_json::to_vec(&report.libraries)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.libraries.len(),
            ),
            (
                8,
                serde_json::to_vec(&report.components)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.components.len(),
            ),
            (
                9,
                serde_json::to_vec(&report.manifest_details)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.manifest_details.len(),
            ),
            (
                10,
                serde_json::to_vec(&report.security_findings)
                    .map_err(|error| error.to_string())?
                    .len(),
                report.security_findings.len(),
            ),
        ];
        let Some((largest, _, count)) = sizes
            .into_iter()
            .filter(|(kind, _, count)| *kind != 10 && *count > 0)
            .max_by_key(|(_, bytes, _)| *bytes)
        else {
            return Err("Source diagnostics cannot fit the native message size limit; no security checks were discarded".into());
        };
        let keep = count / 2;
        match largest {
            0 => {
                report.files.truncate(keep);
                report.file_results_truncated = true;
                add_limit(
                    report,
                    "File list trimmed to fit native message size limit".into(),
                );
            }
            1 => {
                report.urls.truncate(keep);
                report.url_results_truncated = true;
                add_limit(
                    report,
                    "URL list trimmed to fit native message size limit".into(),
                );
            }
            2 => {
                report.permissions.truncate(keep);
                report.permissions_truncated = true;
                add_limit(
                    report,
                    "Permission list trimmed to fit native message size limit".into(),
                );
            }
            3 => {
                report.site_scopes.truncate(keep);
                report.site_scopes_truncated = true;
                add_limit(
                    report,
                    "Site scope list trimmed to fit native message size limit".into(),
                );
            }
            4 => {
                report.api_uses.truncate(keep);
                report.api_uses_truncated = true;
                add_limit(
                    report,
                    "Privileged API call list trimmed to fit native message size limit".into(),
                );
            }
            5 => {
                report.entry_points.truncate(keep);
                report.entry_points_truncated = true;
                add_limit(
                    report,
                    "Entry point list trimmed to fit native message size limit".into(),
                );
            }
            6 => {
                report.network_rules.truncate(keep);
                report.network_rules_truncated = true;
                add_limit(
                    report,
                    "Network rule list trimmed to fit native message size limit".into(),
                );
            }
            7 => {
                report.libraries.truncate(keep);
                report.libraries_truncated = true;
                add_limit(
                    report,
                    "Library list trimmed to fit native message size limit".into(),
                );
            }
            8 => {
                report.components.truncate(keep);
                report.components_truncated = true;
                add_limit(
                    report,
                    "Component list trimmed to fit native message size limit".into(),
                );
            }
            9 => {
                report.manifest_details.truncate(keep);
                report.manifest_details_truncated = true;
                add_limit(
                    report,
                    "Manifest detail list trimmed to fit native message size limit".into(),
                );
            }
            10 => {
                report.security_findings.truncate(keep);
                report.security_findings_truncated = true;
                add_limit(
                    report,
                    "Security review findings trimmed to fit native message size limit".into(),
                );
            }
            _ => unreachable!(),
        }
    }
}

fn epoch_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn add_limit(report: &mut StaticReport, message: String) {
    if report.limitations.contains(&message) {
        return;
    }
    if report.limitations.len() < MAX_LIMITATIONS {
        report.limitations.push(message);
    } else {
        report.limitations_truncated = true;
    }
}

fn bounded_text(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = *chunk.get(1).unwrap_or(&0);
        let third = *chunk.get(2).unwrap_or(&0);
        output.push(ALPHABET[(first >> 2) as usize] as char);
        output.push(ALPHABET[(((first & 3) << 4) | (second >> 4)) as usize] as char);
        output.push(if chunk.len() > 1 {
            ALPHABET[(((second & 15) << 2) | (third >> 6)) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            ALPHABET[(third & 63) as usize] as char
        } else {
            '='
        });
    }
    output
}

fn icon_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 24 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    if (1..=512).contains(&width) && (1..=512).contains(&height) {
        Some("image/png")
    } else {
        None
    }
}

fn icon_from_manifest<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
    manifest: &Value,
) -> Option<IconFinding> {
    let icons = manifest["icons"].as_object()?;
    let mut candidates: Vec<_> = icons
        .iter()
        .filter_map(|(size, path)| Some((size.parse::<u32>().ok()?, path.as_str()?)))
        .collect();
    candidates.sort_by_key(|(size, _)| (size.abs_diff(128), *size < 128));
    for (_, path) in candidates.into_iter().take(20) {
        if !safe_path(path) {
            continue;
        }
        let Ok(mut entry) = zip.by_name(path) else {
            continue;
        };
        if !entry.is_file() || entry.size() > MAX_ICON_BYTES {
            continue;
        }
        let Ok(bytes) = read_bounded(&mut entry, MAX_ICON_BYTES) else {
            continue;
        };
        let Some(mime_type) = icon_mime(&bytes) else {
            continue;
        };
        return Some(IconFinding {
            path: path.to_string(),
            mime_type,
            data_url: format!("data:{mime_type};base64,{}", encode_base64(&bytes)),
        });
    }
    None
}

fn add_library(report: &mut StaticReport, library: LibraryFinding) {
    if report.libraries.len() < MAX_LIBRARIES {
        report.libraries.push(library);
    } else {
        report.libraries_truncated = true;
    }
}

fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH
        && !path.starts_with('/')
        && !path.contains("//")
        && !path.contains(['\\', '\0', ':'])
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| !matches!(part, "." | ".."))
}

fn read_bounded<R: Read>(reader: &mut R, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("File exceeds analysis limit".into());
    }
    Ok(bytes)
}

fn text_file(path: &str) -> bool {
    [".js", ".mjs", ".json", ".html", ".htm", ".css"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

fn script_file(path: &str) -> bool {
    path.ends_with(".js") || path.ends_with(".mjs")
}

fn component_kind(path: &str, prefix: &[u8]) -> Option<(&'static str, &'static str)> {
    if prefix.starts_with(b"\0asm") {
        return Some(("WebAssembly module", "file magic"));
    }
    if prefix.starts_with(b"\x7fELF") {
        return Some(("ELF native binary", "file magic"));
    }
    if prefix.starts_with(b"MZ") {
        return Some((
            "PE native binary candidate",
            "file magic; PE header unverified",
        ));
    }
    if prefix.len() >= 4
        && matches!(
            &prefix[..4],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
        )
    {
        return Some(("Mach-O native binary", "file magic"));
    }
    if prefix.starts_with(b"PK\x03\x04") || prefix.starts_with(b"PK\x05\x06") {
        return Some(("Nested ZIP archive", "file magic"));
    }
    if prefix.starts_with(b"Cr24") {
        return Some(("Nested CRX archive", "file magic"));
    }
    let lower = path.to_ascii_lowercase();
    let hint = if lower.ends_with(".wasm") {
        "WebAssembly filename; magic unconfirmed"
    } else if [".dll", ".exe", ".so", ".dylib", ".node"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        "Native binary filename; magic unconfirmed"
    } else if [".zip", ".jar", ".xpi", ".crx"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        "Nested archive filename; magic unconfirmed"
    } else {
        return None;
    };
    Some((hint, "filename only"))
}

fn package_from_path(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let start = normalized.rfind("node_modules/")?;
    if start > 0 && normalized.as_bytes().get(start - 1) != Some(&b'/') {
        return None;
    }
    let tail = &normalized[start + "node_modules/".len()..];
    let mut parts = tail.split('/');
    let first = parts.next()?;
    let package = if first.starts_with('@') {
        format!("{first}/{}", parts.next()?)
    } else {
        first.to_string()
    };
    if package.len() > 150
        || package.is_empty()
        || package.contains("..")
        || !package.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'@' | b'/' | b'.' | b'_' | b'-')
        })
    {
        return None;
    }
    Some(package)
}

fn embedded_source_map_packages(bytes: &[u8]) -> Vec<String> {
    let Ok(map) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    if map["version"].as_u64() != Some(3) {
        return Vec::new();
    }
    let (Some(sources), Some(contents)) =
        (map["sources"].as_array(), map["sourcesContent"].as_array())
    else {
        return Vec::new();
    };
    let mut packages = Vec::new();
    let mut seen = HashSet::new();
    for (name, content) in sources.iter().zip(contents) {
        if !content.as_str().is_some_and(|source| !source.is_empty()) {
            continue;
        }
        if let Some(package) = name.as_str().and_then(package_from_path) {
            if seen.insert(package.clone()) {
                packages.push(package);
            }
        }
        if packages.len() >= MAX_LIBRARIES {
            break;
        }
    }
    packages
}

fn permission_findings(manifest: &Value, manifest_text: &str) -> Vec<PermissionFinding> {
    let mut findings = Vec::new();
    for field in [
        "permissions",
        "optional_permissions",
        "host_permissions",
        "optional_host_permissions",
    ] {
        if let Some(items) = manifest[field].as_array() {
            for item in items {
                if let Some(permission) = item.as_str() {
                    findings.push(PermissionFinding {
                        permission: bounded_text(permission,256),
                        level: if field.starts_with("optional_") {"optional"}else{"required"}.into(),
                        reason: format!("Declared in {field}; actual grant and use are not established by the declaration."),
                        evidence: manifest_evidence(manifest_text,field),
                    });
                }
            }
        }
    }
    if let Some(scripts) = manifest["content_scripts"].as_array() {
        for script in scripts {
            if let Some(matches) = script["matches"].as_array() {
                for item in matches {
                    if let Some(pattern) = item.as_str() {
                        findings.push(PermissionFinding {
                            permission: bounded_text(&format!("content script on {pattern}"), 256),
                            level: "content script declaration".into(),
                            reason: "Declared in content_scripts.matches; injection is not established by the declaration.".into(),
                            evidence: manifest_evidence(manifest_text, "content_scripts"),
                        });
                    }
                }
            }
        }
    }
    findings
}

fn push_manifest_detail(
    findings: &mut Vec<ManifestDetailFinding>,
    truncated: &mut bool,
    category: &str,
    value: &str,
    token: &str,
    manifest_text: &str,
) {
    if findings.len() >= MAX_MANIFEST_DETAILS {
        *truncated = true;
        return;
    }
    findings.push(ManifestDetailFinding {
        category: category.into(),
        value: bounded_text(value, 256),
        evidence: manifest_evidence(manifest_text, token),
    });
}

fn manifest_detail_findings(
    manifest: &Value,
    manifest_text: &str,
) -> (Vec<ManifestDetailFinding>, bool) {
    let mut findings = Vec::new();
    let mut truncated = false;
    for (field, label) in [
        ("permissions", "Required API permission"),
        ("optional_permissions", "Optional API permission"),
        ("host_permissions", "Required host permission"),
        ("optional_host_permissions", "Optional host permission"),
    ] {
        if let Some(items) = manifest[field].as_array() {
            for value in items.iter().filter_map(Value::as_str) {
                push_manifest_detail(
                    &mut findings,
                    &mut truncated,
                    label,
                    value,
                    value,
                    manifest_text,
                );
            }
        }
    }
    if let Some(resources) = manifest["web_accessible_resources"].as_array() {
        for resource in resources {
            let (paths, matches, ids) = if let Some(path) = resource.as_str() {
                (vec![path], Vec::new(), Vec::new())
            } else {
                (
                    resource["resources"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect(),
                    resource["matches"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect(),
                    resource["extension_ids"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect(),
                )
            };
            let audience = if matches.is_empty() && ids.is_empty() {
                "audience unspecified".to_string()
            } else {
                format!(
                    "matches: {}; extension IDs: {}",
                    matches.join(", "),
                    ids.join(", ")
                )
            };
            for path in paths {
                push_manifest_detail(
                    &mut findings,
                    &mut truncated,
                    "Web accessible resource",
                    &format!("{path} ({audience})"),
                    path,
                    manifest_text,
                );
            }
        }
    }
    for (field, label) in [
        ("matches", "External messaging match"),
        ("ids", "External messaging extension ID"),
    ] {
        if let Some(items) = manifest["externally_connectable"][field].as_array() {
            for value in items.iter().filter_map(Value::as_str) {
                push_manifest_detail(
                    &mut findings,
                    &mut truncated,
                    label,
                    value,
                    value,
                    manifest_text,
                );
            }
        }
    }
    for (field, label) in [
        ("update_url", "Update URL"),
        ("incognito", "Incognito mode"),
        ("minimum_chrome_version", "Minimum Chrome version"),
    ] {
        if let Some(value) = manifest[field].as_str() {
            push_manifest_detail(
                &mut findings,
                &mut truncated,
                label,
                value,
                field,
                manifest_text,
            );
        }
    }
    if let Some(policy) = manifest["content_security_policy"].as_str() {
        push_manifest_detail(
            &mut findings,
            &mut truncated,
            "Content security policy",
            policy,
            "content_security_policy",
            manifest_text,
        );
    } else if let Some(policy) = manifest["content_security_policy"].as_object() {
        for (field, value) in policy {
            if let Some(value) = value.as_str() {
                push_manifest_detail(
                    &mut findings,
                    &mut truncated,
                    &format!("Content security policy: {field}"),
                    value,
                    field,
                    manifest_text,
                );
            }
        }
    }
    if let Some(scripts) = manifest["content_scripts"].as_array() {
        for (index, script) in scripts.iter().enumerate() {
            for field in ["run_at", "world", "all_frames", "match_about_blank"] {
                let value = &script[field];
                if let Some(value) = value
                    .as_str()
                    .map(str::to_string)
                    .or_else(|| value.as_bool().map(|x| x.to_string()))
                {
                    push_manifest_detail(
                        &mut findings,
                        &mut truncated,
                        &format!("Content script {} {field}", index + 1),
                        &value,
                        field,
                        manifest_text,
                    );
                }
            }
        }
    }
    (findings, truncated)
}

fn pattern_domain(pattern: &str) -> Option<String> {
    if pattern == "<all_urls>" {
        return Some("*".into());
    }
    let (_, remainder) = pattern.split_once("://")?;
    let host = remainder.split('/').next().unwrap_or("");
    if host.is_empty() {
        None
    } else {
        Some(bounded_text(host, 256))
    }
}

fn push_scope(
    scopes: &mut Vec<SiteScopeFinding>,
    truncated: &mut bool,
    pattern: &str,
    kind: &str,
    manifest_text: &str,
) {
    let Some(domain_pattern) = pattern_domain(pattern) else {
        return;
    };
    if scopes.len() >= MAX_SITE_SCOPES {
        *truncated = true;
        return;
    }
    scopes.push(SiteScopeFinding {
        pattern: bounded_text(pattern, 256),
        domain_pattern,
        scope_kind: kind.into(),
        evidence: manifest_evidence(manifest_text, pattern),
    });
}

fn site_scope_findings(manifest: &Value, manifest_text: &str) -> (Vec<SiteScopeFinding>, bool) {
    let mut scopes = Vec::new();
    let mut truncated = false;
    for (field, kind) in [
        ("permissions", "site access"),
        ("host_permissions", "site access"),
        ("optional_host_permissions", "optional site access"),
    ] {
        if let Some(items) = manifest[field].as_array() {
            for item in items {
                if let Some(pattern) = item.as_str() {
                    push_scope(&mut scopes, &mut truncated, pattern, kind, manifest_text);
                }
            }
        }
    }
    if let Some(scripts) = manifest["content_scripts"].as_array() {
        for script in scripts {
            for (field, kind) in [
                ("matches", "content script"),
                ("exclude_matches", "content script exclusion"),
            ] {
                if let Some(items) = script[field].as_array() {
                    for item in items {
                        if let Some(pattern) = item.as_str() {
                            push_scope(&mut scopes, &mut truncated, pattern, kind, manifest_text);
                        }
                    }
                }
            }
        }
    }
    if let Some(items) = manifest["externally_connectable"]["matches"].as_array() {
        for item in items {
            if let Some(pattern) = item.as_str() {
                push_scope(
                    &mut scopes,
                    &mut truncated,
                    pattern,
                    "external messaging",
                    manifest_text,
                );
            }
        }
    }
    if let Some(resources) = manifest["web_accessible_resources"].as_array() {
        for resource in resources {
            if let Some(items) = resource["matches"].as_array() {
                for item in items {
                    if let Some(pattern) = item.as_str() {
                        push_scope(
                            &mut scopes,
                            &mut truncated,
                            pattern,
                            "web-accessible resources",
                            manifest_text,
                        );
                    }
                }
            }
        }
    }
    (scopes, truncated)
}

fn push_entry(
    entries: &mut Vec<EntryPointFinding>,
    truncated: &mut bool,
    path: &str,
    role: &str,
    manifest_text: &str,
) {
    if entries.len() >= MAX_ENTRY_POINTS {
        *truncated = true;
        return;
    }
    entries.push(EntryPointFinding {
        path: bounded_text(path, 256),
        role: role.into(),
        evidence: manifest_evidence(manifest_text, path),
    });
}

fn manifest_entry_points(manifest: &Value, manifest_text: &str) -> (Vec<EntryPointFinding>, bool) {
    let mut entries = Vec::new();
    let mut truncated = false;
    if let Some(path) = manifest["background"]["service_worker"].as_str() {
        push_entry(
            &mut entries,
            &mut truncated,
            path,
            "background service worker",
            manifest_text,
        );
    }
    if let Some(items) = manifest["background"]["scripts"].as_array() {
        for item in items {
            if let Some(path) = item.as_str() {
                push_entry(
                    &mut entries,
                    &mut truncated,
                    path,
                    "background script",
                    manifest_text,
                );
            }
        }
    }
    if let Some(scripts) = manifest["content_scripts"].as_array() {
        for script in scripts {
            for (field, role) in [("js", "content script"), ("css", "content stylesheet")] {
                if let Some(items) = script[field].as_array() {
                    for item in items {
                        if let Some(path) = item.as_str() {
                            push_entry(&mut entries, &mut truncated, path, role, manifest_text);
                        }
                    }
                }
            }
        }
    }
    for (pointer, role) in [
        ("/action/default_popup", "action popup"),
        ("/browser_action/default_popup", "browser action popup"),
        ("/page_action/default_popup", "page action popup"),
        ("/options_page", "options page"),
        ("/options_ui/page", "options page"),
        ("/devtools_page", "developer tools page"),
        ("/side_panel/default_path", "side panel page"),
    ] {
        if let Some(path) = manifest.pointer(pointer).and_then(Value::as_str) {
            push_entry(&mut entries, &mut truncated, path, role, manifest_text);
        }
    }
    if let Some(overrides) = manifest["chrome_url_overrides"].as_object() {
        for (kind, value) in overrides {
            if let Some(path) = value.as_str() {
                push_entry(
                    &mut entries,
                    &mut truncated,
                    path,
                    &format!("{kind} override page"),
                    manifest_text,
                );
            }
        }
    }
    if let Some(resources) = manifest["declarative_net_request"]["rule_resources"].as_array() {
        for resource in resources {
            if let Some(path) = resource["path"].as_str() {
                push_entry(
                    &mut entries,
                    &mut truncated,
                    path,
                    "declarative network rule file",
                    manifest_text,
                );
            }
        }
    }
    (entries, truncated)
}

fn scan_network_rules(
    report: &mut StaticReport,
    seen_urls: &mut HashSet<String>,
    path: &str,
    source: &str,
    enabled_in_manifest: bool,
) {
    let rules: Value = match serde_json::from_str(source) {
        Ok(value) => value,
        Err(error) => {
            add_limit(
                report,
                format!("Could not parse static network rules in {path}: {error}"),
            );
            return;
        }
    };
    let Some(rules) = rules.as_array() else {
        add_limit(
            report,
            format!("Static network rule file is not an array: {path}"),
        );
        return;
    };
    for rule in rules {
        if report.network_rules.len() >= MAX_DNR_RULES {
            report.network_rules_truncated = true;
            break;
        }
        let condition = serde_json::to_string(&rule["condition"]).unwrap_or_default();
        let action_detail = serde_json::to_string(&rule["action"]).unwrap_or_default();
        let detail_truncated =
            condition.chars().count() > 1024 || action_detail.chars().count() > 512;
        let evidence = location(path, source, 0);
        if let Some(url) = rule["action"]["redirect"]["url"].as_str() {
            let _ = push_url(
                report,
                seen_urls,
                url,
                "static rule redirect target",
                None,
                "declared static rule; runtime activation unverified",
                location(path, source, 0),
            );
        }
        report.network_rules.push(NetworkRuleFinding {
            rule_id: rule["id"].as_u64(),
            action: bounded_text(rule["action"]["type"].as_str().unwrap_or("Unknown"), 50),
            condition: bounded_text(&condition, 1024),
            action_detail: bounded_text(&action_detail, 512),
            enabled_in_manifest,
            detail_truncated,
            evidence,
        });
    }
}

fn manifest_evidence(text: &str, value: &str) -> Evidence {
    let offset = text.find(&format!("\"{value}\"")).unwrap_or(0);
    location("manifest.json", text, offset)
}

fn location(path: &str, text: &str, offset: usize) -> Evidence {
    let prefix = &text[..offset.min(text.len())];
    let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
    let column = prefix.rsplit('\n').next().map(str::len).unwrap_or(0) + 1;
    Evidence {
        file: path.into(),
        line,
        column,
    }
}

fn push_url(
    report: &mut StaticReport,
    seen: &mut HashSet<String>,
    raw: &str,
    interaction: &str,
    method: Option<String>,
    confidence: &str,
    evidence: Evidence,
) -> Option<usize> {
    let raw = raw
        .trim()
        .trim_matches(|c: char| matches!(c, '\'' | '"' | '`' | ')' | ']' | ',' | ';' | '.'));
    if raw.len() > MAX_URL_LEN {
        add_limit(
            report,
            format!(
                "URL exceeds report length limit in {}:{}",
                evidence.file, evidence.line
            ),
        );
        return None;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return None;
    };
    if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss" | "ftp") {
        return None;
    }
    let key = format!(
        "{}:{}:{}:{}:{}",
        evidence.file,
        evidence.line,
        raw,
        interaction,
        method.as_deref().unwrap_or("")
    );
    if !seen.insert(key) {
        return None;
    }
    if report.urls.len() >= MAX_URLS {
        report.url_results_truncated = true;
        if interaction != "literal reference" {
            let index = report
                .urls
                .iter()
                .rposition(|item| item.interaction == "literal reference")?;
            report.urls.remove(index);
        } else {
            return None;
        }
    }
    report.urls.push(UrlFinding {
        url: raw.into(),
        domain: parsed.host_str().map(str::to_string),
        scheme: parsed.scheme().into(),
        path: bounded_text(parsed.path(), 256),
        query_keys: {
            let mut keys = Vec::new();
            for (key, _) in parsed.query_pairs() {
                let key = bounded_text(&key, 50);
                if !keys.contains(&key) && keys.len() < 20 {
                    keys.push(key);
                }
            }
            keys
        },
        interaction: interaction.into(),
        method,
        request_detail: None,
        confidence: confidence.into(),
        evidence,
    });
    Some(report.urls.len() - 1)
}

fn related_permission(callee: &str) -> Option<&'static str> {
    if callee.len() > 160
        || !callee
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'.'))
    {
        return None;
    }
    let path = callee
        .strip_prefix("chrome.")
        .or_else(|| callee.strip_prefix("browser."))
        .or_else(|| callee.split_once(".default.").map(|(_, path)| path))?;
    let root = path.split('.').next()?;
    match root {
        "cookies" => Some("cookies"),
        "webRequest" => Some("webRequest"),
        "declarativeNetRequest" => Some("declarativeNetRequest"),
        "scripting" => Some("scripting"),
        "debugger" => Some("debugger"),
        "proxy" => Some("proxy"),
        "downloads" => Some("downloads"),
        "history" => Some("history"),
        "management" => Some("management"),
        "storage" => Some("storage"),
        "privacy" => Some("privacy"),
        "tabs" => Some("tabs API; permission depends on method"),
        "runtime"
            if path.starts_with("runtime.sendNativeMessage")
                || path.starts_with("runtime.connectNative") =>
        {
            Some("nativeMessaging")
        }
        _ => None,
    }
}

fn push_api_use(
    report: &mut StaticReport,
    seen: &mut HashSet<String>,
    callee: &str,
    path: &str,
    node: Node<'_>,
) {
    let Some(permission) = related_permission(callee) else {
        return;
    };
    let point = node.start_position();
    let key = format!("api:{path}:{}:{}:{callee}", point.row, point.column);
    if !seen.insert(key) {
        return;
    }
    if report.api_uses.len() >= MAX_API_USES {
        report.api_uses_truncated = true;
        return;
    }
    report.api_uses.push(ApiUseFinding {
        api: bounded_text(callee, 160),
        related_permission: Some(permission.into()),
        confidence: if callee.starts_with("chrome.") || callee.starts_with("browser.") {
            "call syntax; execution unproven"
        } else {
            "API-shaped imported alias; identity and execution unproven"
        }
        .into(),
        evidence: Evidence {
            file: path.into(),
            line: point.row + 1,
            column: point.column + 1,
        },
    });
}

fn string_arg<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "string" && node.kind() != "template_string" {
        return None;
    }
    let text = node.utf8_text(source.as_bytes()).ok()?;
    if text.contains("${") || text.len() < 2 {
        return None;
    }
    Some(&text[1..text.len() - 1])
}

fn object_property<'a>(node: Node<'a>, source: &str, property: &str) -> Option<Node<'a>> {
    if node.kind() != "object" {
        return None;
    }
    for i in 0..node.named_child_count() {
        let Some(pair) = node.named_child(i) else {
            continue;
        };
        if pair.kind() != "pair" {
            continue;
        }
        let Some(key) = pair.child_by_field_name("key") else {
            continue;
        };
        let text = key
            .utf8_text(source.as_bytes())
            .ok()?
            .trim_matches(['\'', '"']);
        if text == property {
            return pair.child_by_field_name("value");
        }
    }
    None
}

fn object_url_arg<'a>(node: Node<'a>, source: &str) -> Option<Node<'a>> {
    object_property(node, source, "url")
}

fn object_field_names(node: Node<'_>, source: &str) -> Vec<String> {
    if node.kind() != "object" {
        return Vec::new();
    }
    let mut names = Vec::new();
    for index in 0..node.named_child_count() {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        let key = if child.kind() == "pair" {
            child.child_by_field_name("key")
        } else if child.kind() == "shorthand_property_identifier" {
            Some(child)
        } else {
            None
        };
        if let Some(key) = key {
            let text = key
                .utf8_text(source.as_bytes())
                .unwrap_or("")
                .trim_matches(['\'', '"']);
            if !text.is_empty() {
                names.push(bounded_text(text, 50));
            }
        }
        if names.len() >= 20 {
            break;
        }
    }
    names
}

fn body_object<'a>(node: Node<'a>, source: &str) -> Option<(&'static str, Node<'a>)> {
    if node.kind() == "object" {
        return Some(("body object keys", node));
    }
    let function = node
        .child_by_field_name("function")
        .or_else(|| node.child_by_field_name("constructor"))?
        .utf8_text(source.as_bytes())
        .ok()?;
    let argument = node.child_by_field_name("arguments")?.named_child(0)?;
    if function == "JSON.stringify" && argument.kind() == "object" {
        Some(("JSON body keys", argument))
    } else if function == "URLSearchParams" && argument.kind() == "object" {
        Some(("form body keys", argument))
    } else {
        None
    }
}

fn fetch_details(options: Option<Node<'_>>, source: &str) -> Option<String> {
    let options = options.filter(|node| node.kind() == "object")?;
    let mut details = Vec::new();
    if let Some(headers) = object_property(options, source, "headers") {
        let names = object_field_names(headers, source);
        if !names.is_empty() {
            details.push(format!("headers: {}", names.join(", ")));
        } else {
            details.push("headers: dynamic".into());
        }
    }
    if let Some(body) = object_property(options, source, "body") {
        if let Some((kind, object)) = body_object(body, source) {
            let names = object_field_names(object, source);
            details.push(format!(
                "{kind}: {}",
                if names.is_empty() {
                    "none visible".into()
                } else {
                    names.join(", ")
                }
            ));
        } else if string_arg(body, source).is_some() {
            details.push("body: literal string (values omitted)".into());
        } else {
            details.push("body: dynamic or unresolved expression".into());
        }
    }
    if let Some(credentials) =
        object_property(options, source, "credentials").and_then(|node| string_arg(node, source))
    {
        details.push(format!("credentials: {}", bounded_text(credentials, 30)));
    }
    (!details.is_empty()).then(|| bounded_text(&details.join("; "), 400))
}

#[derive(Clone, Default)]
struct ScanEnv {
    urls: HashMap<String, String>,
    fetch_aliases: HashSet<String>,
    xhr_instances: HashSet<String>,
}

fn is_url_constructor(node: Node<'_>, source: &str) -> bool {
    node.kind() == "new_expression"
        && node
            .child_by_field_name("constructor")
            .and_then(|constructor| constructor.utf8_text(source.as_bytes()).ok())
            .is_some_and(|constructor| {
                matches!(constructor, "URL" | "window.URL" | "globalThis.URL")
            })
}

fn resolve_url_expression(
    node: Node<'_>,
    source: &str,
    env: &ScanEnv,
    depth: usize,
) -> Option<(String, &'static str)> {
    if depth > 4 {
        return None;
    }
    if let Some(url) = string_arg(node, source) {
        return Some((url.into(), "direct call literal"));
    }
    if node.kind() == "identifier" {
        let name = node.utf8_text(source.as_bytes()).ok()?;
        return env
            .urls
            .get(name)
            .cloned()
            .map(|url| (url, "inferred local alias or constant"));
    }
    if is_url_constructor(node, source) {
        let args = node.child_by_field_name("arguments")?;
        let path = string_arg(args.named_child(0)?, source)?;
        let resolved = if let Some(base) = args.named_child(1) {
            let (base, _) = resolve_url_expression(base, source, env, depth + 1)?;
            Url::parse(&base).ok()?.join(path).ok()?
        } else {
            Url::parse(path).ok()?
        };
        return Some((resolved.into(), "constructed from literal URL components"));
    }
    None
}

fn capture_assignment(node: Node<'_>, source: &str, env: &mut ScanEnv) {
    let fields = match node.kind() {
        "assignment_expression" => ("left", "right"),
        "variable_declarator" => ("name", "value"),
        _ => return,
    };
    let (Some(left), Some(right)) = (
        node.child_by_field_name(fields.0),
        node.child_by_field_name(fields.1),
    ) else {
        return;
    };
    if left.kind() != "identifier" {
        return;
    }
    let Ok(name) = left.utf8_text(source.as_bytes()) else {
        return;
    };
    let value = right.utf8_text(source.as_bytes()).unwrap_or("");
    if let Some((url, _)) =
        resolve_url_expression(right, source, env, 0).filter(|(url, _)| Url::parse(url).is_ok())
    {
        env.urls.insert(name.into(), url);
    } else {
        env.urls.remove(name);
    }
    if matches!(value, "fetch" | "window.fetch" | "globalThis.fetch") {
        env.fetch_aliases.insert(name.into());
    } else {
        env.fetch_aliases.remove(name);
    }
    let xhr_constructor = right.kind() == "new_expression"
        && right
            .child_by_field_name("constructor")
            .and_then(|node| node.utf8_text(source.as_bytes()).ok())
            .is_some_and(|constructor| {
                matches!(constructor, "XMLHttpRequest" | "window.XMLHttpRequest")
            });
    if xhr_constructor {
        env.xhr_instances.insert(name.into());
    } else {
        env.xhr_instances.remove(name);
    }
}

#[allow(clippy::too_many_arguments)] // Traversal state is explicit across nested JavaScript scopes.
fn scan_calls(
    report: &mut StaticReport,
    seen: &mut HashSet<String>,
    path: &str,
    source: &str,
    node: Node<'_>,
    env: &mut ScanEnv,
    url_regex: &Regex,
    depth: usize,
) {
    if depth > 256 {
        add_limit(
            report,
            format!("JavaScript nesting limit reached in {path}"),
        );
        return;
    }
    capture_assignment(node, source, env);
    if matches!(
        node.kind(),
        "function_expression" | "function_declaration" | "arrow_function" | "method_definition"
    ) {
        let mut nested = env.clone();
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                scan_calls(
                    report,
                    seen,
                    path,
                    source,
                    child,
                    &mut nested,
                    url_regex,
                    depth + 1,
                );
            }
        }
        return;
    }
    if matches!(node.kind(), "call_expression" | "new_expression") {
        let function = node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("constructor"));
        let args = node.child_by_field_name("arguments");
        if let (Some(function), Some(args)) = (function, args) {
            let callee = function.utf8_text(source.as_bytes()).unwrap_or("");
            push_api_use(report, seen, callee, path, node);
            let named: Vec<_> = (0..args.named_child_count())
                .filter_map(|i| args.named_child(i))
                .collect();
            let (interaction, url_arg, method) =
                if matches!(callee, "fetch" | "window.fetch" | "globalThis.fetch")
                    || env.fetch_aliases.contains(callee)
                {
                    let options = named.get(1).copied();
                    let method = options.and_then(|options| {
                        if let Some(value) = object_property(options, source, "method") {
                            string_arg(value, source).map(str::to_uppercase)
                        } else if options.kind() == "object"
                            && !options
                                .utf8_text(source.as_bytes())
                                .unwrap_or("")
                                .contains("...")
                        {
                            Some("GET".into())
                        } else {
                            None
                        }
                    });
                    (
                        "fetch",
                        named.first().copied(),
                        method.or_else(|| (named.len() == 1).then_some("GET".into())),
                    )
                } else if matches!(
                    callee,
                    "window.open" | "globalThis.open" | "location.assign" | "location.replace"
                ) {
                    ("navigation", named.first().copied(), Some("GET".into()))
                } else if matches!(
                    callee,
                    "chrome.tabs.create" | "chrome.windows.create" | "chrome.downloads.download"
                ) {
                    let kind = if callee == "chrome.downloads.download" {
                        "download"
                    } else {
                        "navigation"
                    };
                    (
                        kind,
                        named.first().and_then(|n| object_url_arg(*n, source)),
                        Some("GET".into()),
                    )
                } else if callee == "chrome.tabs.update" {
                    (
                        "navigation",
                        named.last().and_then(|n| object_url_arg(*n, source)),
                        Some("GET".into()),
                    )
                } else if callee.rsplit_once('.').is_some_and(|(receiver, method)| {
                    method == "open" && env.xhr_instances.contains(receiver)
                }) && named.len() >= 2
                {
                    let method = string_arg(named[0], source).map(str::to_uppercase);
                    ("XMLHttpRequest.open", named.get(1).copied(), method)
                } else if matches!(callee, "WebSocket" | "EventSource") {
                    (
                        callee,
                        named.first().copied(),
                        (callee == "EventSource").then_some("GET".into()),
                    )
                } else if callee.ends_with(".sendBeacon") {
                    ("sendBeacon", named.first().copied(), Some("POST".into()))
                } else {
                    ("", None, None)
                };
            let request_detail = (interaction == "fetch")
                .then(|| fetch_details(named.get(1).copied(), source))
                .flatten();
            if interaction.is_empty() && callee.ends_with(".open") && named.len() >= 2 {
                add_limit(
                    report,
                    format!(
                        "Unconfirmed .open() receiver in {path}:{}; request type unresolved",
                        node.start_position().row + 1
                    ),
                );
            }
            if let Some(arg) = url_arg {
                if let Some((url, confidence)) = resolve_url_expression(arg, source, env, 0) {
                    let p = arg.start_position();
                    let finding = push_url(
                        report,
                        seen,
                        &url,
                        interaction,
                        method,
                        confidence,
                        Evidence {
                            file: path.into(),
                            line: p.row + 1,
                            column: p.column + 1,
                        },
                    );
                    if let Some(index) = finding {
                        report.urls[index].request_detail = request_detail.clone();
                    }
                } else if !interaction.is_empty() {
                    let expression = arg.utf8_text(source.as_bytes()).unwrap_or("");
                    if is_url_constructor(arg, source) {
                        add_limit(
                            report,
                            format!(
                                "Constructed {interaction} URL is unresolved in {path}:{}",
                                arg.start_position().row + 1
                            ),
                        );
                    } else if let Some(prefix) = url_regex.find(expression) {
                        let p = arg.start_position();
                        let finding = push_url(
                            report,
                            seen,
                            prefix.as_str(),
                            interaction,
                            method,
                            "literal URL prefix; remainder dynamic",
                            Evidence {
                                file: path.into(),
                                line: p.row + 1,
                                column: p.column + 1,
                            },
                        );
                        if let Some(index) = finding {
                            report.urls[index].request_detail = request_detail;
                        }
                        add_limit(
                            report,
                            format!(
                            "Constructed {interaction} URL has an unresolved suffix in {path}:{}",
                            p.row + 1
                        ),
                        );
                    } else {
                        add_limit(
                            report,
                            format!(
                                "Dynamic {interaction} URL in {path}:{}",
                                arg.start_position().row + 1
                            ),
                        );
                    }
                }
            }
        }
    }
    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            scan_calls(report, seen, path, source, child, env, url_regex, depth + 1);
        }
    }
}

fn html_attribute(node: Node<'_>, source: &str) -> Option<(String, String, usize)> {
    if node.kind() != "attribute" {
        return None;
    }
    let mut name = None;
    let mut value = None;
    for i in 0..node.named_child_count() {
        let child = node.named_child(i)?;
        match child.kind() {
            "attribute_name" => {
                name = child
                    .utf8_text(source.as_bytes())
                    .ok()
                    .map(str::to_lowercase)
            }
            "attribute_value" => {
                value = child
                    .utf8_text(source.as_bytes())
                    .ok()
                    .map(|text| (text.to_string(), child.start_byte()));
            }
            "quoted_attribute_value" => {
                if let Some(inner) = child.named_child(0) {
                    value = inner
                        .utf8_text(source.as_bytes())
                        .ok()
                        .map(|text| (text.to_string(), inner.start_byte()));
                }
            }
            _ => {}
        }
    }
    let (value, offset) = value?;
    Some((name?, value, offset))
}

#[derive(Default)]
struct InlineSources {
    javascript: Option<Vec<u8>>,
    css: Option<Vec<u8>>,
    script_blocks: usize,
}

fn copy_inline_source(target: &mut Option<Vec<u8>>, source: &str, node: Node<'_>) {
    let start = node.start_byte();
    let end = node.end_byte();
    if start >= end || end > source.len() {
        return;
    }
    let masked = target.get_or_insert_with(|| {
        source
            .bytes()
            .map(|byte| if byte == b'\n' { b'\n' } else { b' ' })
            .collect()
    });
    masked[start..end].copy_from_slice(&source.as_bytes()[start..end]);
}

fn html_tag_attribute(tag: Node<'_>, source: &str, wanted: &str) -> Option<String> {
    for i in 0..tag.named_child_count() {
        let child = tag.named_child(i)?;
        if let Some((name, value, _)) = html_attribute(child, source) {
            if name == wanted {
                return Some(value);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)] // HTML traversal carries both parsers' inline source masks.
fn scan_html_nodes(
    report: &mut StaticReport,
    seen: &mut HashSet<String>,
    path: &str,
    source: &str,
    node: Node<'_>,
    url_regex: &Regex,
    inline: &mut InlineSources,
    depth: usize,
) {
    if depth > 256 {
        add_limit(report, format!("HTML nesting limit reached in {path}"));
        return;
    }
    if matches!(node.kind(), "script_element" | "style_element") {
        let tag = (0..node.named_child_count())
            .filter_map(|index| node.named_child(index))
            .find(|child| child.kind() == "start_tag");
        let kind = tag
            .and_then(|tag| html_tag_attribute(tag, source, "type"))
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let executable = if node.kind() == "script_element" {
            matches!(
                kind.as_str(),
                "" | "module"
                    | "text/javascript"
                    | "application/javascript"
                    | "text/ecmascript"
                    | "application/ecmascript"
            )
        } else {
            matches!(kind.as_str(), "" | "text/css")
        };
        if executable {
            for index in 0..node.named_child_count() {
                if let Some(child) = node.named_child(index) {
                    if child.kind() == "raw_text" {
                        let target = if node.kind() == "script_element" {
                            &mut inline.javascript
                        } else {
                            &mut inline.css
                        };
                        copy_inline_source(target, source, child);
                        if node.kind() == "script_element" && child.start_byte() < child.end_byte()
                        {
                            inline.script_blocks += 1;
                        }
                    }
                }
            }
        }
    }
    if matches!(node.kind(), "start_tag" | "self_closing_tag") {
        let mut tag = String::new();
        let mut attributes = BTreeMap::new();
        for i in 0..node.named_child_count() {
            if let Some(child) = node.named_child(i) {
                if child.kind() == "tag_name" {
                    tag = child
                        .utf8_text(source.as_bytes())
                        .unwrap_or("")
                        .to_lowercase();
                } else if let Some((name, value, offset)) = html_attribute(child, source) {
                    attributes.insert(name, (value, offset));
                }
            }
        }
        for (name, (value, offset)) in &attributes {
            let (interaction, method) = match (tag.as_str(), name.as_str()) {
                ("form", "action") => {
                    let method = attributes
                        .get("method")
                        .map(|(method, _)| method.trim().to_uppercase())
                        .unwrap_or_else(|| "GET".into());
                    (
                        "HTML form submission",
                        matches!(method.as_str(), "GET" | "POST").then_some(method),
                    )
                }
                ("input" | "button", "formaction") => {
                    let method = attributes
                        .get("formmethod")
                        .map(|(method, _)| method.trim().to_uppercase());
                    (
                        "HTML form submission override",
                        method.filter(|method| matches!(method.as_str(), "GET" | "POST")),
                    )
                }
                ("script", "src") => ("HTML script source", Some("GET".into())),
                ("link", "href") => {
                    let rel = attributes
                        .get("rel")
                        .map(|(value, _)| value.to_lowercase())
                        .unwrap_or_default();
                    if rel.split_whitespace().any(|token| token == "stylesheet") {
                        ("HTML stylesheet", Some("GET".into()))
                    } else {
                        ("HTML link resource", None)
                    }
                }
                ("a", "href") => ("HTML navigation link", Some("GET".into())),
                (
                    "img" | "iframe" | "audio" | "video" | "source" | "track" | "embed" | "input",
                    "src",
                )
                | ("object", "data")
                | ("video", "poster") => ("HTML resource", Some("GET".into())),
                ("img" | "source", "srcset") => ("HTML image candidate", Some("GET".into())),
                _ => continue,
            };
            if name == "srcset" {
                for found in url_regex.find_iter(value) {
                    let _ = push_url(
                        report,
                        seen,
                        found.as_str(),
                        interaction,
                        method.clone(),
                        "HTML attribute; resource selection unverified",
                        location(path, source, offset + found.start()),
                    );
                }
            } else {
                let _ = push_url(
                    report,
                    seen,
                    value,
                    interaction,
                    method,
                    "HTML attribute; browser policy and runtime unverified",
                    location(path, source, *offset),
                );
            }
        }
    }
    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            scan_html_nodes(
                report,
                seen,
                path,
                source,
                child,
                url_regex,
                inline,
                depth + 1,
            );
        }
    }
}

fn css_literal<'a>(node: Node<'_>, source: &'a str) -> Option<(&'a str, usize)> {
    let text = node.utf8_text(source.as_bytes()).ok()?;
    if node.kind() == "string_value" {
        let content = node.named_child(0)?;
        return Some((
            content.utf8_text(source.as_bytes()).ok()?,
            content.start_byte(),
        ));
    }
    if node.kind() == "plain_value" {
        return Some((text, node.start_byte()));
    }
    None
}

fn scan_css_nodes(
    report: &mut StaticReport,
    seen: &mut HashSet<String>,
    path: &str,
    source: &str,
    node: Node<'_>,
    depth: usize,
) {
    if depth > 256 {
        add_limit(report, format!("CSS nesting limit reached in {path}"));
        return;
    }
    if node.kind() == "import_statement" {
        for i in 0..node.named_child_count() {
            if let Some(child) = node.named_child(i) {
                if let Some((url, offset)) = css_literal(child, source) {
                    let _ = push_url(
                        report,
                        seen,
                        url,
                        "CSS import",
                        Some("GET".into()),
                        "CSS import syntax; browser policy unverified",
                        location(path, source, offset),
                    );
                }
            }
        }
    }
    if node.kind() == "call_expression" {
        let mut function = None;
        let mut arguments = None;
        for i in 0..node.named_child_count() {
            if let Some(child) = node.named_child(i) {
                match child.kind() {
                    "function_name" => function = child.utf8_text(source.as_bytes()).ok(),
                    "arguments" => arguments = Some(child),
                    _ => {}
                }
            }
        }
        if function.is_some_and(|name| name.eq_ignore_ascii_case("url")) {
            if let Some(value) = arguments.and_then(|args| args.named_child(0)) {
                if let Some((url, offset)) = css_literal(value, source) {
                    let interaction = if node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "import_statement")
                    {
                        "CSS import"
                    } else {
                        "CSS resource"
                    };
                    let _ = push_url(
                        report,
                        seen,
                        url,
                        interaction,
                        Some("GET".into()),
                        "CSS syntax; browser policy and use unverified",
                        location(path, source, offset),
                    );
                }
            }
        }
    }
    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            scan_css_nodes(report, seen, path, source, child, depth + 1);
        }
    }
}

fn scan_javascript_source(
    report: &mut StaticReport,
    seen: &mut HashSet<String>,
    path: &str,
    source: &str,
    url_regex: &Regex,
) {
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .is_ok()
    {
        if let Some(tree) = parser.parse(source, None) {
            if tree.root_node().has_error() {
                add_limit(report, format!("JavaScript parse errors in {path}"));
            }
            let is_content_script = report
                .entry_points
                .iter()
                .any(|entry| entry.path == path && entry.role == "content script");
            let (findings, caller_probes, flow_coverage) =
                security_analysis::scan_javascript_with_owasp(
                    path,
                    source,
                    tree.root_node(),
                    is_content_script,
                    report.main_world_scripts.iter().any(|name| name == path),
                );
            if report.owasp_data_flow.len() < 100 {
                report.owasp_data_flow.push(flow_coverage);
            } else {
                report.owasp_data_flow_truncated = true;
                add_limit(
                    report,
                    "OWASP data-flow file coverage exceeds 100 records".into(),
                );
            }
            for probe in caller_probes {
                if report.caller_probes.len() < 20 {
                    report.caller_probes.push(probe);
                } else {
                    report.caller_probes_truncated = true;
                }
            }
            for finding in findings {
                if report.security_findings.len() < MAX_SECURITY_FINDINGS {
                    report.security_findings.push(finding);
                } else {
                    report.security_findings_truncated = true;
                    break;
                }
            }
            let mut env = ScanEnv::default();
            scan_calls(
                report,
                seen,
                path,
                source,
                tree.root_node(),
                &mut env,
                url_regex,
                0,
            );
        }
    }
}

fn scan_css_source(
    report: &mut StaticReport,
    seen: &mut HashSet<String>,
    path: &str,
    source: &str,
) {
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_css::LANGUAGE.into())
        .is_ok()
    {
        if let Some(tree) = parser.parse(source, None) {
            if tree.root_node().has_error() {
                add_limit(report, format!("CSS parse errors in {path}"));
            }
            scan_css_nodes(report, seen, path, source, tree.root_node(), 0);
        }
    }
}

fn scan_text(
    report: &mut StaticReport,
    seen: &mut HashSet<String>,
    path: &str,
    source: &str,
    url_regex: &Regex,
) {
    for found in url_regex.find_iter(source) {
        let _ = push_url(
            report,
            seen,
            found.as_str(),
            "literal reference",
            None,
            "literal; use unresolved",
            location(path, source, found.start()),
        );
    }
    if script_file(path) {
        scan_javascript_source(report, seen, path, source, url_regex);
    } else if path.ends_with(".html") || path.ends_with(".htm") {
        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_html::LANGUAGE.into())
            .is_ok()
        {
            if let Some(tree) = parser.parse(source, None) {
                if tree.root_node().has_error() {
                    add_limit(report, format!("HTML parse errors in {path}"));
                }
                let mut inline = InlineSources::default();
                scan_html_nodes(
                    report,
                    seen,
                    path,
                    source,
                    tree.root_node(),
                    url_regex,
                    &mut inline,
                    0,
                );
                if inline.script_blocks > 1 {
                    add_limit(report, format!("Inline JavaScript blocks in {path} are parsed together; cross-block bindings are approximate"));
                }
                if let Some(javascript) = inline.javascript {
                    if let Ok(javascript) = String::from_utf8(javascript) {
                        scan_javascript_source(report, seen, path, &javascript, url_regex);
                    }
                }
                if let Some(css) = inline.css {
                    if let Ok(css) = String::from_utf8(css) {
                        scan_css_source(report, seen, path, &css);
                    }
                }
            }
        }
    } else if path.ends_with(".css") {
        scan_css_source(report, seen, path, source);
    }
}

pub fn analyze(crx: &[u8], expected_id: &str) -> Result<StaticReport, String> {
    analyze_mode(crx, expected_id, false)
}
/// Explicit diagnostic mode: inspect code without extracting the archive.
/// Large assets remain unread; Chrome and source extraction retain their limits.
pub fn analyze_bounded(crx: &[u8], expected_id: &str) -> Result<StaticReport, String> {
    analyze_mode(crx, expected_id, true)
}
fn claim_scan_bytes(remaining: &mut u64, bytes: u64) -> bool {
    let Some(next) = remaining.checked_sub(bytes) else {
        return false;
    };
    *remaining = next;
    true
}
fn analyze_mode(crx: &[u8], expected_id: &str, bounded: bool) -> Result<StaticReport, String> {
    let analysis_started_at_ms = epoch_ms();
    if crx.len() > MAX_CRX {
        return Err("CRX exceeds analysis size limit".into());
    }
    let store_key = [crx3::WEBSTORE_PUBLISHER_KEY_HASH];
    let verified = crx3::verify(crx, &crx3::Policy::new().any_of(&store_key))
        .map_err(|e| format!("CRX signature verification failed: {e}"))?;
    if verified.id != expected_id {
        return Err("Signed CRX extension ID does not match requested ID".into());
    }
    if verified.diff {
        return Err("Differential CRX updates are not supported".into());
    }
    let archive_offset =
        usize::try_from(verified.archive_offset).map_err(|_| "Invalid ZIP offset")?;
    let archive_bytes = crx.get(archive_offset..).ok_or("Invalid ZIP offset")?;
    let mut zip = ZipArchive::new(Cursor::new(archive_bytes))
        .map_err(|e| format!("Invalid ZIP archive: {e}"))?;
    if zip.len() > MAX_FILES {
        return Err("Archive has too many entries".into());
    }
    let mut paths = HashSet::new();
    let mut files = Vec::new();
    let mut components = Vec::new();
    let mut components_truncated = false;
    let mut file_count = 0usize;
    let mut expanded = 0u64;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| e.to_string())?;
        let path = entry
            .name()
            .map_err(|_| "Archive path is not valid UTF-8")?
            .to_string();
        if !safe_path(&path) || !paths.insert(path.clone()) {
            return Err("Archive has unsafe or duplicate paths".into());
        }
        if entry.unix_mode().is_some_and(|mode| {
            let kind = mode & 0o170000;
            kind != 0 && kind != 0o100000 && kind != 0o040000
        }) {
            return Err("Archive contains an unsupported file type".into());
        }
        if entry.is_file() {
            file_count += 1;
            expanded = expanded
                .checked_add(entry.size())
                .ok_or("Expanded size overflow")?;
            if !bounded && expanded > MAX_EXPANDED {
                return Err("Archive expanded size exceeds limit".into());
            }
            if files.len() < MAX_REPORTED_FILES {
                files.push(FileFinding {
                    path: path.to_string(),
                    bytes: entry.size(),
                });
            }
            let mut prefix = [0u8; 8];
            let prefix_len = if bounded {
                0
            } else {
                entry.size().min(prefix.len() as u64) as usize
            };
            entry
                .read_exact(&mut prefix[..prefix_len])
                .map_err(|error| format!("Cannot inspect archive entry prefix {path}: {error}"))?;
            if let Some((kind, confidence)) = component_kind(&path, &prefix[..prefix_len]) {
                if components.len() < MAX_COMPONENTS {
                    components.push(ComponentFinding {
                        path: path.to_string(),
                        kind: kind.into(),
                        bytes: entry.size(),
                        confidence: confidence.into(),
                        evidence: Evidence {
                            file: path.to_string(),
                            line: 1,
                            column: 1,
                        },
                    });
                } else {
                    components_truncated = true;
                }
            }
        }
    }
    let mut manifest_file = zip
        .by_name("manifest.json")
        .map_err(|_| "Archive lacks manifest.json")?;
    let manifest_bytes = read_bounded(&mut manifest_file, 1024 * 1024)?;
    let manifest: Value =
        serde_json::from_slice(&manifest_bytes).map_err(|e| format!("Invalid manifest: {e}"))?;
    drop(manifest_file);
    let icon = icon_from_manifest(&mut zip, &manifest);
    let manifest_text = String::from_utf8_lossy(&manifest_bytes);
    let mut permissions = permission_findings(&manifest, &manifest_text);
    let permissions_truncated = permissions.len() > MAX_PERMISSIONS;
    permissions.truncate(MAX_PERMISSIONS);
    let (site_scopes, site_scopes_truncated) = site_scope_findings(&manifest, &manifest_text);
    let (manifest_details, manifest_details_truncated) =
        manifest_detail_findings(&manifest, &manifest_text);
    let (entry_points, entry_points_truncated) = manifest_entry_points(&manifest, &manifest_text);
    let security_findings = security_analysis::scan_manifest(&manifest, &manifest_text);
    let rule_files: HashMap<String, bool> = manifest["declarative_net_request"]["rule_resources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|resource| {
            resource["path"].as_str().map(|path| {
                (
                    path.trim_start_matches('/').to_string(),
                    resource["enabled"].as_bool().unwrap_or(false),
                )
            })
        })
        .collect();
    let mut report = StaticReport {
        schema_version: 9,
        analyzer_version: env!("CARGO_PKG_VERSION"),
        security_rules_version: security_analysis::RULES_VERSION,
        main_world_scripts: manifest["content_scripts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| s["world"] == "MAIN")
            .flat_map(|s| s["js"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .take(100)
            .map(str::to_owned)
            .collect(),
        owasp_data_flow: Vec::new(),
        owasp_data_flow_truncated: false,
        source_evidence_pool: serde_json::Map::new(),
        analysis_started_at_ms,
        analysis_completed_at_ms: 0,
        extension_id: verified.id,
        sha256: verified
            .file_sha256
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        signature_verified: true,
        webstore_proof_verified: true,
        name: bounded_text(manifest["name"].as_str().unwrap_or("Unknown"), 200),
        version: bounded_text(manifest["version"].as_str().unwrap_or("Unknown"), 100),
        manifest_author: manifest["author"]
            .as_str()
            .map(|value| bounded_text(value, 200)),
        manifest_homepage_url: manifest["homepage_url"]
            .as_str()
            .map(|value| bounded_text(value, 500)),
        icon,
        manifest_version: manifest["manifest_version"].as_u64(),
        files,
        file_count,
        file_results_truncated: file_count > MAX_REPORTED_FILES,
        components,
        components_truncated,
        urls: Vec::new(),
        permissions,
        manifest_details,
        manifest_details_truncated,
        site_scopes,
        site_scopes_truncated,
        api_uses: Vec::new(),
        api_uses_truncated: false,
        security_findings,
        security_findings_truncated: false,
        caller_probes: Vec::new(),
        caller_probes_truncated: false,
        entry_points,
        entry_points_truncated,
        network_rules: Vec::new(),
        network_rules_truncated: false,
        libraries: Vec::new(),
        libraries_truncated: false,
        permissions_truncated,
        limitations: Vec::new(),
        limitations_truncated: false,
        url_results_truncated: false,
        verdict: "review_required",
    };
    let mut remaining_text_bytes = MAX_EXPANDED - (1024 * 1024 + 1) - 20 * (MAX_ICON_BYTES + 1);
    if bounded {
        add_limit(&mut report, format!("Bounded static inspection only: the archive declares {expanded} expanded bytes. No files were extracted or executed. Binary prefixes are unread; each text file is limited to {MAX_TEXT} bytes and total text reads to {remaining_text_bytes} bytes. Chrome and source extraction retain the {MAX_EXPANDED}-byte archive limit."));
    }
    let url_regex =
        Regex::new(r#"(?i)\b(?:https?|wss?|ftp)://[^\s'\"<>`\\)]+"#).map_err(|e| e.to_string())?;
    let spdx_regex =
        Regex::new(r"SPDX-License-Identifier:\s*([A-Za-z0-9.-]+)").map_err(|e| e.to_string())?;
    let mustache_version_regex =
        Regex::new(r#"mustache\.version\s*=\s*['\"]([^'\"]+)['\"]"#).map_err(|e| e.to_string())?;
    let mut seen_urls = HashSet::new();
    let mut scanned_rule_files = HashSet::new();
    let mut package_candidates = Vec::new();
    let mut seen_package_candidates = HashSet::new();
    let mut scan_order = Vec::with_capacity(zip.len());
    for index in 0..zip.len() {
        let file = zip.by_index(index).map_err(|e| e.to_string())?;
        let name = file.name().map_err(|_| "Invalid archive path")?;
        let priority = if !bounded || script_file(&name) {
            0
        } else if name.ends_with(".html") {
            1
        } else if name.ends_with(".css") {
            2
        } else if name.ends_with("package.json") || name == "manifest.json" {
            3
        } else if name.ends_with(".map") {
            5
        } else {
            4
        };
        scan_order.push((priority, index));
    }
    scan_order.sort_unstable();
    for (_, i) in scan_order {
        let mut entry = zip.by_index(i).map_err(|e| e.to_string())?;
        let path = entry
            .name()
            .map_err(|_| "Archive path is not valid UTF-8")?
            .to_string();
        if !entry.is_file() {
            continue;
        }
        if let Some(name) = package_from_path(&path) {
            if seen_package_candidates.insert(name.clone()) {
                if package_candidates.len() < MAX_LIBRARIES {
                    package_candidates.push(LibraryFinding {
                        name,
                        version: "Unknown".into(),
                        license: None,
                        confidence: "archive package path; version unresolved".into(),
                        evidence: Evidence {
                            file: path.clone(),
                            line: 1,
                            column: 1,
                        },
                    });
                } else {
                    report.libraries_truncated = true;
                }
            }
        }
        if !text_file(&path) && !rule_files.contains_key(&path) && !path.ends_with(".map") {
            continue;
        }
        if entry.size() > MAX_TEXT {
            add_limit(&mut report, format!("Text file exceeds scan limit: {path}"));
            continue;
        }
        if bounded && !claim_scan_bytes(&mut remaining_text_bytes, entry.size().saturating_add(1)) {
            add_limit(
                &mut report,
                format!("Text read budget exhausted; file not scanned: {path}"),
            );
            continue;
        }
        let read_limit = if bounded {
            entry.size().min(MAX_TEXT)
        } else {
            MAX_TEXT
        };
        let bytes = read_bounded(&mut entry, read_limit)?;
        if path.ends_with(".map") {
            for name in embedded_source_map_packages(&bytes) {
                if seen_package_candidates.insert(name.clone()) {
                    if package_candidates.len() < MAX_LIBRARIES {
                        package_candidates.push(LibraryFinding {
                            name,
                            version: "Unknown".into(),
                            license: None,
                            confidence: "embedded source map content; execution unverified".into(),
                            evidence: Evidence {
                                file: path.clone(),
                                line: 1,
                                column: 1,
                            },
                        });
                    } else {
                        report.libraries_truncated = true;
                    }
                }
            }
            continue;
        }
        let source = String::from_utf8_lossy(&bytes);
        if let Some(enabled) = rule_files.get(&path) {
            scanned_rule_files.insert(path.clone());
            scan_network_rules(&mut report, &mut seen_urls, &path, &source, *enabled);
        }
        if path.ends_with("package.json") && path != "package.json" {
            if let Ok(package) = serde_json::from_slice::<Value>(&bytes) {
                if let (Some(name), Some(version)) =
                    (package["name"].as_str(), package["version"].as_str())
                {
                    add_library(
                        &mut report,
                        LibraryFinding {
                            name: bounded_text(name, 150),
                            version: bounded_text(version, 80),
                            license: package["license"].as_str().map(|x| bounded_text(x, 80)),
                            confidence: "package metadata".into(),
                            evidence: Evidence {
                                file: path.clone(),
                                line: 1,
                                column: 1,
                            },
                        },
                    );
                }
            }
        }
        if script_file(&path) {
            let license = spdx_regex
                .captures(&source)
                .and_then(|c| c.get(1).map(|m| m.as_str().to_string()));
            if source.contains("mustache.name = 'mustache.js'")
                || source.contains("mustache.version =")
            {
                let version = mustache_version_regex
                    .captures(&source)
                    .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
                    .unwrap_or_else(|| "Unknown".into());
                add_library(
                    &mut report,
                    LibraryFinding {
                        name: "mustache.js".into(),
                        version,
                        license: license.clone(),
                        confidence: "source signature".into(),
                        evidence: Evidence {
                            file: path.clone(),
                            line: 1,
                            column: 1,
                        },
                    },
                );
            }
            if source.contains("safevalues library") && source.contains("safevalues provides") {
                add_library(
                    &mut report,
                    LibraryFinding {
                        name: "Google SafeValues".into(),
                        version: "Unknown".into(),
                        license,
                        confidence: "source marker; version unresolved".into(),
                        evidence: Evidence {
                            file: path.clone(),
                            line: 1,
                            column: 1,
                        },
                    },
                );
            }
        }
        scan_text(&mut report, &mut seen_urls, &path, &source, &url_regex);
    }
    let mut seen_libraries = HashSet::new();
    report
        .libraries
        .retain(|library| seen_libraries.insert((library.name.clone(), library.version.clone())));
    let mut known_libraries: HashSet<String> = report
        .libraries
        .iter()
        .map(|finding| finding.name.clone())
        .collect();
    for candidate in package_candidates {
        if known_libraries.insert(candidate.name.clone()) {
            add_library(&mut report, candidate);
        }
    }
    for path in rule_files.keys() {
        if !scanned_rule_files.contains(path) {
            add_limit(
                &mut report,
                format!("Declared static network rule file was not scanned: {path}"),
            );
        }
    }
    if report.url_results_truncated {
        add_limit(
            &mut report,
            "URL result limit reached; URL inventory is incomplete".into(),
        );
    }
    if report.file_results_truncated {
        add_limit(
            &mut report,
            "File list is truncated; all entries were counted, but only eligible text files were scanned".into(),
        );
    }
    if report.components_truncated {
        add_limit(&mut report, "Packaged component list is truncated".into());
    }
    if !report.components.is_empty() {
        add_limit(
            &mut report,
            "Packaged binaries and nested archives are inventoried but not decoded or unpacked"
                .into(),
        );
    }
    if report.permissions_truncated {
        add_limit(&mut report, "Permission finding list is truncated".into());
    }
    if report.site_scopes_truncated {
        add_limit(&mut report, "Site scope list is truncated".into());
    }
    if report.api_uses_truncated {
        add_limit(&mut report, "Privileged API call list is truncated".into());
    }
    if report.security_findings_truncated {
        add_limit(
            &mut report,
            "Code and configuration review finding list is truncated".into(),
        );
    }
    if report.entry_points_truncated {
        add_limit(&mut report, "Manifest entry point list is truncated".into());
    }
    if report.network_rules_truncated {
        add_limit(&mut report, "Static network rule list is truncated".into());
    }
    if report.libraries_truncated {
        add_limit(&mut report, "Library finding list is truncated".into());
    }
    add_limit(
        &mut report,
        "Computed URLs and behavior on untested paths may be missing.".into(),
    );
    add_limit(
        &mut report,
        "Validation coverage is incomplete for aliases, helper authorization, data flow and browser policy outcomes."
            .into(),
    );
    add_limit(
        &mut report,
        "Runtime-created network rules are not included in the archive.".into(),
    );
    report.analysis_completed_at_ms = epoch_ms();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_text_reads_never_expand_the_existing_budget() {
        let mut remaining = 30;
        assert!(claim_scan_bytes(&mut remaining, 20));
        assert!(!claim_scan_bytes(&mut remaining, 11));
        assert_eq!(remaining, 10);
        assert!(!claim_scan_bytes(&mut remaining, u64::MAX));
        assert!(claim_scan_bytes(&mut remaining, 10));
        assert_eq!(remaining, 0);
        assert!(!claim_scan_bytes(&mut remaining, 1));
    }
    #[test]
    fn permission_facts_point_to_their_field_without_inferred_grants() {
        let source = r#"{
          "web_accessible_resources": [{"resources":["x.js"],"matches":["<all_urls>"]}],
          "optional_permissions": ["privacy"],
          "host_permissions": ["<all_urls>"]
        }"#;
        let manifest: Value = serde_json::from_str(source).unwrap();
        let facts = permission_findings(&manifest, source);
        assert_eq!(
            facts
                .iter()
                .find(|f| f.permission == "<all_urls>")
                .unwrap()
                .evidence
                .line,
            4
        );
        assert_eq!(
            facts
                .iter()
                .find(|f| f.permission == "privacy")
                .unwrap()
                .level,
            "optional"
        );
        assert!(facts.iter().all(|f| f.reason.contains("not established")));
    }

    #[test]
    fn recognizes_privileged_calls_through_imported_default_alias() {
        assert_eq!(
            related_permission("T.default.webRequest.onAuthRequired.addListener"),
            Some("webRequest")
        );
        assert_eq!(
            related_permission("T.default.proxy.settings.set"),
            Some("proxy")
        );
        assert_eq!(related_permission("unrelated.api.call"), None);
        assert_eq!(
            related_permission("class X { x.default.cookies.get() }"),
            None
        );
    }

    #[test]
    fn embeds_only_bounded_raster_icon_formats() {
        assert_eq!(encode_base64(b"Man"), "TWFu");
        assert_eq!(encode_base64(b"Ma"), "TWE=");
        assert_eq!(encode_base64(b"M"), "TQ==");
        assert_eq!(
            icon_mime(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01"),
            Some("image/png")
        );
        assert_eq!(
            icon_mime(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x04\0\0\0\x04\0"),
            None
        );
        assert_eq!(icon_mime(b"<svg onload=\"alert(1)\">"), None);
    }
    #[test]
    fn rejects_traversal_paths() {
        assert!(!safe_path("../escape.js"));
        assert!(!safe_path("x\\evil.js"));
        assert!(safe_path("src/worker.js"));
        assert_eq!(
            component_kind("hidden.dat", b"\0asm\x01\0\0\0"),
            Some(("WebAssembly module", "file magic"))
        );
        assert_eq!(
            component_kind("vendor.zip", b"PK\x03\x04more"),
            Some(("Nested ZIP archive", "file magic"))
        );
        assert_eq!(
            component_kind("fake.wasm", b"not wasm"),
            Some(("WebAssembly filename; magic unconfirmed", "filename only"))
        );
        assert_eq!(component_kind("image.png", b"PNG image"), None);
    }

    #[test]
    fn package_candidates_require_archive_paths_or_embedded_map_sources() {
        assert_eq!(
            package_from_path("vendor/node_modules/@scope/widget/dist/index.js").as_deref(),
            Some("@scope/widget")
        );
        assert_eq!(
            package_from_path("webpack://app/./node_modules/lodash/map.js").as_deref(),
            Some("lodash")
        );
        assert_eq!(package_from_path("assets/not_node_modules/fake.js"), None);
        let map = br#"{"version":3,"sources":["webpack://app/node_modules/lodash/index.js","webpack://app/node_modules/not-bundled/index.js"],"sourcesContent":["export default 1",null]}"#;
        assert_eq!(embedded_source_map_packages(map), vec!["lodash"]);
    }
    #[test]
    fn distinguishes_site_access_from_message_and_resource_scopes() {
        let text = r#"{
          "host_permissions": ["https://api.example.test/*"],
          "content_scripts": [{"matches": ["<all_urls>"], "exclude_matches": ["*://private.example.test/*"]}],
          "externally_connectable": {"matches": ["https://caller.example.test/*"]},
          "web_accessible_resources": [{"resources": ["icon.png"], "matches": ["https://viewer.example.test/*"]}]
        }"#;
        let manifest: Value = serde_json::from_str(text).unwrap();
        let (scopes, truncated) = site_scope_findings(&manifest, text);
        assert!(!truncated);
        assert_eq!(scopes.len(), 5);
        assert!(scopes
            .iter()
            .any(|s| s.domain_pattern == "*" && s.scope_kind == "content script"));
        assert!(scopes
            .iter()
            .any(|s| s.domain_pattern == "private.example.test"
                && s.scope_kind == "content script exclusion"));
        assert!(scopes.iter().any(|s| s.scope_kind == "external messaging"));
    }
    #[test]
    fn labels_literal_interactions_and_dynamic_limits() {
        let mut report = StaticReport {
            schema_version: 6,
            analyzer_version: "test",
            security_rules_version: security_analysis::RULES_VERSION,
            main_world_scripts: Vec::new(),
            owasp_data_flow: Vec::new(),
            owasp_data_flow_truncated: false,
            source_evidence_pool: serde_json::Map::new(),
            analysis_started_at_ms: 0,
            analysis_completed_at_ms: 0,
            extension_id: String::new(),
            sha256: String::new(),
            signature_verified: false,
            webstore_proof_verified: false,
            name: String::new(),
            version: String::new(),
            manifest_author: None,
            manifest_homepage_url: None,
            icon: None,
            manifest_version: None,
            files: Vec::new(),
            file_count: 0,
            file_results_truncated: false,
            components: Vec::new(),
            components_truncated: false,
            urls: Vec::new(),
            permissions: Vec::new(),
            manifest_details: Vec::new(),
            manifest_details_truncated: false,
            site_scopes: Vec::new(),
            site_scopes_truncated: false,
            api_uses: Vec::new(),
            api_uses_truncated: false,
            security_findings: Vec::new(),
            security_findings_truncated: false,
            caller_probes: Vec::new(),
            caller_probes_truncated: false,
            entry_points: Vec::new(),
            entry_points_truncated: false,
            network_rules: Vec::new(),
            network_rules_truncated: false,
            libraries: Vec::new(),
            libraries_truncated: false,
            permissions_truncated: false,
            limitations: Vec::new(),
            limitations_truncated: false,
            url_results_truncated: false,
            verdict: "review_required",
        };
        let mut seen = HashSet::new();
        let regex = Regex::new(r#"(?i)\b(?:https?|wss?|ftp)://[^\s'\"<>`\\)]+"#).unwrap();
        scan_text(&mut report, &mut seen, "worker.js", "fetch('https://api.example.test/v1', {method:'POST'}); fetch(dynamicUrl); new WebSocket('wss://sock.example.test/ws'); chrome.tabs.create({url:'https://page.example.test/'}); chrome.cookies.getAll({});", &regex);
        assert!(report
            .urls
            .iter()
            .any(|u| u.interaction == "fetch" && u.method.as_deref() == Some("POST")));
        assert!(report.urls.iter().any(|u| u.interaction == "WebSocket"));
        assert!(report
            .urls
            .iter()
            .any(|u| u.interaction == "navigation"
                && u.domain.as_deref() == Some("page.example.test")));
        assert!(report
            .limitations
            .iter()
            .any(|l| l.contains("Dynamic fetch")));
        assert!(report
            .api_uses
            .iter()
            .any(|usage| usage.api == "chrome.cookies.getAll"
                && usage.related_permission.as_deref() == Some("cookies")));
        scan_network_rules(
            &mut report,
            &mut seen,
            "rules.json",
            r#"[{"id":7,"action":{"type":"redirect","redirect":{"url":"https://redirect.example.test/landing"}},"condition":{"urlFilter":"||source.example.test/","requestDomains":["source.example.test"]}}]"#,
            true,
        );
        assert_eq!(report.network_rules.len(), 1);
        assert_eq!(report.network_rules[0].rule_id, Some(7));
        assert!(report.network_rules[0].enabled_in_manifest);
        assert!(report.network_rules[0]
            .condition
            .contains("source.example.test"));
        assert!(report
            .urls
            .iter()
            .any(|url| url.interaction == "static rule redirect target"
                && url.domain.as_deref() == Some("redirect.example.test")));
        for rule_id in 8..88 {
            report.network_rules.push(NetworkRuleFinding {
                rule_id: Some(rule_id),
                action: "block".into(),
                condition: "a".repeat(1024),
                action_detail: "b".repeat(512),
                enabled_in_manifest: true,
                detail_truncated: false,
                evidence: Evidence {
                    file: "rules.json".into(),
                    line: 1,
                    column: 1,
                },
            });
        }
        let manifest = serde_json::json!({"host_permissions":["<all_urls>"]});
        report.security_findings =
            security_analysis::scan_manifest(&manifest, &manifest.to_string());
        report.security_findings[0].validation["proof"] = serde_json::json!("x".repeat(4000));
        let required = serde_json::to_value(&report.security_findings).unwrap();
        fit_report_size(&mut report, 12_000).unwrap();
        assert_eq!(
            serde_json::to_value(&report.security_findings).unwrap(),
            required
        );
        assert!(serde_json::to_vec(&report).unwrap().len() <= 12_000);
        assert!(fit_report_size(&mut report, 1_000).is_err());
        assert_eq!(
            serde_json::to_value(&report.security_findings).unwrap(),
            required
        );
        assert!(report.network_rules_truncated);
        assert!(report
            .limitations
            .iter()
            .any(|limit| limit.contains("native message size limit")));
    }

    #[test]
    fn only_attributes_open_to_confirmed_xhr_instance() {
        let mut report = StaticReport {
            schema_version: 6,
            analyzer_version: "test",
            security_rules_version: security_analysis::RULES_VERSION,
            main_world_scripts: Vec::new(),
            owasp_data_flow: Vec::new(),
            owasp_data_flow_truncated: false,
            source_evidence_pool: serde_json::Map::new(),
            analysis_started_at_ms: 0,
            analysis_completed_at_ms: 0,
            extension_id: String::new(),
            sha256: String::new(),
            signature_verified: false,
            webstore_proof_verified: false,
            name: String::new(),
            version: String::new(),
            manifest_author: None,
            manifest_homepage_url: None,
            icon: None,
            manifest_version: None,
            files: Vec::new(),
            file_count: 0,
            file_results_truncated: false,
            components: Vec::new(),
            components_truncated: false,
            urls: Vec::new(),
            permissions: Vec::new(),
            manifest_details: Vec::new(),
            manifest_details_truncated: false,
            site_scopes: Vec::new(),
            site_scopes_truncated: false,
            api_uses: Vec::new(),
            api_uses_truncated: false,
            security_findings: Vec::new(),
            security_findings_truncated: false,
            caller_probes: Vec::new(),
            caller_probes_truncated: false,
            entry_points: Vec::new(),
            entry_points_truncated: false,
            network_rules: Vec::new(),
            network_rules_truncated: false,
            libraries: Vec::new(),
            libraries_truncated: false,
            permissions_truncated: false,
            limitations: Vec::new(),
            limitations_truncated: false,
            url_results_truncated: false,
            verdict: "review_required",
        };
        let source = "const xhr = new XMLHttpRequest(); xhr.open('PUT', 'https://api.example.test/item'); database.open('POST', 'https://docs.example.test/file');";
        let regex = Regex::new(r#"(?i)\b(?:https?|wss?|ftp)://[^\s'\"<>`\\)]+"#).unwrap();
        scan_text(
            &mut report,
            &mut HashSet::new(),
            "worker.js",
            source,
            &regex,
        );
        assert!(report
            .urls
            .iter()
            .any(|u| u.interaction == "XMLHttpRequest.open"
                && u.method.as_deref() == Some("PUT")
                && u.domain.as_deref() == Some("api.example.test")));
        assert!(!report
            .urls
            .iter()
            .any(|u| u.interaction == "XMLHttpRequest.open"
                && u.domain.as_deref() == Some("docs.example.test")));
        assert!(report
            .limitations
            .iter()
            .any(|limit| limit.contains("Unconfirmed .open()")));
    }

    #[test]
    fn fetch_method_comes_from_top_level_options_only() {
        let mut report = StaticReport {
            schema_version: 6,
            analyzer_version: "test",
            security_rules_version: security_analysis::RULES_VERSION,
            main_world_scripts: Vec::new(),
            owasp_data_flow: Vec::new(),
            owasp_data_flow_truncated: false,
            source_evidence_pool: serde_json::Map::new(),
            analysis_started_at_ms: 0,
            analysis_completed_at_ms: 0,
            extension_id: String::new(),
            sha256: String::new(),
            signature_verified: false,
            webstore_proof_verified: false,
            name: String::new(),
            version: String::new(),
            manifest_author: None,
            manifest_homepage_url: None,
            icon: None,
            manifest_version: None,
            files: Vec::new(),
            file_count: 0,
            file_results_truncated: false,
            components: Vec::new(),
            components_truncated: false,
            urls: Vec::new(),
            permissions: Vec::new(),
            manifest_details: Vec::new(),
            manifest_details_truncated: false,
            site_scopes: Vec::new(),
            site_scopes_truncated: false,
            api_uses: Vec::new(),
            api_uses_truncated: false,
            security_findings: Vec::new(),
            security_findings_truncated: false,
            caller_probes: Vec::new(),
            caller_probes_truncated: false,
            entry_points: Vec::new(),
            entry_points_truncated: false,
            network_rules: Vec::new(),
            network_rules_truncated: false,
            libraries: Vec::new(),
            libraries_truncated: false,
            permissions_truncated: false,
            limitations: Vec::new(),
            limitations_truncated: false,
            url_results_truncated: false,
            verdict: "review_required",
        };
        let source = "fetch('https://one.example.test/', {headers:{method:'POST'}}); fetch('https://two.example.test/', {...options}); fetch('https://three.example.test/api', {method:'POST',headers:{Authorization:secret},body:JSON.stringify({email,token:secret}),credentials:'include'}); fetch('https://203.0.113.9/api'); fetch(new URL('/v1','https://built.example.test/base')); const alias = new URL('/v2','https://built.example.test/'); fetch(alias); fetch(new URL(dynamicPath,'https://base-only.example.test/'));";
        let regex = Regex::new(r#"(?i)\b(?:https?|wss?|ftp)://[^\s'\"<>`\\)]+"#).unwrap();
        scan_text(
            &mut report,
            &mut HashSet::new(),
            "worker.js",
            source,
            &regex,
        );
        assert!(report.urls.iter().any(|u| u.interaction == "fetch"
            && u.domain.as_deref() == Some("one.example.test")
            && u.method.as_deref() == Some("GET")));
        assert!(report.urls.iter().any(|u| u.interaction == "fetch"
            && u.domain.as_deref() == Some("two.example.test")
            && u.method.is_none()));
        assert!(report.urls.iter().any(|u| u.interaction == "fetch"
            && u.domain.as_deref() == Some("three.example.test")
            && u.method.as_deref() == Some("POST")
            && u.request_detail
                .as_deref()
                .is_some_and(|detail| detail.contains("Authorization")
                    && detail.contains("email")
                    && detail.contains("token")
                    && detail.contains("credentials: include")
                    && !detail.contains("secret"))));
        assert!(report
            .urls
            .iter()
            .any(|u| u.interaction == "fetch" && u.domain.as_deref() == Some("203.0.113.9")));
        assert!(report.urls.iter().any(|u| u.interaction == "fetch"
            && u.url == "https://built.example.test/v1"
            && u.confidence == "constructed from literal URL components"));
        assert!(report
            .urls
            .iter()
            .any(|u| u.interaction == "fetch" && u.url == "https://built.example.test/v2"));
        assert!(!report
            .urls
            .iter()
            .any(|u| u.interaction == "fetch"
                && u.domain.as_deref() == Some("base-only.example.test")));
        assert!(report
            .limitations
            .iter()
            .any(|limit| limit.contains("Constructed fetch URL is unresolved")));
    }

    #[test]
    fn inventories_manifest_entry_points() {
        let text = r#"{
          "background": {"service_worker": "worker.js"},
          "content_scripts": [{"matches": ["<all_urls>"], "js": ["content.js"], "css": ["content.css"]}],
          "action": {"default_popup": "popup.html"},
          "declarative_net_request": {"rule_resources": [{"id": "main", "path": "rules.json", "enabled": true}]}
        }"#;
        let manifest: Value = serde_json::from_str(text).unwrap();
        let (entries, truncated) = manifest_entry_points(&manifest, text);
        assert!(!truncated);
        assert_eq!(entries.len(), 5);
        assert!(entries
            .iter()
            .any(|entry| entry.path == "worker.js" && entry.role == "background service worker"));
        assert!(entries
            .iter()
            .any(|entry| entry.path == "content.css" && entry.role == "content stylesheet"));
        assert!(entries.iter().any(
            |entry| entry.path == "rules.json" && entry.role == "declarative network rule file"
        ));
        assert!(entries
            .iter()
            .all(|entry| entry.evidence.file == "manifest.json" && entry.evidence.line > 1));
    }

    #[test]
    fn inventories_manifest_declarations_and_url_structure() {
        let text = r#"{
          "permissions": ["storage"],
          "optional_permissions": ["cookies"],
          "web_accessible_resources": [{"resources": ["public/icon.png"], "matches": ["https://viewer.example.test/*"]}],
          "externally_connectable": {"ids": ["abcdefghijklmnopabcdefghijklmnop"]},
          "content_security_policy": {"extension_pages": "script-src 'self'; object-src 'self'"},
          "content_scripts": [{"matches": ["https://example.test/*"], "run_at": "document_start", "all_frames": true}]
        }"#;
        let manifest: Value = serde_json::from_str(text).unwrap();
        let (details, truncated) = manifest_detail_findings(&manifest, text);
        assert!(!truncated);
        assert!(details
            .iter()
            .any(|item| item.category == "Required API permission" && item.value == "storage"));
        assert!(details
            .iter()
            .any(|item| item.category == "Optional API permission" && item.value == "cookies"));
        assert!(details
            .iter()
            .any(|item| item.category == "Web accessible resource"
                && item.value.contains("public/icon.png")
                && item.value.contains("viewer.example.test")));
        assert!(details
            .iter()
            .any(|item| item.category == "Content script 1 all_frames" && item.value == "true"));
        assert!(details
            .iter()
            .all(|item| item.evidence.file == "manifest.json" && item.evidence.line > 1));

        let mut report = StaticReport {
            schema_version: 6,
            analyzer_version: "test",
            security_rules_version: security_analysis::RULES_VERSION,
            main_world_scripts: Vec::new(),
            owasp_data_flow: Vec::new(),
            owasp_data_flow_truncated: false,
            source_evidence_pool: serde_json::Map::new(),
            analysis_started_at_ms: 0,
            analysis_completed_at_ms: 0,
            extension_id: String::new(),
            sha256: String::new(),
            signature_verified: false,
            webstore_proof_verified: false,
            name: String::new(),
            version: String::new(),
            manifest_author: None,
            manifest_homepage_url: None,
            icon: None,
            manifest_version: None,
            files: Vec::new(),
            file_count: 0,
            file_results_truncated: false,
            components: Vec::new(),
            components_truncated: false,
            urls: Vec::new(),
            permissions: Vec::new(),
            manifest_details: details,
            manifest_details_truncated: false,
            site_scopes: Vec::new(),
            site_scopes_truncated: false,
            api_uses: Vec::new(),
            api_uses_truncated: false,
            security_findings: Vec::new(),
            security_findings_truncated: false,
            caller_probes: Vec::new(),
            caller_probes_truncated: false,
            entry_points: Vec::new(),
            entry_points_truncated: false,
            network_rules: Vec::new(),
            network_rules_truncated: false,
            libraries: Vec::new(),
            libraries_truncated: false,
            permissions_truncated: false,
            limitations: Vec::new(),
            limitations_truncated: false,
            url_results_truncated: false,
            verdict: "review_required",
        };
        let index = push_url(
            &mut report,
            &mut HashSet::new(),
            "https://api.example.test/v1/items?token=hidden&mode=fast&mode=slow",
            "fetch",
            Some("GET".into()),
            "literal",
            Evidence {
                file: "worker.js".into(),
                line: 3,
                column: 1,
            },
        )
        .unwrap();
        assert_eq!(report.urls[index].scheme, "https");
        assert_eq!(report.urls[index].path, "/v1/items");
        assert_eq!(report.urls[index].query_keys, vec!["token", "mode"]);
    }

    #[test]
    fn classifies_html_and_css_references_without_promoting_comments() {
        let mut report = StaticReport {
            schema_version: 6,
            analyzer_version: "test",
            security_rules_version: security_analysis::RULES_VERSION,
            main_world_scripts: Vec::new(),
            owasp_data_flow: Vec::new(),
            owasp_data_flow_truncated: false,
            source_evidence_pool: serde_json::Map::new(),
            analysis_started_at_ms: 0,
            analysis_completed_at_ms: 0,
            extension_id: String::new(),
            sha256: String::new(),
            signature_verified: false,
            webstore_proof_verified: false,
            name: String::new(),
            version: String::new(),
            manifest_author: None,
            manifest_homepage_url: None,
            icon: None,
            manifest_version: None,
            files: Vec::new(),
            file_count: 0,
            file_results_truncated: false,
            components: Vec::new(),
            components_truncated: false,
            urls: Vec::new(),
            permissions: Vec::new(),
            manifest_details: Vec::new(),
            manifest_details_truncated: false,
            site_scopes: Vec::new(),
            site_scopes_truncated: false,
            api_uses: Vec::new(),
            api_uses_truncated: false,
            security_findings: Vec::new(),
            security_findings_truncated: false,
            caller_probes: Vec::new(),
            caller_probes_truncated: false,
            entry_points: Vec::new(),
            entry_points_truncated: false,
            network_rules: Vec::new(),
            network_rules_truncated: false,
            libraries: Vec::new(),
            libraries_truncated: false,
            permissions_truncated: false,
            limitations: Vec::new(),
            limitations_truncated: false,
            url_results_truncated: false,
            verdict: "review_required",
        };
        let regex = Regex::new(r#"(?i)\b(?:https?|wss?|ftp)://[^\s'\"<>`\\)]+"#).unwrap();
        let mut seen = HashSet::new();
        let html = r#"<form action="https://submit.example.test/api" method="post"></form>
<script src="https://cdn.example.test/app.js"></script>
<link rel="stylesheet" href="https://style.example.test/x.css">
<script>fetch('https://inline.example.test/api', {method:'POST'});</script>
<script type="application/json">{"code":"fetch('https://json.example.test/')"}</script>
<style>@import url('https://inline-style.example.test/a.css');</style>
<script>fetch('https://second.example.test/api');</script>
<!-- <img src="https://comment.example.test/i.png"> -->"#;
        scan_text(&mut report, &mut seen, "popup.html", html, &regex);
        let css = r#"@import url("https://import.example.test/a.css");
.x { background: url('https://image.example.test/i.png'); }
.y { background: url(https://plain.example.test/i.png); }
/* url(https://comment.example.test/i.png) */"#;
        scan_text(&mut report, &mut seen, "style.css", css, &regex);
        assert!(report
            .urls
            .iter()
            .any(|url| url.interaction == "HTML form submission"
                && url.method.as_deref() == Some("POST")
                && url.domain.as_deref() == Some("submit.example.test")));
        assert!(report
            .urls
            .iter()
            .any(|url| url.interaction == "HTML script source"
                && url.domain.as_deref() == Some("cdn.example.test")));
        assert!(report
            .urls
            .iter()
            .any(|url| url.interaction == "HTML stylesheet"
                && url.domain.as_deref() == Some("style.example.test")));
        assert!(report.urls.iter().any(|url| url.interaction == "fetch"
            && url.domain.as_deref() == Some("inline.example.test")
            && url.method.as_deref() == Some("POST")
            && url.evidence.file == "popup.html"
            && url.evidence.line == 4));
        assert!(report.urls.iter().any(|url| url.interaction == "CSS import"
            && url.domain.as_deref() == Some("inline-style.example.test")
            && url.evidence.file == "popup.html"
            && url.evidence.line == 6));
        assert!(!report
            .urls
            .iter()
            .any(|url| url.interaction == "fetch"
                && url.domain.as_deref() == Some("json.example.test")));
        assert!(report
            .limitations
            .iter()
            .any(|limit| limit.contains("cross-block bindings are approximate")));
        assert!(report.urls.iter().any(|url| url.interaction == "CSS import"
            && url.domain.as_deref() == Some("import.example.test")));
        assert!(report
            .urls
            .iter()
            .any(|url| url.interaction == "CSS resource"
                && url.domain.as_deref() == Some("image.example.test")));
        assert!(report
            .urls
            .iter()
            .any(|url| url.interaction == "CSS resource"
                && url.domain.as_deref() == Some("plain.example.test")));
        assert!(!report
            .urls
            .iter()
            .any(|url| url.interaction != "literal reference"
                && url.domain.as_deref() == Some("comment.example.test")));
        for index in 0..MAX_URLS {
            let _ = push_url(
                &mut report,
                &mut seen,
                &format!("https://literal-{index}.example.test/"),
                "literal reference",
                None,
                "literal; use unresolved",
                Evidence {
                    file: "many.json".into(),
                    line: index + 1,
                    column: 1,
                },
            );
        }
        let _ = push_url(
            &mut report,
            &mut seen,
            "https://important.example.test/api",
            "fetch",
            Some("POST".into()),
            "direct call literal",
            Evidence {
                file: "worker.js".into(),
                line: 1,
                column: 1,
            },
        );
        assert_eq!(report.urls.len(), MAX_URLS);
        assert!(report.url_results_truncated);
        assert!(report.urls.iter().any(|url| url.interaction == "fetch"
            && url.domain.as_deref() == Some("important.example.test")));
    }
}
