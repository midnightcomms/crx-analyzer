//! Narrow, evidence-led review rules for extension JavaScript.
//! These identify constructs worth inspecting, not proven exploits or malicious intent.

use crate::static_analysis::Evidence;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::IpAddr;
use tree_sitter::Node;
use url::Url;

pub const RULES_VERSION: &str = "extension-security-rules-v3";

#[derive(Serialize)]
pub struct SecurityFinding {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub priority: &'static str,
    pub confidence: &'static str,
    pub why_review: &'static str,
    pub what_to_verify: &'static str,
    pub reference_url: &'static str,
    pub evidence: Evidence,
    pub validation: Value,
}

fn finding_at(rule_id: &'static str, path: &str, line: usize, column: usize) -> SecurityFinding {
    let (title, category, priority, confidence, why_review, what_to_verify, reference_url) =
        match rule_id {
            "external_message" => (
                "External message handler",
                "message trust boundary",
                "high",
                "API-shaped listener syntax; aliases and sender checks unresolved",
                "Allowed external senders may reach this handler. A privileged action could be exposed if sender checks are missing or incomplete.",
                "Inspect the callback and called helpers for sender.id, sender.url, or origin allowlists before privileged work.",
                "https://developer.chrome.com/docs/extensions/develop/concepts/messaging",
            ),
            "page_message_bridge" => (
                "Page message reaches extension messaging",
                "message trust boundary",
                "high",
                "same callback contains both calls; data flow unresolved",
                "A page can send window messages to a content script. Forwarding their content to extension messaging may cross a trust boundary.",
                "Check event.origin and event.source, validate message shape, and limit the receiving privileged handler.",
                "https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure",
            ),
            "html_sink" => (
                "Dynamic HTML insertion",
                "injection sink",
                "medium",
                "sink syntax; input trust unresolved",
                "A nonliteral value reaches an HTML parsing sink. Untrusted data could become active markup; this may also be a framework internal sink.",
                "Trace actual callers and input sources, then check for safe DOM construction or context-appropriate sanitization.",
                "https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure",
            ),
            "dynamic_code" => (
                "Dynamic code execution construct",
                "code execution",
                "medium",
                "call syntax; execution and CSP outcome unresolved",
                "This construct could compile JavaScript if reached. It may be a library feature probe or fallback; Manifest V3 CSP can block it in extension pages.",
                "Inspect the input source and execution world; verify whether browser policy blocks the call.",
                "https://developer.chrome.com/docs/extensions/develop/migrate/remote-hosted-code",
            ),
            "main_world" => (
                "Script requested in page MAIN world",
                "page execution context",
                "medium",
                "literal world option in executeScript call",
                "MAIN world code shares the host page's JavaScript environment, where page scripts can interact with it.",
                "Inspect injected code for page-controlled values, secrets, and message boundaries.",
                "https://developer.chrome.com/docs/extensions/reference/api/scripting",
            ),
            "manifest_main_world" => (
                "Manifest content script uses MAIN world",
                "page execution context",
                "medium",
                "manifest declaration; runtime use unresolved",
                "This content script is declared to run in the host page's JavaScript environment, where page scripts can interact with it.",
                "Inspect the listed content scripts for page-controlled values, secrets, and message boundaries.",
                "https://developer.chrome.com/docs/extensions/develop/concepts/content-scripts",
            ),
            "broad_required_hosts" => (
                "Broad required site access",
                "least privilege",
                "medium",
                "required host match pattern in manifest; runtime use unresolved",
                "A required all-site declaration requests broad potential access and can increase the impact of a compromise. Chrome site-access settings may restrict the actual grant.",
                "Map each feature to the sites it needs and check whether narrower or optional host access would work.",
                "https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure",
            ),
            "broad_content_scripts" => (
                "Content script declared across most sites",
                "page exposure",
                "medium",
                "broad manifest match pattern; exclusions and runtime effects need review",
                "If granted access and injected, a content script on many pages can read or change page DOM and receives page-controlled data.",
                "Check why each site needs the script, its exclusions, and the data it reads or sends to privileged code.",
                "https://developer.chrome.com/docs/extensions/develop/concepts/content-scripts",
            ),
            "broad_web_resources" => (
                "Resources exposed to most websites",
                "web-accessible resources",
                "medium",
                "broad manifest resource match; necessity and actual requests unresolved",
                "Matching websites can request declared extension resources. Stable resource URLs can also make an extension easier to fingerprint.",
                "Limit the listed resources and matching sites; check whether session-specific dynamic URLs are suitable.",
                "https://developer.chrome.com/docs/extensions/reference/manifest/web-accessible-resources",
            ),
            "broad_external_connectable" => (
                "Broad external message callers declared",
                "message trust boundary",
                "high",
                "broad manifest match; handler validation unresolved",
                "The declaration permits broad website origins or all extension IDs to address external handlers. Handler authorization remains unresolved.",
                "Restrict caller origins and verify sender URL, message shape, and authorization in every privileged handler.",
                "https://developer.chrome.com/docs/extensions/reference/manifest/externally-connectable",
            ),
            "relaxed_extension_csp" => (
                "Extension page CSP permits unsafe script sources",
                "code execution policy",
                "high",
                "manifest CSP declaration; browser acceptance and runtime effect unresolved",
                "Unsafe script directives weaken the intended boundary around extension pages or may be rejected by Chrome.",
                "Remove unsafe script directives and use packaged code and safe DOM APIs where possible.",
                "https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure",
            ),
            "insecure_update_url" => (
                "HTTP update URL declared",
                "update transport",
                "medium",
                "parsed manifest URL; use and response contents unresolved",
                "The declared update channel uses HTTP. This does not establish that Chrome used it or accepted a malicious update.",
                "Verify the original update URL locally; use HTTPS for the update channel.",
                "https://cheatsheetseries.owasp.org/cheatsheets/Browser_Extension_Vulnerabilities_Cheat_Sheet.html",
            ),
            "plaintext_request" => (
                "Literal unencrypted network request",
                "transport security",
                "medium",
                "direct request API with literal HTTP or WebSocket URL; execution unresolved",
                "An HTTP or unencrypted WebSocket request can expose or alter data in transit if this code runs.",
                "Check the call path and use HTTPS or WSS for the remote endpoint.",
                "https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure",
            ),
            "traffic_control" => (
                "Network traffic control call",
                "network control",
                "high",
                "API-shaped call; aliases and runtime outcome unresolved",
                "The code can request proxy changes, authentication handling, or dynamic network rules when the required permissions are granted.",
                "Review call arguments, affected hosts, rule actions, and user disclosure; compare with actual granted permissions.",
                "https://developer.chrome.com/docs/extensions/reference/api/webRequest",
            ),
            "debugger_attach" => (
                "Debugger attachment call",
                "browser control",
                "high",
                "API-shaped call; aliases and runtime outcome unresolved",
                "Attaching the debugger can give an extension broad control over a target tab's browser protocol session.",
                "Review attachment targets, protocol commands, user disclosure, and whether the debugger permission is granted.",
                "https://developer.chrome.com/docs/extensions/reference/api/debugger",
            ),
            "sensitive_network" | "sensitive_storage" | "sensitive_dom" | "sensitive_page_objects" => (
                match rule_id {
                    "sensitive_network" => "Sensitive source may feed a request",
                    "sensitive_storage" => "Sensitive source may feed browser storage",
                    "sensitive_dom" => "Sensitive source may become page-readable",
                    _ => "Sensitive source may reach page-controlled objects",
                },
                "sensitive data boundary", "medium", "lexical value dependency; real value and execution unresolved",
                "A supported source dependency reaches this operation. The real value, caller path and authorization require separate evidence.",
                "Run the source-bound canary test and retain any unsupported transformations or callers as open questions.",
                "https://cheatsheetseries.owasp.org/cheatsheets/Browser_Extension_Vulnerabilities_Cheat_Sheet.html",
            ),
            _ => unreachable!(),
        };
    SecurityFinding {
        rule_id,
        title,
        category,
        priority,
        confidence,
        why_review,
        what_to_verify,
        reference_url,
        evidence: Evidence {
            file: path.into(),
            line,
            column,
        },
        validation: serde_json::json!({"status":"unverified","method":"pattern detection","reason":"No security consequence has been established."}),
    }
}

pub(crate) fn finding(rule_id: &'static str, path: &str, node: Node<'_>) -> SecurityFinding {
    let point = node.start_position();
    finding_at(rule_id, path, point.row + 1, point.column + 1)
}

fn manifest_finding(rule: &'static str, source: &str, field: &str, value: &str) -> SecurityFinding {
    let field_token = format!("\"{field}\"");
    let start = source.find(&field_token).unwrap_or(0);
    let value_token = serde_json::to_string(value).unwrap_or_default();
    let offset = source[start..]
        .find(&value_token)
        .map(|relative| start + relative)
        .unwrap_or(start);
    let prefix = &source[..offset];
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let column = prefix.rsplit('\n').next().unwrap_or("").len() + 1;
    finding_at(rule, "manifest.json", line, column)
}

fn broad_pattern(value: &str) -> bool {
    matches!(
        value,
        "<all_urls>" | "*://*/*" | "https://*/*" | "http://*/*"
    )
}

fn broad_match(items: &Value) -> Option<&str> {
    items
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .find(|value| broad_pattern(value))
}

/// Only effective script directives count. CSP ignores later duplicates and
/// script-src overrides default-src. Styles and sandbox policies are separate.
fn permissive_script_policy(policy: &str) -> bool {
    let mut directives = std::collections::HashMap::new();
    for directive in policy.split(';') {
        let mut words = directive.split_ascii_whitespace();
        if let Some(name) = words.next() {
            directives
                .entry(name.to_ascii_lowercase())
                .or_insert_with(|| words.collect::<Vec<_>>());
        }
    }
    let base = directives
        .get("script-src")
        .or_else(|| directives.get("default-src"));
    let permissive = [
        base,
        directives.get("script-src-elem").or(base),
        directives.get("script-src-attr").or(base),
    ]
    .into_iter()
    .flatten()
    .flatten()
    .any(|token| {
        matches!(*token, "'unsafe-eval'" | "'unsafe-inline'" | "*")
            || ["http:", "https:", "data:", "blob:"]
                .iter()
                .any(|scheme| token.to_ascii_lowercase().starts_with(scheme))
    });
    permissive
}

pub fn scan_manifest(manifest: &Value, source: &str) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    let required_hosts = broad_match(&manifest["host_permissions"])
        .map(|pattern| ("host_permissions", pattern))
        .or_else(|| {
            (manifest["manifest_version"].as_u64() == Some(2))
                .then(|| {
                    broad_match(&manifest["permissions"]).map(|pattern| ("permissions", pattern))
                })
                .flatten()
        });
    if let Some((field, pattern)) = required_hosts {
        findings.push(manifest_finding(
            "broad_required_hosts",
            source,
            field,
            pattern,
        ));
    }
    if let Some(scripts) = manifest["content_scripts"].as_array() {
        if scripts
            .iter()
            .any(|script| script["world"].as_str() == Some("MAIN"))
        {
            findings.push(manifest_finding(
                "manifest_main_world",
                source,
                "world",
                "MAIN",
            ));
        }
        if let Some(pattern) = scripts
            .iter()
            .find_map(|script| broad_match(&script["matches"]))
        {
            findings.push(manifest_finding(
                "broad_content_scripts",
                source,
                "content_scripts",
                pattern,
            ));
        }
    }
    if let Some(resources) = manifest["web_accessible_resources"].as_array() {
        if manifest["manifest_version"].as_u64() == Some(2)
            && resources.iter().any(Value::is_string)
        {
            let resource = resources.iter().find_map(Value::as_str).unwrap_or("");
            findings.push(manifest_finding(
                "broad_web_resources",
                source,
                "web_accessible_resources",
                resource,
            ));
        } else if let Some(pattern) = resources
            .iter()
            .find_map(|resource| broad_match(&resource["matches"]))
        {
            findings.push(manifest_finding(
                "broad_web_resources",
                source,
                "web_accessible_resources",
                pattern,
            ));
        }
    }
    if let Some(pattern) =
        broad_match(&manifest["externally_connectable"]["matches"]).or_else(|| {
            manifest["externally_connectable"]["ids"]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .find(|id| *id == "*")
        })
    {
        findings.push(manifest_finding(
            "broad_external_connectable",
            source,
            "externally_connectable",
            pattern,
        ));
    }
    let policy = manifest["content_security_policy"]["extension_pages"]
        .as_str()
        .map(|value| ("extension_pages", value))
        .or_else(|| {
            manifest["content_security_policy"]
                .as_str()
                .map(|value| ("content_security_policy", value))
        });
    if let Some((field, policy)) = policy {
        if permissive_script_policy(policy) {
            findings.push(manifest_finding(
                "relaxed_extension_csp",
                source,
                field,
                policy,
            ));
        }
    }
    if let Some(update) = manifest["update_url"]
        .as_str()
        .filter(|value| Url::parse(value).is_ok_and(|url| url.scheme() == "http" && url.has_host()))
    {
        findings.push(manifest_finding(
            "insecure_update_url",
            source,
            "update_url",
            update,
        ));
    }
    for item in &mut findings {
        item.validation = serde_json::json!({"status":"awaiting_runtime","method":"manifest structure inspection",
            "analyzed_text_sha256":format!("{:x}",Sha256::digest(source.as_bytes())),
            "recipe":{"kind":item.rule_id,"scope":"Verify declared configuration against Chrome in the isolated profile."},
            "reason":"Chrome validation is required for the effective configuration."});
    }
    findings
}

fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

fn literal<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "string" {
        return None;
    }
    text(node, source).get(1..text(node, source).len().saturating_sub(1))
}

fn static_url_literal<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    if node.kind() == "string" {
        return literal(node, source);
    }
    if node.kind() == "template_string" && !text(node, source).contains("${") {
        return text(node, source).get(1..text(node, source).len().saturating_sub(1));
    }
    None
}

fn plaintext_remote_url(value: &str) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "ws") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    !host.eq_ignore_ascii_case("localhost")
        && !host.to_ascii_lowercase().ends_with(".localhost")
        && !host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn is_html_sink(left: &str) -> bool {
    [
        ".innerHTML",
        ".outerHTML",
        "['innerHTML']",
        "[\"innerHTML\"]",
        "['outerHTML']",
        "[\"outerHTML\"]",
    ]
    .iter()
    .any(|suffix| left.ends_with(suffix))
}

fn is_static_html(node: Node<'_>, source: &str) -> bool {
    node.kind() == "string"
        || (node.kind() == "template_string" && !text(node, source).contains("${"))
}

fn simple_api_path(callee: &str) -> bool {
    callee.len() <= 160
        && callee
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'.'))
}

fn has_main_world_option(node: Node<'_>, source: &str) -> bool {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == "pair" {
            let key = current
                .child_by_field_name("key")
                .map(|key| text(key, source).trim_matches(['\'', '"']));
            let value = current
                .child_by_field_name("value")
                .and_then(|value| literal(value, source));
            if key == Some("world") && value == Some("MAIN") {
                return true;
            }
        }
        for i in 0..current.named_child_count() {
            if let Some(child) = current.named_child(i) {
                stack.push(child);
            }
        }
    }
    false
}

pub fn scan_javascript(
    path: &str,
    source: &str,
    root: Node<'_>,
    is_content_script: bool,
) -> Vec<SecurityFinding> {
    scan_javascript_with_callers(path, source, root, is_content_script).0
}
pub fn scan_javascript_with_callers(
    path: &str,
    source: &str,
    root: Node<'_>,
    is_content_script: bool,
) -> (Vec<SecurityFinding>, Vec<Value>) {
    let (findings, probes, _) =
        scan_javascript_with_owasp(path, source, root, is_content_script, false);
    (findings, probes)
}
pub fn scan_javascript_with_owasp(
    path: &str,
    source: &str,
    root: Node<'_>,
    is_content_script: bool,
    main_world: bool,
) -> (Vec<SecurityFinding>, Vec<Value>, Value) {
    let source_map = crate::input_trace::SourceMap::new(source);
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![(root, 0usize)];
    let mut caller_nodes = Vec::new();
    while let Some((node, depth)) = stack.pop() {
        if depth > 256 {
            continue;
        }
        let mut rule = None;
        if node.kind() == "assignment_expression" {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                if is_html_sink(text(left, source)) && !is_static_html(right, source) {
                    rule = Some("html_sink");
                }
            }
        } else if matches!(node.kind(), "call_expression" | "new_expression") {
            let callee = node
                .child_by_field_name("function")
                .or_else(|| node.child_by_field_name("constructor"))
                .map(|function| text(function, source))
                .unwrap_or("");
            let args = node.child_by_field_name("arguments");
            let first = args.and_then(|args| args.named_child(0));
            rule = if matches!(
                callee,
                "fetch"
                    | "window.fetch"
                    | "globalThis.fetch"
                    | "self.fetch"
                    | "WebSocket"
                    | "EventSource"
                    | "navigator.sendBeacon"
            ) && first
                .and_then(|first| static_url_literal(first, source))
                .is_some_and(plaintext_remote_url)
            {
                Some("plaintext_request")
            } else if simple_api_path(callee)
                && (callee.ends_with(".runtime.onMessageExternal.addListener")
                    || callee.ends_with(".runtime.onConnectExternal.addListener"))
            {
                Some("external_message")
            } else if is_content_script
                && matches!(
                    callee,
                    "window.addEventListener" | "globalThis.addEventListener" | "addEventListener"
                )
                && first.and_then(|first| literal(first, source)) == Some("message")
                && args
                    .and_then(|args| args.named_child(1))
                    .is_some_and(|handler| {
                        let body = text(handler, source);
                        body.contains(".runtime.sendMessage") || body.contains(".runtime.connect")
                    })
            {
                Some("page_message_bridge")
            } else if callee == "eval"
                || matches!(callee, "Function" | "new Function")
                || (matches!(
                    callee,
                    "setTimeout" | "setInterval" | "window.setTimeout" | "window.setInterval"
                ) && first.and_then(|first| literal(first, source)).is_some())
            {
                Some("dynamic_code")
            } else if simple_api_path(callee)
                && callee.ends_with(".scripting.executeScript")
                && args.is_some_and(|args| has_main_world_option(args, source))
            {
                Some("main_world")
            } else if simple_api_path(callee)
                && (callee.ends_with(".proxy.settings.set")
                    || callee.ends_with(".webRequest.onAuthRequired.addListener")
                    || callee.ends_with(".declarativeNetRequest.updateDynamicRules")
                    || callee.ends_with(".declarativeNetRequest.updateSessionRules"))
            {
                Some("traffic_control")
            } else if simple_api_path(callee) && callee.ends_with(".debugger.attach") {
                Some("debugger_attach")
            } else if (matches!(callee, "document.write" | "document.writeln")
                && first.is_some_and(|first| !is_static_html(first, source)))
                || (simple_api_path(callee)
                    && callee.ends_with(".insertAdjacentHTML")
                    && args
                        .and_then(|args| args.named_child(1))
                        .is_some_and(|value| !is_static_html(value, source)))
            {
                Some("html_sink")
            } else {
                None
            };
        }
        if let Some(rule_id) = rule {
            if rule_id == "dynamic_code" || seen.insert(rule_id) {
                let mut item = finding(rule_id, path, node);
                item.validation =
                    validate_code_candidate(rule_id, node, source, root.has_error(), &source_map);
                if !item.validation["source_context"].is_null() {
                    caller_nodes.push((findings.len(), node));
                }
                findings.push(item);
            }
        }
        for i in (0..node.named_child_count()).rev() {
            if let Some(child) = node.named_child(i) {
                stack.push((child, depth + 1));
            }
        }
    }
    let mut probes = vec![];
    let callers = crate::caller_trust::Index::new(root, source);
    if !caller_nodes.is_empty() || source.contains("addEventListener") && source.contains("message")
    {
        for (index, node) in caller_nodes {
            findings[index].validation["caller_trust"] = callers.analyze(node, &source_map);
            findings[index].validation["caller_trust"]["analyzed_text_sha256"] =
                findings[index].validation["analyzed_text_sha256"].clone();
            if findings[index].rule_id=="html_sink" && crate::input_language::valid(
                &findings[index].validation["caller_trust"]["html_input_language"],
                &findings[index].validation["source_context"]["input_expression"]) {
                findings[index].validation["status"]=serde_json::json!("resolved_input");
                findings[index].validation["disposition"]=serde_json::json!("bounded_html_construction");
                findings[index].validation["reason"]=serde_json::json!("All value branches contain only packaged text and numeric formatting. Caller identity and fixed-markup behavior are not established by this source check.");
            }
            let control =
                &mut findings[index].validation["caller_trust"]["routes"]["input_control"];
            control["execution_context"] = if is_content_script {
                "declared_content_script"
            } else {
                "not_established_from_this_file"
            }
            .into();
            if let Some(sources) = control["sources"].as_array_mut() {
                for source in sources {
                    if source["kind"] == "document_or_window_dependency" {
                        source["controller"] = if is_content_script {
                            "page DOM shared with page scripts"
                        } else {
                            "document/window context not established"
                        }
                        .into();
                    }
                }
            }
        }
        probes = callers.message_probes(&source_map);
        probes.extend(callers.query_probes(&source_map));
        for probe in &mut probes {
            probe["file"] = path.into();
            probe["source_sha256"] = format!("{:x}", Sha256::digest(source.as_bytes())).into();
        }
    }
    let (flows, coverage) = callers.owasp_data_flows(path, is_content_script, main_world);
    findings.extend(flows);
    (findings, probes, coverage)
}

// This pass inspects the actual argument AST. It never runs archive code. A
// constant input resolves only the input question; it does not prove reachability,
// builtin identity, execution, or a security defect.
fn validate_code_candidate(
    rule: &str,
    node: Node<'_>,
    source: &str,
    parse_error: bool,
    map: &crate::input_trace::SourceMap,
) -> Value {
    let snippet = text(node, source);
    let mut result = serde_json::json!({"status":"unverified","method":"argument AST inspection",
        "analyzed_text_sha256":format!("{:x}",Sha256::digest(source.as_bytes())),
        "expression":snippet.chars().take(500).collect::<String>(),
        "reason":"The detected construct has not established an insecure implementation.",
        "recipe":crate::code_validation::recipe(rule,node,source)});
    let literal_arguments = node.child_by_field_name("arguments").is_some_and(|args| {
        (0..args.named_child_count()).all(|i| {
            args.named_child(i)
                .and_then(|n| static_url_literal(n, source))
                .is_some_and(|s| !s.contains('\\'))
        })
    });
    if rule == "html_sink" || rule == "dynamic_code" && !literal_arguments {
        result["source_context"] = crate::input_trace::inspect_with_map(node, source, map);
    }
    if rule != "dynamic_code" || parse_error {
        return result;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return result;
    };
    let callee = node
        .child_by_field_name("function")
        .or_else(|| node.child_by_field_name("constructor"))
        .map(|n| text(n, source))
        .unwrap_or("");
    let mut constants = Vec::new();
    for index in 0..arguments.named_child_count() {
        let arg = arguments.named_child(index).unwrap();
        let Some(value) = static_url_literal(arg, source) else {
            return result;
        };
        // Escapes need a complete JS string decoder. Do not reinterpret them.
        if value.contains('\\') {
            return result;
        }
        constants.push(value);
    }
    if constants.is_empty()
        || constants.len() > 16
        || constants.iter().any(|value| value.len() > 10000)
        || !matches!(callee, "Function" | "eval")
    {
        return result;
    }
    let body = constants.last().unwrap();
    let wrapped = format!("function inspected(){{{body}}}");
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .is_err()
    {
        return result;
    }
    let Some(tree) = parser.parse(&wrapped, None) else {
        return result;
    };
    if tree.root_node().has_error() {
        return result;
    }
    let body_node = tree
        .root_node()
        .named_child(0)
        .and_then(|n| n.child_by_field_name("body"));
    let return_this = callee == "Function"
        && constants.len() == 1
        && body_node.is_some_and(|body| {
            body.named_child_count() == 1
                && body.named_child(0).is_some_and(|statement| {
                    statement.kind() == "return_statement"
                        && statement.named_child_count() == 1
                        && statement
                            .named_child(0)
                            .is_some_and(|value| value.kind() == "this")
                })
        });
    result["status"] = "resolved_input".into();
    result["constant_arguments"] = serde_json::json!(constants
        .iter()
        .map(|s| s.chars().take(300).collect::<String>())
        .collect::<Vec<_>>());
    result["disposition"] = if return_this {
        "constant_return_this"
    } else {
        "constant_input"
    }
    .into();
    result["reason"] = if return_this {
        "All constructor arguments are literal strings. The parsed body contains only `return this`. No untrusted input is established at this call."
    } else {
        "All arguments are literal strings. A security defect has not been established at this call."
    }.into();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_sitter::Parser;

    fn rules(source: &str, content_script: bool) -> Vec<&'static str> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        scan_javascript("test.js", source, tree.root_node(), content_script)
            .into_iter()
            .map(|finding| finding.rule_id)
            .collect()
    }

    #[test]
    fn flags_concrete_security_review_sites() {
        let found = rules(
            r#"
            chrome.runtime.onMessageExternal.addListener((message, sender) => handle(message));
            element.innerHTML = message.html;
            eval(message.code);
            chrome.scripting.executeScript({target: {tabId: 1}, world: 'MAIN', files: ['a.js']});
            chrome.proxy.settings.set({value: config});
            chrome.debugger.attach({tabId: 1}, '1.3');
        "#,
            false,
        );
        for expected in [
            "external_message",
            "html_sink",
            "dynamic_code",
            "main_world",
            "traffic_control",
            "debugger_attach",
        ] {
            assert!(found.contains(&expected), "missing {expected}: {found:?}");
        }
    }

    #[test]
    fn page_bridge_needs_content_script_and_forwarding_callback() {
        let source =
            "window.addEventListener('message', event => chrome.runtime.sendMessage(event.data));";
        assert!(rules(source, true).contains(&"page_message_bridge"));
        assert!(!rules(source, false).contains(&"page_message_bridge"));
        assert!(!rules(
            "window.addEventListener('message', event => console.log(event.data));",
            true
        )
        .contains(&"page_message_bridge"));
    }

    #[test]
    fn does_not_flag_literal_html_or_function_timer() {
        let found = rules(
            "node.innerHTML = '<b>ok</b>'; setTimeout(() => work(), 1);",
            false,
        );
        assert!(found.is_empty(), "unexpected findings: {found:?}");
    }

    #[test]
    fn flags_api_shaped_calls_through_bundle_aliases() {
        let found = rules("T.default.runtime.onMessageExternal.addListener(handler); T.default.webRequest.onAuthRequired.addListener(handler);", false);
        assert!(found.contains(&"external_message"));
        assert!(found.contains(&"traffic_control"));
    }

    #[test]
    fn flags_only_declared_main_world_content_script() {
        let source = "{\n  \"content_scripts\": [{\"world\": \"MAIN\", \"js\": [\"page.js\"]}]\n}";
        let manifest: Value = serde_json::from_str(source).unwrap();
        let finding = scan_manifest(&manifest, source).remove(0);
        assert_eq!(finding.evidence.line, 2);
        assert_eq!(finding.rule_id, "manifest_main_world");
        assert!(scan_manifest(
            &serde_json::json!({"content_scripts": [{"world": "ISOLATED"}]}),
            source
        )
        .is_empty());
    }

    #[test]
    fn reviews_broad_manifest_exposure_but_not_narrow_or_optional_scope() {
        let broad = r#"{
          "host_permissions": ["<all_urls>"],
          "content_scripts": [{"matches": ["https://*/*"], "js": ["content.js"]}],
          "web_accessible_resources": [{"resources": ["icon.png"], "matches": ["*://*/*"]}],
          "externally_connectable": {"matches": ["https://*/*"]},
          "content_security_policy": {"extension_pages": "script-src 'self' 'unsafe-eval'"}
        }"#;
        let findings = scan_manifest(&serde_json::from_str(broad).unwrap(), broad);
        let rules: HashSet<_> = findings.iter().map(|finding| finding.rule_id).collect();
        for rule in [
            "broad_required_hosts",
            "broad_content_scripts",
            "broad_web_resources",
            "broad_external_connectable",
            "relaxed_extension_csp",
        ] {
            assert!(rules.contains(rule), "missing {rule}");
        }
        assert!(findings.iter().all(|finding| finding.evidence.line > 1));

        let narrow = serde_json::json!({
            "optional_host_permissions": ["<all_urls>"],
            "content_scripts": [{"matches": ["https://example.test/*"]}],
            "web_accessible_resources": [{"resources": ["icon.png"], "matches": ["https://example.test/*"]}],
            "externally_connectable": {"matches": ["https://order.example.test/*"]},
            "content_security_policy": {"extension_pages": "script-src 'self'; object-src 'self'"}
        });
        assert!(scan_manifest(&narrow, &narrow.to_string()).is_empty());
    }

    #[test]
    fn reviews_legacy_manifest_scope_and_locates_policy() {
        let source = r#"{
          "manifest_version": 2,
          "permissions": ["tabs", "<all_urls>"],
          "web_accessible_resources": ["images/*"],
          "content_security_policy": "script-src 'self' 'unsafe-eval'"
        }"#;
        let manifest: Value = serde_json::from_str(source).unwrap();
        let findings = scan_manifest(&manifest, source);
        for (rule, line) in [
            ("broad_required_hosts", 3),
            ("broad_web_resources", 4),
            ("relaxed_extension_csp", 5),
        ] {
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.rule_id == rule && finding.evidence.line == line),
                "missing or misplaced {rule}"
            );
        }
    }

    #[test]
    fn guidance_checks_parse_update_urls_and_external_ids_without_inferring_misuse() {
        let manifest = serde_json::json!({"manifest_version":3,"externally_connectable":{"ids":["*"]},"update_url":"HTTP://updates.example.test/feed.xml"});
        let findings = scan_manifest(&manifest, &manifest.to_string());
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "broad_external_connectable"));
        assert!(findings.iter().any(|f| f.rule_id == "insecure_update_url"));
        assert!(findings
            .iter()
            .all(|f| f.validation["status"] == "awaiting_runtime"));
        for update in [
            "https://updates.example.test/feed.xml",
            "not a URL",
            "file:///http/feed",
            "javascript:alert(1)",
        ] {
            let safe = serde_json::json!({"update_url":update,"externally_connectable":{"ids":["abcdefghijklmnopabcdefghijklmnop"]}});
            assert!(scan_manifest(&safe, &safe.to_string()).is_empty());
        }
    }

    #[test]
    fn csp_checks_effective_script_directives_instead_of_substrings() {
        for policy in [
            "script-src 'self'; style-src 'unsafe-inline' https://style.example.test",
            "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
            "default-src https://cdn.example.test; script-src 'self'",
            "script-src 'self'; script-src 'unsafe-eval'",
            "script-src 'nonce-unsafe-eval' 'sha256-unsafe-inline'",
        ] {
            assert!(!permissive_script_policy(policy), "{policy}");
        }
        for policy in [
            "script-src 'self' 'unsafe-eval'",
            "default-src https://cdn.example.test",
            "script-src 'self'; script-src-elem https://cdn.example.test",
            "SCRIPT-SRC 'self' data:",
            "script-src *",
            "script-src 'unsafe-eval'; script-src 'self'",
        ] {
            assert!(permissive_script_policy(policy), "{policy}");
        }
        for manifest in [
            serde_json::json!({"manifest_version":3}),
            serde_json::json!({"manifest_version":3,"content_security_policy":{"sandbox":"script-src 'unsafe-eval' 'unsafe-inline'"}}),
        ] {
            assert!(scan_manifest(&manifest, &manifest.to_string()).is_empty());
        }
    }

    #[test]
    fn finds_literal_plaintext_requests_without_flagging_secure_or_loopback_urls() {
        assert!(
            rules("fetch('http://api.example.test/data')", false).contains(&"plaintext_request")
        );
        assert!(
            rules("new WebSocket('ws://stream.example.test/events')", false)
                .contains(&"plaintext_request")
        );
        for source in [
            "fetch('https://api.example.test/data')",
            "new WebSocket('wss://stream.example.test/events')",
            "fetch('http://127.0.0.1:8000/test')",
            "fetch('http://localhost:8000/test')",
            "fetch(targetUrl)",
        ] {
            assert!(
                !rules(source, false).contains(&"plaintext_request"),
                "{source}"
            );
        }
    }

    #[test]
    fn inspects_each_code_generation_input_without_promoting_a_defect() {
        let source = "Function('return this')(); Function(message.code)(); eval('1+1');";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let findings = scan_javascript("test.js", source, tree.root_node(), false);
        let calls = findings
            .iter()
            .filter(|f| f.rule_id == "dynamic_code")
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].validation["disposition"], "constant_return_this");
        assert_eq!(calls[1].validation["status"], "unverified");
        assert!(calls.iter().all(|f| f.validation["status"] != "confirmed"));
        assert_eq!(
            calls[0].validation["analyzed_text_sha256"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
    }
}
