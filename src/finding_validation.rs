//! Findings require a tested security consequence. Detection and validation are
//! separate: a manifest declaration or API-shaped expression is an observation.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub const MODEL: &str = "finding-validation-v2";
/// Intern repeated namespace audits without dropping any audit fields. Callers
/// keep a content-addressed reference; older inline reports remain supported.
pub fn compact_reference_audits(result: &mut Value) {
    let mut pool = result["analysis"]["reference_audits"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let Some(observations) = result["analysis"]["code_observations"].as_array_mut() else {
        return;
    };
    for observation in observations {
        let Some(inputs) = observation
            .get_mut("validation")
            .and_then(|v| v.get_mut("caller_trust"))
            .and_then(|v| v.get_mut("routes"))
            .and_then(|v| v.get_mut("input_control"))
            .and_then(|v| v.get_mut("api_inputs"))
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for api in inputs {
            let audit = &api["reference_audit"];
            if audit["model_version"] != "export-reference-audit-v1" {
                continue;
            }
            let Ok(encoded) = serde_json::to_vec(audit) else {
                continue;
            };
            let id = format!("{:x}", Sha256::digest(&encoded));
            if pool.get(&id).is_some_and(|old| old != audit) {
                continue;
            }
            let reference =
                json!({"model_version":"export-reference-audit-reference-v1","sha256":id});
            if !api["reference_audit_ref"].is_null() && api["reference_audit_ref"] != reference {
                continue;
            }
            pool.insert(id, audit.clone());
            api["reference_audit_ref"] = reference;
            api.as_object_mut().unwrap().remove("reference_audit");
        }
    }
    if !pool.is_empty() {
        result["analysis"]["reference_audits"] = Value::Object(pool);
    }
}
pub fn compact_caller_summaries(result: &mut Value) {
    let Some(observations) = result["analysis"]["code_observations"].as_array_mut() else {
        return;
    };
    for observation in observations {
        let Some(validation) = observation.get_mut("validation") else {
            continue;
        };
        let source = &validation["caller_trust"];
        if source["model_version"] != "caller-trust-v1"
            || !source["analyzed_text_sha256"].is_string()
        {
            continue;
        }
        let mut summary = source.clone();
        for key in ["routes", "lexical_blockers", "input_trace"] {
            summary.as_object_mut().unwrap().remove(key);
        }
        let reference = json!({"model_version":"caller-source-reference-v1","source_sha256":source["analyzed_text_sha256"]});
        let Some(caller) = validation
            .get_mut("caller_validation")
            .filter(|c| c.is_object())
        else {
            continue;
        };
        if caller["source_analysis"] == summary
            && (caller["source_analysis_ref"].is_null()
                || caller["source_analysis_ref"] == reference)
        {
            caller["source_analysis_ref"] = reference;
            caller.as_object_mut().unwrap().remove("source_analysis");
        }
    }
}
pub fn compact_original_sites(result: &mut Value) {
    let sites = items(
        &result["chrome_probe"]["security_validation"]["original_sites"],
        "checks",
    )
    .to_vec();
    if sites.is_empty() {
        return;
    }
    let Some(observations) = result["analysis"]["code_observations"].as_array_mut() else {
        return;
    };
    for observation in observations {
        let Some(runtime) = observation
            .get_mut("validation")
            .and_then(|v| v.get_mut("runtime_test"))
        else {
            continue;
        };
        let site = &runtime["original_site"];
        if site["model_version"] != "original-callsite-v1"
            || site["check_key"] != runtime["check_key"]
            || site["source_sha256"] != runtime["source_sha256"]
        {
            continue;
        }
        let matching = sites
            .iter()
            .filter(|canonical| {
                canonical["check_key"] == site["check_key"]
                    && canonical["source_sha256"] == site["source_sha256"]
            })
            .collect::<Vec<_>>();
        if matching.len() == 1 && matching[0] == site {
            let reference = json!({"model_version":"original-site-reference-v1","check_key":site["check_key"],"source_sha256":site["source_sha256"]});
            if runtime["original_site_ref"].is_null() || runtime["original_site_ref"] == reference {
                runtime["original_site_ref"] = reference;
                runtime.as_object_mut().unwrap().remove("original_site");
            }
        }
    }
}
fn route_model(v: &Value) -> bool {
    matches!(
        v["model_version"].as_str(),
        Some("caller-routes-v1" | "caller-routes-v2")
    )
}
fn resource_query_probe(probe: &Value, result: &Value, marker: &str) -> bool {
    if probe["kind"] != "page_resource_iframe" {
        return false;
    }
    let Some(id) = result["analysis"]["extension_id"].as_str() else {
        return false;
    };
    let Some(address) = probe["target_url"]
        .as_str()
        .and_then(|s| url::Url::parse(s).ok())
    else {
        return false;
    };
    let Some(path) = probe["path"].as_str() else {
        return false;
    };
    if address.scheme() != "chrome-extension"
        || address.host_str() != Some(id)
        || address.path() != format!("/{path}")
        || !address.username().is_empty()
        || address.password().is_some()
    {
        return false;
    }
    items(probe, "query_inputs").iter().any(|q| {
        let Some(parameter) = q["parameter"].as_str() else {
            return false;
        };
        matches!(
            q["control"].as_str(),
            Some("candidate_json_object" | "source_json_object" | "source_text")
        ) && address
            .query_pairs()
            .any(|(key, value)| key == parameter && value.len() <= 2048 && value.contains(marker))
            && items(&result["analysis"], "caller_probes").iter().any(|p| {
                p["model_version"] == "page-query-input-v1"
                    && p["parameter"] == parameter
                    && p["file"] == q["source_file"]
                    && p["source_sha256"] == q["source_sha256"]
                    && match q["control"].as_str() {
                        Some("source_json_object") => p["input_kind"] == "json",
                        Some("source_text") => p["input_kind"] == "text",
                        _ => true,
                    }
            })
    })
}
fn entry_proofs(routes: &Value, site: &Value, source_hash: &Value) -> Vec<Value> {
    if site["verified_scripts"].as_u64().unwrap_or(0) == 0
        || site["entry_breakpoint_installs"].as_u64().unwrap_or(0) == 0
    {
        return vec![];
    }
    items(site, "entry_observations").iter().enumerate().filter_map(|(index, record)| {
        if record["model_version"] != "caller-entry-observation-v1"
            || record["source_sha256"] != *source_hash
            || !matches!(record["phase"].as_str(),Some("baseline" | "ordinary_caller_probe")) {return None;}
        let matching = items(routes, "caller_entry_recipes").iter().filter(|recipe| {
            recipe["model_version"] == "caller-entry-monitor-v1"
                && ["role","call_depth","source_site","function_header","function_range","call_site","setup_site"].iter().all(|key|recipe[*key]==record[*key])
        }).collect::<Vec<_>>();
        if matching.len()!=1 {return None;}
        for (location,range) in [("location","source_site"),("function_location","function_header")] {
            if !record[location]["lineNumber"].as_u64().zip(record[location]["columnNumber"].as_u64())
                .is_some_and(|(l,c)|within(l,c,&matching[0][range])) {return None;}
        }
        Some(json!({"model_version":"caller-entry-reference-v1","index":index,"check_key":site["check_key"],"source_sha256":source_hash}))
    }).collect()
}
fn guard_value_truthy(record: &Value) -> Option<bool> {
    if record["owner_is_proxy"] != false || record["accessors_invoked"] != false {
        return None;
    }
    let depth = record["lookup_depth"].as_u64().filter(|depth| *depth < 4)?;
    match record["lookup_kind"].as_str()? {
        "absent"
            if record["prototype_chain_complete"] == true
                && record["own_data_property"] == false
                && record["value_type"] == "undefined"
                && (record["lookup_method"] == "explicit_null_prototype"
                    || record["lookup_method"] == "native_inherited_descriptors"
                        && record["inherited_descriptors_checked"] == true) =>
        {
            return Some(false)
        }
        "own_data" if depth == 0 && record["own_data_property"] == true => {}
        "prototype_data" if depth > 0 && record["own_data_property"] == false => {}
        _ => return None,
    }
    value_truthy(record)
}
fn value_truthy(record: &Value) -> Option<bool> {
    match record["value_type"].as_str()? {
        "undefined" => Some(false),
        "function" | "symbol" => Some(true),
        "object" => Some(record["value_subtype"] != "null"),
        "boolean" => record["primitive_value"].as_bool(),
        "string" => record["string_length"].as_u64().map(|length| length > 0),
        "number" => record["number_value"]
            .as_f64()
            .map(|number| number != 0.0)
            .or_else(|| match record["number_token"].as_str()? {
                "NaN" | "-0" => Some(false),
                "Infinity" | "-Infinity" => Some(true),
                _ => None,
            }),
        _ => None,
    }
}
fn guard_measurement_valid(record: &Value) -> bool {
    if record["model_version"] == "caller-guard-observation-v1" {
        return record["own_data_property"] == true
            && record["owner_is_proxy"] == false
            && record["value_type"] == "function"
            && record["clause_satisfied"] == false;
    }
    if record["model_version"] != "caller-guard-observation-v2" {
        return false;
    }
    guard_value_truthy(record).is_some_and(|truthy| {
        record["truthy"] == truthy
            && record["clause_satisfied"] == !truthy
            && record["condition_satisfied"].is_boolean()
            && (!truthy || record["condition_satisfied"] == false)
    })
}
fn guard_function_source<'a>(record: &'a Value, result: &Value) -> Option<&'a Value> {
    let source=&record["value_function_source"];
    let file=source["file"].as_str()?;let hash=source["source_sha256"].as_str()?;
    if record["value_type"]!="function"||source["model_version"]!="native-function-location-v1"
        ||source["extension_id"]!=result["analysis"]["extension_id"]||file.is_empty()||file.contains('\\')
        ||file.split('/').any(|part|matches!(part,""|"."|".."))||hash.len()!=64||!hash.bytes().all(|b|b.is_ascii_hexdigit())
        ||!["line","column"].iter().all(|key|source["location"][*key].as_u64().is_some_and(|n|n<=10_485_760)) {return None;}
    let known=items(&result["analysis"],"code_observations").iter().any(|o|o["evidence"]["file"]==file&&o["validation"]["analyzed_text_sha256"]==hash)
        ||items(&result["analysis"],"caller_probes").iter().any(|p|p["file"]==file&&p["source_sha256"]==hash)
        ||items(&result["analysis"],"owasp_data_flow").iter().any(|f|f["model_version"]=="owasp-data-flow-v1"&&f["file"]==file&&f["source_sha256"]==hash);
    known.then_some(source)
}
fn selection_state_valid(state: &Value) -> bool {
    let mut native = state.clone();
    native["owner_is_proxy"] = json!(false);
    native["accessors_invoked"] = json!(false);
    native["own_data_property"] = json!(state["lookup_kind"] == "own_data");
    guard_value_truthy(&native).is_some_and(|truthy| state["truthy"] == truthy)
}
fn producer_proofs(routes: &Value, site: &Value, source_hash: &Value) -> Vec<Value> {
    let mut accepted = vec![];
    if site["verified_scripts"].as_u64().unwrap_or(0) == 0
        || site["producer_breakpoint_installs"].as_u64().unwrap_or(0) == 0
    {
        return accepted;
    }
    for (index, record) in items(site, "producer_observations").iter().enumerate() {
        if record["model_version"] != "producer-value-observation-v1"
            || record["source_sha256"] != *source_hash
            || record["side_effect_check"] != true
            || record["accessors_invoked"] != false
            || record["owner_is_proxy"] != false
            || !matches!(
                record["phase"].as_str(),
                Some("baseline" | "ordinary_caller_probe")
            )
            || record["value"]["value_subtype"] == "proxy"
            || !value_truthy(&record["value"]).is_some_and(|v| record["value"]["truthy"] == v)
        {
            continue;
        }
        let recipes = items(routes, "producer_value_recipes")
            .iter()
            .filter(|r| {
                r["model_version"] == "producer-value-monitor-v1"
                    && [
                        "result_expression",
                        "producer_expression",
                        "producer_site",
                        "source_site",
                        "function_header",
                        "property_path",
                    ]
                    .iter()
                    .all(|k| r[*k] == record[*k])
            })
            .collect::<Vec<_>>();
        if recipes.len() != 1 {
            continue;
        }
        let within_record = |location: &Value, range: &Value| {
            location["lineNumber"]
                .as_u64()
                .zip(location["columnNumber"].as_u64())
                .is_some_and(|(l, c)| within(l, c, range))
        };
        if !within_record(&record["location"], &recipes[0]["source_site"])
            || !within_record(&record["function_location"], &recipes[0]["function_header"])
        {
            continue;
        }
        let path = items(record, "property_path");
        let chain = items(record, "property_chain");
        if path.len() > 8 || chain.len() > path.len() {
            continue;
        }
        let mut receiver = &record["value"];
        let mut valid = true;
        for (step, key) in chain.iter().zip(path) {
            if !key.is_string()
                || key == "[*]"
                || key == "[computed]"
                || step["property"] != *key
                || !selection_state_valid(&step["state"])
                || !matches!(receiver["value_type"].as_str(), Some("object" | "function"))
                || matches!(receiver["value_subtype"].as_str(), Some("null" | "proxy"))
            {
                valid = false;
                break;
            }
            receiver = &step["state"];
        }
        let status = record["projection_status"].as_str();
        if !valid
            || !matches!(
                status,
                Some(
                    "complete"
                        | "not_requested"
                        | "projection_budget"
                        | "projection_key_unresolved"
                        | "primitive_before_projection"
                        | "proxy_refused"
                        | "accessor_refused"
                        | "proxy_or_unknown_prototype"
                        | "descriptor_inspection_refused"
                        | "unsupported_property_value"
                        | "prototype_depth_limit"
                        | "inherited_descriptor_query_refused"
                        | "untraced_inherited_property"
                        | "prototype_changed_during_inspection"
                )
            )
            || status == Some("complete") && chain.len() != path.len()
            || status == Some("not_requested") && (!path.is_empty() || !chain.is_empty())
        {
            continue;
        }
        accepted.push(json!({"model_version":"producer-value-reference-v1","index":index,"check_key":site["check_key"],"source_sha256":source_hash}));
    }
    accepted
}
fn selection_proofs(
    routes: &Value,
    site: &Value,
    source_hash: &Value,
    function: &Value,
) -> Vec<Value> {
    let mut accepted = vec![];
    if site["verified_scripts"].as_u64().unwrap_or(0) == 0
        || site["selection_breakpoint_installs"].as_u64().unwrap_or(0) == 0
    {
        return accepted;
    }
    for (index, record) in items(site, "selection_observations").iter().enumerate() {
        if record["model_version"] != "computed-selection-observation-v1"
            || record["source_sha256"] != *source_hash
            || record["side_effect_check"] != true
            || record["owner_is_proxy"] != false
            || record["accessors_invoked"] != false
            || !matches!(
                record["phase"].as_str(),
                Some("baseline" | "ordinary_caller_probe")
            )
            || !selection_state_valid(&record["selected"])
        {
            continue;
        }
        let recipes = items(routes, "computed_selection_recipes")
            .iter()
            .filter(|r| {
                r["model_version"] == "computed-selection-monitor-v1"
                    && [
                        "owner_expression",
                        "key_expression",
                        "source_site",
                        "property_path",
                    ]
                    .iter()
                    .all(|key| r[*key] == record[*key])
            })
            .collect::<Vec<_>>();
        if recipes.len() != 1
            || !record["location"]["lineNumber"]
                .as_u64()
                .zip(record["location"]["columnNumber"].as_u64())
                .is_some_and(|(l, c)| within(l, c, &recipes[0]["source_site"]))
        {
            continue;
        }
        let key_valid = match record["key_type"].as_str() {
            Some("string") => record["key_value"]
                .as_str()
                .is_some_and(|s| s.encode_utf16().count() <= 80 && record["property"] == s),
            Some("number") => record["key_value"]
                .as_f64()
                .filter(|n| n.is_finite() && n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0)
                .is_some_and(|n| record["property"] == format!("{n:.0}")),
            _ => false,
        };
        if !key_valid {
            continue;
        }
        let path = items(record, "property_path");
        let chain = items(record, "property_chain");
        if chain.len() > 8
            || chain.len() > path.len()
            || !chain.iter().zip(path).all(|(step, key)| {
                step["property"] == *key && selection_state_valid(&step["state"])
            })
        {
            continue;
        }
        if record["projection_status"] == "complete" && chain.len() != path.len() {
            continue;
        }
        let mut receiver = &record["selected"];
        let mut receivers_valid = true;
        for step in chain {
            if !matches!(receiver["value_type"].as_str(), Some("object" | "function"))
                || matches!(receiver["value_subtype"].as_str(), Some("null" | "proxy"))
            {
                receivers_valid = false;
                break;
            }
            receiver = &step["state"];
        }
        if !receivers_valid
            || !matches!(
                record["projection_status"].as_str(),
                Some(
                    "not_requested"
                        | "complete"
                        | "projection_budget"
                        | "projection_key_unresolved"
                        | "primitive_before_projection"
                        | "proxy_refused"
                        | "accessor_refused"
                        | "proxy_or_unknown_prototype"
                        | "descriptor_inspection_refused"
                        | "unsupported_property_value"
                        | "prototype_depth_limit"
                        | "inherited_descriptor_query_refused"
                        | "untraced_inherited_property"
                        | "prototype_changed_during_inspection"
                )
            )
        {
            continue;
        }
        if record["projection_status"] == "not_requested" && (!path.is_empty() || !chain.is_empty())
        {
            continue;
        }
        let callback = &record["callback_target"];
        let callback_matches = record["selected"]["value_type"] == "function"
            && record["selected"]["value_subtype"] != "proxy"
            && callback["source_sha256"] == *source_hash
            && callback["matches_original_function"] == true
            && callback["function_location"]["lineNumber"]
                .as_u64()
                .zip(callback["function_location"]["columnNumber"].as_u64())
                .is_some_and(|(l, c)| within(l, c, function));
        accepted.push(json!({"model_version":"computed-selection-reference-v1","index":index,"check_key":site["check_key"],"source_sha256":source_hash,"projection_status":record["projection_status"],"callback_matches_original_function":callback_matches}));
    }
    accepted
}
fn property_owner_proofs(
    routes: &Value,
    site: &Value,
    hash: &Value,
    guards: &[Value],
) -> Vec<Value> {
    let mut accepted = vec![];
    if site["verified_scripts"].as_u64().unwrap_or(0) == 0
        || site["write_breakpoint_installs"].as_u64().unwrap_or(0) == 0
    {
        return accepted;
    }
    for (index, matched) in items(site, "owner_matches").iter().enumerate() {
        let (Some(write_index), Some(guard_index)) = (
            matched["write_index"].as_u64(),
            matched["guard_index"].as_u64(),
        ) else {
            continue;
        };
        let Some(write) = items(site, "write_observations").get(write_index as usize) else {
            continue;
        };
        let Some(guard) = items(site, "guard_observations").get(guard_index as usize) else {
            continue;
        };
        if matched["session_id"].as_str().is_none_or(str::is_empty)
            || matched["session_id"] != write["session_id"]
            || matched["session_id"] != guard["session_id"]
        {
            continue;
        }
        if matched["model_version"] != "property-owner-match-v1"
            || write["model_version"] != "property-write-observation-v1"
            || matched["source_sha256"] != *hash
            || write["source_sha256"] != *hash
            || matched["same_object"] != true
            || matched["comparison"] != "native_reference_equality"
            || matched["property"] != write["property"]
        {
            continue;
        }
        if ![matched, write].iter().all(|v| {
            v["owner_is_proxy"] == false
                && v["accessors_invoked"] == false
                && v["side_effect_check"] == true
                && matches!(
                    v["phase"].as_str(),
                    Some("baseline" | "ordinary_caller_probe")
                )
        }) {
            continue;
        }
        if !guards.iter().any(|g| g["index"] == guard_index) {
            continue;
        }
        let recipes = items(routes, "property_write_recipes")
            .iter()
            .filter(|r| {
                r["model_version"] == "property-write-monitor-v1"
                    && [
                        "owner_expression",
                        "property",
                        "value_expression",
                        "source_site",
                    ]
                    .iter()
                    .all(|key| r[*key] == write[*key])
            })
            .collect::<Vec<_>>();
        if recipes.len() != 1
            || !write["location"]["lineNumber"]
                .as_u64()
                .zip(write["location"]["columnNumber"].as_u64())
                .is_some_and(|(line, column)| within(line, column, &recipes[0]["source_site"]))
        {
            continue;
        }
        let mut valid = true;
        for value in [&write["property_snapshot"], &matched["current"]] {
            let mut descriptor = value.clone();
            descriptor["owner_is_proxy"] = false.into();
            descriptor["accessors_invoked"] = false.into();
            valid &=
                guard_value_truthy(&descriptor).is_some_and(|truthy| value["truthy"] == truthy);
        }
        if valid {
            accepted.push(json!({"model_version":"property-owner-reference-v1","index":index,"check_key":site["check_key"],"source_sha256":hash}));
        }
    }
    accepted
}
fn runtime_record(record: &Value, runtime: &Value) -> Value {
    let mut resolved = record.clone();
    let reference = &record["original_site_ref"];
    if !reference.is_null() {
        resolved.as_object_mut().unwrap().remove("original_site");
        if reference["model_version"] == "original-site-reference-v1"
            && reference["check_key"] == record["check_key"]
            && reference["source_sha256"] == record["source_sha256"]
        {
            let matching = items(&runtime["original_sites"], "checks")
                .iter()
                .filter(|site| {
                    site["model_version"] == "original-callsite-v1"
                        && site["check_key"] == reference["check_key"]
                        && site["source_sha256"] == reference["source_sha256"]
                })
                .collect::<Vec<_>>();
            if matching.len() == 1 {
                resolved["original_site"] = matching[0].clone();
            }
        }
    }
    resolved
}
fn caller_result(
    observation: &Value,
    result: &Value,
    identity: bool,
    dynamic_valid: bool,
) -> Value {
    let v = &observation["validation"];
    let source = &v["caller_trust"];
    let source_hash_valid = v["analyzed_text_sha256"]
        .as_str()
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let mut source_summary = source.clone();
    if let Some(fields) = source_summary.as_object_mut() {
        fields.remove("routes");
        fields.remove("lexical_blockers");
        fields.remove("input_trace");
    }
    let mut state = json!({"model_version":"caller-trust-validation-v1","status":"unresolved","reason":"Caller coverage or input origin is not established.","source_analysis":source_summary});
    let routes = &source["routes"];
    if identity && source_hash_valid && observation["rule_id"]=="html_sink"
        && source["model_version"]=="caller-trust-v1" && source["index_complete"]==true
        && source["analyzed_text_sha256"]==v["analyzed_text_sha256"]
        && crx_local_host::input_language::valid(&source["html_input_language"],&v["source_context"]["input_expression"]) {
        state["status"]=json!("bounded_input");
        state["reason"]=json!("The assigned HTML is constructed only from packaged text and numeric values. Arbitrary caller text cannot enter this value. Caller identity, coercion side effects and fixed-markup behavior are separate.");
        state["value_constraint"]=source["html_input_language"].clone();
    }
    if identity
        && source_hash_valid
        && source["analyzed_text_sha256"] == v["analyzed_text_sha256"]
        && route_model(routes)
    {
        state["source_routes"] = json!({"callers":routes["caller_count"],"edges":items(routes,"source_routes").len(),"truncated":routes["truncated"],"status":routes["status"]});
    }
    if identity
        && source_hash_valid
        && source["model_version"] == "caller-trust-v1"
        && source["analyzed_text_sha256"] == v["analyzed_text_sha256"]
        && source["index_complete"] == true
        && source["status"] == "closed_literal_callers"
        && source["direct_caller_count"].as_u64().unwrap_or(0) > 0
        && items(source, "blockers").is_empty()
        && source["input_origins"] == json!(["packaged_literal"])
    {
        state["status"] = "packaged_literal".into();
        state["reason"]="The traced callers use fixed text from the extension. Sink behavior is checked separately.".into();
    }
    if identity && dynamic_valid && source_hash_valid {
        let id = result["analysis"]["extension_id"].as_str().unwrap_or("");
        let origin = format!("chrome-extension://{id}/");
        let runtime = &result["chrome_probe"]["security_validation"];
        let probes = &runtime["caller_probes"];
        let site = &v["runtime_test"]["original_site"];
        let mut observed_routes = vec![];
        if route_model(routes)
            && source["analyzed_text_sha256"] == v["analyzed_text_sha256"]
            && site["verified_scripts"].as_u64().unwrap_or(0) > 0
            && site["route_breakpoint_installs"].as_u64().unwrap_or(0) > 0
        {
            for record in items(site, "route_observations") {
                if record["model_version"] != "caller-route-observation-v1"
                    || record["source_sha256"] != v["analyzed_text_sha256"]
                    || record["function_source_sha256"] != v["analyzed_text_sha256"]
                    || record["function_source_matched"] != true
                    || !matches!(
                        record["phase"].as_str(),
                        Some("baseline" | "ordinary_caller_probe")
                    )
                {
                    continue;
                }
                let edges = items(routes, "runtime_edges")
                    .iter()
                    .filter(|edge| {
                        edge["kind"] == record["kind"]
                            && edge["expression"] == record["expression"]
                            && edge["source_site"] == record["source_site"]
                    })
                    .collect::<Vec<_>>();
                if edges.len() != 1 {
                    continue;
                }
                let valid = |loc: &Value, range: &Value| {
                    loc["lineNumber"]
                        .as_u64()
                        .zip(loc["columnNumber"].as_u64())
                        .is_some_and(|(l, c)| within(l, c, range))
                };
                if valid(&record["location"], &edges[0]["source_site"])
                    && valid(
                        &record["function_location"],
                        &v["source_context"]["function"],
                    )
                    && !observed_routes.contains(record)
                {
                    observed_routes.push(record.clone());
                }
            }
        }
        state["runtime_routes"] = json!({"observations":observed_routes,"scope":"Function values matched to the original source at transfer sites during startup or ordinary page events. Assignment completion, later replacement, caller authorization and input ownership are not established."});
        if route_model(routes) && source["analyzed_text_sha256"] == v["analyzed_text_sha256"] {
            state["selection_tests"] = json!({"observations":selection_proofs(routes,site,&v["analyzed_text_sha256"],&v["source_context"]["function"]),"scope":"Source-bound key, native data-property path and callback-reference snapshots. Read execution, callback invocation and caller authorization are separate."});
            state["producer_tests"] = json!({"observations":producer_proofs(routes,site,&v["analyzed_text_sha256"]),"scope":"Values of already-assigned locals in their original function. The monitor does not call a producer or evaluate accessors; other callers and activations remain open."});
            state["caller_entries"] = json!({"observations":entry_proofs(routes,site,&v["analyzed_text_sha256"]),"scope":"Function entries seen during startup and browser input tests. Later calls may still be skipped."});
        }
        let mut guards = vec![];
        if route_model(routes)
            && source["analyzed_text_sha256"] == v["analyzed_text_sha256"]
            && site["guard_breakpoint_installs"].as_u64().unwrap_or(0) > 0
            && site["verified_scripts"].as_u64().unwrap_or(0) > 0
        {
            for (index, record) in items(site, "guard_observations").iter().enumerate() {
                if !guard_measurement_valid(record)
                    || record["source_sha256"] != v["analyzed_text_sha256"]
                    || record["pure_conjunction"] != true
                    || record["required"] != "falsy"
                    || !matches!(
                        record["phase"].as_str(),
                        Some("baseline" | "ordinary_caller_probe")
                    )
                {
                    continue;
                }
                let recipes = items(routes, "guard_recipes")
                    .iter()
                    .filter(|r| {
                        r["model_version"] == "caller-guard-v1"
                            && r["pure_conjunction"] == true
                            && r["required"] == "falsy"
                            && (record["model_version"] != "caller-guard-observation-v2"
                                || record["condition"] == r["condition"])
                            && ["owner_expression", "property", "source_site", "call_site"]
                                .iter()
                                .all(|key| r[*key] == record[*key])
                    })
                    .collect::<Vec<_>>();
                if recipes.len() == 1
                    && record["location"]["lineNumber"]
                        .as_u64()
                        .zip(record["location"]["columnNumber"].as_u64())
                        .is_some_and(|(l, c)| within(l, c, &recipes[0]["source_site"]))
                {
                    let mut reference=json!({"model_version":"caller-guard-reference-v1","index":index,"check_key":site["check_key"],"source_sha256":record["source_sha256"]});
                    if guard_function_source(record,result).is_some(){reference["value_function_source_verified"]=json!(true);}
                    guards.push(reference);
                }
            }
        }
        state["caller_guards"] = json!({"observations":guards,"scope":"Native property descriptors establish the measured clause; version 2 also evaluates the exact pure condition with side-effect checks. Absence requires a closed prototype chain. Outcomes apply to the inspected object and phase; caller authorization remains separate."});
        let mut predicates = vec![];
        if route_model(routes)
            && source["analyzed_text_sha256"] == v["analyzed_text_sha256"]
            && site["verified_scripts"].as_u64().unwrap_or(0) > 0
            && site["predicate_breakpoint_installs"].as_u64().unwrap_or(0) > 0
        {
            for (index, record) in items(site, "predicate_observations").iter().enumerate() {
                if record["model_version"] != "caller-predicate-observation-v1"
                    || record["source_sha256"] != v["analyzed_text_sha256"]
                    || record["lexical_binding"] != true
                    || record["side_effect_check"] != true
                    || !matches!(
                        record["phase"].as_str(),
                        Some("baseline" | "ordinary_caller_probe")
                    )
                {
                    continue;
                }
                let recipes = items(routes, "predicate_recipes")
                    .iter()
                    .filter(|recipe| {
                        recipe["model_version"] == "caller-predicate-v1"
                            && [
                                "expression",
                                "condition",
                                "required_truthy",
                                "source_site",
                                "call_site",
                            ]
                            .iter()
                            .all(|key| recipe[*key] == record[*key])
                    })
                    .collect::<Vec<_>>();
                if recipes.len() != 1 {
                    continue;
                }
                let Some(truthy) = value_truthy(record) else {
                    continue;
                };
                let Some(required) = recipes[0]["required_truthy"].as_bool() else {
                    continue;
                };
                if record["truthy"] != truthy
                    || record["condition_satisfied"] != (truthy == required)
                {
                    continue;
                }
                if record["location"]["lineNumber"]
                    .as_u64()
                    .zip(record["location"]["columnNumber"].as_u64())
                    .is_some_and(|(l, c)| within(l, c, &recipes[0]["source_site"]))
                {
                    predicates.push(json!({"model_version":"caller-predicate-reference-v1","index":index,"check_key":site["check_key"],"source_sha256":record["source_sha256"],"blocks_call":record["condition_satisfied"]==false}));
                }
            }
        }
        state["caller_predicates"] = json!({"observations":predicates,"scope":"Source-bound lexical conditions measured during startup or ordinary probes. A false condition excludes this call's consequence in the inspected activation; other activations and caller authorization remain open."});
        if route_model(routes) && source["analyzed_text_sha256"] == v["analyzed_text_sha256"] {
            state["property_ownership"] = json!({"observations":property_owner_proofs(routes,site,&v["analyzed_text_sha256"],items(&state["caller_guards"],"observations")),"scope":"Native reference equality connects a candidate assignment owner to an inspected caller object. Descriptor snapshots show its property state. Assignment completion, other instances and input authorization remain open."});
        }
        if probes["model_version"] != "ordinary-caller-probes-v1" {
            return state;
        }
        let delivered = items(probes, "probes")
            .iter()
            .filter(|p| {
                p["mode"] == "ordinary_page_event"
                    && p["executed"] == true
                    && p["origin_verified"] == true
            })
            .count();
        let scripts = site["verified_scripts"].as_u64().unwrap_or(0);
        let monitored = site["site_breakpoint_installs"].as_u64().unwrap_or(0) > 0;
        let hits = items(site, "hits")
            .iter()
            .filter(|h| h["phase"] == "ordinary_caller_probe")
            .count();
        let startup_hits = items(site, "hits").iter().filter(|h| h["phase"] == "baseline").count();
        let entries = items(&state["caller_entries"], "observations");
        let reviewed_entries = entries
            .iter()
            .filter(|r| {
                r["index"]
                    .as_u64()
                    .and_then(|i| items(site, "entry_observations").get(i as usize))
                    .is_some_and(|e| e["role"] == "reviewed_function")
            })
            .count();
        let setup_entries = entries
            .iter()
            .filter(|r| {
                r["index"]
                    .as_u64()
                    .and_then(|i| items(site, "entry_observations").get(i as usize))
                    .is_some_and(|e| e["role"] == "callback_setup")
            })
            .count();
        let entry_count = entries.len();
        let guard_records = items(&state["caller_guards"], "observations")
            .iter()
            .filter_map(|r| {
                r["index"]
                    .as_u64()
                    .and_then(|i| items(site, "guard_observations").get(i as usize))
            })
            .collect::<Vec<_>>();
        state["path_execution"] = json!({"model_version":"caller-path-execution-v1","source_entry_measurements":entries.len(),"reviewed_function_entries":reviewed_entries,"callback_setup_entries":setup_entries,"caller_function_entries":entries.len()-reviewed_entries-setup_entries,"measured_guards":guard_records.len(),"false_guards":guard_records.iter().filter(|g|g["condition_satisfied"]==false).count(),"source_site_hits":hits+startup_hits,"startup_source_site_hits":startup_hits,"ordinary_source_site_hits":hits,
            "status":if hits+startup_hits>0 {"sink_observed"} else if reviewed_entries>0 {"function_entered_sink_not_observed"} else if !entries.is_empty() {"caller_entered_sink_not_observed"} else if !guard_records.is_empty(){"guards_measured_sink_not_observed"}else{"no_monitored_entry_observed"},
            "scope":"Entry and condition results apply to the calls observed in this run. Unobserved callers stay open."});
        state["runtime_attempts"] = json!({"status":if delivered>0&&scripts>0&&monitored{"tested"}else{"unable_to_test"},"source_site_breakpoint_installed":monitored,
            "ordinary_events_delivered":delivered,"source_scripts_verified":scripts,"source_site_hits":hits,
            "extension_ui_events_delivered":items(probes,"probes").iter().filter(|p|p["mode"]=="ordinary_extension_event"&&p["executed"]==true&&p["origin_verified"]==true).count(),
            "scope":"Tests use local pages, messages and browser input. They do not call this function directly."});
        if state["status"] == "unresolved" && delivered > 0 && scripts > 0 && monitored {
            let incomplete=items(site,"caller_witness_attempts").iter().filter(|attempt|attempt["model_version"]=="caller-witness-attempt-v1"&&attempt["source_sha256"]==v["analyzed_text_sha256"]&&attempt["phase"]=="ordinary_caller_probe"&&attempt["reason"]=="caller_stack_unverified").count();
            let extension_markers=items(site,"caller_witnesses").iter().filter(|witness|items(probes,"probes").iter().any(|probe|probe["id"]==witness["probe_id"]&&probe["mode"]=="ordinary_extension_event")).count();
            state["runtime_attempts"]["unverified_marker_observations"]=json!(incomplete);
            state["runtime_attempts"]["extension_ui_marker_observations"]=json!(extension_markers);
            let false_guards=guard_records.iter().filter(|g|g["condition_satisfied"]==false).count();
            state["reason"] = if incomplete>0 {format!("{incomplete} candidate marker measurements lack a verified caller stack. Caller-file verification must complete before attributing page control.")}
                else if extension_markers>0 {format!("A test value reached this code from extension UI input in {extension_markers} observations. Web-page control and other callers remain unconfirmed.")}
                else if hits==0&&startup_hits>0 {format!("This code location ran {startup_hits} times during startup. It was not reached by {delivered} page events. The observed startup values do not establish control of other caller inputs.")}
                else if hits==0&&false_guards>0 {format!("{delivered} page events sent; {false_guards} measured caller conditions excluded this path. No startup or input-probe hit was recorded at this code location. Other instances and API callers remain untested.")}
                else if hits==0&&reviewed_entries>0 {format!("{delivered} page events sent; the reviewed function was entered {reviewed_entries} times, without reaching this code location. Input control beyond the recorded calls remains unknown.")}
                else if hits==0&&entry_count>0 {format!("{delivered} page events sent; {entry_count} upstream entries were observed, without reaching this code location. The remaining dispatch and caller inputs are unconfirmed.")}
                else {format!("{delivered} page events sent; {hits} hits at this code location. No verified page-input marker flow was recorded. Other callers remain untested.")}.into();
        }
        for witness in items(site, "caller_witnesses") {
            if witness["model_version"] != "real-caller-witness-v1"
                || witness["phase"] != "ordinary_caller_probe"
                || witness["source_sha256"] != v["analyzed_text_sha256"]
                || witness["expression"] != v["source_context"]["input_expression"]
                || !v["source_context"]["input_expression"].is_string()
            {
                continue;
            }
            let matches = items(probes, "probes")
                .iter()
                .filter(|probe| probe["id"] == witness["probe_id"])
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                continue;
            }
            let probe = matches[0];
            let local = probe["origin"]
                .as_str()
                .and_then(|s| url::Url::parse(s).ok())
                .is_some_and(|u| {
                    u.scheme() == "http"
                        && u.host_str() == Some("127.0.0.1")
                        && u.port().is_some()
                        && u.username().is_empty()
                        && u.password().is_none()
                });
            if probe["mode"] != "ordinary_page_event"
                || probe["executed"] != true
                || probe["origin_verified"] != true
                || !local
                || !matches!(
                    probe["kind"].as_str(),
                    Some("page_dom" | "page_message" | "page_resource_iframe" | "page_ui")
                )
            {
                continue;
            }
            let Some(marker) = probe["marker"].as_str().filter(|m| {
                m.starts_with("crx_caller_")
                    && m.len() == 43
                    && m.as_bytes()[11..].iter().all(u8::is_ascii_hexdigit)
            }) else {
                continue;
            };
            if probe["kind"] == "page_resource_iframe"
                && !resource_query_probe(probe, result, marker)
            {
                continue;
            }
            let Some(value) = witness["value"]
                .as_str()
                .filter(|s| s.encode_utf16().count() <= 2048 && s.contains(marker))
            else {
                continue;
            };
            if witness["value_sha256"] != format!("{:x}", Sha256::digest(value.as_bytes())) {
                continue;
            }
            let loc = &witness["location"];
            if !loc["lineNumber"]
                .as_u64()
                .zip(loc["columnNumber"].as_u64())
                .is_some_and(|(l, c)| within(l, c, &v["source_context"]["source_site"]))
            {
                continue;
            }
            let frames = items(witness, "stack");
            let verified = frames.first().is_some_and(|frame| {
                frame["file"] == observation["evidence"]["file"]
                    && frame["source_sha256"] == v["analyzed_text_sha256"]
            }) && frames.iter().all(|frame| {
                if frame["verified"] != true
                    || frame["file"]
                        .as_str()
                        .is_none_or(|file| frame["url"] != format!("{origin}{file}"))
                {
                    return false;
                }
                let candidates = items(&result["analysis"], "code_observations")
                    .iter()
                    .any(|o| {
                        o["evidence"]["file"] == frame["file"]
                            && o["validation"]["analyzed_text_sha256"] == frame["source_sha256"]
                    });
                let handlers = items(&result["analysis"], "caller_probes").iter().any(|p| {
                    p["file"] == frame["file"] && p["source_sha256"] == frame["source_sha256"]
                });
                let supporting=items(&result["analysis"],"owasp_data_flow").iter().any(|file|file["model_version"]=="owasp-data-flow-v1"&&file["file"]==frame["file"]&&file["source_sha256"]==frame["source_sha256"]);
                candidates || handlers || supporting
            });
            if !verified {
                continue;
            }
            state["status"] = "page_controlled".into();
            state["reason"]="A fresh marker supplied by the private web page reached this original source site through the extension's own caller stack. No target helper was directly invoked by this probe.".into();
            state["witness"] = witness.clone();
            state["probe"] = probe.clone();
            return state;
        }
    }
    if !source.is_null() {
        state["blockers"] = source["blockers"].clone();
    }
    state
}
fn items<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn fact_name(rule: &str) -> &str {
    match rule {
        "dynamic_code" => "Code-generation call syntax",
        "html_sink" => "HTML assignment or insertion syntax",
        "external_message" => "External-listener call syntax",
        "page_message_bridge" => "Message-listener callback contains extension messaging syntax",
        "traffic_control" => "Traffic-control API-shaped call",
        "debugger_attach" => "Debugger-attachment API-shaped call",
        "main_world" => "Literal MAIN world option",
        "manifest_main_world" => "MAIN world declared in manifest",
        "broad_required_hosts" => "All-site host pattern declared",
        "broad_content_scripts" => "All-site content-script match declared",
        "broad_web_resources" => "Broad web-accessible resource declaration",
        "broad_external_connectable" => "Broad external-messaging declaration",
        "relaxed_extension_csp" => "Permissive extension-page script source declared",
        "insecure_update_url" => "HTTP update URL declared",
        "sensitive_network" => "Sensitive source dependency in a request argument",
        "sensitive_storage" => "Sensitive source dependency in a storage argument",
        "sensitive_dom" => "Sensitive source dependency in page-readable data",
        "sensitive_page_objects" => "Sensitive source dependency in MAIN-world operations",
        "plaintext_request" => "HTTP or WS literal in request-shaped call",
        _ => "Source observation",
    }
}
fn within(line: u64, column: u64, range: &Value) -> bool {
    let start = &range["start"];
    let end = &range["end"];
    let (Some(sl), Some(sc), Some(el), Some(ec)) = (
        start["line"].as_u64(),
        start["column"].as_u64(),
        end["line"].as_u64(),
        end["column"].as_u64(),
    ) else {
        return false;
    };
    (line > sl || line == sl && column >= sc) && (line < el || line == el && column <= ec)
}
fn followup(observation: &Value, id: &str) -> Value {
    let validation = &observation["validation"];
    let site = &validation["runtime_test"]["original_site"];
    let check_key = format!(
        "{}:{}:{}:{}",
        observation["rule_id"].as_str().unwrap_or(""),
        observation["evidence"]["file"].as_str().unwrap_or(""),
        observation["evidence"]["line"],
        observation["evidence"]["column"]
    );
    if site["model_version"] != "original-callsite-v1"
        || site["check_key"] != check_key
        || site["source_sha256"] != validation["analyzed_text_sha256"]
    {
        return Value::Null;
    }
    let verified = site["function_identity_verified"] == true
        && site["verified_scripts"].as_u64().unwrap_or(0) > 0
        && site["captures"].as_u64().unwrap_or(0) > 0
        && site["function_location"]["lineNumber"]
            .as_u64()
            .zip(site["function_location"]["columnNumber"].as_u64())
            .is_some_and(|(line, column)| {
                within(line, column, &validation["source_context"]["function"])
            });
    let cases = items(site, "replays");
    let completed = cases
        .iter()
        .filter(|case| {
            case["mode"] == "synthetic_original_function"
                && (!case["result"].is_null() || case["exception"]["name"].is_string())
        })
        .count();
    let prefix = format!(
        "chrome-extension://{id}/{}",
        observation["evidence"]["file"].as_str().unwrap_or("")
    );
    let blocked = verified
        && observation["rule_id"] == "dynamic_code"
        && [
            "literal_template",
            "DOM_element_template",
            "DOM_selector_template",
        ]
        .iter()
        .all(|kind| {
            let matches = cases
                .iter()
                .filter(|c| c["test"] == *kind)
                .collect::<Vec<_>>();
            matches.len() == 1
                && matches[0]["exception"]["name"] == "EvalError"
                && matches[0]["exception"]["message"]
                    .as_str()
                    .is_some_and(|s| s.contains("unsafe-eval"))
                && items(&matches[0]["exception"], "stack")
                    .iter()
                    .any(|frame| {
                        frame["url"] == prefix
                            && frame["line"]
                                .as_u64()
                                .zip(frame["column"].as_u64())
                                .is_some_and(|(l, c)| {
                                    within(l, c, &validation["source_context"]["source_site"])
                                })
                    })
        });
    let measured = verified && completed > 0;
    json!({"model_version":"input-execution-followup-v1","original_function_tested":measured,
        "completed_cases":if verified{completed}else{0},"constructor_blocked_at_original_site":blocked,
        "execution_question":if measured{"Original function invoked with local synthetic inputs"}else{"Original function test could not complete"},
        "input_trust":"unresolved","input_trust_reason":"Synthetic inputs establish tested behavior. Real caller authorization, template ownership and other entry points are not established.",
        "scope":if blocked{"The actual constructor rejected all three input paths under its original execution context. Other contexts and real caller trust remain separate."}else{
            "The original function was called with test data. Its normal callers still need checking."}})
}
pub fn remote_plaintext(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "ws")
            && url.host_str().is_some_and(|host| {
                let host = host.trim_matches(['[', ']']);
                !host.eq_ignore_ascii_case("localhost")
                    && !host.to_ascii_lowercase().ends_with(".localhost")
                    && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            })
    })
}
fn native_api_proof(record: &Value, observation: &Value, result: &Value) -> bool {
    let recipe=&observation["validation"]["recipe"];let actual=&record["actual"];
    let expected=match (record["test_id"].as_str(),observation["rule_id"].as_str()) {
        (Some("main_world_api"),Some("main_world"))=>("scripting.executeScript","/__crx_native_main/"),
        (Some("auth_required_api"),Some("traffic_control"))=>("webRequest.onAuthRequired.addListener","/__crx_native_auth/"),
        _=>return false,
    };
    let Some(fixture)=actual["fixture_url"].as_str().and_then(|s|url::Url::parse(s).ok())else{return false;};
    let Some(base)=result["chrome_probe"]["fixture_url"].as_str().and_then(|s|url::Url::parse(s).ok())else{return false;};
    let nonce=fixture.path().strip_prefix(expected.1).unwrap_or("");
    recipe["kind"]==record["test_id"]&&recipe["api"]==expected.0
        && (record["test_id"]!="main_world_api"||recipe["world"]=="MAIN")
        && actual["model_version"]=="native-api-control-v1"&&actual["api"]==expected.0
        && actual["extension_origin"]==format!("chrome-extension://{}",result["analysis"]["extension_id"].as_str().unwrap_or(""))
        && fixture.scheme()=="http"&&fixture.host_str()==Some("127.0.0.1")&&fixture.port_or_known_default()==base.port_or_known_default()
        && base.scheme()=="http"&&base.host_str()==Some("127.0.0.1")
        && fixture.username().is_empty()&&fixture.password().is_none()&&fixture.query().is_none()&&fixture.fragment().is_none()
        && nonce.len()==32&&nonce.bytes().all(|c|c.is_ascii_hexdigit())
        && actual["source_hash_verified"]==true&&actual["source_call_sha256"]==recipe["source_call_sha256"]
        && recipe["source_call_sha256"].as_str().is_some_and(|s|s.len()==64&&s.bytes().all(|c|c.is_ascii_hexdigit()))
        && actual["fixture_only"]==true&&actual["availability_checked"]==true
        && actual["api_available"].is_boolean()&&actual["native_api_attempted"].is_boolean()
        && actual["original_call_executed"]==false&&actual["caller_authorization_tested"]==false
        && actual["source_arguments_evaluated"]==false&&actual["cleanup_verified"]==true
        && actual["api_available"]==actual["native_api_attempted"]
        && record["status"]!="confirmed"
}
fn native_api_controls(record: &Value) -> bool {
    let actual=&record["actual"];
    actual["positive_control"]==true&&actual["negative_control"]==true&&actual["native_api_attempted"]==true
        && if record["test_id"]=="main_world_api" {
            actual["main_marker_observed"]==true&&actual["isolated_world_cannot_read_main"]==true
                &&actual["isolated_write_did_not_change_main"]==true&&actual["invalid_target_denied"]==true
                &&actual["marker_cleanup_verified"]==true&&actual["fixture_closed"]==true
        }else{actual["challenge_response_confirmed"]==true&&actual["cancellation_confirmed"]==true}
}
pub fn validate(result: &mut Value) {
    if let Err(error) = crate::source_evidence::expand(result) {
        result["analysis"]["source_evidence_error"] = json!(error);
        for key in ["code_observations", "security_findings"] {
            if let Some(observations) = result["analysis"][key].as_array_mut() {
                for observation in observations {
                    if let Some(source) = observation
                        .get_mut("validation")
                        .and_then(|v| v.get_mut("caller_trust"))
                        .filter(|v| v.is_object())
                    {
                        source["index_complete"] = json!(false);
                        source["status"] = json!("unresolved");
                        if !source["blockers"].is_array() {
                            source["blockers"] = json!([]);
                        }
                        let blockers = source["blockers"].as_array_mut().unwrap();
                        let reason=json!("Caller input diagnostics could not be restored from their source evidence references");
                        if !blockers.contains(&reason) {
                            blockers.push(reason);
                        }
                    }
                }
            }
        }
    }
    // Idempotent: the dynamic workflow finalizes the already finalized static
    // result after adding its Chrome events.
    let candidates = result["analysis"]["code_observations"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| items(&result["analysis"], "security_findings").to_vec());
    let mut observations = candidates.iter().map(|candidate| {
        let rule = candidate["rule_id"].as_str().unwrap_or("");
        let mut validation = candidate["validation"].clone();
        if validation.is_null() {
            validation = json!({"status":"unverified","method":"legacy pattern detection","reason":"This report predates source validation."});
        }
        if validation["disposition"]=="bounded_html_construction" {
            validation["status"]=json!("unverified");
            validation["reason"]=json!("Saved value-construction proof requires source and grammar revalidation.");
        }
        // Recheck stored proof against today's identity/control checks. Never
        // inherit a previously accepted runtime status after evidence changes.
        if let Some(fields) = validation.as_object_mut() {
            if fields.remove("runtime_test").is_some() {
                fields.insert("status".into(), json!("awaiting_runtime"));
                fields.insert("reason".into(), json!("Runtime proof requires archive, source and containment verification."));
            }
        }
        json!({"rule_id":rule,"title":fact_name(rule),"evidence":candidate["evidence"],"validation":validation})
    }).collect::<Vec<_>>();
    let hash = result["acquisition"]["sha256"].as_str().unwrap_or("");
    let id = result["analysis"]["extension_id"].as_str().unwrap_or("");
    let probe = &result["chrome_probe"];
    let identity = hash.len() == 64
        && result["analysis"]["sha256"] == hash
        && result["analysis"]["signature_verified"] == true
        && result["analysis"]["webstore_proof_verified"] == true;
    let dynamic_valid = identity && crate::dynamic::validate(probe, id, hash).is_ok();
    let runtime = &probe["security_validation"];
    if dynamic_valid
        && runtime["model_version"] == "security-validators-v1"
        && runtime["archive_sha256"] == hash
        && runtime["controls"]["ordinary_page_codegen"]["allowed"] == true
    {
        for observation in &mut observations {
            let evidence = &observation["evidence"];
            let key = format!(
                "{}:{}:{}:{}",
                observation["rule_id"].as_str().unwrap_or(""),
                evidence["file"].as_str().unwrap_or(""),
                evidence["line"],
                evidence["column"]
            );
            let matching = items(runtime, "checks")
                .iter()
                .filter(|check| check["check_key"] == key)
                .collect::<Vec<_>>();
            if matching.len() != 1 {
                continue;
            }
            let record = matching[0];
            if !record["source_sha256"]
                .as_str()
                .is_some_and(|sha| sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
                || record["source_sha256"] != observation["validation"]["analyzed_text_sha256"]
                || !record["executed"].is_boolean()
                || !matches!(
                    record["status"].as_str(),
                    Some("validated_fact" | "validated_control" | "inconclusive" | "confirmed")
                )
            {
                continue;
            }
            observation["validation"]["runtime_test"] = runtime_record(record, runtime);
            observation["validation"]["status"] = record["status"].clone();
            observation["validation"]["reason"] = record["reason"].clone();
            observation["validation"]["method"] = if matches!(record["test_id"].as_str(),Some("main_world_api"|"auth_required_api")) {
                "Source-bound native API controls in offline Chrome"
            } else if record["test_id"] == "owasp_data_flow" {
                "AST data-flow projection and offline native primitive controls"
            } else {
                "AST-bound recipe replay in offline Chrome"
            }
            .into();
            if matches!(record["test_id"].as_str(),Some("main_world_api"|"auth_required_api")) {
                if !native_api_proof(record,observation,result) {
                    observation["validation"]["status"]=json!("inconclusive");
                    observation["validation"]["reason"]=json!("Native API evidence failed its source, origin, fixture or cleanup checks.");
                    observation["validation"]["runtime_test"]["executed"]=json!(false);
                } else if record["status"]=="validated_control"&&!native_api_controls(record) {
                    observation["validation"]["status"]=json!("inconclusive");
                    observation["validation"]["reason"]=json!("The native API test ran without confirming all of its controls.");
                }
            }
            if record["test_id"] == "owasp_data_flow" {
                let actual = &record["actual"];
                let primitive = actual["primitive"].as_str().unwrap_or("");
                let compatible = match observation["rule_id"].as_str().unwrap_or("") {
                    "sensitive_network" => primitive == "request_serialization",
                    "sensitive_storage" => {
                        primitive == "storage_write_read_remove"
                            && actual["cleanup_verified"] == true
                    }
                    "sensitive_dom" => matches!(
                        primitive,
                        "isolated_world_to_page_dom" | "isolated_world_to_page_message"
                    ),
                    "sensitive_page_objects" => matches!(
                        primitive,
                        "page_prototype_setter_interception" | "page_callable_interposition"
                    ),
                    _ => false,
                };
                if matches!(
                    record["status"].as_str(),
                    Some("validated_fact" | "validated_control")
                ) && !(compatible
                    && actual["source_hash_verified"] == true
                    && actual["code_evaluated"] == false
                    && actual["positive_control"] == true
                    && actual["negative_control"] == true
                    && actual["synthetic_canary"] == true
                    && actual["real_sensitive_values_read"] == false
                    && actual["original_call_executed"] == false
                    && actual["caller_authorization_tested"] == false
                    && actual["network_attempted"] != true
                    && actual["request_sent"] != true)
                {
                    observation["validation"]["status"] = "inconclusive".into();
                    observation["validation"]["reason"] =
                        "Data-flow primitive evidence failed its source, control or scope checks."
                            .into();
                } else if compatible
                    && record["executed"] == true
                    && matches!(
                        record["status"].as_str(),
                        Some("validated_fact" | "validated_control")
                    )
                {
                    observation["validation"]["status"] = "validated_control".into();
                }
            }
            if record["executed"] != true
                || record["status"] == "confirmed"
                    && (record["test_id"] != "dom_decoder_replay"
                        || record["actual"]["attribute_baseline_passed"] != true
                        || !record["actual"]["attribute_boundary_failures"]
                            .as_array()
                            .is_some_and(|items| !items.is_empty()))
            {
                observation["validation"]["status"] = "inconclusive".into();
                if record["executed"] == true {
                    observation["validation"]["reason"] =
                        "Confirmation failed its baseline or counterexample checks.".into();
                }
            }
        }
    }
    let mut trusted_result = result.clone();
    trusted_result["analysis"]["code_observations"] = json!(observations);
    for observation in &mut observations {
        let caller = caller_result(observation, &trusted_result, identity, dynamic_valid);
        let measured_followup = followup(observation, id);
        let validation = &mut observation["validation"];
        if !validation["caller_trust"].is_null() {
            validation["caller_validation"] = caller.clone();
        }
        if caller["status"]=="bounded_input" {
            validation["status"]=json!("resolved_input");
            validation["disposition"]=json!("bounded_html_construction");
            validation["method"]=json!("Source-bound value-language proof with all branches and closed lexical bindings checked");
            validation["reason"]=caller["reason"].clone();
        }
        if !measured_followup.is_null() {
            validation["followup"] = measured_followup;
            validation["followup"]["input_trust"] = caller["status"].clone();
            validation["followup"]["input_trust_reason"] = caller["reason"].clone();
        } else if let Some(fields) = validation.as_object_mut() {
            fields.remove("followup");
        }
        let tested = validation["status"] == "resolved_input"
            || validation["runtime_test"]["executed"] == true
                && validation["runtime_test"]["actual"]
                    .as_object()
                    .is_some_and(|actual| actual.keys().any(|key| key != "error_cleanup"));
        validation["test_status"] = if tested { "tested" } else { "unable_to_test" }.into();
        validation["test_note"] = if tested {
            validation["reason"].clone()
        } else if !validation["runtime_test"].is_null() {
            validation["runtime_test"]["reason"].clone()
        } else if dynamic_valid {
            json!("No completed, source-bound runtime test is available for this check.")
        } else {
            json!("No validated offline Chrome run is available for this check.")
        };
    }
    let count = |status: &str| {
        observations
            .iter()
            .filter(|o| o["validation"]["status"] == status)
            .count()
    };
    let resolved_inputs = count("resolved_input");
    let validated_facts = count("validated_fact");
    let validated_controls = count("validated_control");
    let inconclusive = count("inconclusive");
    let runtime_executed = observations
        .iter()
        .filter(|o| o["validation"]["runtime_test"]["executed"] == true)
        .count();
    let tested_checks = observations
        .iter()
        .filter(|o| o["validation"]["test_status"] == "tested")
        .count();
    let original_tested = observations
        .iter()
        .filter(|o| o["validation"]["followup"]["original_function_tested"] == true)
        .count();
    let original_blocked = observations
        .iter()
        .filter(|o| o["validation"]["followup"]["constructor_blocked_at_original_site"] == true)
        .count();
    let replay_cases: u64 = observations
        .iter()
        .filter_map(|o| o["validation"]["followup"]["completed_cases"].as_u64())
        .sum();
    let caller_questions = observations
        .iter()
        .filter(|o| !o["validation"]["caller_validation"].is_null())
        .count();
    let caller_resolved = observations
        .iter()
        .filter(|o| {
            matches!(
                o["validation"]["caller_validation"]["status"].as_str(),
                Some("packaged_literal" | "page_controlled")
            )
        })
        .count();
    let caller_constrained = observations.iter().filter(|o|o["validation"]["caller_validation"]["status"]=="bounded_input").count();
    let caller_routes_traced = observations
        .iter()
        .filter(|o| {
            o["validation"]["caller_validation"]["source_routes"]["callers"]
                .as_u64()
                .unwrap_or(0)
                > 0
        })
        .count();
    let caller_routes_observed = observations
        .iter()
        .filter(|o| {
            !items(
                &o["validation"]["caller_validation"]["runtime_routes"],
                "observations",
            )
            .is_empty()
        })
        .count();
    let caller_guards_tested = observations
        .iter()
        .filter(|o| {
            !items(
                &o["validation"]["caller_validation"]["caller_guards"],
                "observations",
            )
            .is_empty()
        })
        .count();
    let unresolved = observations.len() - resolved_inputs - validated_facts - count("confirmed");
    let mut findings = Vec::new();
    for observation in &observations {
        let validation = &observation["validation"];
        let tested = &validation["runtime_test"];
        let failures = tested["actual"]["attribute_boundary_failures"]
            .as_array()
            .is_some_and(|items| !items.is_empty());
        if validation["status"] == "confirmed"
            && tested["test_id"] == "dom_decoder_replay"
            && failures
            && tested["actual"]["attribute_baseline_passed"] == true
        {
            findings.push(json!({"rule_id":"decoder_attribute_boundary","title":"Quoted HTML attribute boundary failed in decoder replay",
                "category":"HTML boundary validation","priority":"medium","confidence":"Exact helper source and native Chrome DOM replay",
                "why_review":"Synthetic attribute input produced additional DOM elements or attributes in the packaged decoder.",
                "what_to_verify":"Use context-correct attribute encoding or avoid parsing untrusted strings as HTML.","evidence":observation["evidence"],
                "validation":{"status":"confirmed","model":MODEL,"test_id":"decoder_attribute_boundary","archive_sha256":hash,
                    "method":"AST-bound helper replay with native Chrome DOM parsing","actual":tested["actual"],
                    "scope":"Local helper boundary failure only. Caller trust, original reachability and script execution are not established."}}));
        }
    }
    if dynamic_valid {
        let prefix = format!("chrome-extension://{id}/");
        for (index, request) in items(probe, "requests").iter().enumerate() {
            let attributed = items(probe, "targets").iter().any(|target| {
                target["id"] == request["target_id"]
                    && target["url"]
                        .as_str()
                        .is_some_and(|url| url.starts_with(&prefix))
            });
            if !attributed
                || !request["url"].as_str().is_some_and(remote_plaintext)
                || request["status"].is_number()
                || !request["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("INTERNET_DISCONNECTED"))
            {
                continue;
            }
            findings.push(json!({"rule_id":"observed_plaintext_request","title":"Extension attempted an unencrypted request",
                "category":"transport security","priority":"medium","confidence":"Chrome request event from this extension target",
                "why_review":"Chrome recorded an HTTP or WS request attempt from the verified extension. The offline sandbox blocked the connection.",
                "what_to_verify":"Use HTTPS or WSS for this endpoint.","evidence":{"file":request["url"],"line":0,"column":0},
                "validation":{"status":"confirmed","model":MODEL,"test_id":"offline-extension-plaintext-request",
                    "method":"Chrome Network event + extension target identity + containment checks",
                    "archive_sha256":hash,"request_index":index,"target_id":request["target_id"],
                    "expected":"Extension remote requests use HTTPS or WSS","actual":request,
                    "scope":"Request attempt only. No connection or data transfer occurred."}}));
        }
    }
    result["analysis"]["code_observations"] = json!(observations);
    result["analysis"]["security_findings"] = json!(findings);
    result["finding_validation"] = json!({"model_version":MODEL,"checked_at_ms":crate::report_store::now_ms(),
        "source_candidates":candidates.len(),"resolved_inputs":resolved_inputs,"unresolved_checks":unresolved,
        "runtime_checks_required":candidates.len()-resolved_inputs,"runtime_checks_executed":runtime_executed,
        "tested_checks":tested_checks,"unable_to_test_checks":observations.len()-tested_checks,
        "original_functions_tested":original_tested,"original_constructor_paths_blocked":original_blocked,"original_function_cases":replay_cases,
        "caller_trust_questions":caller_questions,"caller_trust_resolved":caller_resolved,"caller_trust_constrained":caller_constrained,"caller_trust_unresolved":caller_questions-caller_resolved-caller_constrained,
        "caller_routes_traced":caller_routes_traced,"caller_routes_observed":caller_routes_observed,
        "caller_guards_tested":caller_guards_tested,
        "validated_configuration_facts":validated_facts,"validated_controls":validated_controls,"inconclusive_tests":inconclusive,
        "confirmed_findings":result["analysis"]["security_findings"].as_array().map_or(0,Vec::len),
        "offline_chrome_validated":dynamic_valid,"scope":"Confirmed issues require a reproduced failure. Other code checks stay open.",
        "coverage":"Open checks can add score points. Only reproduced failures count as confirmed issues."});
}

#[cfg(test)]
mod tests {
    use super::*;
    fn caller_fixture() -> (Value, Value) {
        let marker = format!("crx_caller_{}", "a".repeat(32));
        let hash = "c".repeat(64);
        let observation = json!({"rule_id":"html_sink","evidence":{"file":"unit.js","line":3,"column":6},"validation":{
            "analyzed_text_sha256":hash,"source_context":{"input_expression":"value","source_site":{"start":{"line":2,"column":5},"end":{"line":2,"column":25}}},
            "caller_trust":{"model_version":"caller-trust-v1","analyzed_text_sha256":hash,"index_complete":true,"status":"unresolved","blockers":["Caller is exported"]},
            "runtime_test":{"original_site":{"caller_witnesses":[{"model_version":"real-caller-witness-v1","phase":"ordinary_caller_probe","probe_id":"probe-1","source_sha256":hash,"expression":"value","value":marker,"value_sha256":format!("{:x}",Sha256::digest(marker.as_bytes())),"location":{"lineNumber":2,"columnNumber":7},
                "stack":[{"url":"chrome-extension://test/unit.js","file":"unit.js","source_sha256":hash,"verified":true}]}]}}}});
        let result = json!({"analysis":{"extension_id":"test","code_observations":[observation]},"chrome_probe":{"security_validation":{"caller_probes":{"model_version":"ordinary-caller-probes-v1","probes":[{
            "id":"probe-1","marker":marker,"mode":"ordinary_page_event","kind":"page_message","origin":"http://127.0.0.1:12345","executed":true,"origin_verified":true}]}}}});
        (observation, result)
    }
    #[test]
    fn real_caller_proof_requires_exact_input_source_actor_and_primitive_hash() {
        let (observation, result) = caller_fixture();
        assert_eq!(
            caller_result(&observation, &result, true, true)["status"],
            "page_controlled"
        );
        assert_eq!(
            caller_result(&observation, &result, false, true)["status"],
            "unresolved"
        );
        assert_eq!(
            caller_result(&observation, &result, true, false)["status"],
            "unresolved"
        );
        for (path, value) in [
            (
                "/validation/runtime_test/original_site/caller_witnesses/0/expression",
                json!("unusedParameter"),
            ),
            (
                "/validation/runtime_test/original_site/caller_witnesses/0/phase",
                json!("synthetic_original_function"),
            ),
            (
                "/validation/runtime_test/original_site/caller_witnesses/0/source_sha256",
                json!("d".repeat(64)),
            ),
            (
                "/validation/runtime_test/original_site/caller_witnesses/0/value_sha256",
                json!("d".repeat(64)),
            ),
            (
                "/validation/runtime_test/original_site/caller_witnesses/0/location/columnNumber",
                json!(99),
            ),
            (
                "/validation/runtime_test/original_site/caller_witnesses/0/stack/0/url",
                json!("chrome-extension://test/unverified.js"),
            ),
            (
                "/validation/runtime_test/original_site/caller_witnesses/0/stack/0/verified",
                json!(false),
            ),
            (
                "/validation/runtime_test/original_site/caller_witnesses/0/stack/0/source_sha256",
                json!("d".repeat(64)),
            ),
        ] {
            let mut invalid = observation.clone();
            *invalid.pointer_mut(path).unwrap() = value;
            assert_eq!(
                caller_result(&invalid, &result, true, true)["status"],
                "unresolved",
                "{path}"
            );
        }
        for (path, value) in [
            (
                "/chrome_probe/security_validation/caller_probes/probes/0/mode",
                json!("synthetic_original_function"),
            ),
            (
                "/chrome_probe/security_validation/caller_probes/probes/0/origin_verified",
                json!(false),
            ),
            (
                "/chrome_probe/security_validation/caller_probes/probes/0/origin",
                json!("https://target.example.test"),
            ),
            (
                "/chrome_probe/security_validation/caller_probes/probes/0/marker",
                json!("crx_caller_bad"),
            ),
        ] {
            let mut invalid = result.clone();
            *invalid.pointer_mut(path).unwrap() = value;
            assert_eq!(
                caller_result(&observation, &invalid, true, true)["status"],
                "unresolved",
                "{path}"
            );
        }
        let mut duplicate = result.clone();
        let actor =
            duplicate["chrome_probe"]["security_validation"]["caller_probes"]["probes"][0].clone();
        duplicate["chrome_probe"]["security_validation"]["caller_probes"]["probes"]
            .as_array_mut()
            .unwrap()
            .push(actor);
        assert_eq!(
            caller_result(&observation, &duplicate, true, true)["status"],
            "unresolved"
        );
    }
    #[test]
    fn supporting_caller_files_require_their_own_archive_source_hash() {
        let(mut observation,mut result)=caller_fixture();
        let frame=json!({"url":"chrome-extension://test/support.js","file":"support.js","source_sha256":"d".repeat(64),"verified":true});
        observation["validation"]["runtime_test"]["original_site"]["caller_witnesses"][0]["stack"].as_array_mut().unwrap().push(frame);
        assert_eq!(caller_result(&observation,&result,true,true)["status"],"unresolved");
        result["analysis"]["owasp_data_flow"]=json!([{"model_version":"owasp-data-flow-v1","file":"support.js","source_sha256":"d".repeat(64)}]);
        assert_eq!(caller_result(&observation,&result,true,true)["status"],"page_controlled");
        result["analysis"]["owasp_data_flow"][0]["source_sha256"]=json!("e".repeat(64));
        assert_eq!(caller_result(&observation,&result,true,true)["status"],"unresolved");
    }
    #[test]
    fn native_guard_function_locations_require_an_archive_source_identity() {
        let(_,result)=caller_fixture();
        let record=json!({"value_type":"function","value_function_source":{"model_version":"native-function-location-v1","extension_id":"test","file":"unit.js","source_sha256":"c".repeat(64),"location":{"line":2,"column":0}}});
        assert!(guard_function_source(&record,&result).is_some());
        for (key,value)in[("extension_id",json!("different")),("file",json!("../unit.js")),("source_sha256",json!("d".repeat(64))),("model_version",json!("preview")),("location",json!({"line":-1,"column":0}))] {
            let mut invalid=record.clone();invalid["value_function_source"][key]=value;assert!(guard_function_source(&invalid,&result).is_none(),"{key}");
        }
        let mut invalid=record.clone();invalid["value_type"]=json!("object");assert!(guard_function_source(&invalid,&result).is_none());
    }
    #[test]
    fn closed_source_callers_need_complete_hash_matched_nonempty_coverage() {
        let (mut observation, result) = caller_fixture();
        observation["validation"]["runtime_test"] = Value::Null;
        observation["validation"]["caller_trust"] = json!({"model_version":"caller-trust-v1","analyzed_text_sha256":"c".repeat(64),"index_complete":true,"status":"closed_literal_callers","direct_caller_count":1,"blockers":[],"input_origins":["packaged_literal"]});
        assert_eq!(
            caller_result(&observation, &result, true, false)["status"],
            "packaged_literal"
        );
        for (key, value) in [
            ("index_complete", json!(false)),
            ("analyzed_text_sha256", json!("d".repeat(64))),
            ("direct_caller_count", json!(0)),
            ("blockers", json!(["Exported"])),
            ("input_origins", json!(["unknown"])),
        ] {
            let mut invalid = observation.clone();
            invalid["validation"]["caller_trust"][key] = value;
            assert_eq!(
                caller_result(&invalid, &result, true, false)["status"],
                "unresolved",
                "{key}"
            );
        }
    }
    #[test]
    fn route_observations_require_planned_edges_and_original_function_locations() {
        let (mut observation, result) = caller_fixture();
        observation["validation"]["runtime_test"]["original_site"]["caller_witnesses"] = json!([]);
        observation["validation"]["source_context"]["function"] =
            json!({"start":{"line":2,"column":0},"end":{"line":2,"column":50}});
        let edge = json!({"kind":"callback_store","expression":"callback","source_site":{"start":{"line":4,"column":0},"end":{"line":4,"column":30}}});
        observation["validation"]["caller_trust"]["routes"] =
            json!({"model_version":"caller-routes-v1","runtime_edges":[edge]});
        let site = &mut observation["validation"]["runtime_test"]["original_site"];
        site["verified_scripts"] = json!(1);
        site["route_breakpoint_installs"] = json!(1);
        site["route_observations"] = json!([{"model_version":"caller-route-observation-v1","kind":"callback_store","expression":"callback","source_site":edge["source_site"],"source_sha256":"c".repeat(64),"function_source_sha256":"c".repeat(64),"function_source_matched":true,"phase":"baseline","location":{"lineNumber":4,"columnNumber":4},"function_location":{"lineNumber":2,"columnNumber":1}}]);
        let count = |o: &Value| {
            items(
                &caller_result(o, &result, true, true)["runtime_routes"],
                "observations",
            )
            .len()
        };
        assert_eq!(count(&observation), 1);
        assert_eq!(
            caller_result(&observation, &result, true, true)["status"],
            "unresolved"
        );
        for (path,value) in [
            ("/validation/runtime_test/original_site/route_observations/0/phase",json!("synthetic_original_function")),
            ("/validation/runtime_test/original_site/route_observations/0/expression",json!("different")),
            ("/validation/runtime_test/original_site/route_observations/0/source_sha256",json!("d".repeat(64))),
            ("/validation/runtime_test/original_site/route_observations/0/function_location/columnNumber",json!(90)),
            ("/validation/runtime_test/original_site/route_observations/0/location/lineNumber",json!(9)),
            ("/validation/runtime_test/original_site/route_observations/0/function_source_matched",json!(false)),
        ]{let mut invalid=observation.clone();*invalid.pointer_mut(path).unwrap()=value;assert_eq!(count(&invalid),0,"{path}");}
    }
    #[test]
    fn caller_entries_require_exact_recipes_normal_phase_and_native_function_header() {
        let hash = json!("c".repeat(64));
        let recipe = json!({"model_version":"caller-entry-monitor-v1","role":"source_caller","call_depth":3,"source_site":{"start":{"line":1,"column":20},"end":{"line":1,"column":40}},"function_header":{"start":{"line":1,"column":0},"end":{"line":1,"column":19}},"function_range":{"start":{"line":1,"column":0},"end":{"line":1,"column":50}},"call_site":{"start":{"line":1,"column":30},"end":{"line":1,"column":40}}});
        let mut record = recipe.clone();
        record["model_version"] = json!("caller-entry-observation-v1");
        record["source_sha256"] = hash.clone();
        record["phase"] = json!("ordinary_caller_probe");
        record["location"] = json!({"lineNumber":1,"columnNumber":20});
        record["function_location"] = json!({"lineNumber":1,"columnNumber":1});
        let routes = json!({"caller_entry_recipes":[recipe]});
        let site = json!({"check_key":"key","verified_scripts":1,"entry_breakpoint_installs":1,"entry_observations":[record]});
        assert_eq!(entry_proofs(&routes, &site, &hash).len(), 1);
        for (path, value) in [
            ("/entry_observations/0/source_sha256", json!("wrong")),
            (
                "/entry_observations/0/phase",
                json!("synthetic_original_function"),
            ),
            (
                "/entry_observations/0/function_location/columnNumber",
                json!(21),
            ),
            ("/entry_observations/0/location/columnNumber", json!(45)),
            ("/entry_observations/0/role", json!("reviewed_function")),
            ("/entry_observations/0/call_depth", json!(1)),
        ] {
            let mut changed = site.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(entry_proofs(&routes, &changed, &hash).is_empty(), "{path}");
        }
    }
    #[test]
    fn extension_ui_marker_is_not_web_page_input_authorization() {
        let (observation, mut result) = caller_fixture();
        result["chrome_probe"]["security_validation"]["caller_probes"]["probes"][0]["mode"] =
            json!("ordinary_extension_event");
        result["chrome_probe"]["security_validation"]["caller_probes"]["probes"][0]["kind"] =
            json!("extension_ui");
        assert_eq!(
            caller_result(&observation, &result, true, true)["status"],
            "unresolved"
        );
        result["chrome_probe"]["security_validation"]["caller_probes"]["probes"][0]["mode"] =
            json!("ordinary_page_event");
        result["chrome_probe"]["security_validation"]["caller_probes"]["probes"][0]["kind"] =
            json!("page_ui");
        assert_eq!(
            caller_result(&observation, &result, true, true)["status"],
            "page_controlled"
        );
    }
    #[test]
    fn resource_query_witness_requires_the_planned_key_source_and_extension_url() {
        let marker = "crx_caller_0123456789abcdef0123456789abcdef";
        let id = "a".repeat(32);
        let hash = "b".repeat(64);
        let result = json!({"analysis":{"extension_id":id,"caller_probes":[{"model_version":"page-query-input-v1","parameter":"payload","file":"query/input.js","source_sha256":hash}]}});
        let probe = json!({"kind":"page_resource_iframe","path":"query/index.html","target_url":format!("chrome-extension://{id}/query/index.html?payload={marker}"),"query_inputs":[{"parameter":"payload","source_file":"query/input.js","source_sha256":hash,"control":"candidate_json_object"}]});
        assert!(resource_query_probe(&probe, &result, marker));
        for (pointer, value) in [
            (
                "/target_url",
                json!(format!(
                    "https://example.test/query/index.html?payload={marker}"
                )),
            ),
            ("/query_inputs/0/parameter", json!("other")),
            ("/query_inputs/0/source_sha256", json!("wrong")),
            ("/path", json!("other/index.html")),
            ("/query_inputs/0/control", json!("direct_helper")),
        ] {
            let mut changed = probe.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(
                !resource_query_probe(&changed, &result, marker),
                "{pointer}"
            );
        }
    }
    #[test]
    fn producer_snapshots_require_the_assigned_local_and_original_activation() {
        let hash = json!("e".repeat(64));
        let recipe = json!({"model_version":"producer-value-monitor-v1","result_expression":"result","producer_expression":"memo.get(key)","producer_site":{"start":{"line":2,"column":10},"end":{"line":2,"column":23}},"source_site":{"start":{"line":3,"column":0},"end":{"line":3,"column":14}},"function_header":{"start":{"line":1,"column":0},"end":{"line":1,"column":19}},"property_path":["template"]});
        let mut record = recipe.clone();
        record["model_version"] = json!("producer-value-observation-v1");
        for (key, value) in [
            ("source_sha256", hash.clone()),
            ("phase", json!("baseline")),
            ("side_effect_check", json!(true)),
            ("owner_is_proxy", json!(false)),
            ("accessors_invoked", json!(false)),
            ("location", json!({"lineNumber":3,"columnNumber":1})),
            (
                "function_location",
                json!({"lineNumber":1,"columnNumber":10}),
            ),
            (
                "value",
                json!({"value_type":"object","value_subtype":null,"truthy":true}),
            ),
            ("projection_status", json!("complete")),
            (
                "property_chain",
                json!([{"property":"template","state":{"value_type":"string","string_length":6,"truthy":true,"lookup_kind":"own_data","lookup_depth":0}}]),
            ),
        ] {
            record[key] = value;
        }
        let routes = json!({"producer_value_recipes":[recipe]});
        let site = json!({"verified_scripts":1,"producer_breakpoint_installs":1,"check_key":"test","producer_observations":[record]});
        assert_eq!(producer_proofs(&routes, &site, &hash).len(), 1);
        for (pointer, value) in [
            ("/phase", json!("synthetic_original_function")),
            ("/source_sha256", json!("wrong")),
            ("/result_expression", json!("memo.get(key)")),
            ("/function_location/lineNumber", json!(7)),
            ("/location/lineNumber", json!(2)),
            ("/value/value_subtype", json!("proxy")),
            ("/property_chain/0/state/truthy", json!(false)),
            ("/accessors_invoked", json!(true)),
            ("/property_chain/0/property", json!("other")),
        ] {
            let mut changed = site.clone();
            *changed["producer_observations"][0]
                .pointer_mut(pointer)
                .unwrap_or_else(|| panic!("missing {pointer}")) = value;
            assert!(
                producer_proofs(&routes, &changed, &hash).is_empty(),
                "{pointer}"
            );
        }
    }
    #[test]
    fn selection_snapshots_require_exact_recipe_key_and_native_descriptor_states() {
        let hash = json!("d".repeat(64));
        let range = json!({"start":{"line":0,"column":10},"end":{"line":0,"column":20}});
        let recipe = json!({"model_version":"computed-selection-monitor-v1","owner_expression":"items","key_expression":"index","source_site":range,"property_path":["type","template"]});
        let object = json!({"value_type":"object","value_subtype":null,"truthy":true,"lookup_kind":"own_data","lookup_depth":0,"prototype_chain_complete":false});
        let absent = json!({"value_type":"undefined","value_subtype":null,"truthy":false,"lookup_kind":"absent","lookup_depth":0,"prototype_chain_complete":true,"lookup_method":"explicit_null_prototype"});
        let record = json!({"model_version":"computed-selection-observation-v1","source_sha256":hash,"phase":"ordinary_caller_probe","side_effect_check":true,"owner_is_proxy":false,"accessors_invoked":false,"owner_expression":"items","key_expression":"index","source_site":range,"property_path":["type","template"],"location":{"lineNumber":0,"columnNumber":11},"key_type":"number","key_value":0,"property":"0","selected":object,"property_chain":[{"property":"type","state":object},{"property":"template","state":absent}],"projection_status":"complete","callback_target":null});
        let routes = json!({"computed_selection_recipes":[recipe]});
        let function = json!({"start":{"line":0,"column":0},"end":{"line":0,"column":5}});
        let site = json!({"verified_scripts":1,"selection_breakpoint_installs":1,"check_key":"test","selection_observations":[record]});
        assert_eq!(selection_proofs(&routes, &site, &hash, &function).len(), 1);
        for mode in [
            "key",
            "source",
            "phase",
            "getter",
            "path",
            "truthiness",
            "primitive",
        ] {
            let mut changed = site.clone();
            let r = &mut changed["selection_observations"][0];
            match mode {
                "key" => r["property"] = json!("1"),
                "source" => r["source_sha256"] = json!("other"),
                "phase" => r["phase"] = json!("synthetic_original_function"),
                "getter" => r["accessors_invoked"] = json!(true),
                "path" => r["property_chain"][0]["property"] = json!("other"),
                "truthiness" => r["selected"]["truthy"] = json!(false),
                _ => {
                    r["selected"] = json!({"value_type":"string","value_subtype":null,"string_length":1,"truthy":true,"lookup_kind":"own_data","lookup_depth":0})
                }
            }
            assert!(
                selection_proofs(&routes, &changed, &hash, &function).is_empty(),
                "{mode}"
            );
        }
    }
    #[test]
    fn corrupt_source_fragments_cannot_establish_packaged_caller_trust() {
        let mut value = fixture();
        let hash = json!("d".repeat(64));
        value["analysis"]["source_evidence_pool"] = json!({});
        value["analysis"]["security_findings"] = json!([{"rule_id":"html_sink","evidence":{"file":"x.js","line":1,"column":1},"validation":{"analyzed_text_sha256":hash,"caller_trust":{"model_version":"caller-trust-v1","analyzed_text_sha256":hash,"index_complete":true,"status":"closed_literal_callers","direct_caller_count":1,"blockers":[],"input_origins":["packaged_literal"],"routes":{"input_control":{"model_version":"source-evidence-ref-v1","sha256":"a".repeat(64)}}}}}]);
        validate(&mut value);
        assert_eq!(
            value["analysis"]["code_observations"][0]["validation"]["caller_validation"]["status"],
            "unresolved"
        );
        assert!(value["analysis"]["source_evidence_error"].is_string());
    }
    #[test]
    fn caller_summary_reference_round_trips_and_preserves_mismatched_data() {
        let source = json!({"model_version":"caller-trust-v1","analyzed_text_sha256":"d".repeat(64),"status":"unresolved","blockers":["open"],"routes":{"count":1},"lexical_blockers":[],"input_trace":[]});
        let mut summary = source.clone();
        for key in ["routes", "lexical_blockers", "input_trace"] {
            summary.as_object_mut().unwrap().remove(key);
        }
        let mut value = json!({"analysis":{"code_observations":[{"validation":{"caller_trust":source,"caller_validation":{"source_analysis":summary}}}]}});
        let original = value.clone();
        compact_caller_summaries(&mut value);
        let first = value.clone();
        compact_caller_summaries(&mut value);
        assert_eq!(value, first);
        let validation = &mut value["analysis"]["code_observations"][0]["validation"];
        assert_eq!(
            validation["caller_validation"]["source_analysis_ref"]["source_sha256"],
            validation["caller_trust"]["analyzed_text_sha256"]
        );
        validation["caller_validation"]["source_analysis"] = summary;
        validation["caller_validation"]
            .as_object_mut()
            .unwrap()
            .remove("source_analysis_ref");
        assert_eq!(value, original);
        let v = &mut value["analysis"]["code_observations"][0]["validation"];
        v["caller_validation"]["source_analysis"]["blockers"] = json!(["different"]);
        let before = value.clone();
        compact_caller_summaries(&mut value);
        assert_eq!(value, before);
    }
    #[test]
    fn namespace_compaction_preserves_observations_without_caller_data() {
        let original = json!({"analysis":{"code_observations":[{"rule_id":"other","validation":{"reason":"unchanged"}},{"rule_id":"legacy"}]}});
        let mut result = original.clone();
        compact_reference_audits(&mut result);
        assert_eq!(result, original);
    }
    #[test]
    fn namespace_audit_compaction_round_trips_and_is_idempotent() {
        let audit = json!({"model_version":"export-reference-audit-v1","namespace_reads":[{"property":"compile"}],"caller_count":7,"truncated":false});
        let original = json!({"analysis":{"code_observations":[{"validation":{"caller_trust":{"routes":{"input_control":{"api_inputs":[{"exports":["first"],"reference_audit":audit},{"exports":["second"],"reference_audit":audit}]}}}}}]}});
        let mut compact = original.clone();
        compact_reference_audits(&mut compact);
        assert_eq!(
            compact["analysis"]["reference_audits"]
                .as_object()
                .unwrap()
                .len(),
            1
        );
        let first = compact.clone();
        compact_reference_audits(&mut compact);
        assert_eq!(compact, first);
        let pool = compact["analysis"]["reference_audits"].clone();
        for api in compact["analysis"]["code_observations"][0]["validation"]["caller_trust"]
            ["routes"]["input_control"]["api_inputs"]
            .as_array_mut()
            .unwrap()
        {
            let id = api["reference_audit_ref"]["sha256"].as_str().unwrap();
            api["reference_audit"] = pool[id].clone();
            api.as_object_mut().unwrap().remove("reference_audit_ref");
        }
        compact["analysis"]
            .as_object_mut()
            .unwrap()
            .remove("reference_audits");
        assert_eq!(compact, original);
    }
    #[test]
    fn canonical_site_compaction_is_lossless_and_refuses_ambiguous_keys() {
        let site = json!({"model_version":"original-callsite-v1","check_key":"key","source_sha256":"a".repeat(64),"predicate_observations":[{"condition_satisfied":false}]});
        let original = json!({"chrome_probe":{"security_validation":{"original_sites":{"checks":[site]}}},"analysis":{"code_observations":[{"validation":{"runtime_test":{"check_key":site["check_key"],"source_sha256":site["source_sha256"],"original_site":site}}},{"validation":{"status":"resolved_input"}}]}});
        let mut value = original.clone();
        compact_original_sites(&mut value);
        let record = &value["analysis"]["code_observations"][0]["validation"]["runtime_test"];
        assert!(record["original_site"].is_null());
        assert_eq!(
            runtime_record(record, &value["chrome_probe"]["security_validation"])["original_site"],
            site
        );
        assert!(value["analysis"]["code_observations"][1]["validation"]
            .get("runtime_test")
            .is_none());
        let mut ambiguous = original.clone();
        ambiguous["chrome_probe"]["security_validation"]["original_sites"]["checks"] =
            json!([site, site]);
        compact_original_sites(&mut ambiguous);
        assert_eq!(ambiguous["analysis"], original["analysis"]);
        let mut changed = original.clone();
        changed["analysis"]["code_observations"][0]["validation"]["runtime_test"]
            ["original_site"]["extra"] = json!("retained");
        compact_original_sites(&mut changed);
        assert_eq!(
            changed["analysis"]["code_observations"][0]["validation"]["runtime_test"]
                ["original_site"]["extra"],
            "retained"
        );
    }
    #[test]
    fn property_owner_join_requires_matching_source_owner_and_descriptors() {
        let span = json!({"start":{"line":0,"column":1},"end":{"line":0,"column":20}});
        let recipe = json!({"model_version":"property-write-monitor-v1","owner_expression":"component","property":"template","value_expression":"container.innerHTML","source_site":span});
        let descriptor = json!({"lookup_kind":"own_data","lookup_depth":0,"own_data_property":true,"value_type":"string","string_length":0,"truthy":false});
        let write = json!({"model_version":"property-write-observation-v1","session_id":"native-session","phase":"baseline","source_sha256":"c".repeat(64),"location":{"lineNumber":0,"columnNumber":2},"source_site":span,"owner_expression":"component","property":"template","value_expression":"container.innerHTML","owner_is_proxy":false,"accessors_invoked":false,"side_effect_check":true,"property_snapshot":descriptor});
        let matched = json!({"model_version":"property-owner-match-v1","session_id":"native-session","phase":"baseline","source_sha256":"c".repeat(64),"write_index":0,"guard_index":0,"same_object":true,"comparison":"native_reference_equality","property":"template","owner_is_proxy":false,"accessors_invoked":false,"side_effect_check":true,"current":descriptor});
        let routes = json!({"property_write_recipes":[recipe]});
        let site = json!({"verified_scripts":1,"write_breakpoint_installs":1,"write_observations":[write],"owner_matches":[matched],"guard_observations":[{"session_id":"native-session"}]});
        let guards = vec![json!({"index":0})];
        let hash = json!("c".repeat(64));
        assert_eq!(
            property_owner_proofs(&routes, &site, &hash, &guards).len(),
            1
        );
        for (key, value) in [
            ("same_object", json!(false)),
            ("phase", json!("synthetic_original_function")),
            ("source_sha256", json!("d".repeat(64))),
            ("guard_index", json!(1)),
            ("accessors_invoked", json!(true)),
        ] {
            let mut invalid = site.clone();
            invalid["owner_matches"][0][key] = value;
            assert!(property_owner_proofs(&routes, &invalid, &hash, &guards).is_empty());
        }
        let mut invalid = site.clone();
        invalid["write_observations"][0]["owner_expression"] = "other".into();
        assert!(property_owner_proofs(&routes, &invalid, &hash, &guards).is_empty());
        let mut invalid = site.clone();
        invalid["owner_matches"][0]["current"]["truthy"] = true.into();
        assert!(property_owner_proofs(&routes, &invalid, &hash, &guards).is_empty());
        assert!(property_owner_proofs(&routes, &site, &hash, &[]).is_empty());
    }
    #[test]
    fn caller_predicate_requires_source_recipe_and_native_boolean_consistency() {
        let (mut observation, result) = caller_fixture();
        let recipe = json!({"model_version":"caller-predicate-v1","expression":"input","condition":"(input)","required_truthy":true,"source_site":{"start":{"line":4,"column":0},"end":{"line":4,"column":20}},"call_site":{"start":{"line":4,"column":21},"end":{"line":4,"column":40}}});
        observation["validation"]["caller_trust"]["routes"] =
            json!({"model_version":"caller-routes-v2","predicate_recipes":[recipe]});
        let site = &mut observation["validation"]["runtime_test"]["original_site"];
        site["verified_scripts"] = json!(1);
        site["predicate_breakpoint_installs"] = json!(1);
        site["predicate_observations"] = json!([{"model_version":"caller-predicate-observation-v1","phase":"ordinary_caller_probe","source_sha256":"c".repeat(64),"location":{"lineNumber":4,"columnNumber":5},"source_site":recipe["source_site"],"call_site":recipe["call_site"],"expression":"input","condition":"(input)","required_truthy":true,"lexical_binding":true,"side_effect_check":true,"value_type":"undefined","truthy":false,"condition_satisfied":false}]);
        let proof = |o: &Value| {
            caller_result(o, &result, true, true)["caller_predicates"]["observations"].clone()
        };
        assert_eq!(proof(&observation)[0]["blocks_call"], true);
        for (field, value) in [
            ("condition_satisfied", json!(true)),
            ("source_sha256", json!("d".repeat(64))),
            ("expression", json!("other")),
            ("phase", json!("synthetic_original_function")),
            ("side_effect_check", json!(false)),
        ] {
            let mut wrong = observation.clone();
            wrong["validation"]["runtime_test"]["original_site"]["predicate_observations"][0]
                [field] = value;
            assert_eq!(proof(&wrong), json!([]), "{field}");
        }
    }
    #[test]
    fn guard_v2_checks_absence_prototypes_and_boolean_consistency() {
        let base = json!({"model_version":"caller-guard-observation-v2","owner_is_proxy":false,"accessors_invoked":false,"lookup_kind":"absent","lookup_depth":1,"prototype_chain_complete":true,"lookup_method":"native_inherited_descriptors","inherited_descriptors_checked":true,"own_data_property":false,"value_type":"undefined","truthy":false,"clause_satisfied":true,"condition_satisfied":true});
        assert!(guard_measurement_valid(&base));
        for (key, value) in [
            ("prototype_chain_complete", json!(false)),
            ("lookup_depth", json!(4)),
            ("owner_is_proxy", json!(true)),
            ("accessors_invoked", json!(true)),
            ("truthy", json!(true)),
            ("clause_satisfied", json!(false)),
        ] {
            let mut wrong = base.clone();
            wrong[key] = value;
            assert!(!guard_measurement_valid(&wrong), "{key}");
        }
        let mut inherited = base.clone();
        inherited["lookup_kind"] = json!("prototype_data");
        inherited["value_type"] = json!("function");
        inherited["truthy"] = json!(true);
        inherited["clause_satisfied"] = json!(false);
        inherited["condition_satisfied"] = json!(false);
        assert!(guard_measurement_valid(&inherited));
        inherited["condition_satisfied"] = json!(true);
        assert!(!guard_measurement_valid(&inherited));
        let mut null = base.clone();
        null["lookup_kind"] = json!("own_data");
        null["lookup_depth"] = json!(0);
        null["own_data_property"] = json!(true);
        null["value_type"] = json!("object");
        null["value_subtype"] = json!("null");
        assert!(guard_measurement_valid(&null));
        // A true property clause can coexist with a false full conjunction.
        null["condition_satisfied"] = json!(false);
        assert!(guard_measurement_valid(&null));
    }
    #[test]
    fn original_site_reference_requires_unique_matching_key_and_source() {
        let site = json!({"model_version":"original-callsite-v1","check_key":"sink:source.js:1:2","source_sha256":"c".repeat(64),"guard_observations":[{"own_data_property":true}]});
        let reference = json!({"model_version":"original-site-reference-v1","check_key":site["check_key"],"source_sha256":site["source_sha256"]});
        let record = json!({"check_key":site["check_key"],"source_sha256":site["source_sha256"],"original_site_ref":reference});
        let mut runtime = json!({"original_sites":{"checks":[site]}});
        assert_eq!(runtime_record(&record, &runtime)["original_site"], site);
        runtime["original_sites"]["checks"] = json!([site, site]);
        assert!(runtime_record(&record, &runtime)["original_site"].is_null());
        runtime["original_sites"]["checks"] = json!([site]);
        runtime["original_sites"]["checks"][0]["source_sha256"] = json!("d".repeat(64));
        assert!(runtime_record(&record, &runtime)["original_site"].is_null());
        runtime["original_sites"]["checks"] = json!([site]);
        let mut wrong = record.clone();
        wrong["original_site_ref"]["check_key"] = json!("different");
        assert!(runtime_record(&wrong, &runtime)["original_site"].is_null());
    }
    #[test]
    fn caller_guard_proof_is_scoped_and_rejects_getters_proxies_or_forced_cases() {
        let (mut observation, result) = caller_fixture();
        observation["validation"]["runtime_test"]["original_site"]["caller_witnesses"] = json!([]);
        let recipe = json!({"model_version":"caller-guard-v1","owner_expression":"model","property":"prepared","required":"falsy","pure_conjunction":true,"source_site":{"start":{"line":4,"column":0},"end":{"line":4,"column":30}},"call_site":{"start":{"line":4,"column":32},"end":{"line":4,"column":40}}});
        observation["validation"]["caller_trust"]["routes"] =
            json!({"model_version":"caller-routes-v2","guard_recipes":[recipe]});
        let site = &mut observation["validation"]["runtime_test"]["original_site"];
        site["verified_scripts"] = json!(1);
        site["guard_breakpoint_installs"] = json!(1);
        site["guard_observations"] = json!([{"model_version":"caller-guard-observation-v1","phase":"baseline","source_sha256":"c".repeat(64),"location":{"lineNumber":4,"columnNumber":3},"source_site":recipe["source_site"],"call_site":recipe["call_site"],"owner_expression":"model","property":"prepared","required":"falsy","pure_conjunction":true,"own_data_property":true,"owner_is_proxy":false,"value_type":"function","clause_satisfied":false}]);
        let count = |o: &Value| {
            items(
                &caller_result(o, &result, true, true)["caller_guards"],
                "observations",
            )
            .len()
        };
        assert_eq!(count(&observation), 1);
        assert_eq!(
            caller_result(&observation, &result, true, true)["status"],
            "unresolved"
        );
        for (field, value) in [
            ("own_data_property", json!(false)),
            ("owner_is_proxy", json!(true)),
            ("value_type", json!("object")),
            ("clause_satisfied", json!(true)),
            ("pure_conjunction", json!(false)),
            ("phase", json!("synthetic_original_function")),
            ("source_sha256", json!("d".repeat(64))),
        ] {
            let mut invalid = observation.clone();
            invalid["validation"]["runtime_test"]["original_site"]["guard_observations"][0]
                [field] = value;
            assert_eq!(count(&invalid), 0, "{field}");
        }
        let condition = "(!model.prepared)";
        observation["validation"]["caller_trust"]["routes"]["guard_recipes"][0]["condition"] =
            json!(condition);
        let record = &mut observation["validation"]["runtime_test"]["original_site"]
            ["guard_observations"][0];
        for (field, value) in [
            ("model_version", json!("caller-guard-observation-v2")),
            ("condition", json!(condition)),
            ("condition_satisfied", json!(false)),
            ("lookup_kind", json!("own_data")),
            ("lookup_depth", json!(0)),
            ("accessors_invoked", json!(false)),
            ("truthy", json!(true)),
        ] {
            record[field] = value;
        }
        assert_eq!(count(&observation), 1);
        let accepted = caller_result(&observation, &result, true, true);
        assert_eq!(
            accepted["caller_guards"]["observations"][0]["model_version"],
            "caller-guard-reference-v1"
        );
        assert_eq!(accepted["caller_guards"]["observations"][0]["index"], 0);
        observation["validation"]["runtime_test"]["original_site"]["site_breakpoint_installs"] = json!(1);
        let accepted = caller_result(&observation, &result, true, true);
        assert!(accepted["reason"].as_str().unwrap().contains("1 measured caller conditions excluded this path"));
        assert_eq!(accepted["status"], "unresolved");
        observation["validation"]["runtime_test"]["original_site"]["guard_observations"][0]
            ["condition"] = json!("(!other.prepared)");
        assert_eq!(count(&observation), 0);
    }
    #[test]
    fn startup_sink_hits_remain_distinct_from_ordinary_input_probes() {
        let (mut observation, result) = caller_fixture();
        let site = &mut observation["validation"]["runtime_test"]["original_site"];
        site["caller_witnesses"] = json!([]);
        site["verified_scripts"] = json!(1);
        site["site_breakpoint_installs"] = json!(1);
        site["hits"] = json!([{"phase":"baseline"},{"phase":"synthetic_original_function"}]);
        let caller = caller_result(&observation, &result, true, true);
        assert_eq!(caller["status"], "unresolved");
        assert_eq!(caller["path_execution"]["source_site_hits"], 1);
        assert_eq!(caller["path_execution"]["startup_source_site_hits"], 1);
        assert_eq!(caller["path_execution"]["ordinary_source_site_hits"], 0);
        assert_eq!(caller["runtime_attempts"]["source_site_hits"], 0);
        assert!(caller["reason"].as_str().unwrap().contains("during startup"));
    }
    #[test]
    fn original_constructor_outcome_requires_function_identity_and_original_source_frames() {
        let cases=["literal_template","DOM_element_template","DOM_selector_template"].into_iter().map(|test|json!({"test":test,"mode":"synthetic_original_function","exception":{"name":"EvalError","message":"unsafe-eval denied","stack":[{"url":"chrome-extension://test/unit.js","line":2,"column":8}]}})).collect::<Vec<_>>();
        let mut observation = json!({"rule_id":"dynamic_code","evidence":{"file":"unit.js","line":3,"column":6},"validation":{"analyzed_text_sha256":"c".repeat(64),"source_context":{"function":{"start":{"line":2,"column":0},"end":{"line":2,"column":80}},"source_site":{"start":{"line":2,"column":5},"end":{"line":2,"column":25}}},
            "runtime_test":{"original_site":{"check_key":"dynamic_code:unit.js:3:6","model_version":"original-callsite-v1","source_sha256":"c".repeat(64),"verified_scripts":1,"captures":1,"function_identity_verified":true,"function_location":{"lineNumber":2,"columnNumber":1},"replays":cases}}}});
        assert_eq!(
            followup(&observation, "test")["constructor_blocked_at_original_site"],
            true
        );
        assert_eq!(followup(&observation, "test")["input_trust"], "unresolved");
        observation["validation"]["runtime_test"]["original_site"]["replays"][0]["exception"]
            ["stack"][0]["column"] = json!(99);
        assert_eq!(
            followup(&observation, "test")["constructor_blocked_at_original_site"],
            false
        );
        observation["validation"]["runtime_test"]["original_site"]["function_identity_verified"] =
            json!(false);
        assert_eq!(
            followup(&observation, "test")["original_function_tested"],
            false
        );
    }
    fn fixture() -> Value {
        let id = "a".repeat(32);
        let hash = "b".repeat(64);
        json!({"acquisition":{"sha256":hash},"analysis":{"sha256":hash,"extension_id":id,"signature_verified":true,"webstore_proof_verified":true,"security_findings":[]},
          "chrome_probe":{"schema_version":1,"mode":"offline_real_chrome","source_extension_id":id,"extension_id_in_sandbox":id,"archive_sha256":hash,
          "extension_id_matches_source":true,"extension_enabled":true,"signature_verified":true,"webstore_proof_verified":true,
          "temporary_crx_retained":false,"network_interfaces":["lo"],"network_probe":{"connected":false,"error":"ENETUNREACH"},
          "host_home_visible":false,"system_write_blocked":true,"network_checks":{"udp_literal_ip":{"sent":false,"error":"ENETUNREACH"},"external_dns":{"resolved":false}},
          "memory_cap_bytes":2147483648u64,"chrome_sandbox_status":"PID namespaces\tYes\nNetwork namespaces\tYes\nSeccomp-BPF sandbox\tYes\nYou are adequately sandboxed.",
          "analysis_started_at_ms":1,"analysis_completed_at_ms":2,
          "targets":[{"id":"extension-worker","url":format!("chrome-extension://{id}/worker.js")}],
          "requests":[{"target_id":"extension-worker","url":"http://endpoint.example.test/","status":null,"error":"net::ERR_INTERNET_DISCONNECTED","method":"GET"}]}})
    }
    #[test]
    fn native_api_evidence_rejects_wrong_source_origin_fixture_scope_and_cleanup() {
        let hash="a".repeat(64);let url=format!("http://127.0.0.1:12345/__crx_native_main/{}","b".repeat(32));
        let mut result=fixture();result["chrome_probe"]["fixture_url"]=json!("http://127.0.0.1:12345/");
        let observation=json!({"rule_id":"main_world","validation":{"recipe":{"kind":"main_world_api","world":"MAIN","api":"scripting.executeScript","source_call_sha256":hash}}});
        let record=json!({"test_id":"main_world_api","status":"inconclusive","actual":{
            "model_version":"native-api-control-v1","api":"scripting.executeScript","extension_origin":format!("chrome-extension://{}","a".repeat(32)),
            "fixture_url":url,"source_hash_verified":true,"source_call_sha256":hash,"fixture_only":true,"availability_checked":true,
            "api_available":true,"native_api_attempted":true,"original_call_executed":false,"caller_authorization_tested":false,"source_arguments_evaluated":false,"cleanup_verified":true}});
        assert!(native_api_proof(&record,&observation,&result));assert!(!native_api_controls(&record));
        for (field,value) in [("extension_origin",json!("chrome-extension://wrong")),("fixture_url",json!("https://example.test/")),
            ("fixture_url",json!(url.replace("12345","12346"))),("source_call_sha256",json!("c".repeat(64))),
            ("original_call_executed",json!(true)),("caller_authorization_tested",json!(true)),("source_arguments_evaluated",json!(true)),
            ("source_hash_verified",json!(false)),("cleanup_verified",json!(false)),("native_api_attempted",json!(false))] {
            let mut bad=record.clone();bad["actual"][field]=value;assert!(!native_api_proof(&bad,&observation,&result),"{field}");
        }
        let mut bad=record.clone();bad["status"]=json!("confirmed");assert!(!native_api_proof(&bad,&observation,&result));
        let mut bad=observation.clone();bad["validation"]["recipe"]["world"]=json!("ISOLATED");assert!(!native_api_proof(&record,&bad,&result));
    }
    #[test]
    fn confirms_only_the_attributed_blocked_plaintext_attempt() {
        let mut value = fixture();
        validate(&mut value);
        assert_eq!(
            value["analysis"]["security_findings"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            value["analysis"]["security_findings"][0]["validation"]["status"],
            "confirmed"
        );
        for (field, replacement) in [
            ("archive_sha256", json!("c".repeat(64))),
            ("system_write_blocked", json!(false)),
        ] {
            let mut invalid = fixture();
            invalid["chrome_probe"][field] = replacement;
            validate(&mut invalid);
            assert_eq!(invalid["analysis"]["security_findings"], json!([]));
        }
    }
    #[test]
    fn excludes_page_traffic_and_unobserved_static_urls() {
        let mut value = fixture();
        value["chrome_probe"]["requests"][0]["target_id"] = json!("fixture-page");
        value["analysis"]["security_findings"] =
            json!([{"rule_id":"plaintext_request","evidence":{"file":"dead-code.js"}}]);
        validate(&mut value);
        assert_eq!(value["analysis"]["security_findings"], json!([]));
        assert_eq!(value["finding_validation"]["unresolved_checks"], 1);
    }

    fn runtime_fixture(status: &str) -> Value {
        let mut value = fixture();
        value["analysis"]["security_findings"] = json!([{"rule_id":"html_sink","evidence":{"file":"different.js","line":3,"column":8},"validation":{"status":"awaiting_runtime","analyzed_text_sha256":"c".repeat(64)}}]);
        value["chrome_probe"]["security_validation"] = json!({"model_version":"security-validators-v1","archive_sha256":"b".repeat(64),"controls":{"ordinary_page_codegen":{"allowed":true}},"checks":[{"check_key":"html_sink:different.js:3:8","source_sha256":"c".repeat(64),"executed":true,"status":status,"actual":{"tested":true},"reason":"Bounded control test"}]});
        value
    }
    #[test]
    fn native_proof_failure_cannot_count_as_a_completed_test() {
        let mut value=runtime_fixture("inconclusive");value["chrome_probe"]["fixture_url"]=json!("http://127.0.0.1:12345/");
        let observation=&mut value["analysis"]["security_findings"][0];observation["rule_id"]=json!("main_world");
        observation["validation"]["recipe"]=json!({"kind":"main_world_api","world":"MAIN","api":"scripting.executeScript","source_call_sha256":"e".repeat(64)});
        let r=&mut value["chrome_probe"]["security_validation"]["checks"][0];r["check_key"]=json!("main_world:different.js:3:8");r["test_id"]=json!("main_world_api");
        r["actual"]=json!({"model_version":"native-api-control-v1","api":"scripting.executeScript","extension_origin":format!("chrome-extension://{}","a".repeat(32)),
            "fixture_url":format!("http://127.0.0.1:12345/__crx_native_main/{}","b".repeat(32)),"source_hash_verified":true,"source_call_sha256":"e".repeat(64),
            "fixture_only":true,"availability_checked":true,"api_available":true,"native_api_attempted":true,"original_call_executed":false,"caller_authorization_tested":false,"source_arguments_evaluated":false,"cleanup_verified":true});
        let original=value.clone();validate(&mut value);assert_eq!(value["finding_validation"]["tested_checks"],1);
        let mut invalid=original.clone();invalid["chrome_probe"]["security_validation"]["checks"][0]["actual"]["source_call_sha256"]=json!("f".repeat(64));
        validate(&mut invalid);assert_eq!(invalid["finding_validation"]["tested_checks"],0);assert_eq!(invalid["finding_validation"]["unable_to_test_checks"],1);
        let mut exaggerated=original;exaggerated["chrome_probe"]["security_validation"]["checks"][0]["status"]=json!("validated_control");
        validate(&mut exaggerated);assert_eq!(exaggerated["finding_validation"]["validated_controls"],0);assert_eq!(exaggerated["finding_validation"]["tested_checks"],1);
    }
    #[test]
    fn bounded_html_proofs_are_rechecked_and_never_authorize_a_caller() {
        let expression="flag?'Fixed':'Other'";
        let mut parser=tree_sitter::Parser::new();parser.set_language(&tree_sitter_javascript::LANGUAGE.into()).unwrap();
        let tree=parser.parse(expression,None).unwrap();let input=tree.root_node().named_child(0).unwrap().named_child(0).unwrap();
        let proof=crx_local_host::input_language::inspect(input,expression,|_|None).unwrap();
        let mut value=fixture();
        value["analysis"]["security_findings"]=json!([{"rule_id":"html_sink","evidence":{"file":"renamed.js","line":1,"column":1},"validation":{
            "analyzed_text_sha256":"c".repeat(64),"source_context":{"input_expression":expression},"caller_trust":{
                "model_version":"caller-trust-v1","analyzed_text_sha256":"c".repeat(64),"index_complete":true,"status":"unresolved","html_input_language":proof}}}]);
        validate(&mut value);
        assert_eq!(value["finding_validation"]["resolved_inputs"],1);
        assert_eq!(value["finding_validation"]["caller_trust_resolved"],0);
        assert_eq!(value["finding_validation"]["caller_trust_constrained"],1);
        assert_eq!(value["analysis"]["code_observations"][0]["validation"]["caller_validation"]["status"],"bounded_input");
        value["analysis"]["code_observations"][0]["validation"]["caller_trust"]["html_input_language"]["expression"]=json!("external");
        validate(&mut value);
        assert_eq!(value["finding_validation"]["resolved_inputs"],0,"A stale resolved status must not survive a changed proof");
    }
    #[test]
    fn a_scoped_control_is_evidence_without_clearing_input_trust() {
        let mut value = runtime_fixture("validated_control");
        validate(&mut value);
        assert_eq!(value["finding_validation"]["runtime_checks_executed"], 1);
        assert_eq!(value["finding_validation"]["validated_controls"], 1);
        assert_eq!(value["finding_validation"]["unresolved_checks"], 1);
        assert_eq!(value["finding_validation"]["tested_checks"], 1);
        value["chrome_probe"]["archive_sha256"] = json!("d".repeat(64));
        validate(&mut value);
        assert_eq!(value["finding_validation"]["tested_checks"], 0);
        assert_eq!(value["finding_validation"]["unable_to_test_checks"], 1);
    }
    #[test]
    fn data_flow_controls_never_become_original_execution_or_confirmed_issues() {
        let mut value = runtime_fixture("validated_fact");
        value["chrome_probe"]["requests"] = json!([]);
        value["analysis"]["security_findings"][0]["rule_id"] = json!("sensitive_storage");
        let check = &mut value["chrome_probe"]["security_validation"]["checks"][0];
        check["check_key"] = json!("sensitive_storage:different.js:3:8");
        check["test_id"] = json!("owasp_data_flow");
        check["actual"] = json!({"primitive":"storage_write_read_remove","cleanup_verified":true,"source_hash_verified":true,"code_evaluated":false,"positive_control":true,"negative_control":true,"synthetic_canary":true,"real_sensitive_values_read":false,"original_call_executed":false,"caller_authorization_tested":false});
        let original = value.clone();
        validate(&mut value);
        assert_eq!(
            value["analysis"]["code_observations"][0]["validation"]["status"],
            "validated_control"
        );
        assert_eq!(value["finding_validation"]["confirmed_findings"], 0);
        for field in ["cleanup_verified", "positive_control", "negative_control"] {
            let mut bad = original.clone();
            bad["chrome_probe"]["security_validation"]["checks"][0]["actual"][field] = json!(false);
            validate(&mut bad);
            assert_eq!(
                bad["analysis"]["code_observations"][0]["validation"]["status"],
                "inconclusive"
            );
            assert_eq!(bad["finding_validation"]["confirmed_findings"], 0);
        }
    }
    #[test]
    fn unsupported_and_failed_tests_keep_their_unavailable_reason() {
        for executed in [false, true] {
            let mut value = runtime_fixture("inconclusive");
            let check = &mut value["chrome_probe"]["security_validation"]["checks"][0];
            check["executed"] = json!(executed);
            check["actual"] = Value::Null;
            check["reason"] = json!("Unsupported source shape or replay failure");
            validate(&mut value);
            let validation = &value["analysis"]["code_observations"][0]["validation"];
            assert_eq!(validation["test_status"], "unable_to_test");
            assert_eq!(
                validation["test_note"],
                "Unsupported source shape or replay failure"
            );
            assert_eq!(value["finding_validation"]["unable_to_test_checks"], 1);
        }
    }
    #[test]
    fn runtime_proof_requires_unique_source_archive_and_control_agreement() {
        let mut wrong_source = runtime_fixture("validated_fact");
        wrong_source["chrome_probe"]["security_validation"]["checks"][0]["source_sha256"] =
            json!("d".repeat(64));
        let mut wrong_archive = runtime_fixture("validated_fact");
        wrong_archive["chrome_probe"]["security_validation"]["archive_sha256"] =
            json!("e".repeat(64));
        let mut failed_control = runtime_fixture("validated_fact");
        failed_control["chrome_probe"]["security_validation"]["controls"]
            ["ordinary_page_codegen"]["allowed"] = json!(false);
        let mut duplicated = runtime_fixture("validated_fact");
        let same = duplicated["chrome_probe"]["security_validation"]["checks"][0].clone();
        duplicated["chrome_probe"]["security_validation"]["checks"]
            .as_array_mut()
            .unwrap()
            .push(same);
        for mut value in [wrong_source, wrong_archive, failed_control, duplicated] {
            validate(&mut value);
            assert_eq!(
                value["finding_validation"]["validated_configuration_facts"],
                0
            );
            assert_eq!(value["finding_validation"]["runtime_checks_executed"], 0);
        }
    }
    #[test]
    fn a_validation_phase_external_response_rejects_dynamic_proof() {
        let mut value = runtime_fixture("validated_fact");
        value["chrome_probe"]["security_validation"]["request_events"] =
            json!([{"url":"https://outside.example.test/","status":200}]);
        assert!(
            crate::dynamic::validate(&value["chrome_probe"], &"a".repeat(32), &"b".repeat(64))
                .is_err()
        );
        validate(&mut value);
        assert_eq!(value["finding_validation"]["runtime_checks_executed"], 0);
    }
    #[test]
    fn decoder_finding_requires_a_passed_baseline_and_reproduced_failure() {
        let mut value = runtime_fixture("confirmed");
        value["chrome_probe"]["requests"] = json!([]);
        value["chrome_probe"]["security_validation"]["checks"][0]["test_id"] =
            json!("dom_decoder_replay");
        value["chrome_probe"]["security_validation"]["checks"][0]["actual"] = json!({"attribute_baseline_passed":true,"attribute_boundary_failures":[{"elements":2}]});
        let mut failed_baseline = value.clone();
        failed_baseline["chrome_probe"]["security_validation"]["checks"][0]["actual"]
            ["attribute_baseline_passed"] = json!(false);
        validate(&mut value);
        validate(&mut failed_baseline);
        assert_eq!(
            value["analysis"]["security_findings"][0]["rule_id"],
            "decoder_attribute_boundary"
        );
        assert_eq!(failed_baseline["analysis"]["security_findings"], json!([]));
        assert_eq!(
            failed_baseline["finding_validation"]["unresolved_checks"],
            1
        );
    }
}
