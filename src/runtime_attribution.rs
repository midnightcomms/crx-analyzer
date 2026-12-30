//! Conservative automatic error attribution from offline observations. Error
//! origin and environmental trigger are separate claims; correlation is not
//! upgraded to causality by this module.
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const MODEL: &str = "runtime-attribution-v2";

fn values<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn summary(error: &Value) -> &str {
    error["message"]
        .as_str()
        .unwrap_or("Unknown runtime error")
        .lines()
        .next()
        .unwrap_or("")
}
fn source(error: &Value, id: &str) -> Value {
    if error["source"]["file"].is_string() {
        return error["source"].clone();
    }
    static STACK: OnceLock<Regex> = OnceLock::new();
    let pattern = STACK.get_or_init(|| {
        Regex::new(r"chrome-extension://([a-p]{32})/([^\s)]+):(\d+):(\d+)").unwrap()
    });
    if let Some(found) = pattern.captures(error["message"].as_str().unwrap_or("")) {
        if &found[1] == id {
            return json!({"file":&found[2],"line":found[3].parse::<u64>().unwrap_or(0),"column":found[4].parse::<u64>().unwrap_or(0)});
        }
    }
    json!(null)
}
fn key(error: &Value, id: &str) -> String {
    format!(
        "{}|{}",
        summary(error),
        source(error, id)["file"].as_str().unwrap_or("")
    )
}

pub fn review(result: &Value) -> Value {
    let probe = &result["chrome_probe"];
    let id = result["analysis"]["extension_id"].as_str().unwrap_or("");
    let hash = result["acquisition"]["sha256"].as_str().unwrap_or("");
    let errors = values(probe, "runtime_errors");
    let mut groups: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for error in errors {
        groups.entry(key(error, id)).or_default().push(error);
    }
    let comparison = &probe["comparison_run"];
    let peer = &comparison["probe"];
    let comparable = comparison["status"] == "completed"
        && peer["archive_sha256"] == hash
        && peer["source_extension_id"] == id
        && peer["extension_id_matches_source"] == true
        && peer["runtime_errors_truncated"] != true
        && probe["runtime_errors_truncated"] != true
        && !values(peer, "context_health")
            .iter()
            .any(|item| item["status"] == "unresponsive");
    let mut findings = Vec::new();
    for (signature, events) in groups.iter().take(10) {
        let error = events[0];
        let text = summary(error);
        let lower = text.to_ascii_lowercase();
        let src = source(error, id);
        let origin = error["origin"].as_str().unwrap_or(if src.is_object() {
            "extension"
        } else {
            "unknown"
        });
        let observation = values(probe, "exception_observations")
            .iter()
            .rev()
            .find(|item| {
                item["summary"].as_str() == Some(text)
                    && item["target_id"].is_string()
                    && item["target_id"] == error["target_id"]
                    && item["elapsed_ms"].as_u64().unwrap_or(0)
                        <= error["elapsed_ms"].as_u64().unwrap_or(u64::MAX)
            });
        let elapsed = observation
            .and_then(|item| item["elapsed_ms"].as_u64())
            .or_else(|| error["elapsed_ms"].as_u64());
        let preceding = values(probe, "requests")
            .iter()
            .filter(|request| {
                let offline = request["error"].as_str().is_some_and(|error| {
                    error.contains("INTERNET_DISCONNECTED") || error.contains("ENETUNREACH")
                });
                let context =
                    error["target_id"].is_string() && error["target_id"] == request["target_id"];
                let timed = match (elapsed, request["failed_elapsed_ms"].as_u64()) {
                    (Some(event), Some(request)) => request <= event && event - request <= 3000,
                    _ => false,
                };
                offline && context && timed
            })
            .count();
        let peer_count = if comparable {
            Some(
                values(peer, "runtime_errors")
                    .iter()
                    .filter(|error| key(error, id) == *signature)
                    .count(),
            )
        } else {
            None
        };
        let null_fields = observation
            .map(|item| {
                values(item, "receiver_fields")
                    .iter()
                    .filter(|field| field["state"] == "null" || field["state"] == "undefined")
                    .filter_map(|field| field["name"].as_str())
                    .take(8)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut explanation = String::new();
        let (classification, trigger, confidence) = if origin == "monitor" {
            explanation
                .push_str("The monitoring driver failed. This may leave gaps in the report.");
            ("monitoring limitation", "monitoring driver", "high")
        } else if lower.contains("internet_disconnected")
            || lower.contains("enetunreach")
            || ((lower.contains("failed to fetch") || lower.contains("networkerror"))
                && preceding > 0)
        {
            explanation.push_str("Offline error text was recorded. Connections were blocked during the test; a causal link to this exception has not been validated.");
            (
                "offline error text recorded",
                "Unresolved; offline error text recorded",
                if lower.contains("internet_disconnected") {
                    "high"
                } else {
                    "medium"
                },
            )
        } else if lower.contains("permission")
            || lower.contains("cannot access a chrome://")
            || lower.contains("refused to evaluate")
            || lower.contains("content security policy")
        {
            explanation.push_str("The exception text mentions a permission or policy restriction. Its trigger has not been validated.");
            (
                "policy error text recorded",
                "Unresolved; policy error text recorded",
                "medium",
            )
        } else if origin == "extension"
            && (lower.contains("cannot read properties of null")
                || lower.contains("cannot read properties of undefined")
                || lower.contains("is not defined")
                || lower.starts_with("syntaxerror")
                || lower.contains("is not a function"))
        {
            explanation.push_str("Extension code accessed an invalid value, called a missing function, or used an undefined symbol. The cause is still unknown.");
            if !null_fields.is_empty() {
                explanation.push_str(&format!(
                    " Receiver fields with null or undefined values: {}.",
                    null_fields.join(", ")
                ));
            }
            if preceding > 0 {
                explanation.push_str(" Blocked requests preceded the error in the same Chrome context. No causal connection was established.");
            }
            (
                "exception recorded in extension source",
                if peer_count == Some(0) {
                    "No repeat after delay; cause unknown"
                } else {
                    "Unknown"
                },
                if peer_count == Some(0) {
                    "medium"
                } else {
                    "high for code origin; low for trigger"
                },
            )
        } else {
            explanation.push_str("The cause is unknown. The source location, Chrome context and replay results are available below.");
            ("unresolved runtime error", "unresolved", "low")
        };
        if let Some(count) = peer_count {
            explanation.push_str(&format!(
                " First run: {} events. Delayed replay: {count} events.",
                events.len()
            ));
        }
        let evidence = if let Some(file) = src["file"].as_str() {
            format!("{file}:{}:{}", src["line"], src["column"])
        } else {
            error["context"]
                .as_str()
                .unwrap_or("No packaged source location")
                .into()
        };
        findings.push(json!({"title":text,"classification":classification,"origin":origin,"trigger":trigger,"confidence":confidence,
            "origin_confidence":if origin=="extension" && src["sha256"].is_string() || origin=="monitor" {"high"}else{"low"},
            "trigger_confidence":"unresolved",
            "occurrences":events.len(),"explanation":explanation,"evidence":evidence,"source":src,"receiver_null_fields":null_fields,
            "blocked_requests_preceding":preceding,"replay_occurrences":peer_count,"suspicion_points":0}));
    }
    let replay_summary = if comparable {
        format!("Repeated in a fresh offline profile with local actions delayed by {} ms. External connections stayed blocked.",comparison["stimulus_delay_ms"])
    } else if comparison["status"] == "failed" {
        format!(
            "Replay failed: {}. Only the first run was analyzed.",
            comparison["error"]
                .as_str()
                .unwrap_or("unknown runner failure")
        )
    } else if comparison["status"] == "completed" {
        "Replay results failed identity or completeness checks and were excluded.".into()
    } else if errors.is_empty() {
        "No runtime errors were recorded, so the replay was skipped.".into()
    } else {
        "No usable replay was recorded.".into()
    };
    json!({"schema_version":1,"model_version":MODEL,"mode":"automatic","reviewed_at_ms":if comparable {&peer["analysis_completed_at_ms"]}else{&probe["analysis_completed_at_ms"]},
        "confidence":"Source and trigger have separate confidence ratings", "source_archive_sha256":hash,
        "total_error_events":errors.len(),"distinct_errors":groups.len(),"findings_truncated":groups.len()>10||probe["runtime_errors_truncated"]==true,
        "summary":if errors.is_empty(){"No runtime errors were recorded.".into()}
            else{format!("{} runtime errors in {} groups. Analysis used local source files, Chrome events and an offline replay.",errors.len(),groups.len())},
        "findings":findings,"experiment_summary":replay_summary,
        "limitations":"Debugger inspection can change timing. A different replay result or a nearby network failure may help explain an error, but neither establishes its cause. All investigation stays offline."})
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Value {
        json!({"acquisition":{"sha256":"a".repeat(64)},"analysis":{"extension_id":"a".repeat(32)},
        "chrome_probe":{"analysis_completed_at_ms":2000,"runtime_errors":[{"origin":"extension","target_id":"worker-1","context":"service_worker sample",
            "elapsed_ms":100,"message":format!("TypeError: Cannot read properties of null (reading 'value')\n at method (chrome-extension://{}/worker.js:1:5)","a".repeat(32))}],
            "requests":[{"target_id":"worker-1","target_type":"service_worker","failed_elapsed_ms":50,"error":"net::ERR_INTERNET_DISCONNECTED"}]}})
    }
    #[test]
    fn null_access_does_not_claim_network_causality_or_add_suspicion_points() {
        let value = review(&sample());
        let finding = &value["findings"][0];
        assert_eq!(
            finding["classification"],
            "exception recorded in extension source"
        );
        assert!(finding["trigger"].as_str().unwrap().starts_with("Unknown"));
        assert_eq!(finding["suspicion_points"], 0);
        assert_eq!(finding["blocked_requests_preceding"], 1);
        let mut other_context = sample();
        other_context["chrome_probe"]["requests"][0]["target_id"] = json!("worker-2");
        assert_eq!(
            review(&other_context)["findings"][0]["blocked_requests_preceding"],
            0
        );
    }
    #[test]
    fn replay_only_supports_timing_when_archive_matches() {
        let mut value = sample();
        value["chrome_probe"]["comparison_run"] = json!({"status":"completed","stimulus_delay_ms":2500,"probe":{"archive_sha256":"a".repeat(64),"source_extension_id":"a".repeat(32),"extension_id_matches_source":true,"runtime_errors":[]}});
        assert_eq!(
            review(&value)["findings"][0]["trigger"],
            "No repeat after delay; cause unknown"
        );
        value["chrome_probe"]["comparison_run"]["probe"]["archive_sha256"] = json!("b".repeat(64));
        assert!(review(&value)["findings"][0]["replay_occurrences"].is_null());
    }
    #[test]
    fn fetch_failures_and_monitoring_errors_are_distinguished() {
        let mut value = sample();
        value["chrome_probe"]["runtime_errors"][0]["message"] = json!("TypeError: Failed to fetch");
        assert_eq!(
            review(&value)["findings"][0]["classification"],
            "offline error text recorded"
        );
        value["chrome_probe"]["runtime_errors"][0]["origin"] = json!("monitor");
        assert_eq!(
            review(&value)["findings"][0]["classification"],
            "monitoring limitation"
        );
        value["chrome_probe"]["runtime_errors"] = json!([]);
        assert!(review(&value)["findings"].as_array().unwrap().is_empty());
    }
}
