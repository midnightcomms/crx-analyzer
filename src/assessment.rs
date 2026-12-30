//! Review-priority scoring includes explicit assumptions; findings still require proof.
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const MODEL: &str = "extension-guidance-v3";

fn trace_weight(rule: &str, group: &[&Value], base: u64) -> (u64, &'static str, &'static str) {
    let blocked = rule == "dynamic_code"
        && !group.is_empty()
        && group.iter().all(|o| {
            o["validation"]["followup"]["model_version"] == "input-execution-followup-v1"
                && o["validation"]["followup"]["original_function_tested"] == true
                && o["validation"]["followup"]["constructor_blocked_at_original_site"] == true
        });
    if matches!(rule, "html_sink" | "dynamic_code")
        && group.iter().any(|o| {
            o["validation"]["caller_validation"]["model_version"] == "caller-trust-validation-v1"
                && o["validation"]["caller_validation"]["status"] == "page_controlled"
        })
    {
        if blocked {
            return (base*2-3,"page_input_policy_blocked","A page value reached the original constructor, and Chrome policy blocked all tested constructor sites. The score retains the input-path increase and the scoped policy reduction; other contexts and unauthorized effects remain open.");
        }
        return (base*2,"page_input_observed","A web-page test value reached the original sink through the extension's caller stack. Executable payloads and unauthorized effects remain unconfirmed.");
    }
    if matches!(
        rule,
        "sensitive_network" | "sensitive_storage" | "sensitive_dom" | "sensitive_page_objects"
    ) && group.iter().any(|o| {
        let v = &o["validation"];
        let test = &v["runtime_test"];
        let actual = &test["actual"];
        v["status"] == "validated_control"
            && test["test_id"] == "owasp_data_flow"
            && test["executed"] == true
            && actual["source_hash_verified"] == true
            && actual["code_evaluated"] == false
            && actual["synthetic_canary"] == true
            && actual["positive_control"] == true
            && actual["negative_control"] == true
            && actual["marker_preserved"] == true
            && actual["original_call_executed"] == false
            && actual["caller_authorization_tested"] == false
    }) {
        return (base+2,"projection_tested","The source-bound projection retained a synthetic canary in a native primitive test. Original execution, real data and authorization remain unconfirmed.");
    }
    if blocked {
        return (2,"policy_block_observed","Chrome's script policy blocked the tested constructor paths at every recorded original site. Untested inputs and caller authorization remain open.");
    }
    (
        base,
        "source_concern",
        "Counted once per check type, regardless of how many files contain it.",
    )
}

fn policy(rule: &str) -> Option<(&str, &str, u64, &str)> {
    Some(match rule {
        "broad_required_hosts" => ("exposure", "All-site host access", 6, "This access would let a compromised extension affect many sites. No misuse was confirmed."),
        "broad_content_scripts" => ("exposure", "All-site content scripts", 4, "Scripts can run across many sites. The scan did not confirm harmful access."),
        "broad_web_resources" => ("exposure", "Broad resource access", 2, "Websites may request these files. The scan did not confirm a data leak."),
        "main_world" => ("exposure", "Page-world execution", 3, "This code shares a JavaScript environment with the page. Unsafe input handling remains unconfirmed."),
        "dynamic_code" => ("code", "Computed code construction", 5, "Untrusted input here could become code. Its input source is still unknown."),
        "html_sink" => ("code", "HTML parsing with unresolved input trust", 4, "Untrusted input here could become active markup. No exploitable caller path was confirmed."),
        "traffic_control" => ("code", "Traffic configuration call", 5, "This code can request routing changes. Unauthorized changes were not confirmed."),
        "debugger_attach" => ("code", "Debugger attachment call", 8, "Debugger access can inspect or control tabs. Unauthorized use was not confirmed."),
        "relaxed_extension_csp" => ("code", "Permissive script policy", 8, "This script policy may permit more code execution. No working injection path was confirmed."),
        "external_message" => ("messaging", "External message listener", 6, "Other callers can send messages to this handler. Its authorization checks still need confirmation."),
        "page_message_bridge" => ("messaging", "Page-to-extension messaging", 6, "Page messages can reach extension operations. An unsafe operation path was not confirmed."),
        "broad_external_connectable" => ("messaging", "Broad external messaging access", 3, "This declaration permits many callers. An unsafe handler was not confirmed."),
        "plaintext_request" => ("transport", "Plaintext request expression", 4, "This URL uses an unencrypted protocol. Its runtime use remains unconfirmed."),
        "insecure_update_url" => ("transport", "Unencrypted update URL", 4, "The manifest declares an HTTP update channel. Update use, response contents and any compromise remain unconfirmed."),
        "sensitive_network" => ("code", "Sensitive source feeding a request", 6, "A source dependency may place private data in a request. Real contents, execution and consent remain unconfirmed."),
        "sensitive_storage" => ("code", "Sensitive source feeding browser storage", 4, "A source dependency may store private data. Real values, storage access and protection remain unconfirmed."),
        "sensitive_dom" => ("exposure", "Sensitive source feeding page-readable data", 6, "A source dependency may expose private data through a page DOM or message. Original execution and authorization remain unconfirmed."),
        "sensitive_page_objects" => ("code", "Sensitive source in page-controlled JavaScript", 6, "Page-controlled objects or callables may receive a sensitive source value. Original execution and real contents remain unconfirmed."),
        _ => return None,
    })
}

pub fn score(result: &Value) -> Value {
    let validation = &result["finding_validation"];
    let observations = result["analysis"]["code_observations"].as_array();
    let findings = result["analysis"]["security_findings"].as_array();
    let mut groups: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for observation in observations.into_iter().flatten() {
        if matches!(
            observation["validation"]["status"].as_str(),
            Some("resolved_input" | "confirmed")
        ) {
            continue;
        }
        let rule = observation["rule_id"].as_str().unwrap_or("");
        let family = if rule == "manifest_main_world" {
            "main_world"
        } else {
            rule
        };
        if policy(family).is_some() {
            groups.entry(family).or_default().push(observation);
        }
    }
    let mut contributors = Vec::new();
    for (rule, group) in groups {
        let (category, title, points, assumption) = policy(rule).unwrap();
        let base_points = points;
        let (points, evidence_level, reason) = trace_weight(rule, &group, points);
        let assumption=match evidence_level {
            "page_input_observed"=>"Page input reached the sink. Executable content and unauthorized effects remain unconfirmed.",
            "page_input_policy_blocked"|"policy_block_observed"=>"Chrome blocked the tested construction paths in their original context. Untested contexts and caller authorization remain open.",
            _=>assumption
        };
        let tested = group
            .iter()
            .filter(|o| o["validation"]["test_status"] == "tested")
            .count();
        contributors.push(json!({"rule_id":rule,"title":title,"category":category,"points":points,
            "evidence_type":"Unconfirmed code or configuration concern","confidence":"Unconfirmed concern","assumption":assumption,
            "reason":reason,"evidence_level":evidence_level,"base_points":base_points,"evidence_adjustment":points as i64-base_points as i64,
            "evidence":group.iter().map(|o|o["evidence"].clone()).collect::<Vec<_>>(),"locations":group.len(),
            "test_status":if tested==group.len(){"tested"}else if tested==0{"unable_to_test"}else{"partly_tested"},
            "tested_checks":tested,"unable_to_test_checks":group.len()-tested,
            "checks":group.iter().map(|o|json!({"rule_id":o["rule_id"],"evidence":o["evidence"],
                "test_status":o["validation"]["test_status"],"outcome":o["validation"]["status"],
                "note":o["validation"]["test_note"],"caller_input_status":o["validation"]["caller_validation"]["status"],"followup":o["validation"]["followup"]})).collect::<Vec<_>>(),"confirmed":false}));
    }
    for rule in ["observed_plaintext_request", "decoder_attribute_boundary"] {
        let group = findings
            .into_iter()
            .flatten()
            .filter(|f| {
                f["rule_id"] == rule
                    && f["validation"]["status"] == "confirmed"
                    && f["validation"]["model"] == crate::finding_validation::MODEL
            })
            .collect::<Vec<_>>();
        if group.is_empty() {
            continue;
        }
        // A confirmed consequence replaces the assumption for the same family.
        contributors.retain(|c| {
            c["rule_id"]
                != if rule == "observed_plaintext_request" {
                    "plaintext_request"
                } else {
                    "html_sink"
                }
        });
        let first = group[0];
        contributors.push(json!({"rule_id":rule,"title":first["title"],"category":if rule=="observed_plaintext_request"{"transport"}else{"code"},
            "points":if rule=="observed_plaintext_request"{14}else{8},"evidence_type":"Validated offline Chrome test",
            "confidence":first["confidence"],"evidence":group.iter().map(|f|f["evidence"].clone()).collect::<Vec<_>>(),
            "validation":first["validation"],"locations":group.len(),"reason":"Counted once per confirmed rule family.",
            "test_status":"tested","tested_checks":group.len(),"unable_to_test_checks":0,"confirmed":true}));
    }
    for contributor in &mut contributors {
        contributor["guidance_refs"] =
            crate::guidance::references(contributor["rule_id"].as_str().unwrap_or(""));
    }
    let breakdown = [
        ("exposure", "Access and exposure", 20),
        ("code", "Code security", 50),
        ("messaging", "Message boundaries", 15),
        ("transport", "Transport security", 15),
    ]
    .into_iter()
    .map(|(category, label, cap)| {
        let raw: u64 = contributors
            .iter()
            .filter(|c| c["category"] == category)
            .filter_map(|c| c["points"].as_u64())
            .sum();
        json!({"category":category,"label":label,"points":raw.min(cap),"raw_points":raw,"cap":cap})
    })
    .collect::<Vec<_>>();
    let total: u64 = breakdown.iter().filter_map(|c| c["points"].as_u64()).sum();
    let available = validation["model_version"] == crate::finding_validation::MODEL;
    let mut inputs = 0u64;
    let mut unresolved_inputs = 0u64;
    for file in result["analysis"]["owasp_data_flow"]
        .as_array()
        .into_iter()
        .flatten()
    {
        for check in file["checks"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
        {
            inputs += check["inputs_checked"].as_u64().unwrap_or(0);
            unresolved_inputs += check["unresolved_inputs"].as_u64().unwrap_or(0);
        }
    }
    json!({"schema_version":5,"model_version":MODEL,"available":available,"score":if available{json!(total)}else{Value::Null},
        "maximum":100,"band":match total {0=>"No scored concerns",1..=14=>"Low review priority",15..=34=>"Review suggested",35..=59=>"Elevated review priority",_=>"High review priority"},
        "reason":"Review priority includes unconfirmed concerns. Each contributor records test coverage and unresolved assumptions.",
        "input_review":{"sink_inputs_checked":inputs,"completed_source_traces":inputs.saturating_sub(unresolved_inputs),"incomplete_source_traces":unresolved_inputs,
            "authorization_questions":validation["caller_trust_questions"],"authorization_questions_resolved":validation["caller_trust_resolved"],
            "value_constrained_inputs":validation["caller_trust_constrained"],
            "weight_policy":"Evidence adjusts its existing rule family once. Unresolved trace counts, registered callbacks and false guards add no separate points. A completed value trace alone does not establish authorization."},
        "assessed_at_ms":crate::report_store::now_ms(),"contributors":contributors,"breakdown":breakdown,
        "guidance":crate::guidance::coverage(result),
        "interpretation":"Higher scores mean more concerns to review. Unconfirmed concerns carry explicit assumptions and test results.",
        "coverage":{"validation_pending":validation["unresolved_checks"],"dynamic_observed":validation["offline_chrome_validated"]==true,
            "tested_checks":validation["tested_checks"],"unable_to_test_checks":validation["unable_to_test_checks"],
            "resolved_inputs":validation["resolved_inputs"],"runtime_checks_executed":validation["runtime_checks_executed"],
            "static_truncated":result["analysis"]["security_findings_truncated"]==true},
        "not_scored":["Resolved literal-input checks","Unknown rules and unproven combinations of separate code sites","Runtime errors, library presence and destination reputation"],
        "limitations":["This is a review-priority score, not a malware probability. Weights are not calibrated against a labeled dataset.",
            "A scoped test can complete while original input trust or execution remains unresolved. Untestable checks remain visible and can add assumption points."]})
}

pub fn finalize(result: &mut Value) {
    crate::finding_validation::validate(result);
    crate::finding_validation::compact_original_sites(result);
    crate::finding_validation::compact_reference_audits(result);
    crate::source_evidence::compact(result);
    crate::finding_validation::compact_caller_summaries(result);
    // Contributors copy their source observation's validation. Reuse its
    // canonical references rather than duplicating the complete source/native
    // diagnostics in the score before those observations are compacted.
    result["security_assessment"] = score(result);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn assumptions_score_without_becoming_confirmed_findings() {
        let mut value = json!({"analysis":{"security_findings":[{"rule_id":"dynamic_code"},{"rule_id":"external_message"},{"rule_id":"debugger_attach"}]}});
        finalize(&mut value);
        assert_eq!(value["analysis"]["security_findings"], json!([]));
        assert_eq!(value["security_assessment"]["score"], 19);
        assert_eq!(value["finding_validation"]["unable_to_test_checks"], 3);
        for c in value["security_assessment"]["contributors"]
            .as_array()
            .unwrap()
        {
            assert_eq!(c["confirmed"], false);
            assert_eq!(c["test_status"], "unable_to_test");
            assert!(c["assumption"].is_string());
        }
    }
    #[test]
    fn repeated_finalization_preserves_resolved_inputs_without_points() {
        let mut value = json!({"analysis":{"security_findings":[{"rule_id":"dynamic_code","validation":{"status":"resolved_input"}}]}});
        finalize(&mut value);
        finalize(&mut value);
        assert_eq!(value["finding_validation"]["source_candidates"], 1);
        assert_eq!(value["finding_validation"]["tested_checks"], 1);
        assert_eq!(value["security_assessment"]["score"], 0);
    }
    #[test]
    fn groups_mixed_test_coverage_once_and_keeps_every_location() {
        let value = json!({"finding_validation":{"model_version":crate::finding_validation::MODEL,"unresolved_checks":2},"analysis":{"code_observations":[
            {"rule_id":"html_sink","validation":{"status":"validated_control","test_status":"tested"}},
            {"rule_id":"html_sink","validation":{"status":"inconclusive","test_status":"unable_to_test"}}]}});
        let assessment = score(&value);
        let c = &assessment["contributors"][0];
        assert_eq!(assessment["score"], 4);
        assert_eq!(c["test_status"], "partly_tested");
        assert_eq!(c["tested_checks"], 1);
        assert_eq!(c["unable_to_test_checks"], 1);
        assert_eq!(c["checks"].as_array().unwrap().len(), 2);
    }
    #[test]
    fn confirmed_failure_replaces_assumed_family_and_deduplicates() {
        let f = json!({"rule_id":"decoder_attribute_boundary","validation":{"status":"confirmed","model":crate::finding_validation::MODEL}});
        let value = json!({"finding_validation":{"model_version":crate::finding_validation::MODEL},"analysis":{"security_findings":[f.clone(),f],
            "code_observations":[{"rule_id":"html_sink"}]}});
        let a = score(&value);
        assert_eq!(a["score"], 8);
        assert_eq!(a["contributors"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn unknown_patterns_and_runtime_errors_add_no_points() {
        let mut value = json!({"analysis":{"security_findings":[{"rule_id":"unknown_new_rule"}]},"runtime_error_review":{"findings":[{"classification":"suspicious"}]}});
        finalize(&mut value);
        assert_eq!(value["security_assessment"]["score"], 0);
    }
    #[test]
    fn references_do_not_multiply_points_or_claim_unimplemented_controls() {
        let mut value = json!({"analysis":{"security_findings":[{"rule_id":"html_sink"},{"rule_id":"insecure_update_url"}]}});
        finalize(&mut value);
        let a = &value["security_assessment"];
        assert_eq!(a["score"], 8);
        let html = a["contributors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["rule_id"] == "html_sink")
            .unwrap();
        assert!(html["guidance_refs"].as_array().unwrap().len() >= 3);
        assert_eq!(a["guidance"]["lookup_mode"], "bundled_offline");
        assert_eq!(a["guidance"]["catalog_sha256"].as_str().unwrap().len(), 64);
        finalize(&mut value);
        assert_eq!(value["security_assessment"]["score"], 8);
        for c in value["security_assessment"]["contributors"]
            .as_array()
            .unwrap()
        {
            assert!(!c["guidance_refs"].as_array().unwrap().is_empty());
            assert_eq!(c["confirmed"], false);
        }
    }
    #[test]
    fn new_flow_families_score_once_with_assumptions_and_local_tests() {
        let observations=["sensitive_network","sensitive_storage","sensitive_dom","sensitive_page_objects"].into_iter().flat_map(|rule|{
            [json!({"rule_id":rule,"validation":{"status":"validated_fact","test_status":"tested"}}),json!({"rule_id":rule,"validation":{"status":"inconclusive","test_status":"unable_to_test"}})]
        }).collect::<Vec<_>>();
        let a = score(
            &json!({"analysis":{"code_observations":observations},"finding_validation":{"model_version":crate::finding_validation::MODEL}}),
        );
        assert_eq!(a["score"], 22);
        assert_eq!(a["contributors"].as_array().unwrap().len(), 4);
        for c in a["contributors"].as_array().unwrap() {
            assert_eq!(c["test_status"], "partly_tested");
            assert_eq!(c["confirmed"], false);
            assert!(!c["guidance_refs"].as_array().unwrap().is_empty());
        }
    }
    #[test]
    fn excludes_all_loopback_plaintext_variants() {
        for url in [
            "http://127.12.0.3/",
            "ws://[::1]/",
            "http://test.localhost/",
        ] {
            assert!(!crate::finding_validation::remote_plaintext(url));
        }
        assert!(crate::finding_validation::remote_plaintext(
            "http://example.test/"
        ));
    }
    #[test]
    fn verified_caller_input_changes_priority_without_claiming_an_exploit() {
        let mut value = json!({"finding_validation":{"model_version":crate::finding_validation::MODEL},"analysis":{"code_observations":[{"rule_id":"html_sink","validation":{"test_status":"tested","caller_validation":{"model_version":"caller-trust-validation-v1","status":"page_controlled"}}}]}});
        let a = score(&value);
        assert_eq!(a["score"], 8);
        assert_eq!(
            a["contributors"][0]["evidence_level"],
            "page_input_observed"
        );
        assert_eq!(a["contributors"][0]["confirmed"], false);
        value["analysis"]["code_observations"][0]["validation"]["caller_validation"]["status"] =
            json!("unresolved");
        assert_eq!(score(&value)["score"], 4);
        value["analysis"]["code_observations"][0]["validation"]["status"] = json!("resolved_input");
        assert_eq!(score(&value)["score"], 0);
    }
    #[test]
    fn constructor_policy_reduces_priority_only_when_all_recorded_sites_were_blocked() {
        let site = json!({"rule_id":"dynamic_code","validation":{"test_status":"tested","followup":{"model_version":"input-execution-followup-v1","original_function_tested":true,"constructor_blocked_at_original_site":true}}});
        let mut value = json!({"finding_validation":{"model_version":crate::finding_validation::MODEL},"analysis":{"code_observations":[site.clone(),site]}});
        assert_eq!(score(&value)["score"], 2);
        value["analysis"]["code_observations"][0]["validation"]["caller_validation"] =
            json!({"model_version":"caller-trust-validation-v1","status":"page_controlled"});
        assert_eq!(
            score(&value)["score"],
            7,
            "Retain both the page path and the tested policy restriction"
        );
        value["analysis"]["code_observations"][0]["validation"]
            .as_object_mut()
            .unwrap()
            .remove("caller_validation");
        value["analysis"]["code_observations"][1]["validation"]["followup"]
            ["constructor_blocked_at_original_site"] = false.into();
        assert_eq!(score(&value)["score"], 5);
    }
    #[test]
    fn canary_projection_changes_priority_but_unknown_counts_do_not() {
        let mut value = json!({"finding_validation":{"model_version":crate::finding_validation::MODEL},"analysis":{"code_observations":[{"rule_id":"sensitive_storage","validation":{"status":"validated_control","runtime_test":{"test_id":"owasp_data_flow","executed":true,"actual":{"source_hash_verified":true,"code_evaluated":false,"synthetic_canary":true,"positive_control":true,"negative_control":true,"marker_preserved":true,"original_call_executed":false,"caller_authorization_tested":false}}}}],"owasp_data_flow":[{"checks":{"sensitive_storage":{"inputs_checked":200,"unresolved_inputs":139}}}]}});
        let a = score(&value);
        assert_eq!(a["score"], 6);
        assert_eq!(a["input_review"]["incomplete_source_traces"], 139);
        assert_eq!(a["contributors"][0]["confirmed"], false);
        value["analysis"]["code_observations"][0]["validation"]["runtime_test"]["actual"]
            ["negative_control"] = false.into();
        assert_eq!(score(&value)["score"], 4);
    }
}
