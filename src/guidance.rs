//! Bundled security guidance. No analysis-time lookup or remote scoring.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CATALOG: &str = include_str!("../resources/security-guidance.json");
pub const RULES_VERSION: &str = crx_local_host::security_analysis::RULES_VERSION;

pub fn catalog() -> Value {
    serde_json::from_str(CATALOG).expect("bundled guidance catalog is valid JSON")
}

pub fn references(rule: &str) -> Value {
    let data = catalog();
    json!(data["controls"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|control| {
            control["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == rule)
        })
        .map(|control| control["id"].clone())
        .collect::<Vec<_>>())
}

pub fn coverage(result: &Value) -> Value {
    let mut data = catalog();
    data["catalog_sha256"] = json!(format!("{:x}", Sha256::digest(CATALOG.as_bytes())));
    data["lookup_mode"] = json!("bundled_offline");
    data["weight_policy"] = json!("Project review weights; references do not assign or endorse the points. Overlapping controls do not add points.");
    let current_rules = result["analysis"]["security_rules_version"] == RULES_VERSION;
    let observations = result["analysis"]["code_observations"].as_array();
    let findings = result["analysis"]["security_findings"].as_array();
    let mut limited = false;
    let analysis = &result["analysis"];
    for field in [
        "security_findings_truncated",
        "file_results_truncated",
        "limitations_truncated",
        "owasp_data_flow_truncated",
    ] {
        limited |= analysis[field] == true;
    }
    // A completed pattern scan is not proof that the full control passed.
    for control in data["controls"].as_array_mut().unwrap() {
        let rules = control["rules"].as_array().unwrap();
        let matched = observations
            .into_iter()
            .flatten()
            .filter(|o| rules.contains(&o["rule_id"]))
            .collect::<Vec<_>>();
        let confirmed = findings
            .into_iter()
            .flatten()
            .filter(|f| {
                rules.contains(&f["rule_id"])
                    && f["validation"]["status"] == "confirmed"
                    && f["validation"]["model"] == crate::finding_validation::MODEL
            })
            .count();
        let tested = matched
            .iter()
            .filter(|o| o["validation"]["test_status"] == "tested")
            .count();
        let resolved = matched
            .iter()
            .filter(|o| o["validation"]["status"] == "resolved_input")
            .count();
        let mut flow_files = 0;
        let mut flow_inputs = 0;
        let mut flow_unknown = 0;
        let mut flow_matches = 0;
        let mut flow_limited = result["analysis"]["owasp_data_flow_truncated"] == true;
        if let Some(rule) = control["data_flow_rule"].as_str() {
            for file in result["analysis"]["owasp_data_flow"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|f| f["model_version"] == "owasp-data-flow-v1")
            {
                flow_files += 1;
                let check = &file["checks"][rule];
                flow_inputs += check["inputs_checked"].as_u64().unwrap_or(0);
                flow_unknown += check["unresolved_inputs"].as_u64().unwrap_or(0);
                flow_matches += check["matched_paths"].as_u64().unwrap_or(0);
                flow_limited |= file["limited"] == true || file["parse_errors"] == true;
            }
        }
        let status = match control["implementation"].as_str().unwrap() {
            "not_implemented" => "not_implemented",
            "not_observable" => "not_observable",
            "inventory" => "inventory_only",
            _ if matched.is_empty() && confirmed == 0 => {
                if control["data_flow_rule"].is_string() && flow_files == 0 {
                    "not_recorded"
                } else if control["data_flow_rule"].is_string() && flow_unknown > 0 {
                    "unresolved_inputs"
                } else if current_rules {
                    "no_matches"
                } else {
                    "not_recorded"
                }
            }
            _ if matched.len() == tested => "tested",
            _ if tested == 0 => "unable_to_test",
            _ => "partly_tested",
        };
        control["status"] = json!(status);
        if control["data_flow_rule"].is_string() {
            control["local_scan"] = json!({"files_checked":flow_files,"inputs_checked":flow_inputs,"unresolved_inputs":flow_unknown,"matched_paths":flow_matches,"limited":flow_limited});
        }
        control["checks"] = json!({"matched":matched.len(),"tested":tested,
            "unable_to_test":matched.len()-tested,"resolved_inputs":resolved,"confirmed_findings":confirmed});
    }
    data["scan_limited"] = json!(limited);
    data["rules_version"] = analysis["security_rules_version"].clone();
    data["counts"] = json!({
        "controls":data["controls"].as_array().unwrap().len(),
        "unassessed":data["controls"].as_array().unwrap().iter().filter(|c| matches!(c["status"].as_str(),Some("not_implemented" | "not_observable" | "inventory_only" | "not_recorded"))).count()
    });
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    #[test]
    fn catalog_is_complete_unique_and_uses_only_documentation_links() {
        let data = catalog();
        let controls = data["controls"].as_array().unwrap();
        assert_eq!(
            controls.iter().filter(|c| c["provider"] == "OWASP").count(),
            13
        );
        let mut ids = HashSet::new();
        for control in controls {
            assert!(ids.insert(control["id"].as_str().unwrap()));
            assert!(data["sources"][control["source"].as_str().unwrap()].is_object());
        }
        for source in data["sources"].as_object().unwrap().values() {
            let url = url::Url::parse(source["url"].as_str().unwrap()).unwrap();
            assert_eq!(url.scheme(), "https");
            assert!(matches!(
                url.host_str(),
                Some(
                    "cheatsheetseries.owasp.org"
                        | "developer.chrome.com"
                        | "extensionworkshop.com"
                        | "cwe.mitre.org"
                )
            ));
        }
    }
    #[test]
    fn unsupported_and_missing_tests_never_become_a_pass() {
        let result = json!({"analysis":{"security_rules_version":RULES_VERSION,"code_observations":[
            {"rule_id":"html_sink","validation":{"test_status":"tested"}},
            {"rule_id":"html_sink","validation":{"test_status":"unable_to_test"}}]}});
        let c = coverage(&result);
        let get = |id: &str| {
            c["controls"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == id)
                .unwrap()
        };
        assert_eq!(get("owasp-03")["status"], "partly_tested");
        assert_eq!(get("owasp-03")["checks"]["tested"], 1);
        assert_eq!(get("owasp-09")["status"], "not_recorded");
        assert_eq!(get("chrome-accounts")["status"], "not_observable");
        assert_eq!(get("owasp-07")["status"], "inventory_only");
        assert_eq!(get("owasp-04")["status"], "no_matches");
        assert_eq!(
            coverage(&json!({}))["controls"][0]["status"],
            "not_recorded"
        );
    }
}
