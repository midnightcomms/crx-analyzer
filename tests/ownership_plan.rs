use serde_json::json;
use sha2::{Digest, Sha256};

#[test]
fn production_plan_preserves_returned_callback_and_template_inputs() {
    let file = "ownership-renamed.js";
    let source = r#"(()=>{'use strict';
const box=document.createElement('div'),ticket=crypto.randomUUID();
function receiveText(value){box.innerHTML=value;}
function assignEntries(target,entries){for(const [key,value]of entries)target[key]=value;return target;}
const renderer=assignEntries({},[['decode',value=>({template:value})]]);
window.addEventListener('message',function incoming(event){
 if(event.source!==window||event.data.kind!=='paint'||event.data.ticket!==ticket)return;
 const options=assignEntries({},[['template',event.data.text]]);
 receiveText(renderer.decode(options.template).template);
});
window.postMessage({kind:'paint',ticket,text:'initial value'},'*');
})();"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(!tree.root_node().has_error());
    let (checks, mut probes) = crx_local_host::security_analysis::scan_javascript_with_callers(
        file,
        source,
        tree.root_node(),
        true,
    );
    let checks = checks
        .into_iter()
        .filter(|check| check.rule_id == "html_sink")
        .collect::<Vec<_>>();
    assert_eq!(checks.len(), 1);
    let control = &checks[0].validation["caller_trust"]["routes"]["input_control"];
    assert_eq!(control["truncated"], false, "{control}");
    assert!(
        control["open_boundaries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v
                .as_str()
                .is_some_and(|s| s.contains("Tuple key/value association"))),
        "{control}"
    );
    let hash = format!("{:x}", Sha256::digest(source.as_bytes()));
    for probe in &mut probes {
        probe["file"] = json!(file);
        probe["source_sha256"] = json!(hash);
    }
    assert!(probes.iter().any(|probe| probe["comparison_fields"]
        .as_array()
        .unwrap()
        .contains(&json!(["ticket"]))));
    if let Some(folder) = std::env::var_os("CRX_OWNERSHIP_FIXTURE_DIR") {
        let folder = std::path::PathBuf::from(folder);
        assert!(folder.is_dir() && !folder.is_symlink());
        std::fs::write(folder.join(file), source).unwrap();
        std::fs::write(folder.join("validator-fixture-plan.json"),serde_json::to_vec(&json!({"model_version":"security-validators-v1","checks":checks,"caller_probes":probes,"script_hashes":{file:hash}})).unwrap()).unwrap();
    }
}
