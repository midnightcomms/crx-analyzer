//! Development fixture helper. Parses trusted test text; never executes it.
use crx_local_host::caller_trust::Index;
use serde_json::json;
fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("trusted fixture source path");
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.len() <= 1024 * 1024);
    let source = String::from_utf8(bytes).unwrap();
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(&source, None).unwrap();
    let file = std::path::Path::new(&path)
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    let (checks, coverage) =
        Index::new(tree.root_node(), &source).owasp_data_flows(file, true, false);
    println!(
        "{}",
        json!({"model_version":"security-validators-v1","checks":checks,"data_flow_coverage":coverage})
    );
}
