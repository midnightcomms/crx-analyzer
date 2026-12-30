//! Build bounded replay recipes from the argument AST. Recipes describe source
//! operations; replay success never proves original reachability or input trust.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tree_sitter::Node;
fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}
fn expression<'a>(node: Node<'a>, field: &str) -> Option<Node<'a>> {
    node.child_by_field_name(field)
}
fn own_property<'a>(object: Node<'a>, name: &str, source: &str) -> Option<Node<'a>> {
    if object.kind() != "object" { return None; }
    let mut selected = None;
    for i in 0..object.named_child_count() {
        let pair = object.named_child(i)?;
        if pair.kind() != "pair" { return None; }
        let key = expression(pair, "key")?;
        let key = if key.kind() == "property_identifier" {
            text(key, source).to_string()
        } else { value(key, source)?.as_str()?.to_string() };
        if key == name {
            if selected.is_some() { return None; }
            selected = expression(pair, "value");
        }
    }
    selected
}
fn native_api_name(callee: &str) -> Option<&str> {
    let callee = callee.strip_prefix("globalThis.").or_else(||callee.strip_prefix("window."))
        .or_else(||callee.strip_prefix("self.")).unwrap_or(callee);
    callee.strip_prefix("chrome.").or_else(||callee.strip_prefix("browser."))
}
fn api_recipe(kind: &str, api: &str, callee: &str, node: Node<'_>, source: &str) -> Value {
    json!({"kind":kind,"api":api,"callee":callee,"source_range":[node.start_byte(),node.end_byte()],
        "source_call_sha256":format!("{:x}",Sha256::digest(text(node,source).as_bytes())),
        "scope":"Native API controls in the same disposable extension permission context. Trusted fixture values only; original arguments, callback execution and caller authorization are not established."})
}
fn value(node: Node<'_>, source: &str) -> Option<Value> {
    match node.kind() {
        "string" => {
            let raw = text(node, source);
            if raw.starts_with('"') {
                serde_json::from_str(raw).ok()
            } else {
                let s = raw.get(1..raw.len().checked_sub(1)?)?;
                (!s.contains('\\')).then(|| json!(s))
            }
        }
        "number" | "true" | "false" | "null" => serde_json::from_str(text(node, source)).ok(),
        "object" => {
            let mut map = serde_json::Map::new();
            for i in 0..node.named_child_count() {
                let pair = node.named_child(i)?;
                if pair.kind() != "pair" {
                    return None;
                }
                let key = expression(pair, "key")?;
                let key = if key.kind() == "property_identifier" {
                    text(key, source).to_string()
                } else {
                    value(key, source)?.as_str()?.to_string()
                };
                if map.contains_key(&key) {
                    return None;
                }
                map.insert(key, value(expression(pair, "value")?, source)?);
            }
            Some(Value::Object(map))
        }
        "array" => (0..node.named_child_count())
            .map(|i| value(node.named_child(i)?, source))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        _ => None,
    }
}
fn ancestor_function(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "function_expression" | "function_declaration" | "arrow_function" | "method_definition"
        ) {
            return Some(parent);
        }
        node = parent;
    }
    None
}
fn direct_dom_field(node: Node<'_>, source: &str) -> bool {
    node.kind() == "member_expression"
        && expression(node, "property")
            .is_some_and(|n| matches!(text(n, source), "innerText" | "textContent"))
}
fn helper_recipe(node: Node<'_>, source: &str) -> Option<Value> {
    let function = ancestor_function(node)?;
    if function.kind() != "function_expression" || text(function, source).len() > 3500 {
        return None;
    }
    let left = expression(node, "left")?;
    let receiver = expression(left, "object")?;
    if receiver.kind() != "identifier" {
        return None;
    }
    let cache = text(receiver, source);
    let parameters = expression(function, "parameters")?;
    let mut names = std::collections::HashSet::from([cache, "document"]);
    for i in 0..parameters.named_child_count() {
        let param = parameters.named_child(i)?;
        let name = if param.kind() == "assignment_pattern" {
            expression(param, "left")?
        } else {
            param
        };
        if name.kind() != "identifier" {
            return None;
        }
        names.insert(text(name, source));
    }
    if names.len() != 4 || parameters.named_child_count() != 2 {
        return None;
    }
    let mut stack = vec![function];
    let mut creates_container = false;
    let mut quoted = false;
    let mut raw = false;
    let mut boundary = None;
    let boundary_pattern =
        regex::Regex::new(r#"^<([A-Za-z][A-Za-z0-9-]*)\s+([A-Za-z_:][A-Za-z0-9_:.-]*)=(["'])$"#)
            .ok()?;
    while let Some(n) = stack.pop() {
        if matches!(
            n.kind(),
            "new_expression"
                | "await_expression"
                | "update_expression"
                | "variable_declaration"
                | "lexical_declaration"
        ) {
            return None;
        }
        if n.kind() == "identifier" && !names.contains(text(n, source)) {
            return None;
        }
        if n.kind() == "call_expression" {
            let callee = expression(n, "function")?;
            let path = text(callee, source);
            if path == "document.createElement" {
                let arg = expression(n, "arguments")?.named_child(0)?;
                if !value(arg, source)
                    .as_ref()
                    .and_then(Value::as_str)
                    .is_some_and(|tag| {
                        tag.len() <= 40
                            && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    return None;
                }
                creates_container = true;
            } else if callee.kind() != "member_expression"
                || !expression(callee, "property")
                    .is_some_and(|p| matches!(text(p, source), "replace" | "getAttribute"))
            {
                return None;
            }
        }
        if n.kind() == "assignment_expression" {
            let target = expression(n, "left")?;
            let target_text = text(target, source);
            if target_text == format!("{cache}.innerHTML") {
                let rhs = expression(n, "right")?;
                quoted |= rhs.kind() == "template_string";
                if rhs.kind() == "template_string" {
                    let substitutions = (0..rhs.named_child_count())
                        .filter_map(|i| rhs.named_child(i))
                        .filter(|n| n.kind() == "template_substitution")
                        .collect::<Vec<_>>();
                    if substitutions.len() != 1 {
                        return None;
                    }
                    let substitution = substitutions[0];
                    let prefix = source.get(rhs.start_byte() + 1..substitution.start_byte())?;
                    let suffix = source.get(substitution.end_byte()..rhs.end_byte() - 1)?;
                    let captures = boundary_pattern.captures(prefix)?;
                    if suffix != format!("{}>", &captures[3]) {
                        return None;
                    }
                    boundary = Some(
                        json!({"tag":captures[1].to_ascii_lowercase(),"attribute":captures[2].to_ascii_lowercase(),"quote":&captures[3]}),
                    );
                }
                raw |= rhs.kind() == "identifier";
            } else if target_text != cache {
                return None;
            }
        }
        for i in 0..n.named_child_count() {
            if let Some(c) = n.named_child(i) {
                stack.push(c);
            }
        }
    }
    if !creates_container || !quoted || !raw || boundary.is_none() {
        return None;
    }
    Some(
        json!({"kind":"dom_decoder_replay","helper_source":text(function,source),"cache_binding":cache,
        "attribute_boundary":boundary,
        "related_branch_count":2,"scope":"Exact bounded decoder helper replay; caller input trust and original reachability are not established."}),
    )
}
fn provenance(node: Node<'_>, input: Node<'_>, source: &str) -> Value {
    if input.kind() != "identifier" {
        return json!({"kind":"computed_expression","expression":text(input,source).chars().take(200).collect::<String>()});
    }
    let name = text(input, source);
    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(
            parent.kind(),
            "lexical_declaration" | "variable_declaration"
        ) {
            for i in 0..parent.named_child_count() {
                let Some(decl) = parent.named_child(i) else {
                    continue;
                };
                if decl.end_byte() >= node.start_byte() {
                    continue;
                }
                let Some(binding) = expression(decl, "name") else {
                    continue;
                };
                let Some(call) = expression(decl, "value") else {
                    continue;
                };
                if binding.kind() != "object_pattern" || call.kind() != "call_expression" {
                    continue;
                }
                for j in 0..binding.named_child_count() {
                    let Some(pair) = binding.named_child(j) else {
                        continue;
                    };
                    let key = expression(pair, "key");
                    let bound = expression(pair, "value");
                    if key.is_some_and(|n| text(n, source) == "code")
                        && bound.is_some_and(|n| text(n, source) == name)
                    {
                        return json!({"kind":"same_declaration_call_result","binding":name,"property":"code",
                            "producer":expression(call,"function").map(|n|text(n,source)),"source":text(decl,source).chars().take(500).collect::<String>(),
                            "producer_arguments":expression(call,"arguments").map(|args|(0..args.named_child_count()).filter_map(|i|args.named_child(i)).map(|n|text(n,source).chars().take(150).collect::<String>()).collect::<Vec<_>>()),
                            "scope":"Syntactic local def-use link; producer internals and template trust are unresolved."});
                    }
                }
            }
            break;
        }
        if matches!(
            parent.kind(),
            "function_expression" | "function_declaration" | "method_definition"
        ) {
            break;
        }
        current = parent;
    }
    json!({"kind":"unresolved_binding","binding":name})
}
pub fn recipe(rule: &str, node: Node<'_>, source: &str) -> Value {
    match rule {
        "main_world" => {
            let callee=expression(node,"function").map(|n|text(n,source)).unwrap_or("");
            let config=expression(node,"arguments").and_then(|n|n.named_child(0));
            if native_api_name(callee)==Some("scripting.executeScript")
                && config.and_then(|n|own_property(n,"world",source)).and_then(|n|value(n,source))==Some(json!("MAIN")) {
                let mut recipe=api_recipe("main_world_api","scripting.executeScript",callee,node,source);
                recipe["world"]=json!("MAIN");
                recipe["source_function_present"]=json!(config.and_then(|n|own_property(n,"func",source)).is_some());
                recipe["source_files_present"]=json!(config.and_then(|n|own_property(n,"files",source)).is_some());
                return recipe;
            }
            json!({"kind":"unsupported","scope":"MAIN-world options or API binding could not be represented by a native control recipe."})
        }
        "html_sink" => {
            if let Some(helper) = helper_recipe(node, source) {
                return helper;
            }
            let rhs = expression(node, "right")
                .or_else(|| expression(node, "arguments").and_then(|n| n.named_child(0)));
            if let Some(input) = rhs {
                if direct_dom_field(input, source) {
                    let method =
                        ancestor_function(node).filter(|n| n.kind() == "method_definition");
                    // Preserve the whole containing method for offline source review,
                    // but do not execute unresolved surrounding bindings.
                    return json!({"kind":"dom_text_to_html","input_expression":text(input,source),"input_property":expression(input,"property").map(|n|text(n,source)),
                        "receiver_expression":expression(node,"left").and_then(|n|expression(n,"object")).map(|n|text(n,source)),
                        "context":method.map(|n|text(n,source).chars().take(2500).collect::<String>()),
                        "scope":"DOM text-to-HTML transformation replay; original receiver, caller and reachability require runtime evidence."});
                }
            }
            json!({"kind":"html_boundary_probe","scope":"Unresolved HTML input; generic replay cannot clear this source path."})
        }
        "dynamic_code" => {
            let input = expression(node, "arguments")
                .and_then(|n| n.named_child(n.named_child_count().checked_sub(1)?));
            json!({"kind":"code_generation_policy","input_provenance":input.map(|n|provenance(node,n,source)),
                "scope":"Native Function policy in a trusted page under the original manifest; original constructor input and reachability remain separate."})
        }
        "traffic_control" => {
            let callee = expression(node, "function")
                .map(|n| text(n, source))
                .unwrap_or("");
            if native_api_name(callee)==Some("webRequest.onAuthRequired.addListener") {
                let args=expression(node,"arguments");
                let mut recipe=api_recipe("auth_required_api","webRequest.onAuthRequired.addListener",callee,node,source);
                recipe["literal_filter"]=args.and_then(|n|n.named_child(1)).and_then(|n|value(n,source)).unwrap_or(Value::Null);
                recipe["literal_extra_info"]=args.and_then(|n|n.named_child(2)).and_then(|n|value(n,source)).unwrap_or(Value::Null);
                recipe["source_callback_evaluated"]=json!(false);
                return recipe;
            }
            let config = expression(node, "arguments")
                .and_then(|n| n.named_child(0))
                .and_then(|n| value(n, source));
            json!({"kind":if callee=="chrome.proxy.settings.set" || callee=="browser.proxy.settings.set" {"proxy_setting"}else{"traffic_control_probe"},
                "literal_configuration":config,"scope":"Literal argument validation and private-profile Chrome setting readback; original call execution is not inferred."})
        }
        _ => json!({"kind":"unsupported","scope":"No replay recipe for this rule."}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn inspect(source: &str, kind: &str, rule: &str) -> Value {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == kind {
                return recipe(rule, n, source);
            }
            for i in (0..n.named_child_count()).rev() {
                if let Some(c) = n.named_child(i) {
                    stack.push(c);
                }
            }
        }
        panic!("missing node")
    }
    #[test]
    fn native_api_recipes_bind_exact_source_without_evaluating_callbacks() {
        for prefix in ["chrome", "browser", "globalThis.chrome", "self.browser"] {
            let source=format!("{prefix}.scripting.executeScript({{target:unknown,world:'MAIN',func:untrusted}})");
            let r=inspect(&source,"call_expression","main_world");
            assert_eq!(r["kind"],"main_world_api");
            assert_eq!(r["source_range"],json!([0,source.len()]));
            assert_eq!(r["source_call_sha256"],format!("{:x}",Sha256::digest(source.as_bytes())));
        }
        for options in ["unknown", "{world:'MAIN',...options}", "{world:'MAIN',world:other}", "{[unknown]:value,world:'MAIN'}"] {
            let r=inspect(&format!("chrome.scripting.executeScript({options})"),"call_expression","main_world");
            assert_ne!(r["kind"],"main_world_api");
        }
        let r=inspect("chrome.webRequest.onAuthRequired.addListener(callback,{urls:options&&options.urls||['<all_urls>']},modes)","call_expression","traffic_control");
        assert_eq!(r["kind"],"auth_required_api");
        assert!(r["literal_filter"].is_null());assert!(r["literal_extra_info"].is_null());
        assert_eq!(r["source_callback_evaluated"],false);
    }
    #[test]
    fn proxy_arguments_are_parsed_without_evaluating_code() {
        let result = inspect(
            "chrome.proxy.settings.set({value:{mode:'direct'},scope:'regular'})",
            "call_expression",
            "traffic_control",
        );
        assert_eq!(result["literal_configuration"]["value"]["mode"], "direct");
        let unknown = inspect(
            "chrome.proxy.settings.set(getConfig())",
            "call_expression",
            "traffic_control",
        );
        assert!(unknown["literal_configuration"].is_null());
    }
    #[test]
    fn tracks_destructured_code_without_a_library_or_extension_name() {
        let result=inspect("const {code:payload}=compilerX.make(template,options), result=new Function('Framework',payload);","new_expression","dynamic_code");
        assert_eq!(result["input_provenance"]["producer"], "compilerX.make");
        assert_eq!(
            result["input_provenance"]["kind"],
            "same_declaration_call_result"
        );
    }
    #[test]
    fn decoder_replay_includes_the_unescaped_alternate_branch() {
        let result=inspect("const options={decode:function(input,attribute=false){return cache||(cache=document.createElement('div')),attribute?(cache.innerHTML=`<span data-other=\"${input.replace(/\"/g,'&quot;')}\">`,cache.children[0].getAttribute('data-other')):(cache.innerHTML=input,cache.textContent)}};","assignment_expression","html_sink");
        let _ = result;
        let source="const options={decode:function(input,attribute=false){return cache||(cache=document.createElement('div')),attribute?(cache.innerHTML=`<span data-other=\"${input.replace(/\"/g,'&quot;')}\">`,cache.children[0].getAttribute('data-other')):(cache.innerHTML=input,cache.textContent)}};";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let observations = crate::security_analysis::scan_javascript(
            "other-bundle.js",
            source,
            tree.root_node(),
            false,
        );
        let check = observations
            .iter()
            .find(|item| item.rule_id == "html_sink")
            .unwrap();
        assert_eq!(check.validation["recipe"]["kind"], "dom_decoder_replay");
        assert_eq!(check.validation["recipe"]["related_branch_count"], 2);
        assert_eq!(
            check.validation["recipe"]["attribute_boundary"]["tag"],
            "span"
        );
        assert_eq!(
            check.validation["recipe"]["attribute_boundary"]["attribute"],
            "data-other"
        );
        assert!(check.validation["recipe"]["helper_source"]
            .as_str()
            .unwrap()
            .contains("cache.innerHTML=input"));
    }
}
