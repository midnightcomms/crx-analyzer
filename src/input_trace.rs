//! Bounded, syntactic input traces. Edges describe source operations, never trust.
use serde_json::{json, Value};
use tree_sitter::Node;

fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}
fn field<'a>(node: Node<'a>, name: &str) -> Option<Node<'a>> {
    node.child_by_field_name(name)
}
fn short(node: Node<'_>, source: &str) -> String {
    text(node, source).chars().take(400).collect()
}
pub struct SourceMap {
    lines: Vec<usize>,
    corrections: Vec<(usize, usize)>,
}
impl SourceMap {
    pub fn new(source: &str) -> Self {
        let mut lines = vec![0];
        let mut corrections = vec![(0, 0)];
        let mut delta = 0;
        for (offset, c) in source.char_indices() {
            if c == '\n' {
                lines.push(offset + 1);
            }
            if !c.is_ascii() {
                delta += c.len_utf8() - c.len_utf16();
                corrections.push((offset + c.len_utf8(), delta));
            }
        }
        Self { lines, corrections }
    }
    pub(crate) fn point(&self, offset: usize) -> Value {
        let line = self.lines.partition_point(|start| *start <= offset) - 1;
        let correction = |offset| {
            self.corrections[self
                .corrections
                .partition_point(|(position, _)| *position <= offset)
                - 1]
            .1
        };
        json!({"line":line,"column":offset-self.lines[line]-(correction(offset)-correction(self.lines[line]))})
    }
}
fn function(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "function_expression" | "function_declaration" | "arrow_function" | "method_definition"
    )
}
fn capture(enclosing: Node<'_>, source: &str, map: &SourceMap) -> Option<Value> {
    let mut nodes = vec![enclosing];
    let mut count = 0;
    while let Some(node) = nodes.pop() {
        count += 1;
        if count > 2500 || node.kind() == "this" {
            return None;
        }
        if node != enclosing && function(node) {
            continue;
        }
        for i in 0..node.named_child_count() {
            if let Some(child) = node.named_child(i) {
                nodes.push(child);
            }
        }
    }
    let mut anchor = enclosing;
    let expression = if enclosing.kind() == "function_declaration" {
        text(field(enclosing, "name")?, source).to_string()
    } else if enclosing.kind() == "method_definition" {
        let mut class = enclosing.parent()?;
        while class.kind() != "class_declaration" {
            class = class.parent()?;
        }
        anchor = class;
        let owner = text(field(class, "name")?, source);
        let method = text(field(enclosing, "name")?, source);
        if !text(enclosing, source).starts_with("static ") {
            return None;
        }
        format!("{owner}.{method}")
    } else {
        let pair = enclosing.parent()?;
        if pair.kind() != "pair" {
            return None;
        }
        let property = text(field(pair, "key")?, source);
        let declaration = pair.parent()?.parent()?;
        if declaration.kind() != "variable_declarator" {
            return None;
        }
        let owner = field(declaration, "name")?;
        if owner.kind() != "identifier" {
            return None;
        }
        anchor = declaration.parent()?;
        format!("{}.{property}", text(owner, source))
    };
    if expression.len() > 160
        || !expression
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.'))
    {
        return None;
    }
    let mut next = anchor.next_named_sibling()?;
    while next.kind() == "function_declaration" {
        next = next.next_named_sibling()?;
    }
    Some(
        json!({"expression":expression,"start":map.point(next.start_byte()),"end":map.point(next.end_byte()),
        "scope":"Function reference captured after its source binding initializes; subsequent calls are explicitly synthetic."}),
    )
}
pub fn inspect(node: Node<'_>, source: &str) -> Value {
    inspect_with_map(node, source, &SourceMap::new(source))
}
pub fn inspect_with_map(node: Node<'_>, source: &str, map: &SourceMap) -> Value {
    let mut enclosing = node;
    while !function(enclosing) {
        let Some(parent) = enclosing.parent() else {
            break;
        };
        enclosing = parent;
    }
    let mut parameters = Vec::new();
    if let Some(args) = field(enclosing, "parameters") {
        for i in 0..args.named_child_count() {
            let Some(mut arg) = args.named_child(i) else {
                continue;
            };
            if arg.kind() == "assignment_pattern" {
                if let Some(left) = field(arg, "left") {
                    arg = left;
                }
            }
            if arg.kind() == "identifier" {
                parameters.push(text(arg, source));
            }
        }
    } else if let Some(arg) = field(enclosing, "parameter") {
        if arg.kind() == "identifier" {
            parameters.push(text(arg, source));
        }
    }
    let input = field(node, "right").or_else(|| {
        field(node, "arguments").and_then(|a| a.named_child(a.named_child_count().checked_sub(1)?))
    });
    let mut samples = Vec::new();
    if let Some(input) = input {
        if matches!(
            input.kind(),
            "identifier" | "member_expression" | "subscript_expression"
        ) {
            samples.push(short(input, source));
        }
    }
    samples.extend(parameters.iter().take(4).map(|s| s.to_string()));
    samples.sort();
    samples.dedup();
    let mut edges = Vec::new();
    let mut stack = vec![enclosing];
    let mut visited = 0;
    while let Some(current) = stack.pop() {
        visited += 1;
        if visited > 2500 || edges.len() >= 30 {
            break;
        }
        if current != enclosing && function(current) {
            continue;
        }
        if matches!(
            current.kind(),
            "assignment_expression" | "variable_declarator"
        ) {
            let left = field(current, "left").or_else(|| field(current, "name"));
            let right = field(current, "right").or_else(|| field(current, "value"));
            if let (Some(left), Some(right)) = (left, right) {
                edges.push(json!({"kind":"local_assignment","target":short(left,source),"value":short(right,source),
                    "location":map.point(current.start_byte())}));
            }
        } else if current.kind() == "call_expression" {
            let callee = field(current, "function")
                .map(|n| text(n, source))
                .unwrap_or("");
            if callee.ends_with(".querySelector")
                || callee.ends_with(".querySelectorAll")
                || callee.ends_with(".createElement")
            {
                edges.push(json!({"kind":"DOM_API_shaped_call","expression":short(current,source),"location":map.point(current.start_byte())}));
            }
        }
        for i in (0..current.named_child_count()).rev() {
            if let Some(child) = current.named_child(i) {
                stack.push(child);
            }
        }
    }
    let mut binding = field(enclosing, "name").map(|n| short(n, source));
    if let Some(parent) = enclosing.parent() {
        if parent.kind() == "pair" {
            binding = field(parent, "key").map(|n| short(n, source));
        }
        if parent.kind() == "variable_declarator" {
            binding = field(parent, "name").map(|n| short(n, source));
        }
    }
    json!({"model_version":"local-input-trace-v1","source_site":{"start":map.point(node.start_byte()),"end":map.point(node.end_byte())},
        "function":{"binding":binding,"parameters":parameters,"start":map.point(enclosing.start_byte()),"end":map.point(enclosing.end_byte()),
            "source":if text(enclosing,source).len()<=8000 {Some(text(enclosing,source))}else{None}},
        "sample_expressions":samples,"edges":edges,"truncated":visited>2500 || edges.len()>=30,
        "input_expression":input.filter(|n|text(*n,source).len()<=1000).map(|n|text(n,source)),
        "capture":capture(enclosing,source,map),
        "scope":"Syntactic local assignments and DOM-shaped operations. External callers, aliases and input trust are not inferred."})
}

#[cfg(test)]
mod tests {
    use super::*;
    fn trace(source: &str) -> Value {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "new_expression" {
                return inspect(n, source);
            }
            for i in 0..n.named_child_count() {
                stack.push(n.named_child(i).unwrap());
            }
        }
        panic!("missing constructor")
    }
    #[test]
    fn renamed_compiler_and_dom_fallback_are_traced_without_trust_inference() {
        let t=trace("function unrelated(template,options){if(template.nodeType)template=template.innerHTML;const {code:body}=maker.compile(template,options);return new Function('ctx',body);}");
        assert!(t["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["value"] == "template.innerHTML"));
        assert!(t["sample_expressions"]
            .as_array()
            .unwrap()
            .contains(&json!("body")));
        assert_eq!(t["function"]["binding"], "unrelated");
    }
    #[test]
    fn browser_positions_use_utf16_and_nested_functions_stay_separate() {
        let source="function f(input){const icon='😀';function nested(){input=document.cookie;}return new Function(input);}";
        let t = trace(source);
        let offset = source.find("new Function").unwrap();
        assert_eq!(
            t["source_site"]["start"]["column"],
            source[..offset].encode_utf16().count()
        );
        assert!(!t["edges"].to_string().contains("document.cookie"));
        let multiline = "// ééé😀\nfunction f(x){return new Function(x);}";
        let mapped = trace(multiline);
        assert_eq!(mapped["source_site"]["start"]["line"], 1);
        assert_eq!(
            mapped["source_site"]["start"]["column"],
            multiline
                .split('\n')
                .nth(1)
                .unwrap()
                .find("new Function")
                .unwrap()
        );
    }
}
