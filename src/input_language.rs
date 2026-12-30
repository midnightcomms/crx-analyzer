//! Source-bound HTML value construction. This proves a restricted value shape,
//! not caller authorization, sink execution, or the safety of fixed markup.
use serde_json::{json, Value};
use tree_sitter::Node;

pub const MODEL: &str = "html-input-language-v1";

fn field<'t>(node: Node<'t>, key: &str) -> Option<Node<'t>> { node.child_by_field_name(key) }
fn text<'s>(node: Node<'_>, source: &'s str) -> &'s str { source.get(node.byte_range()).unwrap_or("") }

/// Bindings are expanded only by the lexical index, which checks writes,
/// shadowing, private scope, eval/with and argument aliasing before resolving.
pub fn inspect<'t>(input: Node<'t>, source: &str, mut resolve: impl FnMut(Node<'t>) -> Option<Node<'t>>) -> Option<Value> {
    fn walk<'t>(node: Node<'t>, source: &str, resolve: &mut impl FnMut(Node<'t>) -> Option<Node<'t>>,
        path: &mut Vec<usize>, budget: &mut usize) -> Option<Value> {
        if *budget == 0 || path.len() >= 24 || path.contains(&node.id()) { return None; }
        *budget -= 1;
        path.push(node.id());
        let result = (|| {
            let raw=text(node,source);
            if raw.len()>4096 {return None;}
            match node.kind() {
                "parenthesized_expression" => walk(node.named_child(0)?,source,resolve,path,budget),
                "string" => {
                    let value=if raw.starts_with('"') {serde_json::from_str::<Value>(raw).ok()?.as_str()?.to_owned()}
                        else {let value=raw.get(1..raw.len().checked_sub(1)?)?;if value.contains('\\'){return None;}value.to_owned()};
                    Some(json!({"op":"literal","value":value}))
                }
                "template_string" if !raw.contains("${") && !raw.contains('\\') =>
                    Some(json!({"op":"literal","value":raw.get(1..raw.len().checked_sub(1)?)?})),
                "number" | "true" | "false" | "null" => {
                    let value:Value=serde_json::from_str(raw).ok()?;
                    Some(json!({"op":"literal","value":value}))
                }
                "ternary_expression" => Some(json!({"op":"choice","inputs":[
                    walk(field(node,"consequence")?,source,resolve,path,budget)?,
                    walk(field(node,"alternative")?,source,resolve,path,budget)?]})),
                "binary_expression" => {
                    let operator=text(field(node,"operator")?,source);
                    if operator=="+" {
                        let left=walk(field(node,"left")?,source,resolve,path,budget)?;
                        let right=walk(field(node,"right")?,source,resolve,path,budget)?;
                        Some(json!({"op":"add","inputs":[left,right]}))
                    } else if matches!(operator,"-"|"*"|"/"|"%"|"**"|"<<"|">>"|">>>"|"&"|"|"|"^") {
                        // These operators produce Number/BigInt or throw. Object
                        // coercion can have effects; its result cannot add HTML
                        // delimiters to the assigned numeric value.
                        Some(json!({"op":"numeric","expression":raw}))
                    } else {None}
                }
                "unary_expression" if matches!(text(field(node,"operator")?,source),"+"|"-"|"~") =>
                    Some(json!({"op":"numeric","expression":raw})),
                "identifier" => {
                    let value=resolve(node)?;
                    Some(json!({"op":"binding","name":raw,"definition_range":[value.start_byte(),value.end_byte()],
                        "input":walk(value,source,resolve,path,budget)?}))
                }
                _ => None,
            }
        })();
        path.pop();result
    }
    let construction=walk(input,source,&mut resolve,&mut Vec::new(),&mut 128)?;
    Some(json!({"model_version":MODEL,"expression":text(input,source),"input_range":[input.start_byte(),input.end_byte()],
        "construction":construction,"method":"All value branches and closed bindings checked; conditions select values but do not contribute text",
        "scope":"Fixed packaged text and numeric substitutions only. This does not establish who called the function, that it ran, or that fixed markup is harmless."}))
}

/// Recheck the bounded construction grammar when loading saved evidence.
pub fn valid(proof:&Value, expression:&Value)->bool {
    fn node(value:&Value,depth:usize,budget:&mut usize)->bool {
        if depth>24||*budget==0{return false;}*budget-=1;
        match value["op"].as_str() {
            Some("literal")=>matches!(&value["value"],Value::String(s)if s.len()<=4096)||value["value"].is_number()||value["value"].is_boolean()||value.get("value")==Some(&Value::Null),
            Some("choice"|"add")=>value["inputs"].as_array().is_some_and(|v|v.len()==2&&v.iter().all(|v|node(v,depth+1,budget))),
            Some("binding")=>value["name"].as_str().is_some_and(|s|s.len()<=256)&&value["definition_range"].as_array().is_some_and(|r|r.len()==2&&r[0].is_u64()&&r[1].as_u64()>r[0].as_u64())&&node(&value["input"],depth+1,budget),
            Some("numeric")=>{
                let Some(source)=value["expression"].as_str().filter(|s|s.len()<=4096)else{return false;};
                let mut parser=tree_sitter::Parser::new();
                if parser.set_language(&tree_sitter_javascript::LANGUAGE.into()).is_err(){return false;}
                let wrapped=format!("({source})");let Some(tree)=parser.parse(&wrapped,None)else{return false;};let root=tree.root_node();
                if root.has_error()||root.named_child_count()!=1{return false;}
                let Some(mut n)=root.named_child(0).and_then(|n|n.named_child(0))else{return false;};
                while n.kind()=="parenthesized_expression" {let Some(child)=n.named_child(0)else{return false;};n=child;}
                match n.kind(){"unary_expression"=>field(n,"operator").is_some_and(|o|matches!(text(o,&wrapped),"+"|"-"|"~")),
                    "binary_expression"=>field(n,"operator").is_some_and(|o|matches!(text(o,&wrapped),"-"|"*"|"/"|"%"|"**"|"<<"|">>"|">>>"|"&"|"|"|"^")),_=>false}
            }
            _=>false,
        }
    }
    proof["model_version"]==MODEL && proof["expression"]==*expression && expression.as_str().is_some_and(|s|!s.is_empty()&&s.len()<=4096)
        && node(&proof["construction"],0,&mut 128)
}

#[cfg(test)]mod tests {
    use super::*;
    fn check(source:&str)->Option<Value>{
        let mut parser=tree_sitter::Parser::new();parser.set_language(&tree_sitter_javascript::LANGUAGE.into()).unwrap();
        let tree=parser.parse(source,None).unwrap();let input=tree.root_node().named_child(0)?.named_child(0)?;
        inspect(input,source,|_|None)
    }
    #[test]fn choices_exclude_conditions_but_check_every_value_branch(){
        for source in ["test()?'Left':'Right'","'probe'+(+external)","'<i id=\"'+(3*external)+'\">'", "condition?('x'+(-unknown)):'y'"]{
            let p=check(source).unwrap();assert!(valid(&p,&json!(source)),"{source}");
        }
        for source in ["flag?'safe':foreign", "'prefix'+foreign", "foreign||'fixed'", "foreign&&'fixed'", "foreign??'fixed'", "external+1", "String(external)", "`${external}`"]{assert!(check(source).is_none(),"{source}");}
    }
    #[test]fn stored_numeric_proofs_cannot_change_into_unrestricted_expressions(){
        let mut proof=check("'prefix'+(+external)").unwrap();proof["construction"]["inputs"][1]["expression"]=json!("external");assert!(!valid(&proof,&json!("'prefix'+(+external)")));
    }
}
