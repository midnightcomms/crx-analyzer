//! Bounded lexical caller and input-origin analysis. No archive code executes here.
use crate::input_trace::SourceMap;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use tree_sitter::Node;
mod owasp;
mod query_inputs;
mod routes;

pub const MODEL: &str = "caller-trust-v1";
fn text<'s>(n: Node<'_>, s: &'s str) -> &'s str {
    s.get(n.byte_range()).unwrap_or("")
}
fn field<'t>(n: Node<'t>, name: &str) -> Option<Node<'t>> {
    n.child_by_field_name(name)
}
fn function(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
    )
}
fn scope(n: Node<'_>) -> bool {
    function(n)
        || matches!(
            n.kind(),
            "program"
                | "statement_block"
                | "catch_clause"
                | "for_statement"
                | "for_in_statement"
                | "switch_body"
                | "class_body"
        )
}
fn enclosing(mut n: Node<'_>) -> Node<'_> {
    while !function(n) {
        let Some(p) = n.parent() else {
            break;
        };
        n = p;
    }
    n
}
fn arguments_owner(mut n: Node<'_>) -> Node<'_> {
    while let Some(parent) = n.parent() {
        n = parent;
        if function(n) && n.kind() != "arrow_function" {
            return n;
        }
    }
    n
}
fn parent_scope(mut n: Node<'_>, var: bool) -> Node<'_> {
    loop {
        if if var {
            function(n) || n.kind() == "program"
        } else {
            scope(n)
        } {
            return n;
        }
        let Some(p) = n.parent() else {
            return n;
        };
        n = p;
    }
}
fn unwrap(mut n: Node<'_>) -> Node<'_> {
    while n.kind() == "parenthesized_expression" && n.named_child_count() == 1 {
        n = n.named_child(0).unwrap();
    }
    n
}
#[derive(Clone)]
struct Binding<'t> {
    name: Node<'t>,
    scope: Node<'t>,
    value: Option<Node<'t>>,
    projection: Option<String>,
    immutable: bool,
    param: Option<(Node<'t>, usize)>,
}
#[derive(Clone, Hash, PartialEq, Eq)]
enum Slot {
    Binding(usize),
    Property(usize, String),
}
#[derive(Default)]
struct Callers<'t> {
    calls: Vec<Node<'t>>,
    blockers: BTreeSet<String>,
    escapes: Vec<Value>,
}
#[derive(Default)]
struct Flow {
    origins: BTreeSet<String>,
    steps: Vec<Value>,
    blockers: BTreeSet<String>,
}
impl Flow {
    fn unknown(reason: &str) -> Self {
        let mut f = Self::default();
        f.origins.insert("unknown".into());
        f.blockers.insert(reason.into());
        f
    }
    fn origin(kind: &str, expression: &str) -> Self {
        let mut f = Self::default();
        f.origins.insert(kind.into());
        f.steps.push(
            json!({"kind":kind,"expression":expression.chars().take(220).collect::<String>()}),
        );
        f
    }
    fn join(&mut self, other: Self) {
        self.origins.extend(other.origins);
        self.blockers.extend(other.blockers);
        self.steps.extend(
            other
                .steps
                .into_iter()
                .take(32usize.saturating_sub(self.steps.len())),
        );
    }
}
pub struct Index<'t, 's> {
    source: &'s str,
    root: Node<'t>,
    bindings: Vec<Binding<'t>>,
    by_scope: HashMap<(usize, String), Vec<usize>>,
    refs: HashMap<String, Vec<Node<'t>>>,
    references_by_binding: std::cell::OnceCell<HashMap<usize, Vec<Node<'t>>>>,
    resolve_cache: std::cell::RefCell<HashMap<usize, Option<usize>>>,
    declarations: HashSet<usize>,
    writes: HashSet<usize>,
    truncated: bool,
    direct_dynamic_eval: bool,
    arguments_functions: HashSet<usize>,
    escaped_names: bool,
    is_module: bool,
    message_calls: Vec<Node<'t>>,
    routes: std::cell::OnceCell<routes::Routes<'t>>,
}
impl<'t, 's> Index<'t, 's> {
    pub fn new(root: Node<'t>, source: &'s str) -> Self {
        let mut index = Self {
            source,
            root,
            bindings: vec![],
            by_scope: HashMap::new(),
            refs: HashMap::new(),
            references_by_binding: std::cell::OnceCell::new(),
            resolve_cache: std::cell::RefCell::new(HashMap::new()),
            declarations: HashSet::new(),
            writes: HashSet::new(),
            truncated: false,
            direct_dynamic_eval: false,
            arguments_functions: HashSet::new(),
            escaped_names: false,
            is_module: false,
            message_calls: vec![],
            routes: std::cell::OnceCell::new(),
        };
        let mut stack = vec![root];
        let mut nodes = 0;
        let mut references = 0;
        let mut write_nodes = vec![];
        while let Some(n) = stack.pop() {
            nodes += 1;
            if nodes > 2_000_000 || index.bindings.len() > 100_000 || references > 350_000 {
                index.truncated = true;
                break;
            }
            match n.kind() {
                "identifier" | "shorthand_property_identifier" => {
                    index.escaped_names |= text(n, source).contains('\\');
                    index
                        .refs
                        .entry(text(n, source).to_string())
                        .or_default()
                        .push(n);
                    references += 1;
                }
                "import_statement" | "export_statement" => index.is_module = true,
                "function_declaration" | "class_declaration" => {
                    if let Some(name) = field(n, "name") {
                        index.bind(
                            name,
                            parent_scope(n.parent().unwrap_or(root), false),
                            Some(n),
                            None,
                            true,
                            None,
                        );
                    }
                }
                "function_expression" => {
                    if let Some(name) = field(n, "name") {
                        index.bind(name, n, Some(n), None, true, None);
                    }
                }
                "variable_declarator" => {
                    if let Some(name) = field(n, "name") {
                        let declaration = n.parent().unwrap_or(n);
                        let immutable = text(declaration, source).starts_with("const ");
                        let var = declaration.kind() == "variable_declaration";
                        index.pattern(
                            name,
                            parent_scope(declaration, var),
                            field(n, "value"),
                            immutable,
                        );
                    }
                }
                "assignment_expression" | "augmented_assignment_expression" => {
                    if let Some(left) = field(n, "left") {
                        write_nodes.push(left);
                    }
                }
                "update_expression" => {
                    if let Some(arg) = field(n, "argument").or_else(|| n.named_child(0)) {
                        write_nodes.push(arg);
                    }
                }
                "for_in_statement" => {
                    if let Some(left) = field(n, "left") {
                        if let Some(kind) = field(n, "kind") {
                            if left.kind() == "identifier" {
                                index.bind(
                                    left,
                                    parent_scope(n, text(kind, source) == "var"),
                                    None,
                                    None,
                                    false,
                                    None,
                                );
                            } else {
                                index.shadow_pattern(left, n);
                            }
                        } else {
                            write_nodes.push(left);
                        }
                    }
                }
                "with_statement" => {
                    index.direct_dynamic_eval = true;
                }
                "call_expression" => {
                    if field(n, "function").is_some_and(|f| text(f, source) == "eval") {
                        index.direct_dynamic_eval = true;
                    }
                    if field(n, "function").is_some_and(|f| {
                        matches!(
                            text(f, source),
                            "addEventListener"
                                | "window.addEventListener"
                                | "globalThis.addEventListener"
                        )
                    }) {
                        index.message_calls.push(n);
                    }
                }
                _ => {}
            }
            if function(n) {
                if let Some(params) = field(n, "parameters") {
                    for i in 0..params.named_child_count() {
                        if let Some(mut p) = params.named_child(i) {
                            let mut default = None;
                            if p.kind() == "assignment_pattern" {
                                default = field(p, "right");
                                if let Some(left) = field(p, "left") {
                                    p = left;
                                }
                            }
                            if p.kind() == "identifier" {
                                index.bind(p, n, default, None, false, Some((n, i)));
                            } else {
                                index.shadow_pattern(p, n);
                            }
                        }
                    }
                } else if let Some(p) = field(n, "parameter") {
                    if p.kind() == "identifier" {
                        index.bind(p, n, None, None, false, Some((n, 0)));
                    }
                }
            }
            if n.kind() == "catch_clause" {
                if let Some(p) = field(n, "parameter") {
                    if p.kind() == "identifier" {
                        index.bind(p, n, None, None, false, None);
                    } else {
                        index.shadow_pattern(p, n);
                    }
                }
            }
            for i in (0..n.named_child_count()).rev() {
                if let Some(c) = n.named_child(i) {
                    stack.push(c);
                }
            }
        }
        for root in write_nodes {
            for n in Self::pattern_names(root) {
                if let Some(b) = index.resolve(n) {
                    index.writes.insert(b);
                }
            }
        }
        for reference in index.refs.get("arguments").cloned().unwrap_or_default() {
            if !index.declarations.contains(&reference.id()) && index.resolve(reference).is_none() {
                index
                    .arguments_functions
                    .insert(arguments_owner(reference).id());
            }
        }
        index
    }
    fn pattern_names(root: Node<'t>) -> Vec<Node<'t>> {
        let mut names = vec![];
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "identifier" | "shorthand_property_identifier_pattern" => names.push(n),
                "pair_pattern" => {
                    if let Some(v) = field(n, "value") {
                        stack.push(v);
                    }
                }
                "assignment_pattern" | "object_assignment_pattern" => {
                    if let Some(v) = field(n, "left") {
                        stack.push(v);
                    }
                }
                "array_pattern" | "object_pattern" | "rest_pattern" => {
                    for i in 0..n.named_child_count() {
                        if let Some(c) = n.named_child(i) {
                            stack.push(c);
                        }
                    }
                }
                _ => {}
            }
        }
        names
    }
    fn shadow_pattern(&mut self, n: Node<'t>, scope: Node<'t>) {
        for name in Self::pattern_names(n) {
            self.bind(name, scope, None, None, false, None);
        }
    }
    fn bind(
        &mut self,
        name: Node<'t>,
        scope: Node<'t>,
        value: Option<Node<'t>>,
        projection: Option<String>,
        immutable: bool,
        param: Option<(Node<'t>, usize)>,
    ) {
        let id = self.bindings.len();
        self.declarations.insert(name.id());
        self.by_scope
            .entry((scope.id(), text(name, self.source).into()))
            .or_default()
            .push(id);
        self.bindings.push(Binding {
            name,
            scope,
            value,
            projection,
            immutable,
            param,
        });
    }
    fn pattern(&mut self, n: Node<'t>, scope: Node<'t>, value: Option<Node<'t>>, immutable: bool) {
        if n.kind() == "identifier" {
            self.bind(n, scope, value, None, immutable, None);
        } else if n.kind() == "object_pattern" {
            for i in 0..n.named_child_count() {
                let Some(pair) = n.named_child(i) else {
                    continue;
                };
                if pair.kind() == "pair_pattern" {
                    if let (Some(k), Some(v)) = (field(pair, "key"), field(pair, "value")) {
                        if v.kind() == "identifier" {
                            self.bind(
                                v,
                                scope,
                                value,
                                Some(text(k, self.source).into()),
                                immutable,
                                None,
                            );
                        } else {
                            self.shadow_pattern(v, scope);
                        }
                    }
                } else if pair.kind() == "shorthand_property_identifier_pattern" {
                    self.bind(
                        pair,
                        scope,
                        value,
                        Some(text(pair, self.source).into()),
                        immutable,
                        None,
                    );
                }
            }
        } else {
            self.shadow_pattern(n, scope);
        }
    }
    fn resolve(&self, n: Node<'t>) -> Option<usize> {
        if !matches!(
            n.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            return None;
        }
        if let Some(cached) = self.resolve_cache.borrow().get(&n.id()).copied() {
            return cached;
        }
        let name = text(n, self.source);
        let mut p = n.parent();
        let mut result = None;
        while let Some(current) = p {
            if scope(current) {
                if let Some(ids) = self.by_scope.get(&(current.id(), name.to_string())) {
                    result = (ids.len() == 1).then_some(ids[0]);
                    break;
                }
            }
            p = current.parent();
        }
        if self.resolve_cache.borrow().len() < 350_000 {
            self.resolve_cache.borrow_mut().insert(n.id(), result);
        }
        result
    }
    fn strict(&self, mut n: Node<'t>) -> bool {
        if self.is_module {
            return true;
        }
        loop {
            if n.kind() == "class_body" {
                return true;
            }
            if function(n) || n.kind() == "program" {
                let body = field(n, "body").unwrap_or(n);
                for i in 0..body.named_child_count() {
                    let Some(statement) = body.named_child(i) else {
                        break;
                    };
                    if statement.kind() != "expression_statement" {
                        break;
                    }
                    let Some(value) = statement.named_child(0) else {
                        break;
                    };
                    if value.kind() != "string" {
                        break;
                    }
                    if matches!(text(value, self.source), "\"use strict\"" | "'use strict'") {
                        return true;
                    }
                }
            }
            let Some(p) = n.parent() else {
                return false;
            };
            n = p;
        }
    }
    fn slot(&self, f: Node<'t>) -> Option<Slot> {
        if f.kind() == "function_declaration"
            || f.kind() == "function_expression" && field(f, "name").is_some()
        {
            if let Some(name) = field(f, "name") {
                if let Some((id, _)) = self
                    .bindings
                    .iter()
                    .enumerate()
                    .find(|(_, b)| b.name.id() == name.id())
                {
                    return Some(Slot::Binding(id));
                }
            }
        }
        let parent = f.parent()?;
        if parent.kind() == "variable_declarator" {
            let name = field(parent, "name")?;
            let id = self
                .bindings
                .iter()
                .position(|b| b.name.id() == name.id())?;
            return Some(Slot::Binding(id));
        }
        if parent.kind() == "pair" {
            let key = field(parent, "key")?;
            let object = parent.parent()?;
            let decl = object.parent()?;
            if decl.kind() != "variable_declarator" {
                return None;
            }
            let name = field(decl, "name")?;
            let id = self
                .bindings
                .iter()
                .position(|b| b.name.id() == name.id())?;
            return Some(Slot::Property(id, text(key, self.source).into()));
        }
        if f.kind() == "method_definition"
            && parent.kind() == "class_body"
            && text(f, self.source).starts_with("static ")
        {
            let class = parent.parent()?;
            let name = field(class, "name")?;
            let id = self
                .bindings
                .iter()
                .position(|b| b.name.id() == name.id())?;
            return Some(Slot::Property(
                id,
                text(field(f, "name")?, self.source).into(),
            ));
        }
        None
    }
    fn target(&self, expr: Node<'t>, depth: usize) -> Option<Node<'t>> {
        if depth > 12 {
            return None;
        }
        let expr = unwrap(expr);
        if function(expr) {
            return Some(expr);
        }
        if expr.kind() == "identifier" {
            let id = self.resolve(expr)?;
            let b = &self.bindings[id];
            if self.writes.contains(&id) || !b.immutable {
                return None;
            }
            let value = b.value?;
            if function(value) {
                return Some(value);
            }
            return self.target(value, depth + 1);
        }
        if expr.kind() == "member_expression" {
            let owner = field(expr, "object")?;
            if owner.kind() != "identifier" {
                return None;
            }
            let id = self.resolve(owner)?;
            let b = &self.bindings[id];
            if self.writes.contains(&id) || !b.immutable {
                return None;
            }
            let value = b.value?;
            let name = text(field(expr, "property")?, self.source);
            let body = if value.kind() == "class_declaration" {
                field(value, "body")?
            } else {
                value
            };
            let mut found = vec![];
            for i in 0..body.named_child_count() {
                let Some(p) = body.named_child(i) else {
                    continue;
                };
                if p.kind() == "pair"
                    && field(p, "key").is_some_and(|k| text(k, self.source) == name)
                {
                    if let Some(v) = field(p, "value") {
                        found.push(v);
                    }
                } else if p.kind() == "method_definition"
                    && field(p, "name").is_some_and(|k| text(k, self.source) == name)
                    && text(p, self.source).starts_with("static ")
                {
                    found.push(p);
                }
            }
            return (found.len() == 1 && function(found[0])).then(|| found[0]);
        }
        None
    }
    fn callers(&self, f: Node<'t>, map: &SourceMap) -> Callers<'t> {
        let mut result = Callers::default();
        let Some(slot) = self.slot(f) else {
            result
                .blockers
                .insert("Function has no supported stable lexical binding".into());
            return result;
        };
        let mut todo = vec![(slot, 0)];
        let mut visited = HashSet::new();
        let mut inspected = 0;
        while let Some((slot, depth)) = todo.pop() {
            if depth > 12 {
                result
                    .blockers
                    .insert("Alias/callback depth limit reached".into());
                continue;
            }
            if !visited.insert(slot.clone()) {
                continue;
            }
            let id = match &slot {
                Slot::Binding(id) | Slot::Property(id, _) => *id,
            };
            let b = &self.bindings[id];
            if let Some((owner, _)) = b.param {
                if self.arguments_functions.contains(&owner.id()) {
                    result.blockers.insert(
                        "Callback parameter can also be read through its owner's arguments object"
                            .into(),
                    );
                }
                if !self.strict(owner) {
                    result
                        .blockers
                        .insert("Callback parameter passes through a non-strict function".into());
                }
            }
            if b.scope.kind() == "program" && !self.is_module {
                result
                    .blockers
                    .insert("Top-level binding scope has not been proven private".into());
            }
            if self.writes.contains(&id) {
                result
                    .blockers
                    .insert("Binding is reassigned or updated".into());
            }
            let mut declaration = b.name.parent();
            while let Some(node) = declaration {
                if node.kind() == "export_statement" {
                    result
                        .blockers
                        .insert("Function or owner is exported from the module".into());
                    break;
                }
                if node.id() == b.scope.id() {
                    break;
                }
                declaration = node.parent();
            }
            if let Slot::Property(_, property) = &slot {
                if matches!(property.as_str(), "__proto__" | "prototype" | "constructor") {
                    result
                        .blockers
                        .insert("Prototype-sensitive property cannot close caller coverage".into());
                }
                if let Some(value) = b.value {
                    let body = if value.kind() == "class_declaration" {
                        field(value, "body").unwrap_or(value)
                    } else {
                        value
                    };
                    let mut keys = HashSet::new();
                    for i in 0..body.named_child_count() {
                        let p = body.named_child(i).unwrap();
                        let key = field(p, "key").or_else(|| field(p, "name"));
                        if !matches!(p.kind(), "pair" | "method_definition")
                            || key.is_none_or(|k| k.kind() != "property_identifier")
                            || key.is_some_and(|k| !keys.insert(text(k, self.source)))
                        {
                            result.blockers.insert(
                                "Owner has computed, duplicate, spread or initializer members"
                                    .into(),
                            );
                        }
                    }
                }
            }
            for reference in self.resolved_references().get(&id).into_iter().flatten() {
                inspected += 1;
                if inspected > 4000 {
                    result
                        .blockers
                        .insert("Reference inspection limit reached".into());
                    break;
                }
                let mut value = *reference;
                if let Slot::Property(_, property) = &slot {
                    let Some(parent) = reference.parent() else {
                        continue;
                    };
                    if parent.kind() == "member_expression"
                        && field(parent, "object") == Some(*reference)
                    {
                        if field(parent, "property")
                            .is_some_and(|p| text(p, self.source) == property)
                        {
                            value = parent;
                        } else {
                            continue;
                        }
                    } else if parent.kind() == "variable_declarator"
                        && field(parent, "value") == Some(*reference)
                    {
                        if let Some(name) = field(parent, "name") {
                            if let Some(alias) = self
                                .bindings
                                .iter()
                                .position(|b| b.name.id() == name.id() && b.immutable)
                            {
                                todo.push((Slot::Property(alias, property.clone()), depth + 1));
                                continue;
                            }
                        }
                    } else {
                        self.escape(
                            &mut result,
                            value,
                            map,
                            "Owner object escapes or is copied; property callers are not closed",
                        );
                        continue;
                    }
                }
                while value
                    .parent()
                    .is_some_and(|p| p.kind() == "parenthesized_expression")
                {
                    value = value.parent().unwrap();
                }
                let Some(parent) = value.parent() else {
                    continue;
                };
                if matches!(parent.kind(), "call_expression" | "new_expression")
                    && (field(parent, "function") == Some(value)
                        || field(parent, "constructor") == Some(value))
                {
                    if result.calls.len() < 64 {
                        result.calls.push(parent);
                    } else {
                        result.blockers.insert("Caller count limit reached".into());
                    }
                } else if parent.kind() == "variable_declarator"
                    && field(parent, "value") == Some(value)
                {
                    if let Some(name) = field(parent, "name") {
                        if let Some(alias) = self
                            .bindings
                            .iter()
                            .position(|b| b.name.id() == name.id() && b.immutable)
                        {
                            todo.push((Slot::Binding(alias), depth + 1));
                            continue;
                        }
                    }
                    self.escape(
                        &mut result,
                        value,
                        map,
                        "Mutable or unsupported function alias",
                    );
                } else if parent.kind() == "arguments" {
                    let call = parent.parent().unwrap();
                    let target = field(call, "function").and_then(|callee| self.target(callee, 0));
                    let position = (0..parent.named_child_count())
                        .position(|i| parent.named_child(i) == Some(value));
                    if let (Some(target), Some(position)) = (target, position) {
                        if let Some(parameter) = self
                            .bindings
                            .iter()
                            .position(|b| b.param == Some((target, position)))
                        {
                            todo.push((Slot::Binding(parameter), depth + 1));
                            continue;
                        }
                    }
                    self.escape(
                        &mut result,
                        value,
                        map,
                        "Function is passed to an unmodeled callback, registration or transform",
                    );
                } else if parent.kind() == "unary_expression"
                    && text(parent, self.source).starts_with("typeof ")
                {
                } else {
                    self.escape(
                        &mut result,
                        value,
                        map,
                        "Function reference escapes direct calls or immutable aliases",
                    );
                }
            }
        }
        result.calls.sort_by_key(|n| n.start_byte());
        result.calls.dedup_by_key(|n| n.id());
        if result.calls.is_empty() {
            result
                .blockers
                .insert("No closed direct caller was found; absence is not trust evidence".into());
        }
        if self.truncated || self.root.has_error() {
            result
                .blockers
                .insert("Source index is incomplete or has parse errors".into());
        }
        if self.indirect_caller_access(f) {
            result
                .blockers
                .insert("Indirect lexical access (eval, with or arguments) prevents closing caller coverage".into());
        }
        if self.escaped_names {
            result.blockers.insert(
                "Escaped identifier spellings are not normalized; caller coverage cannot be closed"
                    .into(),
            );
        }
        result
    }
    fn indirect_caller_access(&self, f: Node<'t>) -> bool {
        self.direct_dynamic_eval || (!self.strict(f) && self.arguments_functions.contains(&f.id()))
    }
    fn resolved_references(&self) -> &HashMap<usize, Vec<Node<'t>>> {
        self.references_by_binding.get_or_init(|| {
            let mut references = HashMap::<usize, Vec<Node<'t>>>::new();
            for n in self
                .refs
                .values()
                .flatten()
                .filter(|n| !self.declarations.contains(&n.id()))
            {
                if let Some(id) = self.resolve(*n) {
                    references.entry(id).or_default().push(*n);
                }
            }
            references
        })
    }
    fn escape(&self, result: &mut Callers<'t>, n: Node<'t>, map: &SourceMap, reason: &str) {
        result.blockers.insert(reason.into());
        if result.escapes.len() < 12 {
            let parent = n.parent().unwrap_or(n);
            result.escapes.push(json!({"reason":reason,"expression":text(parent,self.source).chars().take(260).collect::<String>(),"location":map.point(n.start_byte())}));
        }
    }
    fn flow(&self, n: Node<'t>, map: &SourceMap, depth: usize, seen: &mut HashSet<usize>) -> Flow {
        if depth > 12 {
            return Flow::unknown("Input trace depth limit reached");
        }
        let n = unwrap(n);
        match n.kind() {
            "string" | "number" | "true" | "false" | "null" => {
                Flow::origin("packaged_literal", text(n, self.source))
            }
            "template_string" if !text(n, self.source).contains("${") => {
                Flow::origin("packaged_literal", text(n, self.source))
            }
            "identifier" => {
                let Some(id) = self.resolve(n) else {
                    return Flow::unknown("Input depends on an unresolved global binding");
                };
                if !seen.insert(id) {
                    return Flow::unknown("Recursive or cyclic input dependency");
                }
                let b = &self.bindings[id];
                let mut flow = if self.writes.contains(&id) {
                    Flow::unknown("Input binding is assigned after declaration")
                } else if let Some((owner, position)) = b.param {
                    let callers = self.callers(owner, map);
                    let mut flow = Flow::default();
                    flow.blockers.extend(callers.blockers);
                    for call in callers.calls {
                        if let Some(arg) =
                            field(call, "arguments").and_then(|args| args.named_child(position))
                        {
                            flow.join(self.flow(arg, map, depth + 1, seen));
                        } else if let Some(default) = b.value {
                            flow.join(self.flow(default, map, depth + 1, seen));
                        } else {
                            flow.join(Flow::origin(
                                "packaged_literal",
                                "omitted argument (undefined)",
                            ));
                        }
                    }
                    if flow.origins.is_empty() {
                        flow.origins.insert("unknown".into());
                    }
                    flow
                } else if b.immutable && b.projection.is_none() {
                    b.value
                        .map(|value| self.flow(value, map, depth + 1, seen))
                        .unwrap_or_else(|| Flow::unknown("Binding has no supported initializer"))
                } else {
                    Flow::unknown(if b.projection.is_some() {
                        "Input is projected from a call/object result; producer semantics are not established"
                    } else {
                        "Mutable input binding is not a proven constant"
                    })
                };
                flow.steps.insert(0,json!({"kind":"binding","name":text(b.name,self.source),"location":map.point(b.name.start_byte())}));
                flow.steps.truncate(32);
                seen.remove(&id);
                flow
            }
            "binary_expression" | "template_string" | "ternary_expression" => {
                let mut flow = Flow::default();
                for i in 0..n.named_child_count() {
                    let child = n.named_child(i).unwrap();
                    if child.kind() == "string_fragment" {
                        continue;
                    }
                    if child.kind() == "template_substitution" {
                        if let Some(value) = child.named_child(0) {
                            flow.join(self.flow(value, map, depth + 1, seen));
                        }
                    } else {
                        flow.join(self.flow(child, map, depth + 1, seen));
                    }
                }
                flow
            }
            "member_expression" | "subscript_expression" => {
                let mut root = n;
                while matches!(root.kind(), "member_expression" | "subscript_expression") {
                    let Some(object) = field(root, "object") else {
                        break;
                    };
                    root = object;
                }
                let name = text(root, self.source);
                if root.kind() == "identifier"
                    && self.resolve(root).is_none()
                    && matches!(name, "document" | "window" | "location")
                {
                    let mut f = Flow::origin("page_dom_source", text(n, self.source));
                    f.blockers.insert(
                        "DOM-shaped source dependency needs an ordinary-caller runtime witness"
                            .into(),
                    );
                    f
                } else {
                    Flow::unknown("Object property origin and getter behavior are unresolved")
                }
            }
            "call_expression" => {
                let mut f = Flow::unknown("Called producer has no validated return-value summary");
                f.steps.push(json!({"kind":"producer_call","expression":text(n,self.source).chars().take(260).collect::<String>(),"location":map.point(n.start_byte())}));
                f
            }
            _ => Flow::unknown("Input expression is outside the supported provenance subset"),
        }
    }
    pub fn analyze(&self, node: Node<'t>, map: &SourceMap) -> Value {
        let f = enclosing(node);
        let callers = self.callers(f, map);
        let input = field(node, "right").or_else(|| {
            field(node, "arguments")
                .and_then(|a| a.named_child(a.named_child_count().checked_sub(1)?))
        });
        let html_language = if !self.truncated && !self.root.has_error() && !self.escaped_names && !self.direct_dynamic_eval
            && field(node,"left").is_some() {
            input.and_then(|input|crate::input_language::inspect(input,self.source,|name|{
                let id=self.resolve(name)?;let b=&self.bindings[id];
                if self.writes.contains(&id)||b.param.is_some()||b.projection.is_some(){return None;}
                if !b.immutable && (b.scope.kind()=="program"||!self.strict(b.scope)){return None;}
                b.value
            }))
        } else {None};
        let mut flow = input
            .map(|n| self.flow(n, map, 0, &mut HashSet::new()))
            .unwrap_or_else(|| Flow::unknown("Sink input could not be located"));
        flow.blockers.extend(callers.blockers.clone());
        if f.kind() == "function_expression" && field(f, "name").is_some() {
            flow.blockers.insert(
                "Named function expression recursion and outer aliases are not closed".into(),
            );
        }
        if !self.strict(f) {
            flow.blockers
                .insert("Non-strict arguments/caller aliasing is not ruled out".into());
        }
        let literal = flow.origins.len() == 1
            && flow.origins.contains("packaged_literal")
            && flow.blockers.is_empty();
        let routes = self.routes.get_or_init(|| routes::Routes::new(self));
        let extended = routes.trace(self, f, map);
        let lexical_blockers = flow.blockers.clone();
        if extended["caller_count"].as_u64().unwrap_or(0) > 0 {
            flow.blockers=flow.blockers.into_iter().map(|reason|match reason.as_str(){
                "No closed direct caller was found; absence is not trust evidence"=>"Source callers were traced; their runtime coverage and authorization are not closed".into(),
                "Function is passed to an unmodeled callback, registration or transform"=>"Callback transfers were traced; replacements and caller authorization remain open".into(),
                "Owner object escapes or is copied; property callers are not closed"=>"Owner exports/copies were traced; overrides and alternate owners remain open".into(),
                _=>reason,
            }).collect();
        }
        json!({"model_version":MODEL,"status":if literal{"closed_literal_callers"}else{"unresolved"},"routes":extended,
   "input_origins":flow.origins,"blockers":flow.blockers,"lexical_blockers":lexical_blockers,"input_trace":flow.steps,"html_input_language":html_language,
   "direct_callers":callers.calls.iter().take(12).map(|call|json!({"expression":text(*call,self.source).chars().take(320).collect::<String>(),"location":map.point(call.start_byte())})).collect::<Vec<_>>(),
   "direct_caller_count":callers.calls.len(),"escapes":callers.escapes,"index_complete":!self.truncated&&!self.escaped_names&&!self.root.has_error(),
   "scope":"Lexically resolved source callers and immutable aliases. Closed literal callers establish packaged input origin only; they do not establish safe sink behavior. Other forms remain unresolved."})
    }
    pub fn message_probes(&self, map: &SourceMap) -> Vec<Value> {
        let mut probes = vec![];
        for call in &self.message_calls {
            if probes.len() >= 8 {
                break;
            }
            let Some(args) = field(*call, "arguments") else {
                continue;
            };
            if !args
                .named_child(0)
                .is_some_and(|n| matches!(text(n, self.source), "'message'" | "\"message\""))
            {
                continue;
            }
            let Some(callback) = args.named_child(1).and_then(|n| self.target(n, 0)) else {
                continue;
            };
            let Some(param) = field(callback, "parameters")
                .and_then(|n| n.named_child(0))
                .or_else(|| field(callback, "parameter"))
            else {
                continue;
            };
            if param.kind() != "identifier" {
                continue;
            }
            let Some(parameter) = self.bindings.iter().position(|b| b.name.id() == param.id())
            else {
                continue;
            };
            let Some(body) = field(callback, "body") else {
                continue;
            };
            let Some(first) = body.named_child(0) else {
                continue;
            };
            let mut fields = BTreeSet::new();
            let mut comparison_fields = BTreeSet::new();
            let mut constraints = vec![];
            let mut nodes = vec![body];
            let mut visited = 0;
            while let Some(node) = nodes.pop() {
                visited += 1;
                if visited > 2500 {
                    break;
                }
                if function(node) {
                    continue;
                }
                if node.kind() == "member_expression" {
                    let mut path = vec![];
                    let mut root = node;
                    while root.kind() == "member_expression" {
                        if let Some(p) = field(root, "property") {
                            path.push(text(p, self.source).to_string());
                        }
                        let Some(object) = field(root, "object") else {
                            break;
                        };
                        root = object;
                    }
                    path.reverse();
                    if self.resolve(root) == Some(parameter)
                        && path.first().is_some_and(|p| p == "data")
                        && path.len() <= 5
                    {
                        let data_path = path[1..].to_vec();
                        fields.insert(data_path.clone());
                        if let Some(parent) = node.parent().filter(|p| {
                            p.kind() == "binary_expression"
                                && field(*p, "operator").is_some_and(|op| {
                                    matches!(text(op, self.source), "==" | "===" | "!=" | "!==")
                                })
                        }) {
                            comparison_fields.insert(data_path.clone());
                            let left = field(parent, "left");
                            let right = field(parent, "right");
                            let other = if left == Some(node) {
                                right
                            } else if right == Some(node) {
                                left
                            } else {
                                None
                            };
                            if let Some(value) = other.filter(|v| v.kind() == "string") {
                                let raw = text(value, self.source);
                                if raw.len() <= 100 && !raw.contains('\\') {
                                    let value = raw.get(1..raw.len() - 1).unwrap_or("");
                                    if constraints.len() < 8 {
                                        constraints.push(json!({"path":data_path,"value":value}));
                                    }
                                }
                            }
                        }
                    }
                }
                for i in 0..node.named_child_count() {
                    if let Some(n) = node.named_child(i) {
                        nodes.push(n);
                    }
                }
            }
            if fields.is_empty() {
                continue;
            }
            probes.push(json!({"model_version":"page-caller-probe-v1","event_parameter":text(param,self.source),"handler":{"start":map.point(first.start_byte()),"end":map.point(body.end_byte())},
                "fields":fields.into_iter().take(20).collect::<Vec<_>>(),"comparison_fields":comparison_fields.into_iter().take(20).collect::<Vec<_>>(),"constraints":constraints,"scope":"Derived message shapes; comparison fields can preserve public correlation values. Posting does not establish a reachable sink without a source-bound runtime witness."}));
        }
        probes
    }
    pub fn query_probes(&self, map: &SourceMap) -> Vec<Value> {
        let mut probes = vec![];
        for reference in self
            .refs
            .get("URLSearchParams")
            .into_iter()
            .flatten()
            .take(32)
        {
            if self.resolve(*reference).is_some() {
                continue;
            }
            let Some(constructor) = reference.parent().filter(|n| {
                n.kind() == "new_expression" && field(*n, "constructor") == Some(*reference)
            }) else {
                continue;
            };
            let Some(input) = field(constructor, "arguments").and_then(|a| a.named_child(0)) else {
                continue;
            };
            let input_text = text(input, self.source);
            if !matches!(
                input_text,
                "location.search"
                    | "window.location.search"
                    | "self.location.search"
                    | "globalThis.location.search"
            ) {
                continue;
            }
            let mut root = input;
            while let Some(owner) = field(root, "object") {
                root = owner;
            }
            if self.resolve(root).is_some() {
                continue;
            }
            let mut owners = vec![constructor];
            if let Some(name) = constructor
                .parent()
                .filter(|n| {
                    n.kind() == "variable_declarator" && field(*n, "value") == Some(constructor)
                })
                .and_then(|n| field(n, "name"))
            {
                if let Some(id) = self.bindings.iter().position(|b| b.name == name) {
                    if !self.writes.contains(&id) {
                        owners.extend(
                            self.refs
                                .get(text(name, self.source))
                                .into_iter()
                                .flatten()
                                .filter(|n| self.resolve(**n) == Some(id))
                                .copied()
                                .take(32),
                        );
                    }
                }
            }
            for owner in owners {
                let Some(member) = owner.parent().filter(|n| {
                    field(*n, "object") == Some(owner)
                        && routes::property(*n, self.source).as_deref() == Some("get")
                }) else {
                    continue;
                };
                let Some(call) = member.parent().filter(|n| {
                    n.kind() == "call_expression" && field(*n, "function") == Some(member)
                }) else {
                    continue;
                };
                let Some(parameter) = field(call, "arguments")
                    .and_then(|a| a.named_child(0))
                    .and_then(|n| routes::literal_key(n, self.source))
                    .filter(|s| !s.is_empty() && s.len() <= 64)
                else {
                    continue;
                };
                if probes.iter().any(|p: &Value| p["parameter"] == parameter) {
                    continue;
                }
                let (json_input, fields) = self.query_input_shape(call, map);
                probes.push(json!({"model_version":"page-query-input-v1","parameter":parameter,"input_kind":if json_input {"json"} else {"text"},"candidate_fields":fields,"source_site":{"start":map.point(call.start_byte()),"end":map.point(call.end_byte())},"scope":"Source-named query input and candidate fields from supported reads. Shapes are test data, not a validated schema or authorization proof."}));
                if probes.len() >= 4 {
                    return probes;
                }
            }
        }
        probes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn message_shapes_use_comparisons_and_ignore_missing_callback_members() {
        let source = "(()=>{'use strict';const callbacks={};const token=crypto.randomUUID();window.addEventListener('message', callbacks.missing);window.addEventListener('message',event=>{if(event.data.kind==='paint'&&event.data.ticket===token){const ignored=event.data.value+'suffix';render(event.data.html);}});})();";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let index = Index::new(tree.root_node(), source);
        let probes = index.message_probes(&SourceMap::new(source));
        assert_eq!(probes.len(), 1);
        assert_eq!(
            probes[0]["constraints"],
            json!([{"path":["kind"],"value":"paint"}])
        );
        assert_eq!(probes[0]["comparison_fields"],json!([["kind"],["ticket"]]));
    }
    #[test]
    fn query_input_plans_are_source_named_and_reject_shadowed_or_fixed_inputs() {
        let source="(()=>{'use strict';const params=new URLSearchParams(window.location.search);const a=params.get('payload');const b=new URLSearchParams(location.search).get('message');function shadow(URLSearchParams){return new URLSearchParams(location.search).get('wrong');}const c=new URLSearchParams('fixed').get('fixed');})();";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let index = Index::new(tree.root_node(), source);
        let plans = index.query_probes(&SourceMap::new(source));
        assert_eq!(plans.len(), 2, "{plans:?}");
        assert!(plans.iter().any(|p| p["parameter"] == "payload"));
        assert!(plans.iter().any(|p| p["parameter"] == "message"));
    }
    #[test]
    fn query_json_candidates_follow_local_reads_and_injected_timer_fields() {
        let source="(()=>{'use strict';const raw=new URLSearchParams(location.search).get('data');const obj=JSON.parse(raw);const x=obj.html;app.provide('renamed-input',obj);function setup(){const{ttl:delay,caption:message}=api.inject('renamed-input');setTimeout(()=>close(),delay);}const other=api.inject('unrelated');})();";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let index = Index::new(tree.root_node(), source);
        let plans = index.query_probes(&SourceMap::new(source));
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0]["input_kind"], "json");
        let fields = plans[0]["candidate_fields"].as_array().unwrap();
        assert!(
            fields
                .iter()
                .any(|f| f["name"] == "html" && f["value_kind"] == "text"),
            "{fields:?}"
        );
        assert!(
            fields
                .iter()
                .any(|f| f["name"] == "ttl" && f["value_kind"] == "timer_delay"),
            "{fields:?}"
        );
        assert!(fields.iter().any(|f| f["name"] == "caption"), "{fields:?}");
        let shadowed = source.replace(
            "const obj=JSON.parse(raw)",
            "const JSON={parse:x=>x};const obj=JSON.parse(raw)",
        );
        let tree = parser.parse(&shadowed, None).unwrap();
        let index = Index::new(tree.root_node(), &shadowed);
        assert_eq!(
            index.query_probes(&SourceMap::new(&shadowed))[0]["input_kind"],
            "text"
        );
    }
    fn inspect(source: &str) -> Value {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let index = Index::new(tree.root_node(), source);
        let map = SourceMap::new(source);
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "assignment_expression"
                && field(n, "left").is_some_and(|n| text(n, source).ends_with(".innerHTML"))
            {
                return index.analyze(n, &map);
            }
            for i in (0..n.named_child_count()).rev() {
                stack.push(n.named_child(i).unwrap());
            }
        }
        panic!("missing sink")
    }
    #[test]
    fn html_value_constraints_keep_control_dependencies_separate_from_text() {
        let branch=inspect("function display(flag){box.innerHTML=flag?'Left':'Right';}");
        assert!(crate::input_language::valid(&branch["html_input_language"],&json!("flag?'Left':'Right'")));
        assert_eq!(branch["status"],"unresolved","This value proof must not authorize the caller");
        let private=inspect("(()=>{'use strict';var token='renamed'+ +new Date;function render(){box.innerHTML='<a id=\"'+token+'\">fixed</a>';}render();})();");
        assert!(private["html_input_language"].is_object(),"{private}");
        for source in [
            "(()=>{'use strict';var token='fixed';token=external;box.innerHTML=token;})();",
            "var token='fixed';function render(){box.innerHTML=token;}",
            "function render(token){box.innerHTML=token;}",
            "(()=>{'use strict';var token='fixed';eval(external);box.innerHTML=token;})();",
            "function render(flag){box.innerHTML=flag?'fixed':external;}",
        ]{assert!(inspect(source)["html_input_language"].is_null(),"{source}");}
    }
    #[test]
    fn unrelated_arguments_does_not_poison_private_callers_but_callback_leaks_stay_open() {
        let safe=inspect("(()=>{'use strict';const box=document.createElement('div');function unused(){return arguments.length;}function render(input){box.innerHTML=input;}render('fixed');})();");
        assert_eq!(safe["status"], "closed_literal_callers", "{safe}");
        let unsafe_value=inspect("(()=>{'use strict';const box=document.createElement('div');function render(input){box.innerHTML=input;}function expose(cb){globalThis.leaked=arguments[0];cb('fixed');}expose(render);})();");
        assert_eq!(unsafe_value["status"], "unresolved", "{unsafe_value}");
        let arrow_leak=inspect("(()=>{'use strict';const box=document.createElement('div');function render(input){box.innerHTML=input;}function expose(cb){(()=>{globalThis.leaked=arguments[0];})();cb('fixed');}expose(render);})();");
        assert_eq!(
            arrow_leak["status"], "unresolved",
            "Arrows inherit the enclosing arguments object: {arrow_leak}"
        );
    }
    #[test]
    fn timer_and_bound_callback_setup_are_distinct_from_sink_calls() {
        for source in [
            "(()=>{'use strict';const box=document.createElement('div');function render(x){box.innerHTML=x;}function tick(){render('fixed');}setTimeout(tick,1);})();",
            "(()=>{'use strict';const box=document.createElement('div');function render(x){box.innerHTML=x;}function tick(){render('fixed');}setTimeout(tick.bind(null),1);})();",
            "(()=>{'use strict';const box=document.createElement('div');function render(x){box.innerHTML=x;}function register(){setTimeout((()=>{render('fixed');}),1);}register();})();",
        ]{
            let value=inspect(source);let routes=&value["routes"];
            assert_eq!(routes["caller_count"],1,"registration is not another sink call: {value}");
            assert!(routes["caller_entry_recipes"].as_array().unwrap().iter().any(|r|r["role"]=="callback_setup"&&r["call_depth"].is_null()),"{value}");
            assert!(routes["reachability"]["edges"].as_array().unwrap().iter().any(|e|e["kind"]=="callback_setup"&&e["call_observed"]==false),"{value}");
            assert_eq!(value["status"],"closed_literal_callers","closed packaged inputs do not imply the timer ran");
        }
    }
    #[test]
    fn callback_writes_do_not_become_opaque_reads_or_invocations() {
        let value=inspect("(()=>{'use strict';const box=document.createElement('div');function paint(value){box.innerHTML=value;}let callback;function register(next){callback=next;}register(paint);function dispatch(input){if(callback)callback(input);}dispatch(location.hash);})();");
        let routes=&value["routes"];
        assert_eq!(routes["caller_count"],1,"{value}");
        assert!(routes["source_routes"].as_array().unwrap().iter().any(|edge|edge["kind"]=="write_occurrence"),"{value}");
        assert!(routes["open_boundaries"].as_array().unwrap().iter().any(|reason|reason.as_str().is_some_and(|s|s.contains("replacement"))),"{value}");
        assert_eq!(value["status"],"unresolved","A modeled write must not grant input authorization");
    }
    #[test]
    fn returned_api_methods_reach_their_real_packaged_calls_and_keep_overrides_open() {
        let value=inspect("(()=>{'use strict';const box=document.createElement('div');function paint(v){box.innerHTML=v;}function factory(){const api={renamed(v){paint(v);}};return api;}const instance=factory();instance.renamed(location.hash);})();");
        let graph = &value["routes"]["reachability"];
        assert!(
            graph["edges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["expression"] == "instance.renamed(location.hash)"),
            "{value}"
        );
        assert_eq!(value["status"], "unresolved");
        let value=inspect("(()=>{'use strict';const box=document.createElement('div');function paint(v){box.innerHTML=v;}function factory(){const api={renamed(v){paint(v);}};return flag?api:other;}const instance=factory();instance.renamed(location.hash);})();");
        assert_eq!(value["status"], "unresolved");
        assert!(
            value["routes"]["reachability"]["functions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["open_boundaries"].as_array().is_some_and(|b| b
                    .iter()
                    .any(|s| s.as_str().is_some_and(|s| s.contains("condition"))))),
            "{value}"
        );
    }
    #[test]
    fn object_callback_methods_follow_constructor_fields_without_becoming_class_methods() {
        let source="(()=>{'use strict';const box=document.createElement('div');function write(value){box.innerHTML=value;}const parser=new class{constructor(callbacks){this.handlers=callbacks;}run(value){this.handlers.renamed(value);}}({renamed(value){write(value);}});parser.run(location.hash);})();";
        let value = inspect(source);
        let graph = &value["routes"]["reachability"];
        assert!(
            graph["edges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["expression"] == "this.handlers.renamed(value)"),
            "{graph}"
        );
        assert!(
            graph["functions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["depth"].as_u64().unwrap_or(0) >= 3),
            "{graph}"
        );
        assert_eq!(value["status"], "unresolved");
        assert!(
            value["routes"]["caller_entry_recipes"]
                .as_array()
                .unwrap()
                .len()
                <= 4
        );
    }
    #[test]
    fn entry_recipes_skip_hoisted_declarations_and_keep_actual_source_callers() {
        let source="(()=>{'use strict';const div=document.createElement('div');function target(value){'use strict';function hoisted(){}if(value){div.innerHTML=value;}}function route(input){return target(input);}route(window.name);})();";
        let value = inspect(source);
        let entries = value["routes"]["caller_entry_recipes"].as_array().unwrap();
        assert!(
            entries.iter().any(|e| e["role"] == "reviewed_function"
                && e["source_site"]["start"]["column"] == source.find("if(value)").unwrap()),
            "{entries:?}"
        );
        assert!(
            entries.iter().any(|e| e["role"] == "source_caller"
                && e["call_site"]["start"]["column"] == source.find("target(input)").unwrap()),
            "{entries:?}"
        );
    }
    fn bundled(modules: &str, extra: &str) -> String {
        format!("(()=>{{'use strict';const renamedTable={{{modules}}};const cache={{}};function renamedLoader(key){{const record=cache[key]={{exports:{{}}}};return renamedTable[key](record,record.exports,renamedLoader),record.exports;}}{extra}renamedLoader('consumer');}})();")
    }
    #[test]
    fn traces_module_export_import_and_rejects_unverified_loader_names() {
        let source=bundled("producer(record,out,load){const renderer={paint:function(value){box.innerHTML=value;}};record.exports=renderer;},consumer(record,out,load){const renamed=load('producer');renamed.paint(document.title);}","");
        let result = inspect(&source);
        let routes = &result["routes"];
        assert_eq!(routes["caller_count"], 1, "{routes}");
        assert!(
            routes["source_routes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "module_import"),
            "{routes}"
        );
        assert_eq!(result["status"], "unresolved");
        let fake="(()=>{'use strict';function render(value){box.innerHTML=value;}const require={};require.exports=render;unknown(require);})();";
        assert_eq!(inspect(fake)["routes"]["module_loaders"], 0);
    }
    #[test]
    fn traces_verified_getter_exports_and_ordered_option_copies() {
        let source=bundled("producer(record,out,load){const defaults={decode:function(value){box.innerHTML=value;}};load.expose(out,{settings:()=>defaults});},consumer(record,out,load){const api=load('producer');const copy=Object.assign;const merged=copy({},api.settings,unknownOverrides);function parse(options){options.decode(document.title);}parse(merged);}","renamedLoader.expose=(target,definitions)=>{for(const key in definitions)Object.defineProperty(target,key,{enumerable:true,get:definitions[key]});};");
        let result = inspect(&source);
        let routes = &result["routes"];
        assert_eq!(routes["caller_count"], 1, "{routes}");
        for kind in [
            "module_export_getter",
            "ordered_option_merge",
            "options_parameter",
        ] {
            assert!(
                routes["source_routes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["kind"] == kind),
                "{kind}: {routes}"
            );
        }
        assert!(routes["open_boundaries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().contains("Later option")));
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn traces_cross_module_callback_storage_and_array_dispatch() {
        let source=bundled("producer(record,out,load){let active;function register(callback){active=callback;}function dispatch(value){active(value);}out.register=register;out.dispatch=dispatch;},consumer(record,out,load){const api=load('producer');function compile(value){box.innerHTML=value;}api.register(compile);api.dispatch(document.title);}","");
        let result = inspect(&source);
        let routes = &result["routes"];
        assert_eq!(routes["caller_count"], 1, "{routes}");
        assert!(
            routes["source_routes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "callback_or_owner_store"),
            "{routes}"
        );
        let source="(()=>{'use strict';class Strategies{static parse(document){box.innerHTML=document.title;}static dispatch(document,callbacks){for(let callback of callbacks)callback(document);}static entry(document){const methods=[this.parse];this.dispatch(document,methods);}}Strategies.entry(document);})();";
        let result = inspect(source);
        let routes = &result["routes"];
        assert_eq!(routes["caller_count"], 1, "{routes}");
        assert!(
            routes["source_routes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "array_callback_dispatch"),
            "{routes}"
        );
    }
    #[test]
    fn traces_compact_exports_native_assign_alias_and_enumerated_options() {
        let source=bundled("producer(record,out,load){const copy=Object.assign;load.publish(out,['copy',0,copy]);},consumer(record,out,load){const helpers=load('producer');const defaults={decode:function(value){box.innerHTML=value;}};function parse(options){const active={};let key;for(key in options)if(options[key]!=null)active[key]=options[key];active.decode(document.title);}parse((0,helpers.copy)({},defaults));}","renamedLoader.publish=(target,definitions)=>{if(Array.isArray(definitions)){for(let i=0;i<definitions.length;){const key=definitions[i++],flag=definitions[i++];if(flag===0)Object.defineProperty(target,key,{value:definitions[i++]});}}else for(const key in definitions)Object.defineProperty(target,key,{get:definitions[key]});};");
        let result = inspect(&source);
        let routes = &result["routes"];
        assert_eq!(routes["caller_count"], 1, "{routes}");
        assert!(
            routes["source_routes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "enumerated_option_copy"),
            "{routes}"
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn compact_exports_and_namespace_descriptor_reads_are_not_unknown_callback_transfers() {
        let source=bundled("producer(record,out,load){function sink(value){box.innerHTML=value;}load.publish(out,['paint',0,sink]);},consumer(record,out,load){const namespace=load('producer');Object.prototype.hasOwnProperty.call(namespace,'paint');Object.defineProperty(namespace,'__esModule',{value:true});namespace.paint(document.title);}","renamedLoader.publish=(target,definitions)=>{if(Array.isArray(definitions)){for(let i=0;i<definitions.length;){const key=definitions[i++],flag=definitions[i++];if(flag===0)Object.defineProperty(target,key,{value:definitions[i++]});}}else for(const key in definitions)Object.defineProperty(target,key,{get:definitions[key]});};");
        let result = inspect(&source);
        assert_eq!(result["routes"]["caller_count"], 1, "{result}");
        assert!(
            !result["routes"]["open_boundaries"]
                .as_array()
                .unwrap()
                .iter()
                .any(
                    |b| b == "A callback/object is passed to a callee without a structural summary"
                ),
            "{result}"
        );
        assert!(
            result["routes"]["open_boundaries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b.as_str().unwrap().contains("method replacement")),
            "{result}"
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn discarded_namespace_builtin_results_do_not_spend_carriers() {
        let mut body = String::new();
        for i in 0..600 {
            body.push_str(&format!(
                "Object.defineProperty(namespace,'tag{i}',{{value:true}});"
            ));
        }
        let source=format!("(()=>{{'use strict';const namespace={{paint:function(input){{box.innerHTML=input;}}}};{body}namespace.paint(document.title);}})();");
        let result = inspect(&source);
        assert_eq!(result["routes"]["truncated"], false, "{result}");
        assert_eq!(result["routes"]["caller_count"], 1, "{result}");
        assert!(
            result["routes"]["visited_carriers"].as_u64().unwrap() < 32,
            "{result}"
        );
        assert_eq!(result["status"], "unresolved");
        let used=inspect("(()=>{'use strict';const namespace={paint:function(input){box.innerHTML=input;}};const alias=Object.defineProperty(namespace,'tag',{value:true});alias.paint(document.title);})();");
        assert_eq!(used["routes"]["caller_count"], 1, "{used}");
    }
    #[test]
    fn closes_private_strict_literal_and_immutable_alias_callers() {
        for source in ["(()=>{'use strict';function render(input){box.innerHTML=input;}render('<b>fixed</b>');})();",
   "(()=>{'use strict';function renamed(value){box.innerHTML=value;}const alias=renamed;alias('fixed');})();",
   "(()=>{'use strict';function renderer(value){box.innerHTML=value;}function forward(callback,payload){callback(payload);}forward(renderer,'fixed');})();"]{
   let r=inspect(source);assert_eq!(r["status"],"closed_literal_callers","{r}");
  }
    }
    #[test]
    fn shadowed_mutated_and_exported_inputs_never_clear() {
        for source in ["(()=>{'use strict';const input='fixed';function render({input}){box.innerHTML=input;}render(untrusted);})();",
   "(()=>{'use strict';function render(input){({value:input}=untrusted);box.innerHTML=input;}render('fixed');})();",
   "(()=>{'use strict';function render(input){box.innerHTML=input;}register(render);})();",
   "function render(input){'use strict';box.innerHTML=input;}render('fixed');",
   "(()=>{'use strict';function render(input){box.innerHTML=input;}globalThis.leak={render};render('fixed');})();",
            "export function render(input){box.innerHTML=input;}render('fixed');",
            "(()=>{'use strict';const input='fixed';function render([input]){box.innerHTML=input;}render(untrusted);})();",
            "(()=>{'use strict';const input='fixed';function render(data){try{throw data;}catch({input}){box.innerHTML=input;}}render(untrusted);})();",
            "(()=>{function render(input){box.innerHTML=input;}render('fixed');})();",
   "(()=>{'use strict';function render(input){box.innerHTML=input;}const alias=render;alias(document.cookie);})();",
   "(()=>{'use strict';function render(input){box.innerHTML=input;}function expose(cb){globalThis.leaked=arguments[0];cb('fixed');}expose(render);})();"]{
   let r=inspect(source);assert_eq!(r["status"],"unresolved","{source}\n{r}");
  }
    }
    #[test]
    fn unrelated_same_names_do_not_poison_or_supply_callers() {
        let r=inspect("(()=>{'use strict';function render(value){box.innerHTML=value;}render('fixed');{function render(other){}render(document.cookie);}})();");
        assert_eq!(r["status"], "closed_literal_callers", "{r}");
        assert_eq!(r["direct_caller_count"], 1);
    }
    #[test]
    fn escaped_alias_spellings_never_close_caller_coverage() {
        let source = r"(()=>{'use strict';function render(value){box.innerHTML=value;}render('fixed');r\u0065nder(document.cookie);})();";
        let result = inspect(source);
        assert_eq!(result["status"], "unresolved");
        assert_eq!(result["index_complete"], false);
        assert!(result["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b.as_str().unwrap().contains("Escaped identifier")));
    }
    #[test]
    fn api_input_controllers_do_not_cross_unrelated_exports() {
        let source=bundled("producer(record,out,load){function sink(value){box.innerHTML=value;}function page(payload){sink(payload);}function fixed(payload){sink(payload);}out.page=page;out.fixed=fixed;},consumer(record,out,load){const api=load('producer');api.page(document.title);api.fixed('packaged');}","");
        let result = inspect(&source);
        let control = &result["routes"]["input_control"];
        let apis = control["api_inputs"].as_array().unwrap();
        for (name, kind) in [
            ("page", "document_or_window_dependency"),
            ("fixed", "packaged_literal"),
        ] {
            let api = apis
                .iter()
                .find(|api| api["exports"].as_array().unwrap().contains(&json!(name)))
                .unwrap();
            let controllers = api["controller_indices"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| &control["sources"][i.as_u64().unwrap() as usize])
                .collect::<Vec<_>>();
            assert!(!controllers.is_empty(), "{control}");
            assert!(
                controllers
                    .iter()
                    .all(|controller| controller["kind"] == kind),
                "{name}: {control}"
            );
            assert_eq!(api["known_callers"].as_array().unwrap().len(), 1);
        }
        assert_eq!(control["truncated"], false, "{control}");
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn api_links_survive_shared_inputs_and_return_contexts() {
        let source=bundled("producer(record,out,load){function sink(value){box.innerHTML=value;}function first(payload){sink(payload);}function second(payload){sink(payload);}out.first=first;out.second=second;},consumer(record,out,load){const api=load('producer');const shared=document.title;api.first(shared);api.second(shared);}","");
        let result = inspect(&source);
        let control = &result["routes"]["input_control"];
        assert_eq!(
            control["api_inputs"].as_array().unwrap().len(),
            2,
            "{control}"
        );
        for api in control["api_inputs"].as_array().unwrap() {
            assert!(
                api["controller_indices"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|i| control["sources"][i.as_u64().unwrap() as usize]["kind"]
                        == "document_or_window_dependency"),
                "{control}"
            );
        }
        let source=bundled("producer(record,out,load){function wrap(payload){return {text:payload};}out.wrap=wrap;},consumer(record,out,load){const api=load('producer');function sink(value){box.innerHTML=value;}const model=api.wrap(document.title);sink(model.text);}","");
        let result = inspect(&source);
        assert!(
            result["routes"]["input_control"]["api_inputs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|api| api["exports"] == json!(["wrap"])
                    && !api["controller_indices"].as_array().unwrap().is_empty()),
            "{result}"
        );
    }
    #[test]
    fn opaque_results_and_async_objects_do_not_inherit_receiver_ownership() {
        for body in [
            "const cache=document;sink(cache.get('key'));",
            "async function produce(){return {template:document.title};}sink(produce().template);",
        ] {
            let result = inspect(&format!(
                "(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{body}}})();"
            ));
            let c = &result["routes"]["input_control"];
            assert!(
                !c["source_kinds"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("document_or_window_dependency")),
                "{c}"
            );
            assert_eq!(result["status"], "unresolved");
        }
    }
    #[test]
    fn large_call_sets_do_not_hide_late_document_inputs() {
        let mut body=String::from("(()=>{'use strict';function sink(input){box.innerHTML=input;}function relay(input){sink(input);}");
        for _ in 0..150 {
            body.push_str("relay('fixed');");
        }
        body.push_str("relay(document.title);})();");
        let result = inspect(&body);
        let c = &result["routes"]["input_control"];
        assert_eq!(c["truncated"], false, "{c}");
        assert!(
            c["source_kinds"]
                .as_array()
                .unwrap()
                .contains(&json!("document_or_window_dependency")),
            "{c}"
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn recursive_property_cycles_end_at_an_explicit_unknown_value() {
        let source="(()=>{'use strict';function sink(input){box.innerHTML=input;}function route(model){sink(model.template);if(flag)route(model.children[0]);}route({template:document.title,children:[]});})();";
        let result = inspect(source);
        let c = &result["routes"]["input_control"];
        assert_eq!(c["truncated"], false, "{c}");
        assert!(
            c["source_kinds"]
                .as_array()
                .unwrap()
                .contains(&json!("recursive_property_dependency")),
            "{c}"
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn substitutions_preserve_parameter_and_projected_alias_writes() {
        for body in [
            "function choose(input){input=document.title;return input;}sink(choose('fixed'));",
            "const record={type:{}};const component=record.type;component.template=document.title;sink(component.template);",
            "const record={type:{}};const {type:component}=record;component.template=document.title;sink(record.type.template);",
        ] {
            let result=inspect(&format!("(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{body}}})();"));
            let c=&result["routes"]["input_control"];
            assert_eq!(c["truncated"],false,"{result}");
            assert!(c["source_kinds"].as_array().unwrap().contains(&json!("document_or_window_dependency")),"{result}");
            assert_eq!(result["status"],"unresolved");
        }
    }
    #[test]
    fn callback_slots_and_instance_fields_have_source_callers() {
        for body in [
            "const callbacks=[sink];const index=unknown;callbacks[index](document.title);",
            "[document.title].forEach(sink);",
            "class Processor{constructor(options){this.callbacks=options;}run(value){this.callbacks.decode(value);}}const instance=new Processor({decode:sink});instance.run(document.title);",
        ] {
            let source=format!("(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{body}}})();");let result=inspect(&source);let c=&result["routes"]["input_control"];
            assert_eq!(c["truncated"],false,"{result}");
            assert!(c["sources"].as_array().unwrap().iter().any(|o|o["kind"]=="document_or_window_dependency"),"{result}");
            assert_eq!(result["status"],"unresolved");
        }
    }
    #[test]
    fn computed_keys_and_array_callbacks_keep_source_ownership() {
        for body in [
            "const key=flag?'template':'other';const record={template:document.title,other:location.hash};sink(record[key]);",
            "const values=[document.title,'fixed'];sink(values.map(value=>({template:value}))[0].template);",
            "function apply(callback,value){return callback(value);}sink(apply(input=>input,document.title));",
            "function make(value){return input=>({template:value});}sink(make(document.title)('fixed').template);",
        ] {
            let source=format!("(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{body}}})();");let result=inspect(&source);let c=&result["routes"]["input_control"];
            assert_eq!(c["truncated"],false,"{c}");
            assert!(c["sources"].as_array().unwrap().iter().any(|o|o["kind"]=="document_or_window_dependency"),"{c}");
            assert_eq!(result["status"],"unresolved");
        }
    }
    #[test]
    fn equivalent_recursive_producer_contexts_reach_a_fixed_point() {
        let source="(()=>{'use strict';function sink(value){box.innerHTML=value;}function loop(payload){return choice?payload:loop(payload);}sink(loop(document.title));})();";
        let result = inspect(source);
        let c = &result["routes"]["input_control"];
        assert_eq!(c["truncated"], false, "{c}");
        assert!(c["contexts_created"].as_u64().unwrap() < 5, "{c}");
        assert!(
            c["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["kind"] == "document_or_window_dependency"),
            "{c}"
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn indirect_producer_returns_preserve_arguments_receivers_and_closures() {
        for body in [
            "function render(value){return {template:value};}sink(render.call(null,document.title).template);",
            "function render(value){return {template:value};}sink(render.apply(null,[document.title]).template);",
            "function render(value){return {template:value};}sink(Reflect.apply(render,null,[document.title]).template);",
            "function render(){return {template:this.payload};}sink(render.call({payload:document.title}).template);",
            "function apply(fn,input){return fn.call(null,input);}sink(apply(value=>({template:value}),document.title).template);",
            "function render(){return ()=>({template:this.payload});}sink(render.call({payload:document.title})() .template);",
        ] {
            let source=format!("(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{body}}})();");
            let result=inspect(&source);let c=&result["routes"]["input_control"];
            assert_eq!(c["truncated"],false,"{body}: {c}");
            assert!(c["sources"].as_array().unwrap().iter().any(|o|o["kind"]=="document_or_window_dependency"),"{body}: {c}");
            assert_eq!(result["status"],"unresolved","Indirect native identity is not established: {result}");
        }
    }
    #[test]
    fn indirect_sink_arguments_do_not_include_the_receiver() {
        let source="(()=>{'use strict';function sink(value){box.innerHTML=value;}sink.call(document,'fixed');})();";
        let result = inspect(source);
        let c = &result["routes"]["input_control"];
        assert_eq!(result["routes"]["caller_count"], 1, "{result}");
        assert!(
            c["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["kind"] == "packaged_literal"),
            "{c}"
        );
        assert!(
            !c["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["kind"] == "document_or_window_dependency"),
            "{c}"
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn namespace_callback_copies_and_nested_stores_keep_concrete_callers() {
        for body in [
            "const namespace={paint:sink},target={};Object.keys(namespace).forEach(function(key){target[key]=namespace[key];});target.paint(document.title);",
            "const target={settings:{}};target.settings.paint=sink;target.settings.paint(document.title);",
        ] {
            let source=format!("(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{body}}})();");
            let result=inspect(&source);
            assert_eq!(result["routes"]["caller_count"],1,"{result}");
            assert!(result["routes"]["input_control"]["sources"].as_array().unwrap().iter().any(|s|s["kind"]=="document_or_window_dependency"),"{result}");
            assert_eq!(result["status"],"unresolved");
        }
    }
    #[test]
    fn recursive_callback_owners_are_summarized_without_hiding_direct_callers() {
        let result=inspect("(()=>{'use strict';function sink(input){box.innerHTML=input;}const tree={};tree.paint=sink;tree.child=tree;tree.paint(document.title);})();");
        assert_eq!(result["routes"]["truncated"], false, "{result}");
        assert_eq!(result["routes"]["caller_count"], 1, "{result}");
        assert!(
            result["routes"]["open_boundaries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str().unwrap().contains("Recursive carrier ownership")),
            "{result}"
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn apply_holes_spreads_and_replaced_methods_do_not_establish_trust() {
        for body in [
            "sink.apply(null,[,document.title]);",
            "sink.apply(null,[...unknown,'fixed']);",
            "sink.call=function(){return 'fixed';};sink.call(null,'fixed');",
        ] {
            let source = format!(
                "(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{body}}})();"
            );
            assert_eq!(inspect(&source)["status"], "unresolved", "{body}");
        }
    }
    #[test]
    fn opaque_producer_local_recipe_never_prepares_a_call_expression() {
        let result=inspect("(()=>{'use strict';function sink(input){box.innerHTML=input;}function load(){const found=unknownCache.get(key);let scratch;return found;}sink(load().template);})();");
        let recipes = result["routes"]["producer_value_recipes"]
            .as_array()
            .unwrap();
        assert_eq!(recipes.len(), 1, "{result}");
        assert_eq!(recipes[0]["result_expression"], "found");
        assert_eq!(recipes[0]["property_path"], json!(["template"]));
        assert!(
            recipes[0]["source_site"]["start"]["column"]
                .as_u64()
                .unwrap()
                > recipes[0]["producer_site"]["end"]["column"]
                    .as_u64()
                    .unwrap()
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn imported_object_values_and_destructured_properties_retain_ownership() {
        let source=bundled("producer(record,out,load){out.options={template:document.title};},consumer(record,out,load){function sink(value){box.innerHTML=value;}const {template}=load('producer').options;sink(template);}","");
        let result = inspect(&source);
        let c = &result["routes"]["input_control"];
        assert_eq!(c["truncated"], false, "{c}");
        assert!(
            c["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["kind"] == "document_or_window_dependency"),
            "{c}"
        );
        let result=inspect("(()=>{'use strict';function sink(value){box.innerHTML=value;}sink(selection?{template:'left'}:{template:'right'});})();");
        let c = &result["routes"]["input_control"];
        assert!(
            !c["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["expression"] == "selection"),
            "{c}"
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn literal_namespace_reads_do_not_spend_carriers_on_other_exports() {
        let mut modules="producer(record,out,load){function sink(value){box.innerHTML=value;}function parseDocument(input){sink(input);}out.parseDocument=parseDocument;out.helper=function(){};},".to_string();
        for i in 0..600 {
            modules.push_str(&format!(
                "other{i}(record,out,load){{const api=load('producer');api.helper('fixed');}},"
            ));
        }
        modules.push_str("consumer(record,out,load){const api=load('producer');api.parseDocument(document.title);}");
        let result = inspect(&bundled(&modules, ""));
        let control = &result["routes"]["input_control"];
        assert_eq!(control["truncated"], false, "{control}");
        let api = &control["api_inputs"][0];
        assert_eq!(api["known_callers"].as_array().unwrap().len(), 1, "{api}");
        assert_eq!(api["reference_audit"]["truncated"], false, "{api}");
        assert!(
            api["reference_audit"]["namespace_read_count"]
                .as_u64()
                .unwrap()
                >= 600,
            "{api}"
        );
    }
    #[test]
    fn export_reference_audits_separate_other_reads_and_unknown_transfers() {
        for (consumer, unknown) in [
            ("const api=load('producer');api.helper('fixed');", false),
            ("const api=load('producer');unknown(api);", true),
        ] {
            let source=bundled("producer(record,out,load){function sink(value){box.innerHTML=value;}function parseDocument(input){sink(input);}out.parseDocument=parseDocument;out.helper=function(){};},consumer(record,out,load){PLACEHOLDER}","").replace("PLACEHOLDER",consumer);
            let result = inspect(&source);
            let apis = result["routes"]["input_control"]["api_inputs"]
                .as_array()
                .unwrap();
            let api = apis
                .iter()
                .find(|api| api["exports"] == json!(["parseDocument"]))
                .unwrap();
            let audit = &api["reference_audit"];
            assert_eq!(audit["truncated"], false, "{audit}");
            if unknown {
                assert_eq!(
                    audit["unmodeled_uses"].as_array().unwrap().len(),
                    1,
                    "{audit}"
                );
            } else {
                assert_eq!(audit["namespace_read_count"], 1, "{audit}");
                assert_eq!(audit["namespace_reads"][0]["property"], "helper");
                assert_eq!(
                    audit["namespace_reads"][0]["matches_tracked_property"],
                    false
                );
            }
            assert_eq!(result["status"], "unresolved");
        }
    }
    #[test]
    fn property_override_inputs_follow_aliases_without_merging_scopes() {
        let source="(()=>{'use strict';function sink(input){box.innerHTML=input;}const component={template:'fixed'};const alias=component;alias.template=document.title;{const alias={};alias.template=unrelated;}sink(component.template);})();";
        let result = inspect(source);
        let control = &result["routes"]["input_control"];
        assert_eq!(control["truncated"], false, "{control}");
        assert!(
            control["property_overrides"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w["value_expression"] == "document.title"),
            "{control}"
        );
        assert!(
            control["property_overrides"]
                .as_array()
                .unwrap()
                .iter()
                .all(|w| w["value_expression"] != "unrelated"),
            "{control}"
        );
        assert!(
            control["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["kind"] == "document_or_window_dependency"),
            "{control}"
        );
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn returned_objects_keep_mutations_from_their_actual_helper_arguments() {
        for body in [
            "function prepare(model,value){model.template=value;return model;}sink(prepare({},document.title).template);",
            "function prepare(model,value){const alias=model.type;alias.template=value;return model;}sink(prepare({type:{}},document.title).type.template);",
            "function prepare(model,value){if(flag)model.template=value;return model;}sink(prepare({},document.title).template);",
            "function prepare(model,entries){for(const [key,value]of entries)model[key]=value;return model;}sink(prepare({},[['template',document.title]]).template);",
            "function prepare(model,entries){const target=model.options||model;for(const [key,value]of entries)target[key]=value;return target;}sink(prepare({},[['template',document.title]]).template);",
        ] {
            let source=format!("(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{body}}})();");
            let result=inspect(&source);let c=&result["routes"]["input_control"];
            assert_eq!(c["truncated"],false,"{c}");
            assert!(c["sources"].as_array().unwrap().iter().any(|s|s["kind"]=="document_or_window_dependency"),"{c}");
            assert_eq!(result["status"],"unresolved");
        }
        let result=inspect("(()=>{'use strict';function sink(input){box.innerHTML=input;}function unrelated(model,value){model.template=value;return model;}function prepare(model){return model;}sink(prepare({template:'fixed'}).template);})();");
        assert!(!result["routes"]["input_control"]["source_kinds"].as_array().unwrap().contains(&json!("document_or_window_dependency")),"{result}");
    }
    #[test]
    fn returned_callback_ownership_follows_writes_and_supplied_tuple_values() {
        for body in [
            "function prepare(target,callback){target.choose=callback;return target;}sink(prepare({},value=>({template:value})).choose(document.title).template);",
            "function prepare(target,entries){for(const [key,value]of entries)target[key]=value;return target;}sink(prepare({},[['choose',value=>({template:value})]]).choose(document.title).template);",
            "function prepare(target,entries){for(let [key,value]of entries){key='choose';target[key]=value;}return target;}sink(prepare({},[['different',value=>({template:document.title})]]).choose('fixed').template);",
            "function prepare(target,entries){for(const [key,value]of entries)target[key]=value;return target;}const entries=[['different',value=>({template:document.title})]];entries[0][0]='choose';sink(prepare({},entries).choose('fixed').template);",
        ] {
            let source=format!("(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{body}}})();");let result=inspect(&source);let c=&result["routes"]["input_control"];
            assert_eq!(c["truncated"],false,"{c}");
            assert!(c["source_kinds"].as_array().unwrap().contains(&json!("document_or_window_dependency")),"{c}");
            assert_eq!(result["status"],"unresolved");
        }
        let source="(()=>{'use strict';function sink(input){box.innerHTML=input;}async function prepare(){return {choose:value=>({template:value})};}sink(prepare().choose(document.title).template);})();";
        let result=inspect(source);assert!(!result["routes"]["input_control"]["source_kinds"].as_array().unwrap().contains(&json!("document_or_window_dependency")),"{result}");
        let source="(()=>{'use strict';function sink(input){box.innerHTML=input;}function prepare(target,entries){for(const [key,value]of entries)target[key]=value;return target;}sink(prepare({choose:value=>({template:'fixed'})},[['different',value=>({template:document.title})]]).choose('fixed').template);})();";
        let result=inspect(source);assert!(!result["routes"]["input_control"]["source_kinds"].as_array().unwrap().contains(&json!("document_or_window_dependency")),"{result}");
    }
    #[test]
    fn backward_inputs_follow_immediate_function_arguments() {
        for invocation in [
            "(function(model){sink(model.template);})({template:document.title});",
            "((model)=>sink(model.template))({template:document.title});",
            "(0,function(model){sink(model.template);})({template:document.title});",
        ] {
            let source=format!("(()=>{{'use strict';function sink(input){{box.innerHTML=input;}}{invocation}}})();");
            let result = inspect(&source);
            let control = &result["routes"]["input_control"];
            assert_eq!(control["truncated"], false, "{result}");
            assert!(
                control["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["kind"] == "document_or_window_dependency"),
                "{control}"
            );
        }
    }
    #[test]
    fn lexical_predicates_require_a_dominating_private_binding() {
        let result=inspect("(()=>{'use strict';function sink(value){box.innerHTML=value;}function dispatch(model){const input=model.template;if(input){sink(input);}}dispatch(data);})();");
        let predicate = &result["routes"]["predicate_recipes"][0];
        assert_eq!(predicate["expression"], "input");
        assert_eq!(predicate["initialization"], "model.template");
        for condition in ["model.template", "Boolean(input)", "input||other"] {
            let source=format!("(()=>{{'use strict';function sink(value){{box.innerHTML=value;}}function dispatch(model){{const input=model.template;if({condition}){{sink(input);}}}}dispatch(data);}})();");
            assert_eq!(inspect(&source)["routes"]["predicate_recipes"], json!([]));
        }
        let long = "condition".repeat(30);
        let source=format!("(()=>{{'use strict';function sink(value){{box.innerHTML=value;}}function dispatch(model,outer,{long}){{const input=model.template;if(outer){{if({long}){{sink(input);}}}}}}dispatch(data,flag,flag);}})();");
        let recipes = inspect(&source)["routes"]["predicate_recipes"].clone();
        assert_eq!(recipes.as_array().unwrap().len(), 1, "{recipes}");
        assert_eq!(recipes[0]["expression"], "outer");
    }
    #[test]
    fn backward_inputs_follow_long_forwarding_chains_and_keep_cycles_open() {
        let mut source =
            "(()=>{'use strict';function sink(value){box.innerHTML=value;}".to_string();
        for i in 0..10 {
            let next = if i == 0 {
                "sink".to_string()
            } else {
                format!("step{}", i - 1)
            };
            source.push_str(&format!("function step{i}(payload){{{next}(payload);}}"));
        }
        source.push_str("step9(document.title);})();");
        let result = inspect(&source);
        let control = &result["routes"]["input_control"];
        assert_eq!(control["truncated"], false, "{control}");
        assert!(
            control["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["kind"] == "document_or_window_dependency"),
            "{control}"
        );
        let result=inspect("(()=>{'use strict';function sink(value){box.innerHTML=value;}function loop(payload){sink(payload);loop(payload);}unknown(loop);})();");
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn nested_guards_allow_negated_lexical_flags_without_allowing_calls() {
        let result=inspect("(()=>{'use strict';function sink(value){box.innerHTML=value;}let active=sink;function dispatch(model,skip){if(!model.ready){const component=model.type;if(!skip&&active&&!component.prepared){active(component.input);}}}dispatch(data,false);})();");
        let recipes = result["routes"]["guard_recipes"].as_array().unwrap();
        assert_eq!(recipes.len(), 2, "{result}");
        assert!(recipes
            .iter()
            .any(|r| r["owner_expression"] == "component" && r["property"] == "prepared"));
        let source="(()=>{function sink(value){box.innerHTML=value;}let active=sink;function dispatch(model){with(model){if(active&&!model.prepared){active(model.input);}}}dispatch(data);})();";
        assert_eq!(inspect(source)["routes"]["guard_recipes"], json!([]));
    }
    #[test]
    fn repeated_parameter_reads_share_a_controller_without_merging_scopes() {
        let result = inspect("(()=>{'use strict';function sink(value){box.innerHTML=value;}function forward(model){sink(model.text);sink(model.text);}unknown(forward);})();");
        let control = &result["routes"]["input_control"];
        let sources = control["sources"].as_array().unwrap();
        assert_eq!(
            sources
                .iter()
                .filter(|s| s["kind"] == "caller_object_property")
                .count(),
            1,
            "{control}"
        );
        assert_eq!(sources[0]["parameter_index"], 0);
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn exported_api_argument_is_named_without_granting_authorization() {
        let source = bundled("producer(record,out,load){function sink(value){box.innerHTML=value;}function parseDocument(input){sink(input);}out.parseDocument=parseDocument;},consumer(record,out,load){const api=load('producer');unknown(api);}", "");
        let result = inspect(&source);
        let control = &result["routes"]["input_control"];
        assert!(
            control["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|origin| origin["kind"] == "module_api_caller"
                    && origin["exports"] == json!(["parseDocument"])
                    && origin["parameter_index"] == 0),
            "{control}"
        );
        assert_eq!(result["status"], "unresolved");
        // A known importer is followed rather than stopping at the API name.
        let source = source.replace("unknown(api)", "api.parseDocument(document.title)");
        let result = inspect(&source);
        assert!(
            result["routes"]["input_control"]["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|origin| origin["kind"] == "document_or_window_dependency"),
            "{result}"
        );
    }
    #[test]
    fn input_control_substitutes_upstream_arguments_and_returned_properties() {
        for source in [
            "(()=>{'use strict';function sink(value){box.innerHTML=value;}function forward(payload){sink(payload);}forward(document.body.innerText);})();",
            "(()=>{'use strict';function sink(value){box.innerHTML=value;}function wrap(payload){return {text:payload};}const model=wrap(document.title);sink(model.text);})();",
        ]{
            let result=inspect(source);let control=&result["routes"]["input_control"];
            assert!(control["sources"].as_array().unwrap().iter().any(|s|s["kind"]=="document_or_window_dependency"),"{control}");
            assert_eq!(result["status"],"unresolved");
        }
    }
    #[test]
    fn input_control_keeps_unknown_option_overrides_and_scope_separate() {
        let source="(()=>{'use strict';function sink(value){box.innerHTML=value;}const base={text:'fixed'};const options=Object.assign({},base,unknown);sink(options.text);{const unknown={text:'unrelated'};}})();";
        let result = inspect(source);
        let control = &result["routes"]["input_control"];
        assert!(
            control["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["kind"] == "global_or_unresolved_binding"),
            "{control}"
        );
        assert!(!control["open_boundaries"].as_array().unwrap().is_empty());
        assert_eq!(result["status"], "unresolved");
    }
    #[test]
    fn input_control_does_not_feed_results_or_future_writes_into_arguments() {
        for tail in [
            "value=inspectValue(value);",
            "inspectValue(value);value='future';",
        ] {
            let source=format!("(()=>{{'use strict';function inspectValue(input){{box.innerHTML=input;return 'result';}}let value=document.title;{tail}}})();");
            let result = inspect(&source);
            let sources = result["routes"]["input_control"]["sources"]
                .as_array()
                .unwrap();
            assert!(
                sources
                    .iter()
                    .any(|s| s["kind"] == "document_or_window_dependency"),
                "{result}"
            );
            assert!(
                !sources
                    .iter()
                    .any(|s| s["expression"] == "'result'" || s["expression"] == "'future'"),
                "{result}"
            );
        }
    }
    #[test]
    fn guard_recipes_require_pure_conjunction_and_direct_branch_dominance() {
        let result=inspect("(()=>{'use strict';function sink(value){box.innerHTML=value;}let active=sink;function dispatch(model){if(active&&!model.prepared){active(model.input);}}dispatch(data);})();");
        assert_eq!(
            result["routes"]["guard_recipes"].as_array().unwrap().len(),
            1,
            "{result}"
        );
        for condition in [
            "check()&&!model.prepared",
            "other.flag&&!model.prepared",
            "active||!model.prepared",
        ] {
            let source=format!("(()=>{{'use strict';function sink(value){{box.innerHTML=value;}}let active=sink;function dispatch(model){{if({condition}){{active(model.input);}}}}dispatch(data);}})();");
            assert_eq!(inspect(&source)["routes"]["guard_recipes"], json!([]));
        }
    }
    #[test]
    fn object_method_owners_and_escapes_are_checked() {
        let trusted=inspect("(()=>{'use strict';const codec={decode:function(input){box.innerHTML=input;}};codec.decode('fixed');})();");
        assert_eq!(trusted["status"], "closed_literal_callers", "{trusted}");
        for source in ["(()=>{'use strict';const codec={decode:function(input){box.innerHTML=input;},...replacement};codec.decode('fixed');})();",
            "(()=>{'use strict';class Codec{static decode(input){box.innerHTML=input;}static{this.decode=replacement;}}Codec.decode('fixed');})();",
            "(()=>{'use strict';const codec={decode:function(input){box.innerHTML=input;}};copy(codec);codec.decode('fixed');})();",
   "(()=>{'use strict';const codec={decode:function(input){box.innerHTML=input;}};const alias=codec;alias.decode=untrusted;codec.decode('fixed');})();"]{
   let r=inspect(source);assert_eq!(r["status"],"unresolved","{r}");
  }
    }
}
