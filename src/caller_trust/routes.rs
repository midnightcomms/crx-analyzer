//! Source-bound routes through module factories, copies and stored callbacks.
//! These are possible source routes, never an authorization or execution proof.
use super::*;
mod control;
mod invocations;
mod reachability;
type Path = Vec<String>;

#[derive(Clone)]
struct Module<'t> {
    table: usize,
    key: String,
    factory: Node<'t>,
    record: Option<usize>,
    exports: Option<usize>,
    loader: Option<usize>,
}
#[derive(Clone, PartialEq, Eq)]
enum Resolved<'t> {
    Node(Node<'t>),
    Exports(usize),
    Loader(usize),
    Assign,
}
#[derive(Clone)]
struct Export<'t> {
    module: usize,
    name: Option<String>,
    value: Node<'t>,
    site: Node<'t>,
    getter: bool,
}
#[derive(Clone, Hash, PartialEq, Eq)]
enum Carrier {
    Binding(usize, Path),
    Expr(usize, Path),
    Export(usize, Path),
    Instance(usize, Path),
}
struct LiteralNamespace<'t> {
    count: usize,
    samples: Vec<(Node<'t>, String)>,
    properties: HashMap<String, Vec<Node<'t>>>,
}
#[derive(Clone)]
struct CachedCallers<'t> {
    calls: Vec<Node<'t>>,
    open: bool,
}
pub(super) struct Routes<'t> {
    nodes: HashMap<usize, Node<'t>>,
    assignments: HashMap<usize, Vec<Node<'t>>>,
    property_writes: Vec<(Node<'t>, String, Node<'t>)>,
    property_writes_by_key: HashMap<String, Vec<(Node<'t>, Node<'t>)>>,
    computed_property_writes: HashMap<usize, Vec<(Node<'t>, Node<'t>, Node<'t>)>>,
    computed_property_write_count: usize,
    calls: Vec<Node<'t>>,
    calls_by_function: HashMap<usize, Vec<Node<'t>>>,
    parameters: HashMap<(usize, usize), usize>,
    binding_nodes: HashMap<usize, usize>,
    bound_references: HashMap<usize, Vec<Node<'t>>>,
    literal_namespaces: HashMap<usize, LiteralNamespace<'t>>,
    imports: HashMap<(usize, String), Vec<Node<'t>>>,
    returns: HashMap<usize, Vec<Node<'t>>>,
    modules: Vec<Module<'t>>,
    loaders: HashMap<usize, usize>,
    exports: Vec<Export<'t>>,
    this_refs: HashMap<usize, Vec<Node<'t>>>,
    instance_this_refs: HashMap<usize, Vec<Node<'t>>>,
    evaluations: std::cell::Cell<usize>,
    caller_cache: std::cell::RefCell<HashMap<usize, CachedCallers<'t>>>,
    callee_cache: std::cell::RefCell<HashMap<usize, Vec<Resolved<'t>>>>,
    exported_functions: std::cell::RefCell<HashMap<usize, Vec<String>>>,
    reference_audits: std::cell::RefCell<HashMap<usize, Value>>,
    callback_inputs: std::cell::RefCell<HashMap<usize, Vec<Node<'t>>>>,
    callback_setups: std::cell::RefCell<HashMap<usize, Vec<Node<'t>>>>,
    active_return_queries: std::cell::RefCell<HashSet<usize>>,
    truncated: bool,
}
pub(super) fn property(n: Node<'_>, source: &str) -> Option<String> {
    if n.kind() == "member_expression" {
        return field(n, "property")
            .filter(|p| p.kind() == "property_identifier")
            .map(|p| text(p, source).to_string());
    }
    if n.kind() == "subscript_expression" {
        return field(n, "index").and_then(|key| literal_key(key, source));
    }
    None
}
pub(super) fn literal_key(n: Node<'_>, source: &str) -> Option<String> {
    let raw = text(n, source);
    match n.kind() {
        "number" | "property_identifier" => Some(raw.into()),
        "string" if raw.len() >= 2 && !raw.contains('\\') => Some(raw[1..raw.len() - 1].into()),
        _ => None,
    }
}
fn expression(mut n: Node<'_>) -> Node<'_> {
    loop {
        n = unwrap(n);
        if n.kind() == "sequence_expression" {
            if let Some(last) = n.named_child(n.named_child_count().saturating_sub(1)) {
                n = last;
                continue;
            }
        }
        return n;
    }
}
fn result_used(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "expression_statement" => return false,
            "parenthesized_expression" => node = parent,
            "sequence_expression" => {
                if parent.named_child(parent.named_child_count().saturating_sub(1)) != Some(node) {
                    return false;
                }
                node = parent;
            }
            _ => return true,
        }
    }
    true
}
fn binding<'t>(index: &Index<'t, '_>, n: Node<'t>) -> Option<usize> {
    index
        .resolve(n)
        .or_else(|| index.bindings.iter().position(|b| b.name.id() == n.id()))
}
fn getter_value(n: Node<'_>) -> Option<Node<'_>> {
    if !function(n) {
        return None;
    }
    let body = field(n, "body")?;
    if body.kind() != "statement_block" {
        return Some(body);
    }
    if body.named_child_count() != 1 {
        return None;
    }
    let statement = body.named_child(0)?;
    (statement.kind() == "return_statement")
        .then(|| statement.named_child(0))
        .flatten()
}
fn own_class(mut n: Node<'_>) -> Option<Node<'_>> {
    loop {
        if n.kind() == "class_body" {
            return n.parent();
        }
        n = n.parent()?;
    }
}
fn static_class<'t>(mut n: Node<'t>, source: &str) -> Option<Node<'t>> {
    loop {
        n = n.parent()?;
        if function(n) && n.kind() != "arrow_function" {
            return (n.kind() == "method_definition" && text(n, source).starts_with("static "))
                .then(|| own_class(n))
                .flatten();
        }
    }
}
fn instance_class<'t>(mut n: Node<'t>, source: &str) -> Option<Node<'t>> {
    loop {
        n = n.parent()?;
        if function(n) && n.kind() != "arrow_function" {
            return (n.kind() == "method_definition" && !text(n, source).starts_with("static "))
                .then(|| own_class(n))
                .flatten();
        }
    }
}
impl<'t> Routes<'t> {
    pub fn new(index: &Index<'t, '_>) -> Self {
        let mut graph = Self {
            nodes: HashMap::new(),
            assignments: HashMap::new(),
            property_writes: vec![],
            property_writes_by_key: HashMap::new(),
            computed_property_writes: HashMap::new(),
            computed_property_write_count: 0,
            calls: vec![],
            calls_by_function: HashMap::new(),
            parameters: index
                .bindings
                .iter()
                .enumerate()
                .filter_map(|(i, b)| b.param.map(|(f, p)| ((f.id(), p), i)))
                .collect(),
            binding_nodes: index
                .bindings
                .iter()
                .enumerate()
                .map(|(i, b)| (b.name.id(), i))
                .collect(),
            bound_references: HashMap::new(),
            literal_namespaces: HashMap::new(),
            imports: HashMap::new(),
            returns: HashMap::new(),
            modules: vec![],
            loaders: HashMap::new(),
            exports: vec![],
            this_refs: HashMap::new(),
            instance_this_refs: HashMap::new(),
            evaluations: std::cell::Cell::new(0),
            caller_cache: std::cell::RefCell::new(HashMap::new()),
            callee_cache: std::cell::RefCell::new(HashMap::new()),
            exported_functions: std::cell::RefCell::new(HashMap::new()),
            reference_audits: std::cell::RefCell::new(HashMap::new()),
            callback_inputs: std::cell::RefCell::new(HashMap::new()),
            callback_setups: std::cell::RefCell::new(HashMap::new()),
            active_return_queries: std::cell::RefCell::new(HashSet::new()),
            truncated: false,
        };
        // Resolve lexical ownership once. Minified bundles reuse the same few
        // spellings in thousands of unrelated scopes; rescanning those spellings
        // for every carrier is both slow and an inaccurate work-budget measure.
        graph.bound_references = index.resolved_references().clone();
        // All literal reads are classified once per lexical namespace. Each
        // subsequent export audit charges the full read count, but visits only
        // the matching property carriers. Dynamic/escaped owners use the
        // ordinary traversal instead.
        for (id, references) in &graph.bound_references {
            let mut namespace = LiteralNamespace {
                count: 0,
                samples: vec![],
                properties: HashMap::new(),
            };
            let mut literal = !references.is_empty();
            for reference in references {
                let Some(read) = reference
                    .parent()
                    .filter(|p| field(*p, "object") == Some(*reference))
                else {
                    literal = false;
                    break;
                };
                let Some(key) = property(read, index.source) else {
                    literal = false;
                    break;
                };
                namespace.count += 1;
                if namespace.samples.len() < 4 {
                    namespace.samples.push((read, key.clone()));
                }
                namespace.properties.entry(key).or_default().push(read);
            }
            if literal {
                graph.literal_namespaces.insert(*id, namespace);
            }
        }
        let mut stack = vec![index.root];
        let mut visited = 0;
        while let Some(n) = stack.pop() {
            visited += 1;
            if visited > 2_000_000
                || graph.calls.len() > 75_000
                || graph.property_writes.len()+graph.computed_property_write_count > 75_000
            {
                graph.truncated = true;
                break;
            }
            if matches!(n.kind(), "call_expression" | "new_expression") {
                graph.calls.push(n);
                graph
                    .calls_by_function
                    .entry(enclosing(n).id())
                    .or_default()
                    .push(n);
            }
            if n.kind() == "return_statement" {
                if let Some(value) = n.named_child(0) {
                    graph
                        .returns
                        .entry(enclosing(n).id())
                        .or_default()
                        .push(value);
                }
            }
            if n.kind() == "assignment_expression" {
                if let (Some(left), Some(right)) = (field(n, "left"), field(n, "right")) {
                    if left.kind() == "identifier" {
                        if let Some(id) = index.resolve(left) {
                            graph.assignments.entry(id).or_default().push(right);
                        }
                    } else if let (Some(owner), Some(key)) =
                        (field(left, "object"), property(left, index.source))
                    {
                        graph.property_writes.push((owner, key, right));
                    } else if let (Some(owner),Some(key))=(field(left,"object"),field(left,"index")) {
                        graph.computed_property_writes.entry(enclosing(n).id()).or_default().push((owner,key,right));
                        graph.computed_property_write_count+=1;
                    }
                }
            }
            if n.kind() == "this" {
                if let Some(class) = static_class(n, index.source) {
                    graph.this_refs.entry(class.id()).or_default().push(n);
                }
                if let Some(class) = instance_class(n, index.source) {
                    graph
                        .instance_this_refs
                        .entry(class.id())
                        .or_default()
                        .push(n);
                }
            }
            // Keep only nodes used as carriers rather than every punctuation/token.
            if matches!(
                n.kind(),
                "call_expression"
                    | "new_expression"
                    | "array"
                    | "object"
                    | "class"
                    | "class_declaration"
                    | "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
                    | "member_expression"
                    | "subscript_expression"
            ) {
                graph.nodes.insert(n.id(), n);
            }
            for i in (0..n.named_child_count()).rev() {
                if let Some(c) = n.named_child(i) {
                    stack.push(c);
                }
            }
        }
        for (owner, key, value) in &graph.property_writes {
            graph
                .property_writes_by_key
                .entry(key.clone())
                .or_default()
                .push((*owner, *value));
        }
        graph.find_modules(index);
        for call in &graph.calls {
            if let (Some(table), Some(key)) = (
                field(*call, "function").and_then(|n| graph.loader_table(index, n)),
                field(*call, "arguments")
                    .and_then(|a| a.named_child(0))
                    .and_then(|n| literal_key(n, index.source)),
            ) {
                graph.imports.entry((table, key)).or_default().push(*call);
            }
        }
        graph.find_exports(index);
        graph
    }
    fn find_modules(&mut self, index: &Index<'t, '_>) {
        // A loader must dispatch table[id](record, record.exports, loader), or
        // the .call variant. Numeric keys or familiar helper names alone do not qualify.
        for call in &self.calls {
            let Some(mut callee) = field(*call, "function").map(expression) else {
                continue;
            };
            let mut shift = 0;
            if property(callee, index.source).as_deref() == Some("call") {
                callee = field(callee, "object").unwrap_or(callee);
                shift = 1;
            }
            if callee.kind() != "subscript_expression" {
                continue;
            }
            let Some(table) = field(callee, "object").and_then(|n| index.resolve(n)) else {
                continue;
            };
            let loader = enclosing(*call);
            let Some(id_arg) = field(callee, "index").and_then(|n| index.resolve(n)) else {
                continue;
            };
            if index.bindings[id_arg].param != Some((loader, 0)) {
                continue;
            }
            let Some(args) = field(*call, "arguments") else {
                continue;
            };
            let (Some(record), Some(export), Some(recur)) = (
                args.named_child(shift),
                args.named_child(shift + 1),
                args.named_child(shift + 2),
            ) else {
                continue;
            };
            if property(export, index.source).as_deref() != Some("exports")
                || field(export, "object").and_then(|n| index.resolve(n)) != index.resolve(record)
            {
                continue;
            }
            let Some(loader_id) = binding(index, recur) else {
                continue;
            };
            if index.bindings[loader_id].value != Some(loader) {
                continue;
            }
            let Some(object) = index.bindings[table].value.filter(|v| v.kind() == "object") else {
                continue;
            };
            self.loaders.insert(loader_id, table);
            for i in 0..object.named_child_count() {
                if self.modules.len() >= 2500 {
                    self.truncated = true;
                    break;
                }
                let p = object.named_child(i).unwrap();
                let Some(key) = field(p, "key")
                    .or_else(|| field(p, "name"))
                    .and_then(|n| literal_key(n, index.source))
                else {
                    continue;
                };
                let factory = if p.kind() == "method_definition" {
                    p
                } else {
                    field(p, "value").unwrap_or(p)
                };
                if !function(factory) || self.modules.iter().any(|m| m.factory == factory) {
                    continue;
                }
                let param = |position| self.parameters.get(&(factory.id(), position)).copied();
                self.modules.push(Module {
                    table,
                    key,
                    factory,
                    record: param(0),
                    exports: param(1),
                    loader: param(2),
                });
            }
        }
    }
    fn export_owner(&self, index: &Index<'t, '_>, n: Node<'t>) -> Option<usize> {
        if let Some(id) = index.resolve(n) {
            if let Some(m) = self.modules.iter().position(|m| m.exports == Some(id)) {
                return Some(m);
            }
        }
        if property(n, index.source).as_deref() == Some("exports") {
            let id = field(n, "object").and_then(|n| index.resolve(n))?;
            return self.modules.iter().position(|m| m.record == Some(id));
        }
        None
    }
    fn loader_table(&self, index: &Index<'t, '_>, n: Node<'t>) -> Option<usize> {
        let id = index.resolve(expression(n))?;
        self.loaders.get(&id).copied().or_else(|| {
            self.modules
                .iter()
                .find(|m| m.loader == Some(id))
                .map(|m| m.table)
        })
    }
    fn find_exports(&mut self, index: &Index<'t, '_>) {
        for (owner, key, value) in &self.property_writes {
            if key == "exports" {
                if let Some(id) = index.resolve(*owner) {
                    if let Some(module) = self.modules.iter().position(|m| m.record == Some(id)) {
                        self.exports.push(Export {
                            module,
                            name: None,
                            value: *value,
                            site: value.parent().unwrap_or(*value),
                            getter: false,
                        });
                    }
                }
            } else if let Some(module) = self.export_owner(index, *owner) {
                self.exports.push(Export {
                    module,
                    name: Some(key.clone()),
                    value: *value,
                    site: value.parent().unwrap_or(*value),
                    getter: false,
                });
            }
        }
        let mut helpers = HashMap::new();
        for (owner, key, helper) in &self.property_writes {
            let Some(table) = self.loader_table(index, *owner) else {
                continue;
            };
            if !function(*helper) {
                continue;
            }
            // Verify the implementation defines a getter from definitions[key]
            // on its first parameter. This recognizes behavior, not a helper name.
            for call in self
                .calls_by_function
                .get(&helper.id())
                .into_iter()
                .flatten()
            {
                let Some(callee) = field(*call, "function") else {
                    continue;
                };
                if property(callee, index.source).as_deref() != Some("defineProperty") {
                    continue;
                }
                let Some(object) = field(callee, "object") else {
                    continue;
                };
                if text(object, index.source) != "Object" || index.resolve(object).is_some() {
                    continue;
                }
                let Some(args) = field(*call, "arguments") else {
                    continue;
                };
                let Some(target) = args.named_child(0).and_then(|n| index.resolve(n)) else {
                    continue;
                };
                if index.bindings[target].param != Some((*helper, 0)) {
                    continue;
                }
                let Some(descriptor) = args.named_child(2).filter(|n| n.kind() == "object") else {
                    continue;
                };
                for i in 0..descriptor.named_child_count() {
                    let pair = descriptor.named_child(i).unwrap();
                    if field(pair, "key").is_none_or(|n| text(n, index.source) != "get") {
                        continue;
                    }
                    let Some(read) =
                        field(pair, "value").filter(|n| n.kind() == "subscript_expression")
                    else {
                        continue;
                    };
                    let Some(defs) = field(read, "object").and_then(|n| index.resolve(n)) else {
                        continue;
                    };
                    if index.bindings[defs].param == Some((*helper, 1)) {
                        helpers.insert((table, key.clone()), (*helper, false));
                    }
                }
            }
        }
        for (helper, array_values) in helpers.values_mut() {
            let mut array_check = false;
            let mut array_value = false;
            for call in self
                .calls_by_function
                .get(&helper.id())
                .into_iter()
                .flatten()
            {
                let (Some(callee), Some(args)) =
                    (field(*call, "function"), field(*call, "arguments"))
                else {
                    continue;
                };
                let Some(owner) = field(callee, "object") else {
                    continue;
                };
                if property(callee, index.source).as_deref() == Some("isArray")
                    && text(owner, index.source) == "Array"
                    && index.resolve(owner).is_none()
                {
                    array_check = args
                        .named_child(0)
                        .and_then(|n| index.resolve(n))
                        .is_some_and(|b| index.bindings[b].param == Some((*helper, 1)));
                }
                if property(callee, index.source).as_deref() != Some("defineProperty")
                    || text(owner, index.source) != "Object"
                    || index.resolve(owner).is_some()
                {
                    continue;
                }
                if args
                    .named_child(0)
                    .and_then(|n| index.resolve(n))
                    .is_none_or(|b| index.bindings[b].param != Some((*helper, 0)))
                {
                    continue;
                }
                if let Some(descriptor) = args.named_child(2).filter(|n| n.kind() == "object") {
                    for i in 0..descriptor.named_child_count() {
                        let p = descriptor.named_child(i).unwrap();
                        if field(p, "key").is_none_or(|n| text(n, index.source) != "value") {
                            continue;
                        }
                        if let Some(read) =
                            field(p, "value").filter(|n| n.kind() == "subscript_expression")
                        {
                            array_value |= field(read, "object")
                                .and_then(|n| index.resolve(n))
                                .is_some_and(|b| index.bindings[b].param == Some((*helper, 1)));
                        }
                    }
                }
            }
            *array_values = array_check && array_value;
        }
        for call in &self.calls {
            let Some(callee) = field(*call, "function").map(expression) else {
                continue;
            };
            let Some(key) = property(callee, index.source) else {
                continue;
            };
            let Some(table) = field(callee, "object").and_then(|n| self.loader_table(index, n))
            else {
                continue;
            };
            let Some((_, array_values)) = helpers.get(&(table, key.clone())).copied() else {
                continue;
            };
            let Some(args) = field(*call, "arguments") else {
                continue;
            };
            let Some(module) = args
                .named_child(0)
                .and_then(|n| self.export_owner(index, n))
            else {
                continue;
            };
            let Some(defs) = args.named_child(1) else {
                continue;
            };
            if defs.kind() == "array" {
                if array_values {
                    let mut i = 0;
                    while i + 2 < defs.named_child_count() {
                        let key = defs
                            .named_child(i)
                            .and_then(|n| literal_key(n, index.source));
                        let flag = defs.named_child(i + 1).unwrap();
                        let value = defs.named_child(i + 2).unwrap();
                        if let Some(name) = key.filter(|_| text(flag, index.source) == "0") {
                            self.exports.push(Export {
                                module,
                                name: Some(name),
                                value,
                                site: value,
                                getter: false,
                            });
                        } else {
                            break;
                        }
                        i += 3;
                    }
                }
                continue;
            }
            if defs.kind() != "object" {
                continue;
            }
            for i in 0..defs.named_child_count() {
                let pair = defs.named_child(i).unwrap();
                if let (Some(name), Some(value)) = (
                    field(pair, "key").and_then(|n| literal_key(n, index.source)),
                    field(pair, "value").and_then(getter_value),
                ) {
                    self.exports.push(Export {
                        module,
                        name: Some(name),
                        value,
                        site: pair,
                        getter: true,
                    });
                }
            }
        }
    }
    fn values(
        &self,
        index: &Index<'t, '_>,
        n: Node<'t>,
        depth: usize,
        seen: &mut HashSet<usize>,
    ) -> Vec<Resolved<'t>> {
        self.evaluations.set(self.evaluations.get() + 1);
        if self.evaluations.get() > 30_000 {
            return vec![];
        }
        let n = expression(n);
        if depth > 14 || !seen.insert(n.id()) {
            return vec![];
        }
        let mut result = vec![];
        match n.kind() {
            "identifier" => {
                if let Some(id) = index.resolve(n) {
                    if let Some(table) = self.loader_table(index, n) {
                        result.push(Resolved::Loader(table));
                    } else if let Some(module) =
                        self.modules.iter().position(|m| m.exports == Some(id))
                    {
                        result.push(Resolved::Exports(module));
                    } else {
                        if let Some(value) = index.bindings[id].value {
                            result.extend(self.values(index, value, depth + 1, seen));
                        }
                        for value in self.assignments.get(&id).into_iter().flatten().take(8) {
                            result.extend(self.values(index, *value, depth + 1, seen));
                        }
                    }
                }
            }
            "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "method_definition"
            | "object"
            | "class"
            | "class_declaration" => result.push(Resolved::Node(n)),
            "this" => {
                if let Some(class) = static_class(n, index.source) {
                    result.push(Resolved::Node(class));
                }
            }
            "member_expression" | "subscript_expression" => {
                if let (Some(owner), Some(key)) = (field(n, "object"), property(n, index.source)) {
                    if text(owner, index.source) == "Object"
                        && index.resolve(owner).is_none()
                        && key == "assign"
                    {
                        // A visible replacement invalidates the native-copy summary.
                        if !self.property_writes.iter().any(|(o, k, _)| {
                            k == "assign"
                                && text(*o, index.source) == "Object"
                                && index.resolve(*o).is_none()
                        }) {
                            result.push(Resolved::Assign);
                        }
                    } else if key == "exports" {
                        if let Some(id) = index.resolve(owner) {
                            if let Some(m) = self.modules.iter().position(|m| m.record == Some(id))
                            {
                                result.extend(self.export_values(index, m, None, depth + 1, seen));
                            }
                        }
                    } else {
                        for owner in self
                            .values(index, owner, depth + 1, seen)
                            .into_iter()
                            .take(8)
                        {
                            result.extend(self.read_property(index, owner, &key, depth + 1, seen));
                        }
                    }
                }
            }
            "call_expression" => {
                if let (Some(callee), Some(args)) = (field(n, "function"), field(n, "arguments")) {
                    for value in self
                        .values(index, callee, depth + 1, seen)
                        .into_iter()
                        .take(8)
                    {
                        match value {
                            Resolved::Loader(table) => {
                                if let Some(key) = args
                                    .named_child(0)
                                    .and_then(|n| literal_key(n, index.source))
                                {
                                    if let Some(m) = self
                                        .modules
                                        .iter()
                                        .position(|m| m.table == table && m.key == key)
                                    {
                                        result.extend(self.export_values(
                                            index,
                                            m,
                                            None,
                                            depth + 1,
                                            seen,
                                        ));
                                    }
                                }
                            }
                            Resolved::Assign => {
                                for i in 0..args.named_child_count().min(8) {
                                    if let Some(arg) = args.named_child(i) {
                                        result.extend(self.values(index, arg, depth + 1, seen));
                                    }
                                }
                            }
                            Resolved::Node(f) if function(f) => {
                                if let Some(value) = getter_value(f) {
                                    result.extend(self.values(index, value, depth + 1, seen));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
        seen.remove(&n.id());
        result.truncate(16);
        result
    }
    fn export_values(
        &self,
        index: &Index<'t, '_>,
        module: usize,
        key: Option<&str>,
        depth: usize,
        seen: &mut HashSet<usize>,
    ) -> Vec<Resolved<'t>> {
        let mut result = vec![];
        for export in self
            .exports
            .iter()
            .filter(|e| e.module == module && e.name.as_deref() == key)
            .take(8)
        {
            result.extend(self.values(index, export.value, depth + 1, seen));
        }
        if key.is_none() && result.is_empty() {
            result.push(Resolved::Exports(module));
        }
        result
    }
    fn read_property(
        &self,
        index: &Index<'t, '_>,
        owner: Resolved<'t>,
        key: &str,
        depth: usize,
        seen: &mut HashSet<usize>,
    ) -> Vec<Resolved<'t>> {
        if depth > 14 {
            return vec![];
        }
        let mut result = vec![];
        match owner {
            Resolved::Exports(module) => {
                result.extend(self.export_values(index, module, Some(key), depth + 1, seen));
                for export in self
                    .exports
                    .iter()
                    .filter(|e| e.module == module && e.name.is_none())
                    .take(8)
                {
                    for value in self.values(index, export.value, depth + 1, seen) {
                        result.extend(self.read_property(index, value, key, depth + 1, seen));
                    }
                }
            }
            Resolved::Node(object) => {
                let body = if matches!(object.kind(), "class" | "class_declaration") {
                    field(object, "body").unwrap_or(object)
                } else {
                    object
                };
                for i in 0..body.named_child_count() {
                    let pair = body.named_child(i).unwrap();
                    if field(pair, "key")
                        .or_else(|| field(pair, "name"))
                        .and_then(|n| literal_key(n, index.source))
                        .as_deref()
                        == Some(key)
                    {
                        if pair.kind() == "method_definition" {
                            result.push(Resolved::Node(pair));
                        } else if let Some(value) = field(pair, "value") {
                            result.extend(self.values(index, value, depth + 1, seen));
                        }
                    }
                }
            }
            _ => {}
        }
        result.truncate(16);
        result
    }
    fn callee_values(&self, index: &Index<'t, '_>, call: Node<'t>) -> Vec<Resolved<'t>> {
        if let Some(cached) = self.callee_cache.borrow().get(&call.id()).cloned() {
            self.evaluations.set(self.evaluations.get() + 1);
            return cached;
        }
        let result = field(call, "function")
            .or_else(|| field(call, "constructor"))
            .map(|n| self.values(index, n, 0, &mut HashSet::new()))
            .unwrap_or_default();
        // Only memoize a fresh root resolution that completed inside its work
        // allowance. Contextual argument substitutions are handled elsewhere.
        if self.evaluations.get() <= 30_000 {
            self.callee_cache
                .borrow_mut()
                .insert(call.id(), result.clone());
        }
        result
    }
    fn query<'a, 's>(
        &'a self,
        index: &'a Index<'t, 's>,
        target: Node<'t>,
        map: &'a SourceMap,
    ) -> Query<'a, 't, 's> {
        self.query_until(
            index,
            target,
            map,
            std::time::Instant::now() + std::time::Duration::from_millis(900),
        )
    }
    fn query_until<'a, 's>(
        &'a self,
        index: &'a Index<'t, 's>,
        target: Node<'t>,
        map: &'a SourceMap,
        deadline: std::time::Instant,
    ) -> Query<'a, 't, 's> {
        let mut query = Query {
            graph: self,
            index,
            map,
            todo: vec![],
            active_frame: None,
            seen: HashSet::new(),
            edges: vec![],
            evidence_truncated: false,
            edge_keys: HashMap::new(),
            stop_reasons: BTreeSet::new(),
            boundaries: BTreeSet::new(),
            calls: vec![],
            runtime_edges: vec![],
            inspected: 0,
            namespace_reads: vec![],
            namespace_read_count: 0,
            unmodeled_uses: vec![],
            callback_calls: vec![],
            setup_sites: vec![],
            truncated: self.truncated
                || index.truncated
                || index.escaped_names
                || index.root.has_error(),
            deadline,
        };
        // An immediately invoked function has a real syntactic caller even
        // when it has no binding or property carrier to seed the worklist.
        let mut invoked = target;
        while invoked.parent().is_some_and(|parent| {
            parent.kind() == "parenthesized_expression"
                || parent.kind() == "sequence_expression"
                    && parent.named_child(parent.named_child_count().saturating_sub(1))
                        == Some(invoked)
        }) {
            invoked = invoked.parent().unwrap();
        }
        let immediate = invoked.parent().filter(|parent| {
            parent.kind() == "call_expression" && field(*parent, "function") == Some(invoked)
        });
        if let Some(call) = immediate {
            query.calls.push(call);
            query.edge("immediate_function_call", call, &[]);
        }
        // Registering an inline callback is setup, never a call to its body.
        if let Some(args) = invoked.parent().filter(|p| p.kind() == "arguments") {
            if let Some(call) = args.parent().filter(|p| p.kind() == "call_expression") {
                query.setup_sites.push(call);
                query.edge("callback_registration", call, &[]);
                query.boundaries.insert("Callback registration does not establish its invocation or sender authorization".into());
            }
        }
        let object_method = target.kind() == "method_definition"
            && target.parent().is_some_and(|n| n.kind() == "object")
            && !target
                .child(0)
                .is_some_and(|n| matches!(n.kind(), "get" | "set"));
        let instance_method = target.kind() == "method_definition"
            && target.parent().is_some_and(|n| n.kind() == "class_body")
            && !text(target, index.source).starts_with("static ");
        if object_method {
            if let Some(key) = field(target, "name").and_then(|n| literal_key(n, index.source)) {
                query.enqueue(Carrier::Expr(target.parent().unwrap().id(), vec![key]));
            } else {
                query
                    .boundaries
                    .insert("Computed object method name has no fixed caller path".into());
            }
        }
        if instance_method {
            if let (Some(class), Some(name)) = (
                own_class(target),
                field(target, "name").and_then(|n| literal_key(n, index.source)),
            ) {
                query.enqueue(Carrier::Instance(class.id(), vec![name]));
            }
        }
        match index.slot(target) {
            _ if instance_method || object_method => {}
            Some(Slot::Binding(id)) => query.enqueue(Carrier::Binding(id, vec![])),
            Some(Slot::Property(id, key)) => query.enqueue(Carrier::Binding(id, vec![key])),
            None if immediate.is_none() => {
                query
                    .boundaries
                    .insert("Target has no supported stable carrier".into());
            }
            None => {}
        }
        query.run();
        if self.evaluations.get() > 30_000 {
            query.truncated = true;
            query.stop_reasons.insert("value_resolution_limit".into());
        }
        self.callback_setups
            .borrow_mut()
            .insert(target.id(), query.setup_sites.clone());
        self.callback_inputs
            .borrow_mut()
            .insert(target.id(), query.callback_calls.clone());
        self.reference_audits.borrow_mut().insert(target.id(),json!({"model_version":"export-reference-audit-v1","namespace_reads":query.namespace_reads,"namespace_read_count":query.namespace_read_count,"callback_site_count":query.callback_calls.len(),"callback_sites":query.callback_calls.iter().take(4).map(|call|json!({"location":map.point(call.start_byte()),"expression":text(*call,index.source).chars().take(80).collect::<String>()})).collect::<Vec<_>>(),"caller_count":query.calls.len(),"call_sites":query.calls.iter().take(4).map(|call|json!({"location":map.point(call.start_byte()),"expression":text(*call,index.source).chars().take(80).collect::<String>()})).collect::<Vec<_>>(),"unmodeled_uses":query.unmodeled_uses,"open_boundaries":query.boundaries,"truncated":query.truncated,"stop_reasons":query.stop_reasons,"evidence_truncated":query.evidence_truncated||query.namespace_read_count>query.namespace_reads.len()||query.calls.len()>4,"references_inspected":query.inspected,"scope":"Source uses reached through the supported carriers in this file. Unread exports are not proven inaccessible; dynamic loading, escaped namespaces and other files remain separate boundaries."}));
        query
    }
    pub fn trace(&self, index: &Index<'t, '_>, target: Node<'t>, map: &SourceMap) -> Value {
        self.evaluations.set(0);
        let mut query = self.query(index, target, map);
        let legacy_input = query
            .calls
            .first()
            .and_then(|n| field(*n, "arguments"))
            .and_then(|a| a.named_child(0))
            .map(|n| self.input_trace(index, n, map));
        query.truncated |= self.evaluations.get() > 30_000;
        let control = self.input_control(index, target, &query.calls, map);
        let selections=control["computed_selections"].as_array().into_iter().flatten().filter(|r|{
            let plain=|key:&str|r[key].as_str().is_some_and(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'$')&&!s.as_bytes()[0].is_ascii_digit());
            plain("owner_expression")&&plain("key_expression")
        }).take(2).map(|r|json!({"model_version":"computed-selection-monitor-v1","owner_expression":r["owner_expression"],"key_expression":r["key_expression"],"property_path":r["property_path"],"source_site":r["source_site"],"scope":"Passive key and data-property snapshot within the prepared selection expression; it does not prove the read or callback executed."})).collect::<Vec<_>>();
        let guards = self.caller_guards(index, &query.calls, map);
        let producer_values = control["producer_values"]
            .as_array()
            .into_iter()
            .flatten()
            .take(2)
            .cloned()
            .collect::<Vec<_>>();
        let predicates = self.caller_predicates(index, &query.calls, map);
        let (reachability, entries) = self.reachability(index, target, &query.calls, map);
        let property_monitors = if guards.is_empty() {
            vec![]
        } else {
            self.property_write_recipes(index, &control, map)
        };
        json!({"model_version":"caller-routes-v2","status":if query.calls.is_empty(){"unresolved"}else{"routes_found"},
            "module_factories":self.modules.len(),"module_loaders":self.loaders.len(),"source_routes":query.edges,
            "callers":query.calls.iter().take(12).map(|n|json!({"expression":text(*n,index.source).chars().take(320).collect::<String>(),"location":map.point(n.start_byte()),"arguments":field(*n,"arguments").map(|a|(0..a.named_child_count().min(5)).filter_map(|i|a.named_child(i)).map(|v|text(v,index.source).chars().take(180).collect::<String>()).collect::<Vec<_>>())})).collect::<Vec<_>>(),
            "caller_count":query.calls.len(),"first_caller_input":if control["sources"].as_array().is_some_and(|s|!s.is_empty()){Value::Null}else{legacy_input.unwrap_or(Value::Null)},"input_control":control,"reachability":reachability,"caller_entry_recipes":entries,"computed_selection_recipes":selections,"producer_value_recipes":producer_values,"guard_recipes":guards,"predicate_recipes":predicates,"property_write_recipes":property_monitors,"runtime_edges":query.runtime_edges,"open_boundaries":query.boundaries,"truncated":query.truncated,
            "evidence_truncated":query.evidence_truncated,"stop_reasons":query.stop_reasons,"visited_carriers":query.seen.len(),"references_inspected":query.inspected,
            "scope":"Tracks imports, exports, option copies and callbacks. Conditions and later writes can change these routes."})
    }
    fn input_trace(&self, index: &Index<'t, '_>, input: Node<'t>, map: &SourceMap) -> Value {
        let mut pending = vec![input];
        let mut seen = HashSet::new();
        let mut steps = vec![];
        while let Some(n) = pending.pop() {
            if steps.len() >= 8 {
                break;
            }
            let n = expression(n);
            if !seen.insert(n.id()) {
                continue;
            }
            let mut step = json!({"expression":text(n,index.source).chars().take(180).collect::<String>(),"location":map.point(n.start_byte()),"kind":"expression"});
            if n.kind() == "identifier" {
                if let Some(id) = index.resolve(n) {
                    let b = &index.bindings[id];
                    step["kind"] = if b.param.is_some() {
                        "parameter"
                    } else {
                        "binding"
                    }
                    .into();
                    step["mutated"] = index.writes.contains(&id).into();
                    if let Some((f, p)) = b.param {
                        step["parameter_index"] = p.into();
                        step["function_location"] = map.point(f.start_byte());
                    }
                    for rhs in self.assignments.get(&id).into_iter().flatten().take(2) {
                        pending.push(*rhs);
                    }
                    if let Some(value) = b.value {
                        pending.push(value);
                    }
                } else {
                    step["kind"] = "global_or_unresolved_binding".into();
                }
            } else if n.kind() == "call_expression" {
                step["kind"] = "producer_call".into();
                let mut returned = false;
                for value in self.callee_values(index, n).into_iter().take(2) {
                    if let Resolved::Node(f) = value {
                        if let Some(value) = getter_value(f) {
                            pending.push(value);
                            returned = true;
                        }
                    }
                }
                if !returned {
                    if let Some(owner) =
                        field(n, "function").and_then(|f| field(expression(f), "object"))
                    {
                        pending.push(owner);
                    }
                }
            } else if matches!(n.kind(), "member_expression" | "subscript_expression") {
                step["kind"] = "property_read".into();
                if let Some(owner) = field(n, "object") {
                    pending.push(owner);
                }
            } else if matches!(
                n.kind(),
                "binary_expression" | "ternary_expression" | "template_string"
            ) {
                for i in (0..n.named_child_count().min(3)).rev() {
                    pending.push(n.named_child(i).unwrap());
                }
            }
            steps.push(step);
        }
        json!({"steps":steps,"truncated":!pending.is_empty(),"scope":"Syntactic dependencies of the first traced caller argument. Initializers, possible assignments and simple returns are shown; branch choice and input authorization are not established."})
    }
}
struct CarrierFrame {
    carrier: Carrier,
    parent: Option<std::rc::Rc<CarrierFrame>>,
}
struct Query<'a, 't, 's> {
    graph: &'a Routes<'t>,
    index: &'a Index<'t, 's>,
    map: &'a SourceMap,
    todo: Vec<(Carrier, Option<std::rc::Rc<CarrierFrame>>)>,
    active_frame: Option<std::rc::Rc<CarrierFrame>>,
    seen: HashSet<Carrier>,
    edges: Vec<Value>,
    evidence_truncated: bool,
    edge_keys: HashMap<String, usize>,
    stop_reasons: BTreeSet<String>,
    boundaries: BTreeSet<String>,
    calls: Vec<Node<'t>>,
    runtime_edges: Vec<Value>,
    inspected: usize,
    namespace_reads: Vec<Value>,
    namespace_read_count: usize,
    unmodeled_uses: Vec<Value>,
    callback_calls: Vec<Node<'t>>,
    setup_sites: Vec<Node<'t>>,
    truncated: bool,
    deadline: std::time::Instant,
}
impl<'t> Query<'_, 't, '_> {
    fn enqueue(&mut self, carrier: Carrier) {
        fn slot(carrier: &Carrier) -> (u8, usize, &Path) {
            match carrier {
                Carrier::Binding(id, path) => (0, *id, path),
                Carrier::Expr(id, path) => (1, *id, path),
                Carrier::Export(id, path) => (2, *id, path),
                Carrier::Instance(id, path) => (3, *id, path),
            }
        }
        let (kind, id, path) = slot(&carrier);
        let mut ancestor = self.active_frame.as_deref();
        while let Some(frame) = ancestor {
            let (prior_kind, prior_id, prior_path) = slot(&frame.carrier);
            if kind == prior_kind
                && id == prior_id
                && path.len() > prior_path.len()
                && path.ends_with(prior_path)
            {
                self.boundaries.insert("Recursive carrier ownership grows a property path; the recursive region requires a runtime witness".into());
                return;
            }
            ancestor = frame.parent.as_deref();
        }
        self.todo.push((carrier, self.active_frame.clone()));
    }
    fn namespace_read(&mut self, node: Node<'t>, tracked: &str) {
        self.namespace_read_count += 1;
        if self.namespace_reads.len() < 4 {
            self.namespace_reads.push(json!({"property":property(node,self.index.source),"tracked_property":tracked,"matches_tracked_property":property(node,self.index.source).as_deref()==Some(tracked),"expression":text(node,self.index.source).chars().take(80).collect::<String>(),"location":self.map.point(node.start_byte())}));
        }
    }
    fn narrow_import(&mut self, call: Node<'t>, path: &[String]) -> bool {
        let Some(key) = path.first() else {
            return false;
        };
        let Some(declaration) = call
            .parent()
            .filter(|p| p.kind() == "variable_declarator" && field(*p, "value") == Some(call))
        else {
            return false;
        };
        let Some(id) = field(declaration, "name")
            .filter(|n| n.kind() == "identifier")
            .and_then(|n| binding(self.index, n))
        else {
            return false;
        };
        let Some(namespace) = self.graph.literal_namespaces.get(&id) else {
            return false;
        };
        // A namespace used exclusively through literal reads needs carriers only
        // for the tracked property. Inspect every read before filtering it.
        if self.inspected.saturating_add(namespace.count) >= 16000
            || std::time::Instant::now() > self.deadline
        {
            self.truncated = true;
            self.stop_reasons.insert("namespace_read_limit".into());
            return true;
        }
        self.inspected += namespace.count;
        self.namespace_read_count += namespace.count;
        for (read, property) in namespace
            .samples
            .iter()
            .take(4usize.saturating_sub(self.namespace_reads.len()))
        {
            self.namespace_reads.push(json!({"property":property,"tracked_property":key,"matches_tracked_property":property==key,"expression":text(*read,self.index.source).chars().take(80).collect::<String>(),"location":self.map.point(read.start_byte())}));
        }
        let matching = namespace.properties.get(key).cloned().unwrap_or_default();
        for read in matching {
            if std::time::Instant::now() > self.deadline {
                self.truncated = true;
                self.stop_reasons.insert("time_limit".into());
                break;
            }
            self.use_value(read, path[1..].to_vec());
        }
        true
    }
    fn runtime_edge(&mut self, kind: &str, value: Node<'t>, site: Node<'t>) {
        if self.runtime_edges.len() >= 4 {
            return;
        }
        let expression = text(value, self.index.source);
        if expression.len() > 1000 {
            return;
        }
        let edge = json!({"kind":kind,"expression":expression,"source_site":{"start":self.map.point(site.start_byte()),"end":self.map.point(site.end_byte())}});
        if !self.runtime_edges.contains(&edge) {
            self.runtime_edges.push(edge);
        }
    }
    fn edge(&mut self, kind: &str, n: Node<'t>, path: &[String]) {
        let expression = text(n, self.index.source)
            .chars()
            .take(320)
            .collect::<String>();
        let key = format!("{kind}:{}:{expression}", path.join("."));
        let location = self.map.point(n.start_byte());
        if let Some(i) = self.edge_keys.get(&key).copied() {
            let edge = &mut self.edges[i];
            if edge["location"] != location {
                if edge["additional_locations"].is_null() {
                    edge["additional_locations"] = json!([]);
                }
                let locations = edge["additional_locations"].as_array_mut().unwrap();
                if !locations.contains(&location) {
                    if locations.len() < 1024 {
                        locations.push(location);
                    } else {
                        self.evidence_truncated = true;
                    }
                }
            }
            return;
        }
        if self.edges.len() < 96 {
            self.edge_keys.insert(key, self.edges.len());
            self.edges.push(json!({"kind":kind,"expression":expression,"location":location,"property_path":path}));
        } else {
            self.evidence_truncated = true;
        }
    }
    fn carry_expr(&mut self, n: Node<'t>, path: Path) {
        self.enqueue(Carrier::Expr(n.id(), path));
    }
    fn returned_value(&mut self, owner: Node<'t>, path: Path) {
        let cached = self.graph.caller_cache.borrow().get(&owner.id()).cloned();
        let calls = if let Some(cached) = cached {
            if cached.open {
                self.boundaries
                    .insert("Returned value has open producer caller coverage".into());
            }
            cached.calls
        } else {
            if self.graph.active_return_queries.borrow().len() >= 16
                || !self
                    .graph
                    .active_return_queries
                    .borrow_mut()
                    .insert(owner.id())
            {
                self.boundaries
                    .insert("Returned-function caller recursion remains open".into());
                return;
            }
            let q = self
                .graph
                .query_until(self.index, owner, self.map, self.deadline);
            self.graph
                .active_return_queries
                .borrow_mut()
                .remove(&owner.id());
            self.boundaries.extend(q.boundaries.clone());
            if q.truncated {
                self.truncated = true;
                self.stop_reasons
                    .insert("returned_value_caller_limit".into());
            } else {
                self.graph.caller_cache.borrow_mut().insert(
                    owner.id(),
                    CachedCallers {
                        calls: q.calls.clone(),
                        open: !q.boundaries.is_empty(),
                    },
                );
            }
            q.calls
        };
        if calls.is_empty() {
            self.boundaries
                .insert("Returned value has no supported packaged producer call".into());
        }
        self.edge("returned_value", owner, &path);
        self.boundaries.insert(
            "Returned-value route retains branch, activation and later-override uncertainty".into(),
        );
        for call in calls {
            self.carry_expr(call, path.clone());
        }
    }
    fn assign_to(&mut self, left: Node<'t>, path: Path) {
        if let (Some(owner), Some(key)) = (field(left, "object"), property(left, self.index.source))
        {
            if matches!(owner.kind(), "member_expression" | "subscript_expression") {
                let mut next = vec![key];
                next.extend(path);
                self.edge("nested_property_store", left, &next);
                self.assign_to(owner, next);
                return;
            }
        }
        if left.kind() == "identifier" {
            if let Some(id) = self
                .graph
                .binding_nodes
                .get(&left.id())
                .copied()
                .or_else(|| self.index.resolve(left))
            {
                self.enqueue(Carrier::Binding(id, path));
                return;
            }
        }
        if let (Some(owner), Some(key)) = (field(left, "object"), property(left, self.index.source))
        {
            if owner.kind() == "this" {
                if let Some(class) = instance_class(owner, self.index.source) {
                    let mut next = vec![key];
                    next.extend(path);
                    self.enqueue(Carrier::Instance(class.id(), next));
                    self.boundaries.insert("Class instance field routes include possible instances and later overrides".into());
                    return;
                }
            }
            if key == "exports" {
                if let Some(id) = self.index.resolve(owner) {
                    if let Some(module) =
                        self.graph.modules.iter().position(|m| m.record == Some(id))
                    {
                        self.enqueue(Carrier::Export(module, path));
                        return;
                    }
                }
            }
            let mut next = vec![key];
            next.extend(path);
            if let Some(module) = self.graph.export_owner(self.index, owner) {
                self.enqueue(Carrier::Export(module, next));
                return;
            }
            if let Some(id) = self.index.resolve(owner) {
                self.enqueue(Carrier::Binding(id, next));
                return;
            }
        }
        self.boundaries
            .insert("Assignment destination is computed, nested or otherwise unsupported".into());
    }
    fn run(&mut self) {
        while let Some((carrier, parent)) = self.todo.pop() {
            self.active_frame = Some(std::rc::Rc::new(CarrierFrame {
                carrier: carrier.clone(),
                parent,
            }));
            if self.seen.len() >= 512
                || self.inspected >= 16000
                || std::time::Instant::now() > self.deadline
            {
                self.truncated = true;
                self.stop_reasons.insert(
                    if self.seen.len() >= 512 {
                        "carrier_limit"
                    } else if self.inspected >= 16000 {
                        "reference_limit"
                    } else {
                        "time_limit"
                    }
                    .into(),
                );
                break;
            }
            if !self.seen.insert(carrier.clone()) {
                continue;
            }
            match carrier {
                Carrier::Binding(id, path) => {
                    let b = &self.index.bindings[id];
                    let mut references = self
                        .graph
                        .bound_references
                        .get(&id)
                        .cloned()
                        .unwrap_or_default();
                    if let Some(class) = b
                        .value
                        .filter(|v| matches!(v.kind(), "class" | "class_declaration"))
                    {
                        references.extend(
                            self.graph
                                .this_refs
                                .get(&class.id())
                                .into_iter()
                                .flatten()
                                .copied(),
                        );
                    }
                    // Follow local callback registrations before large export fan-out.
                    for n in references.into_iter().rev() {
                        self.inspected += 1;
                        if self.inspected >= 16000 || std::time::Instant::now() > self.deadline {
                            self.truncated = true;
                            self.stop_reasons.insert(
                                if self.inspected >= 16000 {
                                    "reference_limit"
                                } else {
                                    "time_limit"
                                }
                                .into(),
                            );
                            self.todo.clear();
                            break;
                        }
                        self.use_value(n, path.clone());
                    }
                }
                Carrier::Expr(id, path) => {
                    if let Some(n) = self.graph.nodes.get(&id) {
                        self.use_value(*n, path);
                    }
                }
                Carrier::Export(module, path) => {
                    let module = &self.graph.modules[module];
                    for call in self
                        .graph
                        .imports
                        .get(&(module.table, module.key.clone()))
                        .into_iter()
                        .flatten()
                    {
                        self.edge("module_import", *call, &path);
                        if !self.narrow_import(*call, &path) {
                            self.carry_expr(*call, path.clone());
                        }
                    }
                }
                Carrier::Instance(class, path) => {
                    for reference in self
                        .graph
                        .instance_this_refs
                        .get(&class)
                        .into_iter()
                        .flatten()
                    {
                        self.use_value(*reference, path.clone());
                    }
                    for call in self
                        .graph
                        .calls
                        .iter()
                        .filter(|n| n.kind() == "new_expression")
                    {
                        if self
                            .graph
                            .callee_values(self.index, *call)
                            .iter()
                            .any(|value| matches!(value,Resolved::Node(node)if node.id()==class))
                        {
                            if path.as_slice() == ["constructor"] {
                                self.calls.push(*call);
                                self.edge("source_constructor", *call, &[]);
                            } else {
                                self.carry_expr(*call, path.clone());
                            }
                        }
                    }
                }
            }
        }
        self.calls.sort_by_key(|n| n.start_byte());
        self.calls.dedup_by_key(|n| n.id());
    }
    fn use_value(&mut self, mut value: Node<'t>, path: Path) {
        self.inspected += 1;
        if self.inspected > 16000 {
            return;
        }
        let Some(parent) = value.parent() else {
            return;
        };
        if parent.kind()=="assignment_expression" && field(parent,"left")==Some(value) {
            // This occurrence names the destination; it does not read or
            // invoke the old callback. RHS values have their own carrier walk.
            self.edge("write_occurrence",parent,&path);
            self.boundaries.insert("A tracked binding/property has a possible replacement; write ordering and setter effects remain open".into());
            return;
        }
        if parent.kind()=="for_in_statement" && field(parent,"right")==Some(value) && path.first().is_some_and(|key|key!="[]") {
            self.edge("owner_key_enumeration",parent,&path);
            self.boundaries.insert("Owner key enumeration retains inherited-key and override uncertainty".into());
            return;
        }
        if parent.kind() == "parenthesized_expression" {
            self.carry_expr(parent, path);
            return;
        }
        if parent.kind() == "sequence_expression"
            && parent.named_child(parent.named_child_count().saturating_sub(1)) == Some(value)
        {
            self.carry_expr(parent, path);
            return;
        }
        if parent.kind() == "ternary_expression"
            && (field(parent, "consequence") == Some(value)
                || field(parent, "alternative") == Some(value))
            || parent.kind() == "binary_expression"
                && field(parent, "operator")
                    .is_some_and(|n| matches!(text(n, self.index.source), "||" | "&&" | "??"))
        {
            self.edge("conditional_value", parent, &path);
            self.boundaries
                .insert("Value selection depends on an unmeasured condition".into());
            self.carry_expr(parent, path);
            return;
        }
        if path.is_empty()
            && field(parent, "object") == Some(value)
            && property(parent, self.index.source).as_deref() == Some("bind")
        {
            if let Some(call) = parent
                .parent()
                .filter(|c| c.kind() == "call_expression" && field(*c, "function") == Some(parent))
            {
                self.setup_sites.push(call);
                self.edge("callback_binding", call, &[]);
                self.boundaries.insert("Bound callback retains receiver, argument-prefix and native bind identity uncertainty".into());
                self.carry_expr(call, vec![]);
                return;
            }
        }
        if path.is_empty()
            && field(parent, "object") == Some(value)
            && matches!(
                property(parent, self.index.source).as_deref(),
                Some("call" | "apply")
            )
        {
            if let Some(call) = parent.parent().filter(|call| {
                call.kind() == "call_expression" && field(*call, "function") == Some(parent)
            }) {
                self.calls.push(call);
                self.edge("indirect_source_caller", call, &path);
                self.runtime_edge("indirect_source_caller", value, call);
                self.boundaries.insert(
                    "Indirect invocation retains native-method replacement uncertainty".into(),
                );
                return;
            }
        }
        if parent.kind() == "new_expression"
            && field(parent, "constructor") == Some(value)
            && !path.is_empty()
        {
            self.edge("class_instance_allocation", parent, &path);
            self.carry_expr(parent, path);
            return;
        }
        if !path.is_empty() {
            if field(parent, "object") == Some(value) {
                self.namespace_read(parent, &path[0]);
                if property(parent, self.index.source).as_deref() == Some(path[0].as_str()) {
                    self.use_value(parent, path[1..].to_vec());
                } else if parent.kind() == "subscript_expression" {
                    // for (key in source) destination[key] = source[key]
                    // preserves the tracked property even when its spelling is dynamic.
                    let mut outer = parent.parent();
                    let key = field(parent, "index").and_then(|n| self.index.resolve(n));
                    let mut copied = false;
                    while let Some(node) = outer {
                        if function(node) {
                            break;
                        }
                        if node.kind() == "for_in_statement"
                            && field(node, "operator")
                                .is_some_and(|n| text(n, self.index.source) == "in")
                            && field(node, "right").and_then(|n| self.index.resolve(n))
                                == self.index.resolve(value)
                            && key.is_some()
                            && field(node, "left").and_then(|n| binding(self.index, n)) == key
                        {
                            if let Some(assignment) = parent.parent().filter(|n| {
                                n.kind() == "assignment_expression"
                                    && field(*n, "right") == Some(parent)
                            }) {
                                if let Some(left) = field(assignment, "left").filter(|n| {
                                    n.kind() == "subscript_expression"
                                        && field(*n, "index").and_then(|n| self.index.resolve(n))
                                            == key
                                }) {
                                    if let Some(destination) =
                                        field(left, "object").and_then(|n| self.index.resolve(n))
                                    {
                                        self.edge("enumerated_option_copy", assignment, &path);
                                        if path.len() == 1 {
                                            self.runtime_edge(
                                                "enumerated_option_copy",
                                                parent,
                                                assignment,
                                            );
                                        }
                                        self.enqueue(Carrier::Binding(destination, path.clone()));
                                        copied = true;
                                        self.boundaries.insert("Enumerated option assignment may be conditional or overwritten".into());
                                    }
                                }
                            }
                            break;
                        }
                        outer = node.parent();
                    }
                    if !copied {
                        // Object.keys(namespace).forEach(key => {
                        //   destination[key] = namespace[key];
                        // }) retains the tracked spelling across the callback.
                        let parameter = key.and_then(|id| self.index.bindings[id].param);
                        if let Some((callback, 0)) = parameter {
                            if let Some(arguments) = callback.parent().filter(|p| {
                                p.kind() == "arguments" && p.named_child(0) == Some(callback)
                            }) {
                                if let Some(iteration) = arguments
                                    .parent()
                                    .and_then(|p| field(p, "function"))
                                    .filter(|p| {
                                        property(*p, self.index.source).as_deref()
                                            == Some("forEach")
                                    })
                                {
                                    if let Some(enumeration) = field(iteration, "object")
                                        .filter(|n| n.kind() == "call_expression")
                                    {
                                        let native_keys = field(enumeration, "function")
                                            .is_some_and(|callee| {
                                                property(callee, self.index.source).as_deref()
                                                    == Some("keys")
                                                    && field(callee, "object").is_some_and(|o| {
                                                        text(o, self.index.source) == "Object"
                                                            && self.index.resolve(o).is_none()
                                                    })
                                            });
                                        let same_owner = field(enumeration, "arguments")
                                            .and_then(|a| a.named_child(0))
                                            .and_then(|o| self.index.resolve(o))
                                            == self.index.resolve(value)
                                            && self.index.resolve(value).is_some();
                                        if native_keys && same_owner {
                                            if let Some(left) = parent
                                                .parent()
                                                .filter(|a| {
                                                    a.kind() == "assignment_expression"
                                                        && field(*a, "right") == Some(parent)
                                                })
                                                .and_then(|a| field(a, "left"))
                                                .filter(|left| {
                                                    left.kind() == "subscript_expression"
                                                        && field(*left, "index")
                                                            .and_then(|n| self.index.resolve(n))
                                                            == key
                                                })
                                            {
                                                if let Some(destination) = field(left, "object")
                                                    .and_then(|n| self.index.resolve(n))
                                                {
                                                    self.enqueue(Carrier::Binding(
                                                        destination,
                                                        path.clone(),
                                                    ));
                                                    self.edge(
                                                        "enumerated_callback_copy",
                                                        left,
                                                        &path,
                                                    );
                                                    self.boundaries.insert("Enumerated callback copy retains native-method identity, conditional assignment and override uncertainty".into());
                                                    copied = true;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if !copied {
                        self.boundaries
                            .insert("Computed property read cannot be closed".into());
                        let key = property(parent, self.index.source);
                        if key.is_none()
                            || path[0] == "[]"
                                && key.as_ref().is_some_and(|key| key.parse::<usize>().is_ok())
                        {
                            self.edge("computed_callback_selection", parent, &path);
                            self.use_value(parent, path[1..].to_vec());
                        }
                    }
                }
                return;
            }
            if path[0] == "[]"
                && parent.kind() == "for_in_statement"
                && field(parent, "right") == Some(value)
            {
                if let Some(left) = field(parent, "left") {
                    self.edge("array_callback_dispatch", parent, &path);
                    self.assign_to(left, path[1..].to_vec());
                    return;
                }
            }
        }
        // An export getter's expression is a source value, not a call to the getter.
        let mut registered_export = false;
        for export in &self.graph.exports {
            if export.value == value {
                registered_export = true;
                let mut next = export.name.iter().cloned().collect::<Vec<_>>();
                next.extend(path.clone());
                self.edge(
                    if export.getter {
                        "module_export_getter"
                    } else {
                        "module_export"
                    },
                    export.site,
                    &next,
                );
                self.enqueue(Carrier::Export(export.module, next));
            }
        }
        while value.parent().is_some_and(|n| {
            n.kind() == "parenthesized_expression"
                || n.kind() == "sequence_expression"
                    && n.named_child(n.named_child_count().saturating_sub(1)) == Some(value)
        }) {
            value = value.parent().unwrap();
        }
        let Some(parent) = value.parent() else {
            return;
        };
        if parent.kind() == "variable_declarator" && field(parent, "value") == Some(value) {
            if let Some(name) = field(parent, "name") {
                self.edge("binding_alias", parent, &path);
                self.assign_to(name, path);
            }
            return;
        }
        if parent.kind() == "assignment_expression" && field(parent, "right") == Some(value) {
            if let Some(left) = field(parent, "left") {
                self.edge("callback_or_owner_store", parent, &path);
                if path.is_empty() && left.kind() == "identifier" {
                    self.runtime_edge("callback_store", value, parent);
                }
                self.assign_to(left, path);
            }
            return;
        }
        if parent.kind() == "array" {
            if registered_export {
                self.edge("registered_export_tuple", parent, &path);
                self.boundaries.insert("Registered export tuple retains helper effects and later replacement uncertainty".into());
                return;
            }
            if path.is_empty() {
                self.runtime_edge("callback_array", value, parent);
            }
            let mut next = vec!["[]".into()];
            next.extend(path);
            self.edge("callback_array", parent, &next);
            self.carry_expr(parent, next);
            return;
        }
        if parent.kind() == "spread_element" {
            if let Some(object) = parent.parent().filter(|n| n.kind() == "object") {
                self.edge("object_spread", parent, &path);
                self.carry_expr(object, path);
                self.boundaries.insert(
                    "Object spread order and later overrides leave caller coverage open".into(),
                );
                return;
            }
        }
        if parent.kind() == "arguments" {
            let call = parent.parent().unwrap();
            let Some(position) =
                (0..parent.named_child_count()).position(|i| parent.named_child(i) == Some(value))
            else {
                return;
            };
            let callees = self.graph.callee_values(self.index, call);
            if path.is_empty() && position == 0 {
                if let Some(method) = field(call, "function")
                    .and_then(|f| property(expression(f), self.index.source))
                    .filter(|m| matches!(m.as_str(), "map" | "forEach" | "filter" | "flatMap"))
                {
                    self.callback_calls.push(call);
                    self.edge("array_iteration_callback", call, &[]);
                    self.runtime_edge("array_iteration_callback", value, call);
                    self.boundaries.insert(format!("{method} callback route retains native-method and receiver-override uncertainty"));
                    return;
                }
            }
            let mut modeled = false;
            if position == 0 && !path.is_empty() {
                if let Some(callee) = field(call, "function") {
                    let owner = field(callee, "object");
                    let global_object = owner.is_some_and(|o| {
                        text(o, self.index.source) == "Object" && self.index.resolve(o).is_none()
                    });
                    let own_query = property(callee, self.index.source).as_deref() == Some("call")
                        && owner.is_some_and(|o| {
                            text(o, self.index.source) == "Object.prototype.hasOwnProperty"
                                && field(o, "object")
                                    .and_then(|p| field(p, "object"))
                                    .is_some_and(|base| self.index.resolve(base).is_none())
                        });
                    if own_query
                        || global_object
                            && matches!(
                                property(callee, self.index.source).as_deref(),
                                Some("defineProperty" | "defineProperties")
                            )
                    {
                        modeled = true;
                        self.edge("native_namespace_descriptor_candidate", call, &path);
                        self.boundaries.insert("Namespace descriptor built-in candidate retains method replacement and property-write uncertainty".into());
                        if !own_query && result_used(call) {
                            self.carry_expr(call, path.clone());
                        }
                    }
                }
            }
            if position == 0 && !path.is_empty() {
                if let Some(callee) = field(call, "function") {
                    let native_object = field(callee, "object").is_some_and(|o| {
                        text(o, self.index.source) == "Object" && self.index.resolve(o).is_none()
                    });
                    if native_object
                        && matches!(
                            property(callee, self.index.source).as_deref(),
                            Some("keys" | "freeze" | "seal" | "preventExtensions")
                        )
                    {
                        modeled = true;
                        self.edge("native_namespace_candidate", call, &path);
                        self.boundaries.insert("Namespace built-in candidate retains native-method replacement uncertainty".into());
                        if property(callee, self.index.source).as_deref() != Some("keys")
                            && result_used(call)
                        {
                            self.carry_expr(call, path.clone());
                        }
                    }
                }
            }
            for callee in callees {
                match callee {
                    Resolved::Assign if !path.is_empty() && position > 0 => {
                        modeled = true;
                        self.edge("ordered_option_merge", call, &path);
                        self.carry_expr(call, path.clone());
                        if let Some(target) = parent.named_child(0).filter(|n| n.kind() != "object")
                        {
                            self.assign_to(target, path.clone());
                        }
                        if position + 1 < parent.named_child_count() {
                            self.boundaries.insert("Later option sources may replace this property; precedence is retained as an open boundary".into());
                        }
                    }
                    Resolved::Node(f) if function(f) => {
                        if let Some(parameter) =
                            self.graph.parameters.get(&(f.id(), position)).copied()
                        {
                            modeled = true;
                            self.edge(
                                if path.is_empty() {
                                    "callback_parameter"
                                } else {
                                    "options_parameter"
                                },
                                call,
                                &path,
                            );
                            self.enqueue(Carrier::Binding(parameter, path.clone()));
                        }
                    }
                    Resolved::Node(class)
                        if matches!(class.kind(), "class" | "class_declaration") =>
                    {
                        if let Some(body) = field(class, "body") {
                            for i in 0..body.named_child_count() {
                                let method = body.named_child(i).unwrap();
                                if field(method, "name")
                                    .is_some_and(|n| text(n, self.index.source) == "constructor")
                                {
                                    if let Some(parameter) =
                                        self.graph.parameters.get(&(method.id(), position)).copied()
                                    {
                                        modeled = true;
                                        self.edge("constructor_options_parameter", call, &path);
                                        self.enqueue(Carrier::Binding(parameter, path.clone()));
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            if !modeled {
                if path.is_empty() {
                    self.setup_sites.push(call);
                    self.edge("callback_registration", call, &[]);
                }
                self.boundaries.insert(
                    "A callback/object is passed to a callee without a structural summary".into(),
                );
                if self.unmodeled_uses.len() < 8 {
                    self.unmodeled_uses.push(json!({"kind":"unmodeled_argument_transfer","expression":text(call,self.index.source).chars().take(180).collect::<String>(),"location":self.map.point(call.start_byte()),"property_path":path}));
                }
            }
            return;
        }
        if matches!(parent.kind(), "call_expression" | "new_expression")
            && (field(parent, "function") == Some(value)
                || field(parent, "constructor") == Some(value))
            && path.is_empty()
        {
            self.calls.push(parent);
            self.edge("source_caller", parent, &path);
            self.runtime_edge("source_caller", value, parent);
            return;
        }
        if parent.kind() == "pair" && field(parent, "value") == Some(value) {
            if let Some(key) = field(parent, "key").and_then(|n| literal_key(n, self.index.source))
            {
                let mut next = vec![key];
                next.extend(path);
                if let Some(object) = parent.parent() {
                    self.edge("object_property", parent, &next);
                    self.carry_expr(object, next);
                }
                return;
            }
        }
        if parent.kind() == "arrow_function" || parent.kind() == "return_statement" {
            // Getter exports were handled above. General return aliases remain open.
            if !self.graph.exports.iter().any(|e| e.value == value) {
                self.returned_value(
                    if parent.kind() == "arrow_function" {
                        parent
                    } else {
                        enclosing(parent)
                    },
                    path,
                );
            }
            return;
        }
        if parent.kind() == "expression_statement"
            || parent.kind() == "unary_expression"
                && field(parent, "operator")
                    .is_some_and(|n| matches!(text(n, self.index.source), "typeof" | "!"))
        {
            return;
        }
        self.boundaries
            .insert("Function or owner use has no supported carrier summary".into());
        if self.unmodeled_uses.len() < 8 {
            self.unmodeled_uses.push(json!({"kind":"unsupported_carrier_use","expression":text(parent,self.index.source).chars().take(180).collect::<String>(),"location":self.map.point(parent.start_byte()),"property_path":path}));
        }
    }
}
