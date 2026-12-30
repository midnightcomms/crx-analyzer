//! Bounded backward input dependencies with call-context substitution.
//! Source dependencies and guard observations never confer authorization.
use super::*;
use std::collections::VecDeque;
use std::rc::Rc;
mod projections;
mod selections;
use projections::{Leaf, Projection};

#[derive(Clone)]
struct Work<'t> {
    node: Node<'t>,
    path: Path,
    env: usize,
    depth: usize,
    apis: BTreeSet<usize>,
    read: Node<'t>,
    lineage: Option<Rc<TraceFrame>>,
}
struct TraceFrame {
    vertex: usize,
    path: Path,
    env: usize,
    parent: Option<Rc<TraceFrame>>,
}
struct Context<'t> {
    parent: Option<usize>,
    args: HashMap<usize, (Node<'t>, usize)>,
    call: Option<Node<'t>>,
    prefixes: HashMap<usize, Path>,
    owner: Option<Node<'t>>,
    receiver: Option<(Node<'t>, usize)>,
}
type ContextKey = (usize, usize, Vec<(usize, usize, usize, Path)>, usize);
struct Control<'a, 't, 's> {
    graph: &'a Routes<'t>,
    index: &'a Index<'t, 's>,
    map: &'a SourceMap,
    pending: VecDeque<Work<'t>>,
    contexts: Vec<Context<'t>>,
    context_keys: HashMap<ContextKey, usize>,
    contexts_reused: usize,
    environments_dropped: usize,
    arguments_collapsed: usize,
    projections: HashMap<(usize, Path), Projection<'t>>,
    projecting: HashSet<(usize, Path)>,
    projection_steps: usize,
    producer_summaries: Vec<Value>,
    computed_selections: Vec<Value>,
    callback_routes: Vec<Value>,
    producer_values: Vec<Value>,
    source_evidence_truncated: bool,
    source_kinds: BTreeSet<String>,
    literal_groups: HashMap<(String, Path), usize>,
    seen: HashMap<(usize, Path, usize), BTreeSet<usize>>,
    substitutions: HashMap<(usize, Path, usize), BTreeSet<usize>>,
    steps: usize,
    active_apis: BTreeSet<usize>,
    active_read: Option<Node<'t>>,
    active_lineage: Option<Rc<TraceFrame>>,
    api_keys: HashMap<(usize, usize), usize>,
    api_inputs: Vec<Value>,
    api_evidence_truncated: bool,
    evidence: Vec<Value>,
    origins: Vec<Value>,
    property_overrides: Vec<Value>,
    owner_keys: std::cell::RefCell<HashMap<usize, Option<(usize, Path)>>>,
    boundaries: BTreeSet<String>,
    queries: usize,
    query_log: Vec<Value>,
    deadline: std::time::Instant,
    limited: bool,
    whole_value: bool,
}
impl<'t> Routes<'t> {
    pub(super) fn property_write_recipes(
        &self,
        index: &Index<'t, '_>,
        control: &Value,
        map: &SourceMap,
    ) -> Vec<Value> {
        let mut keys = vec![];
        for source in control["sources"].as_array().into_iter().flatten() {
            if let Some(key) = source["property_path"]
                .as_array()
                .and_then(|p| p.last())
                .and_then(Value::as_str)
            {
                if key != "[computed]" && !keys.iter().any(|k| k == key) {
                    keys.push(key.to_string());
                }
            }
        }
        let mut recipes = vec![];
        for key in keys {
            for (owner, value) in self.property_writes_by_key.get(&key).into_iter().flatten() {
                if recipes.len() >= 2 {
                    return recipes;
                }
                if owner.kind() != "identifier"
                    || !index.strict(*value)
                    || index
                        .resolve(*owner)
                        .is_none_or(|id| index.bindings[id].scope.kind() == "program")
                {
                    continue;
                }
                let rhs = expression(*value);
                let rhs_owner = field(rhs, "object").filter(|n| {
                    n.kind() == "identifier"
                        && index
                            .resolve(*n)
                            .is_some_and(|id| index.bindings[id].scope.kind() != "program")
                });
                if text(rhs, index.source).len() > 200 {
                    continue;
                }
                let assignment = value.parent().unwrap_or(*value);
                let mut statement = assignment;
                while let Some(parent) = statement.parent() {
                    if function(parent) || parent.kind() == "statement_block" {
                        break;
                    }
                    statement = parent;
                    if statement.kind() == "expression_statement" {
                        break;
                    }
                }
                let end = if statement.end_byte().saturating_sub(assignment.start_byte()) <= 400 {
                    statement.end_byte()
                } else {
                    assignment.end_byte()
                };
                recipes.push(json!({"model_version":"property-write-monitor-v1","owner_expression":text(*owner,index.source),"property":key,"value_expression":text(rhs,index.source),"value_owner_expression":rhs_owner.map(|n|text(n,index.source)),"assignment_site":{"start":map.point(assignment.start_byte()),"end":map.point(assignment.end_byte())},"source_site":{"start":map.point(assignment.start_byte()),"end":map.point(end)},"observation_timing":"within_containing_statement","scope":"Candidate assignment statement selected by a traced property name. An optimized breakpoint may be after the assignment. Runtime equality links the observed owner; assignment execution and authorization remain open."}));
            }
        }
        recipes
    }
    pub(super) fn caller_predicates(
        &self,
        index: &Index<'t, '_>,
        calls: &[Node<'t>],
        map: &SourceMap,
    ) -> Vec<Value> {
        let mut recipes = vec![];
        for call in calls.iter().take(12) {
            if !index.strict(*call) {
                continue;
            }
            let mut parent = call.parent();
            while let Some(n) = parent {
                if function(n) {
                    break;
                }
                if n.kind() == "if_statement"
                    && field(n, "consequence").is_some_and(|body| {
                        body.start_byte() <= call.start_byte() && body.end_byte() >= call.end_byte()
                    })
                {
                    if let Some(condition) = field(n, "condition") {
                        if text(condition, index.source).len() > 200 {
                            parent = n.parent();
                            continue;
                        }
                        let value = expression(condition);
                        let (identifier, required) = if value.kind() == "identifier" {
                            (Some(value), true)
                        } else if value.kind() == "unary_expression"
                            && field(value, "operator")
                                .is_some_and(|o| text(o, index.source) == "!")
                        {
                            (
                                field(value, "argument").filter(|n| n.kind() == "identifier"),
                                false,
                            )
                        } else {
                            (None, true)
                        };
                        if let Some(identifier) = identifier {
                            if let Some(binding) = index
                                .resolve(identifier)
                                .filter(|id| index.bindings[*id].scope.kind() != "program")
                            {
                                let recipe = json!({"model_version":"caller-predicate-v1","expression":text(identifier,index.source),"required_truthy":required,"condition":text(condition,index.source),"initialization":index.bindings[binding].value.map(|v|text(v,index.source).chars().take(180).collect::<String>()),"source_site":{"start":map.point(n.start_byte()),"end":map.point(condition.end_byte())},"call_site":{"start":map.point(call.start_byte()),"end":map.point(call.end_byte())}});
                                if !recipes.contains(&recipe) && recipes.len() < 2 {
                                    recipes.push(recipe);
                                }
                            }
                        }
                    }
                }
                parent = n.parent();
            }
        }
        recipes
    }
    fn exported_function_names(&self, index: &Index<'t, '_>, f: Node<'t>) -> Vec<String> {
        if let Some(names) = self.exported_functions.borrow().get(&f.id()) {
            return names.clone();
        }
        // Restrict auxiliary lookup to the defining module, so unrelated early
        // factories in a large bundle cannot exhaust this function's budget.
        let owner = self
            .modules
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                m.factory.start_byte() <= f.start_byte() && m.factory.end_byte() >= f.end_byte()
            })
            .min_by_key(|(_, m)| m.factory.end_byte() - m.factory.start_byte())
            .map(|(i, _)| i);
        let previous = self.evaluations.replace(0);
        let mut names = vec![];
        for export in self
            .exports
            .iter()
            .filter(|e| Some(e.module) == owner)
            .take(512)
        {
            if self.evaluations.get() >= 10_000 {
                break;
            }
            if self
                .values(index, export.value, 0, &mut HashSet::new())
                .contains(&Resolved::Node(f))
            {
                let label = export
                    .name
                    .clone()
                    .unwrap_or_else(|| "module.exports".into());
                if names.len() < 4 && !names.contains(&label) {
                    names.push(label);
                }
            }
        }
        self.evaluations.set(previous);
        self.exported_functions
            .borrow_mut()
            .insert(f.id(), names.clone());
        names
    }
    pub(super) fn input_control(
        &self,
        index: &Index<'t, '_>,
        target: Node<'t>,
        calls: &[Node<'t>],
        map: &SourceMap,
    ) -> Value {
        self.input_control_mode(index, target, calls, map, None)
    }
    pub(in crate::caller_trust) fn value_control(
        &self,
        index: &Index<'t, '_>,
        input: Node<'t>,
        map: &SourceMap,
    ) -> Value {
        self.input_control_mode(index, enclosing(input), &[], map, Some(input))
    }
    fn input_control_mode(
        &self,
        index: &Index<'t, '_>,
        target: Node<'t>,
        calls: &[Node<'t>],
        map: &SourceMap,
        input: Option<Node<'t>>,
    ) -> Value {
        let mut c = Control {
            graph: self,
            index,
            map,
            pending: VecDeque::new(),
            contexts: vec![Context {
                parent: None,
                args: HashMap::new(),
                call: None,
                prefixes: HashMap::new(),
                owner: None,
                receiver: None,
            }],
            context_keys: HashMap::new(),
            contexts_reused: 0,
            environments_dropped: 0,
            arguments_collapsed: 0,
            projections: HashMap::new(),
            projecting: HashSet::new(),
            projection_steps: 0,
            producer_summaries: vec![],
            computed_selections: vec![],
            callback_routes: vec![],
            producer_values: vec![],
            source_evidence_truncated: false,
            source_kinds: BTreeSet::new(),
            literal_groups: HashMap::new(),
            seen: HashMap::new(),
            substitutions: HashMap::new(),
            steps: 0,
            active_apis: BTreeSet::new(),
            active_read: None,
            active_lineage: None,
            api_keys: HashMap::new(),
            api_inputs: vec![],
            api_evidence_truncated: false,
            evidence: vec![],
            origins: vec![],
            property_overrides: vec![],
            owner_keys: std::cell::RefCell::new(HashMap::new()),
            boundaries: BTreeSet::new(),
            queries: 0,
            query_log: vec![],
            deadline: std::time::Instant::now()
                + std::time::Duration::from_millis(if input.is_some() { 15 } else { 180 }),
            limited: false,
            whole_value: input.is_some(),
        };
        if input.is_none() {
            if let Some(api) = c.register_api(target, 0, calls) {
                c.active_apis.insert(api);
            }
        }
        let previous = self.evaluations.replace(0);
        if let Some(input) = input {
            c.push(input, vec![], 0, 0);
        }
        for call in calls {
            if let Some((input, path)) = invocations::supplied(index, *call, 0) {
                c.push(input, path, 0, 0);
            }
        }
        if input.is_none()
            && calls.is_empty()
            && self
                .callback_inputs
                .borrow()
                .get(&target.id())
                .is_some_and(|calls| !calls.is_empty())
        {
            if let Some(id) = self.parameters.get(&(target.id(), 0)) {
                c.push(index.bindings[*id].name, vec![], 0, 0);
            }
        }
        c.run();
        for (function, _) in c.api_keys.keys() {
            if !self.reference_audits.borrow().contains_key(function) {
                if std::time::Instant::now() < c.deadline && self.evaluations.get() < 30_000 {
                    if let Some(node) = self.nodes.get(function) {
                        self.query_until(index, *node, map, c.deadline);
                    }
                }
                if !self.reference_audits.borrow().contains_key(function) {
                    self.reference_audits.borrow_mut().insert(*function,json!({"model_version":"export-reference-audit-v1","namespace_reads":[],"namespace_read_count":0,"call_sites":[],"caller_count":0,"unmodeled_uses":[],"truncated":true,"evidence_truncated":false,"scope":"The export audit could not finish within the shared input-trace work budget. Other callers remain unknown."}));
                }
            }
        }
        let value_resolutions = self.evaluations.replace(previous);
        if value_resolutions > 30_000 {
            c.limited = true;
            c.boundaries.insert("Input value-resolution limit".into());
        }
        for (id, api) in c.api_inputs.iter_mut().enumerate() {
            api["controller_indices"] = json!(c
                .origins
                .iter()
                .enumerate()
                .filter(|(_, source)| source["api_ids"]
                    .as_array()
                    .is_some_and(|ids| ids.contains(&json!(id))))
                .map(|(i, _)| i)
                .collect::<Vec<_>>());
            if let Some((function, _)) = c
                .api_keys
                .iter()
                .find_map(|(key, value)| (*value == id).then_some(*key))
            {
                if let Some(audit) = self.reference_audits.borrow().get(&function) {
                    api["reference_audit"] = audit.clone();
                }
            }
        }
        json!({"model_version":"caller-input-control-v1","status":if c.origins.is_empty(){"unresolved"}else{"dependencies_identified"},"sources":c.origins,"evidence":c.evidence,"open_boundaries":c.boundaries,"truncated":c.limited,
            "api_inputs":c.api_inputs,"property_overrides":c.property_overrides,"producer_summaries":c.producer_summaries,"producer_values":c.producer_values,"projection_steps":c.projection_steps,"computed_selections":c.computed_selections,"callback_routes":c.callback_routes,"source_evidence_truncated":c.source_evidence_truncated,"source_kinds":c.source_kinds,"api_evidence_truncated":c.api_evidence_truncated,"propagation_steps":c.steps,"argument_index":0,"callers_inspected":calls.len(),"states_visited":c.seen.len(),"parameter_substitution_states":c.substitutions.len(),"contexts_created":c.contexts.len()-1,"contexts_reused":c.contexts_reused,"environments_dropped":c.environments_dropped,"arguments_collapsed":c.arguments_collapsed,"upstream_queries":c.query_log,"value_resolutions":value_resolutions,"scope":"Traces the first argument through calls, assignments, properties and callbacks. Unknown values and recursive object paths are listed below."})
    }
    pub(super) fn caller_guards(
        &self,
        index: &Index<'t, '_>,
        calls: &[Node<'t>],
        map: &SourceMap,
    ) -> Vec<Value> {
        fn leaves<'t>(index: &Index<'t, '_>, n: Node<'t>, out: &mut Vec<Node<'t>>) -> bool {
            let n = expression(n);
            if n.kind() == "binary_expression"
                && field(n, "operator").is_some_and(|o| text(o, index.source) == "&&")
            {
                return field(n, "left").is_some_and(|v| leaves(index, v, out))
                    && field(n, "right").is_some_and(|v| leaves(index, v, out));
            }
            if n.kind() == "identifier" {
                return index
                    .resolve(n)
                    .is_some_and(|id| index.bindings[id].scope.kind() != "program");
            }
            if n.kind() == "unary_expression"
                && field(n, "operator").is_some_and(|o| text(o, index.source) == "!")
            {
                if let Some(identifier) = field(n, "argument").filter(|v| v.kind() == "identifier")
                {
                    return index
                        .resolve(identifier)
                        .is_some_and(|id| index.bindings[id].scope.kind() != "program");
                }
                if let Some(member) =
                    field(n, "argument").filter(|v| v.kind() == "member_expression")
                {
                    if let Some(owner) =
                        field(member, "object").filter(|n| n.kind() == "identifier")
                    {
                        if index
                            .resolve(owner)
                            .is_some_and(|id| index.bindings[id].scope.kind() != "program")
                            && property(member, index.source).is_some()
                        {
                            out.push(member);
                            return true;
                        }
                    }
                }
            }
            false
        }
        let mut recipes = vec![];
        for call in calls.iter().take(12) {
            if !index.strict(*call) {
                continue;
            }
            let mut parent = call.parent();
            while let Some(n) = parent {
                if function(n) {
                    break;
                }
                if n.kind() == "if_statement"
                    && field(n, "consequence").is_some_and(|b| {
                        b.start_byte() <= call.start_byte() && b.end_byte() >= call.end_byte()
                    })
                {
                    if let Some(condition) = field(n, "condition") {
                        if text(condition, index.source).len() > 200 {
                            parent = n.parent();
                            continue;
                        }
                        let mut members = vec![];
                        // More than one property read could run a getter before the
                        // measured clause. A single own data-property check is supported.
                        if leaves(index, condition, &mut members) && members.len() == 1 {
                            let member = members[0];
                            let owner = field(member, "object").unwrap();
                            let recipe = json!({"model_version":"caller-guard-v1","owner_expression":text(owner,index.source),"property":property(member,index.source),"required":"falsy","pure_conjunction":true,
                                "source_site":{"start":map.point(n.start_byte()),"end":map.point(condition.end_byte())},"call_site":{"start":map.point(call.start_byte()),"end":map.point(call.end_byte())},"condition":text(condition,index.source).chars().take(200).collect::<String>()});
                            if !recipes.contains(&recipe) && recipes.len() < 2 {
                                recipes.push(recipe);
                            }
                        }
                    }
                }
                parent = n.parent();
            }
        }
        recipes
    }
}
impl<'t> Control<'_, 't, '_> {
    fn producer_value(&mut self, call: Node<'t>, path: &[String]) {
        // Inspect an already-assigned local, never evaluate the producer call.
        // Only a direct initializer with a following position in the same
        // statement block has an unambiguous passive measurement point.
        let Some(declarator) = call
            .parent()
            .filter(|p| p.kind() == "variable_declarator" && field(*p, "value") == Some(call))
        else {
            return;
        };
        let Some(name) = field(declarator, "name").filter(|n| n.kind() == "identifier") else {
            return;
        };
        let Some(id) = binding(self.index, name) else {
            return;
        };
        if self.index.bindings[id].scope.kind() == "program" {
            return;
        }
        let declaration = declarator.parent().unwrap_or(declarator);
        if !declaration
            .parent()
            .is_some_and(|p| p.kind() == "statement_block")
        {
            return;
        }
        let Some(mut next) = declaration.next_named_sibling() else {
            return;
        };
        while next.kind() == "function_declaration"
            || (matches!(next.kind(), "lexical_declaration" | "variable_declaration")
                && (0..next.named_child_count()).all(|i| {
                    next.named_child(i).is_some_and(|n| {
                        n.kind() == "variable_declarator" && field(n, "value").is_none()
                    })
                }))
        {
            let Some(after) = next.next_named_sibling() else {
                return;
            };
            next = after;
        }
        if text(call, self.index.source).len() > 240 || !self.index.strict(call) {
            return;
        }
        let f = enclosing(call);
        let Some(body) = field(f, "body") else {
            return;
        };
        let record = json!({"model_version":"producer-value-monitor-v1","result_expression":text(name,self.index.source),"producer_expression":text(call,self.index.source),"producer_site":{"start":self.map.point(call.start_byte()),"end":self.map.point(call.end_byte())},"source_site":{"start":self.map.point(next.start_byte()),"end":self.map.point(next.end_byte())},"function_header":{"start":self.map.point(f.start_byte()),"end":self.map.point(body.start_byte())},"property_path":path,"scope":"Local value after its initializer completed. Later writes and unobserved activations remain separate."});
        if !self.producer_values.contains(&record) && self.producer_values.len() < 8 {
            self.producer_values.push(record);
        }
    }
    fn scope_env(&self, node: Node<'t>, mut env: usize) -> usize {
        loop {
            let context = &self.contexts[env];
            if context.args.keys().any(|id| {
                let scope = self.index.bindings[*id].scope;
                scope.start_byte() <= node.start_byte() && scope.end_byte() >= node.end_byte()
            }) || context.receiver.is_some()
                && context.owner.is_some_and(|f| {
                    f.start_byte() <= node.start_byte() && f.end_byte() >= node.end_byte()
                })
            {
                return env;
            }
            let Some(parent) = context.parent else {
                return 0;
            };
            env = parent;
        }
    }
    fn actual(&mut self, mut node: Node<'t>, mut env: usize) -> (Node<'t>, usize) {
        let mut seen = HashSet::new();
        for _ in 0..24 {
            node = expression(node);
            if node.kind() != "identifier" || !seen.insert((node.id(), env)) {
                break;
            }
            let Some(id) = self.index.resolve(node) else {
                break;
            };
            if self.index.writes.contains(&id) {
                break;
            }
            let binding = &self.index.bindings[id];
            let mut current = Some(env);
            let mut supplied = None;
            while let Some(context) = current {
                if let Some(argument) = self.contexts[context].args.get(&id) {
                    if self.contexts[context]
                        .prefixes
                        .get(&id)
                        .is_some_and(|p| !p.is_empty())
                    {
                        return (node, env);
                    }
                    supplied = Some(*argument);
                    break;
                }
                current = self.contexts[context].parent;
            }
            if let Some((argument, parent)) = supplied {
                node = argument;
                env = parent;
                self.arguments_collapsed += 1;
                continue;
            }
            if binding.immutable && binding.projection.is_none() {
                if let Some(value) = binding
                    .value
                    .filter(|n| expression(*n).kind() == "identifier")
                {
                    node = value;
                    self.arguments_collapsed += 1;
                    continue;
                }
            }
            break;
        }
        (node, self.scope_env(node, env))
    }
    fn call_context_in(
        &mut self,
        f: Node<'t>,
        call: Node<'t>,
        _args: Node<'t>,
        parent: usize,
        closure: usize,
    ) -> Option<usize> {
        let mut parameters = HashMap::new();
        let mut prefixes = HashMap::new();
        let mut signature = vec![];
        let invoke = invocations::invocation(self.index, call)?;
        if invoke.indirect {
            self.boundaries.insert("Indirect invocation follows native call/apply candidates; method replacement and argument-array effects remain open".into());
        }
        for p in 0..8 {
            if let Some(id) = self.graph.parameters.get(&(f.id(), p)) {
                let Some((argument, prefix)) = invocations::supplied(self.index, call, p) else {
                    continue;
                };
                let (actual, env) = self.actual(argument, parent);
                parameters.insert(*id, (actual, env));
                prefixes.insert(*id, prefix.clone());
                signature.push((*id, actual.id(), env, prefix));
            }
        }
        let receiver = if f.kind() == "arrow_function" {
            None
        } else {
            invoke.receiver.map(|n| self.actual(n, parent))
        };
        if let Some((node, env)) = receiver {
            signature.push((usize::MAX, node.id(), env, vec![]));
        }
        let lexical_parent = self.scope_env(f.parent().unwrap_or(f), closure);
        let key = (call.id(), f.id(), signature, lexical_parent);
        if let Some(env) = self.context_keys.get(&key).copied() {
            self.contexts_reused += 1;
            return Some(env);
        }
        if self.contexts.len() >= 64 {
            self.limited = true;
            self.boundaries.insert("Producer call-context limit".into());
            return None;
        }
        let env = self.contexts.len();
        self.contexts.push(Context {
            parent: Some(lexical_parent),
            args: parameters,
            call: Some(call),
            prefixes,
            owner: Some(f),
            receiver,
        });
        self.context_keys.insert(key, env);
        Some(env)
    }
    fn owner_key(&self, node: Node<'t>, depth: usize) -> Option<(usize, Path)> {
        if depth == 0 {
            if let Some(cached) = self.owner_keys.borrow().get(&node.id()) {
                return cached.clone();
            }
            let value = self.owner_key_uncached(node, depth);
            self.owner_keys
                .borrow_mut()
                .insert(node.id(), value.clone());
            return value;
        }
        self.owner_key_uncached(node, depth)
    }
    fn owner_key_uncached(&self, node: Node<'t>, depth: usize) -> Option<(usize, Path)> {
        if depth > 12 {
            return None;
        }
        let node = expression(node);
        if matches!(node.kind(), "member_expression" | "subscript_expression") {
            let (root, mut path) = self.owner_key(field(node, "object")?, depth + 1)?;
            path.push(property(node, self.index.source)?);
            return Some(self.project_owner(root, path));
        }
        if node.kind() == "identifier" {
            let id = self.index.resolve(node)?;
            let binding = &self.index.bindings[id];
            if binding.immutable && !self.index.writes.contains(&id) {
                if let Some(value) = binding.value {
                    if matches!(
                        expression(value).kind(),
                        "identifier" | "member_expression" | "subscript_expression" | "object"
                    ) {
                        let (root, mut path) = self.owner_key(value, depth + 1)?;
                        path.extend(binding.projection.iter().cloned());
                        return Some(self.project_owner(root, path));
                    }
                }
            }
            return Some((binding.name.id(), vec![]));
        }
        (node.kind() == "object").then_some((node.id(), vec![]))
    }
    fn project_owner(&self, mut root: usize, mut path: Path) -> (usize, Path) {
        for _ in 0..8 {
            let Some(node) = self.graph.nodes.get(&root).filter(|n| n.kind() == "object") else {
                break;
            };
            let Some(key) = path.first() else {
                break;
            };
            let mut selected = None;
            for i in (0..node.named_child_count()).rev() {
                let pair = node.named_child(i).unwrap();
                if pair.kind() == "spread_element" {
                    break;
                }
                if field(pair, "key")
                    .and_then(|k| literal_key(k, self.index.source))
                    .as_ref()
                    == Some(key)
                {
                    selected = field(pair, "value").filter(|n| n.kind() == "object");
                    break;
                }
            }
            let Some(value) = selected else {
                break;
            };
            root = value.id();
            path.remove(0);
        }
        (root, path)
    }
    fn property_writes(&mut self, node: Node<'t>, w: &Work<'t>) {
        let Some(key) = w.path.first() else {
            return;
        };
        let Some(owner) = self.owner_key(node, 0) else {
            return;
        };
        let candidates = self
            .graph
            .property_writes_by_key
            .get(key)
            .cloned()
            .unwrap_or_default();
        if candidates.len() > 128 {
            self.limited = true;
            self.boundaries
                .insert("Property-write candidate limit".into());
        }
        for (write_owner, value) in candidates.into_iter().take(128) {
            if std::time::Instant::now() > self.deadline {
                self.limited = true;
                break;
            }
            if self.owner_key(write_owner, 0) != Some(owner.clone()) {
                continue;
            }
            let assignment = value.parent().unwrap_or(value);
            // A write's RHS cannot be the result of that same write. Later
            // writes are retained only across function/activation boundaries;
            // same-function loop writes remain an explicit open boundary.
            if assignment.start_byte() <= node.start_byte()
                && assignment.end_byte() >= node.end_byte()
            {
                continue;
            }
            if enclosing(value) == enclosing(w.read) && assignment.end_byte() > w.read.start_byte()
            {
                self.boundaries.insert("Later same-function property writes are outside this read's proven reaching writes".into());
                continue;
            }
            let record = json!({"model_version":"property-write-route-v1","property":key,"owner_expression":text(write_owner,self.index.source).chars().take(100).collect::<String>(),"value_expression":text(value,self.index.source).chars().take(180).collect::<String>(),"location":self.map.point(assignment.start_byte()),"read_location":self.map.point(node.start_byte()),"owner_link":"same_lexical_root_or_immutable_alias","scope":"Possible write to a source-related owner; activation, precedence and authorization remain open."});
            if !self.property_overrides.contains(&record) {
                if self.property_overrides.len() < 8 {
                    self.property_overrides.push(record);
                } else {
                    self.source_evidence_truncated = true;
                    self.boundaries
                        .insert("Property-write evidence display limit".into());
                }
            }
            self.note("possible_property_write", value, &w.path);
            self.push(value, w.path[1..].to_vec(), w.env, w.depth + 1);
            self.boundaries.insert(
                "Property writes may be conditional, occur in another activation or be overwritten"
                    .into(),
            );
        }
    }
    fn register_api(&mut self, f: Node<'t>, position: usize, calls: &[Node<'t>]) -> Option<usize> {
        let key = (f.id(), position);
        let id = if let Some(id) = self.api_keys.get(&key).copied() {
            id
        } else {
            let names = self.graph.exported_function_names(self.index, f);
            if names.is_empty() {
                return None;
            }
            if self.api_inputs.len() >= 8 {
                self.api_evidence_truncated = true;
                return None;
            }
            let id = self.api_inputs.len();
            self.api_keys.insert(key, id);
            self.api_inputs.push(json!({"model_version":"export-input-trace-v1","exports":names,"function":self.map.point(f.start_byte()),"parameter_index":position,"known_callers":[],"coverage":"Supported packaged callers only; other export users and authorization remain open."}));
            id
        };
        for call in calls {
            if let Some((argument, path)) = invocations::supplied(self.index, *call, position) {
                let supplied = json!({"location":self.map.point(call.start_byte()),"caller_function":self.map.point(enclosing(*call).start_byte()),"argument":text(argument,self.index.source).chars().take(180).collect::<String>(),"argument_projection":path});
                let known = self.api_inputs[id]["known_callers"].as_array_mut().unwrap();
                if !known.contains(&supplied) {
                    if known.len() < 4 {
                        known.push(supplied);
                    } else {
                        self.api_evidence_truncated = true;
                    }
                }
            }
        }
        Some(id)
    }
    fn push(&mut self, mut node: Node<'t>, mut path: Path, env: usize, depth: usize) {
        node = expression(node);
        let read = self
            .active_read
            .filter(|read| enclosing(*read) == enclosing(node))
            .unwrap_or(node);
        if matches!(node.kind(), "string" | "number" | "true" | "false" | "null") {
            let key = (node.kind().to_string(), path.clone());
            let kind = if path.is_empty() {
                "packaged_literal"
            } else {
                "primitive_property_group"
            };
            if let Some(index) = self.literal_groups.get(&key).copied() {
                if let Some(origin) = self.origins.get_mut(index) {
                    let mut apis = origin["api_ids"].as_array().cloned().unwrap_or_default();
                    for api in &self.active_apis {
                        let api = json!(api);
                        if !apis.contains(&api) {
                            apis.push(api);
                        }
                    }
                    origin["api_ids"] = apis.into();
                    let count = origin["literal_count"].as_u64().unwrap_or(1);
                    origin["literal_count"] = (count + 1).into();
                }
            } else {
                self.origin(kind, node, &path);
                if let Some(index) = self.origins.iter().position(|o| {
                    o["kind"] == kind
                        && o["location"] == self.map.point(node.start_byte())
                        && o["property_path"] == json!(path)
                }) {
                    self.origins[index]["literal_count"] = 1.into();
                    self.origins[index]["literal_type"] = node.kind().into();
                    self.origins[index]["scope"]="Packaged literal values grouped by primitive type; the expression is one source sample.".into();
                    self.literal_groups.insert(key, index);
                }
            }
            if !path.is_empty() {
                self.boundaries.insert(
                    "Properties of boxed primitive values and prototype mutations remain open"
                        .into(),
                );
            }
            return;
        }
        // Fold deterministic field/alias edges before allocating a graph state.
        // Unknown computed reads and mutable bindings retain their own states.
        let mut folds = HashSet::new();
        for _ in 0..24 {
            if !folds.insert(node.id()) {
                break;
            }
            if let (Some(owner), Some(key)) =
                (field(node, "object"), property(node, self.index.source))
            {
                let mut next = vec![key];
                next.extend(path);
                path = next;
                node = expression(owner);
                continue;
            }
            if node.kind() == "identifier" {
                if let Some(id) = self.index.resolve(node) {
                    let b = &self.index.bindings[id];
                    if b.param.is_none()
                        && b.projection.is_none()
                        && b.immutable
                        && !self.index.writes.contains(&id)
                    {
                        if let Some(value) =
                            b.value.filter(|v| expression(*v).kind() == "identifier")
                        {
                            let mut next = b.projection.iter().cloned().collect::<Path>();
                            next.extend(path);
                            path = next;
                            node = expression(value);
                            continue;
                        }
                    }
                }
            }
            break;
        }
        if path.len() > 8 {
            self.limited = true;
            self.boundaries
                .insert("Input dependency depth/property limit".into());
            return;
        }
        let scoped = self.scope_env(node, env);
        self.environments_dropped += usize::from(scoped != env);
        let vertex = if node.kind() == "identifier" {
            self.index
                .resolve(node)
                .map(|id| self.index.bindings[id].name.id())
                .unwrap_or(node.id())
        } else {
            node.id()
        };
        let mut ancestor = self.active_lineage.as_deref();
        while let Some(frame) = ancestor {
            if frame.vertex == vertex
                && frame.env == scoped
                && path.len() > frame.path.len()
                && path.ends_with(&frame.path)
            {
                self.origin("recursive_property_dependency", node, &path);
                self.boundaries.insert("A cyclic source route grows its property path; recursive heap ownership requires a runtime value witness".into());
                return;
            }
            ancestor = frame.parent.as_deref();
        }
        self.pending.push_back(Work {
            node,
            path,
            env: scoped,
            depth,
            apis: self.active_apis.clone(),
            read,
            lineage: self.active_lineage.clone(),
        });
    }
    fn note(&mut self, kind: &str, n: Node<'t>, path: &[String]) {
        if self.evidence.len() < 16 {
            self.evidence.push(json!({"kind":kind,"expression":text(n,self.index.source).chars().take(130).collect::<String>(),"location":self.map.point(n.start_byte()),"property_path":path}));
        }
    }
    fn origin(&mut self, kind: &str, n: Node<'t>, path: &[String]) {
        self.source_kinds.insert(kind.to_string());
        let origin = json!({"kind":kind,"expression":text(n,self.index.source).chars().take(100).collect::<String>(),"property_path":path,"location":self.map.point(n.start_byte())});
        let existing = self.origins.iter().position(|o| {
            ["kind", "expression", "property_path"]
                .iter()
                .all(|key| o[*key] == origin[*key])
                && (kind == "packaged_literal" || o["location"] == origin["location"])
        });
        let i = if let Some(i) = existing {
            i
        } else {
            if self.origins.len() < 16 {
                self.origins.push(origin);
                self.origins.len() - 1
            } else {
                self.source_evidence_truncated = true;
                self.boundaries
                    .insert("Input source recording limit".into());
                return;
            }
        };
        let mut ids = self.origins[i]["api_ids"]
            .as_array()
            .map(|ids| {
                ids.iter()
                    .filter_map(Value::as_u64)
                    .map(|id| id as usize)
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default();
        ids.extend(self.active_apis.iter().copied());
        self.origins[i]["api_ids"] = json!(ids);
    }
    fn incoming(&mut self, f: Node<'t>) -> (Vec<Node<'t>>, bool) {
        if let Some(cached) = self.graph.caller_cache.borrow().get(&f.id()).cloned() {
            return (cached.calls, cached.open);
        }
        // Private functions whose every pre-indexed reference is a direct call
        // need no export/carrier search. Escapes, aliases and other uses fall
        // back to the full query. The shared work/time limits still apply.
        if let Some(Slot::Binding(id)) = self.index.slot(f) {
            let b = &self.index.bindings[id];
            if b.value.map(expression) == Some(f)
                && !self.index.writes.contains(&id)
                && !self.graph.truncated
                && !self.index.truncated
                && !self.index.escaped_names
                && !self.index.root.has_error()
            {
                let refs = self
                    .graph
                    .bound_references
                    .get(&id)
                    .cloned()
                    .unwrap_or_default();
                let mut calls = vec![];
                let mut direct = true;
                for reference in &refs {
                    if std::time::Instant::now() > self.deadline
                        || self.graph.evaluations.get() >= 30_000
                    {
                        direct = false;
                        break;
                    }
                    self.graph.evaluations.set(self.graph.evaluations.get() + 1);
                    let mut value = *reference;
                    while value.parent().is_some_and(|p| {
                        p.kind() == "parenthesized_expression"
                            || p.kind() == "sequence_expression"
                                && p.named_child(p.named_child_count().saturating_sub(1))
                                    == Some(value)
                    }) {
                        value = value.parent().unwrap();
                    }
                    if let Some(call) = value.parent().filter(|p| {
                        p.kind() == "call_expression" && field(*p, "function") == Some(value)
                    }) {
                        if !calls.contains(&call) {
                            calls.push(call);
                        }
                    } else {
                        direct = false;
                        break;
                    }
                }
                if direct {
                    let open = self.index.indirect_caller_access(f);
                    self.query_log.push(json!({"function":self.map.point(f.start_byte()),"callers":calls.len(),"truncated":false,"mode":"preindexed_lexical_calls","references_inspected":refs.len(),"open_boundaries":if open{vec!["Dynamic name access remains open"]}else{vec![]}}));
                    self.graph.caller_cache.borrow_mut().insert(
                        f.id(),
                        CachedCallers {
                            calls: calls.clone(),
                            open,
                        },
                    );
                    return (calls, open);
                }
            }
        }
        if self.queries >= 24 || std::time::Instant::now() > self.deadline {
            self.limited = true;
            self.boundaries
                .insert("Upstream query count/time limit".into());
            return (vec![], true);
        }
        self.queries += 1;
        let mut q = self
            .graph
            .query_until(self.index, f, self.map, self.deadline);
        q.truncated |= self.graph.evaluations.get() > 30_000;
        self.query_log.push(json!({"function":self.map.point(f.start_byte()),"callers":q.calls.len(),"truncated":q.truncated,"open_boundaries":q.boundaries,"stop_reasons":q.stop_reasons,"stopped_edges":if q.truncated {q.edges.iter().take(3).cloned().collect::<Vec<_>>()}else{vec![]}}));
        if q.truncated {
            self.limited = true;
            self.boundaries
                .insert("An upstream caller traversal stopped at its work limit".into());
        }
        let cacheable = !q.truncated;
        let value = (q.calls, q.truncated || !q.boundaries.is_empty());
        if cacheable {
            self.graph.caller_cache.borrow_mut().insert(
                f.id(),
                CachedCallers {
                    calls: value.0.clone(),
                    open: value.1,
                },
            );
        }
        value
    }
    fn parameter(&mut self, n: Node<'t>, id: usize, f: Node<'t>, position: usize, w: &Work<'t>) {
        // A formal can be reassigned before the read. Its supplied argument is
        // only one candidate, even when the call context is known.
        for rhs in self.graph.assignments.get(&id).cloned().unwrap_or_default() {
            let assignment = rhs.parent().unwrap_or(rhs);
            if assignment.start_byte() <= n.start_byte() && assignment.end_byte() >= n.end_byte() {
                continue;
            }
            if enclosing(rhs) == enclosing(n) && assignment.end_byte() <= n.start_byte() {
                self.push(rhs, w.path.clone(), w.env, w.depth + 1);
                self.boundaries
                    .insert("Parameter writes may be conditional or overwritten".into());
            }
        }
        let mut env = Some(w.env);
        while let Some(e) = env {
            if let Some((node, parent)) = self.contexts[e].args.get(&id).copied() {
                let calls = self.contexts[e].call.into_iter().collect::<Vec<_>>();
                if let Some(api) = self.register_api(f, position, &calls) {
                    self.active_apis.insert(api);
                }
                self.note("argument_substitution", node, &w.path);
                let mut path = self.contexts[e]
                    .prefixes
                    .get(&id)
                    .cloned()
                    .unwrap_or_default();
                path.extend(w.path.clone());
                self.push(node, path, parent, w.depth + 1);
                return;
            }
            env = self.contexts[e].parent;
        }
        let (calls, open) = self.incoming(f);
        if let Some(api) = self.register_api(f, position, &calls) {
            self.active_apis.insert(api);
        }
        if open {
            self.boundaries
                .insert("An upstream function has open caller coverage".into());
        }
        let callback_calls = self
            .graph
            .callback_inputs
            .borrow()
            .get(&f.id())
            .cloned()
            .unwrap_or_default();
        for call in &callback_calls {
            if let Some(callee) = field(*call, "function") {
                if let Some(owner) = field(expression(callee), "object") {
                    if position == 0 || position == 2 {
                        let mut path = if position == 0 {
                            vec!["[*]".into()]
                        } else {
                            vec![]
                        };
                        path.extend(w.path.clone());
                        self.push(owner, path, w.env, w.depth + 1);
                    } else {
                        self.origin("array_callback_index_or_context", n, &w.path);
                    }
                    let record = json!({"model_version":"array-callback-route-v1","method":property(expression(callee),self.index.source),"location":self.map.point(call.start_byte()),"callback":self.map.point(f.start_byte()),"receiver":text(owner,self.index.source).chars().take(80).collect::<String>(),"scope":"Possible native array iteration input; receiver overrides and callback side effects remain open."});
                    if !self.callback_routes.contains(&record) && self.callback_routes.len() < 8 {
                        self.callback_routes.push(record);
                    }
                }
            }
        }
        if calls.is_empty() || open {
            let exports = self.graph.exported_function_names(self.index, f);
            let kind = if !exports.is_empty() {
                "module_api_caller"
            } else if w.path.is_empty() {
                "caller_parameter"
            } else {
                "caller_object_property"
            };
            // Multiple reads of one formal parameter have the same controller.
            // Anchor that controller to its declaration, preserving scope identity.
            let declaration = self.index.bindings[id].name;
            if calls.is_empty() || !exports.is_empty() {
                self.origin(kind, declaration, &w.path);
            }
            let location = self.map.point(declaration.start_byte());
            if let Some(origin) = self.origins.iter_mut().find(|origin| {
                origin["kind"] == kind
                    && origin["location"] == location
                    && origin["property_path"] == json!(w.path)
            }) {
                origin["parameter_index"] = json!(position);
                origin["function_location"] = self.map.point(f.start_byte());
                origin["function_signature"] = json!(text(f, self.index.source)
                    .chars()
                    .take(100)
                    .collect::<String>());
                if !exports.is_empty() {
                    origin["exports"] = json!(exports);
                    self.boundaries.insert("An importing caller supplies this exported API argument; its authorization is not established".into());
                }
            }
            if calls.is_empty() {
                return;
            }
        }
        self.note("upstream_parameter", n, &w.path);
        let mut literal_groups: HashMap<String, (Node<'t>, usize)> = HashMap::new();
        for call in calls {
            if let Some((arg, prefix)) = invocations::supplied(self.index, call, position) {
                if !prefix.is_empty() {
                    let mut path = prefix;
                    path.extend(w.path.clone());
                    self.push(arg, path, w.env, w.depth + 1);
                    continue;
                }
                if matches!(
                    expression(arg).kind(),
                    "string" | "number" | "true" | "false" | "null"
                ) {
                    let entry = literal_groups
                        .entry(expression(arg).kind().to_string())
                        .or_insert((arg, 0));
                    entry.1 += 1;
                } else {
                    self.push(arg, w.path.clone(), w.env, w.depth + 1);
                }
            } else {
                self.boundaries
                    .insert("Omitted/spread argument needs separate semantics".into());
            }
        }
        for (kind, (arg, count)) in literal_groups {
            self.origin(
                if w.path.is_empty() {
                    if count == 1 {
                        "packaged_literal"
                    } else {
                        "packaged_literal_group"
                    }
                } else {
                    "primitive_property_group"
                },
                arg,
                &w.path,
            );
            if let Some(origin) = self.origins.iter_mut().find(|o| {
                o["location"] == self.map.point(arg.start_byte())
                    && o["property_path"] == json!(w.path)
            }) {
                origin["literal_type"] = kind.into();
                origin["literal_count"] = count.into();
                origin["scope"]="Packaged literal arguments grouped by primitive type; the expression is one source sample.".into();
            }
            if !w.path.is_empty() {
                self.boundaries.insert(
                    "Properties of boxed primitive arguments and prototype mutations remain open"
                        .into(),
                );
            }
        }
    }
    fn object(&mut self, n: Node<'t>, w: &Work<'t>) {
        self.property_writes(n, w);
        if w.path.is_empty() {
            self.origin("packaged_object_structure", n, &[]);
            if self.whole_value {
                if n.kind() != "object" {
                    self.boundaries
                        .insert("Class instance contents require a constructed receiver".into());
                    return;
                }
                for pair in (0..n.named_child_count())
                    .filter_map(|i| n.named_child(i))
                    .take(32)
                {
                    match pair.kind() {
                        "pair" => {
                            if let Some(key) =
                                field(pair, "key").filter(|k| k.kind() == "computed_property_name")
                            {
                                if let Some(key) = key.named_child(0) {
                                    self.push(key, vec![], w.env, w.depth + 1);
                                }
                            }
                            if let Some(value) = field(pair, "value") {
                                self.push(value, vec![], w.env, w.depth + 1);
                            }
                        }
                        "shorthand_property_identifier" => {
                            self.push(pair, vec![], w.env, w.depth + 1)
                        }
                        "spread_element" => {
                            if let Some(value) = pair.named_child(0) {
                                self.push(value, vec![], w.env, w.depth + 1);
                            }
                            self.boundaries.insert(
                                "Whole-object spread retains getter and overwrite uncertainty"
                                    .into(),
                            );
                        }
                        "comment" => {}
                        _ => {
                            self.origin("object_member_requires_execution", pair, &[]);
                            self.boundaries.insert(
                                "Object accessors or methods require runtime value semantics"
                                    .into(),
                            );
                        }
                    }
                }
                if n.named_child_count() > 32 {
                    self.limited = true;
                    self.boundaries.insert("Whole-object member limit".into());
                }
            }
            return;
        }
        let key = &w.path[0];
        if key == "[*]" {
            for i in 0..n.named_child_count() {
                let pair = n.named_child(i).unwrap();
                if let Some(value) = field(pair, "value") {
                    self.push(value, w.path[1..].to_vec(), w.env, w.depth + 1);
                } else if pair.kind() == "spread_element" {
                    if let Some(value) = pair.named_child(0) {
                        self.push(value, w.path.clone(), w.env, w.depth + 1);
                    }
                }
            }
            self.boundaries.insert("Unknown object key includes declared candidates; inherited values and later writes remain open".into());
            return;
        }
        let body = if matches!(n.kind(), "class" | "class_declaration") {
            field(n, "body").unwrap_or(n)
        } else {
            n
        };
        let mut found = false;
        for i in (0..body.named_child_count()).rev() {
            let p = body.named_child(i).unwrap();
            if p.kind() == "spread_element" {
                if let Some(value) = p.named_child(0) {
                    self.push(value, w.path.clone(), w.env, w.depth + 1);
                    self.boundaries
                        .insert("Spread source may override an input property".into());
                }
                continue;
            }
            if field(p, "key")
                .or_else(|| field(p, "name"))
                .and_then(|n| literal_key(n, self.index.source))
                .as_deref()
                == Some(key)
            {
                if let Some(value) = field(p, "value") {
                    self.note("object_property_value", p, &w.path);
                    self.push(value, w.path[1..].to_vec(), w.env, w.depth + 1);
                    found = true;
                    break;
                }
            }
        }
        if !found {
            self.origin("property_not_declared", n, &w.path);
            self.boundaries
                .insert("Inherited properties and later property writes remain open".into());
        }
    }
    fn call(&mut self, n: Node<'t>, w: &Work<'t>) {
        let Some(args) = field(n, "arguments") else {
            return;
        };
        if self.array_pipeline(n, args, w) {
            return;
        }
        if let Some(callee) = field(n, "function").map(expression) {
            if let Some(method) = property(callee, self.index.source).filter(|m| {
                matches!(
                    m.as_str(),
                    "slice" | "substring" | "substr" | "trim" | "trimStart" | "trimEnd"
                )
            }) {
                if let Some(owner) = field(callee, "object") {
                    self.note("native_transform_candidate", n, &w.path);
                    self.origin("unverified_native_transform", n, &w.path);
                    let path = if method == "slice"
                        && w.path
                            .first()
                            .is_some_and(|p| p == "[*]" || p.parse::<usize>().is_ok())
                    {
                        let mut path = vec!["[*]".into()];
                        path.extend(w.path[1..].to_vec());
                        path
                    } else {
                        w.path.clone()
                    };
                    self.push(owner, path, w.env, w.depth + 1);
                    self.boundaries.insert("Native slice/string-transform candidate; replaced methods and argument effects remain open".into());
                    return;
                }
            }
        }
        let mut resolved = false;
        let targets = self.call_targets(n, w.env);
        for (value, callee_env) in targets {
            match value {
                Resolved::Loader(table) => {
                    let module = args
                        .named_child(0)
                        .and_then(|n| literal_key(n, self.index.source))
                        .and_then(|key| {
                            self.graph
                                .modules
                                .iter()
                                .position(|m| m.table == table && m.key == key)
                        });
                    if let Some(module) = module {
                        resolved = true;
                        let mut matched = false;
                        for export in self.graph.exports.iter().filter(|e| e.module == module) {
                            let path = if export.name.is_none() {
                                Some(w.path.clone())
                            } else if w.path.first() == export.name.as_ref() {
                                Some(w.path[1..].to_vec())
                            } else {
                                None
                            };
                            if let Some(path) = path {
                                matched = true;
                                self.note("module_export_value", export.value, &path);
                                self.push(export.value, path, w.env, w.depth + 1);
                            }
                        }
                        if !matched {
                            self.origin("module_export_not_declared", n, &w.path);
                            self.boundaries.insert("Requested module property has no supported export value; dynamic exports remain open".into());
                        }
                    }
                }
                Resolved::Assign => {
                    resolved = true;
                    self.note("ordered_merge_inputs", n, &w.path);
                    // Retain every possible source: unknown later sources must not
                    // turn an earlier packaged default into a trusted value.
                    for i in (0..args.named_child_count().min(8)).rev() {
                        self.push(
                            args.named_child(i).unwrap(),
                            w.path.clone(),
                            w.env,
                            w.depth + 1,
                        );
                    }
                    self.boundaries.insert(
                        "Merge precedence and dynamic overrides require runtime ownership checks"
                            .into(),
                    );
                }
                Resolved::Node(f) if function(f) => {
                    if !w.path.is_empty() {
                        let projection = self.project(f, w.path.clone());
                        if self.producer_summaries.len() < 8 {
                            let record = json!({"model_version":"producer-projection-v1","function":self.map.point(f.start_byte()),"property_path":w.path,"dependencies":projection.leaves.len(),"truncated":projection.truncated,"open_boundaries":projection.boundaries});
                            if !self.producer_summaries.contains(&record) {
                                self.producer_summaries.push(record);
                            }
                        }
                        self.limited |= projection.truncated;
                        self.boundaries.extend(projection.boundaries);
                        let inherited = self.active_apis.clone();
                        let mut source_env = None;
                        for dependency in projection.leaves {
                            self.active_apis = inherited.clone();
                            for (api, position, call) in dependency.apis {
                                if let Some(id) = self.register_api(api, position, &[call]) {
                                    self.active_apis.insert(id);
                                }
                            }
                            match dependency.leaf {
                                Leaf::Parameter(position, path) => {
                                    if let Some(api) = self.register_api(f, position, &[n]) {
                                        self.active_apis.insert(api);
                                    }
                                    if let Some((value, mut prefix)) =
                                        invocations::supplied(self.index, n, position)
                                    {
                                        prefix.extend(path);
                                        self.push(value, prefix, w.env, w.depth + 1);
                                    } else {
                                        self.origin("omitted_producer_argument", n, &path);
                                    }
                                }
                                Leaf::Source(value, path) => {
                                    let env = if enclosing(value) == f
                                        && matches!(
                                            value.kind(),
                                            "identifier"
                                                | "call_expression"
                                                | "member_expression"
                                                | "subscript_expression"
                                        ) {
                                        if source_env.is_none() {
                                            source_env =
                                                self.call_context_in(f, n, args, w.env, callee_env);
                                        }
                                        source_env
                                    } else {
                                        Some(callee_env)
                                    };
                                    if let Some(env) = env {
                                        self.push(value, path, env, w.depth + 1);
                                    }
                                }
                                Leaf::ComputedWrite(key,value,wanted,path)=>{
                                    if source_env.is_none(){source_env=self.call_context_in(f,n,args,w.env,callee_env);}
                                    if let Some(env)=source_env {
                                        if let Some(values)=self.iterated_write_values(key,value,&wanted,env){for(value,env)in values{self.push(value,path.clone(),env,w.depth+1);}}
                                        else{self.push(value,path,env,w.depth+1);}
                                    }
                                }
                                Leaf::Unknown(value, path, reason) => {
                                    // Re-enter a callback/local return with its real
                                    // invocation environment. A context-free summary
                                    // cannot substitute its supplied callbacks/receiver.
                                    if enclosing(value) == f
                                        && matches!(
                                            value.kind(),
                                            "call_expression" | "identifier" | "this"
                                        )
                                    {
                                        if source_env.is_none() {
                                            source_env =
                                                self.call_context_in(f, n, args, w.env, callee_env);
                                        }
                                        if let Some(env) = source_env {
                                            self.note("contextual_producer_return", value, &path);
                                            self.push(value, path, env, w.depth + 1);
                                            continue;
                                        }
                                    }
                                    self.origin("unresolved_producer_projection", value, &path);
                                    self.boundaries.insert(reason);
                                }
                            }
                        }
                        self.active_apis = inherited;
                        resolved = true;
                        continue;
                    }
                    let mut returns = self.graph.returns.get(&f.id()).cloned().unwrap_or_default();
                    if let Some(value) = getter_value(f) {
                        if !returns.contains(&value) {
                            returns.push(value);
                        }
                    }
                    if returns.is_empty() {
                        continue;
                    }
                    let Some(env) = self.call_context_in(f, n, args, w.env, callee_env) else {
                        continue;
                    };
                    self.note("producer_return", n, &w.path);
                    resolved = true;
                    for value in returns.into_iter().take(4) {
                        self.push(value, w.path.clone(), env, w.depth + 1);
                    }
                }
                _ => {}
            }
        }
        if !resolved {
            self.producer_value(n, &w.path);
            // An opaque method's return is not its receiver. In particular,
            // caches, proxies and host objects can return unrelated values.
            // Keep the call as an unknown value boundary rather than inventing
            // a receiver-to-return ownership edge.
            self.origin("opaque_producer", n, &w.path);
            self.boundaries
                .insert("A producer method/call has no closed value summary".into());
        }
    }
    fn run(&mut self) {
        while let Some(w) = self.pending.pop_front() {
            let n = expression(w.node);
            self.active_read = Some(w.read);
            let ancestry_vertex = if n.kind() == "identifier" {
                self.index
                    .resolve(n)
                    .map(|id| self.index.bindings[id].name.id())
                    .unwrap_or(n.id())
            } else {
                n.id()
            };
            self.active_lineage = Some(Rc::new(TraceFrame {
                vertex: ancestry_vertex,
                path: w.path.clone(),
                env: w.env,
                parent: w.lineage.clone(),
            }));
            // Reads of an unassigned lexical binding share a value dependency.
            // Examine position-sensitive heap writes before merging those reads.
            if n.kind() == "identifier" {
                self.property_writes(n, &w);
            }
            let vertex = if n.kind() == "identifier" {
                self.index
                    .resolve(n)
                    .filter(|id| !self.graph.assignments.contains_key(id))
                    .map(|id| self.index.bindings[id].name.id())
                    .unwrap_or(n.id())
            } else {
                n.id()
            };
            let formal = n.kind() == "identifier"
                && self
                    .index
                    .resolve(n)
                    .is_some_and(|id| self.index.bindings[id].param.is_some());
            if formal {
                if self.substitutions.len() >= 1024 || std::time::Instant::now() > self.deadline {
                    self.limited = true;
                    self.boundaries
                        .insert("Parameter substitution work/time limit".into());
                    break;
                }
                let done = self
                    .substitutions
                    .entry((vertex, w.path.clone(), w.env))
                    .or_default();
                if !done.is_empty() && w.apis.is_subset(done) {
                    continue;
                }
                // Empty-tag states need their own visited marker as well.
                if done.contains(&usize::MAX) && w.apis.is_empty() {
                    continue;
                }
                done.extend(w.apis.iter().copied());
                done.insert(usize::MAX);
                self.active_apis = w.apis.clone();
                let id = self.index.resolve(n).unwrap();
                let (f, p) = self.index.bindings[id].param.unwrap();
                self.parameter(n, id, f, p, &w);
                continue;
            }
            if self.seen.len() >= 512
                || self.steps >= 1024
                || std::time::Instant::now() > self.deadline
            {
                self.limited = true;
                self.boundaries.insert("Input state/time limit".into());
                break;
            }
            let n = expression(w.node);
            let key = (vertex, w.path.clone(), w.env);
            if let Some(done) = self.seen.get_mut(&key) {
                if w.apis.is_subset(done) {
                    continue;
                }
                done.extend(w.apis.iter().copied());
            } else {
                self.seen.insert(key, w.apis.clone());
            }
            self.steps += 1;
            self.active_apis = w.apis.clone();
            match n.kind() {
                "this" => {
                    let mut owner = n.parent();
                    while let Some(p) = owner {
                        if function(p) && p.kind() != "arrow_function" {
                            break;
                        }
                        owner = p.parent();
                    }
                    let mut current = Some(w.env);
                    let mut receiver = None;
                    while let Some(e) = current {
                        let context = &self.contexts[e];
                        if context.owner == owner {
                            receiver = context.receiver;
                            break;
                        }
                        current = context.parent;
                    }
                    if let Some((value, env)) = receiver {
                        self.note("invocation_receiver", n, &w.path);
                        self.push(value, w.path.clone(), env, w.depth + 1);
                    } else {
                        self.origin("unresolved_receiver", n, &w.path);
                        self.boundaries
                            .insert("Receiver has no closed invocation context".into());
                        if let (Some(class), Some(key)) =
                            (instance_class(n, self.index.source), w.path.first())
                        {
                            let writes = self
                                .graph
                                .property_writes_by_key
                                .get(key)
                                .cloned()
                                .unwrap_or_default();
                            let mut count = 0;
                            for (owner, value) in writes {
                                if owner.kind() == "this"
                                    && instance_class(owner, self.index.source) == Some(class)
                                {
                                    count += 1;
                                    if count > 16 {
                                        self.limited = true;
                                        self.boundaries
                                            .insert("Class-field candidate limit".into());
                                        break;
                                    }
                                    self.note("class_field_value_candidate", value, &w.path);
                                    self.push(value, w.path[1..].to_vec(), w.env, w.depth + 1);
                                    self.boundaries.insert("Class-field candidates retain instance, activation, branch and override uncertainty".into());
                                }
                            }
                        }
                    }
                }
                "identifier" => {
                    if let Some(id) = self.index.resolve(n) {
                        let b = &self.index.bindings[id];
                        self.note("binding", n, &w.path);
                        if let Some((f, p)) = b.param {
                            self.parameter(n, id, f, p, &w);
                            continue;
                        }
                        let writes = self.graph.assignments.get(&id).cloned().unwrap_or_default();
                        let iteration=self.iteration_input(id);
                        if let Some((source,mut path))=iteration.clone() {
                            path.extend(w.path.clone());self.note("for_of_input_candidate",n,&path);self.push(source,path,w.env,w.depth+1);
                            self.boundaries.insert("For-of values retain iterator identity, iteration and mutation uncertainty".into());
                        }
                        if let Some(value) = b.value {
                            let mut path = b.projection.iter().cloned().collect::<Vec<_>>();
                            path.extend(w.path.clone());
                            self.push(value, path, w.env, w.depth + 1);
                        }
                        for rhs in writes.into_iter().take(8) {
                            // RHS reads happen before the enclosing assignment
                            // commits. Following that write would feed a decoder's
                            // result back into its own argument and invent a source.
                            let assignment = rhs.parent().unwrap_or(rhs);
                            if assignment.start_byte() <= n.start_byte()
                                && assignment.end_byte() >= n.end_byte()
                            {
                                continue;
                            }
                            if enclosing(rhs) == enclosing(n)
                                && assignment.end_byte() > n.start_byte()
                            {
                                let mut parent = n.parent();
                                let mut loop_carried = false;
                                while let Some(p) = parent {
                                    if function(p) {
                                        break;
                                    }
                                    if matches!(
                                        p.kind(),
                                        "for_statement"
                                            | "for_in_statement"
                                            | "while_statement"
                                            | "do_statement"
                                    ) && p.start_byte() <= assignment.start_byte()
                                        && p.end_byte() >= assignment.end_byte()
                                    {
                                        loop_carried = true;
                                        break;
                                    }
                                    parent = p.parent();
                                }
                                if !loop_carried {
                                    continue;
                                }
                                self.boundaries
                                    .insert("Loop-carried writes remain conditional".into());
                            }
                            self.note("possible_assignment", rhs, &w.path);
                            self.push(rhs, w.path.clone(), w.env, w.depth + 1);
                        }
                        if b.value.is_none() && !self.graph.assignments.contains_key(&id)&&iteration.is_none() {
                            self.origin("uninitialized_or_dynamic_binding", n, &w.path);
                        }
                    } else {
                        self.origin(
                            if matches!(
                                text(n, self.index.source),
                                "document" | "window" | "location"
                            ) {
                                "document_or_window_dependency"
                            } else {
                                "global_or_unresolved_binding"
                            },
                            n,
                            &w.path,
                        );
                    }
                }
                "member_expression" | "subscript_expression" => {
                    let Some(owner) = field(n, "object") else {
                        continue;
                    };
                    if let Some(key) = property(n, self.index.source) {
                        let mut path = vec![key];
                        path.extend(w.path.clone());
                        self.note("property_dependency", n, &path);
                        self.push(owner, path, w.env, w.depth + 1);
                    } else {
                        self.select(n, owner, &w);
                    }
                }
                "call_expression" => self.call(n, &w),
                "assignment_expression" => {
                    if let Some(value) = field(n, "right") {
                        self.note("assignment_value", n, &w.path);
                        self.push(value, w.path.clone(), w.env, w.depth + 1);
                    }
                }
                "object" | "class" | "class_declaration" => self.object(n, &w),
                "array" => self.array(n, &w),
                "string" | "number" | "true" | "false" | "null" => {
                    self.origin("packaged_literal", n, &w.path)
                }
                "function_declaration" | "function_expression" | "arrow_function" => {
                    self.origin("packaged_function_source", n, &w.path)
                }
                "ternary_expression" => {
                    self.note("conditional_value_branches", n, &w.path);
                    for branch in ["consequence", "alternative"] {
                        if let Some(value) = field(n, branch) {
                            self.push(value, w.path.clone(), w.env, w.depth + 1);
                        }
                    }
                    self.boundaries.insert(
                        "Conditional value selection retains both possible branches".into(),
                    );
                }
                "binary_expression"
                | "template_string"
                | "template_substitution"
                | "await_expression"
                | "unary_expression" => {
                    self.note("expression_dependency", n, &w.path);
                    for i in 0..n.named_child_count().min(4) {
                        self.push(
                            n.named_child(i).unwrap(),
                            w.path.clone(),
                            w.env,
                            w.depth + 1,
                        );
                    }
                }
                _ => {
                    self.origin("unsupported_input_shape", n, &w.path);
                    self.boundaries
                        .insert("An input expression is outside the supported subset".into());
                }
            }
        }
        self.limited |= !self.pending.is_empty();
    }
}
