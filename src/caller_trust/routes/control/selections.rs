//! Finite key evaluation and source-candidate array dispatch. No source executes.
use super::*;
#[derive(Clone)]
struct Keys {
    values: BTreeSet<String>,
    strings: bool,
}
impl<'t> Control<'_, 't, '_> {
    pub(super) fn iterated_write_values(
        &mut self,
        key: Node<'t>,
        value: Node<'t>,
        wanted: &str,
        env: usize,
    ) -> Option<Vec<(Node<'t>, usize)>> {
        let key_id = self.index.resolve(key)?;
        let value_id = self.index.resolve(value)?;
        if self.index.writes.contains(&key_id) || self.index.writes.contains(&value_id) {
            return None;
        }
        let (key_source, key_path) = self.iteration_input(key_id)?;
        let (value_source, value_path) = self.iteration_input(value_id)?;
        if key_source != value_source || key_path.len() != 2 || value_path.len() != 2 {
            return None;
        }
        let key_position = key_path[1].parse::<usize>().ok()?;
        let value_position = value_path[1].parse::<usize>().ok()?;
        // A directly supplied literal has no earlier alias through which its
        // tuple keys could have been changed. Aliased/mutated arrays retain the
        // aggregate source candidates instead of filtering by an initial key.
        let (input, env) = self.actual(key_source, env);
        fn elements(node: Node<'_>) -> Option<Vec<Option<Node<'_>>>> {
            if node.kind() != "array" {
                return None;
            }
            let mut result = vec![];
            let mut current = None;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "," {
                    result.push(current.take());
                    if result.len() > 16 {
                        return None;
                    }
                } else if child.is_named() && child.kind() != "comment" {
                    if child.kind() == "spread_element" {
                        return None;
                    }
                    current = Some(child);
                }
            }
            if current.is_some() {
                result.push(current);
            }
            Some(result)
        }
        let mut selected = vec![];
        for tuple in elements(input)?.into_iter().flatten() {
            let fields = elements(tuple)?;
            let key = fields.get(key_position).copied().flatten()?;
            if literal_key(key, self.index.source).as_deref() == Some(wanted) {
                selected.push((fields.get(value_position).copied().flatten()?, env));
            } else if literal_key(key, self.index.source).is_none() {
                return None;
            }
        }
        self.boundaries.insert("Tuple key/value association follows direct array elements; iterator replacement and later writes remain open".into());
        Some(selected)
    }
    pub(super) fn iteration_input(&self, id: usize) -> Option<(Node<'t>, Path)> {
        let name = self.index.bindings[id].name;
        let mut left = name;
        let mut projection = vec!["[*]".into()];
        if let Some(pattern) = name.parent().filter(|p| p.kind() == "array_pattern") {
            let mut position = 0usize;
            let mut found = false;
            let mut cursor = pattern.walk();
            for child in pattern.children(&mut cursor) {
                if child.kind() == "," {
                    position += 1;
                }
                if child == name {
                    found = true;
                    break;
                }
            }
            if !found {
                return None;
            }
            projection.push(position.to_string());
            left = pattern;
        }
        let statement = left
            .parent()
            .filter(|p| p.kind() == "for_in_statement" && field(*p, "left") == Some(left))?;
        if field(statement, "kind").is_none()
            || !field(statement, "operator").is_some_and(|op| text(op, self.index.source) == "of")
            || statement
                .children(&mut statement.walk())
                .any(|n| n.kind() == "await")
        {
            return None;
        }
        Some((field(statement, "right")?, projection))
    }
    pub(super) fn call_targets(
        &mut self,
        call: Node<'t>,
        env: usize,
    ) -> Vec<(Resolved<'t>, usize)> {
        let Some(invoke) = invocations::invocation(self.index, call) else {
            return vec![];
        };
        let mut seen = HashSet::new();
        let mut targets = self.target_values(invoke.target, vec![], env, 0, &mut seen);
        targets.dedup();
        targets
    }
    fn target_values(
        &mut self,
        raw: Node<'t>,
        path: Path,
        env: usize,
        depth: usize,
        seen: &mut HashSet<(usize, Path, usize)>,
    ) -> Vec<(Resolved<'t>, usize)> {
        if depth > 16 || std::time::Instant::now() > self.deadline {
            return vec![];
        }
        let (n, env) = self.actual(raw, env);
        let key = (n.id(), path.clone(), env);
        if !seen.insert(key.clone()) {
            return vec![];
        }
        let mut targets = vec![];
        let mut handled = false;
        match n.kind() {
            "identifier" => {
                if let Some(id) = self.index.resolve(n) {
                    let b = &self.index.bindings[id];
                    if let Some((input, mut prefix)) = self.iteration_input(id) {
                        prefix.extend(path.clone());
                        targets.extend(self.target_values(input, prefix, env, depth + 1, seen));
                        self.boundaries.insert("Iterated callback candidates retain iterator identity and runtime selection uncertainty".into());
                    }
                    if let Some(value) = b.value.filter(|_| b.param.is_none()) {
                        let mut next = b.projection.iter().cloned().collect::<Path>();
                        next.extend(path.clone());
                        targets.extend(self.target_values(value, next, env, depth + 1, seen));
                    }
                    if targets.is_empty() && b.param.is_some() {
                        let mut current = Some(env);
                        while let Some(e) = current {
                            if let Some((value, parent)) = self.contexts[e].args.get(&id).copied() {
                                let mut next = self.contexts[e]
                                    .prefixes
                                    .get(&id)
                                    .cloned()
                                    .unwrap_or_default();
                                next.extend(path.clone());
                                targets.extend(self.target_values(
                                    value,
                                    next,
                                    parent,
                                    depth + 1,
                                    seen,
                                ));
                                break;
                            }
                            current = self.contexts[e].parent;
                        }
                    }
                }
            }
            "member_expression" | "subscript_expression" => {
                handled = true;
                if let Some(owner) = field(n, "object") {
                    let keys = property(n, self.index.source)
                        .map(|key| [key].into())
                        .or_else(|| {
                            field(n, "index")
                                .and_then(|key| self.finite_keys(key, env, 0, &mut HashSet::new()))
                                .map(|keys| keys.values)
                        });
                    if let Some(keys) = keys {
                        for property in keys {
                            let mut next = vec![property];
                            next.extend(path.clone());
                            targets.extend(self.target_values(owner, next, env, depth + 1, seen));
                        }
                    } else {
                        let mut next = vec!["[*]".into()];
                        next.extend(path.clone());
                        targets.extend(self.target_values(owner, next, env, depth + 1, seen));
                        self.boundaries.insert("Computed callback dispatch includes declared candidates; runtime key and inherited callbacks remain open".into());
                    }
                }
            }
            "object" if !path.is_empty() => {
                handled = true;
                for i in 0..n.named_child_count() {
                    let pair = n.named_child(i).unwrap();
                    if path[0] == "[*]"
                        || field(pair, "key")
                            .or_else(|| field(pair, "name"))
                            .and_then(|k| literal_key(k, self.index.source))
                            .as_deref()
                            == Some(path[0].as_str())
                    {
                        if let Some(value) = field(pair, "value") {
                            targets.extend(self.target_values(
                                value,
                                path[1..].to_vec(),
                                env,
                                depth + 1,
                                seen,
                            ));
                        } else if pair.kind() == "method_definition" {
                            if text(pair, self.index.source)
                                .trim_start()
                                .starts_with("get ")
                            {
                                self.boundaries.insert("Accessor-provided callback requires independent source/runtime validation".into());
                            } else if path.len() == 1 {
                                targets.push((Resolved::Node(pair), env));
                            }
                        }
                    }
                }
            }
            "array" if !path.is_empty() => {
                handled = true;
                let mut cursor = n.walk();
                let mut index = 0usize;
                for child in n.children(&mut cursor) {
                    if child.kind() == "," {
                        index += 1;
                        continue;
                    }
                    if !child.is_named() || child.kind() == "comment" {
                        continue;
                    }
                    if path[0] == "[*]" || path[0].parse::<usize>().ok() == Some(index) {
                        targets.extend(self.target_values(
                            child,
                            path[1..].to_vec(),
                            env,
                            depth + 1,
                            seen,
                        ));
                    }
                }
            }
            "call_expression" => {
                if let (Some(invoke), Some(args)) = (
                    invocations::invocation(self.index, n),
                    field(n, "arguments"),
                ) {
                    let callees = self.target_values(invoke.target, vec![], env, depth + 1, seen);
                    for (callee, closure) in callees {
                        match callee {
                            Resolved::Node(f) if function(f) => {
                                if f.children(&mut f.walk()).any(|node| node.kind() == "async") {
                                    handled = true;
                                    self.boundaries.insert("Async callable producer returns a promise; its properties require separate ownership evidence".into());
                                    continue;
                                }
                                if let Some(call_env) =
                                    self.call_context_in(f, n, args, env, closure)
                                {
                                    if !path.is_empty() {
                                        let projection = self.project(f, path.clone());
                                        self.limited |= projection.truncated;
                                        self.boundaries.extend(projection.boundaries);
                                        for dependency in projection.leaves {
                                            match dependency.leaf {
                                                super::projections::Leaf::Source(
                                                    value,
                                                    projection,
                                                ) => targets.extend(self.target_values(
                                                    value,
                                                    projection,
                                                    call_env,
                                                    depth + 1,
                                                    seen,
                                                )),
                                                super::projections::Leaf::Parameter(
                                                    position,
                                                    projection,
                                                ) => {
                                                    if let Some((value, mut prefix)) =
                                                        invocations::supplied(
                                                            self.index, n, position,
                                                        )
                                                    {
                                                        prefix.extend(projection);
                                                        targets.extend(self.target_values(
                                                            value,
                                                            prefix,
                                                            env,
                                                            depth + 1,
                                                            seen,
                                                        ));
                                                    }
                                                }
                                                super::projections::Leaf::ComputedWrite(
                                                    key,
                                                    value,
                                                    wanted,
                                                    projection,
                                                ) => {
                                                    if let Some(values) = self
                                                        .iterated_write_values(
                                                            key, value, &wanted, call_env,
                                                        )
                                                    {
                                                        for (value, env) in values {
                                                            targets.extend(self.target_values(
                                                                value,
                                                                projection.clone(),
                                                                env,
                                                                depth + 1,
                                                                seen,
                                                            ));
                                                        }
                                                    } else {
                                                        targets.extend(self.target_values(
                                                            value,
                                                            projection,
                                                            call_env,
                                                            depth + 1,
                                                            seen,
                                                        ));
                                                    }
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                    let mut returns = self
                                        .graph
                                        .returns
                                        .get(&f.id())
                                        .cloned()
                                        .unwrap_or_default();
                                    if let Some(value) = getter_value(f) {
                                        if !returns.contains(&value) {
                                            returns.push(value);
                                        }
                                    }
                                    for value in returns {
                                        targets.extend(self.target_values(
                                            value,
                                            path.clone(),
                                            call_env,
                                            depth + 1,
                                            seen,
                                        ));
                                    }
                                }
                            }
                            Resolved::Assign => {
                                for i in 0..args.named_child_count().min(8) {
                                    targets.extend(self.target_values(
                                        args.named_child(i).unwrap(),
                                        path.clone(),
                                        env,
                                        depth + 1,
                                        seen,
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            "ternary_expression" => {
                for branch in ["consequence", "alternative"] {
                    if let Some(value) = field(n, branch) {
                        targets.extend(self.target_values(
                            value,
                            path.clone(),
                            env,
                            depth + 1,
                            seen,
                        ));
                    }
                }
            }
            _ => {}
        }
        if targets.is_empty()
            && (!handled || matches!(n.kind(), "member_expression" | "subscript_expression"))
        {
            let mut values = self.graph.values(self.index, n, 0, &mut HashSet::new());
            for property in &path {
                let mut next = vec![];
                for value in values {
                    next.extend(self.graph.read_property(
                        self.index,
                        value,
                        property,
                        0,
                        &mut HashSet::new(),
                    ));
                }
                values = next;
            }
            targets.extend(
                values
                    .into_iter()
                    .filter(|value| !handled || matches!(value, Resolved::Assign))
                    .map(|value| (value, env)),
            );
        }
        seen.remove(&key);
        targets
    }
    fn finite_keys(
        &mut self,
        n: Node<'t>,
        env: usize,
        depth: usize,
        seen: &mut HashSet<(usize, usize)>,
    ) -> Option<Keys> {
        if depth > 16 || std::time::Instant::now() > self.deadline {
            return None;
        }
        let (n, env) = self.actual(n, env);
        if !seen.insert((n.id(), env)) {
            return None;
        }
        let result = match n.kind() {
            "string" => literal_key(n, self.index.source).map(|key| Keys {
                values: [key].into(),
                strings: true,
            }),
            "number" => text(n, self.index.source)
                .parse::<u64>()
                .ok()
                .filter(|v| *v <= 9_007_199_254_740_991)
                .map(|v| Keys {
                    values: [v.to_string()].into(),
                    strings: false,
                }),
            "template_string" => {
                let raw = text(n, self.index.source);
                (!raw.contains("${") && !raw.contains('\\')).then(|| Keys {
                    values: [raw[1..raw.len() - 1].into()].into(),
                    strings: true,
                })
            }
            "identifier" => self
                .index
                .resolve(n)
                .and_then(|id| {
                    let b = &self.index.bindings[id];
                    (b.immutable && !self.index.writes.contains(&id) && b.projection.is_none())
                        .then_some(b.value)
                        .flatten()
                })
                .and_then(|value| self.finite_keys(value, env, depth + 1, seen)),
            "ternary_expression" => {
                let left =
                    field(n, "consequence").and_then(|v| self.finite_keys(v, env, depth + 1, seen));
                let right =
                    field(n, "alternative").and_then(|v| self.finite_keys(v, env, depth + 1, seen));
                left.zip(right).and_then(|(mut a, b)| {
                    a.values.extend(b.values);
                    a.strings &= b.strings;
                    (a.values.len() <= 8).then_some(a)
                })
            }
            "binary_expression"
                if field(n, "operator").is_some_and(|v| text(v, self.index.source) == "+") =>
            {
                let left = field(n, "left").and_then(|v| self.finite_keys(v, env, depth + 1, seen));
                let right =
                    field(n, "right").and_then(|v| self.finite_keys(v, env, depth + 1, seen));
                left.zip(right).and_then(|(a, b)| {
                    if !a.strings && !b.strings {
                        return None;
                    }
                    let mut values = BTreeSet::new();
                    for x in a.values {
                        for y in &b.values {
                            if x.len() + y.len() > 80 {
                                return None;
                            }
                            values.insert(format!("{x}{y}"));
                        }
                    }
                    (values.len() <= 8).then_some(Keys {
                        values,
                        strings: true,
                    })
                })
            }
            _ => None,
        };
        seen.remove(&(n.id(), env));
        result
    }
    pub(super) fn select(&mut self, n: Node<'t>, owner: Node<'t>, w: &Work<'t>) {
        let keys =
            field(n, "index").and_then(|key| self.finite_keys(key, w.env, 0, &mut HashSet::new()));
        let record = json!({"model_version":"computed-input-selection-v1","location":self.map.point(n.start_byte()),"owner_expression":text(owner,self.index.source).chars().take(80).collect::<String>(),"key_expression":field(n,"index").map(|v|text(v,self.index.source).chars().take(80).collect::<String>()),"key_candidates":keys.as_ref().map(|k|&k.values),"source_site":{"start":self.map.point(n.start_byte()),"end":self.map.point(n.end_byte())},"property_path":w.path,"mode":if keys.is_some(){"finite_source_keys"}else{"aggregate_declared_candidates"},"scope":"Possible source keys/values. Unknown selections retain inherited properties, mutations and runtime choice as open boundaries."});
        if !self.computed_selections.contains(&record) {
            if self.computed_selections.len() < 8 {
                self.computed_selections.push(record);
            } else {
                self.source_evidence_truncated = true;
            }
        }
        if let Some(keys) = keys {
            for key in keys.values {
                let mut path = vec![key];
                path.extend(w.path.clone());
                self.push(owner, path, w.env, w.depth + 1);
            }
        } else {
            self.origin("computed_property_selection", n, &w.path);
            let mut path = vec!["[*]".into()];
            path.extend(w.path.clone());
            self.push(owner, path, w.env, w.depth + 1);
            self.boundaries.insert("Computed property choice retains aggregate candidates and unresolved heap/prototype effects".into());
        }
    }
    pub(super) fn array(&mut self, n: Node<'t>, w: &Work<'t>) {
        let Some(key) = w.path.first() else {
            self.origin("packaged_array_structure", n, &[]);
            return;
        };
        let mut cursor = n.walk();
        let mut index = 0usize;
        let mut spread = false;
        let mut matched = false;
        for child in n.children(&mut cursor) {
            if child.kind() == "," {
                index += 1;
                continue;
            }
            if !child.is_named() || child.kind() == "comment" {
                continue;
            }
            if child.kind() == "spread_element" {
                spread = true;
                if let Some(value) = child.named_child(0) {
                    let mut path = vec!["[*]".into()];
                    path.extend(w.path[1..].to_vec());
                    self.push(value, path, w.env, w.depth + 1);
                }
                self.boundaries
                    .insert("Array spread length and later element writes remain open".into());
                continue;
            }
            if key == "[*]" || spread || key.parse::<usize>().ok() == Some(index) {
                self.push(child, w.path[1..].to_vec(), w.env, w.depth + 1);
                matched = true;
            }
        }
        if !matched && !spread {
            self.origin("array_property_not_declared", n, &w.path);
            self.boundaries
                .insert("Array property is outside the declared element set".into());
        }
    }
    pub(super) fn array_pipeline(&mut self, n: Node<'t>, args: Node<'t>, w: &Work<'t>) -> bool {
        if !w
            .path
            .first()
            .is_some_and(|p| p == "[*]" || p.parse::<usize>().is_ok())
        {
            return false;
        }
        let Some(callee) = field(n, "function").map(expression) else {
            return false;
        };
        let Some(method) = property(callee, self.index.source) else {
            return false;
        };
        if !matches!(method.as_str(), "map" | "flatMap" | "filter") {
            return false;
        }
        let Some(owner) = field(callee, "object") else {
            return false;
        };
        self.boundaries.insert("Array-method route assumes native iteration; receiver overrides, callback side effects and selection remain open".into());
        if method == "filter" {
            let mut path = vec!["[*]".into()];
            path.extend(w.path[1..].to_vec());
            self.push(owner, path, w.env, w.depth + 1);
            return true;
        }
        let Some(callback) = args.named_child(0) else {
            return false;
        };
        let (callback, callback_env) = self.actual(callback, w.env);
        let values = self
            .graph
            .values(self.index, callback, 0, &mut HashSet::new());
        let mut found = false;
        for value in values.into_iter().take(4) {
            let Resolved::Node(f) = value else {
                continue;
            };
            if !function(f) {
                continue;
            }
            found = true;
            let selected = if method == "map" {
                w.path[0].clone()
            } else {
                "[*]".into()
            };
            let mut parameters = HashMap::new();
            let mut prefixes = HashMap::new();
            let mut signature = vec![];
            for position in [0, 2] {
                if let Some(id) = self.graph.parameters.get(&(f.id(), position)).copied() {
                    let prefix = if position == 0 {
                        vec![selected.clone()]
                    } else {
                        vec![]
                    };
                    parameters.insert(id, (owner, w.env));
                    prefixes.insert(id, prefix.clone());
                    signature.push((id, owner.id(), w.env, prefix));
                }
            }
            let parent = self.scope_env(f.parent().unwrap_or(f), callback_env);
            let key = (n.id(), f.id(), signature, parent);
            let env = if let Some(env) = self.context_keys.get(&key).copied() {
                self.contexts_reused += 1;
                env
            } else {
                if self.contexts.len() >= 64 {
                    self.limited = true;
                    self.boundaries.insert("Producer call-context limit".into());
                    continue;
                }
                let env = self.contexts.len();
                self.contexts.push(Context {
                    parent: Some(parent),
                    args: parameters,
                    prefixes,
                    call: None,
                    owner: Some(f),
                    receiver: None,
                });
                self.context_keys.insert(key, env);
                env
            };
            let record = json!({"model_version":"array-callback-route-v1","method":method,"location":self.map.point(n.start_byte()),"callback":self.map.point(f.start_byte()),"receiver":text(owner,self.index.source).chars().take(80).collect::<String>(),"scope":"Candidate native array callback route; overrides and side effects remain open."});
            if !self.callback_routes.contains(&record) && self.callback_routes.len() < 8 {
                self.callback_routes.push(record);
            }
            let path = if method == "flatMap" {
                w.path.clone()
            } else {
                w.path[1..].to_vec()
            };
            for value in self.graph.returns.get(&f.id()).into_iter().flatten() {
                self.push(*value, path.clone(), env, w.depth + 1);
            }
            if let Some(value) = getter_value(f) {
                self.push(value, path, env, w.depth + 1);
            }
        }
        if !found {
            self.origin("unresolved_array_callback", callback, &w.path);
        }
        true
    }
}
