//! Candidate test inputs from source reads. These never establish authorization.
use super::*;

fn callee_property(call: Node<'_>, source: &str) -> Option<String> {
    let mut callee = unwrap(field(call, "function")?);
    if callee.kind() == "sequence_expression" {
        callee = callee.named_child(callee.named_child_count().checked_sub(1)?)?;
    }
    routes::property(callee, source)
}

impl<'t, 's> Index<'t, 's> {
    fn query_references(&self, value: Node<'t>) -> Vec<Node<'t>> {
        let mut reads = vec![value];
        for (id, binding) in self.bindings.iter().enumerate() {
            if binding.value == Some(value)
                && binding.projection.is_none()
                && binding.immutable
                && !self.writes.contains(&id)
            {
                reads.extend(
                    self.refs
                        .get(text(binding.name, self.source))
                        .into_iter()
                        .flatten()
                        .filter(|node| self.resolve(**node) == Some(id))
                        .copied()
                        .take(64),
                );
            }
        }
        reads
    }

    pub(super) fn query_input_shape(&self, query: Node<'t>, map: &SourceMap) -> (bool, Vec<Value>) {
        let mut parsed = vec![];
        for reference in self.query_references(query) {
            let Some(args) = reference
                .parent()
                .filter(|n| n.kind() == "arguments" && n.named_child(0) == Some(reference))
            else {
                continue;
            };
            let Some(call) = args.parent().filter(|n| n.kind() == "call_expression") else {
                continue;
            };
            let Some(callee) = field(call, "function") else {
                continue;
            };
            if text(callee, self.source) == "JSON.parse"
                && field(callee, "object").is_some_and(|object| self.resolve(object).is_none())
            {
                parsed.push(call);
            }
        }
        let json_input = !parsed.is_empty();
        let mut fields = vec![];
        let mut supplied = BTreeSet::new();
        for value in parsed {
            for reference in self.query_references(value) {
                if let Some(member) = reference
                    .parent()
                    .filter(|n| field(*n, "object") == Some(reference))
                {
                    if let Some(name) = routes::property(member, self.source) {
                        self.push_query_field(&mut fields, &name, member, None, map);
                    }
                }
                for (id, binding) in self
                    .bindings
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| b.value == Some(reference))
                {
                    if let Some(name) = &binding.projection {
                        self.push_query_field(&mut fields, name, binding.name, Some(id), map);
                    }
                }
                let Some(args) = reference
                    .parent()
                    .filter(|n| n.kind() == "arguments" && n.named_child(1) == Some(reference))
                else {
                    continue;
                };
                let Some(call) = args
                    .parent()
                    .filter(|n| callee_property(*n, self.source).as_deref() == Some("provide"))
                else {
                    continue;
                };
                if let Some(key) = field(call, "arguments")
                    .and_then(|n| n.named_child(0))
                    .and_then(|n| routes::literal_key(n, self.source))
                {
                    supplied.insert(key);
                }
            }
        }
        // A same-file provide/inject pair supplies candidate destructuring keys.
        // Matching spelling is insufficient for provenance; this is test data only.
        for (id, binding) in self
            .bindings
            .iter()
            .enumerate()
            .filter(|(_, b)| b.projection.is_some())
        {
            let Some(call) = binding
                .value
                .filter(|n| callee_property(*n, self.source).as_deref() == Some("inject"))
            else {
                continue;
            };
            let Some(key) = field(call, "arguments")
                .and_then(|n| n.named_child(0))
                .and_then(|n| routes::literal_key(n, self.source))
            else {
                continue;
            };
            if supplied.contains(&key) {
                self.push_query_field(
                    &mut fields,
                    binding.projection.as_ref().unwrap(),
                    binding.name,
                    Some(id),
                    map,
                );
            }
        }
        (json_input, fields)
    }

    fn push_query_field(
        &self,
        fields: &mut Vec<Value>,
        name: &str,
        node: Node<'t>,
        binding: Option<usize>,
        map: &SourceMap,
    ) {
        if fields.len() >= 12
            || name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
            || matches!(name, "__proto__" | "constructor" | "prototype")
            || fields.iter().any(|f| f["name"] == name)
        {
            return;
        }
        let timer = binding.is_some_and(|id| {
            self.refs
                .get(text(self.bindings[id].name, self.source))
                .into_iter()
                .flatten()
                .any(|reference| {
                    if self.resolve(*reference) != Some(id) {
                        return false;
                    }
                    let Some(args) = reference.parent().filter(|n| {
                        n.kind() == "arguments" && n.named_child(1) == Some(*reference)
                    }) else {
                        return false;
                    };
                    args.parent()
                        .and_then(|n| field(n, "function"))
                        .is_some_and(|callee| {
                            matches!(text(callee, self.source), "setTimeout" | "setInterval")
                                && self.resolve(callee).is_none()
                        })
                })
        });
        fields.push(json!({"name":name,"value_kind":if timer {"timer_delay"} else {"text"},"source_site":{"start":map.point(node.start_byte()),"end":map.point(node.end_byte())}}));
    }
}
