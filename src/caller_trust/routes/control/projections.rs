//! Demand summaries for a producer's selected property. These retain unknown
//! heap effects and do not establish authorization or execute source code.
use super::*;
type ApiHop<'t> = (Node<'t>, usize, Node<'t>);
type ProjectionTask<'t> = (Node<'t>, Path, Vec<ApiHop<'t>>);
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Leaf<'t> {
    Parameter(usize, Path),
    Source(Node<'t>, Path),
    ComputedWrite(Node<'t>, Node<'t>, String, Path),
    Unknown(Node<'t>, Path, String),
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Dependency<'t> {
    pub leaf: Leaf<'t>,
    pub apis: Vec<ApiHop<'t>>,
}
#[derive(Clone, Default)]
pub(super) struct Projection<'t> {
    pub leaves: Vec<Dependency<'t>>,
    pub boundaries: BTreeSet<String>,
    pub truncated: bool,
}
impl<'t> Projection<'t> {
    fn record(&mut self, dependency: Dependency<'t>) {
        if let Some(existing) = self
            .leaves
            .iter_mut()
            .find(|old| old.leaf == dependency.leaf)
        {
            for hop in dependency.apis {
                if !existing.apis.contains(&hop) {
                    existing.apis.push(hop);
                }
            }
        } else {
            self.leaves.push(dependency);
        }
    }
}
impl<'t> Control<'_, 't, '_> {
    fn returned_writes(
        &mut self,
        f: Node<'t>,
        read: Node<'t>,
        path: &[String],
        apis: &[ApiHop<'t>],
        result: &mut Projection<'t>,
    ) {
        let Some((root, mut selected)) = self.owner_key(read, 0).filter(|_| !path.is_empty())
        else {
            return;
        };
        selected.extend_from_slice(path);
        let mut seen = HashSet::new();
        for key in path {
            let writes = self
                .graph
                .property_writes_by_key
                .get(key)
                .into_iter()
                .flatten()
                .filter(|(_, value)| enclosing(value.parent().unwrap_or(*value)) == f)
                .take(129)
                .copied()
                .collect::<Vec<_>>();
            if writes.len() > 128 {
                result.truncated = true;
                result
                    .boundaries
                    .insert("Returned-property write candidate limit".into());
            }
            for (owner, value) in writes.into_iter().take(128) {
                if !seen.insert(value.id()) {
                    continue;
                }
                if self.projection_steps >= 512 || std::time::Instant::now() > self.deadline {
                    result.truncated = true;
                    result
                        .boundaries
                        .insert("Producer summary work/time limit".into());
                    return;
                }
                self.projection_steps += 1;
                let assignment = value.parent().unwrap_or(value);
                if enclosing(assignment) != f || assignment.end_byte() > read.start_byte() {
                    continue;
                }
                let Some((write_root, mut written)) = self.owner_key(owner, 0) else {
                    continue;
                };
                written.push(key.clone());
                if write_root != root || !selected.starts_with(&written) {
                    continue;
                }
                result.record(Dependency {
                    apis: apis.to_vec(),
                    leaf: Leaf::Source(value, selected[written.len()..].to_vec()),
                });
                result.boundaries.insert(
                    "Returned-object writes retain branch, activation and overwrite uncertainty"
                        .into(),
                );
            }
        }
        let writes = self
            .graph
            .computed_property_writes
            .get(&f.id())
            .cloned()
            .unwrap_or_default();
        if writes.len() > 128 {
            result.truncated = true;
            result
                .boundaries
                .insert("Computed returned-write candidate limit".into());
        }
        for (owner, key, value) in writes.into_iter().take(128) {
            if self.projection_steps >= 512 || std::time::Instant::now() > self.deadline {
                result.truncated = true;
                result
                    .boundaries
                    .insert("Producer summary work/time limit".into());
                return;
            }
            self.projection_steps += 1;
            let assignment = value.parent().unwrap_or(value);
            if assignment.end_byte() > read.start_byte() {
                continue;
            }
            let Some((write_root, written)) = self.owner_key(owner, 0) else {
                continue;
            };
            if write_root != root
                || !selected.starts_with(&written)
                || selected.len() <= written.len()
            {
                continue;
            }
            result.record(Dependency {
                apis: apis.to_vec(),
                leaf: Leaf::ComputedWrite(
                    key,
                    value,
                    selected[written.len()].clone(),
                    selected[written.len() + 1..].to_vec(),
                ),
            });
            result.boundaries.insert("Computed returned-object writes retain key selection, iterator identity and overwrite uncertainty".into());
        }
    }
    pub(super) fn project(&mut self, f: Node<'t>, path: Path) -> Projection<'t> {
        if f.children(&mut f.walk()).any(|node| node.kind() == "async") {
            return Projection{leaves:vec![Dependency{leaf:Leaf::Unknown(f,path,"Async producer returns a promise; fulfillment ownership requires separate analysis".into()),apis:vec![]}],..Default::default()};
        }
        let key = (f.id(), path.clone());
        if let Some(cached) = self.projections.get(&key) {
            return cached.clone();
        }
        if !self.projecting.insert(key.clone()) {
            return Projection {
                leaves: vec![Dependency {
                    leaf: Leaf::Unknown(
                        f,
                        path,
                        "Recursive producer result needs a runtime value witness".into(),
                    ),
                    apis: vec![],
                }],
                ..Default::default()
            };
        }
        let mut result = Projection::default();
        let apis: Vec<ApiHop<'t>> = vec![];
        let mut pending: VecDeque<ProjectionTask<'t>> = VecDeque::new();
        let mut seen: HashMap<(usize, Path), Vec<ApiHop<'t>>> = HashMap::new();
        for value in self.graph.returns.get(&f.id()).into_iter().flatten() {
            pending.push_back((*value, path.clone(), vec![]));
        }
        if let Some(value) = getter_value(f) {
            pending.push_back((value, path.clone(), vec![]));
        }
        if pending.is_empty() {
            result.record(Dependency {
                apis: apis.clone(),
                leaf: Leaf::Unknown(
                    f,
                    path.clone(),
                    "Producer has no supported returned value".into(),
                ),
            });
        }
        while let Some((raw, path, apis)) = pending.pop_front() {
            if self.projection_steps >= 512 || std::time::Instant::now() > self.deadline {
                result.truncated = true;
                result
                    .boundaries
                    .insert("Producer summary work/time limit".into());
                break;
            }
            let n = expression(raw);
            if let Some(done) = seen.get_mut(&(n.id(), path.clone())) {
                if apis.iter().all(|hop| done.contains(hop)) {
                    continue;
                }
                for hop in &apis {
                    if !done.contains(hop) {
                        done.push(*hop);
                    }
                }
            } else {
                seen.insert((n.id(), path.clone()), apis.clone());
            }
            self.projection_steps += 1;
            if path.len() > 8 {
                result.record(Dependency {
                    apis: apis.clone(),
                    leaf: Leaf::Unknown(
                        n,
                        path,
                        "Producer property recursion remains unresolved".into(),
                    ),
                });
                continue;
            }
            match n.kind() {
                "identifier" => {
                    let Some(id) = self.index.resolve(n) else {
                        result.record(Dependency {
                            apis: apis.clone(),
                            leaf: Leaf::Source(n, path),
                        });
                        continue;
                    };
                    let binding = &self.index.bindings[id];
                    self.returned_writes(f, n, &path, &apis, &mut result);
                    if self.iteration_input(id).is_some() {
                        result.record(Dependency {
                            apis: apis.clone(),
                            leaf: Leaf::Source(n, path),
                        });
                        result.boundaries.insert("For-of values follow the supplied iterable; iterator replacement remains open".into());
                        continue;
                    }
                    if let Some((owner, position)) = binding.param {
                        if owner == f {
                            result.record(Dependency {
                                apis: apis.clone(),
                                leaf: Leaf::Parameter(position, path.clone()),
                            });
                            for rhs in self.graph.assignments.get(&id).into_iter().flatten() {
                                let assignment = rhs.parent().unwrap_or(*rhs);
                                if assignment.end_byte() <= n.start_byte() {
                                    pending.push_back((*rhs, path.clone(), apis.clone()));
                                }
                            }
                            continue;
                        }
                    }
                    if enclosing(binding.name) != f {
                        result.record(Dependency {
                            apis: apis.clone(),
                            leaf: Leaf::Source(n, path),
                        });
                        continue;
                    }
                    if let Some(value) = binding.value {
                        let mut next = binding.projection.iter().cloned().collect::<Path>();
                        next.extend(path.clone());
                        pending.push_back((value, next, apis.clone()));
                    }
                    for rhs in self.graph.assignments.get(&id).into_iter().flatten() {
                        if rhs.parent().is_some_and(|a| a.end_byte() <= n.start_byte()) {
                            pending.push_back((*rhs, path.clone(), apis.clone()));
                        }
                    }
                    if binding.value.is_none() && !self.graph.assignments.contains_key(&id) {
                        result.record(Dependency {
                            apis: apis.clone(),
                            leaf: Leaf::Unknown(
                                n,
                                path,
                                "Producer binding has no known value".into(),
                            ),
                        });
                    }
                }
                "member_expression" | "subscript_expression" => {
                    if let (Some(owner), Some(key)) =
                        (field(n, "object"), property(n, self.index.source))
                    {
                        let mut next = vec![key];
                        next.extend(path);
                        pending.push_back((owner, next, apis.clone()));
                    } else {
                        result.record(Dependency {
                            apis: apis.clone(),
                            leaf: Leaf::Source(n, path),
                        });
                        result.boundaries.insert("Computed producer selection follows finite keys or aggregate candidates at its caller".into());
                    }
                }
                "object" => {
                    if path.is_empty() {
                        result.record(Dependency {
                            apis: apis.clone(),
                            leaf: Leaf::Source(n, path),
                        });
                        continue;
                    }
                    let mut found = false;
                    for i in (0..n.named_child_count()).rev() {
                        let pair = n.named_child(i).unwrap();
                        if pair.kind() == "spread_element" {
                            if let Some(value) = pair.named_child(0) {
                                pending.push_back((value, path.clone(), apis.clone()));
                                result.boundaries.insert(
                                    "Producer spread precedence and mutations remain open".into(),
                                );
                            }
                            continue;
                        }
                        if field(pair, "key")
                            .and_then(|key| literal_key(key, self.index.source))
                            .as_deref()
                            == Some(path[0].as_str())
                        {
                            if let Some(value) = field(pair, "value") {
                                pending.push_back((value, path[1..].to_vec(), apis.clone()));
                                found = true;
                            }
                            break;
                        }
                    }
                    if !found {
                        result.record(Dependency{apis:apis.clone(),leaf:Leaf::Unknown(n,path.clone(),"Returned object has no declared selected property; inherited values and later writes remain open".into())});
                    }
                    // Account for source-related writes without treating them as
                    // executed or assuming an arbitrary callee leaves the heap alone.
                    if let Some(owner_key) = self.owner_key(n, 0) {
                        for (owner, _, rhs) in self
                            .graph
                            .property_writes
                            .iter()
                            .filter(|(_, key, _)| key == &path[0])
                        {
                            if self.owner_key(*owner, 0) == Some(owner_key.clone()) {
                                pending.push_back((*rhs, path[1..].to_vec(), apis.clone()));
                                result.boundaries.insert(
                                    "Returned property may be written or overwritten".into(),
                                );
                            }
                        }
                        let id = n
                            .parent()
                            .filter(|p| p.kind() == "variable_declarator")
                            .and_then(|p| field(p, "name"))
                            .and_then(|name| self.graph.binding_nodes.get(&name.id()).copied());
                        let mut aliases = id.into_iter().collect::<Vec<_>>();
                        let mut alias_seen = HashSet::new();
                        while let Some(id) = aliases.pop() {
                            if !alias_seen.insert(id) {
                                continue;
                            }
                            for reference in
                                self.graph.bound_references.get(&id).into_iter().flatten()
                            {
                                if reference.parent().is_some_and(|p| p.kind() == "arguments") {
                                    result.record(Dependency{apis:apis.clone(),leaf:Leaf::Unknown(*reference,path.clone(),"Returned owner crosses a call whose heap effects are not closed".into())});
                                    break;
                                }
                                if let Some(alias) = reference
                                    .parent()
                                    .filter(|p| {
                                        p.kind() == "variable_declarator"
                                            && field(*p, "value") == Some(*reference)
                                    })
                                    .and_then(|p| field(p, "name"))
                                    .and_then(|name| {
                                        self.graph.binding_nodes.get(&name.id()).copied()
                                    })
                                {
                                    if alias_seen.len() < 32 {
                                        aliases.push(alias);
                                    } else {
                                        result.truncated = true;
                                        result
                                            .boundaries
                                            .insert("Producer owner-alias work limit".into());
                                    }
                                }
                            }
                        }
                    }
                }
                "call_expression" => {
                    if invocations::invocation(self.index, n).is_some_and(|i| i.indirect) {
                        result.record(Dependency {
                            apis: apis.clone(),
                            leaf: Leaf::Source(n, path),
                        });
                        result.boundaries.insert("Indirect producer invocation is deferred to its caller context; native method identity remains open".into());
                        continue;
                    }
                    let Some(_args) = field(n, "arguments") else {
                        continue;
                    };
                    let mut resolved = false;
                    for callee in self.graph.callee_values(self.index, n).into_iter().take(4) {
                        if let Resolved::Node(callee) = callee {
                            if function(callee) {
                                let summary = self.project(callee, path.clone());
                                resolved = true;
                                result.truncated |= summary.truncated;
                                result.boundaries.extend(summary.boundaries);
                                let exported = !self
                                    .graph
                                    .exported_function_names(self.index, callee)
                                    .is_empty();
                                for dependency in summary.leaves {
                                    let mut chain = apis.clone();
                                    chain.extend(dependency.apis);
                                    match dependency.leaf {
                                        Leaf::Parameter(position, projection) => {
                                            if exported {
                                                chain.push((callee, position, n));
                                            }
                                            if let Some((argument, mut prefix)) =
                                                invocations::supplied(self.index, n, position)
                                            {
                                                prefix.extend(projection);
                                                pending.push_back((argument, prefix, chain));
                                            } else {
                                                result.record(Dependency{leaf:Leaf::Unknown(n,projection,"Omitted producer argument has no supplied object".into()),apis:chain});
                                            }
                                        }
                                        Leaf::Source(value, projection) => {
                                            pending.push_back((value, projection, chain))
                                        }
                                        Leaf::ComputedWrite(..) => result.record(Dependency {
                                            leaf: Leaf::Source(n, path.clone()),
                                            apis: chain,
                                        }),
                                        leaf => result.record(Dependency { leaf, apis: chain }),
                                    }
                                }
                            }
                        }
                    }
                    if !resolved {
                        let mut nodes = field(n, "function").into_iter().collect::<Vec<_>>();
                        let mut local = false;
                        let mut inspected = HashSet::new();
                        while let Some(value) = nodes.pop() {
                            if !inspected.insert(value.id()) || inspected.len() > 64 {
                                continue;
                            }
                            if value.kind() == "identifier" {
                                if let Some(id) = self.index.resolve(value) {
                                    let b = &self.index.bindings[id];
                                    if b.param.is_some_and(|(owner, _)| owner == f) {
                                        local = true;
                                        break;
                                    }
                                    if b.immutable {
                                        if let Some(value) = b.value {
                                            nodes.push(value);
                                        }
                                    }
                                }
                            }
                            for i in 0..value.named_child_count() {
                                nodes.push(value.named_child(i).unwrap());
                            }
                        }
                        if local {
                            result.record(Dependency {
                                apis: apis.clone(),
                                leaf: Leaf::Source(n, path),
                            });
                            result.boundaries.insert("Callback return follows the supplied source function when resolvable; replacements remain open".into());
                        } else {
                            result.record(Dependency {
                                apis: apis.clone(),
                                leaf: Leaf::Unknown(
                                    n,
                                    path,
                                    "Producer callback/method return has no closed summary".into(),
                                ),
                            });
                        }
                    }
                }
                "ternary_expression" => {
                    for branch in ["consequence", "alternative"] {
                        if let Some(value) = field(n, branch) {
                            pending.push_back((value, path.clone(), apis.clone()));
                        }
                    }
                }
                "binary_expression" => {
                    let op = field(n, "operator").map(|n| text(n, self.index.source));
                    if matches!(op, Some("||" | "&&" | "??")) {
                        for side in ["left", "right"] {
                            if let Some(value) = field(n, side) {
                                pending.push_back((value, path.clone(), apis.clone()));
                            }
                        }
                    } else {
                        result.record(Dependency {
                            apis: apis.clone(),
                            leaf: Leaf::Unknown(
                                n,
                                path,
                                "Computed primitive producer result remains unresolved".into(),
                            ),
                        });
                    }
                }
                "assignment_expression" => {
                    if let Some(value) = field(n, "right") {
                        pending.push_back((value, path, apis.clone()));
                    }
                }
                "string"
                | "number"
                | "true"
                | "false"
                | "null"
                | "function_expression"
                | "arrow_function" => result.record(Dependency {
                    apis: apis.clone(),
                    leaf: Leaf::Source(n, path),
                }),
                _ => result.record(Dependency {
                    apis: apis.clone(),
                    leaf: Leaf::Unknown(
                        n,
                        path,
                        "Producer return shape is outside the supported projection subset".into(),
                    ),
                }),
            }
        }
        let mut unique = vec![];
        for leaf in result.leaves {
            if !unique.contains(&leaf) {
                unique.push(leaf);
            }
        }
        result.leaves = unique;
        self.projecting.remove(&key);
        self.projections.insert(key, result.clone());
        result
    }
}
