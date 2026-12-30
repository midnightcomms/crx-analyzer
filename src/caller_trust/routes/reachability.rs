//! Reverse call checkpoints. These describe possible calls, not authorized input.
use super::*;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

fn entry(f: Node<'_>, call: Option<Node<'_>>, depth: usize, map: &SourceMap) -> Option<Value> {
    let body = field(f, "body")?;
    let first = if body.kind() == "statement_block" {
        (0..body.named_child_count())
            .filter_map(|i| body.named_child(i))
            .find(|n| {
                !matches!(n.kind(), "function_declaration" | "empty_statement")
                    && !(n.kind() == "expression_statement"
                        && n.named_child(0).is_some_and(|v| v.kind() == "string"))
            })?
    } else {
        body
    };
    Some(
        json!({"model_version":"caller-entry-monitor-v1","role":if depth==0{"reviewed_function"}else{"source_caller"},"call_depth":depth,
        "source_site":{"start":map.point(first.start_byte()),"end":map.point(first.end_byte())},"function_header":{"start":map.point(f.start_byte()),"end":map.point(body.start_byte())},"function_range":{"start":map.point(f.start_byte()),"end":map.point(f.end_byte())},"call_site":call.map(|c|json!({"start":map.point(c.start_byte()),"end":map.point(c.end_byte())})),
        "scope":"Function entry only. Later calls and input ownership need separate evidence."}),
    )
}

impl<'t> Routes<'t> {
    pub(super) fn reachability(
        &self,
        index: &Index<'t, '_>,
        target: Node<'t>,
        calls: &[Node<'t>],
        map: &SourceMap,
    ) -> (Value, Vec<Value>) {
        let deadline = Instant::now() + Duration::from_millis(180);
        let previous_work = self.evaluations.replace(0);
        let mut queue = VecDeque::from([(target, 0usize, None, false)]);
        let mut seen = HashSet::new();
        let mut nodes = vec![];
        let mut edges = vec![];
        let mut recipes = vec![];
        let mut stop = BTreeSet::new();
        let mut queries = 0usize;
        while let Some((f, depth, call, setup_path)) = queue.pop_front() {
            if !function(f) || !seen.insert(f.id()) {
                continue;
            }
            if nodes.len() >= 128 || Instant::now() >= deadline || self.evaluations.get() > 30_000 {
                stop.insert("Upstream trace budget reached");
                break;
            }
            if let Some(mut recipe) = entry(f, call, depth, map) {
                if setup_path {
                    recipe["role"] = json!("callback_setup");
                    recipe["call_depth"] = Value::Null;
                    recipe["setup_site"] = recipe["call_site"].take();
                    recipe["scope"]=json!("Callback setup path entered. Registration, callback execution and caller authorization are separate.");
                }
                recipes.push(recipe);
            }
            let stored_boundaries = || {
                self.reference_audits
                    .borrow()
                    .get(&f.id())
                    .map(|a| a["open_boundaries"].clone())
                    .unwrap_or_else(|| json!([]))
            };
            let cached = self.caller_cache.borrow().get(&f.id()).cloned();
            let (parents, bounded, boundaries) = if depth == 0 {
                (
                    calls.to_vec(),
                    self.reference_audits
                        .borrow()
                        .get(&f.id())
                        .is_some_and(|a| a["truncated"] == true),
                    stored_boundaries(),
                )
            } else if let Some(cached) = cached {
                // Only completed queries enter the cache. Semantic caller
                // boundaries stay open but are not traversal-limit failures.
                (cached.calls, false, stored_boundaries())
            } else if queries < 64 {
                queries += 1;
                // This diagnostic query must not replace the input audit or its
                // callback summaries with a shorter, separately budgeted walk.
                let audit = self.reference_audits.borrow().get(&f.id()).cloned();
                let callbacks = self.callback_inputs.borrow().get(&f.id()).cloned();
                let q = self.query_until(index, f, map, deadline);
                let result = (q.calls.clone(), q.truncated, json!(q.boundaries));
                match audit {
                    Some(value) => {
                        self.reference_audits.borrow_mut().insert(f.id(), value);
                    }
                    None => {
                        self.reference_audits.borrow_mut().remove(&f.id());
                    }
                }
                match callbacks {
                    Some(value) => {
                        self.callback_inputs.borrow_mut().insert(f.id(), value);
                    }
                    None => {
                        self.callback_inputs.borrow_mut().remove(&f.id());
                    }
                }
                result
            } else {
                stop.insert("Upstream caller-query limit reached");
                (vec![], true, json!(["Upstream caller-query limit reached"]))
            };
            nodes.push(json!({"function":map.point(f.start_byte()),"depth":depth,"callers":parents.len(),"query_bounded":bounded,"open_boundaries":boundaries}));
            if setup_path {
                nodes.last_mut().unwrap()["relationship"] = json!("callback_setup");
            }
            if bounded {
                stop.insert("An upstream caller query is incomplete");
            }
            if depth >= 24 {
                if !parents.is_empty() {
                    stop.insert("Upstream depth limit reached");
                }
                continue;
            }
            let mut owners = HashSet::new();
            for parent in &parents {
                let owner = enclosing(*parent);
                if !function(owner) {
                    continue;
                }
                if edges.len() < 512 {
                    edges.push(json!({"callee":map.point(f.start_byte()),"caller":map.point(owner.start_byte()),"call_site":map.point(parent.start_byte()),"expression":text(*parent,index.source).chars().take(120).collect::<String>(),"depth":depth+1}));
                } else {
                    stop.insert("Upstream edge sample reached its limit");
                }
                if owners.insert(owner.id()) {
                    if owners.len() <= 32 {
                        queue.push_back((owner, depth + 1, Some(*parent), setup_path));
                    } else {
                        stop.insert("Upstream caller sample reached its limit");
                    }
                }
            }
            for setup in self
                .callback_setups
                .borrow()
                .get(&f.id())
                .into_iter()
                .flatten()
                .take(8)
            {
                let owner = enclosing(*setup);
                if function(owner) && owner != f {
                    if edges.len() < 512 {
                        edges.push(json!({"kind":"callback_setup","callee":map.point(f.start_byte()),"setup_owner":map.point(owner.start_byte()),"setup_site":map.point(setup.start_byte()),"expression":text(*setup,index.source).chars().take(120).collect::<String>(),"call_observed":false}));
                    } else {
                        stop.insert("Upstream edge sample reached its limit");
                    }
                    queue.push_back((owner, depth + 1, Some(*setup), true));
                }
            }
        }
        self.evaluations.set(previous_work);
        // Keep the existing four-monitor allowance: target, one near caller,
        // and two farther checkpoints. No extra Chrome pause budget is added.
        let mut selected = vec![];
        for recipe in recipes.iter().take(2) {
            selected.push(recipe.clone());
        }
        if let Some(setup) = recipes.iter().rev().find(|r| r["role"] == "callback_setup") {
            if !selected.contains(setup) {
                selected.push(setup.clone());
            }
        }
        for recipe in recipes.iter().rev() {
            if selected.len() >= 4 {
                break;
            }
            if !selected.contains(recipe) {
                selected.push(recipe.clone());
            }
        }
        (
            json!({"model_version":"caller-reachability-v1","functions":nodes,"edges":edges,"queries":queries,"truncated":!stop.is_empty(),"stop_reasons":stop,"scope":"Possible upstream calls in this file. Entries, branches and input control are tested separately."}),
            selected,
        )
    }
}
