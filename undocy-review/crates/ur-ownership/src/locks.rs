//! Lock-order deadlock (`CONC-001`) and Rust async guard-across-await (`CONC-002`) analysis.
//!
//! Uses an explicit heap scope stack and held-lock stack to model RAII block-scoped
//! guards and explicit `drop` / `.release()` calls deterministically without recursion.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ur_core::types::{Finding, GraphCycle, Language, Pillar, Severity, Span};
use ur_core::uir::{ScopeKind, UirFunction, UirModule, UirOp};

use crate::{is_nested_item_scope, make_fingerprint};

/// Rule identifier for AB-BA lock-order deadlock cycles.
pub(crate) const RULE_LOCK_DEADLOCK: &str = "CONC-001";

/// Rule identifier for Rust lock guards held across `.await`.
pub(crate) const RULE_GUARD_ACROSS_AWAIT: &str = "CONC-002";

/// Active lexical scope entry tracked alongside held locks.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct ScopeFrame {
    kind: ScopeKind,
    depth: u32,
    scope_id: usize,
}

/// Lock currently held on the function's active execution stack.
#[derive(Clone, Debug, Eq, PartialEq)]
struct HeldLock {
    target: String,
    guard_var: Option<String>,
    lock_kind: String,
    scope_id: usize,
    span: Span,
}

/// Iterative RAII-aware lock stack for a single function's flat [`UirOp`] stream.
struct LockTracker {
    /// Stack of active lexical scopes; index `0` is the synthetic function root frame.
    scopes: Vec<ScopeFrame>,
    /// Monotonically increasing identifier guaranteeing that popped scopes strictly dominate
    /// any nested scopes created inside them.
    next_scope_id: usize,
    /// Currently held locks in acquisition order.
    held: Vec<HeldLock>,
}

impl LockTracker {
    fn new() -> Self {
        Self {
            scopes: vec![ScopeFrame {
                kind: ScopeKind::Function,
                depth: 0,
                scope_id: 0,
            }],
            next_scope_id: 1,
            held: Vec::new(),
        }
    }

    fn current_scope_id(&self) -> usize {
        self.scopes.last().map_or(0, |f| f.scope_id)
    }

    fn enter_scope(&mut self, kind: ScopeKind, depth: u32) {
        let scope_id = self.next_scope_id;
        self.next_scope_id = self.next_scope_id.saturating_add(1);
        self.scopes.push(ScopeFrame {
            kind,
            depth,
            scope_id,
        });
    }

    fn exit_scope(&mut self, kind: ScopeKind, depth: u32) {
        // Never pop the synthetic root frame at index 0.
        if self.scopes.len() <= 1 {
            return;
        }
        // Prefer exact `(kind, depth)` match from innermost frame; fall back to `kind`
        // so hand-crafted IR with unaligned depth numbers still respects block RAII.
        let match_pos = self.scopes[1..]
            .iter()
            .rposition(|f| f.kind == kind && f.depth == depth)
            .or_else(|| self.scopes[1..].iter().rposition(|f| f.kind == kind))
            .map(|offset| offset + 1);

        let Some(pos) = match_pos else {
            return;
        };
        let popped_root_id = self.scopes[pos].scope_id;
        self.scopes.truncate(pos);
        // Any lock acquired in the popped scope or a nested scope has `scope_id >= popped_root_id`.
        self.held.retain(|lock| lock.scope_id < popped_root_id);
    }

    fn acquire(&mut self, target: &str, lock_kind: &str, guard_var: Option<&str>, span: &Span) {
        let norm_target = target.trim();
        if norm_target.is_empty() {
            return;
        }
        let norm_guard = guard_var
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self.held.push(HeldLock {
            target: norm_target.to_string(),
            guard_var: norm_guard,
            lock_kind: lock_kind.trim().to_string(),
            scope_id: self.current_scope_id(),
            span: span.clone(),
        });
    }

    fn release(&mut self, target: &str) {
        let norm = target.trim();
        if norm.is_empty() {
            return;
        }
        // Match guard variable first (e.g. `drop(guard)`), falling back to lock name
        // (e.g. `lock.release()`), searching LIFO to mirror Rust drop order.
        let idx = self
            .held
            .iter()
            .rposition(|lock| lock.guard_var.as_deref() == Some(norm))
            .or_else(|| self.held.iter().rposition(|lock| lock.target == norm));
        if let Some(pos) = idx {
            self.held.remove(pos);
        }
    }
}

/// Collects sorted, deduplicated lock-ordering edges `(held_lock, acquired_lock)` and
/// the first observed source span for each edge across `modules`.
#[allow(clippy::type_complexity)]
pub(crate) fn collect_lock_edges_from_modules<'a>(
    modules: impl IntoIterator<Item = &'a UirModule>,
) -> (Vec<(String, String)>, BTreeMap<(String, String), Span>) {
    let mut edge_spans: BTreeMap<(String, String), Span> = BTreeMap::new();

    for module in modules {
        for func in &module.functions {
            let ops = module.function_ops(func);
            collect_function_lock_edges(module, func, ops, &mut edge_spans);
        }
    }

    let edges = edge_spans.keys().cloned().collect();
    (edges, edge_spans)
}

/// Scopes local parameter, `self.<field>`, `Self::*`, and locally declared lock names
/// by file/module/type context so unrelated files sharing bare names (`a`, `b`) never
/// collide in the workspace-wide deadlock graph. Qualified paths and unscoped global/static
/// names remain shared so real cross-file global lock cycles are still detected.
fn canonical_lock_key(
    module: &UirModule,
    func: &UirFunction,
    local_decls: &BTreeSet<&str>,
    raw_target: &str,
) -> String {
    let target = raw_target.trim();
    if target.is_empty() {
        return String::new();
    }
    if let Some(rest) = target.strip_prefix("Self::") {
        return match func.parent_type.as_deref() {
            Some(ty) if !ty.is_empty() => format!("{}::{ty}::{rest}", module.path),
            _ => format!("{}::{target}", module.path),
        };
    }
    if target.contains("::") {
        return target.to_string();
    }
    if let Some(field) = target.strip_prefix("self.") {
        return match func.parent_type.as_deref() {
            Some(ty) if !ty.is_empty() => format!("{}::{ty}.{field}", module.path),
            _ => format!("{}::self.{field}", module.path),
        };
    }
    let root = target.split('.').next().unwrap_or(target);
    let is_param = func.params.iter().any(|p| p.name == root);
    let is_local = local_decls.contains(root);
    if is_param || is_local {
        return format!("{}::{target}", module.path);
    }
    target.to_string()
}

/// Records lock-ordering edges for one function, skipping nested item definitions
/// (which are analyzed under their own [`UirFunction`] entries).
fn collect_function_lock_edges(
    module: &UirModule,
    func: &UirFunction,
    ops: &[UirOp],
    edge_spans: &mut BTreeMap<(String, String), Span>,
) {
    let local_decls: BTreeSet<&str> = ops
        .iter()
        .filter_map(|op| match op {
            UirOp::Assign {
                target,
                is_decl: true,
                ..
            } => {
                let t = target.trim();
                let is_upper_static = !t.is_empty()
                    && t.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
                (!t.is_empty() && !is_upper_static).then_some(t)
            }
            _ => None,
        })
        .collect();
    let mut tracker = LockTracker::new();
    let mut skip_depth: usize = 0;

    for (idx, op) in ops.iter().enumerate() {
        if skip_depth > 0 {
            match op {
                UirOp::ScopeEnter { .. } => skip_depth += 1,
                UirOp::ScopeExit { .. } => skip_depth -= 1,
                _ => {}
            }
            continue;
        }

        if idx > 0
            && let UirOp::ScopeEnter { kind, .. } = op
            && is_nested_item_scope(*kind)
        {
            skip_depth = 1;
            continue;
        }

        match op {
            UirOp::ScopeEnter { kind, depth, .. } => {
                // Skip re-pushing the function's own outermost frame if present at index 0.
                if idx == 0 && *kind == ScopeKind::Function {
                    tracker.scopes[0].depth = *depth;
                } else {
                    tracker.enter_scope(*kind, *depth);
                }
            }
            UirOp::ScopeExit { kind, depth, .. } => {
                tracker.exit_scope(*kind, *depth);
            }
            UirOp::LockAcquire {
                target,
                lock_kind,
                guard_var,
                span,
            } => {
                let scoped_target = canonical_lock_key(module, func, &local_decls, target);
                if !scoped_target.is_empty() {
                    for held in &tracker.held {
                        if held.target != scoped_target {
                            let edge = (held.target.clone(), scoped_target.clone());
                            edge_spans.entry(edge).or_insert_with(|| span.clone());
                        }
                    }
                    tracker.acquire(&scoped_target, lock_kind, guard_var.as_deref(), span);
                }
            }
            UirOp::LockRelease { target, .. } => {
                let scoped_target = canonical_lock_key(module, func, &local_decls, target);
                // Match guard variable first using raw target name, falling back to scoped lock key.
                let idx = tracker
                    .held
                    .iter()
                    .rposition(|lock| lock.guard_var.as_deref() == Some(target.trim()))
                    .or_else(|| {
                        tracker
                            .held
                            .iter()
                            .rposition(|lock| lock.target == scoped_target)
                    });
                if let Some(pos) = idx {
                    tracker.held.remove(pos);
                }
            }
            _ => {}
        }
    }
}

/// Converts Tarjan SCC deadlock cycles into Critical `CONC-001` findings.
pub(crate) fn build_deadlock_findings(
    cycles: &[GraphCycle],
    edge_spans: &BTreeMap<(String, String), Span>,
) -> Vec<Finding> {
    let mut findings = Vec::with_capacity(cycles.len());

    for cycle in cycles {
        if cycle.nodes.is_empty() {
            continue;
        }
        let anchor_span = cycle
            .edges
            .iter()
            .find_map(|edge| edge_spans.get(edge).cloned())
            .unwrap_or_else(|| Span::synthetic("", 1));

        let trace = format_cycle_trace(&cycle.nodes, &cycle.edges);
        let edge_summary = cycle
            .edges
            .iter()
            .map(|edge| match edge_spans.get(edge) {
                Some(sp) => format!("{} -> {} ({}:{})", edge.0, edge.1, sp.file, sp.start_line),
                None => format!("{} -> {}", edge.0, edge.1),
            })
            .collect::<Vec<_>>()
            .join(", ");

        let remediation = match &cycle.recommended_cut {
            Some(cut) => format!(
                "Enforce a single global lock-acquisition order across all functions, or release `{}` before acquiring `{}` to break cycle {}.",
                cut.from, cut.to, cycle.scc_id
            ),
            None => format!(
                "Enforce a single global lock-acquisition order across all functions to break cycle {}.",
                cycle.scc_id
            ),
        };

        let fp_edges = cycle
            .edges
            .iter()
            .map(|(a, b)| format!("{a}->{b}"))
            .collect::<Vec<_>>()
            .join(";");
        let fp_nodes = cycle.nodes.join(",");
        let fingerprint = make_fingerprint(RULE_LOCK_DEADLOCK, &[&fp_nodes, &fp_edges]);

        findings.push(Finding {
            fingerprint,
            rule_id: RULE_LOCK_DEADLOCK.to_string(),
            pillar: Pillar::Correctness,
            severity: Severity::Critical,
            title: "Potential AB-BA lock-order deadlock cycle".to_string(),
            message: format!(
                "Lock-order cycle {} detected ({trace}). Conflicting acquisitions: {edge_summary}.",
                cycle.scc_id
            ),
            span: anchor_span,
            symbol: Some(cycle.nodes.join(", ")),
            snippet: trace,
            taint_trace: None,
            tags: vec![
                "concurrency".to_string(),
                "deadlock".to_string(),
                "lock-order".to_string(),
            ],
            remediation: Some(remediation),
        });
    }

    findings
}

/// Finds a deterministic shortest elementary cycle starting at `nodes[0]` for readable reporting.
fn format_cycle_trace(nodes: &[String], edges: &[(String, String)]) -> String {
    let Some(start) = nodes.first() else {
        return String::new();
    };
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (from, to) in edges {
        adj.entry(from.as_str()).or_default().push(to.as_str());
    }
    for neighbors in adj.values_mut() {
        neighbors.sort_unstable();
        neighbors.dedup();
    }

    // Iterative BFS finds the shortest closed walk from `start` back to `start`.
    let mut queue: VecDeque<(&str, Vec<&str>)> = VecDeque::new();
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    if let Some(first_neighbors) = adj.get(start.as_str()) {
        for &next in first_neighbors {
            if next == start.as_str() {
                return format!("{start} -> {start}");
            }
            if visited.insert(next) {
                queue.push_back((next, vec![start.as_str(), next]));
            }
        }
    }

    while let Some((curr, path)) = queue.pop_front() {
        let Some(neighbors) = adj.get(curr) else {
            continue;
        };
        for &next in neighbors {
            if next == start.as_str() {
                let mut closed = path;
                closed.push(start.as_str());
                return closed.join(" -> ");
            }
            if visited.insert(next) {
                let mut next_path = path.clone();
                next_path.push(next);
                queue.push_back((next, next_path));
            }
        }
    }

    // Fallback if edges did not form a path from `start` back to itself.
    let mut fallback = nodes.to_vec();
    fallback.push(start.clone());
    fallback.join(" -> ")
}

/// Detects Rust `async` functions holding a lock guard across an `.await` suspension point.
pub(crate) fn analyze_async_lock_awaits(func: &UirFunction, ops: &[UirOp]) -> Vec<Finding> {
    if func.language != Language::Rust || !func.is_async {
        return Vec::new();
    }

    let mut tracker = LockTracker::new();
    let mut skip_depth: usize = 0;
    let mut findings = Vec::new();

    for (idx, op) in ops.iter().enumerate() {
        if skip_depth > 0 {
            match op {
                UirOp::ScopeEnter { .. } => skip_depth += 1,
                UirOp::ScopeExit { .. } => skip_depth -= 1,
                _ => {}
            }
            continue;
        }

        if idx > 0
            && let UirOp::ScopeEnter { kind, .. } = op
            && is_nested_item_scope(*kind)
        {
            skip_depth = 1;
            continue;
        }

        match op {
            UirOp::ScopeEnter { kind, depth, .. } => {
                if idx == 0 && *kind == ScopeKind::Function {
                    tracker.scopes[0].depth = *depth;
                } else {
                    tracker.enter_scope(*kind, *depth);
                }
            }
            UirOp::ScopeExit { kind, depth, .. } => {
                tracker.exit_scope(*kind, *depth);
            }
            UirOp::LockAcquire {
                target,
                lock_kind,
                guard_var,
                span,
            } => {
                tracker.acquire(target, lock_kind, guard_var.as_deref(), span);
            }
            UirOp::LockRelease { target, .. } => {
                tracker.release(target);
            }
            UirOp::Await { expr, span, .. } => {
                for held in &tracker.held {
                    let guard_desc = match &held.guard_var {
                        Some(var) => format!("guard `{var}`"),
                        None => "unnamed guard".to_string(),
                    };
                    let line_str = span.start_line.to_string();
                    let guard_key = held.guard_var.as_deref().unwrap_or("");
                    let fingerprint = make_fingerprint(
                        RULE_GUARD_ACROSS_AWAIT,
                        &[
                            &span.file,
                            &line_str,
                            &func.qualified_name,
                            &held.target,
                            guard_key,
                        ],
                    );
                    let snippet = format!("await {expr} (holding {guard_desc} on {})", held.target);

                    findings.push(Finding {
                        fingerprint,
                        rule_id: RULE_GUARD_ACROSS_AWAIT.to_string(),
                        pillar: Pillar::Correctness,
                        severity: Severity::High,
                        title: "Lock guard held across .await point".to_string(),
                        message: format!(
                            "Lock {guard_desc} (`{}`) acquired via `{}` on `{}` at line {} is held across `.await` on `{expr}` in async function `{}`.",
                            held.target,
                            held.lock_kind,
                            held.target,
                            held.span.start_line,
                            func.qualified_name
                        ),
                        span: span.clone(),
                        symbol: Some(func.qualified_name.clone()),
                        snippet,
                        taint_trace: None,
                        tags: vec![
                            "concurrency".to_string(),
                            "async".to_string(),
                            "lock".to_string(),
                            "rust".to_string(),
                        ],
                        remediation: Some(
                            "Release or drop the lock guard before awaiting (explicit `drop(guard)` or shrink its lexical block), or use an async-aware lock when holding across `.await` is required."
                                .to_string(),
                        ),
                    });
                }
            }
            _ => {}
        }
    }

    findings
}
