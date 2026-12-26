//! Intraprocedural path-sensitive `i128` interval, bounds, and nullability verifier.
//!
//! Runs iteratively over each function's flat [`UirOp`] slice using explicit heap
//! scope stacks and bounded loop widening so deeply nested code never overflows
//! the call stack and every loop terminates deterministically.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::{
    EffectFlags, EffectSummary, Finding, Language, Pillar, ScopeKind, Severity, Span, TypeKind,
    UirFunction, UirModule, UirOp, WorkspaceIr,
};
use ur_effects::resolve_callee_effects;
use ur_sha256::sha256_str;

use crate::guard::{
    CmpOp, GuardAtom, GuardCond, canonical_len_key, eval_expr_interval, extract_call_callee,
    extract_container_literal_len, extract_len_operand, extract_python_attr_bases, is_dotted_ident,
    is_non_empty_container_literal, is_non_null_literal, is_none_literal, is_rust_some_expr,
    normalize_expr, parse_for_range, parse_guard_atom, parse_guard_cond, parse_prefix_conjuncts,
    root_var_name, split_top_level_bool, strip_outer_parens,
};
use crate::interval::{Interval, MAX_WIDENING_ITERS, Nullability};

/// Rule identifier for division or modulo by zero.
pub const RULE_DIV_BY_ZERO: &str = "INV-DIV-001";

/// Rule identifier for out-of-bounds or negative container indexing.
pub const RULE_INDEX_OOB: &str = "INV-IDX-001";

/// Rule identifier for unguarded `Option` / `None` dereference.
pub const RULE_NULL_DEREF: &str = "INV-NULL-001";

/// Hard per-function cap on extra loop-widening replays to prevent exponential
/// blowup on deeply nested loops while still converging typical loops.
const MAX_LOOP_REPLAYS_PER_FN: usize = 64;

/// Runs intraprocedural invariant verification across all modules in `ir`.
///
/// Findings are deterministically deduplicated and sorted by
/// `(span.file, span.start_line, span.start_col, rule_id, fingerprint)`.
#[must_use]
pub fn analyze_workspace_invariants(
    ir: &WorkspaceIr,
    effects: &EffectSummary,
    max_widening_iters: usize,
) -> Vec<Finding> {
    let mut findings: BTreeMap<DedupKey, Finding> = BTreeMap::new();
    for module in ir.modules.values() {
        for finding in analyze_module_invariants(module, effects, max_widening_iters) {
            insert_finding(&mut findings, finding);
        }
    }
    finalize_findings(findings)
}

/// Runs intraprocedural invariant verification on all functions within `module`.
///
/// Uses `effects` via [`ur_effects::resolve_callee_effects`] to track cross-file
/// `EffectFlags::RETURNS_OPTIONAL` results across assignments and dereferences.
/// Loop widening iterates at most `max_widening_iters.clamp(1, MAX_WIDENING_ITERS)`.
#[must_use]
pub fn analyze_module_invariants(
    module: &UirModule,
    effects: &EffectSummary,
    max_widening_iters: usize,
) -> Vec<Finding> {
    let widen_limit = max_widening_iters.clamp(1, MAX_WIDENING_ITERS);
    let mut findings: BTreeMap<DedupKey, Finding> = BTreeMap::new();
    let module_consts = collect_module_const_collections(module);

    for func in &module.functions {
        let ops = module.function_ops(func);
        analyze_function(
            module,
            func,
            ops,
            &module_consts,
            effects,
            widen_limit,
            &mut findings,
        );
    }

    finalize_findings(findings)
}

/// Immutable non-empty module-level constant collections safe to seed into function entries.
#[derive(Default)]
struct ModuleConstCollections {
    exact_lens: BTreeMap<String, usize>,
    non_zero_len_keys: BTreeSet<String>,
}

/// Collects non-empty top-level constant collections (`_SPINNER = ["|", "/", "-", "\\"]`,
/// tuples, non-empty strings, dicts/sets) that are never reassigned or mutated in `module`.
fn collect_module_const_collections(module: &UirModule) -> ModuleConstCollections {
    let mut in_fn = vec![false; module.ops.len()];
    for func in &module.functions {
        if func.op_start <= func.op_end && func.op_end <= module.ops.len() {
            for flag in &mut in_fn[func.op_start..func.op_end] {
                *flag = true;
            }
        }
    }

    let mut assign_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut mutated: BTreeSet<String> = BTreeSet::new();
    for op in &module.ops {
        match op {
            UirOp::Assign { target, .. } => {
                let norm = normalize_expr(target);
                if is_dotted_ident(&norm) {
                    *assign_counts.entry(norm).or_insert(0) += 1;
                }
            }
            UirOp::Call {
                is_method: true,
                receiver: Some(recv),
                callee,
                ..
            } => {
                let short = callee.rsplit('.').next().unwrap_or(callee.as_str());
                if matches!(
                    short,
                    "clear"
                        | "push"
                        | "append"
                        | "extend"
                        | "insert"
                        | "pop"
                        | "remove"
                        | "truncate"
                        | "resize"
                        | "update"
                        | "setdefault"
                        | "popitem"
                ) {
                    mutated.insert(normalize_expr(recv));
                }
            }
            _ => {}
        }
    }

    let mut out = ModuleConstCollections::default();
    let mut depth = 0usize;
    for (idx, op) in module.ops.iter().enumerate() {
        match op {
            UirOp::ScopeEnter { .. } => depth = depth.saturating_add(1),
            UirOp::ScopeExit { .. } => depth = depth.saturating_sub(1),
            UirOp::Assign {
                target, value_expr, ..
            } if !in_fn[idx] && depth == 0 => {
                let norm = normalize_expr(target);
                if !is_dotted_ident(&norm)
                    || assign_counts.get(&norm).copied().unwrap_or(0) > 1
                    || mutated.contains(&norm)
                {
                    continue;
                }
                if let Some(len) = extract_container_literal_len(value_expr, module.language)
                    && len > 0
                {
                    out.exact_lens.insert(norm.clone(), len);
                    out.non_zero_len_keys.insert(canonical_len_key(&norm));
                } else if is_non_empty_container_literal(value_expr, module.language) {
                    out.non_zero_len_keys.insert(canonical_len_key(&norm));
                }
            }
            _ => {}
        }
    }
    out
}

type DedupKey = (String, String, u32, u32, String);

fn dedup_key(f: &Finding) -> DedupKey {
    // Deduplicate `INV-IDX-001` per line/symbol so repeated guarded reads like
    // `bytes[idx - 1] ... || bytes[idx - 1] ...` on one line never double-emit.
    let col = if f.rule_id == RULE_INDEX_OOB {
        0
    } else {
        f.span.start_col
    };
    (
        f.rule_id.clone(),
        f.span.file.clone(),
        f.span.start_line,
        col,
        f.symbol.clone().unwrap_or_default(),
    )
}

fn insert_finding(map: &mut BTreeMap<DedupKey, Finding>, finding: Finding) {
    let key = dedup_key(&finding);
    if let Some(existing) = map.get(&key) {
        if existing.severity >= finding.severity {
            return;
        }
    }
    map.insert(key, finding);
}

fn finalize_findings(map: BTreeMap<DedupKey, Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = map.into_values().collect();
    out.sort_by(|a, b| {
        a.span
            .file
            .cmp(&b.span.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.span.start_col.cmp(&b.span.start_col))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    out
}

/// Reduced-product abstract state combining intervals, exact non-zero facts,
/// container lengths, symbolic length bounds, and nullability.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct FlowState {
    intervals: BTreeMap<String, Interval>,
    /// Variables proven `!= 0` even when their interval convex hull spans zero (e.g. `[-5, 5]`).
    non_zero: BTreeSet<String>,
    /// Known exact lengths for arrays/lists/vectors keyed by normalized variable name.
    container_lens: BTreeMap<String, usize>,
    /// Symbolic upper bounds: `index_var -> { containers where index_var < container.len() }`.
    bounded_indices: BTreeMap<String, BTreeSet<String>>,
    nullability: BTreeMap<String, Nullability>,
}

impl FlowState {
    fn from_params(func: &UirFunction, module_consts: &ModuleConstCollections) -> Self {
        let mut state = Self::default();
        let param_names: BTreeSet<&str> = func.params.iter().map(|p| p.name.as_str()).collect();
        for (name, &len) in &module_consts.exact_lens {
            if !param_names.contains(name.as_str()) {
                state.container_lens.insert(name.clone(), len);
            }
        }
        for len_key in &module_consts.non_zero_len_keys {
            let is_shadowed = extract_len_operand(len_key)
                .is_some_and(|name| param_names.contains(name.as_str()));
            if !is_shadowed {
                state.non_zero.insert(len_key.clone());
            }
        }
        for param in &func.params {
            if param_is_optional(
                func.language,
                param.type_hint.as_ref(),
                param.default_value.as_deref(),
            ) {
                state
                    .nullability
                    .insert(param.name.clone(), Nullability::MaybeNull);
            }
        }
        state
    }

    fn interval_of(&self, var: &str) -> Interval {
        self.intervals
            .get(var)
            .copied()
            .unwrap_or(Interval::Unknown)
    }

    fn nullability_of(&self, var: &str) -> Nullability {
        self.nullability
            .get(var)
            .copied()
            .unwrap_or(Nullability::Unknown)
    }

    fn eval_expr(&self, expr: &str) -> Interval {
        eval_expr_interval(expr, &|name| self.interval_of(name), &|container| {
            self.container_lens.get(container).copied()
        })
    }

    /// Returns `var`'s current interval, intersecting canonical `len()` keys with
    /// known container lengths or the non-negative domain `[0, i128::MAX]`.
    fn len_key_base_interval(&self, var: &str) -> Interval {
        if let Some(container) = extract_len_operand(var) {
            let domain = match self.container_lens.get(&container) {
                Some(&len) => Interval::const_val(len as i128),
                None => Interval::non_negative(),
            };
            self.interval_of(var).meet(&domain)
        } else {
            self.interval_of(var)
        }
    }

    fn is_non_zero(&self, expr: &str) -> bool {
        let norm = normalize_expr(expr);
        if self.non_zero.contains(&norm) {
            return true;
        }
        if let Some(container) = extract_len_operand(&norm) {
            if self.non_zero.contains(&canonical_len_key(&container)) {
                return true;
            }
            if let Some(&len) = self.container_lens.get(&container) {
                return len > 0;
            }
        }
        false
    }

    fn is_index_bounded(&self, container: &str, index: &str) -> bool {
        self.bounded_indices
            .get(index)
            .is_some_and(|set| set.contains(container))
    }

    /// Removes derived facts invalidated when `target` is overwritten or mutated.
    fn invalidate_var(&mut self, target: &str) {
        let len_key = canonical_len_key(target);
        self.intervals.remove(target);
        self.intervals.remove(&len_key);
        self.non_zero.remove(target);
        self.non_zero.remove(&len_key);
        self.container_lens.remove(target);
        self.bounded_indices.remove(target);
        for set in self.bounded_indices.values_mut() {
            set.remove(target);
        }
        self.bounded_indices.retain(|_, set| !set.is_empty());
        self.nullability.remove(target);
    }

    fn apply_atoms(&mut self, atoms: &[GuardAtom]) {
        for atom in atoms {
            self.apply_atom(atom);
        }
    }

    fn apply_atom(&mut self, atom: &GuardAtom) {
        match atom {
            GuardAtom::NonZero(var) => {
                self.non_zero.insert(var.clone());
                let narrowed = self.len_key_base_interval(var).narrow_ne_zero();
                if narrowed != Interval::Unknown {
                    self.intervals.insert(var.clone(), narrowed);
                }
            }
            GuardAtom::IsZero(var) => {
                self.non_zero.remove(var);
                self.intervals.insert(var.clone(), Interval::const_val(0));
            }
            GuardAtom::CmpConst { var, op, value } => {
                let cur = self.len_key_base_interval(var);
                let next = match op {
                    CmpOp::Eq => cur.narrow_eq(*value),
                    CmpOp::Ne => {
                        if *value == 0 {
                            self.non_zero.insert(var.clone());
                            cur.narrow_ne_zero()
                        } else {
                            cur
                        }
                    }
                    CmpOp::Lt => cur.narrow_lt(*value),
                    CmpOp::Le => cur.narrow_le(*value),
                    CmpOp::Gt => cur.narrow_gt(*value),
                    CmpOp::Ge => cur.narrow_ge(*value),
                };
                if next != Interval::Unknown {
                    self.intervals.insert(var.clone(), next);
                }
                if !next.contains_zero() {
                    self.non_zero.insert(var.clone());
                }
                // `len(xs) > 0` / `len(xs) >= 1` implies `xs.len()` is non-zero.
                if let Some(container) = extract_len_operand(var) {
                    let key = canonical_len_key(&container);
                    if matches!(
                        (op, *value),
                        (CmpOp::Gt, v) if v >= 0
                    ) || matches!((op, *value), (CmpOp::Ge, v) if v >= 1)
                        || (*op == CmpOp::Ne && *value == 0)
                    {
                        self.non_zero.insert(key);
                    }
                }
            }
            GuardAtom::LtLen { index, container }
            | GuardAtom::LeLenMinusOne { index, container } => {
                self.bounded_indices
                    .entry(index.clone())
                    .or_default()
                    .insert(container.clone());
                if let Some(&len) = self.container_lens.get(container) {
                    let cur = self.interval_of(index);
                    let next = match atom {
                        GuardAtom::LtLen { .. } => cur.narrow_lt(len as i128),
                        _ if len > 0 => cur.narrow_le((len - 1) as i128),
                        _ => Interval::Empty,
                    };
                    if next != Interval::Unknown {
                        self.intervals.insert(index.clone(), next);
                    }
                }
            }
            GuardAtom::GeLen { index, container } => {
                if let Some(set) = self.bounded_indices.get_mut(index) {
                    set.remove(container);
                }
                if let Some(&len) = self.container_lens.get(container) {
                    let next = self.interval_of(index).narrow_ge(len as i128);
                    if next != Interval::Unknown {
                        self.intervals.insert(index.clone(), next);
                    }
                }
            }
            GuardAtom::NonNull(var) | GuardAtom::LetSomeBinding { binding: var } => {
                self.nullability.insert(var.clone(), Nullability::NonNull);
            }
            GuardAtom::IsNull(var) => {
                self.nullability.insert(var.clone(), Nullability::Null);
            }
            GuardAtom::ForRange {
                var,
                lo,
                hi,
                bounded_container,
            } => {
                self.invalidate_var(var);
                if let Some(hi_val) = hi {
                    let iv = Interval::range(*lo, *hi_val);
                    self.intervals.insert(var.clone(), iv);
                    if !iv.contains_zero() {
                        self.non_zero.insert(var.clone());
                    }
                } else if let Some(container) = bounded_container {
                    if *lo >= 0 {
                        self.bounded_indices
                            .entry(var.clone())
                            .or_default()
                            .insert(container.clone());
                    }
                    let iv = match self.container_lens.get(container).copied() {
                        Some(0) => Interval::Empty,
                        Some(len) => Interval::range(*lo, (len - 1) as i128),
                        None => Interval::range(*lo, i128::MAX),
                    };
                    self.intervals.insert(var.clone(), iv);
                    if !iv.contains_zero() {
                        self.non_zero.insert(var.clone());
                    }
                }
            }
            GuardAtom::PyTruthy(var) => {
                self.nullability.insert(var.clone(), Nullability::NonNull);
                self.non_zero.insert(var.clone());
                let narrowed = self.interval_of(var).narrow_ne_zero();
                if narrowed != Interval::Unknown {
                    self.intervals.insert(var.clone(), narrowed);
                }
            }
            GuardAtom::PyFalsy(_) => {
                // Falsy in Python can be `None`, `0`, `""`, or `[]`, so do not force `Null` or `0`.
            }
        }
    }

    fn join(&self, other: &Self) -> Self {
        let mut intervals = BTreeMap::new();
        for key in self.intervals.keys().chain(other.intervals.keys()) {
            if intervals.contains_key(key) {
                continue;
            }
            let joined = self.interval_of(key).join(&other.interval_of(key));
            if joined != Interval::Unknown {
                intervals.insert(key.clone(), joined);
            }
        }

        let non_zero = self
            .non_zero
            .intersection(&other.non_zero)
            .cloned()
            .collect();

        let mut container_lens = BTreeMap::new();
        for (k, &v1) in &self.container_lens {
            if other.container_lens.get(k) == Some(&v1) {
                container_lens.insert(k.clone(), v1);
            }
        }

        let mut bounded_indices = BTreeMap::new();
        for (k, s1) in &self.bounded_indices {
            if let Some(s2) = other.bounded_indices.get(k) {
                let inter: BTreeSet<String> = s1.intersection(s2).cloned().collect();
                if !inter.is_empty() {
                    bounded_indices.insert(k.clone(), inter);
                }
            }
        }

        let mut nullability = BTreeMap::new();
        for key in self.nullability.keys().chain(other.nullability.keys()) {
            if nullability.contains_key(key) {
                continue;
            }
            let joined = self.nullability_of(key).join(other.nullability_of(key));
            if joined != Nullability::Unknown {
                nullability.insert(key.clone(), joined);
            }
        }

        Self {
            intervals,
            non_zero,
            container_lens,
            bounded_indices,
            nullability,
        }
    }

    /// Widens `self` (prior loop header) with `next` (end-of-body state).
    fn widen_with(&self, next: &Self) -> Self {
        let mut intervals = BTreeMap::new();
        for key in self.intervals.keys().chain(next.intervals.keys()) {
            if intervals.contains_key(key) {
                continue;
            }
            let widened = next.interval_of(key).widen(&self.interval_of(key));
            if widened != Interval::Unknown {
                intervals.insert(key.clone(), widened);
            }
        }

        let non_zero = self
            .non_zero
            .intersection(&next.non_zero)
            .cloned()
            .collect();

        let mut container_lens = BTreeMap::new();
        for (k, &v1) in &self.container_lens {
            if next.container_lens.get(k) == Some(&v1) {
                container_lens.insert(k.clone(), v1);
            }
        }

        let mut bounded_indices = BTreeMap::new();
        for (k, s1) in &self.bounded_indices {
            if let Some(s2) = next.bounded_indices.get(k) {
                let inter: BTreeSet<String> = s1.intersection(s2).cloned().collect();
                if !inter.is_empty() {
                    bounded_indices.insert(k.clone(), inter);
                }
            }
        }

        let mut nullability = BTreeMap::new();
        for key in self.nullability.keys().chain(next.nullability.keys()) {
            if nullability.contains_key(key) {
                continue;
            }
            let joined = self.nullability_of(key).join(next.nullability_of(key));
            if joined != Nullability::Unknown {
                nullability.insert(key.clone(), joined);
            }
        }

        Self {
            intervals,
            non_zero,
            container_lens,
            bounded_indices,
            nullability,
        }
    }
}

#[derive(Clone, Debug)]
struct PendingBranch {
    kind: String,
    guard: GuardCond,
    for_atom: Option<GuardAtom>,
}

#[derive(Clone, Debug)]
struct PendingElse {
    entry_state: FlowState,
    /// Accumulated state of all prior non-terminating `if` / `elif` arms.
    then_joined: Option<FlowState>,
    guard: GuardCond,
}

enum ScopeFrame {
    Root {
        pending_branch: Option<PendingBranch>,
        pending_else: Option<PendingElse>,
    },
    If {
        entry_state: FlowState,
        guard: GuardCond,
        prior_then_joined: Option<FlowState>,
        terminated: bool,
        pending_branch: Option<PendingBranch>,
        pending_else: Option<PendingElse>,
    },
    Else {
        prior_then_joined: Option<FlowState>,
        terminated: bool,
        pending_branch: Option<PendingBranch>,
        pending_else: Option<PendingElse>,
    },
    Loop {
        enter_idx: usize,
        exit_idx: Option<usize>,
        iter: usize,
        limit: usize,
        pre_loop_state: FlowState,
        header_state: FlowState,
        guard: GuardCond,
        for_atom: Option<GuardAtom>,
        header_branch_at_next_op: bool,
        terminated: bool,
        pending_branch: Option<PendingBranch>,
        pending_else: Option<PendingElse>,
    },
    Match {
        entry_state: FlowState,
        pending_branch: Option<PendingBranch>,
        pending_else: Option<PendingElse>,
    },
    Other {
        kind: ScopeKind,
        terminated: bool,
        pending_branch: Option<PendingBranch>,
        pending_else: Option<PendingElse>,
    },
}

impl ScopeFrame {
    fn pending_branch_mut(&mut self) -> &mut Option<PendingBranch> {
        match self {
            Self::Root { pending_branch, .. }
            | Self::If { pending_branch, .. }
            | Self::Else { pending_branch, .. }
            | Self::Loop { pending_branch, .. }
            | Self::Match { pending_branch, .. }
            | Self::Other { pending_branch, .. } => pending_branch,
        }
    }

    fn pending_else_mut(&mut self) -> &mut Option<PendingElse> {
        match self {
            Self::Root { pending_else, .. }
            | Self::If { pending_else, .. }
            | Self::Else { pending_else, .. }
            | Self::Loop { pending_else, .. }
            | Self::Match { pending_else, .. }
            | Self::Other { pending_else, .. } => pending_else,
        }
    }

    fn mark_terminated(&mut self) {
        match self {
            Self::If { terminated, .. }
            | Self::Else { terminated, .. }
            | Self::Loop { terminated, .. }
            | Self::Other { terminated, .. } => *terminated = true,
            Self::Root { .. } | Self::Match { .. } => {}
        }
    }

    fn matches_exit(&self, kind: ScopeKind) -> bool {
        match self {
            Self::Root { .. } => false,
            Self::If { .. } => kind == ScopeKind::If,
            Self::Else { .. } => kind == ScopeKind::Else,
            Self::Loop { .. } => kind == ScopeKind::Loop,
            Self::Match { .. } => kind == ScopeKind::Match,
            Self::Other { kind: k, .. } => *k == kind,
        }
    }
}

fn analyze_function(
    module: &UirModule,
    func: &UirFunction,
    ops: &[UirOp],
    module_consts: &ModuleConstCollections,
    effects: &EffectSummary,
    widen_limit: usize,
    findings: &mut BTreeMap<DedupKey, Finding>,
) {
    if ops.is_empty() {
        return;
    }

    let exit_map = build_matching_exit_map(ops);
    let mut state = FlowState::from_params(func, module_consts);
    let mut frames = vec![ScopeFrame::Root {
        pending_branch: None,
        pending_else: None,
    }];
    let mut skip_next_branch = false;
    let mut active_cond_guard: Option<(Span, Vec<GuardAtom>)> = None;
    let mut replay_budget = MAX_LOOP_REPLAYS_PER_FN;

    let mut pc = 0usize;
    while pc < ops.len() {
        let op = &ops[pc];

        // Clear active condition short-circuit guard once execution moves past its span.
        if let Some((ref cspan, _)) = active_cond_guard {
            if !spans_overlap(cspan, op.span()) {
                active_cond_guard = None;
            }
        }

        // Flush a pending `if` / `elif` join before any op that does not open `Else` / `elif`.
        let is_else_enter = matches!(
            op,
            UirOp::ScopeEnter {
                kind: ScopeKind::Else,
                ..
            }
        );
        let is_elif_enter = matches!(
            op,
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                ..
            }
        ) && ops
            .get(pc + 1)
            .is_some_and(|next| matches!(next, UirOp::BranchCond { kind, .. } if kind == "elif"));

        if !is_else_enter && !is_elif_enter {
            flush_pending_else(frames.last_mut(), &mut state);
        }

        match op {
            UirOp::BranchCond {
                kind, cond, span, ..
            } => {
                if skip_next_branch {
                    skip_next_branch = false;
                    pc += 1;
                    continue;
                }
                let guard = parse_guard_cond(cond, module.language);
                let for_atom = if kind == "for" || kind == "async for" {
                    parse_for_range(cond)
                } else {
                    None
                };
                let prefix = parse_prefix_conjuncts(cond, module.language);
                merge_cond_guard(&mut active_cond_guard, span, prefix);
                if let Some(top) = frames.last_mut() {
                    *top.pending_branch_mut() = Some(PendingBranch {
                        kind: kind.clone(),
                        guard,
                        for_atom,
                    });
                }
            }
            UirOp::ScopeEnter { kind, .. } => {
                // Python emits `ScopeEnter` before `BranchCond`; peek one op ahead to unify.
                let mut branch = frames
                    .last_mut()
                    .and_then(|top| top.pending_branch_mut().take());
                let mut peeked_branch = false;
                if branch.is_none()
                    && matches!(kind, ScopeKind::If | ScopeKind::Loop)
                    && let Some(UirOp::BranchCond {
                        kind: bkind,
                        cond,
                        span,
                        ..
                    }) = ops.get(pc + 1)
                {
                    let guard = parse_guard_cond(cond, module.language);
                    let for_atom = if bkind == "for" || bkind == "async for" {
                        parse_for_range(cond)
                    } else {
                        None
                    };
                    let prefix = parse_prefix_conjuncts(cond, module.language);
                    merge_cond_guard(&mut active_cond_guard, span, prefix);
                    branch = Some(PendingBranch {
                        kind: bkind.clone(),
                        guard,
                        for_atom,
                    });
                    skip_next_branch = true;
                    peeked_branch = true;
                }

                match kind {
                    ScopeKind::If => {
                        let is_elif = branch.as_ref().is_some_and(|b| b.kind == "elif");
                        let (entry_state, prior_then_joined) = if is_elif {
                            if let Some(pe) =
                                frames.last_mut().and_then(|t| t.pending_else_mut().take())
                            {
                                let mut base = pe.entry_state;
                                base.apply_atoms(&pe.guard.false_atoms());
                                (base, pe.then_joined)
                            } else {
                                (state.clone(), None)
                            }
                        } else {
                            // Clear any stale `pending_else` from a previous standalone `if`.
                            if let Some(pe) =
                                frames.last_mut().and_then(|t| t.pending_else_mut().take())
                            {
                                apply_unpaired_if_exit(pe, &mut state);
                            }
                            (state.clone(), None)
                        };

                        let guard = branch.map(|b| b.guard).unwrap_or_default();
                        state = entry_state.clone();
                        state.apply_atoms(guard.true_atoms());
                        frames.push(ScopeFrame::If {
                            entry_state,
                            guard,
                            prior_then_joined,
                            terminated: false,
                            pending_branch: None,
                            pending_else: None,
                        });
                    }
                    ScopeKind::Else => {
                        let (else_entry, prior_then_joined) = if let Some(pe) =
                            frames.last_mut().and_then(|t| t.pending_else_mut().take())
                        {
                            let mut base = pe.entry_state;
                            base.apply_atoms(&pe.guard.false_atoms());
                            (base, pe.then_joined)
                        } else {
                            (state.clone(), None)
                        };
                        state = else_entry;
                        frames.push(ScopeFrame::Else {
                            prior_then_joined,
                            terminated: false,
                            pending_branch: None,
                            pending_else: None,
                        });
                    }
                    ScopeKind::Loop => {
                        let pre_loop_state = state.clone();
                        let guard = branch.as_ref().map(|b| b.guard.clone()).unwrap_or_default();
                        let for_atom = branch.and_then(|b| b.for_atom);
                        let header_state = pre_loop_state.clone();
                        let exit_idx = exit_map.get(pc).copied().flatten();
                        if let Some(ref atom) = for_atom {
                            state.apply_atom(atom);
                        }
                        state.apply_atoms(guard.true_atoms());
                        frames.push(ScopeFrame::Loop {
                            enter_idx: pc,
                            exit_idx,
                            iter: 0,
                            limit: widen_limit,
                            pre_loop_state,
                            header_state,
                            guard,
                            for_atom,
                            header_branch_at_next_op: peeked_branch,
                            terminated: false,
                            pending_branch: None,
                            pending_else: None,
                        });
                    }
                    ScopeKind::Match => {
                        frames.push(ScopeFrame::Match {
                            entry_state: state.clone(),
                            pending_branch: None,
                            pending_else: None,
                        });
                    }
                    other => {
                        frames.push(ScopeFrame::Other {
                            kind: *other,
                            terminated: false,
                            pending_branch: None,
                            pending_else: None,
                        });
                    }
                }
            }
            UirOp::ScopeExit { kind, .. } => {
                // Flush any unresolved `pending_else` inside the closing scope before exiting it.
                flush_pending_else(frames.last_mut(), &mut state);

                if !frames.last().is_some_and(|top| top.matches_exit(*kind)) {
                    pc += 1;
                    continue;
                }
                let Some(frame) = frames.pop() else {
                    pc += 1;
                    continue;
                };

                match frame {
                    ScopeFrame::If {
                        entry_state,
                        guard,
                        prior_then_joined,
                        terminated,
                        ..
                    } => {
                        let then_joined = if terminated {
                            prior_then_joined
                        } else {
                            Some(match prior_then_joined {
                                Some(prev) => prev.join(&state),
                                None => state.clone(),
                            })
                        };
                        let pe = PendingElse {
                            entry_state: entry_state.clone(),
                            then_joined,
                            guard: guard.clone(),
                        };
                        // If no `else` follows, restoring negated guard for terminating `if`
                        // happens right here (and flush_pending_else joins non-terminating paths).
                        state = entry_state;
                        if terminated {
                            state.apply_atoms(&guard.false_atoms());
                        }
                        if let Some(parent) = frames.last_mut() {
                            *parent.pending_else_mut() = Some(pe);
                        }
                    }
                    ScopeFrame::Else {
                        prior_then_joined,
                        terminated,
                        ..
                    } => {
                        let else_state = if terminated {
                            None
                        } else {
                            Some(state.clone())
                        };
                        match (prior_then_joined, else_state) {
                            (Some(t), Some(e)) => state = t.join(&e),
                            (Some(t), None) => state = t,
                            (None, Some(e)) => state = e,
                            (None, None) => {
                                if let Some(parent) = frames.last_mut() {
                                    parent.mark_terminated();
                                }
                            }
                        }
                    }
                    ScopeFrame::Loop {
                        enter_idx,
                        exit_idx,
                        mut iter,
                        limit,
                        pre_loop_state,
                        header_state,
                        guard,
                        for_atom,
                        header_branch_at_next_op,
                        terminated,
                        ..
                    } => {
                        let next_header = if terminated {
                            header_state.clone()
                        } else {
                            header_state.widen_with(&state)
                        };
                        if next_header != header_state
                            && iter.saturating_add(1) < limit
                            && replay_budget > 0
                            && exit_idx == Some(pc)
                        {
                            replay_budget -= 1;
                            iter += 1;
                            let mut next_body_state = next_header.clone();
                            if let Some(ref atom) = for_atom {
                                next_body_state.apply_atom(atom);
                            }
                            next_body_state.apply_atoms(guard.true_atoms());
                            state = next_body_state;
                            frames.push(ScopeFrame::Loop {
                                enter_idx,
                                exit_idx,
                                iter,
                                limit,
                                pre_loop_state,
                                header_state: next_header,
                                guard,
                                for_atom,
                                header_branch_at_next_op,
                                terminated: false,
                                pending_branch: None,
                                pending_else: None,
                            });
                            skip_next_branch = header_branch_at_next_op;
                            pc = enter_idx + 1;
                            continue;
                        }

                        // Exit loop conservatively: join pre-loop (0 iterations) with widened state.
                        let mut post_loop = next_header;
                        post_loop.apply_atoms(&guard.false_atoms());
                        state = pre_loop_state.join(&post_loop);
                    }
                    ScopeFrame::Match { entry_state, .. } => {
                        state = entry_state.join(&state);
                    }
                    ScopeFrame::Other { .. } | ScopeFrame::Root { .. } => {}
                }
            }
            UirOp::Assert { cond, .. } => {
                let guard = parse_guard_cond(cond, module.language);
                state.apply_atoms(guard.true_atoms());
            }
            UirOp::Return { expr, span } => {
                if module.language == Language::Python
                    && let Some(e) = expr
                {
                    let eff_state = effective_state(&state, &active_cond_guard, span);
                    check_python_attr_derefs_sc(&eff_state, e, module.language, span, findings);
                    // Guard lowered Compare/BinOp/Call ops belonging to this return expression.
                    let prefix = parse_prefix_conjuncts(e, module.language);
                    merge_cond_guard(&mut active_cond_guard, span, prefix);
                }
                if let Some(top) = frames.last_mut() {
                    top.mark_terminated();
                }
            }
            UirOp::Raise { expr, span, .. } => {
                if module.language == Language::Python
                    && let Some(e) = expr
                {
                    let eff_state = effective_state(&state, &active_cond_guard, span);
                    check_python_attr_derefs_sc(&eff_state, e, module.language, span, findings);
                    let prefix = parse_prefix_conjuncts(e, module.language);
                    merge_cond_guard(&mut active_cond_guard, span, prefix);
                }
                if let Some(top) = frames.last_mut() {
                    top.mark_terminated();
                }
            }
            UirOp::Assign {
                target,
                value_expr,
                is_decl,
                span,
                ..
            } => {
                let norm_target = normalize_expr(target);
                let eff_state = effective_state(&state, &active_cond_guard, span);

                if module.language == Language::Python {
                    // Check dotted assignment targets before activating any RHS short-circuit guard.
                    if norm_target.contains('.') {
                        check_python_attr_derefs_sc(
                            &eff_state,
                            &norm_target,
                            module.language,
                            span,
                            findings,
                        );
                    }
                    check_python_attr_derefs_sc(
                        &eff_state,
                        value_expr,
                        module.language,
                        span,
                        findings,
                    );
                    let prefix = parse_prefix_conjuncts(value_expr, module.language);
                    merge_cond_guard(&mut active_cond_guard, span, prefix);
                }

                // Compound assignments (`x += 1`, `x -= 5`, `a /= b`) emit `Assign { target: x, value_expr: rhs }`
                // immediately followed by `BinOp { op, lhs: x, rhs, result_var: Some(x) }`.
                // Skip overwriting `x` here so the following `BinOp` computes `old_x op rhs`.
                let is_compound_pair = !*is_decl
                    && ops.get(pc + 1).is_some_and(|next| {
                        matches!(
                            next,
                            UirOp::BinOp {
                                lhs,
                                rhs,
                                result_var: Some(rv),
                                ..
                            } if normalize_expr(rv) == norm_target
                                && normalize_expr(lhs) == norm_target
                                && normalize_expr(rhs) == normalize_expr(value_expr)
                        )
                    });

                if !is_compound_pair && is_dotted_ident(&norm_target) {
                    apply_assignment(module, effects, &mut state, &norm_target, value_expr);
                }
            }
            UirOp::BinOp {
                op,
                lhs,
                rhs,
                result_var,
                span,
            } => {
                let eff_state = effective_state(&state, &active_cond_guard, span);

                if module.language == Language::Python {
                    check_python_attr_derefs_sc(&eff_state, lhs, module.language, span, findings);
                    check_python_attr_derefs_sc(&eff_state, rhs, module.language, span, findings);
                }

                if matches!(op.as_str(), "/" | "//" | "%") {
                    check_div_by_zero(module, &eff_state, op, lhs, rhs, span, findings);
                }

                if let Some(rv) = result_var {
                    let norm_rv = normalize_expr(rv);
                    if is_dotted_ident(&norm_rv) {
                        let lhs_iv = state.eval_expr(lhs);
                        let rhs_iv = state.eval_expr(rhs);
                        let new_iv = match op.as_str() {
                            "+" => lhs_iv.add(&rhs_iv),
                            "-" => lhs_iv.sub(&rhs_iv),
                            "*" => lhs_iv.mul(&rhs_iv),
                            _ => Interval::Unknown,
                        };
                        state.invalidate_var(&norm_rv);
                        if new_iv != Interval::Unknown {
                            state.intervals.insert(norm_rv.clone(), new_iv);
                        }
                        if !new_iv.contains_zero() {
                            state.non_zero.insert(norm_rv);
                        }
                    }
                }
            }
            UirOp::Index {
                target,
                index,
                span,
                ..
            } => {
                let eff_state = effective_state(&state, &active_cond_guard, span);
                if module.language == Language::Python {
                    check_python_null_deref_target(&eff_state, target, "subscript", span, findings);
                }
                check_index_bounds(module, &eff_state, target, index, span, findings);
            }
            UirOp::Call {
                callee,
                receiver,
                args,
                result_var,
                is_method,
                span,
                ..
            } => {
                let eff_state = effective_state(&state, &active_cond_guard, span);
                let is_assert_call = ops
                    .get(pc + 1)
                    .is_some_and(|next| matches!(next, UirOp::Assert { .. }));

                if module.language == Language::Python && !is_assert_call {
                    if *is_method && let Some(recv) = receiver {
                        let short = callee.rsplit('.').next().unwrap_or(callee.as_str());
                        if !matches!(short, "is_some" | "is_none") {
                            check_python_null_deref_target(
                                &eff_state,
                                recv,
                                "method call",
                                span,
                                findings,
                            );
                        }
                    }
                    for arg in args {
                        check_python_attr_derefs_sc(
                            &eff_state,
                            arg,
                            module.language,
                            span,
                            findings,
                        );
                    }
                }

                // Track container mutations that alter or invalidate known lengths.
                if *is_method && let Some(recv) = receiver {
                    let norm_recv = normalize_expr(recv);
                    let short = callee.rsplit('.').next().unwrap_or(callee.as_str());
                    match short {
                        "clear" => {
                            let len_key = canonical_len_key(&norm_recv);
                            state.intervals.remove(&len_key);
                            state.non_zero.remove(&len_key);
                            for set in state.bounded_indices.values_mut() {
                                set.remove(&norm_recv);
                            }
                            state.bounded_indices.retain(|_, set| !set.is_empty());
                            state.container_lens.insert(norm_recv, 0);
                        }
                        "push" | "append" | "extend" | "insert" | "pop" | "remove" | "truncate"
                        | "resize" => {
                            let len_key = canonical_len_key(&norm_recv);
                            state.container_lens.remove(&norm_recv);
                            state.intervals.remove(&len_key);
                            state.non_zero.remove(&len_key);
                            for set in state.bounded_indices.values_mut() {
                                set.remove(&norm_recv);
                            }
                            state.bounded_indices.retain(|_, set| !set.is_empty());
                        }
                        _ => {}
                    }
                }

                // Update `result_var` from `vec![...]` lengths and cross-file optional effects.
                if let Some(rv) = result_var {
                    let norm_rv = normalize_expr(rv);
                    if is_dotted_ident(&norm_rv) {
                        if callee == "vec!" {
                            let len = if args.len() == 1 && args[0].contains(';') {
                                extract_container_literal_len(
                                    &format!("vec![{}]", args[0]),
                                    module.language,
                                )
                            } else {
                                Some(args.iter().filter(|a| !a.trim().is_empty()).count())
                            };
                            if let Some(n) = len {
                                state.container_lens.insert(norm_rv.clone(), n);
                            }
                            state.nullability.insert(norm_rv, Nullability::NonNull);
                        } else if call_returns_optional(
                            effects,
                            &module.path,
                            module.language,
                            callee,
                            receiver.as_deref(),
                            *is_method,
                        ) {
                            state.nullability.insert(norm_rv, Nullability::MaybeNull);
                        }
                    }
                }
            }
            UirOp::UnwrapOrDeref { kind, target, span } => {
                let eff_state = effective_state(&state, &active_cond_guard, span);
                check_unwrap_or_deref(module, effects, &eff_state, kind, target, span, findings);
            }
            UirOp::Compare { lhs, rhs, span, .. } => {
                if module.language == Language::Python {
                    let eff_state = effective_state(&state, &active_cond_guard, span);
                    check_python_attr_derefs_sc(&eff_state, lhs, module.language, span, findings);
                    check_python_attr_derefs_sc(&eff_state, rhs, module.language, span, findings);
                }
            }
            UirOp::Await { .. }
            | UirOp::LockAcquire { .. }
            | UirOp::LockRelease { .. }
            | UirOp::ResourceAcquire { .. }
            | UirOp::ResourceRelease { .. }
            | UirOp::ExceptHandler { .. }
            | UirOp::UnsafeOp { .. }
            | UirOp::GlobalMut { .. }
            | UirOp::SpawnTask { .. }
            | UirOp::Suppression { .. }
            | UirOp::StringLit { .. } => {}
        }

        pc += 1;
    }
}

fn flush_pending_else(frame: Option<&mut ScopeFrame>, state: &mut FlowState) {
    if let Some(pe) = frame.and_then(|top| top.pending_else_mut().take()) {
        apply_unpaired_if_exit(pe, state);
    }
}

fn apply_unpaired_if_exit(pe: PendingElse, state: &mut FlowState) {
    let mut fallthrough = pe.entry_state;
    fallthrough.apply_atoms(&pe.guard.false_atoms());
    match pe.then_joined {
        Some(then_state) => *state = then_state.join(&fallthrough),
        None => *state = fallthrough,
    }
}

fn merge_cond_guard(
    active_cond_guard: &mut Option<(Span, Vec<GuardAtom>)>,
    span: &Span,
    prefix: Vec<GuardAtom>,
) {
    if prefix.is_empty() {
        return;
    }
    if let Some((cspan, atoms)) = active_cond_guard
        && spans_overlap(cspan, span)
    {
        for atom in prefix {
            if !atoms.contains(&atom) {
                atoms.push(atom);
            }
        }
        return;
    }
    *active_cond_guard = Some((span.clone(), prefix));
}

/// Returns a state enriched with earlier `&&` / `and` guard clauses when inside the same span.
fn effective_state(
    base: &FlowState,
    active_cond_guard: &Option<(Span, Vec<GuardAtom>)>,
    op_span: &Span,
) -> FlowState {
    if let Some((cspan, atoms)) = active_cond_guard {
        if spans_overlap(cspan, op_span) {
            let mut copy = base.clone();
            copy.apply_atoms(atoms);
            return copy;
        }
    }
    base.clone()
}

fn spans_overlap(a: &Span, b: &Span) -> bool {
    if a.file != b.file {
        return false;
    }
    if a.start_byte > 0 && b.start_byte > 0 {
        return a.start_byte <= b.end_byte && b.start_byte <= a.end_byte;
    }
    a.start_line <= b.end_line && b.start_line <= a.end_line
}

fn apply_assignment(
    module: &UirModule,
    effects: &EffectSummary,
    state: &mut FlowState,
    target: &str,
    value_expr: &str,
) {
    let trimmed = value_expr.trim();
    let prev_interval = state.eval_expr(trimmed);
    let prev_len = if is_dotted_ident(&normalize_expr(trimmed)) {
        state.container_lens.get(&normalize_expr(trimmed)).copied()
    } else {
        extract_container_literal_len(trimmed, module.language)
    };
    let prev_non_empty = prev_len.is_some_and(|n| n > 0)
        || (is_dotted_ident(&normalize_expr(trimmed))
            && state
                .non_zero
                .contains(&canonical_len_key(&normalize_expr(trimmed))))
        || is_non_empty_container_literal(trimmed, module.language);
    let prev_null = if is_none_literal(trimmed) {
        Nullability::Null
    } else if is_rust_some_expr(trimmed) || is_non_null_literal(trimmed) {
        Nullability::NonNull
    } else if is_dotted_ident(&normalize_expr(trimmed)) {
        state.nullability_of(&normalize_expr(trimmed))
    } else if let Some(callee) = extract_call_callee(trimmed) {
        if call_returns_optional_by_name(effects, &module.path, &callee) {
            Nullability::MaybeNull
        } else {
            Nullability::Unknown
        }
    } else {
        Nullability::Unknown
    };

    state.invalidate_var(target);

    if prev_interval != Interval::Unknown {
        state.intervals.insert(target.to_string(), prev_interval);
        if !prev_interval.contains_zero() {
            state.non_zero.insert(target.to_string());
        }
    }
    if let Some(len) = prev_len {
        state.container_lens.insert(target.to_string(), len);
    }
    if prev_non_empty {
        state.non_zero.insert(canonical_len_key(target));
    }
    if prev_null != Nullability::Unknown {
        state.nullability.insert(target.to_string(), prev_null);
    }
}

fn check_div_by_zero(
    module: &UirModule,
    state: &FlowState,
    op: &str,
    lhs: &str,
    rhs: &str,
    span: &Span,
    findings: &mut BTreeMap<DedupKey, Finding>,
) {
    let rhs_norm = normalize_expr(rhs);
    let rhs_iv = state.eval_expr(&rhs_norm);

    if rhs_iv.definitely_zero() {
        let op_name = if op == "%" { "Modulo" } else { "Division" };
        let finding = make_finding(
            RULE_DIV_BY_ZERO,
            Severity::Critical,
            format!("{op_name} by zero"),
            format!("Expression `{lhs} {op} {rhs}` divides by a value proven to be zero."),
            span.clone(),
            Some(rhs_norm),
            format!("{lhs} {op} {rhs}"),
            vec!["invariant".to_string(), "div-by-zero".to_string()],
            "Guard the divisor against zero before performing division or modulo.".to_string(),
        );
        insert_finding(findings, finding);
        return;
    }

    // Only flag bounded ranges containing zero (not unannotated `Unknown` parameters)
    // unless proven non-zero via an active guard (`!= 0`, `> 0`, `< 0`, `assert`).
    if matches!(rhs_iv, Interval::Range { .. })
        && rhs_iv.contains_zero()
        && !state.is_non_zero(&rhs_norm)
    {
        let op_name = if op == "%" { "modulo" } else { "division" };
        let range_desc = match rhs_iv {
            Interval::Range { lo, hi } => format!("[{lo}, {hi}]"),
            _ => "bounded range containing 0".to_string(),
        };
        let detail = if module.language == Language::Python {
            format!(
                "Expression `{lhs} {op} {rhs}` performs {op_name} by `{rhs_norm}` whose interval {range_desc} includes 0 without an active non-zero guard."
            )
        } else {
            format!(
                "Expression `{lhs} {op} {rhs}` performs {op_name} by `{rhs_norm}` whose interval {range_desc} includes 0 without an active `!= 0` / `> 0` / `< 0` guard."
            )
        };
        let finding = make_finding(
            RULE_DIV_BY_ZERO,
            Severity::High,
            format!("Potential {op_name} by zero"),
            detail,
            span.clone(),
            Some(rhs_norm),
            format!("{lhs} {op} {rhs}"),
            vec!["invariant".to_string(), "div-by-zero".to_string()],
            "Check that the divisor is non-zero before dividing (e.g. `if d != 0`).".to_string(),
        );
        insert_finding(findings, finding);
    }
}

fn check_index_bounds(
    module: &UirModule,
    state: &FlowState,
    target: &str,
    index: &str,
    span: &Span,
    findings: &mut BTreeMap<DedupKey, Finding>,
) {
    let idx_trim = index.trim();
    // Skip Rust range slices (`..`, `..=`) and Python slices (`:`) and string dict keys.
    if idx_trim.contains("..")
        || (module.language == Language::Python && idx_trim.contains(':'))
        || idx_trim.starts_with('"')
        || idx_trim.starts_with('\'')
    {
        return;
    }

    let target_norm = normalize_expr(target);
    let idx_norm = normalize_expr(idx_trim);
    let idx_iv = state.eval_expr(&idx_norm);
    let Interval::Range { lo, hi } = idx_iv else {
        return;
    };

    // Flag indices proven negative in Rust (`hi < 0`). Do not mislabel intervals
    // that merely dip below zero from subtracting from a non-negative `len()` value
    // or from upper-bound narrowing (`i128::MIN`).
    if module.language == Language::Rust && hi < 0 {
        let finding = make_finding(
            RULE_INDEX_OOB,
            Severity::High,
            "Negative index in Rust container access",
            format!(
                "Indexing `{target_norm}[{idx_norm}]` uses an index whose interval [{lo}, {hi}] is negative."
            ),
            span.clone(),
            Some(target_norm),
            format!("{target}[{index}]"),
            vec!["invariant".to_string(), "bounds".to_string()],
            "Ensure the index is non-negative and within bounds (or use `.get(...)`).".to_string(),
        );
        insert_finding(findings, finding);
        return;
    }

    let Some(&known_len) = state.container_lens.get(&target_norm) else {
        return;
    };
    if state.is_index_bounded(&target_norm, &idx_norm) {
        return;
    }

    let len_i128 = known_len as i128;
    let out_of_bounds_high = hi >= len_i128;
    let out_of_bounds_py_neg = module.language == Language::Python
        && (hi < -len_i128 || (lo < -len_i128 && lo > i128::MIN));

    if out_of_bounds_high || out_of_bounds_py_neg {
        let finding = make_finding(
            RULE_INDEX_OOB,
            Severity::High,
            "Index out of bounds",
            format!(
                "Indexing `{target_norm}[{idx_norm}]` accesses interval [{lo}, {hi}] against known length {known_len} without a bounds guard."
            ),
            span.clone(),
            Some(target_norm),
            format!("{target}[{index}]"),
            vec!["invariant".to_string(), "bounds".to_string()],
            "Guard the access with `index < container.len()` (or use `.get(...)`).".to_string(),
        );
        insert_finding(findings, finding);
    }
}

fn check_unwrap_or_deref(
    module: &UirModule,
    effects: &EffectSummary,
    state: &FlowState,
    kind: &str,
    target: &str,
    span: &Span,
    findings: &mut BTreeMap<DedupKey, Finding>,
) {
    // Allow `.expect(...)` / `.expect_unchecked(...)` per workspace policy.
    if !matches!(
        kind,
        "unwrap" | "unwrap_unchecked" | "deref" | "attr" | "subscript" | "method"
    ) {
        return;
    }

    let target_norm = normalize_expr(target);
    let is_hazard = if is_none_literal(&target_norm) {
        true
    } else if let Some(callee) = extract_call_callee(&target_norm) {
        call_returns_optional_by_name(effects, &module.path, &callee)
    } else if let Some(root) = root_var_name(&target_norm) {
        state.nullability_of(&target_norm).is_nullable() || state.nullability_of(root).is_nullable()
    } else {
        false
    };

    if is_hazard {
        let detail = if kind == "unwrap" || kind == "unwrap_unchecked" {
            format!(
                "Calling `.{kind}()` on `{target_norm}` which may be `None` without an active `is_some()` or `if let Some(...)` guard."
            )
        } else {
            format!(
                "Dereferencing `{target_norm}` ({kind}) which may be `None` without an active null guard."
            )
        };
        let finding = make_finding(
            RULE_NULL_DEREF,
            Severity::High,
            "Unguarded optional/None dereference",
            detail,
            span.clone(),
            Some(target_norm.clone()),
            format!("{target}.{kind}"),
            vec!["invariant".to_string(), "nullability".to_string()],
            "Guard the value with `if x.is_some()` / `if let Some(v) = x` (Rust) or `if x is not None:` (Python) before dereferencing.".to_string(),
        );
        insert_finding(findings, finding);
    }
}

fn check_python_null_deref_target(
    state: &FlowState,
    target: &str,
    access_kind: &str,
    span: &Span,
    findings: &mut BTreeMap<DedupKey, Finding>,
) {
    let target_norm = normalize_expr(target);
    let Some(root) = root_var_name(&target_norm) else {
        return;
    };
    if state.nullability_of(&target_norm).is_nullable() || state.nullability_of(root).is_nullable()
    {
        let symbol = if state.nullability_of(&target_norm).is_nullable() {
            target_norm.clone()
        } else {
            root.to_string()
        };
        let finding = make_finding(
            RULE_NULL_DEREF,
            Severity::High,
            "Unguarded None dereference",
            format!(
                "Performing {access_kind} on `{symbol}` which may be `None` without an active `is not None` guard."
            ),
            span.clone(),
            Some(symbol),
            target_norm,
            vec!["invariant".to_string(), "nullability".to_string()],
            "Guard the value with `if x is not None:` before accessing attributes, methods, or indices.".to_string(),
        );
        insert_finding(findings, finding);
    }
}

/// Checks Python attribute dereferences left-to-right while honoring short-circuit
/// `and` / `or` guards (e.g. `signal is not None and signal.severity == "high"`,
/// `signal is None or signal.severity == "high"`).
fn check_python_attr_derefs_sc(
    state: &FlowState,
    expr: &str,
    language: Language,
    span: &Span,
    findings: &mut BTreeMap<DedupKey, Finding>,
) {
    // Explicit stack preserves left-to-right evaluation without risking deep recursion.
    let mut stack: Vec<(FlowState, &str, usize)> = vec![(state.clone(), expr, 0)];
    while let Some((cur_state, slice, depth)) = stack.pop() {
        let stripped = strip_outer_parens(slice);
        if stripped.is_empty() {
            continue;
        }
        if depth < 32 {
            let disj = split_top_level_bool(stripped, language, false);
            if disj.len() > 1 {
                let mut branch_state = cur_state;
                let mut pending = Vec::with_capacity(disj.len());
                for part in disj {
                    pending.push((branch_state.clone(), part, depth + 1));
                    if let Some(neg) = parse_guard_atom(part, language).and_then(|a| a.negate()) {
                        branch_state.apply_atom(&neg);
                    }
                }
                for item in pending.into_iter().rev() {
                    stack.push(item);
                }
                continue;
            }
            let conj = split_top_level_bool(stripped, language, true);
            if conj.len() > 1 {
                let mut branch_state = cur_state;
                let mut pending = Vec::with_capacity(conj.len());
                for part in conj {
                    pending.push((branch_state.clone(), part, depth + 1));
                    if let Some(atom) = parse_guard_atom(part, language) {
                        branch_state.apply_atom(&atom);
                    }
                }
                for item in pending.into_iter().rev() {
                    stack.push(item);
                }
                continue;
            }
        }

        for base in extract_python_attr_bases(stripped) {
            if cur_state.nullability_of(&base).is_nullable() {
                let finding = make_finding(
                    RULE_NULL_DEREF,
                    Severity::High,
                    "Unguarded None dereference",
                    format!(
                        "Accessing an attribute on `{base}` in `{expr}` when `{base}` may be `None` without an active `is not None` guard."
                    ),
                    span.clone(),
                    Some(base),
                    expr.trim().to_string(),
                    vec!["invariant".to_string(), "nullability".to_string()],
                    "Guard the value with `if x is not None:` before accessing attributes."
                        .to_string(),
                );
                insert_finding(findings, finding);
            }
        }
    }
}

fn call_returns_optional(
    effects: &EffectSummary,
    caller_file: &str,
    language: Language,
    callee: &str,
    receiver: Option<&str>,
    is_method: bool,
) -> bool {
    let lookup = match receiver.map(str::trim).filter(|r| !r.is_empty()) {
        None => callee.trim().to_string(),
        Some(recv) => {
            let c = callee.trim();
            if c.starts_with(&format!("{recv}.")) || c.starts_with(&format!("{recv}::")) {
                c.to_string()
            } else if is_method || language == Language::Python || recv.contains('.') {
                format!(
                    "{}.{}",
                    recv.trim_end_matches('.'),
                    c.trim_start_matches('.')
                )
            } else {
                format!(
                    "{}::{}",
                    recv.trim_end_matches(':'),
                    c.trim_start_matches(':')
                )
            }
        }
    };
    call_returns_optional_by_name(effects, caller_file, &lookup)
}

fn call_returns_optional_by_name(effects: &EffectSummary, caller_file: &str, callee: &str) -> bool {
    resolve_callee_effects(effects, caller_file, callee)
        .into_iter()
        .any(|fe| fe.flags.has(EffectFlags::RETURNS_OPTIONAL))
}

fn param_is_optional(
    language: Language,
    type_hint: Option<&TypeKind>,
    default_value: Option<&str>,
) -> bool {
    if default_value.is_some_and(is_none_literal) {
        return true;
    }
    let Some(ty) = type_hint else {
        return false;
    };
    match ty {
        TypeKind::Optional(_) => true,
        TypeKind::Named(raw) | TypeKind::Primitive(raw) => match language {
            Language::Rust => {
                let s = raw.trim();
                s.contains('<')
                    && matches!(
                        s.split('<').next().map(str::trim),
                        Some("Option" | "std::option::Option" | "core::option::Option")
                    )
            }
            Language::Python => {
                let s = raw.trim();
                s.starts_with("Optional[")
                    || s.contains(".Optional[")
                    || (s.starts_with("Union[") && s.contains("None"))
                    || (s.contains('|') && s.split('|').any(|p| p.trim() == "None"))
            }
        },
        _ => false,
    }
}

/// Precomputes the matching `ScopeExit` index for every balanced `ScopeEnter` in `ops`.
fn build_matching_exit_map(ops: &[UirOp]) -> Vec<Option<usize>> {
    let mut map = vec![None; ops.len()];
    let mut stack: Vec<(usize, ScopeKind)> = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        match op {
            UirOp::ScopeEnter { kind, .. } => stack.push((idx, *kind)),
            UirOp::ScopeExit { kind, .. } => {
                if let Some(&(enter_idx, open_kind)) = stack.last() {
                    if open_kind == *kind {
                        stack.pop();
                        map[enter_idx] = Some(idx);
                    }
                }
            }
            _ => {}
        }
    }
    map
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &str,
    severity: Severity,
    title: impl Into<String>,
    message: String,
    span: Span,
    symbol: Option<String>,
    snippet: String,
    tags: Vec<String>,
    remediation: String,
) -> Finding {
    let title = title.into();
    let sym_key = symbol.as_deref().unwrap_or("");
    let digest = sha256_str(&format!(
        "{rule_id}|{}|{}|{}|{sym_key}|{title}",
        span.file, span.start_line, span.start_col
    ));
    Finding {
        fingerprint: format!("sha256:{digest}"),
        rule_id: rule_id.to_string(),
        pillar: Pillar::Correctness,
        severity,
        title,
        message,
        span,
        symbol,
        snippet,
        taint_trace: None,
        tags,
        remediation: Some(remediation),
    }
}
