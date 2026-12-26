//! Intraprocedural taint lattice analyzer with diamond branch joining and
//! bounded fixed-point loop iteration.
//!
//! Operates strictly iteratively over flat [`UirOp`] slices using explicit heap
//! stacks (`Vec`) so deeply nested control flow never overflows the call stack.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::{
    Finding, Language, Pillar, SanitizerMask, ScopeKind, Severity, Span, TaintLevel, TaintStep,
    TaintTrace, TypeKind, UirFunction, UirModule, UirOp, WorkspaceIr,
};

use crate::classify::{
    MAX_EXPR_DEPTH, base_var_name, callee_short_name, classify_sanitizer, classify_sink,
    classify_source, extract_fstring_exprs, extract_rust_format_captures, has_fstring_prefix,
    has_yaml_safe_loader, is_dash_c_literal, is_dynamic_sql_statement, is_formatted_sql_expr,
    is_rust_shell_command_init, is_rust_shell_dash_c, is_scalar_literal, is_shell_false_arg,
    is_shell_true_arg, is_simple_ident, is_sql_sink_name, is_subprocess_call,
    split_method_receiver, split_outer_call, split_python_ternary, split_top_level,
    split_top_level_binop, strip_outer_parens, strip_ref_prefix,
};

/// Maximum iterations per loop scope to guarantee bounded fixed-point convergence.
const MAX_LOOP_ITERS: usize = 8;

/// Maximum taint trace steps retained on a single [`TaintState`] to bound memory in loops.
const MAX_TAINT_STEPS: usize = 32;

/// Hard upper bound on total op visits per function against pathological nested loops.
const MAX_FUNC_VISITS_CAP: usize = 250_000;

/// Minimum total op visit budget per function.
const MIN_FUNC_VISITS: usize = 1_024;

/// Abstract taint lattice value combining certainty [`TaintLevel`] and [`SanitizerMask`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaintState {
    pub level: TaintLevel,
    pub mask: SanitizerMask,
    pub origin: String,
    pub steps: Vec<TaintStep>,
}

impl Default for TaintState {
    fn default() -> Self {
        Self::clean()
    }
}

impl TaintState {
    /// Returns the bottom (`Clean`, empty mask) lattice element.
    pub fn clean() -> Self {
        Self {
            level: TaintLevel::Clean,
            mask: SanitizerMask::NONE,
            origin: String::new(),
            steps: Vec::new(),
        }
    }

    /// Joins two branch states using the diamond lattice rule:
    /// `level = max(self.level, other.level)` and `mask = self.mask & other.mask`.
    pub fn join(&self, other: &Self) -> Self {
        let level = self.level.join(other.level);
        let mask = self.mask.intersect(other.mask);

        // Prefer the higher-taint side, then the side missing more sanitizer bits,
        // so traces point at the offending unsanitized branch deterministically.
        let pick_self = match self.level.cmp(&other.level) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => {
                match self.mask.0.count_ones().cmp(&other.mask.0.count_ones()) {
                    std::cmp::Ordering::Less => true,
                    std::cmp::Ordering::Greater => false,
                    std::cmp::Ordering::Equal => {
                        match (self.origin.is_empty(), other.origin.is_empty()) {
                            (true, _) => false,
                            (false, true) => true,
                            (false, false) => self.origin <= other.origin,
                        }
                    }
                }
            }
        };

        let winner = if pick_self { self } else { other };
        let mut steps = winner.steps.clone();
        if steps.len() > MAX_TAINT_STEPS {
            steps.truncate(MAX_TAINT_STEPS);
        }

        Self {
            level,
            mask,
            origin: winner.origin.clone(),
            steps,
        }
    }

    /// Compares the finite lattice projection `(level, mask, origin)` ignoring trace length.
    fn same_projection(&self, other: &Self) -> bool {
        self.level == other.level && self.mask == other.mask && self.origin == other.origin
    }

    /// Appends a trace step while respecting [`MAX_TAINT_STEPS`].
    fn push_step(&mut self, step: TaintStep) {
        if self.steps.len() < MAX_TAINT_STEPS {
            self.steps.push(step);
        }
    }
}

/// Abstract program environment tracked along a control-flow path.
#[derive(Clone, Debug, Default)]
struct TaintEnv {
    /// Only non-`Clean` variables are stored to keep clean literals absent.
    vars: BTreeMap<String, TaintState>,
    /// Variables produced by string formatting or concatenation (`format!`, f-string, `+`, `%`, `.format`).
    formatted_vars: BTreeSet<String>,
    /// Variables holding dynamically interpolated SQL statements even without an external taint source.
    formatted_sql_vars: BTreeSet<String>,
    /// Rust `Command::new("<shell>")` variables mapped to whether a `-c`/`/c` flag was added.
    shell_cmd_vars: BTreeMap<String, bool>,
}

impl TaintEnv {
    /// Returns `true` when two environments agree on the finite lattice projection.
    fn same_projection(&self, other: &Self) -> bool {
        if self.vars.len() != other.vars.len()
            || self.formatted_vars != other.formatted_vars
            || self.formatted_sql_vars != other.formatted_sql_vars
            || self.shell_cmd_vars != other.shell_cmd_vars
        {
            return false;
        }
        self.vars
            .iter()
            .zip(other.vars.iter())
            .all(|((ka, va), (kb, vb))| ka == kb && va.same_projection(vb))
    }

    /// Sets `var` to `state`, removing it when `Clean`.
    fn set_var(&mut self, var: &str, state: TaintState) {
        if state.level == TaintLevel::Clean {
            self.vars.remove(var);
        } else {
            self.vars.insert(var.to_string(), state);
        }
    }

    /// Clears all taint and metadata associated with `var`.
    fn clear_var(&mut self, var: &str) {
        self.vars.remove(var);
        self.formatted_vars.remove(var);
        self.formatted_sql_vars.remove(var);
        self.shell_cmd_vars.remove(var);
    }

    /// Joins two path environments pointwise.
    fn join(&self, other: &Self) -> Self {
        let mut vars = BTreeMap::new();
        for (k, va) in &self.vars {
            if let Some(vb) = other.vars.get(k) {
                let joined = va.join(vb);
                if joined.level != TaintLevel::Clean {
                    vars.insert(k.clone(), joined);
                }
            } else {
                vars.insert(k.clone(), va.clone());
            }
        }
        for (k, vb) in &other.vars {
            if !self.vars.contains_key(k) {
                vars.insert(k.clone(), vb.clone());
            }
        }

        let formatted_vars: BTreeSet<String> = self
            .formatted_vars
            .union(&other.formatted_vars)
            .cloned()
            .collect();
        let formatted_sql_vars: BTreeSet<String> = self
            .formatted_sql_vars
            .union(&other.formatted_sql_vars)
            .cloned()
            .collect();

        let mut shell_cmd_vars = self.shell_cmd_vars.clone();
        for (k, &has_c) in &other.shell_cmd_vars {
            let entry = shell_cmd_vars.entry(k.clone()).or_insert(false);
            *entry = *entry || has_c;
        }

        Self {
            vars,
            formatted_vars,
            formatted_sql_vars,
            shell_cmd_vars,
        }
    }
}

/// Snapshot tracking one `if` / `elif` / `else` diamond chain.
struct BranchChain {
    pre_env: TaintEnv,
    merged_env: Option<TaintEnv>,
    has_non_terminated: bool,
    in_branch: bool,
    expect_continuation: bool,
    expect_elif_scope: bool,
    depth: usize,
}

/// Snapshot tracking one active loop scope for bounded fixed-point iteration.
struct LoopFrame {
    enter_pc: usize,
    exit_pc: usize,
    entry_env: TaintEnv,
    iter_count: usize,
    branch_base_len: usize,
    scope_base_len: usize,
}

/// Outcome of evaluating an expression slice against the current [`TaintEnv`].
struct EvalResult {
    state: TaintState,
    is_formatted: bool,
}

impl EvalResult {
    fn clean() -> Self {
        Self {
            state: TaintState::clean(),
            is_formatted: false,
        }
    }
}

/// Context passed while scanning a single function or module top-level op slice.
struct AnalysisCtx<'a> {
    language: Language,
    file: &'a str,
    symbol: &'a str,
    findings: &'a mut BTreeMap<String, Finding>,
}

/// Analyzes every module in `ir` and returns deterministically sorted taint findings.
pub fn analyze_workspace_taint(ir: &WorkspaceIr) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    for module in ir.modules.values() {
        findings.extend(analyze_module_taint(module));
    }
    sort_findings(&mut findings);
    findings
}

/// Analyzes all functions and uncovered top-level ops inside `module`.
pub fn analyze_module_taint(module: &UirModule) -> Vec<Finding> {
    let mut findings_map: BTreeMap<String, Finding> = BTreeMap::new();
    let mut covered = vec![false; module.ops.len()];

    for func in &module.functions {
        let ops = module.function_ops(func);
        if func.op_start <= func.op_end && func.op_end <= module.ops.len() {
            for flag in &mut covered[func.op_start..func.op_end] {
                *flag = true;
            }
        }
        let symbol = if func.qualified_name.is_empty() {
            func.name.as_str()
        } else {
            func.qualified_name.as_str()
        };
        let mut initial_env = TaintEnv::default();
        seed_param_taints(func, &mut initial_env);

        let mut ctx = AnalysisCtx {
            language: func.language,
            file: &module.path,
            symbol,
            findings: &mut findings_map,
        };
        analyze_op_slice(&mut ctx, ops, initial_env);
    }

    // Also scan module-level statements outside any function range (e.g., Python scripts).
    let mut idx = 0usize;
    while idx < module.ops.len() {
        if covered[idx] {
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < module.ops.len() && !covered[idx] {
            idx += 1;
        }
        let mut ctx = AnalysisCtx {
            language: module.language,
            file: &module.path,
            symbol: "<module>",
            findings: &mut findings_map,
        };
        analyze_op_slice(&mut ctx, &module.ops[start..idx], TaintEnv::default());
    }

    let mut findings: Vec<Finding> = findings_map.into_values().collect();
    sort_findings(&mut findings);
    findings
}

/// Seeds taint for Rust web extractor parameters (`Query`, `Path`, `Json`, `Form`).
fn seed_param_taints(func: &UirFunction, env: &mut TaintEnv) {
    if func.language != Language::Rust {
        return;
    }
    for param in &func.params {
        let type_str = param.type_hint.as_ref().map(format_type_kind);
        let source = type_str
            .as_deref()
            .and_then(|ty| classify_source(func.language, ty, ty))
            .or_else(|| classify_source(func.language, &param.name, &param.name));

        let Some(origin) = source else {
            continue;
        };
        let var_name = extract_param_binding(&param.name);
        if var_name.is_empty() {
            continue;
        }
        let mut state = TaintState {
            level: TaintLevel::Tainted,
            mask: SanitizerMask::NONE,
            origin: origin.to_string(),
            steps: Vec::new(),
        };
        state.push_step(TaintStep {
            kind: "source".to_string(),
            symbol: var_name.to_string(),
            span: param.span.clone(),
            level: TaintLevel::Tainted,
            mask: SanitizerMask::NONE,
            note: format!("untrusted parameter via {origin}"),
        });
        env.set_var(var_name, state);
    }
}

fn format_type_kind(kind: &TypeKind) -> String {
    match kind {
        TypeKind::Named(s)
        | TypeKind::Optional(s)
        | TypeKind::Result(s)
        | TypeKind::Collection(s)
        | TypeKind::Primitive(s) => s.clone(),
        TypeKind::Reference { target, .. } => target.clone(),
        TypeKind::Tuple(items) => items.join(", "),
        TypeKind::Unknown => String::new(),
    }
}

fn extract_param_binding(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(open) = trimmed.find('(')
        && let Some(close) = trimmed.rfind(')')
        && close > open
    {
        return trimmed[open + 1..close].trim();
    }
    strip_ref_prefix(trimmed)
}

/// Precomputes matching `ScopeExit` indices for every `ScopeEnter` using an explicit stack.
fn compute_scope_ends(ops: &[UirOp]) -> Vec<Option<usize>> {
    let mut ends = vec![None; ops.len()];
    let mut stack: Vec<(usize, ScopeKind)> = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        match op {
            UirOp::ScopeEnter { kind, .. } => stack.push((idx, *kind)),
            UirOp::ScopeExit { kind, .. } => {
                if let Some(pos) = stack.iter().rposition(|(_, k)| k == kind) {
                    let (enter_idx, _) = stack.remove(pos);
                    ends[enter_idx] = Some(idx);
                }
            }
            _ => {}
        }
    }
    ends
}

/// Executes the iterative taint analyzer over a flat slice of [`UirOp`].
fn analyze_op_slice(ctx: &mut AnalysisCtx<'_>, ops: &[UirOp], mut env: TaintEnv) {
    if ops.is_empty() {
        return;
    }

    let scope_ends = compute_scope_ends(ops);
    let visit_budget = ops
        .len()
        .saturating_mul(16)
        .clamp(MIN_FUNC_VISITS, MAX_FUNC_VISITS_CAP);

    let mut scope_stack: Vec<ScopeKind> = Vec::new();
    let mut branch_stack: Vec<BranchChain> = Vec::new();
    let mut loop_stack: Vec<LoopFrame> = Vec::new();
    let mut try_stack: Vec<(usize, TaintEnv)> = Vec::new();
    let mut terminated = false;
    let mut pc = 0usize;
    let mut visits = 0usize;

    while pc < ops.len() && visits < visit_budget {
        visits += 1;
        let op = &ops[pc];

        // Finalize pending `if` chains without `else`/`elif` before advancing to a sibling op.
        if !matches!(op, UirOp::ScopeExit { .. }) {
            let attaches_else = matches!(
                op,
                UirOp::ScopeEnter {
                    kind: ScopeKind::Else,
                    ..
                }
            ) && branch_stack
                .last()
                .is_some_and(|b| b.expect_continuation && b.depth == scope_stack.len() + 1);
            let attaches_elif = matches!(
                op,
                UirOp::BranchCond { kind, .. } if kind == "elif"
            ) && branch_stack
                .last()
                .is_some_and(|b| b.expect_continuation && b.depth == scope_stack.len() + 1);
            let attaches_elif_scope = matches!(
                op,
                UirOp::ScopeEnter {
                    kind: ScopeKind::If,
                    ..
                }
            ) && branch_stack
                .last()
                .is_some_and(|b| b.expect_elif_scope && b.depth == scope_stack.len() + 1);

            if !attaches_else && !attaches_elif && !attaches_elif_scope {
                finalize_pending_branches(
                    &mut branch_stack,
                    scope_stack.len(),
                    &mut env,
                    &mut terminated,
                );
            }
        }

        match op {
            UirOp::ScopeEnter { kind, .. } => {
                scope_stack.push(*kind);
                let depth = scope_stack.len();

                match kind {
                    ScopeKind::If => {
                        if let Some(top) = branch_stack.last_mut()
                            && top.expect_elif_scope
                            && top.depth == depth
                        {
                            top.expect_elif_scope = false;
                            top.in_branch = true;
                            env = top.pre_env.clone();
                            terminated = false;
                        } else {
                            branch_stack.push(BranchChain {
                                pre_env: env.clone(),
                                merged_env: None,
                                has_non_terminated: false,
                                in_branch: true,
                                expect_continuation: false,
                                expect_elif_scope: false,
                                depth,
                            });
                            terminated = false;
                        }
                    }
                    ScopeKind::Else => {
                        if let Some(top) = branch_stack.last_mut()
                            && top.expect_continuation
                            && top.depth == depth
                        {
                            top.expect_continuation = false;
                            top.in_branch = true;
                            env = top.pre_env.clone();
                            terminated = false;
                        }
                    }
                    ScopeKind::Loop => {
                        if let Some(exit_pc) = scope_ends[pc] {
                            loop_stack.push(LoopFrame {
                                enter_pc: pc,
                                exit_pc,
                                entry_env: env.clone(),
                                iter_count: 1,
                                branch_base_len: branch_stack.len(),
                                scope_base_len: scope_stack.len(),
                            });
                        }
                    }
                    ScopeKind::Try => {
                        try_stack.push((depth, env.clone()));
                    }
                    ScopeKind::Except => {
                        if let Some((_, pre_try)) = try_stack.last() {
                            env = env.join(pre_try);
                            terminated = false;
                        }
                    }
                    _ => {}
                }
                pc += 1;
            }
            UirOp::ScopeExit { kind, .. } => {
                let exit_depth = scope_stack.len();

                // Close any inner `if`-without-`else` chains nested inside the exiting scope.
                finalize_pending_branches_strictly_deeper(
                    &mut branch_stack,
                    exit_depth,
                    &mut env,
                    &mut terminated,
                );

                // Check if this exits the innermost tracked loop for fixed-point iteration.
                if *kind == ScopeKind::Loop
                    && let Some(frame) = loop_stack.last_mut()
                    && frame.exit_pc == pc
                {
                    let joined_entry = frame.entry_env.join(&env);
                    let changed = !joined_entry.same_projection(&frame.entry_env);
                    if changed && frame.iter_count < MAX_LOOP_ITERS && visits < visit_budget {
                        frame.entry_env = joined_entry.clone();
                        frame.iter_count += 1;
                        let target_pc = frame.enter_pc + 1;
                        let branch_base = frame.branch_base_len;
                        let scope_base = frame.scope_base_len;
                        branch_stack.truncate(branch_base);
                        scope_stack.truncate(scope_base);
                        env = joined_entry;
                        terminated = false;
                        pc = target_pc;
                        continue;
                    }
                    env = joined_entry;
                    terminated = false;
                    loop_stack.pop();
                    scope_stack.pop();
                    pc += 1;
                    continue;
                }

                match kind {
                    ScopeKind::If => {
                        if let Some(top) = branch_stack.last_mut()
                            && top.in_branch
                            && top.depth == exit_depth
                        {
                            record_branch_exit(top, &env, terminated);
                            top.in_branch = false;
                            top.expect_continuation = true;
                            terminated = false;
                        }
                    }
                    ScopeKind::Else => {
                        if let Some(mut top) = branch_stack.pop() {
                            if top.in_branch && top.depth == exit_depth {
                                record_branch_exit(&mut top, &env, terminated);
                            }
                            env = finalize_branch_chain_exhaustive(top);
                            terminated = false;
                        }
                    }
                    ScopeKind::Try => {
                        if let Some((_, pre_try)) = try_stack.last() {
                            env = env.join(pre_try);
                        }
                    }
                    ScopeKind::Except => {
                        if let Some((_, pre_try)) = try_stack.last() {
                            env = env.join(pre_try);
                        }
                    }
                    ScopeKind::Finally => {
                        if let Some((try_depth, _)) = try_stack.last()
                            && *try_depth == exit_depth
                        {
                            try_stack.pop();
                        }
                    }
                    _ => {}
                }

                // Clean up `try_stack` when exiting a try/except scope with no following handler.
                if matches!(kind, ScopeKind::Try | ScopeKind::Except) {
                    let next_is_handler = ops.get(pc + 1).is_some_and(|next| {
                        matches!(
                            next,
                            UirOp::ScopeEnter {
                                kind: ScopeKind::Except | ScopeKind::Finally,
                                ..
                            }
                        )
                    });
                    if !next_is_handler
                        && let Some((try_depth, _)) = try_stack.last()
                        && *try_depth == exit_depth
                    {
                        try_stack.pop();
                    }
                }

                scope_stack.pop();
                pc += 1;
            }
            UirOp::BranchCond {
                kind, cond, span, ..
            } => {
                if kind == "elif"
                    && let Some(top) = branch_stack.last_mut()
                    && top.expect_continuation
                {
                    top.expect_continuation = false;
                    top.expect_elif_scope = true;
                    env = top.pre_env.clone();
                    terminated = false;
                } else if kind == "for" || kind == "async for" {
                    handle_for_binding(ctx.language, cond, span, &mut env);
                }
                pc += 1;
            }
            UirOp::Assign {
                target,
                value_expr,
                source_vars,
                span,
                ..
            } => {
                handle_assign(ctx, target, value_expr, source_vars, span, &mut env);
                pc += 1;
            }
            UirOp::BinOp {
                op: bin_op,
                lhs,
                rhs,
                result_var,
                span,
            } => {
                handle_binop(
                    ctx.language,
                    bin_op,
                    lhs,
                    rhs,
                    result_var.as_deref(),
                    span,
                    &mut env,
                );
                pc += 1;
            }
            UirOp::Call {
                callee,
                receiver,
                args,
                kwargs,
                result_var,
                span,
                ..
            } => {
                handle_call(
                    ctx,
                    callee,
                    receiver.as_deref(),
                    args,
                    kwargs,
                    result_var.as_deref(),
                    span,
                    &mut env,
                );
                pc += 1;
            }
            UirOp::Return { .. } | UirOp::Raise { .. } => {
                terminated = true;
                pc += 1;
            }
            _ => {
                pc += 1;
            }
        }
    }

    // Finalize any trailing `if`-without-`else` chains at end of function.
    finalize_pending_branches(&mut branch_stack, 0, &mut env, &mut terminated);
}

fn record_branch_exit(chain: &mut BranchChain, env: &TaintEnv, terminated: bool) {
    if terminated {
        return;
    }
    chain.has_non_terminated = true;
    chain.merged_env = match chain.merged_env.take() {
        Some(prev) => Some(prev.join(env)),
        None => Some(env.clone()),
    };
}

fn finalize_branch_chain_exhaustive(chain: BranchChain) -> TaintEnv {
    if chain.has_non_terminated {
        chain.merged_env.unwrap_or(chain.pre_env)
    } else {
        chain.pre_env
    }
}

fn finalize_pending_branches(
    branch_stack: &mut Vec<BranchChain>,
    cur_depth: usize,
    env: &mut TaintEnv,
    terminated: &mut bool,
) {
    while branch_stack
        .last()
        .is_some_and(|b| b.expect_continuation && b.depth >= cur_depth)
    {
        if let Some(chain) = branch_stack.pop() {
            // Without an `else` branch, control may fall through directly from `pre_env`.
            *env = if chain.has_non_terminated {
                match chain.merged_env {
                    Some(merged) => chain.pre_env.join(&merged),
                    None => chain.pre_env,
                }
            } else {
                chain.pre_env
            };
            *terminated = false;
        }
    }
}

fn finalize_pending_branches_strictly_deeper(
    branch_stack: &mut Vec<BranchChain>,
    exit_depth: usize,
    env: &mut TaintEnv,
    terminated: &mut bool,
) {
    while branch_stack
        .last()
        .is_some_and(|b| b.expect_continuation && b.depth > exit_depth)
    {
        if let Some(chain) = branch_stack.pop() {
            *env = if chain.has_non_terminated {
                match chain.merged_env {
                    Some(merged) => chain.pre_env.join(&merged),
                    None => chain.pre_env,
                }
            } else {
                chain.pre_env
            };
            *terminated = false;
        }
    }
}

fn handle_for_binding(language: Language, cond: &str, span: &Span, env: &mut TaintEnv) {
    let Some((target, iterable)) = cond.split_once(" in ") else {
        return;
    };
    let target_trim = target.trim();
    let iter_res = eval_expr(language, env, iterable.trim(), span, 0);
    if iter_res.state.level == TaintLevel::Clean {
        return;
    }
    for var in target_trim.split(',').map(str::trim) {
        let name = strip_ref_prefix(var);
        if is_simple_ident(name) {
            let mut state = iter_res.state.clone();
            state.push_step(TaintStep {
                kind: "propagate".to_string(),
                symbol: name.to_string(),
                span: span.clone(),
                level: state.level,
                mask: state.mask,
                note: format!("loop variable '{name}' bound from tainted iterable"),
            });
            env.set_var(name, state);
        }
    }
}

fn handle_assign(
    ctx: &mut AnalysisCtx<'_>,
    target: &str,
    value_expr: &str,
    source_vars: &[String],
    span: &Span,
    env: &mut TaintEnv,
) {
    let target_trim = target.trim();
    let expr_trim = value_expr.trim();

    // Skip block headers whose bodies run in subsequent `ScopeEnter` operations.
    if expr_trim.starts_with("if ")
        || expr_trim.starts_with("match ")
        || expr_trim.starts_with("loop ")
        || expr_trim.starts_with("while ")
        || expr_trim.starts_with("for ")
    {
        return;
    }

    let mut eval_res = eval_expr(ctx.language, env, expr_trim, span, 0);

    // Fallback when parser truncated a long expression with `...`.
    if eval_res.state.level == TaintLevel::Clean && expr_trim.ends_with("...") {
        for var in source_vars {
            if let Some(st) = env.vars.get(var) {
                eval_res.state = join_optional_state(Some(eval_res.state), st.clone());
            }
        }
    }

    // Track DOM `element.innerHTML = tainted` as an XSS sink.
    if target_trim.ends_with(".innerHTML") || target_trim == "innerHTML" {
        check_sink_state(
            ctx,
            "SEC-XSS-001",
            "Potential cross-site scripting (XSS)",
            Severity::High,
            SanitizerMask::HTML_ESC,
            target_trim,
            &format!("{target_trim} = {expr_trim}"),
            &eval_res.state,
            span,
            false,
        );
    }

    if ctx.language == Language::Rust && is_rust_shell_command_init(expr_trim) {
        let has_c = expr_trim.contains("\"-c\"")
            || expr_trim.contains("'-c'")
            || expr_trim.contains("\"/c\"")
            || expr_trim.contains("\"/C\"");
        env.shell_cmd_vars.insert(target_trim.to_string(), has_c);
    } else {
        env.shell_cmd_vars.remove(target_trim);
    }

    if is_dynamic_sql_statement(expr_trim) {
        env.formatted_sql_vars.insert(target_trim.to_string());
    } else {
        env.formatted_sql_vars.remove(target_trim);
    }

    if eval_res.state.level == TaintLevel::Clean {
        env.vars.remove(target_trim);
        env.formatted_vars.remove(target_trim);
        return;
    }

    let mut next_state = eval_res.state;
    if next_state.steps.is_empty()
        || next_state
            .steps
            .last()
            .is_some_and(|s| s.symbol != target_trim || s.kind != "assign")
    {
        next_state.push_step(TaintStep {
            kind: "assign".to_string(),
            symbol: target_trim.to_string(),
            span: span.clone(),
            level: next_state.level,
            mask: next_state.mask,
            note: format!("assigned to '{target_trim}' from `{expr_trim}`"),
        });
    }

    env.set_var(target_trim, next_state);
    if eval_res.is_formatted {
        env.formatted_vars.insert(target_trim.to_string());
    } else {
        env.formatted_vars.remove(target_trim);
    }
}

fn handle_binop(
    language: Language,
    bin_op: &str,
    lhs: &str,
    rhs: &str,
    result_var: Option<&str>,
    span: &Span,
    env: &mut TaintEnv,
) {
    let Some(dest) = result_var else {
        return;
    };
    if !matches!(bin_op, "+" | "%" | "+=") {
        return;
    }
    let l = eval_expr(language, env, lhs, span, 0);
    let r = eval_expr(language, env, rhs, span, 0);
    let combined = join_non_clean(&[l.state, r.state]);
    if combined.level == TaintLevel::Clean {
        env.vars.remove(dest);
        env.formatted_vars.remove(dest);
        return;
    }
    let mut state = combined;
    state.push_step(TaintStep {
        kind: "propagate".to_string(),
        symbol: dest.to_string(),
        span: span.clone(),
        level: state.level,
        mask: state.mask,
        note: format!("string composition via '{bin_op}'"),
    });
    env.set_var(dest, state);
    env.formatted_vars.insert(dest.to_string());
}

#[allow(clippy::too_many_arguments)]
fn handle_call(
    ctx: &mut AnalysisCtx<'_>,
    callee: &str,
    receiver: Option<&str>,
    args: &[String],
    kwargs: &[(String, String)],
    result_var: Option<&str>,
    span: &Span,
    env: &mut TaintEnv,
) {
    let full_callee = format_full_callee(callee, receiver);
    let short = callee_short_name(callee);
    let snippet = format_call_snippet(&full_callee, args, kwargs);

    // 1. Track multi-statement Rust `let mut c = Command::new("sh"); c.arg("-c"); c.arg(cmd);`.
    let mut is_tracked_shell_cmd = false;
    if ctx.language == Language::Rust && short == "arg" {
        if let Some(recv) = receiver {
            if let Some(has_c) = env.shell_cmd_vars.get_mut(recv) {
                if args.iter().any(|a| is_dash_c_literal(a)) {
                    *has_c = true;
                    if let Some(dest) = result_var {
                        env.shell_cmd_vars.insert(dest.to_string(), true);
                    }
                } else if *has_c {
                    is_tracked_shell_cmd = true;
                }
            } else if is_rust_shell_command_init(recv)
                && args.iter().any(|a| is_dash_c_literal(a))
                && let Some(dest) = result_var
            {
                env.shell_cmd_vars.insert(dest.to_string(), true);
            }
        }
    }

    // 2. Evaluate sink checks before updating `result_var` so self-assignments read pre-state.
    let mut combined_args = args.to_vec();
    for (k, v) in kwargs {
        combined_args.push(format!("{k}={v}"));
    }

    let is_two_arg_clean_sql = check_call_sinks(
        ctx,
        callee,
        receiver,
        args,
        kwargs,
        &combined_args,
        &full_callee,
        &snippet,
        is_tracked_shell_cmd,
        span,
        env,
    );

    // 3. Handle Rust `read_line(&mut buf)` mutating its buffer argument in place.
    if ctx.language == Language::Rust
        && short == "read_line"
        && let Some(first) = args.first()
        && let Some(buf_name) = base_var_name(first)
    {
        let mut st = TaintState {
            level: TaintLevel::Tainted,
            mask: SanitizerMask::NONE,
            origin: "read_line".to_string(),
            steps: Vec::new(),
        };
        st.push_step(TaintStep {
            kind: "source".to_string(),
            symbol: buf_name.to_string(),
            span: span.clone(),
            level: TaintLevel::Tainted,
            mask: SanitizerMask::NONE,
            note: "buffer populated by read_line".to_string(),
        });
        env.set_var(buf_name, st);
    }

    // 4. Propagate call return value taint to `result_var` if bound.
    let Some(dest) = result_var else {
        return;
    };
    if is_two_arg_clean_sql || is_predicate_method(short) {
        env.clear_var(dest);
        return;
    }

    let eval_res = eval_call_expr(
        ctx.language,
        env,
        callee,
        receiver,
        args,
        kwargs,
        &full_callee,
        span,
        0,
    );

    if eval_res.state.level == TaintLevel::Clean {
        // Keep tracked shell command flags created by `Command::new("sh")`.
        if !(ctx.language == Language::Rust && is_rust_shell_command_init(&snippet)) {
            env.vars.remove(dest);
            env.formatted_vars.remove(dest);
        }
        return;
    }

    env.set_var(dest, eval_res.state);
    if eval_res.is_formatted {
        env.formatted_vars.insert(dest.to_string());
    } else {
        env.formatted_vars.remove(dest);
    }
}

/// Checks whether a call invokes any sensitive sink and returns `true` if it was
/// a safe 2-arg parameterized SQL call (so bound parameter taint does not leak to result).
#[allow(clippy::too_many_arguments)]
fn check_call_sinks(
    ctx: &mut AnalysisCtx<'_>,
    callee: &str,
    receiver: Option<&str>,
    args: &[String],
    kwargs: &[(String, String)],
    combined_args: &[String],
    full_callee: &str,
    snippet: &str,
    is_tracked_shell_cmd: bool,
    span: &Span,
    env: &TaintEnv,
) -> bool {
    let short = callee_short_name(callee);

    // Handle tracked Rust multi-statement `Command::new("sh"); c.arg("-c"); c.arg(cmd);`.
    if is_tracked_shell_cmd {
        for arg in args {
            let res = eval_expr(ctx.language, env, arg, span, 0);
            check_sink_state(
                ctx,
                "SEC-CMDI-001",
                "Potential command injection",
                Severity::Critical,
                SanitizerMask::SHELL_ESC,
                full_callee,
                snippet,
                &res.state,
                span,
                false,
            );
        }
        return false;
    }

    // Handle SQL sinks using flow-sensitive `formatted_vars` and taint on `args[0]` only.
    if is_sql_sink_name(callee, receiver, short) {
        let Some(query_arg) = args.first() else {
            return false;
        };
        let query_res = eval_expr(ctx.language, env, query_arg, span, 0);
        let query_formatted = query_res.is_formatted
            || is_formatted_sql_expr(query_arg)
            || is_var_formatted(env, query_arg);

        if args.len() >= 2 && !query_formatted && query_res.state.level == TaintLevel::Clean {
            return true;
        }
        if args.len() >= 2
            && !query_formatted
            && query_res.state.mask.contains(SanitizerMask::SQL_PARAM)
        {
            return true;
        }

        let direct_dynamic_sql = ctx.language == Language::Python
            && (is_dynamic_sql_statement(query_arg)
                || env
                    .formatted_sql_vars
                    .contains(strip_outer_parens(query_arg.trim())));
        if query_res.state.level < TaintLevel::Ambiguous && direct_dynamic_sql {
            let heur_state = TaintState {
                level: TaintLevel::Ambiguous,
                mask: SanitizerMask::NONE,
                origin: "dynamic SQL interpolation (unverified caller input)".to_string(),
                steps: vec![TaintStep {
                    kind: "heuristic".to_string(),
                    symbol: query_arg.trim().to_string(),
                    span: span.clone(),
                    level: TaintLevel::Ambiguous,
                    mask: SanitizerMask::NONE,
                    note: "SQL statement is dynamically formatted without bound parameters"
                        .to_string(),
                }],
            };
            check_sink_state(
                ctx,
                "SEC-SQLI-001",
                "Potential SQL injection (dynamic query formatting)",
                Severity::High,
                SanitizerMask::SQL_PARAM,
                full_callee,
                snippet,
                &heur_state,
                span,
                true,
            );
            return false;
        }

        check_sink_state(
            ctx,
            "SEC-SQLI-001",
            "Potential SQL injection",
            Severity::Critical,
            SanitizerMask::SQL_PARAM,
            full_callee,
            snippet,
            &query_res.state,
            span,
            query_formatted,
        );
        return false;
    }

    // Fallback for un-lowered chained calls whose receiver wraps a SQL sink
    // (e.g. `Call { callee: "conn.execute(q).fetchall", receiver: Some("conn.execute(q)") }`).
    if let Some(recv) = receiver
        && recv.contains('(')
    {
        check_nested_sql_receiver_sinks(ctx, recv, span, env);
    }

    // Handle Python `yaml.load` with `SafeLoader` in either positional `args` or `kwargs`.
    if ctx.language == Language::Python
        && (callee == "yaml.load" || (receiver == Some("yaml") && short == "load"))
        && has_yaml_safe_loader(args, kwargs)
    {
        return false;
    }

    // Handle Python `subprocess.*` inspecting `kwargs` for `shell=True` / `shell=False`.
    if ctx.language == Language::Python && is_subprocess_call(callee, receiver) {
        let shell_true = kwargs
            .iter()
            .any(|(k, v)| k == "shell" && v.trim() == "True")
            || args.iter().any(|a| is_shell_true_arg(a));
        let shell_false = kwargs
            .iter()
            .any(|(k, v)| k == "shell" && v.trim() == "False")
            || args.iter().any(|a| is_shell_false_arg(a));

        let cmd_expr = args.first().map(String::as_str).or_else(|| {
            kwargs
                .iter()
                .find(|(k, _)| k == "args")
                .map(|(_, v)| v.as_str())
        });

        let Some(cmd_arg) = cmd_expr else {
            return false;
        };
        let is_list_argv = cmd_arg.trim_start().starts_with('[');
        if !shell_true && (shell_false || is_list_argv) {
            return false;
        }
        let res = eval_expr(ctx.language, env, cmd_arg, span, 0);
        check_sink_state(
            ctx,
            "SEC-CMDI-001",
            "Potential command injection",
            Severity::Critical,
            SanitizerMask::SHELL_ESC,
            full_callee,
            snippet,
            &res.state,
            span,
            false,
        );
        return false;
    }

    let Some((rule_id, title, severity, required)) =
        classify_sink(ctx.language, callee, receiver, combined_args)
    else {
        return false;
    };

    match rule_id {
        "SEC-PATH-001" | "SEC-DESER-001" => {
            if let Some(first) = args.first() {
                let res = eval_expr(ctx.language, env, first, span, 0);
                check_sink_state(
                    ctx,
                    rule_id,
                    title,
                    severity,
                    required,
                    full_callee,
                    snippet,
                    &res.state,
                    span,
                    false,
                );
            }
        }
        "SEC-CMDI-001" => {
            if ctx.language == Language::Rust && is_rust_shell_dash_c(callee, receiver, args) {
                for arg in args {
                    if is_dash_c_literal(arg) {
                        continue;
                    }
                    let res = eval_expr(ctx.language, env, arg, span, 0);
                    check_sink_state(
                        ctx,
                        rule_id,
                        title,
                        severity,
                        required,
                        full_callee,
                        snippet,
                        &res.state,
                        span,
                        false,
                    );
                }
            } else if let Some(first) = args.first() {
                let res = eval_expr(ctx.language, env, first, span, 0);
                check_sink_state(
                    ctx,
                    rule_id,
                    title,
                    severity,
                    required,
                    full_callee,
                    snippet,
                    &res.state,
                    span,
                    false,
                );
            }
        }
        _ => {
            for arg in args {
                let res = eval_expr(ctx.language, env, arg, span, 0);
                check_sink_state(
                    ctx,
                    rule_id,
                    title,
                    severity,
                    required,
                    full_callee,
                    snippet,
                    &res.state,
                    span,
                    false,
                );
            }
        }
    }

    false
}

/// Iteratively inspects chained receiver expressions (e.g. `conn.execute(q).fetchall()`)
/// so dynamic/tainted SQL passed to an inner SQL sink is caught even when IR contains
/// only the outer chained `UirOp::Call` node.
fn check_nested_sql_receiver_sinks(
    ctx: &mut AnalysisCtx<'_>,
    initial_receiver: &str,
    span: &Span,
    env: &TaintEnv,
) {
    let mut current = strip_outer_parens(initial_receiver.trim());
    let mut depth = 0usize;

    while depth < MAX_EXPR_DEPTH && current.contains('(') {
        depth += 1;
        let Some((callee_expr, raw_args)) = split_outer_call(current) else {
            // Strip a trailing `.attr` segment (e.g. `conn.execute(q).cursor`) and continue.
            let Some((prefix, _attr)) = split_method_receiver(current) else {
                break;
            };
            current = strip_outer_parens(prefix.trim());
            continue;
        };

        let (inner_recv, inner_meth) = match split_method_receiver(callee_expr) {
            Some((r, m)) => (Some(r), m),
            None => (None, callee_expr),
        };
        let inner_short = callee_short_name(inner_meth);

        if is_sql_sink_name(callee_expr, inner_recv, inner_short) {
            let mut pos_args = Vec::new();
            let mut kw_args = Vec::new();
            for part in split_top_level(raw_args, ',') {
                if part.is_empty() {
                    continue;
                }
                if let Some((k, v)) = split_kwarg(part) {
                    kw_args.push((k.to_string(), v.to_string()));
                } else {
                    pos_args.push(part.to_string());
                }
            }
            let mut combined_args = pos_args.clone();
            for (k, v) in &kw_args {
                combined_args.push(format!("{k}={v}"));
            }
            let full_callee = format_full_callee(inner_meth, inner_recv);
            let snippet = format_call_snippet(&full_callee, &pos_args, &kw_args);
            check_call_sinks(
                ctx,
                inner_meth,
                inner_recv,
                &pos_args,
                &kw_args,
                &combined_args,
                &full_callee,
                &snippet,
                false,
                span,
                env,
            );
        }

        let Some(next_recv) = inner_recv else {
            break;
        };
        current = strip_outer_parens(next_recv.trim());
    }
}

#[allow(clippy::too_many_arguments)]
fn check_sink_state(
    ctx: &mut AnalysisCtx<'_>,
    rule_id: &str,
    title: &str,
    severity: Severity,
    required: SanitizerMask,
    sink_name: &str,
    snippet: &str,
    state: &TaintState,
    span: &Span,
    is_formatted_sql: bool,
) {
    if state.level < TaintLevel::Ambiguous {
        return;
    }
    let missing = required.difference(state.mask);
    if missing.is_empty() {
        return;
    }

    let fp_input = format!(
        "{}|{}|{}|{}",
        rule_id, ctx.file, span.start_line, ctx.symbol
    );
    let fingerprint = format!(
        "sha256:{}",
        ur_sha256::sha256_prefix(fp_input.as_bytes(), 16)
    );

    let mut steps = state.steps.clone();
    steps.push(TaintStep {
        kind: "sink".to_string(),
        symbol: sink_name.to_string(),
        span: span.clone(),
        level: state.level,
        mask: state.mask,
        note: format!(
            "reaches sink `{sink_name}` missing sanitizer [{}]",
            missing.names().join(", ")
        ),
    });

    let source = if state.origin.is_empty() {
        "untrusted_input".to_string()
    } else {
        state.origin.clone()
    };

    let applied_names = state.mask.names();
    let req_names = required.names();
    let miss_names = missing.names();

    let mut message = format!(
        "Untrusted data from `{source}` reaches sensitive sink `{sink_name}` without required sanitizer [{}] (missing [{}]).",
        req_names.join(", "),
        miss_names.join(", ")
    );
    if !applied_names.is_empty() {
        message.push_str(&format!(
            " Applied sanitizer(s) [{}] do not satisfy this sink.",
            applied_names.join(", ")
        ));
    }
    if is_formatted_sql && rule_id == "SEC-SQLI-001" {
        message.push_str(" Query text was dynamically formatted or concatenated.");
    }

    let finding = Finding {
        fingerprint: fingerprint.clone(),
        rule_id: rule_id.to_string(),
        pillar: Pillar::Security,
        severity,
        title: title.to_string(),
        message,
        span: span.clone(),
        symbol: Some(ctx.symbol.to_string()),
        snippet: snippet.to_string(),
        taint_trace: Some(TaintTrace {
            source,
            sink: sink_name.to_string(),
            required_sanitizer: required,
            missing_sanitizer: missing,
            steps,
        }),
        tags: vec![
            "security".to_string(),
            "taint".to_string(),
            rule_tag(rule_id).to_string(),
        ],
        remediation: Some(rule_remediation(rule_id).to_string()),
    };

    // Deduplicate loop revisits deterministically while preferring weaker sanitizer masks.
    if let Some(existing) = ctx.findings.get(&fingerprint) {
        let existing_bits = existing
            .taint_trace
            .as_ref()
            .map_or(0, |t| t.missing_sanitizer.0.count_ones());
        let new_bits = missing.0.count_ones();
        if new_bits > existing_bits {
            ctx.findings.insert(fingerprint, finding);
        }
    } else {
        ctx.findings.insert(fingerprint, finding);
    }
}

fn rule_tag(rule_id: &str) -> &'static str {
    match rule_id {
        "SEC-SQLI-001" => "sqli",
        "SEC-CMDI-001" => "cmdi",
        "SEC-PATH-001" => "path-traversal",
        "SEC-XSS-001" => "xss",
        "SEC-DESER-001" => "deserialization",
        _ => "injection",
    }
}

fn rule_remediation(rule_id: &str) -> &'static str {
    match rule_id {
        "SEC-SQLI-001" => {
            "Use parameterized queries with bound placeholders instead of string formatting or concatenation."
        }
        "SEC-CMDI-001" => {
            "Pass explicit argv elements without invoking a shell (`shell=False` or `Command::new(bin).arg(val)`), or escape arguments with `shlex.quote` / `shell_escape`."
        }
        "SEC-PATH-001" => {
            "Canonicalize and validate paths against an allowed base directory (`canonicalize`, `os.path.realpath`, `secure_filename`, `PathJail`) before file access."
        }
        "SEC-XSS-001" => {
            "Escape untrusted output with context-aware HTML escaping (`html.escape`, `markupsafe.escape`, `bleach.clean`, `escape_html`) before rendering."
        }
        "SEC-DESER-001" => {
            "Replace unsafe loaders (`pickle.loads`, `yaml.load`, `marshal.loads`) with safe parsers (`yaml.safe_load`, `ast.literal_eval`, `serde_json::from_str`)."
        }
        _ => "Apply the required sanitizer on all control-flow paths before reaching the sink.",
    }
}

/// Evaluates an expression string for taint, sanitizers, and dynamic string formatting.
fn eval_expr(
    language: Language,
    env: &TaintEnv,
    expr: &str,
    span: &Span,
    depth: usize,
) -> EvalResult {
    if depth >= MAX_EXPR_DEPTH {
        return EvalResult::clean();
    }
    let s = strip_outer_parens(expr.trim());
    if s.is_empty() || is_scalar_literal(s) {
        return EvalResult::clean();
    }

    // Python inline ternary `a if cond else b`.
    if language == Language::Python
        && let Some((true_arm, false_arm)) = split_python_ternary(s)
    {
        let t_res = eval_expr(language, env, true_arm, span, depth + 1);
        let f_res = eval_expr(language, env, false_arm, span, depth + 1);
        return EvalResult {
            state: t_res.state.join(&f_res.state),
            is_formatted: t_res.is_formatted || f_res.is_formatted,
        };
    }

    // Python f-string `f"...{expr}..."`.
    if has_fstring_prefix(s) {
        let parts = extract_fstring_exprs(s);
        let mut states = Vec::new();
        for part in parts {
            let res = eval_expr(language, env, part, span, depth + 1);
            if res.state.level != TaintLevel::Clean {
                states.push(res.state);
            }
        }
        let state = join_non_clean(&states);
        let is_formatted = state.level != TaintLevel::Clean;
        return EvalResult {
            state,
            is_formatted,
        };
    }

    // Top-level string concatenation `+` or Python `%` formatting.
    let plus_parts = split_top_level_binop(s, '+');
    if plus_parts.len() >= 2 {
        let mut states = Vec::new();
        for part in plus_parts {
            let res = eval_expr(language, env, part, span, depth + 1);
            if res.state.level != TaintLevel::Clean {
                states.push(res.state);
            }
        }
        let state = join_non_clean(&states);
        let is_formatted = state.level != TaintLevel::Clean;
        return EvalResult {
            state,
            is_formatted,
        };
    }

    if language == Language::Python {
        let mod_parts = split_top_level_binop(s, '%');
        if mod_parts.len() >= 2 {
            let mut states = Vec::new();
            for part in mod_parts {
                let res = eval_expr(language, env, part, span, depth + 1);
                if res.state.level != TaintLevel::Clean {
                    states.push(res.state);
                }
            }
            let state = join_non_clean(&states);
            let is_formatted = state.level != TaintLevel::Clean;
            return EvalResult {
                state,
                is_formatted,
            };
        }
    }

    // Nested or standalone call expression `callee(args)`.
    if let Some((callee, raw_args)) = split_outer_call(s) {
        let (recv_opt, meth_name) = match split_method_receiver(callee) {
            Some((r, m)) => (Some(r), m),
            None => (None, callee),
        };
        let mut pos_args = Vec::new();
        let mut kw_args = Vec::new();
        for part in split_top_level(raw_args, ',') {
            if part.is_empty() {
                continue;
            }
            if let Some((k, v)) = split_kwarg(part) {
                kw_args.push((k.to_string(), v.to_string()));
            } else {
                pos_args.push(part.to_string());
            }
        }
        let full = if recv_opt.is_some() {
            callee.to_string()
        } else {
            meth_name.to_string()
        };
        return eval_call_expr(
            language,
            env,
            meth_name,
            recv_opt,
            &pos_args,
            &kw_args,
            &full,
            span,
            depth + 1,
        );
    }

    // Direct taint source expressions such as `sys.argv[1]` or `request.args["id"]`.
    if let Some(origin) = classify_source(language, s, s) {
        let mut st = TaintState {
            level: TaintLevel::Tainted,
            mask: SanitizerMask::NONE,
            origin: origin.to_string(),
            steps: Vec::new(),
        };
        st.push_step(TaintStep {
            kind: "source".to_string(),
            symbol: s.to_string(),
            span: span.clone(),
            level: TaintLevel::Tainted,
            mask: SanitizerMask::NONE,
            note: format!("untrusted data from source `{origin}`"),
        });
        return EvalResult {
            state: st,
            is_formatted: false,
        };
    }

    // Variable lookup (exact match, stripped reference, or base identifier before `[idx]`/`.field`).
    let unref = strip_ref_prefix(s);
    if let Some(st) = env.vars.get(s) {
        return EvalResult {
            state: st.clone(),
            is_formatted: env.formatted_vars.contains(s),
        };
    }
    if let Some(st) = env.vars.get(unref) {
        return EvalResult {
            state: st.clone(),
            is_formatted: env.formatted_vars.contains(unref),
        };
    }
    if let Some(base) = base_var_name(unref)
        && let Some(st) = env.vars.get(base)
    {
        return EvalResult {
            state: st.clone(),
            is_formatted: env.formatted_vars.contains(base),
        };
    }

    EvalResult::clean()
}

#[allow(clippy::too_many_arguments)]
fn eval_call_expr(
    language: Language,
    env: &TaintEnv,
    callee: &str,
    receiver: Option<&str>,
    args: &[String],
    kwargs: &[(String, String)],
    full_callee: &str,
    span: &Span,
    depth: usize,
) -> EvalResult {
    if depth >= MAX_EXPR_DEPTH {
        return EvalResult::clean();
    }
    let short = callee_short_name(callee);
    if is_predicate_method(short) {
        return EvalResult::clean();
    }

    // Check if the callee itself introduces untrusted external data.
    if let Some(origin) = classify_source(language, full_callee, full_callee) {
        let mut st = TaintState {
            level: TaintLevel::Tainted,
            mask: SanitizerMask::NONE,
            origin: origin.to_string(),
            steps: Vec::new(),
        };
        st.push_step(TaintStep {
            kind: "source".to_string(),
            symbol: full_callee.to_string(),
            span: span.clone(),
            level: TaintLevel::Tainted,
            mask: SanitizerMask::NONE,
            note: format!("untrusted data from source `{origin}`"),
        });
        return EvalResult {
            state: st,
            is_formatted: false,
        };
    }

    let is_format_call =
        full_callee == "format!" || full_callee.ends_with("::format!") || short == "format";

    let mut states = Vec::new();
    let mut is_formatted = false;

    if let Some(recv) = receiver {
        let r_res = eval_expr(language, env, recv, span, depth + 1);
        if r_res.state.level != TaintLevel::Clean {
            states.push(r_res.state);
        }
        is_formatted |= r_res.is_formatted;
    }

    for arg in args {
        let a_res = eval_expr(language, env, arg, span, depth + 1);
        if a_res.state.level != TaintLevel::Clean {
            states.push(a_res.state);
        }
        is_formatted |= a_res.is_formatted;
    }

    // Rust 2021+ implicit format captures: `format!("SELECT {user}")`.
    if full_callee == "format!" || full_callee.ends_with("::format!") {
        if let Some(template) = args.first() {
            for ident in extract_rust_format_captures(template) {
                if let Some(st) = env.vars.get(ident) {
                    states.push(st.clone());
                }
            }
        }
    }

    for (_, val) in kwargs {
        let v_res = eval_expr(language, env, val, span, depth + 1);
        if v_res.state.level != TaintLevel::Clean {
            states.push(v_res.state);
        }
        is_formatted |= v_res.is_formatted;
    }

    let mut state = join_non_clean(&states);
    if is_format_call && state.level != TaintLevel::Clean {
        is_formatted = true;
        state.push_step(TaintStep {
            kind: "propagate".to_string(),
            symbol: full_callee.to_string(),
            span: span.clone(),
            level: state.level,
            mask: state.mask,
            note: format!("string formatting via `{full_callee}`"),
        });
    }

    let full_expr = format_call_snippet(full_callee, args, kwargs);
    let san_callee = classify_sanitizer(language, full_callee, full_callee);
    let san_expr = if language == Language::Rust && full_expr.contains("Command::new") {
        classify_sanitizer(language, full_callee, &full_expr)
    } else {
        SanitizerMask::NONE
    };
    let san_mask = san_callee.union(san_expr);

    if state.level != TaintLevel::Clean && !san_mask.is_empty() {
        state.mask = state.mask.union(san_mask);
        state.push_step(TaintStep {
            kind: "sanitize".to_string(),
            symbol: full_callee.to_string(),
            span: span.clone(),
            level: state.level,
            mask: state.mask,
            note: format!(
                "applied sanitizer [{}] via `{full_callee}`",
                san_mask.names().join(", ")
            ),
        });
    }

    EvalResult {
        state,
        is_formatted,
    }
}

fn is_var_formatted(env: &TaintEnv, expr: &str) -> bool {
    let s = strip_ref_prefix(expr);
    env.formatted_vars.contains(s)
        || base_var_name(s).is_some_and(|b| env.formatted_vars.contains(b))
}

fn is_predicate_method(short: &str) -> bool {
    matches!(
        short,
        "len"
            | "is_empty"
            | "is_none"
            | "is_some"
            | "is_ok"
            | "is_err"
            | "starts_with"
            | "ends_with"
            | "contains"
            | "isdigit"
            | "isalpha"
            | "isalnum"
            | "isspace"
            | "eq"
            | "count"
    )
}

fn split_kwarg(part: &str) -> Option<(&str, &str)> {
    let eq = part.find('=')?;
    // Ignore `==`, `!=`, `<=`, `>=`.
    if part.as_bytes().get(eq + 1) == Some(&b'=') {
        return None;
    }
    if eq > 0 && matches!(part.as_bytes()[eq - 1], b'!' | b'<' | b'>') {
        return None;
    }
    let key = part[..eq].trim();
    let val = part[eq + 1..].trim();
    if is_simple_ident(key) && !val.is_empty() {
        Some((key, val))
    } else {
        None
    }
}

fn format_full_callee(callee: &str, receiver: Option<&str>) -> String {
    match receiver {
        Some(recv) if !recv.is_empty() && !callee.contains('.') => format!("{recv}.{callee}"),
        _ => callee.to_string(),
    }
}

fn format_call_snippet(full_callee: &str, args: &[String], kwargs: &[(String, String)]) -> String {
    let mut parts: Vec<String> = args.to_vec();
    for (k, v) in kwargs {
        parts.push(format!("{k}={v}"));
    }
    format!("{full_callee}({})", parts.join(", "))
}

fn join_non_clean(states: &[TaintState]) -> TaintState {
    let mut acc: Option<TaintState> = None;
    for st in states {
        if st.level == TaintLevel::Clean {
            continue;
        }
        acc = Some(match acc {
            Some(prev) => prev.join(st),
            None => st.clone(),
        });
    }
    acc.unwrap_or_else(TaintState::clean)
}

fn join_optional_state(prev: Option<TaintState>, next: TaintState) -> TaintState {
    match prev {
        Some(p) if p.level != TaintLevel::Clean => p.join(&next),
        _ => next,
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.span
            .file
            .cmp(&b.span.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
}
