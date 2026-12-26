//! Interprocedural side-effect indexing and bounded fixed-point propagation
//! for `undocy-review`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod classify;

use std::collections::{BTreeMap, BTreeSet};

use ur_core::{
    EffectFlags, EffectSummary, FunctionEffect, Language, UirFunction, UirOp, WorkspaceIr,
};

use classify::{
    format_call_name, has_qualified_suffix, is_awaited_python_ambiguous_call,
    is_blocking_offload_boundary, is_known_external_prefix, is_python_none_literal, short_name,
    strip_self_prefix,
};
pub use classify::{function_returns_optional, is_known_blocking_call};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Bitmask of flags propagated transitively across call edges in pass 2.
///
/// `CALLS_BLOCKING_IO` is gated per edge by [`is_blocking_offload_boundary`].
const ALWAYS_PROPAGATED_FLAGS: EffectFlags = EffectFlags(
    EffectFlags::SPAWNS_TASK.0 | EffectFlags::HOLDS_GLOBAL_MUT.0 | EffectFlags::ACQUIRES_LOCK.0,
);

/// Builds a deterministic workspace-wide [`EffectSummary`] using two passes:
///
/// 1. Pass 1 extracts direct [`EffectFlags`], callees, blocking callees, and
///    lock targets from every function's flat [`UirOp`] slice.
/// 2. Pass 2 performs bounded Jacobi (double-buffered) fixed-point propagation
///    for up to `max_iters.max(1)` iterations, propagating `CALLS_BLOCKING_IO`
///    (with transitive `blocking_callees`), `SPAWNS_TASK`, `HOLDS_GLOBAL_MUT`,
///    and `ACQUIRES_LOCK`.
///
/// `CALLS_BLOCKING_IO` does not propagate across `spawn_blocking`,
/// `run_in_executor`, or `to_thread` offload boundaries. Mutual recursion
/// terminates cleanly once flags and `blocking_callees` stabilize.
pub fn build_effect_index(ir: &WorkspaceIr, max_iters: usize) -> EffectSummary {
    let mut functions: BTreeMap<String, FunctionEffect> = BTreeMap::new();
    let mut by_short_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut parent_types: BTreeMap<String, Option<String>> = BTreeMap::new();

    for module in ir.modules.values() {
        for func in &module.functions {
            let key = format!("{}::{}", func.file, func.qualified_name);
            let ops = module.function_ops(func);
            let effect = extract_direct_effects(func, ops);

            by_short_sets
                .entry(func.name.clone())
                .or_default()
                .insert(key.clone());
            parent_types.insert(key.clone(), func.parent_type.clone());
            functions.insert(key, effect);
        }
    }

    let by_short_name: BTreeMap<String, Vec<String>> = by_short_sets
        .into_iter()
        .map(|(name, keys)| (name, keys.into_iter().collect()))
        .collect();

    let mut summary = EffectSummary {
        functions,
        by_short_name,
        iterations: 0,
        converged: false,
    };

    // Precompute deterministic adjacency edges using pass-1 symbol layout.
    let call_graph = build_call_graph(&summary, &parent_types);

    // Maintain blocking callees as `BTreeSet` during relaxation to avoid repeated sort/dedup.
    let mut blocking_sets: BTreeMap<String, BTreeSet<String>> = summary
        .functions
        .iter()
        .map(|(k, fe)| (k.clone(), fe.blocking_callees.iter().cloned().collect()))
        .collect();
    let mut flag_map: BTreeMap<String, EffectFlags> = summary
        .functions
        .iter()
        .map(|(k, fe)| (k.clone(), fe.flags))
        .collect();

    let limit = max_iters.max(1);
    let mut converged = false;
    let mut iterations = 0usize;

    // Double-buffered (Jacobi) propagation guarantees hop-count convergence
    // independent of alphabetical module/function key ordering.
    for _ in 0..limit {
        iterations += 1;
        let mut next_flags = flag_map.clone();
        let mut next_blocking = blocking_sets.clone();
        let mut changed = false;

        for (caller_key, edges) in &call_graph {
            let Some(caller_flag_slot) = next_flags.get_mut(caller_key) else {
                continue;
            };
            let Some(caller_blocking_slot) = next_blocking.get_mut(caller_key) else {
                continue;
            };

            let old_flags = *caller_flag_slot;
            let old_blocking_len = caller_blocking_slot.len();

            for (callee_key, propagate_blocking) in edges {
                if let Some(&target_flags) = flag_map.get(callee_key) {
                    let masked = EffectFlags(target_flags.0 & ALWAYS_PROPAGATED_FLAGS.0);
                    caller_flag_slot.insert(masked);

                    if *propagate_blocking && target_flags.has(EffectFlags::CALLS_BLOCKING_IO) {
                        caller_flag_slot.insert(EffectFlags::CALLS_BLOCKING_IO);
                        if let Some(target_blocking) = blocking_sets.get(callee_key) {
                            for item in target_blocking {
                                caller_blocking_slot.insert(item.clone());
                            }
                        }
                    }
                }
            }

            if *caller_flag_slot != old_flags || caller_blocking_slot.len() != old_blocking_len {
                changed = true;
            }
        }

        flag_map = next_flags;
        blocking_sets = next_blocking;

        if !changed {
            converged = true;
            break;
        }
    }

    for (key, effect) in &mut summary.functions {
        if let Some(&flags) = flag_map.get(key) {
            effect.flags = flags;
        }
        if let Some(blocking) = blocking_sets.remove(key) {
            effect.blocking_callees = blocking.into_iter().collect();
        }
    }

    summary.iterations = iterations;
    summary.converged = converged;
    summary
}

/// Resolves `callee` invoked from `caller_file` against `index` in deterministic sorted order.
///
/// Resolution priority:
/// 1. Exact key match (`callee`).
/// 2. Exact caller-file key match (`<caller_file>::<callee>`).
/// 3. Same-file qualified or unqualified match via `by_short_name` (and stop here
///    for `self.` / `Self::` / `cls.` calls).
/// 4. Cross-file exact/suffix `qualified_name` match when `callee` is qualified.
/// 5. Unique cross-file short-name fallback via `by_short_name`, skipping known
///    external/stdlib prefixes to prevent false cross-file linkage.
pub fn resolve_callee_effects<'a>(
    index: &'a EffectSummary,
    caller_file: &str,
    callee: &str,
) -> Vec<&'a FunctionEffect> {
    let trimmed = callee.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    if let Some(exact) = index.functions.get(trimmed) {
        return vec![exact];
    }

    let local_key = format!("{caller_file}::{trimmed}");
    if let Some(local) = index.functions.get(&local_key) {
        return vec![local];
    }

    let (is_self_recv, lookup_name) = strip_self_prefix(trimmed);
    let short = short_name(lookup_name);
    if short.is_empty() {
        return Vec::new();
    }

    let Some(raw_keys) = index.by_short_name.get(short.as_ref()) else {
        return Vec::new();
    };

    // Collect into a `BTreeMap` so output is always deduplicated and sorted by key.
    let mut candidates: BTreeMap<&'a str, &'a FunctionEffect> = BTreeMap::new();
    for key in raw_keys {
        if let Some((stored_key, effect)) = index.functions.get_key_value(key.as_str()) {
            candidates.insert(stored_key.as_str(), effect);
        }
    }
    if candidates.is_empty() {
        return Vec::new();
    }

    let lookup_is_qualified = lookup_name.contains("::") || lookup_name.contains('.');

    // Same-file exact qualified match takes precedence over unqualified short-name matches.
    let same_file_qualified: Vec<&'a FunctionEffect> = candidates
        .values()
        .copied()
        .filter(|fe| {
            fe.file == caller_file
                && (fe.qualified_name == lookup_name
                    || has_qualified_suffix(&fe.qualified_name, lookup_name))
        })
        .collect();
    if !same_file_qualified.is_empty() {
        return same_file_qualified;
    }

    if is_self_recv || !lookup_is_qualified {
        let same_file: Vec<&'a FunctionEffect> = candidates
            .values()
            .copied()
            .filter(|fe| fe.file == caller_file)
            .collect();
        if !same_file.is_empty() {
            return same_file;
        }
    }

    if is_self_recv {
        return Vec::new();
    }

    if lookup_is_qualified {
        let cross_qualified: Vec<&'a FunctionEffect> = candidates
            .values()
            .copied()
            .filter(|fe| {
                fe.qualified_name == lookup_name
                    || has_qualified_suffix(&fe.qualified_name, lookup_name)
            })
            .collect();
        if !cross_qualified.is_empty() {
            return cross_qualified;
        }
    }

    if is_known_external_prefix(lookup_name) {
        return Vec::new();
    }

    if candidates.len() == 1 {
        return candidates.into_values().collect();
    }

    Vec::new()
}

fn extract_direct_effects(func: &UirFunction, ops: &[UirOp]) -> FunctionEffect {
    let mut flags = EffectFlags::NONE;
    let mut callees: BTreeSet<String> = BTreeSet::new();
    let mut blocking_callees: BTreeSet<String> = BTreeSet::new();
    let mut lock_targets: BTreeSet<String> = BTreeSet::new();

    if func.is_async {
        flags.insert(EffectFlags::IS_ASYNC);
    }
    if function_returns_optional(func) {
        flags.insert(EffectFlags::RETURNS_OPTIONAL);
    }

    for (idx, op) in ops.iter().enumerate() {
        match op {
            UirOp::Call {
                callee,
                receiver,
                result_var,
                is_method,
                ..
            } => {
                let call_name =
                    format_call_name(func.language, callee, receiver.as_deref(), *is_method);
                if !call_name.is_empty() {
                    callees.insert(call_name.clone());
                }

                let skip_awaited_ambiguous = func.language == Language::Python
                    && is_awaited_python_ambiguous_call(
                        ops,
                        idx,
                        callee,
                        receiver.as_deref(),
                        result_var.as_deref(),
                    );
                if !skip_awaited_ambiguous
                    && is_known_blocking_call(func.language, callee, receiver.as_deref())
                {
                    flags.insert(EffectFlags::CALLS_BLOCKING_IO);
                    if !call_name.is_empty() {
                        blocking_callees.insert(call_name);
                    }
                }
            }
            UirOp::Return {
                expr: Some(expr), ..
            } => {
                if func.language == Language::Python && is_python_none_literal(expr) {
                    flags.insert(EffectFlags::RETURNS_OPTIONAL);
                }
            }
            UirOp::SpawnTask { .. } => {
                flags.insert(EffectFlags::SPAWNS_TASK);
            }
            UirOp::GlobalMut { .. } => {
                flags.insert(EffectFlags::HOLDS_GLOBAL_MUT);
            }
            UirOp::LockAcquire { target, .. } => {
                flags.insert(EffectFlags::ACQUIRES_LOCK);
                let trimmed = target.trim();
                if !trimmed.is_empty() {
                    lock_targets.insert(trimmed.to_string());
                }
            }
            UirOp::ResourceAcquire { .. } => {
                flags.insert(EffectFlags::OPENS_RESOURCE);
            }
            UirOp::UnsafeOp { .. } => {
                flags.insert(EffectFlags::UNSAFE_BLOCK);
            }
            UirOp::ExceptHandler {
                is_swallowed: true, ..
            } => {
                flags.insert(EffectFlags::SWALLOWS_EXCEPTION);
            }
            _ => {}
        }
    }

    FunctionEffect {
        file: func.file.clone(),
        name: func.name.clone(),
        qualified_name: func.qualified_name.clone(),
        sym_id: func.sym_id,
        span: func.span.clone(),
        flags,
        callees: callees.into_iter().collect(),
        blocking_callees: blocking_callees.into_iter().collect(),
        lock_targets: lock_targets.into_iter().collect(),
    }
}

/// Resolves direct call edges `(target_key, propagate_blocking)` for every function.
fn build_call_graph(
    summary: &EffectSummary,
    parent_types: &BTreeMap<String, Option<String>>,
) -> BTreeMap<String, Vec<(String, bool)>> {
    let mut graph = BTreeMap::new();
    for (caller_key, effect) in &summary.functions {
        let mut resolved_edges: BTreeMap<String, bool> = BTreeMap::new();
        let parent_type = parent_types.get(caller_key).and_then(Option::as_deref);

        for callee in &effect.callees {
            let propagate_blocking = !is_blocking_offload_boundary(callee);
            let targets = resolve_with_parent_hint(summary, &effect.file, parent_type, callee);
            for target in targets {
                let target_key = format!("{}::{}", target.file, target.qualified_name);
                if &target_key == caller_key {
                    continue;
                }
                resolved_edges
                    .entry(target_key)
                    .and_modify(|prev| *prev = *prev || propagate_blocking)
                    .or_insert(propagate_blocking);
            }
        }

        graph.insert(caller_key.clone(), resolved_edges.into_iter().collect());
    }
    graph
}

fn resolve_with_parent_hint<'a>(
    summary: &'a EffectSummary,
    caller_file: &str,
    parent_type: Option<&str>,
    callee: &str,
) -> Vec<&'a FunctionEffect> {
    let (is_self_recv, rest) = strip_self_prefix(callee);
    if is_self_recv {
        if let Some(parent) = parent_type {
            for sep in ["::", "."] {
                let qualified = format!("{parent}{sep}{rest}");
                let local_key = format!("{caller_file}::{qualified}");
                if let Some(target) = summary.functions.get(&local_key) {
                    return vec![target];
                }
            }
        }
    }
    resolve_callee_effects(summary, caller_file, callee)
}

#[cfg(test)]
mod tests;
