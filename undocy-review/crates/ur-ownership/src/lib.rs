//! Lock-order deadlock (`CONC-001`), async guard-across-await (`CONC-002`),
//! and Python resource-leak (`RES-001`) ownership analysis.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod locks;
mod resources;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use ur_core::types::{Finding, Span};
use ur_core::uir::{ScopeKind, UirModule, WorkspaceIr};
use ur_graph::find_lock_deadlock_cycles;
use ur_sha256::sha256_prefix;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runs lock-order deadlock (`CONC-001`), Rust async guard-across-await (`CONC-002`),
/// and Python unclosed resource-leak (`RES-001`) analyses across an entire workspace.
///
/// Findings are deterministically sorted by `(file, start_line, rule_id, fingerprint)`.
pub fn analyze_workspace_ownership(ir: &WorkspaceIr) -> Vec<Finding> {
    analyze_modules(ir.modules.values())
}

/// Runs ownership analyses scoped to a single [`UirModule`].
///
/// Findings are deterministically sorted by `(file, start_line, rule_id, fingerprint)`.
pub fn analyze_module_ownership(module: &UirModule) -> Vec<Finding> {
    analyze_modules(std::iter::once(module))
}

/// Extracts sorted, deduplicated lock-acquisition ordering edges `(held, acquired)` and
/// the earliest source [`Span`] observed for each edge across `ir`.
#[allow(clippy::type_complexity)]
pub fn collect_lock_edges(
    ir: &WorkspaceIr,
) -> (Vec<(String, String)>, BTreeMap<(String, String), Span>) {
    locks::collect_lock_edges_from_modules(ir.modules.values())
}

fn analyze_modules<'a>(modules: impl IntoIterator<Item = &'a UirModule>) -> Vec<Finding> {
    let module_refs: Vec<&UirModule> = modules.into_iter().collect();
    let (lock_edges, edge_spans) =
        locks::collect_lock_edges_from_modules(module_refs.iter().copied());

    let mut findings = Vec::new();
    if !lock_edges.is_empty() {
        let cycles = find_lock_deadlock_cycles(&lock_edges);
        findings.extend(locks::build_deadlock_findings(&cycles, &edge_spans));
    }

    for module in module_refs {
        for func in &module.functions {
            let ops = module.function_ops(func);
            findings.extend(locks::analyze_async_lock_awaits(func, ops));
            findings.extend(resources::analyze_python_resource_leaks(func, ops));
        }
    }

    sort_and_dedup_findings(&mut findings);
    findings
}

/// Returns `true` for item-defining scopes whose bodies execute independently when invoked
/// rather than inline within their enclosing function.
pub(crate) fn is_nested_item_scope(kind: ScopeKind) -> bool {
    matches!(
        kind,
        ScopeKind::Function
            | ScopeKind::Class
            | ScopeKind::Struct
            | ScopeKind::Impl
            | ScopeKind::Trait
    )
}

/// Builds a deterministic finding fingerprint formatted as `sha256:<16 lowercase hex chars>`.
pub(crate) fn make_fingerprint(rule_id: &str, parts: &[&str]) -> String {
    let mut payload = String::from(rule_id);
    for part in parts {
        payload.push('|');
        payload.push_str(part);
    }
    format!("sha256:{}", sha256_prefix(payload.as_bytes(), 16))
}

fn sort_and_dedup_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        a.span
            .file
            .cmp(&b.span.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    findings.dedup_by(|a, b| {
        a.span.file == b.span.file
            && a.span.start_line == b.span.start_line
            && a.rule_id == b.rule_id
            && a.fingerprint == b.fingerprint
    });
}
