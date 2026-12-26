//! Noise-safe call-graph edge enrichment and bounded blast-radius impact analysis.
//!
//! [`append_call_edges`] resolves AST [`CallSite`](crate::graph_ir::CallSite) entries into
//! `file:<path>` [`EdgeKind::Call`] edges without mutating existing structural edges or
//! creating all-to-all hairballs on ambiguous short method names. [`compute_impact_radius`]
//! performs cycle-safe BFS traversal across the unified [`ProjectGraphIR`] graph, recording
//! cross-language boundaries and statically reachable upstream test files.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::graph_ir::{EdgeKind, GraphEdge, ImpactReport, ProjectGraphIR};
use crate::manifest::FileAnalysis;

/// Maximum allowed BFS depth for [`compute_impact_radius`].
const MAX_IMPACT_DEPTH: usize = 10;

/// Ultra-common symbol/method names that must never link cross-file unless explicitly
/// qualified against an already-imported module or type.
const ULTRA_COMMON_METHOD_NAMES: &[&str] = &[
    "new",
    "get",
    "set",
    "run",
    "from",
    "into",
    "default",
    "clone",
    "copy",
    "len",
    "push",
    "pop",
    "add",
    "put",
    "ok",
    "err",
    "some",
    "none",
    "eq",
    "cmp",
    "hash",
    "fmt",
    "drop",
    "iter",
    "next",
    "map",
    "filter",
    "collect",
    "unwrap",
    "expect",
    "to_string",
    "as_str",
    "as_ref",
    "as_mut",
    "is_empty",
    "contains",
    "clear",
    "keys",
    "values",
    "items",
    "str",
    "int",
    "float",
    "bool",
    "list",
    "dict",
    "tuple",
    "range",
    "super",
    "type",
    "try_from",
    "try_into",
    "deref",
    "index",
    "enter",
    "exit",
    "init",
    "main",
    "test",
    "log",
    "info",
    "warn",
    "error",
    "debug",
    "trace",
    "print",
    "println",
];

/// Broader generic names disallowed from un-imported whole-repo unique fallback matching.
const REPO_WIDE_AMBIGUOUS_NAMES: &[&str] = &[
    "update",
    "delete",
    "remove",
    "insert",
    "read",
    "write",
    "open",
    "close",
    "send",
    "recv",
    "call",
    "find",
    "split",
    "join",
    "trim",
    "strip",
    "replace",
    "format",
    "parse",
    "push_str",
    "extend",
    "append",
    "sort",
    "reverse",
    "first",
    "last",
    "head",
    "tail",
    "slice",
    "fetch",
    "load",
    "save",
    "start",
    "stop",
    "reset",
    "check",
    "build",
    "create",
    "make",
    "handle",
    "process",
    "execute",
    "apply",
    "emit",
    "then",
    "zip",
    "sum",
    "min",
    "max",
    "abs",
    "round",
    "floor",
    "ceil",
    "json",
    "text",
    "bytes",
    "get_mut",
    "isinstance",
    "hasattr",
    "getattr",
    "setattr",
    "enumerate",
    "sorted",
    "reversed",
    "flush",
    "seek",
    "tell",
    "bind",
    "listen",
    "accept",
    "connect",
];

/// Enrich `ir.edges` with noise-safe `file:<path>` [`EdgeKind::Call`] edges resolved from
/// `files`' static call sites.
///
/// Resolution strictly prioritizes:
/// 1. Same-file definitions (absorbs local/shadowed names so they do not leak cross-file).
/// 2. Exported symbols in files already linked by `Import`, `ModDecl`, or `PyO3Link` edges
///    (skipping ultra-common method names unless qualified by the target module or type).
/// 3. Repo-wide uniquely exported symbols (`len == 1`, callee length `>= 4`, non-ambiguous).
///
/// Existing structural edges are never overwritten, duplicate `(from, to, EdgeKind::Call)`
/// edges are skipped, and `in_cycle` / `layer_violation` flags mirror `ir`'s current state.
pub fn append_call_edges(files: &[FileAnalysis], ir: &mut ProjectGraphIR) {
    let file_node_ids: BTreeSet<String> = ir
        .nodes
        .iter()
        .filter(|n| n.id.starts_with("file:"))
        .map(|n| n.id.clone())
        .collect();

    // Map workspace-relative file path -> FileAnalysis for fast deterministic lookups.
    let mut files_by_path: BTreeMap<&str, &FileAnalysis> = BTreeMap::new();
    let mut local_symbols: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut exported_by_file: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut global_exports: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for file in files {
        let rel = file.rel_path.as_str();
        files_by_path.insert(rel, file);

        let locals = local_symbols.entry(rel).or_default();
        let exports = exported_by_file.entry(rel).or_default();

        for sym in &file.defined_exports {
            let name = sym.name.trim();
            if name.is_empty() || name == "default" {
                continue;
            }
            locals.insert(name);
            exports.insert(name);
            global_exports.entry(name).or_default().insert(rel);
        }
        for func in &file.functions {
            let name = func.name.trim();
            if !name.is_empty() {
                locals.insert(name);
            }
        }
        for entity in &file.contract_entities {
            let name = entity.name.trim();
            if !name.is_empty() {
                locals.insert(name);
            }
        }
    }

    // Index existing edges once so structural links are preserved and imports guide resolution.
    let mut imported_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut existing_call_edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut layer_violation_pairs: BTreeSet<(String, String)> = BTreeSet::new();

    for edge in &ir.edges {
        if edge.kind == EdgeKind::Call {
            existing_call_edges.insert((edge.from.clone(), edge.to.clone()));
        }
        if edge.layer_violation {
            layer_violation_pairs.insert((edge.from.clone(), edge.to.clone()));
        }
        if matches!(
            edge.kind,
            EdgeKind::Import | EdgeKind::ModDecl | EdgeKind::PyO3Link
        ) && let Some(target_file) = edge.to.strip_prefix("file:")
        {
            imported_by_file
                .entry(edge.from.clone())
                .or_default()
                .insert(target_file.to_owned());
        }
    }

    for violation in &ir.layer_violations {
        layer_violation_pairs.insert((violation.from.clone(), violation.to.clone()));
        layer_violation_pairs.insert((
            ensure_file_node_id(&violation.from),
            ensure_file_node_id(&violation.to),
        ));
    }

    // Collect deduplicated candidate `(from_id, to_id) -> (caller_file, earliest_line)`.
    let mut new_calls: BTreeMap<(String, String), (String, u32)> = BTreeMap::new();

    for file in files {
        let from_id = format!("file:{}", file.rel_path);
        if !file_node_ids.contains(&from_id) {
            continue;
        }
        let locals = local_symbols.get(file.rel_path.as_str());
        let imports = imported_by_file.get(&from_id);

        for call in &file.call_sites {
            let Some(parsed) = parse_callee(&call.callee) else {
                continue;
            };

            // Priority 1: same-file definition absorbs local/shadowed calls cleanly.
            if locals.is_some_and(|set| set.contains(parsed.leaf)) {
                continue;
            }

            let resolved_target = resolve_imported_target(
                &parsed,
                imports,
                &files_by_path,
                &exported_by_file,
                file.rel_path.as_str(),
            )
            .or_else(|| {
                resolve_unique_global_target(&parsed, &global_exports, &files_by_path, file)
            });

            let Some(target_file) = resolved_target else {
                continue;
            };
            if target_file == file.rel_path.as_str() {
                continue;
            }
            let to_id = format!("file:{target_file}");
            if !file_node_ids.contains(&to_id) {
                continue;
            }

            let key = (from_id.clone(), to_id);
            if existing_call_edges.contains(&key) {
                continue;
            }
            new_calls
                .entry(key)
                .and_modify(|entry| {
                    if call.line < entry.1 {
                        entry.1 = call.line;
                    }
                })
                .or_insert_with(|| (file.rel_path.clone(), call.line));
        }
    }

    let has_any_call_edge =
        !new_calls.is_empty() || ir.edges.iter().any(|e| e.kind == EdgeKind::Call);
    if !has_any_call_edge {
        return;
    }

    for ((from, to), (caller_file, line)) in new_calls {
        let layer_violation = layer_violation_pairs.contains(&(from.clone(), to.clone()));
        ir.edges.push(GraphEdge {
            from,
            to,
            kind: EdgeKind::Call,
            file: caller_file,
            line,
            in_cycle: false,
            layer_violation,
            runtime_verified: false,
        });
    }
    ir.edges.sort();

    // Recompute Tarjan SCCs after adding `EdgeKind::Call` edges so call-induced cycles and
    // `in_cycle` edge flags stay consistent across imports, bridges, and direct calls.
    let file_ids: Vec<String> = file_node_ids.into_iter().collect();
    let (cycles, scc_membership) = crate::import_graph::detect_cycles_tarjan(&file_ids, &ir.edges);
    for edge in &mut ir.edges {
        edge.in_cycle = crate::import_graph::is_internal_cycle_edge(edge.kind)
            && matches!(
                (
                    scc_membership.get(edge.from.as_str()),
                    scc_membership.get(edge.to.as_str())
                ),
                (Some(a), Some(b)) if a == b
            );
    }
    ir.cycles = cycles;
}

/// Compute bounded upstream/downstream blast radius for `target` within `ir`.
///
/// `max_depth` is clamped to `1..=10`. Cycles terminate cleanly via separate upstream and
/// downstream `visited` sets. Any traversed [`EdgeKind::PyO3Link`] or [`EdgeKind::HttpBridge`]
/// edge is logged in `cross_language_hops`, and any reachable upstream test node is reported
/// in `impacted_tests`.
#[must_use]
pub fn compute_impact_radius(
    ir: &ProjectGraphIR,
    target: &str,
    direction: &str,
    max_depth: usize,
) -> ImpactReport {
    let clamped_depth = max_depth.clamp(1, MAX_IMPACT_DEPTH);
    let normalized_direction = match direction.trim().to_ascii_lowercase().as_str() {
        "upstream" => "upstream",
        "downstream" => "downstream",
        _ => "both",
    };

    let matched_nodes = match_target_nodes(ir, target);
    if matched_nodes.is_empty() {
        return ImpactReport {
            target: target.to_owned(),
            matched_nodes,
            direction: normalized_direction.to_owned(),
            max_depth: clamped_depth,
            upstream_callers: Vec::new(),
            downstream_callees: Vec::new(),
            cross_language_hops: Vec::new(),
            impacted_tests: Vec::new(),
        };
    }

    let mut incoming: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    let mut outgoing: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    for edge in &ir.edges {
        incoming.entry(edge.to.as_str()).or_default().push(edge);
        outgoing.entry(edge.from.as_str()).or_default().push(edge);
    }

    let node_files: BTreeMap<&str, &str> = ir
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n.file.as_str()))
        .collect();

    let mut upstream_callers: BTreeSet<String> = BTreeSet::new();
    let mut downstream_callees: BTreeSet<String> = BTreeSet::new();
    let mut cross_language_hops: BTreeSet<String> = BTreeSet::new();
    let mut impacted_tests: BTreeSet<String> = BTreeSet::new();

    if normalized_direction == "upstream" || normalized_direction == "both" {
        let mut visited: BTreeSet<String> = matched_nodes.iter().cloned().collect();
        let mut queue: VecDeque<(String, usize)> =
            matched_nodes.iter().map(|id| (id.clone(), 0)).collect();

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= clamped_depth {
                continue;
            }
            let Some(edges) = incoming.get(cur.as_str()) else {
                continue;
            };
            for edge in edges {
                if matches!(edge.kind, EdgeKind::PyO3Link | EdgeKind::HttpBridge) {
                    cross_language_hops
                        .insert(format!("{} -> {} ({:?})", edge.from, edge.to, edge.kind));
                }
                if visited.insert(edge.from.clone()) {
                    upstream_callers.insert(edge.from.clone());
                    let file_hint = node_files
                        .get(edge.from.as_str())
                        .copied()
                        .filter(|p| !p.is_empty())
                        .unwrap_or_else(|| edge.from.strip_prefix("file:").unwrap_or(&edge.from));
                    if looks_like_test_file(file_hint) {
                        impacted_tests.insert(file_hint.to_owned());
                    }
                    queue.push_back((edge.from.clone(), depth + 1));
                }
            }
        }
    }

    if normalized_direction == "downstream" || normalized_direction == "both" {
        let mut visited: BTreeSet<String> = matched_nodes.iter().cloned().collect();
        let mut queue: VecDeque<(String, usize)> =
            matched_nodes.iter().map(|id| (id.clone(), 0)).collect();

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= clamped_depth {
                continue;
            }
            let Some(edges) = outgoing.get(cur.as_str()) else {
                continue;
            };
            for edge in edges {
                if matches!(edge.kind, EdgeKind::PyO3Link | EdgeKind::HttpBridge) {
                    cross_language_hops
                        .insert(format!("{} -> {} ({:?})", edge.from, edge.to, edge.kind));
                }
                if visited.insert(edge.to.clone()) {
                    downstream_callees.insert(edge.to.clone());
                    queue.push_back((edge.to.clone(), depth + 1));
                }
            }
        }
    }

    ImpactReport {
        target: target.to_owned(),
        matched_nodes,
        direction: normalized_direction.to_owned(),
        max_depth: clamped_depth,
        upstream_callers: upstream_callers.into_iter().collect(),
        downstream_callees: downstream_callees.into_iter().collect(),
        cross_language_hops: cross_language_hops.into_iter().collect(),
        impacted_tests: impacted_tests.into_iter().collect(),
    }
}

struct ParsedCallee<'a> {
    leaf: &'a str,
    qualifier: Option<&'a str>,
    is_instance_self_call: bool,
}

fn parse_callee(raw: &str) -> Option<ParsedCallee<'_>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut segments: Vec<&str> = Vec::new();
    for scope_part in trimmed.split("::") {
        for dot_part in scope_part.split('.') {
            let seg = dot_part.trim();
            if !seg.is_empty() {
                segments.push(seg);
            }
        }
    }
    let leaf = *segments.last()?;
    if !is_identifier_like(leaf) {
        return None;
    }

    let is_instance_self_call =
        segments.len() == 2 && matches!(segments[0], "self" | "this" | "cls" | "super");
    let qualifier = if segments.len() >= 2 {
        let prev = segments[segments.len() - 2];
        if matches!(prev, "self" | "this" | "cls" | "super" | "crate" | "mod") {
            None
        } else {
            Some(prev)
        }
    } else {
        None
    };

    Some(ParsedCallee {
        leaf,
        qualifier,
        is_instance_self_call,
    })
}

fn resolve_imported_target<'a>(
    parsed: &ParsedCallee<'_>,
    imports: Option<&BTreeSet<String>>,
    files_by_path: &BTreeMap<&str, &'a FileAnalysis>,
    exported_by_file: &BTreeMap<&str, BTreeSet<&str>>,
    caller_file: &str,
) -> Option<&'a str> {
    let imports = imports?;
    let is_ultra_common = is_ultra_common_name(parsed.leaf);
    let mut matches: Vec<&'a str> = Vec::new();

    for imp_path in imports {
        if imp_path == caller_file {
            continue;
        }
        let Some(imp_file) = files_by_path.get(imp_path.as_str()) else {
            continue;
        };
        let Some(exports) = exported_by_file.get(imp_path.as_str()) else {
            continue;
        };
        if !exports.contains(parsed.leaf) {
            continue;
        }
        if is_ultra_common {
            // Require explicit module/type qualification to link ultra-common names like `new`/`get`.
            let qualified_match = parsed
                .qualifier
                .is_some_and(|qual| file_matches_qualifier(imp_file, qual));
            if !qualified_match {
                continue;
            }
        }
        matches.push(imp_file.rel_path.as_str());
    }

    if matches.len() == 1 {
        return Some(matches[0]);
    }
    if matches.len() > 1
        && let Some(qual) = parsed.qualifier
    {
        let narrowed: Vec<&'a str> = matches
            .into_iter()
            .filter(|path| {
                files_by_path
                    .get(path)
                    .is_some_and(|f| file_matches_qualifier(f, qual))
            })
            .collect();
        if narrowed.len() == 1 {
            return Some(narrowed[0]);
        }
    }
    None
}

fn resolve_unique_global_target<'a>(
    parsed: &ParsedCallee<'_>,
    global_exports: &BTreeMap<&str, BTreeSet<&'a str>>,
    files_by_path: &BTreeMap<&str, &'a FileAnalysis>,
    caller: &FileAnalysis,
) -> Option<&'a str> {
    if parsed.is_instance_self_call
        || parsed.leaf.len() < 4
        || is_ultra_common_name(parsed.leaf)
        || is_repo_wide_ambiguous_name(parsed.leaf)
    {
        return None;
    }

    let definers = global_exports.get(parsed.leaf)?;
    if definers.len() != 1 {
        return None;
    }
    let target_path = *definers.iter().next()?;
    if target_path == caller.rel_path.as_str() {
        return None;
    }
    let target_file = files_by_path.get(target_path)?;
    // Do not link production code into test helper modules.
    if !caller.is_test_file && target_file.is_test_file {
        return None;
    }
    Some(target_path)
}

fn file_matches_qualifier(file: &FileAnalysis, qualifier: &str) -> bool {
    let rel = file.rel_path.as_str();
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    let stem = file_name
        .rsplit_once('.')
        .map_or(file_name, |(base, _)| base);

    if stem.eq_ignore_ascii_case(qualifier) {
        return true;
    }
    // Treat `pkg/auth/mod.rs` and `pkg/auth/__init__.py` as matching module qualifier `auth`.
    if matches!(stem, "mod" | "__init__" | "index")
        && let Some(parent_path) = rel.rsplit_once('/').map(|(parent, _)| parent)
    {
        let parent_dir = parent_path.rsplit('/').next().unwrap_or(parent_path);
        if parent_dir.eq_ignore_ascii_case(qualifier) {
            return true;
        }
    }
    if file
        .defined_exports
        .iter()
        .any(|exp| exp.name.eq_ignore_ascii_case(qualifier))
    {
        return true;
    }
    file.contract_entities
        .iter()
        .any(|ent| ent.name.eq_ignore_ascii_case(qualifier))
}

fn is_identifier_like(token: &str) -> bool {
    let mut chars = token.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn is_ultra_common_name(name: &str) -> bool {
    ULTRA_COMMON_METHOD_NAMES.contains(&name.to_ascii_lowercase().as_str())
}

fn is_repo_wide_ambiguous_name(name: &str) -> bool {
    REPO_WIDE_AMBIGUOUS_NAMES.contains(&name.to_ascii_lowercase().as_str())
}

fn ensure_file_node_id(path_or_id: &str) -> String {
    if path_or_id.starts_with("file:") {
        path_or_id.to_owned()
    } else {
        format!("file:{path_or_id}")
    }
}

fn match_target_nodes(ir: &ProjectGraphIR, raw_target: &str) -> Vec<String> {
    let target = raw_target.trim().replace('\\', "/");
    if target.is_empty() {
        return Vec::new();
    }

    let file_id = format!("file:{target}");
    let sym_suffix = format!("::{target}");
    let qualified_suffix = target.contains("::").then(|| format!(":{target}"));
    let mut exact: BTreeSet<String> = BTreeSet::new();

    for node in &ir.nodes {
        let bare_id = node.id.strip_prefix("file:").unwrap_or(&node.id);
        if node.id == target
            || node.id == file_id
            || node.file == target
            || node.label == target
            || bare_id == target
            || node.id.ends_with(&sym_suffix)
            || node.label.ends_with(&sym_suffix)
            || qualified_suffix
                .as_ref()
                .is_some_and(|suffix| node.id.ends_with(suffix))
        {
            exact.insert(node.id.clone());
        }
    }
    if !exact.is_empty() {
        return exact.into_iter().collect();
    }

    let mut partial: BTreeSet<String> = BTreeSet::new();
    for node in &ir.nodes {
        if node.id.contains(&target) || node.file.contains(&target) || node.label.contains(&target)
        {
            partial.insert(node.id.clone());
        }
    }
    if !partial.is_empty() {
        return partial.into_iter().collect();
    }

    // If a `file::symbol` query references a file node without symbol-level graph nodes,
    // fall back to matching the owning file portion.
    if let Some((file_part, _sym_part)) = target.split_once("::")
        && !file_part.is_empty()
    {
        let owner_id = format!("file:{file_part}");
        for node in &ir.nodes {
            if node.id == owner_id || node.file == file_part || node.file.contains(file_part) {
                partial.insert(node.id.clone());
            }
        }
    }
    partial.into_iter().collect()
}

fn looks_like_test_file(rel_path: &str) -> bool {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    if lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.starts_with("__tests__/")
        || lower.contains("/__tests__/")
    {
        return true;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name.starts_with("test_")
        || file_name.contains("_test.")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::{
        CallSite, ExportSymbol, GraphNode, LayerViolation, NodeKind, WiringStatus,
    };

    fn make_file_node(rel_path: &str, lang: &str) -> GraphNode {
        GraphNode {
            id: format!("file:{rel_path}"),
            label: rel_path.to_owned(),
            kind: NodeKind::File,
            language: lang.to_owned(),
            file: rel_path.to_owned(),
            line: 0,
            loc: 20,
            wiring_status: WiringStatus::Wired,
            exported: true,
            has_docs: true,
            has_tests: false,
            complexity: 2,
            max_nesting: 1,
            fan_in: 0,
            fan_out: 0,
            runtime_verified: false,
            covered_by_sessions: Vec::new(),
        }
    }

    fn make_edge(from: &str, to: &str, kind: EdgeKind, file: &str, line: u32) -> GraphEdge {
        GraphEdge {
            from: from.to_owned(),
            to: to.to_owned(),
            kind,
            file: file.to_owned(),
            line,
            in_cycle: false,
            layer_violation: false,
            runtime_verified: false,
        }
    }

    fn make_file_analysis(
        rel_path: &str,
        language: &str,
        exports: &[&str],
        calls: &[(&str, u32)],
        is_test_file: bool,
    ) -> FileAnalysis {
        FileAnalysis {
            rel_path: rel_path.to_owned(),
            language: language.to_owned(),
            is_test_file,
            defined_exports: exports
                .iter()
                .enumerate()
                .map(|(i, name)| ExportSymbol {
                    name: (*name).to_owned(),
                    kind: "fn".to_owned(),
                    line: (i + 1) as u32,
                    has_docs: true,
                })
                .collect(),
            call_sites: calls
                .iter()
                .map(|(callee, line)| CallSite {
                    caller: "main".to_owned(),
                    callee: (*callee).to_owned(),
                    line: *line,
                })
                .collect(),
            ..FileAnalysis::default()
        }
    }

    #[test]
    fn ambiguous_short_names_do_not_create_hairball_edges() {
        let files = vec![
            make_file_analysis(
                "src/a.rs",
                "rust",
                &["get", "new", "run"],
                &[("get", 10), ("new", 11), ("run", 12), ("other.get", 13)],
                false,
            ),
            make_file_analysis(
                "src/b.rs",
                "rust",
                &["get", "new", "run", "only_in_b"],
                &[("get", 4), ("new", 5)],
                false,
            ),
            make_file_analysis(
                "src/c.rs",
                "rust",
                &["charge_invoice"],
                &[("only_in_b", 8), ("get", 9), ("new", 10)],
                false,
            ),
        ];

        let mut ir = ProjectGraphIR::empty(
            "demo".to_owned(),
            "L:/demo".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        for f in &files {
            ir.nodes.push(make_file_node(&f.rel_path, &f.language));
        }
        // `c.rs` has no import edge to `b.rs`, so only the unique `only_in_b` link should appear.
        // `a.rs` imports `b.rs`, yet unqualified `get`/`new`/`run` must not link.
        ir.edges.push(make_edge(
            "file:src/a.rs",
            "file:src/b.rs",
            EdgeKind::Import,
            "src/a.rs",
            1,
        ));

        append_call_edges(&files, &mut ir);

        let call_edges: Vec<(&str, &str)> = ir
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Call)
            .map(|e| (e.from.as_str(), e.to.as_str()))
            .collect();
        assert_eq!(call_edges, vec![("file:src/c.rs", "file:src/b.rs")]);
        // Existing import edge must remain intact.
        assert!(ir.edges.iter().any(|e| e.kind == EdgeKind::Import
            && e.from == "file:src/a.rs"
            && e.to == "file:src/b.rs"));
    }

    #[test]
    fn append_call_edges_preserves_cycle_layer_flags_and_dedups() {
        let files = vec![
            make_file_analysis(
                "src/core.rs",
                "rust",
                &["compute_fee"],
                &[("render_summary", 12), ("render_summary", 25)],
                false,
            ),
            make_file_analysis(
                "src/ui.rs",
                "rust",
                &["render_summary"],
                &[("compute_fee", 8)],
                false,
            ),
        ];

        let mut ir = ProjectGraphIR::empty(
            "demo".to_owned(),
            "L:/demo".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.nodes.push(make_file_node("src/core.rs", "rust"));
        ir.nodes.push(make_file_node("src/ui.rs", "rust"));
        ir.cycles.push(vec![
            "file:src/core.rs".to_owned(),
            "file:src/ui.rs".to_owned(),
        ]);
        ir.layer_violations.push(LayerViolation {
            from: "src/core.rs".to_owned(),
            to: "src/ui.rs".to_owned(),
            rule: "core must not call ui".to_owned(),
        });
        ir.edges.push(make_edge(
            "file:src/core.rs",
            "file:src/ui.rs",
            EdgeKind::Import,
            "src/core.rs",
            1,
        ));

        append_call_edges(&files, &mut ir);
        // Running a second time must stay idempotent.
        append_call_edges(&files, &mut ir);

        let call_edges: Vec<&GraphEdge> = ir
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Call)
            .collect();
        assert_eq!(call_edges.len(), 2);

        let core_to_ui = call_edges
            .iter()
            .find(|e| e.from == "file:src/core.rs" && e.to == "file:src/ui.rs")
            .expect("core -> ui call edge");
        assert!(core_to_ui.in_cycle);
        assert!(core_to_ui.layer_violation);
        assert_eq!(core_to_ui.line, 12);
    }

    #[test]
    fn impact_radius_multi_hop_cycles_cross_lang_and_tests() {
        let mut ir = ProjectGraphIR::empty(
            "polyglot".to_owned(),
            "L:/polyglot".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        for (path, lang) in [
            ("web/checkout.ts", "typescript"),
            ("api/server.py", "python"),
            ("core/billing.rs", "rust"),
            ("core/ledger.rs", "rust"),
            ("tests/test_server.py", "python"),
            ("web/__tests__/checkout.spec.ts", "typescript"),
        ] {
            ir.nodes.push(make_file_node(path, lang));
        }

        // web/checkout.ts --HttpBridge--> api/server.py --PyO3Link--> core/billing.rs --Call--> core/ledger.rs
        // Add cycle core/ledger.rs -> core/billing.rs to prove BFS terminates cleanly.
        ir.edges.push(make_edge(
            "file:web/checkout.ts",
            "file:api/server.py",
            EdgeKind::HttpBridge,
            "web/checkout.ts",
            14,
        ));
        ir.edges.push(make_edge(
            "file:api/server.py",
            "file:core/billing.rs",
            EdgeKind::PyO3Link,
            "api/server.py",
            9,
        ));
        ir.edges.push(make_edge(
            "file:core/billing.rs",
            "file:core/ledger.rs",
            EdgeKind::Call,
            "core/billing.rs",
            31,
        ));
        ir.edges.push(make_edge(
            "file:core/ledger.rs",
            "file:core/billing.rs",
            EdgeKind::Call,
            "core/ledger.rs",
            18,
        ));
        ir.edges.push(make_edge(
            "file:tests/test_server.py",
            "file:api/server.py",
            EdgeKind::Call,
            "tests/test_server.py",
            7,
        ));
        ir.edges.push(make_edge(
            "file:web/__tests__/checkout.spec.ts",
            "file:web/checkout.ts",
            EdgeKind::Import,
            "web/__tests__/checkout.spec.ts",
            2,
        ));

        let report = compute_impact_radius(&ir, "core/billing.rs", "both", 99);
        assert_eq!(report.max_depth, 10);
        assert_eq!(report.matched_nodes, vec!["file:core/billing.rs"]);
        assert_eq!(
            report.upstream_callers,
            vec![
                "file:api/server.py",
                "file:core/ledger.rs",
                "file:tests/test_server.py",
                "file:web/__tests__/checkout.spec.ts",
                "file:web/checkout.ts",
            ]
        );
        assert_eq!(report.downstream_callees, vec!["file:core/ledger.rs"]);
        assert_eq!(
            report.cross_language_hops,
            vec![
                "file:api/server.py -> file:core/billing.rs (PyO3Link)",
                "file:web/checkout.ts -> file:api/server.py (HttpBridge)",
            ]
        );
        assert_eq!(
            report.impacted_tests,
            vec!["tests/test_server.py", "web/__tests__/checkout.spec.ts",]
        );

        // Depth clamp lower bound (0 -> 1) limits reachability to immediate neighbors.
        let shallow = compute_impact_radius(&ir, "core/billing.rs", "upstream", 0);
        assert_eq!(shallow.max_depth, 1);
        assert_eq!(
            shallow.upstream_callers,
            vec!["file:api/server.py", "file:core/ledger.rs"]
        );
        assert!(shallow.downstream_callees.is_empty());
        assert!(shallow.impacted_tests.is_empty());
        assert_eq!(
            shallow.cross_language_hops,
            vec!["file:api/server.py -> file:core/billing.rs (PyO3Link)"]
        );
    }

    #[test]
    fn qualified_imported_ultra_common_method_resolves() {
        let files = vec![
            make_file_analysis("src/app.rs", "rust", &[], &[("store::new", 5)], false),
            make_file_analysis("src/store.rs", "rust", &["new"], &[], false),
        ];
        let mut ir = ProjectGraphIR::empty(
            "demo".to_owned(),
            "L:/demo".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.nodes.push(make_file_node("src/app.rs", "rust"));
        ir.nodes.push(make_file_node("src/store.rs", "rust"));
        ir.edges.push(make_edge(
            "file:src/app.rs",
            "file:src/store.rs",
            EdgeKind::ModDecl,
            "src/app.rs",
            1,
        ));

        append_call_edges(&files, &mut ir);
        assert!(ir.edges.iter().any(|e| {
            e.kind == EdgeKind::Call && e.from == "file:src/app.rs" && e.to == "file:src/store.rs"
        }));
    }

    #[test]
    fn append_call_edges_recomputes_scc_cycles_for_call_only_loops() {
        let files = vec![
            make_file_analysis(
                "src/alpha.rs",
                "rust",
                &["alpha_entry"],
                &[("beta_entry", 4)],
                false,
            ),
            make_file_analysis(
                "src/beta.rs",
                "rust",
                &["beta_entry"],
                &[("alpha_entry", 9)],
                false,
            ),
        ];
        let mut ir = ProjectGraphIR::empty(
            "demo".to_owned(),
            "L:/demo".to_owned(),
            "2026-12-26T00:00:00Z".to_owned(),
        );
        ir.nodes.push(make_file_node("src/alpha.rs", "rust"));
        ir.nodes.push(make_file_node("src/beta.rs", "rust"));
        assert!(ir.cycles.is_empty());

        append_call_edges(&files, &mut ir);

        assert_eq!(
            ir.cycles,
            vec![vec![
                "file:src/alpha.rs".to_owned(),
                "file:src/beta.rs".to_owned()
            ]]
        );
        let call_edges: Vec<&GraphEdge> = ir
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Call)
            .collect();
        assert_eq!(call_edges.len(), 2);
        assert!(call_edges.iter().all(|e| e.in_cycle));
    }
}
