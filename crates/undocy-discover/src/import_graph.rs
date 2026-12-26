//! Polyglot static import graph builder, cross-language linker, iterative Tarjan SCC
//! cycle detector, architectural layer validator, and C4 external-system aggregator.

use std::collections::{BTreeMap, BTreeSet};

use crate::config_analyzer::{ConfigFacts, TsPathAlias};
use crate::graph_ir::{
    EdgeKind, ExternalSystem, GraphEdge, GraphNode, LayerViolation, NodeKind, WiringStatus,
};
use crate::manifest::{FileAnalysis, PyO3Link};

/// JavaScript/TypeScript file extensions probed when resolving extensionless imports.
const JS_EXTENSIONS: &[&str] = &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];

/// Core/domain directory segment names that must not depend on transport/UI/CLI layers.
const CORE_LAYER_SEGMENTS: &[&str] = &["core", "domain", "math", "automata", "models"];

/// UI/transport/server/CLI directory segment names disallowed as dependencies of core layers.
const OUTER_LAYER_SEGMENTS: &[&str] = &[
    "mcp",
    "ui",
    "server",
    "cli",
    "api",
    "routes",
    "views",
    "components",
    "pages",
];

/// Output produced by [`build_import_graph`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ImportGraphResult {
    /// Unified file and external-system nodes sorted deterministically by `id`.
    pub nodes: Vec<GraphNode>,
    /// Directed internal, cross-language, and external-use edges sorted deterministically.
    pub edges: Vec<GraphEdge>,
    /// Non-trivial strongly connected cycles, each rotated to its smallest node ID.
    pub cycles: Vec<Vec<String>>,
    /// Core-to-outer architectural layer violations.
    pub layer_violations: Vec<LayerViolation>,
    /// Deduplicated C4 external infrastructure systems merged from config and source hints.
    pub external_systems: Vec<ExternalSystem>,
}

/// Build the unified polyglot import graph, detect dependency cycles and layer violations,
/// and merge C4 external system nodes from config facts and source-level imports.
#[must_use]
pub fn build_import_graph(
    files: &[FileAnalysis],
    pyo3_links: &[PyO3Link],
    config: &ConfigFacts,
) -> ImportGraphResult {
    let mut file_by_path: BTreeMap<String, &FileAnalysis> = BTreeMap::new();
    for file in files {
        let norm = normalize_rel_key(&file.rel_path);
        if !norm.is_empty() {
            file_by_path.insert(norm, file);
        }
    }

    let mut nodes: Vec<GraphNode> = file_by_path.values().map(|f| build_file_node(f)).collect();

    let mut edge_map: BTreeMap<(String, String, EdgeKind), GraphEdge> = BTreeMap::new();
    let mut external_map: BTreeMap<String, (String, String, BTreeSet<String>)> = BTreeMap::new();
    let mut external_edges: BTreeSet<(String, String)> = BTreeSet::new();

    for sys in &config.external_systems {
        let entry = external_map
            .entry(sys.id.clone())
            .or_insert_with(|| (sys.name.clone(), sys.category.clone(), BTreeSet::new()));
        for src in &sys.detected_in {
            entry.2.insert(src.clone());
        }
    }

    let py_roots = collect_python_roots(&file_by_path, config);

    // Collect backend HTTP route paths for cross-language HttpBridge matching.
    let mut routes_by_file: BTreeMap<String, Vec<NormalizedRoute>> = BTreeMap::new();
    for (rel, file) in &file_by_path {
        let routes = extract_backend_routes(file);
        if !routes.is_empty() {
            routes_by_file.insert(rel.clone(), routes);
        }
    }

    for (rel, file) in &file_by_path {
        let lang = effective_language(file);
        match lang {
            "python" => {
                for raw_imp in &file.python_imports {
                    if let Some(target) =
                        resolve_python_import(rel, raw_imp, &py_roots, &file_by_path)
                    {
                        insert_edge(
                            &mut edge_map,
                            file_node_id(rel),
                            file_node_id(&target),
                            EdgeKind::Import,
                            &file.rel_path,
                            0,
                        );
                    }
                    if let Some(ext) = infer_external_from_python_import(raw_imp) {
                        record_external_use(
                            &mut external_map,
                            &mut external_edges,
                            ext,
                            &file.rel_path,
                        );
                    }
                }
            }
            "rust" => {
                let src_root = find_rust_src_root(rel);
                for mod_name in &file.rust_mod_decls {
                    if let Some(target) =
                        resolve_rust_mod_decl(rel, mod_name, &src_root, &file_by_path)
                    {
                        insert_edge(
                            &mut edge_map,
                            file_node_id(rel),
                            file_node_id(&target),
                            EdgeKind::ModDecl,
                            &file.rel_path,
                            0,
                        );
                    }
                }
                for use_path in &file.rust_uses {
                    if let Some(target) = resolve_rust_use(rel, use_path, &src_root, &file_by_path)
                    {
                        insert_edge(
                            &mut edge_map,
                            file_node_id(rel),
                            file_node_id(&target),
                            EdgeKind::Import,
                            &file.rel_path,
                            0,
                        );
                    }
                    if let Some(ext) = infer_external_from_rust_use(use_path) {
                        record_external_use(
                            &mut external_map,
                            &mut external_edges,
                            ext,
                            &file.rel_path,
                        );
                    }
                }
            }
            "javascript" | "typescript" => {
                for imp in &file.js_imports {
                    let spec = imp.specifier.trim();
                    if spec.is_empty() || spec.starts_with("node:") {
                        continue;
                    }
                    if let Some(target) = resolve_js_ts_import(rel, spec, config, &file_by_path) {
                        insert_edge(
                            &mut edge_map,
                            file_node_id(rel),
                            file_node_id(&target),
                            EdgeKind::Import,
                            &file.rel_path,
                            imp.line,
                        );
                    } else if !spec.starts_with("./")
                        && !spec.starts_with("../")
                        && !spec.starts_with('/')
                        && let Some(ext) = infer_external_from_js_import(spec)
                    {
                        record_external_use(
                            &mut external_map,
                            &mut external_edges,
                            ext,
                            &file.rel_path,
                        );
                    }
                }
            }
            _ => {}
        }

        // Heuristic HTTP client -> backend route bridge edges plus external URL detection.
        for raw_target in &file.http_client_targets {
            if is_external_http_url(raw_target) {
                record_external_use(
                    &mut external_map,
                    &mut external_edges,
                    ("ext:http_api", "External HTTP API", "http_api"),
                    &file.rel_path,
                );
            }
            if let Some(req_route) = normalize_http_path(raw_target)
                && !req_route.segments.is_empty()
            {
                for (backend_rel, backend_routes) in &routes_by_file {
                    if backend_rel == rel {
                        continue;
                    }
                    if backend_routes
                        .iter()
                        .any(|route| http_paths_match(&req_route, route))
                    {
                        insert_edge(
                            &mut edge_map,
                            file_node_id(rel),
                            file_node_id(backend_rel),
                            EdgeKind::HttpBridge,
                            &file.rel_path,
                            0,
                        );
                    }
                }
            }
        }
    }

    // Cross-language PyO3 bridge edges (`python_caller -> rust_file`).
    for link in pyo3_links {
        let rust_key = normalize_rel_key(&link.rust_file);
        if !file_by_path.contains_key(&rust_key) {
            continue;
        }
        let rust_id = file_node_id(&rust_key);
        for caller in &link.python_callers {
            let caller_key = normalize_rel_key(caller);
            if caller_key == rust_key || !file_by_path.contains_key(&caller_key) {
                continue;
            }
            insert_edge(
                &mut edge_map,
                file_node_id(&caller_key),
                rust_id.clone(),
                EdgeKind::PyO3Link,
                caller,
                0,
            );
        }
    }

    // Materialize deduplicated C4 external system nodes and ExternalUse edges.
    let external_systems: Vec<ExternalSystem> = external_map
        .into_iter()
        .map(|(id, (name, category, sources))| ExternalSystem {
            id,
            name,
            category,
            detected_in: sources.into_iter().collect(),
        })
        .collect();

    for sys in &external_systems {
        nodes.push(GraphNode {
            id: sys.id.clone(),
            label: sys.name.clone(),
            kind: NodeKind::ExternalSystem,
            language: "external".to_owned(),
            file: String::new(),
            line: 0,
            loc: 0,
            wiring_status: WiringStatus::Wired,
            exported: false,
            has_docs: true,
            has_tests: false,
            complexity: 0,
            max_nesting: 0,
            fan_in: 0,
            fan_out: 0,
            runtime_verified: false,
            covered_by_sessions: Vec::new(),
        });
    }

    for (from_rel, ext_id) in external_edges {
        insert_edge(
            &mut edge_map,
            file_node_id(&from_rel),
            ext_id,
            EdgeKind::ExternalUse,
            &from_rel,
            0,
        );
    }

    let mut edges: Vec<GraphEdge> = edge_map.into_values().collect();

    // Run iterative Tarjan SCC over internal file-to-file edges.
    let file_node_ids: Vec<String> = file_by_path.keys().map(|k| file_node_id(k)).collect();
    let (cycles, scc_membership) = detect_cycles_tarjan(&file_node_ids, &edges);

    for edge in &mut edges {
        if is_internal_cycle_edge(edge.kind)
            && let (Some(c_from), Some(c_to)) = (
                scc_membership.get(edge.from.as_str()),
                scc_membership.get(edge.to.as_str()),
            )
            && c_from == c_to
        {
            edge.in_cycle = true;
        }
    }

    // Check default architectural layer violations across internal non-test file edges.
    let mut violation_set: BTreeSet<LayerViolation> = BTreeSet::new();
    for edge in &mut edges {
        if !is_internal_cycle_edge(edge.kind) {
            continue;
        }
        let Some(from_rel) = edge.from.strip_prefix("file:") else {
            continue;
        };
        let Some(to_rel) = edge.to.strip_prefix("file:") else {
            continue;
        };
        let from_is_test = file_by_path.get(from_rel).is_some_and(|f| f.is_test_file);
        let to_is_test = file_by_path.get(to_rel).is_some_and(|f| f.is_test_file);
        if from_is_test || to_is_test {
            continue;
        }
        if let (Some(src_layer), Some(dst_layer)) = (
            matching_dir_segment(from_rel, CORE_LAYER_SEGMENTS),
            matching_dir_segment(to_rel, OUTER_LAYER_SEGMENTS),
        ) {
            edge.layer_violation = true;
            violation_set.insert(LayerViolation {
                from: from_rel.to_owned(),
                to: to_rel.to_owned(),
                rule: format!("{src_layer} layer must not depend on {dst_layer} layer"),
            });
        }
    }
    let layer_violations: Vec<LayerViolation> = violation_set.into_iter().collect();

    // Compute exact internal fan_in / fan_out on every file node (excluding ExternalSystem).
    let mut fan_in: BTreeMap<String, usize> = BTreeMap::new();
    let mut fan_out: BTreeMap<String, usize> = BTreeMap::new();
    for edge in &edges {
        if is_internal_metric_edge(edge.kind) {
            *fan_out.entry(edge.from.clone()).or_default() += 1;
            *fan_in.entry(edge.to.clone()).or_default() += 1;
        }
    }
    for node in &mut nodes {
        if node.kind == NodeKind::File {
            node.fan_in = fan_in.get(&node.id).copied().unwrap_or(0);
            node.fan_out = fan_out.get(&node.id).copied().unwrap_or(0);
        }
    }

    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    edges.sort();

    ImportGraphResult {
        nodes,
        edges,
        cycles,
        layer_violations,
        external_systems,
    }
}

fn build_file_node(file: &FileAnalysis) -> GraphNode {
    let norm = normalize_rel_key(&file.rel_path);
    let complexity = file
        .functions
        .iter()
        .map(|m| m.cyclomatic)
        .max()
        .unwrap_or(1);
    let max_nesting = file
        .functions
        .iter()
        .map(|m| m.max_nesting)
        .max()
        .unwrap_or(0);
    GraphNode {
        id: file_node_id(&norm),
        label: norm.clone(),
        kind: NodeKind::File,
        language: effective_language(file).to_owned(),
        file: norm,
        line: 0,
        loc: file.loc,
        wiring_status: WiringStatus::Wired,
        exported: file.is_entrypoint || !file.defined_exports.is_empty(),
        has_docs: file.doc_coverage_ratio >= 0.5,
        has_tests: file.is_test_file,
        complexity,
        max_nesting,
        fan_in: 0,
        fan_out: 0,
        runtime_verified: false,
        covered_by_sessions: Vec::new(),
    }
}

fn file_node_id(rel_path: &str) -> String {
    format!("file:{rel_path}")
}

fn normalize_rel_key(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    normalize_posix_segments(&slash).unwrap_or_else(|| slash.trim_start_matches('/').to_owned())
}

fn effective_language(file: &FileAnalysis) -> &str {
    let trimmed = file.language.trim();
    if !trimmed.is_empty() {
        return trimmed;
    }
    let lower = file.rel_path.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "py" | "pyi" => "python",
        "rs" => "rust",
        "ts" | "tsx" | "mts" | "cts" => "typescript",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        _ => "unknown",
    }
}

fn insert_edge(
    edge_map: &mut BTreeMap<(String, String, EdgeKind), GraphEdge>,
    from: String,
    to: String,
    kind: EdgeKind,
    file: &str,
    line: u32,
) {
    let key = (from.clone(), to.clone(), kind);
    edge_map
        .entry(key)
        .and_modify(|existing| {
            if line > 0 && (existing.line == 0 || line < existing.line) {
                existing.line = line;
            }
        })
        .or_insert_with(|| GraphEdge {
            from,
            to,
            kind,
            file: normalize_rel_key(file),
            line,
            in_cycle: false,
            layer_violation: false,
            runtime_verified: false,
        });
}

pub(crate) fn is_internal_cycle_edge(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::Import
            | EdgeKind::ModDecl
            | EdgeKind::PyO3Link
            | EdgeKind::HttpBridge
            | EdgeKind::Call
    )
}

fn is_internal_metric_edge(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::Import
            | EdgeKind::ModDecl
            | EdgeKind::PyO3Link
            | EdgeKind::HttpBridge
            | EdgeKind::CargoDep
            | EdgeKind::PkgDep
    )
}

fn parent_dir(rel_path: &str) -> &str {
    match rel_path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

fn file_stem(rel_path: &str) -> &str {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    match file_name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => file_name,
    }
}

fn join_posix(base: &str, child: &str) -> String {
    if base.is_empty() {
        child.trim_start_matches('/').to_owned()
    } else if child.is_empty() {
        base.to_owned()
    } else {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            child.trim_start_matches('/')
        )
    }
}

fn normalize_posix_segments(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn ascend_dirs(dir: &str, levels: usize) -> Option<String> {
    let mut cur = dir;
    for _ in 0..levels {
        if cur.is_empty() {
            return None;
        }
        cur = parent_dir(cur);
    }
    Some(cur.to_owned())
}

fn collect_python_roots(
    file_by_path: &BTreeMap<String, &FileAnalysis>,
    config: &ConfigFacts,
) -> Vec<String> {
    let mut roots: BTreeSet<String> = BTreeSet::new();
    roots.insert(String::new());
    if file_by_path.keys().any(|p| p.starts_with("src/")) {
        roots.insert("src".to_owned());
    }
    for manifest in config
        .pyproject_files
        .iter()
        .chain(config.requirements_files.iter())
    {
        let norm = normalize_rel_key(manifest);
        let dir = parent_dir(&norm);
        roots.insert(dir.to_owned());
        let src_dir = join_posix(dir, "src");
        let src_prefix = format!("{src_dir}/");
        if file_by_path.keys().any(|p| p.starts_with(&src_prefix)) {
            roots.insert(src_dir);
        }
    }
    roots.into_iter().collect()
}

fn probe_python_module(
    base_dir: &str,
    segments: &[&str],
    cur_file: &str,
    allow_self: bool,
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    for len in (1..=segments.len()).rev() {
        let joined = segments[..len].join("/");
        let mod_path = join_posix(base_dir, &joined);
        let file_cand = format!("{mod_path}.py");
        if file_by_path.contains_key(&file_cand) && (allow_self || file_cand != cur_file) {
            return Some(file_cand);
        }
        let pkg_cand = format!("{mod_path}/__init__.py");
        if file_by_path.contains_key(&pkg_cand) && (allow_self || pkg_cand != cur_file) {
            return Some(pkg_cand);
        }
    }
    None
}

fn resolve_python_import(
    cur_file: &str,
    raw_imp: &str,
    py_roots: &[String],
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    let trimmed = raw_imp.trim();
    if trimmed.is_empty() {
        return None;
    }

    let dot_count = trimmed.bytes().take_while(|b| *b == b'.').count();
    if dot_count > 0 {
        let cur_dir = parent_dir(cur_file);
        let base = ascend_dirs(cur_dir, dot_count - 1)?;
        let remainder = trimmed[dot_count..].trim();
        if remainder.is_empty() {
            let init_cand = join_posix(&base, "__init__.py");
            if init_cand != cur_file && file_by_path.contains_key(&init_cand) {
                return Some(init_cand);
            }
            return None;
        }
        let segs: Vec<&str> = remainder.split('.').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            return None;
        }
        // Only treat an exact unpeeled match as a potential self-import; peeled segments
        // typically name symbols defined inside the same file.
        if let Some(exact) = probe_python_module(&base, &segs, cur_file, true, file_by_path) {
            let exact_file = join_posix(&base, &format!("{}.py", segs.join("/")));
            let exact_pkg = join_posix(&base, &format!("{}/__init__.py", segs.join("/")));
            if exact != cur_file || exact == exact_file || exact == exact_pkg {
                return Some(exact);
            }
        }
        return probe_python_module(&base, &segs, cur_file, false, file_by_path);
    }

    let segs: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return None;
    }
    let exact_suffix_file = format!("{}.py", segs.join("/"));
    let exact_suffix_pkg = format!("{}/__init__.py", segs.join("/"));
    for root in py_roots {
        let exact_file = join_posix(root, &exact_suffix_file);
        if file_by_path.contains_key(&exact_file) {
            return Some(exact_file);
        }
        let exact_pkg = join_posix(root, &exact_suffix_pkg);
        if file_by_path.contains_key(&exact_pkg) {
            return Some(exact_pkg);
        }
    }
    // Fall back to peeling trailing symbols (e.g. `pkg.mod.Class` -> `pkg/mod.py`) without
    // creating false self-edges for symbols living in the importing file.
    for root in py_roots {
        if let Some(found) = probe_python_module(root, &segs, cur_file, false, file_by_path) {
            return Some(found);
        }
    }
    None
}

fn find_rust_src_root(rel_path: &str) -> String {
    if let Some((prefix, _)) = rel_path.rsplit_once("/src/") {
        return format!("{prefix}/src");
    }
    if rel_path.starts_with("src/") {
        return "src".to_owned();
    }
    parent_dir(rel_path).to_owned()
}

fn probe_rust_module(
    base_dir: &str,
    mod_name: &str,
    cur_file: &str,
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    let rs_file = join_posix(base_dir, &format!("{mod_name}.rs"));
    if rs_file != cur_file && file_by_path.contains_key(&rs_file) {
        return Some(rs_file);
    }
    let mod_rs = join_posix(base_dir, &format!("{mod_name}/mod.rs"));
    if mod_rs != cur_file && file_by_path.contains_key(&mod_rs) {
        return Some(mod_rs);
    }
    None
}

fn resolve_rust_mod_decl(
    cur_file: &str,
    mod_name: &str,
    src_root: &str,
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    let clean = mod_name.trim().trim_start_matches("r#");
    if clean.is_empty() {
        return None;
    }
    let cur_dir = parent_dir(cur_file);
    let stem = file_stem(cur_file);
    let is_dir_root = matches!(stem, "lib" | "main" | "mod");

    if is_dir_root {
        if let Some(found) = probe_rust_module(cur_dir, clean, cur_file, file_by_path) {
            return Some(found);
        }
    } else {
        let sub_dir = join_posix(cur_dir, stem);
        if let Some(found) = probe_rust_module(&sub_dir, clean, cur_file, file_by_path) {
            return Some(found);
        }
        if let Some(found) = probe_rust_module(cur_dir, clean, cur_file, file_by_path) {
            return Some(found);
        }
    }

    probe_rust_module(src_root, clean, cur_file, file_by_path)
}

fn probe_rust_path_peeling(
    base_dir: &str,
    segments: &[&str],
    cur_file: &str,
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    for len in (1..=segments.len()).rev() {
        let joined = segments[..len].join("/");
        if let Some(found) = probe_rust_module(base_dir, &joined, cur_file, file_by_path) {
            return Some(found);
        }
    }
    None
}

fn resolve_rust_use(
    cur_file: &str,
    raw_use: &str,
    src_root: &str,
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    let first_tok = raw_use.split_whitespace().next()?.trim();
    if first_tok.is_empty() {
        return None;
    }
    let raw_segs: Vec<&str> = first_tok
        .split("::")
        .map(|s| s.trim().trim_start_matches("r#"))
        .filter(|s| !s.is_empty() && *s != "*")
        .collect();
    if raw_segs.is_empty() {
        return None;
    }

    let cur_dir = parent_dir(cur_file);
    let stem = file_stem(cur_file);
    let is_dir_root = matches!(stem, "lib" | "main" | "mod");

    match raw_segs[0] {
        "crate" => {
            let tail = &raw_segs[1..];
            if tail.is_empty() {
                return None;
            }
            if let Some(found) = probe_rust_path_peeling(src_root, tail, cur_file, file_by_path) {
                return Some(found);
            }
            if tail.len() == 1 {
                for root_file in ["lib.rs", "main.rs"] {
                    let cand = join_posix(src_root, root_file);
                    if cand != cur_file && file_by_path.contains_key(&cand) {
                        return Some(cand);
                    }
                }
            }
            None
        }
        "super" => {
            let super_count = raw_segs.iter().take_while(|s| **s == "super").count();
            let tail = &raw_segs[super_count..];
            if tail.is_empty() {
                return None;
            }
            // A `mod.rs` file represents its directory module, so one `super::` leaves that dir.
            let extra = usize::from(is_dir_root);
            let base = ascend_dirs(cur_dir, (super_count - 1) + extra)?;
            if let Some(found) = probe_rust_path_peeling(&base, tail, cur_file, file_by_path) {
                return Some(found);
            }
            if base == src_root && tail.len() == 1 {
                for root_file in ["lib.rs", "main.rs"] {
                    let cand = join_posix(src_root, root_file);
                    if cand != cur_file && file_by_path.contains_key(&cand) {
                        return Some(cand);
                    }
                }
            }
            None
        }
        "self" => {
            let tail = &raw_segs[1..];
            if tail.is_empty() {
                return None;
            }
            let base = if is_dir_root {
                cur_dir.to_owned()
            } else {
                join_posix(cur_dir, stem)
            };
            probe_rust_path_peeling(&base, tail, cur_file, file_by_path)
        }
        _ => None,
    }
}

fn resolve_js_ts_import(
    cur_file: &str,
    spec: &str,
    config: &ConfigFacts,
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    if spec.starts_with("./") || spec.starts_with("../") {
        let cur_dir = parent_dir(cur_file);
        let joined = join_posix(cur_dir, spec);
        let normalized = normalize_posix_segments(&joined)?;
        return resolve_js_candidate(&normalized, file_by_path);
    }

    if spec.starts_with('/') {
        return None;
    }

    // Prefer aliases from the nearest tsconfig ancestor and longest matching prefix.
    let mut matching_aliases: Vec<(usize, usize, &TsPathAlias, &str)> = Vec::new();
    for alias in &config.ts_path_aliases {
        let ts_dir = parent_dir(&normalize_rel_key(&alias.tsconfig_file)).to_owned();
        let in_scope =
            ts_dir.is_empty() || cur_file == ts_dir || cur_file.starts_with(&format!("{ts_dir}/"));
        if !in_scope {
            continue;
        }
        if let Some(prefix) = alias.prefix.strip_suffix('*') {
            if let Some(rest) = spec.strip_prefix(prefix) {
                matching_aliases.push((ts_dir.len(), prefix.len(), alias, rest));
            }
        } else if spec == alias.prefix {
            matching_aliases.push((ts_dir.len(), alias.prefix.len(), alias, ""));
        }
    }
    matching_aliases.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.tsconfig_file.cmp(&b.2.tsconfig_file))
    });

    for (_, _, alias, rest) in matching_aliases {
        let ts_dir = parent_dir(&normalize_rel_key(&alias.tsconfig_file)).to_owned();
        for target_pat in &alias.targets {
            let replaced = if target_pat.contains('*') {
                target_pat.replacen('*', rest, 1)
            } else {
                join_posix(target_pat, rest)
            };

            let mut candidate_bases = Vec::new();
            candidate_bases.push(join_posix(&ts_dir, &replaced));
            if let Some(base_url) = &config.ts_base_url {
                let with_base = join_posix(base_url, &replaced);
                candidate_bases.push(join_posix(&ts_dir, &with_base));
            }
            if !ts_dir.is_empty() {
                candidate_bases.push(replaced);
            }

            for base in candidate_bases {
                if let Some(norm) = normalize_posix_segments(&base)
                    && let Some(resolved) = resolve_js_candidate(&norm, file_by_path)
                {
                    return Some(resolved);
                }
            }
        }
    }

    None
}

fn resolve_js_candidate(
    base_path: &str,
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    if file_by_path.contains_key(base_path) {
        return Some(base_path.to_owned());
    }

    // Handle NodeNext ESM specifiers importing `./foo.js` that map to `foo.ts`/`foo.tsx`.
    for (js_ext, ts_alts) in [
        (".js", &["ts", "tsx", "mts", "cts"][..]),
        (".mjs", &["mts", "ts"][..]),
        (".cjs", &["cts", "ts"][..]),
        (".jsx", &["tsx", "ts"][..]),
    ] {
        if let Some(stem) = base_path.strip_suffix(js_ext) {
            for alt in ts_alts {
                let cand = format!("{stem}.{alt}");
                if file_by_path.contains_key(&cand) {
                    return Some(cand);
                }
            }
        }
    }

    for ext in JS_EXTENSIONS {
        let cand = format!("{base_path}.{ext}");
        if file_by_path.contains_key(&cand) {
            return Some(cand);
        }
    }

    for ext in JS_EXTENSIONS {
        let cand = format!("{base_path}/index.{ext}");
        if file_by_path.contains_key(&cand) {
            return Some(cand);
        }
    }

    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedRoute {
    segments: Vec<String>,
}

fn extract_backend_routes(file: &FileAnalysis) -> Vec<NormalizedRoute> {
    let mut routes = Vec::new();
    for target in &file.targets {
        for action in &target.actions {
            if let Some(path) = parse_route_action_path(&action.entrypoint)
                && let Some(norm) = normalize_http_path(path)
                && !norm.segments.is_empty()
            {
                routes.push(norm);
            }
        }
    }
    for hint in &file.dynamic_dispatch_hints {
        if let Some(rest) = hint.strip_prefix("http_route:") {
            if let Some(path) = parse_route_action_path(rest)
                && let Some(norm) = normalize_http_path(path)
                && !norm.segments.is_empty()
            {
                routes.push(norm);
            }
        } else if let Some(path) = extract_quoted_route_from_decorator(hint)
            && let Some(norm) = normalize_http_path(path)
            && !norm.segments.is_empty()
        {
            routes.push(norm);
        }
    }
    routes
}

fn parse_route_action_path(entrypoint: &str) -> Option<&str> {
    let (verb, path) = entrypoint.trim().split_once(' ')?;
    let upper = verb.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "GET"
            | "POST"
            | "PUT"
            | "DELETE"
            | "PATCH"
            | "OPTIONS"
            | "HEAD"
            | "TRACE"
            | "ROUTE"
            | "API_ROUTE"
            | "ALL"
            | "WEBSOCKET"
    ) {
        let trimmed = path.trim();
        if trimmed.starts_with('/') {
            return Some(trimmed);
        }
    }
    None
}

fn extract_quoted_route_from_decorator(hint: &str) -> Option<&str> {
    let lower = hint.to_ascii_lowercase();
    if !(lower.contains("route")
        || lower.contains(".get(")
        || lower.contains(".post(")
        || lower.contains(".put(")
        || lower.contains(".delete(")
        || lower.contains(".patch("))
    {
        return None;
    }
    let after_paren = hint.split_once('(')?.1;
    let first_arg = after_paren.trim_start();
    let quote = first_arg.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &first_arg[quote.len_utf8()..];
    let end = rest.find(quote)?;
    let path = &rest[..end];
    if path.starts_with('/') {
        Some(path)
    } else {
        None
    }
}

fn normalize_http_path(raw: &str) -> Option<NormalizedRoute> {
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if trimmed.is_empty() {
        return None;
    }
    // Strip scheme + host when a full URL is provided.
    let without_scheme = if let Some((_, after)) = trimmed.split_once("://") {
        match after.find('/') {
            Some(idx) => &after[idx..],
            None => "/",
        }
    } else if let Some(after) = trimmed.strip_prefix("//") {
        match after.find('/') {
            Some(idx) => &after[idx..],
            None => "/",
        }
    } else {
        trimmed
    };

    let without_frag = without_scheme.split('#').next().unwrap_or(without_scheme);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    if !without_query.starts_with('/') {
        return None;
    }
    let segments: Vec<String> = without_query
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    Some(NormalizedRoute { segments })
}

fn is_path_param(seg: &str) -> bool {
    (seg.starts_with('{') && seg.ends_with('}'))
        || (seg.starts_with('<') && seg.ends_with('>'))
        || (seg.starts_with("${") && seg.ends_with('}'))
        || seg.starts_with(':')
        || seg == "*"
}

fn http_paths_match(a: &NormalizedRoute, b: &NormalizedRoute) -> bool {
    if a.segments.len() != b.segments.len() {
        return false;
    }
    a.segments
        .iter()
        .zip(b.segments.iter())
        .all(|(sa, sb)| sa == sb || is_path_param(sa) || is_path_param(sb))
}

fn is_external_http_url(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    let Some((_, after)) = trimmed.split_once("://") else {
        return false;
    };
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return false;
    }
    let authority = after.split(['/', '?', '#']).next().unwrap_or(after);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or(host_port)
            .trim_start_matches('[')
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    !matches!(host, "" | "localhost" | "127.0.0.1" | "0.0.0.0" | "::1")
}

fn record_external_use(
    external_map: &mut BTreeMap<String, (String, String, BTreeSet<String>)>,
    external_edges: &mut BTreeSet<(String, String)>,
    ext: (&'static str, &'static str, &'static str),
    rel_path: &str,
) {
    let (id, name, category) = ext;
    let norm_rel = normalize_rel_key(rel_path);
    let entry = external_map
        .entry(id.to_owned())
        .or_insert_with(|| (name.to_owned(), category.to_owned(), BTreeSet::new()));
    entry.2.insert(norm_rel.clone());
    external_edges.insert((norm_rel, id.to_owned()));
}

fn infer_external_from_python_import(
    raw_imp: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    let trimmed = raw_imp.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return None;
    }
    let root = trimmed.split('.').next()?.to_ascii_lowercase();
    match root.as_str() {
        "sqlite3" | "aiosqlite" | "pysqlite3" => Some(("ext:sqlite", "SQLite", "database")),
        "psycopg" | "psycopg2" | "asyncpg" | "sqlalchemy" => {
            Some(("ext:postgres", "PostgreSQL", "database"))
        }
        "redis" | "valkey" => Some(("ext:redis", "Redis", "cache")),
        "pymongo" | "motor" => Some(("ext:mongodb", "MongoDB", "database")),
        "boto3" | "botocore" | "minio" => Some(("ext:s3", "Object Storage (S3)", "storage")),
        "kafka" | "aiokafka" | "confluent_kafka" => Some(("ext:kafka", "Kafka", "queue")),
        "pika" | "aio_pika" => Some(("ext:rabbitmq", "RabbitMQ", "queue")),
        "celery" => Some(("ext:celery", "Celery", "queue")),
        "httpx" | "requests" | "aiohttp" => Some(("ext:http_api", "External HTTP API", "http_api")),
        _ => None,
    }
}

fn infer_external_from_rust_use(
    raw_use: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    let root = raw_use.trim().split("::").next()?.to_ascii_lowercase();
    match root.as_str() {
        "reqwest" | "ureq" => Some(("ext:http_api", "External HTTP API", "http_api")),
        "rusqlite" => Some(("ext:sqlite", "SQLite", "database")),
        "postgres" | "tokio_postgres" | "sqlx" => Some(("ext:postgres", "PostgreSQL", "database")),
        "redis" => Some(("ext:redis", "Redis", "cache")),
        "mongodb" => Some(("ext:mongodb", "MongoDB", "database")),
        "rdkafka" => Some(("ext:kafka", "Kafka", "queue")),
        "lapin" => Some(("ext:rabbitmq", "RabbitMQ", "queue")),
        "aws_sdk_s3" => Some(("ext:s3", "Object Storage (S3)", "storage")),
        _ => None,
    }
}

fn infer_external_from_js_import(
    specifier: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    let lower = specifier.to_ascii_lowercase();
    let pkg = if lower.starts_with('@') {
        let mut it = lower.split('/');
        let scope = it.next()?;
        let name = it.next()?;
        format!("{scope}/{name}")
    } else {
        lower.split('/').next()?.to_owned()
    };
    match pkg.as_str() {
        "axios" | "got" | "undici" | "node-fetch" => {
            Some(("ext:http_api", "External HTTP API", "http_api"))
        }
        "pg" | "postgres" | "prisma" | "@prisma/client" => {
            Some(("ext:postgres", "PostgreSQL", "database"))
        }
        "redis" | "ioredis" => Some(("ext:redis", "Redis", "cache")),
        "mongoose" | "mongodb" => Some(("ext:mongodb", "MongoDB", "database")),
        "sqlite3" | "better-sqlite3" => Some(("ext:sqlite", "SQLite", "database")),
        "minio" | "@aws-sdk/client-s3" => Some(("ext:s3", "Object Storage (S3)", "storage")),
        "kafkajs" => Some(("ext:kafka", "Kafka", "queue")),
        "amqplib" => Some(("ext:rabbitmq", "RabbitMQ", "queue")),
        _ => None,
    }
}

fn matching_dir_segment(rel_path: &str, targets: &[&'static str]) -> Option<&'static str> {
    let lower = rel_path.to_ascii_lowercase();
    let dir_part = parent_dir(&lower);
    if dir_part.is_empty() {
        return None;
    }
    for seg in dir_part.split('/') {
        for &target in targets {
            if seg == target {
                return Some(target);
            }
        }
    }
    None
}

/// Iterative Tarjan's strongly connected components algorithm over internal file edges.
pub(crate) fn detect_cycles_tarjan<'a>(
    file_ids: &'a [String],
    edges: &[GraphEdge],
) -> (Vec<Vec<String>>, BTreeMap<&'a str, usize>) {
    let n = file_ids.len();
    let mut id_to_idx: BTreeMap<&'a str, usize> = BTreeMap::new();
    for (idx, id) in file_ids.iter().enumerate() {
        id_to_idx.insert(id.as_str(), idx);
    }

    let mut adj_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut has_self_loop = vec![false; n];
    for edge in edges {
        if !is_internal_cycle_edge(edge.kind) {
            continue;
        }
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(edge.from.as_str()),
            id_to_idx.get(edge.to.as_str()),
        ) {
            adj_sets[u].insert(v);
            if u == v {
                has_self_loop[u] = true;
            }
        }
    }
    let adj: Vec<Vec<usize>> = adj_sets
        .into_iter()
        .map(|s| s.into_iter().collect())
        .collect();

    let mut next_index = 0_usize;
    let mut index: Vec<Option<usize>> = vec![None; n];
    let mut lowlink = vec![0_usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut raw_sccs: Vec<Vec<usize>> = Vec::new();

    for start in 0..n {
        if index[start].is_some() {
            continue;
        }
        index[start] = Some(next_index);
        lowlink[start] = next_index;
        next_index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, edge_pos)) = call_stack.last_mut() {
            let v_idx = *v;
            if *edge_pos < adj[v_idx].len() {
                let w = adj[v_idx][*edge_pos];
                *edge_pos += 1;
                if index[w].is_none() {
                    index[w] = Some(next_index);
                    lowlink[w] = next_index;
                    next_index += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w]
                    && let Some(w_index) = index[w]
                {
                    lowlink[v_idx] = lowlink[v_idx].min(w_index);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v_idx]);
                }
                if Some(lowlink[v_idx]) == index[v_idx] {
                    let mut scc = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        scc.push(w);
                        if w == v_idx {
                            break;
                        }
                    }
                    if scc.len() >= 2 || (scc.len() == 1 && has_self_loop[scc[0]]) {
                        raw_sccs.push(scc);
                    }
                }
            }
        }
    }

    let mut cycles: Vec<Vec<String>> = Vec::with_capacity(raw_sccs.len());
    let mut scc_id_pairs: Vec<(Vec<String>, Vec<usize>)> = Vec::with_capacity(raw_sccs.len());

    for scc in raw_sccs {
        let ordered = order_scc_cycle(&scc, file_ids, &adj);
        let cycle_names: Vec<String> = ordered.iter().map(|&idx| file_ids[idx].clone()).collect();
        scc_id_pairs.push((cycle_names, scc));
    }

    scc_id_pairs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut membership: BTreeMap<&'a str, usize> = BTreeMap::new();
    for (cycle_idx, (names, members)) in scc_id_pairs.into_iter().enumerate() {
        for m in members {
            membership.insert(file_ids[m].as_str(), cycle_idx);
        }
        cycles.push(names);
    }

    (cycles, membership)
}

/// Produce a deterministic node ordering starting at the lexicographically smallest node ID
/// and following a directed cycle path inside the SCC.
fn order_scc_cycle(scc: &[usize], file_ids: &[String], adj: &[Vec<usize>]) -> Vec<usize> {
    let mut sorted = scc.to_vec();
    sorted.sort_by(|&a, &b| file_ids[a].cmp(&file_ids[b]));
    let Some(&min_node) = sorted.first() else {
        return Vec::new();
    };
    if sorted.len() == 1 {
        return sorted;
    }

    let member_set: BTreeSet<usize> = sorted.iter().copied().collect();
    let mut path = Vec::with_capacity(sorted.len());
    let mut visited = BTreeSet::new();
    let mut stack = vec![min_node];

    // Follow deterministic adjacency order from `min_node` to preserve directed cycle order.
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        path.push(cur);
        for &next in adj[cur].iter().rev() {
            if member_set.contains(&next) && !visited.contains(&next) {
                stack.push(next);
            }
        }
    }

    for node in sorted {
        if visited.insert(node) {
            path.push(node);
        }
    }

    // Rotate defensively in case `min_node` is ever shifted.
    if let Some(pos) = path.iter().position(|&idx| idx == min_node) {
        path.rotate_left(pos);
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::JsImport;
    use crate::manifest::{ExtractedAction, TargetEntry, TargetKind};

    fn make_file(rel_path: &str, language: &str) -> FileAnalysis {
        FileAnalysis {
            rel_path: rel_path.to_owned(),
            language: language.to_owned(),
            loc: 20,
            doc_coverage_ratio: 1.0,
            ..FileAnalysis::default()
        }
    }

    #[test]
    fn diamond_dag_has_no_cycles() {
        let mut a = make_file("pkg/a.py", "python");
        a.python_imports = vec!["pkg.b".to_owned(), "pkg.c".to_owned()];
        let mut b = make_file("pkg/b.py", "python");
        b.python_imports = vec!["pkg.d".to_owned()];
        let mut c = make_file("pkg/c.py", "python");
        c.python_imports = vec!["pkg.d".to_owned()];
        let d = make_file("pkg/d.py", "python");

        let res = build_import_graph(&[a, b, c, d], &[], &ConfigFacts::default());
        assert!(res.cycles.is_empty());
        assert!(res.edges.iter().all(|e| !e.in_cycle));

        let d_node = res
            .nodes
            .iter()
            .find(|n| n.id == "file:pkg/d.py")
            .expect("d node");
        assert_eq!(d_node.fan_in, 2);
        assert_eq!(d_node.fan_out, 0);
    }

    #[test]
    fn detects_two_and_three_node_cycles_deterministically() {
        let mut b = make_file("p/b.py", "python");
        b.python_imports = vec!["p.a".to_owned()];
        let mut a = make_file("p/a.py", "python");
        a.python_imports = vec!["p.b".to_owned()];

        let mut z = make_file("q/z.py", "python");
        z.python_imports = vec!["q.x".to_owned()];
        let mut x = make_file("q/x.py", "python");
        x.python_imports = vec!["q.y".to_owned()];
        let mut y = make_file("q/y.py", "python");
        y.python_imports = vec!["q.z".to_owned()];

        let res = build_import_graph(&[z, y, x, b, a], &[], &ConfigFacts::default());
        assert_eq!(
            res.cycles,
            vec![
                vec!["file:p/a.py".to_owned(), "file:p/b.py".to_owned()],
                vec![
                    "file:q/x.py".to_owned(),
                    "file:q/y.py".to_owned(),
                    "file:q/z.py".to_owned()
                ],
            ]
        );
        assert!(res.edges.iter().all(|e| e.in_cycle));
    }

    #[test]
    fn resolves_python_relative_and_parent_imports() {
        let init = make_file("app/__init__.py", "python");
        let helpers = make_file("app/helpers.py", "python");
        let mut views = make_file("app/sub/views.py", "python");
        views.python_imports = vec![".local".to_owned(), "..helpers".to_owned(), ".".to_owned()];
        let local = make_file("app/sub/local.py", "python");
        let mut sub_init = make_file("app/sub/__init__.py", "python");
        sub_init.python_imports = vec![".local".to_owned()];

        let res = build_import_graph(
            &[init, helpers, views, local, sub_init],
            &[],
            &ConfigFacts::default(),
        );
        let edges: BTreeSet<(&str, &str)> = res
            .edges
            .iter()
            .map(|e| (e.from.as_str(), e.to.as_str()))
            .collect();
        assert!(edges.contains(&("file:app/sub/views.py", "file:app/sub/local.py")));
        assert!(edges.contains(&("file:app/sub/views.py", "file:app/helpers.py")));
        assert!(edges.contains(&("file:app/sub/views.py", "file:app/sub/__init__.py")));
        assert!(edges.contains(&("file:app/sub/__init__.py", "file:app/sub/local.py")));
        assert!(res.cycles.is_empty());
    }

    #[test]
    fn resolves_rust_mod_and_crate_super_self_uses() {
        let mut lib = make_file("crates/demo/src/lib.rs", "rust");
        lib.rust_mod_decls = vec!["core".to_owned(), "api".to_owned()];

        let mut core_mod = make_file("crates/demo/src/core/mod.rs", "rust");
        core_mod.rust_mod_decls = vec!["math".to_owned()];
        core_mod.rust_uses = vec!["self::math::add".to_owned()];

        let core_math = make_file("crates/demo/src/core/math.rs", "rust");

        let mut api = make_file("crates/demo/src/api.rs", "rust");
        api.rust_uses = vec![
            "crate::core::math::add".to_owned(),
            "super::core::math".to_owned(),
        ];

        let res = build_import_graph(
            &[lib, core_mod, core_math, api],
            &[],
            &ConfigFacts::default(),
        );
        assert!(res.edges.iter().any(|e| {
            e.from == "file:crates/demo/src/lib.rs"
                && e.to == "file:crates/demo/src/core/mod.rs"
                && e.kind == EdgeKind::ModDecl
        }));
        assert!(res.edges.iter().any(|e| {
            e.from == "file:crates/demo/src/core/mod.rs"
                && e.to == "file:crates/demo/src/core/math.rs"
                && e.kind == EdgeKind::ModDecl
        }));
        assert!(res.edges.iter().any(|e| {
            e.from == "file:crates/demo/src/api.rs"
                && e.to == "file:crates/demo/src/core/math.rs"
                && e.kind == EdgeKind::Import
        }));
    }

    #[test]
    fn resolves_js_ts_alias_and_barrel_index_skips_npm() {
        let mut config = ConfigFacts::default();
        config.ts_path_aliases.push(TsPathAlias {
            prefix: "@/*".to_owned(),
            targets: vec!["src/*".to_owned()],
            tsconfig_file: "tsconfig.json".to_owned(),
        });

        let mut app = make_file("src/App.tsx", "typescript");
        app.js_imports = vec![
            JsImport {
                specifier: "react".to_owned(),
                names: vec!["useState".to_owned()],
                is_reexport: false,
                is_dynamic: false,
                line: 1,
            },
            JsImport {
                specifier: "@/components".to_owned(),
                names: vec!["Button".to_owned()],
                is_reexport: false,
                is_dynamic: false,
                line: 2,
            },
            JsImport {
                specifier: "./utils/format".to_owned(),
                names: vec!["fmt".to_owned()],
                is_reexport: false,
                is_dynamic: false,
                line: 3,
            },
        ];
        let barrel = make_file("src/components/index.ts", "typescript");
        let fmt = make_file("src/utils/format.ts", "typescript");

        let res = build_import_graph(&[app, barrel, fmt], &[], &config);
        assert_eq!(res.edges.len(), 2);
        assert!(
            res.edges.iter().any(|e| {
                e.from == "file:src/App.tsx" && e.to == "file:src/components/index.ts"
            })
        );
        assert!(
            res.edges
                .iter()
                .any(|e| { e.from == "file:src/App.tsx" && e.to == "file:src/utils/format.ts" })
        );
    }

    #[test]
    fn links_pyo3_and_http_bridge_and_flags_layer_violation_and_external_systems() {
        let mut config = ConfigFacts::default();
        config.external_systems.push(ExternalSystem {
            id: "ext:postgres".to_owned(),
            name: "PostgreSQL".to_owned(),
            category: "database".to_owned(),
            detected_in: vec!["docker-compose.yml".to_owned()],
        });

        let mut client = make_file("frontend/client.ts", "typescript");
        client.http_client_targets = vec![
            "https://api.local/api/users/42?verbose=1".to_owned(),
            "https://payments.example.com/v1/charge".to_owned(),
        ];

        let mut backend = make_file("backend/api/users.py", "python");
        backend.python_imports = vec!["redis".to_owned()];
        backend.targets.push(TargetEntry {
            target_id: "py:backend/api/users.py::app".to_owned(),
            kind: TargetKind::PythonHttpApp,
            language: "python".to_owned(),
            file: "backend/api/users.py".to_owned(),
            symbol: Some("app".to_owned()),
            undocumented_score: 0,
            actions: vec![ExtractedAction {
                name: "get_user".to_owned(),
                entrypoint: "GET /api/users/{id}".to_owned(),
                params: Vec::new(),
                has_docstring: true,
                has_type_hints: true,
                line: 10,
                literals: Vec::new(),
            }],
            env_reads: Vec::new(),
            side_effects: Vec::new(),
            literals: Vec::new(),
            stateful_hints: Vec::new(),
            blake3_digest: String::new(),
        });

        let mut core_mod = make_file("backend/core/billing.py", "python");
        core_mod.python_imports = vec!["backend.api.users".to_owned()];

        let rust_ext = make_file("rust/src/lib.rs", "rust");
        let pyo3 = vec![PyO3Link {
            rust_symbol: "fast_hash".to_owned(),
            python_name: "fast_hash".to_owned(),
            rust_file: "rust/src/lib.rs".to_owned(),
            rust_line: 4,
            python_callers: vec!["backend/core/billing.py".to_owned()],
            ffi_panic_risk: false,
        }];

        let res = build_import_graph(&[client, backend, core_mod, rust_ext], &pyo3, &config);

        assert!(res.edges.iter().any(|e| {
            e.from == "file:backend/core/billing.py"
                && e.to == "file:rust/src/lib.rs"
                && e.kind == EdgeKind::PyO3Link
        }));
        assert!(res.edges.iter().any(|e| {
            e.from == "file:frontend/client.ts"
                && e.to == "file:backend/api/users.py"
                && e.kind == EdgeKind::HttpBridge
        }));
        assert_eq!(res.layer_violations.len(), 1);
        assert!(res.edges.iter().any(|e| e.layer_violation));

        let ext_ids: BTreeSet<&str> = res.external_systems.iter().map(|s| s.id.as_str()).collect();
        assert!(ext_ids.contains("ext:postgres"));
        assert!(ext_ids.contains("ext:redis"));
        assert!(ext_ids.contains("ext:http_api"));
        assert!(res.nodes.iter().any(|n| {
            n.id == "ext:redis" && n.kind == NodeKind::ExternalSystem && n.language == "external"
        }));
        assert!(res.edges.iter().any(|e| {
            e.from == "file:backend/api/users.py"
                && e.to == "ext:redis"
                && e.kind == EdgeKind::ExternalUse
        }));
    }
}
