//! Static reachability, orphan/test-only/possible-dynamic classification, dead export
//! detection, test pairing, and untested hotspot ranking for [`ProjectGraphIR`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::config_analyzer::ConfigFacts;
use crate::graph_ir::{EdgeKind, NodeKind, ProjectGraphIR, UntestedHotspot, WiringStatus};
use crate::manifest::{FileAnalysis, TargetKind};

/// Maximum number of untested hotspots emitted in [`WiringAuditResult`].
const MAX_UNTESTED_HOTSPOTS: usize = 25;

/// JS/TS extensions checked when resolving `package.json` entrypoints against source files.
const JS_SOURCE_EXTS: &[&str] = &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];

/// Summary returned by [`audit_wiring`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WiringAuditResult {
    /// Non-test internal files unreachable from any production or test entrypoint with no dynamic markers.
    pub orphans: Vec<String>,
    /// Exported symbols with zero references in any other analyzed file.
    pub dead_exports: Vec<String>,
    /// Non-test internal files reachable exclusively from test files.
    pub test_only: Vec<String>,
    /// Unreachable files spared from orphan status due to dynamic dispatch markers.
    pub possible_dynamic: Vec<String>,
    /// Top non-orphan, untested files ranked by `fan_in * max_complexity`.
    pub untested_hotspots: Vec<UntestedHotspot>,
}

/// Audit wiring reachability, classify internal file nodes, detect dead exports, pair tests,
/// and rank untested hotspots, writing the summary fields directly onto `ir`.
pub fn audit_wiring(
    files: &[FileAnalysis],
    ir: &mut ProjectGraphIR,
    config: &ConfigFacts,
) -> WiringAuditResult {
    let mut file_by_path: BTreeMap<String, &FileAnalysis> = BTreeMap::new();
    for file in files {
        let norm = normalize_rel_key(&file.rel_path);
        if !norm.is_empty() {
            file_by_path.insert(norm, file);
        }
    }

    let prod_entrypoints = collect_prod_entrypoints(&file_by_path, ir, config);
    let test_roots: BTreeSet<String> = file_by_path
        .iter()
        .filter(|(_, f)| f.is_test_file)
        .map(|(rel, _)| file_node_id(rel))
        .collect();

    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut test_direct_targets: BTreeSet<&str> = BTreeSet::new();
    let mut test_node_ids: BTreeSet<String> = BTreeSet::new();
    for (rel, file) in &file_by_path {
        if file.is_test_file {
            test_node_ids.insert(file_node_id(rel));
        }
    }

    for edge in &ir.edges {
        if !is_reachability_edge(edge.kind) {
            continue;
        }
        adj.entry(edge.from.as_str())
            .or_default()
            .push(edge.to.as_str());
        if test_node_ids.contains(&edge.from) {
            test_direct_targets.insert(edge.to.as_str());
        }
    }

    let prod_reachable = bfs_reachable(&prod_entrypoints, &adj);
    let test_reachable = bfs_reachable(&test_roots, &adj);
    let paired_test_stems = collect_paired_test_stems(&file_by_path);

    let mut orphans = Vec::new();
    let mut test_only = Vec::new();
    let mut possible_dynamic = Vec::new();

    for node in &mut ir.nodes {
        if node.kind != NodeKind::File {
            continue;
        }
        let norm_file = normalize_rel_key(&node.file);
        let file_opt = file_by_path.get(&norm_file).copied();
        if file_opt.is_some_and(|f| f.is_test_file) {
            continue;
        }

        if prod_reachable.contains(node.id.as_str()) {
            node.wiring_status = WiringStatus::Wired;
        } else if test_reachable.contains(node.id.as_str()) {
            node.wiring_status = WiringStatus::TestOnly;
            test_only.push(norm_file.clone());
        } else if file_opt.is_some_and(|f| !f.dynamic_dispatch_hints.is_empty()) {
            node.wiring_status = WiringStatus::PossibleDynamic;
            possible_dynamic.push(norm_file.clone());
        } else {
            node.wiring_status = WiringStatus::OrphanFile;
            orphans.push(norm_file.clone());
        }

        let stem = file_stem(&norm_file).to_ascii_lowercase();
        let has_paired_stem =
            !matches!(stem.as_str(), "" | "mod" | "__init__") && paired_test_stems.contains(&stem);
        if has_paired_stem || test_direct_targets.contains(node.id.as_str()) {
            node.has_tests = true;
        }
    }

    let dead_exports = detect_dead_exports(&file_by_path, &ir.edges);
    let dead_export_set: BTreeSet<&str> = dead_exports.iter().map(String::as_str).collect();
    // Preserve reachability `WiringStatus` on `File` nodes so wired/orphan/test_only counts stay
    // exact; file-level dead-export filtering reads `ir.dead_exports` directly at query time.
    for node in &mut ir.nodes {
        if !matches!(node.kind, NodeKind::File | NodeKind::ExternalSystem) {
            let key = format!("{}:{}", normalize_rel_key(&node.file), node.label);
            if dead_export_set.contains(key.as_str()) {
                node.wiring_status = WiringStatus::DeadExport;
            }
        }
    }

    let mut untested_hotspots: Vec<UntestedHotspot> = ir
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::File)
        .filter(|node| {
            let norm = normalize_rel_key(&node.file);
            !file_by_path.get(&norm).is_some_and(|f| f.is_test_file)
                && node.wiring_status != WiringStatus::OrphanFile
                && !node.has_tests
                && (node.fan_in >= 1 || node.complexity >= 5)
        })
        .map(|node| {
            let risk_score = (node.fan_in.max(1) as u64) * u64::from(node.complexity.max(1));
            UntestedHotspot {
                file: normalize_rel_key(&node.file),
                fan_in: node.fan_in,
                max_complexity: node.complexity,
                risk_score,
            }
        })
        .collect();

    untested_hotspots.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.file.cmp(&b.file))
    });
    untested_hotspots.truncate(MAX_UNTESTED_HOTSPOTS);

    orphans.sort();
    orphans.dedup();
    test_only.sort();
    test_only.dedup();
    possible_dynamic.sort();
    possible_dynamic.dedup();

    ir.orphans = orphans.clone();
    ir.dead_exports = dead_exports.clone();
    ir.test_only = test_only.clone();
    ir.possible_dynamic = possible_dynamic.clone();
    ir.untested_hotspots = untested_hotspots.clone();

    WiringAuditResult {
        orphans,
        dead_exports,
        test_only,
        possible_dynamic,
        untested_hotspots,
    }
}

fn file_node_id(rel_path: &str) -> String {
    format!("file:{rel_path}")
}

fn normalize_rel_key(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in slash.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn file_stem(rel_path: &str) -> &str {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => name,
    }
}

fn is_reachability_edge(kind: EdgeKind) -> bool {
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

fn is_crate_or_pkg_root(rel_path: &str) -> bool {
    rel_path == "src/lib.rs"
        || rel_path.ends_with("/src/lib.rs")
        || rel_path == "__init__.py"
        || rel_path.ends_with("/__init__.py")
}

fn is_rust_root_file(rel_path: &str) -> bool {
    rel_path == "src/lib.rs"
        || rel_path.ends_with("/src/lib.rs")
        || rel_path == "src/main.rs"
        || rel_path.ends_with("/src/main.rs")
}

fn collect_prod_entrypoints(
    file_by_path: &BTreeMap<String, &FileAnalysis>,
    ir: &ProjectGraphIR,
    config: &ConfigFacts,
) -> BTreeSet<String> {
    let mut entrypoints = BTreeSet::new();

    for (rel, file) in file_by_path {
        if file.is_test_file {
            continue;
        }
        let has_entry_target = file.targets.iter().any(|t| {
            matches!(
                t.kind,
                TargetKind::PythonHttpApp
                    | TargetKind::RustHttpService
                    | TargetKind::RustBinary
                    | TargetKind::PyO3Bridge
            )
        });
        if file.is_entrypoint || is_rust_root_file(rel) || has_entry_target {
            entrypoints.insert(file_node_id(rel));
        }
    }

    for entry in &config.py_entrypoints {
        if let Some(rel) = resolve_py_entrypoint(entry, file_by_path)
            && !file_by_path.get(&rel).is_some_and(|f| f.is_test_file)
        {
            entrypoints.insert(file_node_id(&rel));
        }
    }

    for entry in &config.js_entrypoints {
        if let Some(rel) = resolve_js_entrypoint(entry, file_by_path)
            && !file_by_path.get(&rel).is_some_and(|f| f.is_test_file)
        {
            entrypoints.insert(file_node_id(&rel));
        }
    }

    for edge in &ir.edges {
        if edge.kind == EdgeKind::PyO3Link {
            for id in [&edge.from, &edge.to] {
                if let Some(rel) = id.strip_prefix("file:") {
                    let norm = normalize_rel_key(rel);
                    if file_by_path.get(&norm).is_some_and(|f| !f.is_test_file) {
                        entrypoints.insert(id.clone());
                    }
                }
            }
        }
    }

    entrypoints
}

fn resolve_py_entrypoint(
    entry: &str,
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    // Support formats like `cli = pkg.cli:main` or bare `pkg.cli:main`.
    let spec = entry.split_once('=').map_or(entry, |(_, rhs)| rhs).trim();
    let mod_part = spec.split(':').next().unwrap_or(spec).trim();
    if mod_part.is_empty() {
        return None;
    }
    let rel_base = mod_part.replace('.', "/");
    for prefix in ["", "src/"] {
        let py_file = format!("{prefix}{rel_base}.py");
        if file_by_path.contains_key(&py_file) {
            return Some(py_file);
        }
        let init_file = format!("{prefix}{rel_base}/__init__.py");
        if file_by_path.contains_key(&init_file) {
            return Some(init_file);
        }
    }
    None
}

fn resolve_js_entrypoint(
    entry: &str,
    file_by_path: &BTreeMap<String, &FileAnalysis>,
) -> Option<String> {
    let norm = normalize_rel_key(entry);
    if norm.is_empty() {
        return None;
    }
    if file_by_path.contains_key(&norm) {
        return Some(norm);
    }

    let mut candidates = vec![norm.clone()];
    for dist_prefix in ["dist/", "build/", "out/"] {
        if let Some(rest) = norm.strip_prefix(dist_prefix) {
            candidates.push(format!("src/{rest}"));
            candidates.push(rest.to_owned());
        }
    }

    for cand in candidates {
        if file_by_path.contains_key(&cand) {
            return Some(cand);
        }
        let without_ext = match cand.rsplit_once('.') {
            Some((stem, _)) if !stem.is_empty() => stem,
            _ => cand.as_str(),
        };
        for ext in JS_SOURCE_EXTS {
            let with_ext = format!("{without_ext}.{ext}");
            if file_by_path.contains_key(&with_ext) {
                return Some(with_ext);
            }
        }
        for ext in JS_SOURCE_EXTS {
            let index_cand = format!("{cand}/index.{ext}");
            if file_by_path.contains_key(&index_cand) {
                return Some(index_cand);
            }
        }
    }

    None
}

fn bfs_reachable<'a>(
    roots: &'a BTreeSet<String>,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
) -> BTreeSet<&'a str> {
    let mut visited: BTreeSet<&'a str> = BTreeSet::new();
    let mut queue: VecDeque<&'a str> = VecDeque::new();
    for root in roots {
        if visited.insert(root.as_str()) {
            queue.push_back(root.as_str());
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(neighbors) = adj.get(cur) {
            for &next in neighbors {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }
    visited
}

fn collect_paired_test_stems(file_by_path: &BTreeMap<String, &FileAnalysis>) -> BTreeSet<String> {
    let mut stems = BTreeSet::new();
    for (rel, file) in file_by_path {
        if !file.is_test_file {
            continue;
        }
        let raw_stem = file_stem(rel).to_ascii_lowercase();
        if let Some(s) = raw_stem.strip_prefix("test_")
            && !s.is_empty()
        {
            stems.insert(s.to_owned());
        }
        if let Some(s) = raw_stem.strip_suffix("_test")
            && !s.is_empty()
        {
            stems.insert(s.to_owned());
        }
        if let Some(s) = raw_stem.strip_suffix(".test")
            && !s.is_empty()
        {
            stems.insert(s.to_owned());
        }
        if let Some(s) = raw_stem.strip_suffix(".spec")
            && !s.is_empty()
        {
            stems.insert(s.to_owned());
        }
    }
    stems
}

fn detect_dead_exports(
    file_by_path: &BTreeMap<String, &FileAnalysis>,
    edges: &[crate::graph_ir::GraphEdge],
) -> Vec<String> {
    let mut refs_by_name: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();

    for (rel, file) in file_by_path {
        let src = rel.as_str();
        for cs in &file.call_sites {
            insert_ref_tokens(&mut refs_by_name, &cs.callee, src);
        }
        for imp in &file.python_imports {
            insert_ref_tokens(&mut refs_by_name, imp, src);
        }
        for use_path in &file.rust_uses {
            let clean = use_path.split_whitespace().next().unwrap_or(use_path);
            insert_ref_tokens(&mut refs_by_name, clean, src);
        }
        for js_imp in &file.js_imports {
            for raw_name in &js_imp.names {
                let without_type = raw_name
                    .trim()
                    .strip_prefix("type ")
                    .unwrap_or(raw_name.trim());
                let orig = without_type
                    .split(" as ")
                    .next()
                    .unwrap_or(without_type)
                    .trim();
                insert_ref_tokens(&mut refs_by_name, orig, src);
            }
        }
    }

    // Record cross-file node IDs formatted as `file::name` referenced by edges.
    for edge in edges {
        if let Some((_file_part, sym_name)) = edge.to.rsplit_once("::") {
            let from_rel = edge
                .from
                .strip_prefix("file:")
                .unwrap_or(edge.from.as_str());
            if !sym_name.is_empty() {
                refs_by_name
                    .entry(sym_name.to_owned())
                    .or_default()
                    .insert(from_rel);
            }
        }
    }

    let mut dead = Vec::new();
    for (rel, file) in file_by_path {
        if file.is_test_file
            || file.is_entrypoint
            || is_crate_or_pkg_root(rel)
            || !file.dynamic_dispatch_hints.is_empty()
        {
            continue;
        }
        let pyo3_names: BTreeSet<&str> = file
            .rust_pyo3_exports
            .iter()
            .flat_map(|e| [e.rust_symbol.as_str(), e.python_name.as_str()])
            .collect();

        for exp in &file.defined_exports {
            if exp.name.is_empty()
                || exp.name == "main"
                || exp.name == "default"
                || exp.kind == "pyfunction"
                || exp.kind == "#[pyfunction]"
                || pyo3_names.contains(exp.name.as_str())
            {
                continue;
            }
            let referenced_elsewhere = refs_by_name
                .get(exp.name.as_str())
                .is_some_and(|referrers| referrers.iter().any(|&r| r != rel.as_str()));
            if !referenced_elsewhere {
                dead.push(format!("{rel}:{}", exp.name));
            }
        }
    }

    dead.sort();
    dead.dedup();
    dead
}

fn insert_ref_tokens<'a>(
    refs_by_name: &mut BTreeMap<String, BTreeSet<&'a str>>,
    raw: &str,
    src_file: &'a str,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    refs_by_name
        .entry(trimmed.to_owned())
        .or_default()
        .insert(src_file);
    for token in trimmed.split(['.', ':']) {
        let clean = token.trim().trim_start_matches("r#");
        if clean.is_empty() || matches!(clean, "*" | "self" | "super" | "crate") {
            continue;
        }
        refs_by_name
            .entry(clean.to_owned())
            .or_default()
            .insert(src_file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::{CallSite, ExportSymbol, FunctionMetrics, JsImport};
    use crate::import_graph::build_import_graph;

    fn file(rel_path: &str, language: &str) -> FileAnalysis {
        FileAnalysis {
            rel_path: rel_path.to_owned(),
            language: language.to_owned(),
            loc: 30,
            doc_coverage_ratio: 1.0,
            ..FileAnalysis::default()
        }
    }

    fn export(name: &str, kind: &str) -> ExportSymbol {
        ExportSymbol {
            name: name.to_owned(),
            kind: kind.to_owned(),
            line: 1,
            has_docs: true,
        }
    }

    #[test]
    fn classifies_all_wiring_statuses_and_suppresses_dynamic_orphan() {
        let mut entry = file("src/main.py", "python");
        entry.is_entrypoint = true;
        entry.python_imports = vec!["src.service".to_owned()];

        let mut service = file("src/service.py", "python");
        service.defined_exports = vec![export("run_service", "fn"), export("unused_helper", "fn")];
        entry.call_sites.push(CallSite {
            caller: "main".to_owned(),
            callee: "run_service".to_owned(),
            line: 5,
        });

        let mut test_only_mod = file("src/legacy_math.py", "python");
        test_only_mod.defined_exports = vec![export("calc", "fn")];

        let mut test_file = file("tests/test_legacy_math.py", "python");
        test_file.is_test_file = true;
        test_file.python_imports = vec!["src.legacy_math".to_owned()];
        test_file.call_sites.push(CallSite {
            caller: "test_calc".to_owned(),
            callee: "calc".to_owned(),
            line: 3,
        });

        let mut dynamic_mod = file("src/plugin_hook.py", "python");
        dynamic_mod.dynamic_dispatch_hints = vec!["@app.register".to_owned()];
        dynamic_mod.defined_exports = vec![export("hook", "fn")];

        let orphan = file("src/abandoned.py", "python");

        let mut lib_rs = file("src/lib.rs", "rust");
        lib_rs.is_entrypoint = false;
        lib_rs.defined_exports = vec![export("PublicApi", "struct"), export("main", "fn")];

        let files = vec![
            entry,
            service,
            test_only_mod,
            test_file,
            dynamic_mod,
            orphan,
            lib_rs,
        ];
        let config = ConfigFacts::default();
        let graph = build_import_graph(&files, &[], &config);

        let mut ir = ProjectGraphIR::empty(
            "demo".to_owned(),
            "/demo".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.nodes = graph.nodes;
        ir.edges = graph.edges;
        // Include a symbol node to verify `WiringStatus::DeadExport` propagation.
        ir.nodes.push(crate::graph_ir::GraphNode {
            id: "sym:src/service.py::unused_helper".to_owned(),
            label: "unused_helper".to_owned(),
            kind: NodeKind::Function,
            language: "python".to_owned(),
            file: "src/service.py".to_owned(),
            line: 1,
            loc: 5,
            wiring_status: WiringStatus::Wired,
            exported: true,
            has_docs: true,
            has_tests: false,
            complexity: 1,
            max_nesting: 0,
            fan_in: 0,
            fan_out: 0,
            runtime_verified: false,
            covered_by_sessions: Vec::new(),
        });

        let res = audit_wiring(&files, &mut ir, &config);

        let status = |id: &str| {
            ir.nodes
                .iter()
                .find(|n| n.id == id)
                .map(|n| n.wiring_status)
        };
        assert_eq!(status("file:src/service.py"), Some(WiringStatus::Wired));
        assert_eq!(
            status("file:src/legacy_math.py"),
            Some(WiringStatus::TestOnly)
        );
        assert_eq!(
            status("file:src/plugin_hook.py"),
            Some(WiringStatus::PossibleDynamic)
        );
        assert_eq!(
            status("file:src/abandoned.py"),
            Some(WiringStatus::OrphanFile)
        );
        assert_eq!(
            status("sym:src/service.py::unused_helper"),
            Some(WiringStatus::DeadExport)
        );

        assert_eq!(res.orphans, vec!["src/abandoned.py".to_owned()]);
        assert_eq!(res.test_only, vec!["src/legacy_math.py".to_owned()]);
        assert_eq!(res.possible_dynamic, vec!["src/plugin_hook.py".to_owned()]);
        assert_eq!(
            res.dead_exports,
            vec!["src/service.py:unused_helper".to_owned()]
        );

        // Ensure IR fields were mirrored directly.
        assert_eq!(ir.orphans, res.orphans);
        assert_eq!(ir.dead_exports, res.dead_exports);
        assert_eq!(ir.test_only, res.test_only);
        assert_eq!(ir.possible_dynamic, res.possible_dynamic);
    }

    #[test]
    fn skips_main_default_pyfunction_and_lib_rs_in_dead_exports() {
        let mut mod_a = file("src/a.rs", "rust");
        mod_a.defined_exports = vec![
            export("main", "fn"),
            export("default", "default"),
            export("py_op", "pyfunction"),
            export("never_used", "fn"),
        ];

        let mut lib = file("src/lib.rs", "rust");
        lib.defined_exports = vec![export("crate_api", "fn")];

        let files = vec![mod_a, lib];
        let config = ConfigFacts::default();
        let graph = build_import_graph(&files, &[], &config);
        let mut ir = ProjectGraphIR::empty(
            "demo".to_owned(),
            "/demo".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.nodes = graph.nodes;
        ir.edges = graph.edges;

        let res = audit_wiring(&files, &mut ir, &config);
        assert_eq!(res.dead_exports, vec!["src/a.rs:never_used".to_owned()]);
    }

    #[test]
    fn ranks_untested_hotspots_and_pairs_tests() {
        let config = ConfigFacts {
            js_entrypoints: vec!["dist/index.js".to_owned()],
            ..ConfigFacts::default()
        };

        let mut index = file("src/index.ts", "typescript");
        index.js_imports = vec![
            JsImport {
                specifier: "./hot".to_owned(),
                names: vec!["hotFn".to_owned()],
                is_reexport: false,
                is_dynamic: false,
                line: 1,
            },
            JsImport {
                specifier: "./mid".to_owned(),
                names: vec!["midFn".to_owned()],
                is_reexport: false,
                is_dynamic: false,
                line: 2,
            },
            JsImport {
                specifier: "./tested".to_owned(),
                names: vec!["testedFn".to_owned()],
                is_reexport: false,
                is_dynamic: false,
                line: 3,
            },
        ];

        let mut mid = file("src/mid.ts", "typescript");
        mid.functions = vec![FunctionMetrics {
            name: "midFn".to_owned(),
            line: 1,
            loc: 20,
            cyclomatic: 6,
            max_nesting: 2,
            has_docs: true,
        }];
        mid.js_imports = vec![JsImport {
            specifier: "./hot".to_owned(),
            names: vec!["hotFn".to_owned()],
            is_reexport: false,
            is_dynamic: false,
            line: 1,
        }];

        let mut hot = file("src/hot.ts", "typescript");
        hot.functions = vec![FunctionMetrics {
            name: "hotFn".to_owned(),
            line: 1,
            loc: 40,
            cyclomatic: 10,
            max_nesting: 3,
            has_docs: true,
        }];

        let mut tested = file("src/tested.ts", "typescript");
        tested.functions = vec![FunctionMetrics {
            name: "testedFn".to_owned(),
            line: 1,
            loc: 30,
            cyclomatic: 12,
            max_nesting: 4,
            has_docs: true,
        }];

        let mut tested_spec = file("src/tested.test.ts", "typescript");
        tested_spec.is_test_file = true;

        let files = vec![index, mid, hot, tested, tested_spec];
        let graph = build_import_graph(&files, &[], &config);
        let mut ir = ProjectGraphIR::empty(
            "demo".to_owned(),
            "/demo".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.nodes = graph.nodes;
        ir.edges = graph.edges;

        let res = audit_wiring(&files, &mut ir, &config);
        assert!(
            ir.nodes
                .iter()
                .find(|n| n.id == "file:src/tested.ts")
                .is_some_and(|n| n.has_tests)
        );
        assert_eq!(res.untested_hotspots.len(), 2);
        assert_eq!(res.untested_hotspots[0].file, "src/hot.ts");
        assert_eq!(res.untested_hotspots[0].fan_in, 2);
        assert_eq!(res.untested_hotspots[0].max_complexity, 10);
        assert_eq!(res.untested_hotspots[0].risk_score, 20);
        assert_eq!(res.untested_hotspots[1].file, "src/mid.ts");
        assert_eq!(res.untested_hotspots[1].fan_in, 1);
        assert_eq!(res.untested_hotspots[1].max_complexity, 6);
        assert_eq!(res.untested_hotspots[1].risk_score, 6);
        assert_eq!(ir.untested_hotspots, res.untested_hotspots);
    }
}
