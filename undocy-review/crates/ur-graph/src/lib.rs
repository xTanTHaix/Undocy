//! Contiguous CSR dependency graph, iterative Tarjan SCC, minimum cut-edge
//! ranking, Clean Architecture layer validation, and deadlock cycle analysis.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

pub mod csr;
pub mod cut;
pub mod layers;
mod resolve;
pub mod tarjan;

pub use csr::CsrGraph;
pub use cut::rank_cut_edge;
pub use layers::{check_layer_violations, infer_layer};
pub use tarjan::{find_cycles, tarjan_scc};

use std::collections::BTreeSet;

use ur_core::config::LayerConfig;
use ur_core::types::{GraphCycle, GraphSummary};
use ur_core::uir::WorkspaceIr;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Builds the workspace module dependency graph, detects cycles, ranks cut edges,
/// and validates explicit Clean Architecture layer boundaries.
pub fn build_dependency_graph(ir: &WorkspaceIr, layer_cfg: &LayerConfig) -> GraphSummary {
    let resolved = resolve::resolve_workspace_edges(ir);
    let csr = CsrGraph::from_edges(&resolved.nodes, &resolved.edges);

    let graph_edges = collect_edge_names(&csr);
    let cycles = build_graph_cycles(&csr);
    let layer_violations = check_layer_violations(&graph_edges, &resolved.spans, layer_cfg);

    GraphSummary {
        node_count: csr.node_count(),
        edge_count: csr.edge_count(),
        nodes: csr.node_names,
        edges: graph_edges,
        cycles,
        layer_violations,
    }
}

/// Detects lock-acquisition deadlock cycles using the iterative Tarjan SCC engine.
///
/// Each returned cycle is assigned a deterministic identifier (`"C1"`, `"C2"`, ...)
/// ordered by its lexicographically smallest lock node name.
pub fn find_lock_deadlock_cycles(lock_edges: &[(String, String)]) -> Vec<GraphCycle> {
    let csr = CsrGraph::from_edges(&[], lock_edges);
    build_graph_cycles(&csr)
}

fn collect_edge_names(graph: &CsrGraph) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(graph.edge_count());
    for (u, from_name) in graph.node_names.iter().enumerate() {
        for &v in graph.neighbors(u) {
            out.push((from_name.clone(), graph.node_names[v as usize].clone()));
        }
    }
    out
}

fn build_graph_cycles(graph: &CsrGraph) -> Vec<GraphCycle> {
    let raw_cycles = find_cycles(graph);
    let mut cycles = Vec::with_capacity(raw_cycles.len());

    for (idx, scc) in raw_cycles.into_iter().enumerate() {
        let member_set: BTreeSet<u32> = scc.iter().copied().collect();
        let nodes: Vec<String> = scc
            .iter()
            .map(|&u| graph.node_names[u as usize].clone())
            .collect();

        let mut internal_edges: Vec<(String, String)> = Vec::new();
        for &u in &scc {
            let from_name = &graph.node_names[u as usize];
            for &v in graph.neighbors(u as usize) {
                if member_set.contains(&v) {
                    internal_edges.push((from_name.clone(), graph.node_names[v as usize].clone()));
                }
            }
        }
        internal_edges.sort();

        let recommended_cut = rank_cut_edge(graph, &scc);

        cycles.push(GraphCycle {
            scc_id: format!("C{}", idx + 1),
            nodes,
            edges: internal_edges,
            recommended_cut,
        });
    }

    cycles
}

#[cfg(test)]
mod tests {
    use super::*;
    use ur_core::types::{FileId, Language, Span};
    use ur_core::uir::{UirImport, UirModule};

    fn make_module(
        file_id: u32,
        path: &str,
        language: Language,
        imports: Vec<UirImport>,
    ) -> UirModule {
        UirModule {
            file_id: FileId(file_id),
            path: path.to_string(),
            language,
            sha256: String::new(),
            sloc: 10,
            blank_lines: 0,
            comment_lines: 0,
            imports,
            type_defs: Vec::new(),
            functions: Vec::new(),
            ops: Vec::new(),
            suppressions: Vec::new(),
            diagnostics: Vec::new(),
            tokens: Vec::new(),
            max_nesting_depth: 0,
        }
    }

    fn make_import(
        raw: &str,
        module: &str,
        items: &[&str],
        is_relative: bool,
        file: &str,
        line: u32,
    ) -> UirImport {
        UirImport {
            raw: raw.to_string(),
            module: module.to_string(),
            items: items.iter().map(|s| (*s).to_string()).collect(),
            alias: None,
            is_wildcard: false,
            is_relative,
            span: Span::synthetic(file, line),
        }
    }

    #[test]
    fn find_lock_deadlock_cycles_detects_abba_deadlock() {
        let lock_edges = vec![
            ("mutex_b".to_string(), "mutex_a".to_string()),
            ("mutex_a".to_string(), "mutex_b".to_string()),
            ("mutex_c".to_string(), "mutex_d".to_string()),
        ];

        let cycles = find_lock_deadlock_cycles(&lock_edges);
        assert_eq!(cycles.len(), 1);
        let c = &cycles[0];
        assert_eq!(c.scc_id, "C1");
        assert_eq!(c.nodes, vec!["mutex_a", "mutex_b"]);
        assert_eq!(
            c.edges,
            vec![
                ("mutex_a".to_string(), "mutex_b".to_string()),
                ("mutex_b".to_string(), "mutex_a".to_string()),
            ]
        );
        let cut = c.recommended_cut.as_ref().expect("lock cycle has cut edge");
        assert_eq!(cut.from, "mutex_a");
        assert_eq!(cut.to, "mutex_b");
    }

    #[test]
    fn build_dependency_graph_assigns_deterministic_cycle_ids() {
        let mut ir = WorkspaceIr::new(".");
        ir.insert_module(make_module(
            1,
            "src/alpha.rs",
            Language::Rust,
            vec![make_import(
                "use crate::beta;",
                "crate::beta",
                &[],
                false,
                "src/alpha.rs",
                1,
            )],
        ));
        ir.insert_module(make_module(
            2,
            "src/beta.rs",
            Language::Rust,
            vec![make_import(
                "use crate::alpha;",
                "crate::alpha",
                &[],
                false,
                "src/beta.rs",
                1,
            )],
        ));
        ir.insert_module(make_module(
            3,
            "src/zeta.rs",
            Language::Rust,
            vec![make_import(
                "use crate::omega;",
                "crate::omega",
                &[],
                false,
                "src/zeta.rs",
                1,
            )],
        ));
        ir.insert_module(make_module(
            4,
            "src/omega.rs",
            Language::Rust,
            vec![make_import(
                "use crate::zeta;",
                "crate::zeta",
                &[],
                false,
                "src/omega.rs",
                1,
            )],
        ));

        let summary = build_dependency_graph(&ir, &LayerConfig::default());
        assert_eq!(summary.node_count, 4);
        assert_eq!(summary.edge_count, 4);
        assert_eq!(summary.cycles.len(), 2);
        assert_eq!(summary.cycles[0].scc_id, "C1");
        assert_eq!(summary.cycles[0].nodes, vec!["src/alpha.rs", "src/beta.rs"]);
        assert_eq!(summary.cycles[1].scc_id, "C2");
        assert_eq!(summary.cycles[1].nodes, vec!["src/omega.rs", "src/zeta.rs"]);
    }

    #[test]
    fn build_dependency_graph_resolves_rust_mod_use_and_layers() {
        let mut ir = WorkspaceIr::new(".");
        ir.insert_module(make_module(
            1,
            "src/lib.rs",
            Language::Rust,
            vec![
                make_import("mod domain;", "domain", &[], false, "src/lib.rs", 1),
                make_import("mod infra;", "infra", &[], false, "src/lib.rs", 2),
            ],
        ));
        ir.insert_module(make_module(
            2,
            "src/domain/mod.rs",
            Language::Rust,
            vec![make_import(
                "mod order;",
                "order",
                &[],
                false,
                "src/domain/mod.rs",
                1,
            )],
        ));
        ir.insert_module(make_module(
            3,
            "src/domain/order.rs",
            Language::Rust,
            vec![make_import(
                "use crate::infra::db::Pool;",
                "crate::infra::db::Pool",
                &[],
                false,
                "src/domain/order.rs",
                4,
            )],
        ));
        ir.insert_module(make_module(
            4,
            "src/infra/mod.rs",
            Language::Rust,
            vec![make_import(
                "mod db;",
                "db",
                &[],
                false,
                "src/infra/mod.rs",
                1,
            )],
        ));
        ir.insert_module(make_module(
            5,
            "src/infra/db.rs",
            Language::Rust,
            vec![make_import(
                "use super::super::domain::order::Order;",
                "super::super::domain::order::Order",
                &[],
                false,
                "src/infra/db.rs",
                2,
            )],
        ));

        let summary = build_dependency_graph(&ir, &LayerConfig::default());
        // Module-tree ownership (`mod child;`) must not appear as dependency edges.
        assert_eq!(summary.node_count, 5);
        assert_eq!(summary.edge_count, 2);
        assert!(
            !summary
                .edges
                .contains(&("src/lib.rs".to_string(), "src/domain/mod.rs".to_string()))
        );
        assert!(
            !summary
                .edges
                .contains(&("src/lib.rs".to_string(), "src/infra/mod.rs".to_string()))
        );
        assert!(!summary.edges.contains(&(
            "src/domain/mod.rs".to_string(),
            "src/domain/order.rs".to_string()
        )));
        assert!(!summary.edges.contains(&(
            "src/infra/mod.rs".to_string(),
            "src/infra/db.rs".to_string()
        )));
        assert!(summary.edges.contains(&(
            "src/domain/order.rs".to_string(),
            "src/infra/db.rs".to_string()
        )));
        assert!(summary.edges.contains(&(
            "src/infra/db.rs".to_string(),
            "src/domain/order.rs".to_string()
        )));

        assert_eq!(summary.cycles.len(), 1);
        assert_eq!(summary.cycles[0].scc_id, "C1");
        assert_eq!(
            summary.cycles[0].nodes,
            vec!["src/domain/order.rs", "src/infra/db.rs"]
        );

        // Only `domain -> infra` is forbidden; `infra -> domain` is allowed.
        assert_eq!(summary.layer_violations.len(), 1);
        let violation = &summary.layer_violations[0];
        assert_eq!(violation.from_file, "src/domain/order.rs");
        assert_eq!(violation.to_file, "src/infra/db.rs");
        assert_eq!(violation.rule, "domain -> infra");
        assert_eq!(violation.span.start_line, 4);
    }

    #[test]
    fn rust_mod_ownership_with_super_imports_produces_zero_cycles() {
        let mut ir = WorkspaceIr::new(".");
        ir.insert_module(make_module(
            1,
            "src/lib.rs",
            Language::Rust,
            vec![
                make_import("mod child;", "child", &["child"], true, "src/lib.rs", 1),
                make_import(
                    "pub(crate) mod helper;",
                    "helper",
                    &["helper"],
                    true,
                    "src/lib.rs",
                    2,
                ),
                make_import(
                    "#[cfg(test)] mod tests;",
                    "tests",
                    &["tests"],
                    true,
                    "src/lib.rs",
                    3,
                ),
            ],
        ));
        ir.insert_module(make_module(
            2,
            "src/child.rs",
            Language::Rust,
            vec![make_import(
                "use super::Foo;",
                "super::Foo",
                &["Foo"],
                true,
                "src/child.rs",
                1,
            )],
        ));
        ir.insert_module(make_module(
            3,
            "src/helper.rs",
            Language::Rust,
            vec![make_import(
                "use super::Foo;",
                "super",
                &["Foo"],
                true,
                "src/helper.rs",
                1,
            )],
        ));
        ir.insert_module(make_module(
            4,
            "src/tests.rs",
            Language::Rust,
            vec![make_import(
                "use super::*;",
                "super",
                &["*"],
                true,
                "src/tests.rs",
                1,
            )],
        ));

        let summary = build_dependency_graph(&ir, &LayerConfig::default());
        assert_eq!(summary.node_count, 4);
        assert_eq!(summary.edge_count, 3);
        assert!(
            summary
                .edges
                .contains(&("src/child.rs".to_string(), "src/lib.rs".to_string()))
        );
        assert!(
            summary
                .edges
                .contains(&("src/helper.rs".to_string(), "src/lib.rs".to_string()))
        );
        assert!(
            summary
                .edges
                .contains(&("src/tests.rs".to_string(), "src/lib.rs".to_string()))
        );
        assert!(
            !summary
                .edges
                .contains(&("src/lib.rs".to_string(), "src/child.rs".to_string()))
        );
        assert!(
            !summary
                .edges
                .contains(&("src/lib.rs".to_string(), "src/helper.rs".to_string()))
        );
        assert!(
            !summary
                .edges
                .contains(&("src/lib.rs".to_string(), "src/tests.rs".to_string()))
        );
        assert!(summary.cycles.is_empty());
    }

    #[test]
    fn rust_lib_use_child_and_child_use_super_detects_cycle() {
        let mut ir = WorkspaceIr::new(".");
        ir.insert_module(make_module(
            1,
            "src/lib.rs",
            Language::Rust,
            vec![
                make_import("mod child;", "child", &["child"], true, "src/lib.rs", 1),
                make_import(
                    "use child::Helper;",
                    "child::Helper",
                    &["Helper"],
                    false,
                    "src/lib.rs",
                    2,
                ),
            ],
        ));
        ir.insert_module(make_module(
            2,
            "src/child.rs",
            Language::Rust,
            vec![make_import(
                "use super::Core;",
                "super::Core",
                &["Core"],
                true,
                "src/child.rs",
                1,
            )],
        ));

        let summary = build_dependency_graph(&ir, &LayerConfig::default());
        assert_eq!(summary.cycles.len(), 1);
        assert_eq!(summary.cycles[0].scc_id, "C1");
        assert_eq!(summary.cycles[0].nodes, vec!["src/child.rs", "src/lib.rs"]);
        assert_eq!(
            summary.cycles[0].edges,
            vec![
                ("src/child.rs".to_string(), "src/lib.rs".to_string()),
                ("src/lib.rs".to_string(), "src/child.rs".to_string()),
            ]
        );
    }

    #[test]
    fn rust_peer_use_imports_detect_cycle() {
        let mut ir = WorkspaceIr::new(".");
        ir.insert_module(make_module(
            1,
            "src/alpha.rs",
            Language::Rust,
            vec![make_import(
                "use crate::beta;",
                "crate::beta",
                &[],
                false,
                "src/alpha.rs",
                1,
            )],
        ));
        ir.insert_module(make_module(
            2,
            "src/beta.rs",
            Language::Rust,
            vec![make_import(
                "use crate::alpha;",
                "crate::alpha",
                &[],
                false,
                "src/beta.rs",
                1,
            )],
        ));

        let summary = build_dependency_graph(&ir, &LayerConfig::default());
        assert_eq!(summary.cycles.len(), 1);
        assert_eq!(summary.cycles[0].scc_id, "C1");
        assert_eq!(summary.cycles[0].nodes, vec!["src/alpha.rs", "src/beta.rs"]);
    }

    #[test]
    fn build_dependency_graph_resolves_python_dotted_and_relative_imports() {
        let mut ir = WorkspaceIr::new(".");
        ir.insert_module(make_module(
            1,
            "pkg/__init__.py",
            Language::Python,
            Vec::new(),
        ));
        ir.insert_module(make_module(
            2,
            "pkg/sub/__init__.py",
            Language::Python,
            Vec::new(),
        ));
        ir.insert_module(make_module(
            3,
            "pkg/sub/worker.py",
            Language::Python,
            vec![make_import(
                "from ..utils import helper",
                "..utils",
                &["helper"],
                true,
                "pkg/sub/worker.py",
                3,
            )],
        ));
        ir.insert_module(make_module(4, "pkg/utils.py", Language::Python, Vec::new()));
        ir.insert_module(make_module(
            5,
            "app/main.py",
            Language::Python,
            vec![make_import(
                "from pkg.sub import worker",
                "pkg.sub",
                &["worker"],
                false,
                "app/main.py",
                1,
            )],
        ));

        let summary = build_dependency_graph(&ir, &LayerConfig::default());
        assert!(
            summary
                .edges
                .contains(&("app/main.py".to_string(), "pkg/sub/worker.py".to_string()))
        );
        assert!(
            summary
                .edges
                .contains(&("pkg/sub/worker.py".to_string(), "pkg/utils.py".to_string()))
        );
        assert!(summary.cycles.is_empty());
        assert!(summary.layer_violations.is_empty());
    }
}
