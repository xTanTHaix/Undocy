//! Comprehensive unit tests for `ur-rules` rule families and Mini-Semgrep
//! structural token-pattern matching.

use std::collections::BTreeMap;

use ur_core::{
    CloneCluster, CloneMember, CutEdge, EffectFlags, EffectSummary, FileId, FunctionEffect,
    GraphCycle, GraphSummary, Language, LayerViolation, NormalizedToken, PatternRule, Pillar,
    ReviewConfig, Severity, Span, SuppressionNote, SymId, UirFunction, UirImport, UirModule, UirOp,
    UirParam, WorkspaceIr,
};
use ur_effects::build_effect_index;

use crate::{
    CRATE_VERSION, dedup_and_sort_findings, match_pattern_tokens, run_module_rules,
    run_pattern_rules, run_rules, run_workspace_summary_rules,
};

fn empty_effects() -> EffectSummary {
    EffectSummary {
        functions: BTreeMap::new(),
        by_short_name: BTreeMap::new(),
        iterations: 1,
        converged: true,
    }
}

fn empty_graph() -> GraphSummary {
    GraphSummary {
        node_count: 0,
        edge_count: 0,
        nodes: Vec::new(),
        edges: Vec::new(),
        cycles: Vec::new(),
        layer_violations: Vec::new(),
    }
}

fn make_tok(text: &str, file: &str, line: u32, col: u32) -> NormalizedToken {
    NormalizedToken {
        token: text.to_string(),
        span: Span {
            file: file.to_string(),
            start_byte: 0,
            end_byte: text.len(),
            start_line: line,
            start_col: col,
            end_line: line,
            end_col: col + text.len() as u32,
        },
    }
}

fn make_tokens(items: &[&str], file: &str, line: u32) -> Vec<NormalizedToken> {
    let mut col = 1u32;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(make_tok(item, file, line, col));
        col += item.len() as u32 + 1;
    }
    out
}

fn make_func(
    name: &str,
    qualified_name: &str,
    sym_id: u32,
    file: &str,
    language: Language,
    lines: (u32, u32),
    op_range: (usize, usize),
) -> UirFunction {
    let (start_line, end_line) = lines;
    let (op_start, op_end) = op_range;
    UirFunction {
        name: name.to_string(),
        qualified_name: qualified_name.to_string(),
        sym_id: SymId(sym_id),
        file: file.to_string(),
        language,
        span: Span {
            file: file.to_string(),
            start_byte: 0,
            end_byte: 0,
            start_line,
            start_col: 1,
            end_line,
            end_col: 1,
        },
        params: Vec::new(),
        return_type: None,
        is_async: false,
        is_public: true,
        is_test: false,
        is_method: false,
        parent_type: None,
        decorators: Vec::new(),
        cognitive_complexity: 1,
        cyclomatic_complexity: 1,
        max_nesting_depth: 1,
        sloc: (end_line.saturating_sub(start_line) + 1) as usize,
        op_start,
        op_end,
        has_docstring: false,
        body_hash: "0".to_string(),
    }
}

fn make_module(file_id: u32, path: &str, language: Language) -> UirModule {
    UirModule {
        file_id: FileId(file_id),
        path: path.to_string(),
        language,
        sha256: "0".repeat(64),
        sloc: 10,
        blank_lines: 0,
        comment_lines: 0,
        imports: Vec::new(),
        type_defs: Vec::new(),
        functions: Vec::new(),
        ops: Vec::new(),
        suppressions: Vec::new(),
        diagnostics: Vec::new(),
        tokens: Vec::new(),
        max_nesting_depth: 1,
    }
}

fn no_pattern_cfg() -> ReviewConfig {
    let mut cfg = ReviewConfig::default();
    cfg.patterns.clear();
    cfg
}

#[test]
fn crate_version_is_non_empty() {
    assert!(!CRATE_VERSION.is_empty());
}

#[test]
fn eff_async_block_detects_direct_and_transitive_cross_file() {
    let mut ir = WorkspaceIr::new(".");

    // File A: async handler calls cross-file helper `storage::read_config`.
    let mut mod_a = make_module(1, "src/handler.rs", Language::Rust);
    mod_a.ops.push(UirOp::Call {
        callee: "storage::read_config".to_string(),
        receiver: None,
        args: Vec::new(),
        kwargs: Vec::new(),
        result_var: None,
        is_method: false,
        span: Span::synthetic("src/handler.rs", 5),
    });
    let mut fn_a = make_func(
        "handle_req",
        "handler::handle_req",
        1,
        "src/handler.rs",
        Language::Rust,
        (3, 8),
        (0, 1),
    );
    fn_a.is_async = true;
    mod_a.functions.push(fn_a);

    // Direct blocking async fn in handler.rs.
    mod_a.ops.push(UirOp::Call {
        callee: "read_to_string".to_string(),
        receiver: Some("std::fs".to_string()),
        args: vec!["\"a.txt\"".to_string()],
        kwargs: Vec::new(),
        result_var: None,
        is_method: false,
        span: Span::synthetic("src/handler.rs", 12),
    });
    let mut fn_direct = make_func(
        "direct_block",
        "handler::direct_block",
        2,
        "src/handler.rs",
        Language::Rust,
        (10, 14),
        (1, 2),
    );
    fn_direct.is_async = true;
    mod_a.functions.push(fn_direct);

    // File B: synchronous helper performing blocking I/O.
    let mut mod_b = make_module(2, "src/storage.rs", Language::Rust);
    mod_b.ops.push(UirOp::Call {
        callee: "sleep".to_string(),
        receiver: Some("std::thread".to_string()),
        args: vec!["d".to_string()],
        kwargs: Vec::new(),
        result_var: None,
        is_method: false,
        span: Span::synthetic("src/storage.rs", 4),
    });
    let fn_b = make_func(
        "read_config",
        "storage::read_config",
        3,
        "src/storage.rs",
        Language::Rust,
        (2, 6),
        (0, 1),
    );
    mod_b.functions.push(fn_b);

    ir.insert_module(mod_a);
    ir.insert_module(mod_b);

    let effects = build_effect_index(&ir, 8);
    let findings = run_rules(&ir, &effects, &empty_graph(), &[], &no_pattern_cfg());
    let eff: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "EFF-ASYNC-BLOCK-001")
        .collect();
    assert_eq!(eff.len(), 2);

    let transitive = eff
        .iter()
        .find(|f| f.symbol.as_deref() == Some("handler::handle_req"))
        .expect("transitive async blocking finding");
    assert_eq!(transitive.pillar, Pillar::Correctness);
    assert_eq!(transitive.severity, Severity::High);
    assert!(transitive.tags.contains(&"transitive".to_string()));
    assert!(transitive.message.contains("storage::read_config"));
    assert!(transitive.message.contains("std::thread::sleep"));

    let direct = eff
        .iter()
        .find(|f| f.symbol.as_deref() == Some("handler::direct_block"))
        .expect("direct async blocking finding");
    assert!(direct.tags.contains(&"direct".to_string()));
    assert!(direct.message.contains("std::fs::read_to_string"));
}

#[test]
fn eff_async_block_synthetic_summary_without_callees_still_reports() {
    let mut functions = BTreeMap::new();
    functions.insert(
        "app.py::fetch".to_string(),
        FunctionEffect {
            file: "app.py".to_string(),
            name: "fetch".to_string(),
            qualified_name: "fetch".to_string(),
            sym_id: SymId(1),
            span: Span::synthetic("app.py", 7),
            flags: EffectFlags::IS_ASYNC.union(EffectFlags::CALLS_BLOCKING_IO),
            callees: Vec::new(),
            blocking_callees: vec!["requests.get".to_string()],
            lock_targets: Vec::new(),
        },
    );
    let effects = EffectSummary {
        functions,
        by_short_name: BTreeMap::new(),
        iterations: 1,
        converged: true,
    };
    let findings = run_rules(
        &WorkspaceIr::new("."),
        &effects,
        &empty_graph(),
        &[],
        &no_pattern_cfg(),
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "EFF-ASYNC-BLOCK-001");
    assert!(findings[0].message.contains("requests.get"));
    assert!(
        findings[0]
            .remediation
            .as_deref()
            .is_some_and(|r| r.contains("to_thread"))
    );
}

#[test]
fn arch_cycle_layer_and_clone_findings() {
    let graph = GraphSummary {
        node_count: 2,
        edge_count: 2,
        nodes: vec!["src/domain/a.rs".to_string(), "src/infra/b.rs".to_string()],
        edges: vec![
            ("src/domain/a.rs".to_string(), "src/infra/b.rs".to_string()),
            ("src/infra/b.rs".to_string(), "src/domain/a.rs".to_string()),
        ],
        cycles: vec![GraphCycle {
            scc_id: "C1".to_string(),
            nodes: vec!["src/infra/b.rs".to_string(), "src/domain/a.rs".to_string()],
            edges: vec![
                ("src/domain/a.rs".to_string(), "src/infra/b.rs".to_string()),
                ("src/infra/b.rs".to_string(), "src/domain/a.rs".to_string()),
            ],
            recommended_cut: Some(CutEdge {
                from: "src/domain/a.rs".to_string(),
                to: "src/infra/b.rs".to_string(),
                shared_cycles: 1,
                fan_out_from: 1,
                fan_in_to: 1,
                cut_impact: 0.75,
            }),
        }],
        layer_violations: vec![LayerViolation {
            from_file: "src/domain/a.rs".to_string(),
            to_file: "src/infra/b.rs".to_string(),
            from_layer: "domain".to_string(),
            to_layer: "infra".to_string(),
            rule: "domain -> infra".to_string(),
            span: Span::synthetic("src/domain/a.rs", 3),
        }],
    };
    let clones = vec![CloneCluster {
        cluster_id: "CL-1".to_string(),
        similarity: 0.9125,
        members: vec![
            CloneMember {
                file: "src/z.rs".to_string(),
                function: "dup_z".to_string(),
                span: Span::synthetic("src/z.rs", 20),
                token_count: 42,
            },
            CloneMember {
                file: "src/a.rs".to_string(),
                function: "dup_a".to_string(),
                span: Span::synthetic("src/a.rs", 10),
                token_count: 42,
            },
        ],
    }];

    let findings = run_rules(
        &WorkspaceIr::new("."),
        &empty_effects(),
        &graph,
        &clones,
        &no_pattern_cfg(),
    );

    let cycle = findings
        .iter()
        .find(|f| f.rule_id == "ARCH-CYCLE-001")
        .expect("ARCH-CYCLE-001");
    assert_eq!(cycle.pillar, Pillar::Architecture);
    assert_eq!(cycle.severity, Severity::High);
    assert!(cycle.message.contains("C1"));
    assert!(cycle.message.contains("cut_impact=0.750"));
    assert!(cycle.message.contains("src/domain/a.rs"));
    assert!(cycle.message.contains("src/infra/b.rs"));

    let layer = findings
        .iter()
        .find(|f| f.rule_id == "LAYER-001")
        .expect("LAYER-001");
    assert_eq!(layer.pillar, Pillar::Architecture);
    assert_eq!(layer.severity, Severity::High);
    assert!(layer.message.contains("domain -> infra"));
    assert_eq!(layer.span.start_line, 3);

    let clone = findings
        .iter()
        .find(|f| f.rule_id == "CLONE-001")
        .expect("CLONE-001");
    assert_eq!(clone.pillar, Pillar::Complexity);
    assert_eq!(clone.severity, Severity::Medium);
    assert!(clone.message.contains("CL-1"));
    assert!(clone.message.contains("0.9125"));
    assert!(clone.message.contains("2 members"));
    // Anchor must deterministically select lexicographically first member `src/a.rs`.
    assert_eq!(clone.span.file, "src/a.rs");
}

#[test]
fn bug_rules_cover_mut_default_global_except_and_unsafe() {
    let mut ir = WorkspaceIr::new(".");

    let mut py = make_module(1, "pkg/bugs.py", Language::Python);
    let mut py_fn = make_func(
        "append_item",
        "bugs.append_item",
        1,
        "pkg/bugs.py",
        Language::Python,
        (1, 10),
        (0, 3),
    );
    py_fn.params = vec![
        UirParam {
            name: "items".to_string(),
            type_hint: None,
            default_value: Some("[]".to_string()),
            is_mut: false,
            is_self: false,
            is_variadic: false,
            span: Span::synthetic("pkg/bugs.py", 1),
        },
        UirParam {
            name: "cache".to_string(),
            type_hint: None,
            default_value: Some("dict()".to_string()),
            is_mut: false,
            is_self: false,
            is_variadic: false,
            span: Span::synthetic("pkg/bugs.py", 1),
        },
        UirParam {
            name: "safe_opt".to_string(),
            type_hint: None,
            default_value: Some("None".to_string()),
            is_mut: false,
            is_self: false,
            is_variadic: false,
            span: Span::synthetic("pkg/bugs.py", 1),
        },
    ];
    py.functions.push(py_fn);
    py.ops.push(UirOp::GlobalMut {
        target: "COUNTER".to_string(),
        kind: "global".to_string(),
        span: Span::synthetic("pkg/bugs.py", 2),
    });
    py.ops.push(UirOp::ExceptHandler {
        exception_types: Vec::new(),
        binding: None,
        is_bare: true,
        is_swallowed: true,
        span: Span::synthetic("pkg/bugs.py", 5),
    });
    py.ops.push(UirOp::ExceptHandler {
        exception_types: vec!["ValueError".to_string()],
        binding: Some("e".to_string()),
        is_bare: false,
        is_swallowed: false,
        span: Span::synthetic("pkg/bugs.py", 8),
    });

    let mut rs = make_module(2, "src/low.rs", Language::Rust);
    // Tokens containing `#![forbid(unsafe_code)]` must NOT emit BUG-UNSAFE-001.
    rs.tokens = make_tokens(
        &["#", "!", "[", "forbid", "(", "unsafe_code", ")", "]"],
        "src/low.rs",
        1,
    );
    rs.ops.push(UirOp::GlobalMut {
        target: "SHARED".to_string(),
        kind: "static_mut".to_string(),
        span: Span::synthetic("src/low.rs", 3),
    });
    rs.ops.push(UirOp::UnsafeOp {
        kind: "unsafe_block".to_string(),
        detail: String::new(),
        span: Span::synthetic("src/low.rs", 6),
    });
    rs.ops.push(UirOp::UnsafeOp {
        kind: "transmute".to_string(),
        detail: "std::mem::transmute".to_string(),
        span: Span::synthetic("src/low.rs", 7),
    });
    rs.ops.push(UirOp::UnsafeOp {
        kind: "raw_deref".to_string(),
        detail: "ptr".to_string(),
        span: Span::synthetic("src/low.rs", 8),
    });

    let mut rs_clean = make_module(3, "src/safe.rs", Language::Rust);
    rs_clean.tokens = make_tokens(
        &["#", "!", "[", "forbid", "(", "unsafe_code", ")", "]"],
        "src/safe.rs",
        1,
    );

    ir.insert_module(py);
    ir.insert_module(rs);
    ir.insert_module(rs_clean);

    let findings = run_rules(
        &ir,
        &empty_effects(),
        &empty_graph(),
        &[],
        &no_pattern_cfg(),
    );

    let mut_defaults: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "BUG-MUT-DEFAULT-001")
        .collect();
    assert_eq!(mut_defaults.len(), 2);
    assert!(mut_defaults.iter().all(|f| f.severity == Severity::Medium));

    let globals: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "BUG-GLOBAL-MUT-001")
        .collect();
    assert_eq!(globals.len(), 2);
    assert!(globals.iter().all(|f| f.severity == Severity::High));

    let excepts: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "BUG-EXCEPT-SWALLOW-001")
        .collect();
    assert_eq!(excepts.len(), 1);
    assert_eq!(excepts[0].span.start_line, 5);

    let unsafes: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "BUG-UNSAFE-001")
        .collect();
    assert_eq!(unsafes.len(), 3);
    assert!(unsafes.iter().all(|f| f.span.file == "src/low.rs"));

    let block = unsafes
        .iter()
        .find(|f| f.span.start_line == 6)
        .expect("unsafe_block");
    assert_eq!(block.severity, Severity::Medium);
    let transmute = unsafes
        .iter()
        .find(|f| f.span.start_line == 7)
        .expect("transmute");
    assert_eq!(transmute.severity, Severity::High);
    let deref = unsafes
        .iter()
        .find(|f| f.span.start_line == 8)
        .expect("raw_deref");
    assert_eq!(deref.severity, Severity::High);
}

#[test]
fn sec_timing_true_positive_and_true_negatives() {
    let mut ir = WorkspaceIr::new(".");
    let mut py = make_module(1, "pkg/auth.py", Language::Python);
    py.ops = vec![
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "hmac".to_string(),
            rhs: "expected_sig".to_string(),
            span: Span::synthetic("pkg/auth.py", 10),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "name".to_string(),
            rhs: "\"alice\"".to_string(),
            span: Span::synthetic("pkg/auth.py", 11),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "token".to_string(),
            rhs: "\"\"".to_string(),
            span: Span::synthetic("pkg/auth.py", 12),
        },
        UirOp::Compare {
            op: "!=".to_string(),
            lhs: "password".to_string(),
            rhs: "None".to_string(),
            span: Span::synthetic("pkg/auth.py", 13),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "kind".to_string(),
            rhs: "\"token\"".to_string(),
            span: Span::synthetic("pkg/auth.py", 14),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "token_type".to_string(),
            rhs: "\"Bearer\"".to_string(),
            span: Span::synthetic("pkg/auth.py", 15),
        },
        UirOp::Compare {
            op: "!=".to_string(),
            lhs: "self.api_key".to_string(),
            rhs: "provided".to_string(),
            span: Span::synthetic("pkg/auth.py", 16),
        },
    ];
    ir.insert_module(py);

    let findings = run_rules(
        &ir,
        &empty_effects(),
        &empty_graph(),
        &[],
        &no_pattern_cfg(),
    );
    let timing: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "SEC-TIMING-001")
        .collect();
    assert_eq!(timing.len(), 2);
    assert_eq!(timing[0].span.start_line, 10);
    assert_eq!(timing[0].pillar, Pillar::Security);
    assert_eq!(timing[0].severity, Severity::Medium);
    assert_eq!(timing[1].span.start_line, 16);
}

#[test]
fn state_rule_flags_unreleased_python_lock_async_lock_and_deadlock_cycle() {
    let mut ir = WorkspaceIr::new(".");

    let mut py = make_module(1, "pkg/locks.py", Language::Python);
    let fn_leak = make_func(
        "leak_lock",
        "locks.leak_lock",
        1,
        "pkg/locks.py",
        Language::Python,
        (1, 5),
        (0, 1),
    );
    let fn_ok = make_func(
        "scoped_lock",
        "locks.scoped_lock",
        2,
        "pkg/locks.py",
        Language::Python,
        (7, 12),
        (1, 3),
    );
    py.functions = vec![fn_leak, fn_ok];
    py.ops = vec![
        UirOp::LockAcquire {
            target: "mu".to_string(),
            lock_kind: "acquire".to_string(),
            guard_var: None,
            span: Span::synthetic("pkg/locks.py", 2),
        },
        UirOp::LockAcquire {
            target: "ok_mu".to_string(),
            lock_kind: "lock".to_string(),
            guard_var: Some("g".to_string()),
            span: Span::synthetic("pkg/locks.py", 8),
        },
        UirOp::LockRelease {
            target: "ok_mu".to_string(),
            span: Span::synthetic("pkg/locks.py", 10),
        },
    ];

    let mut rs = make_module(2, "src/conc.rs", Language::Rust);
    let mut f1 = make_func(
        "ab",
        "conc::ab",
        1,
        "src/conc.rs",
        Language::Rust,
        (1, 6),
        (0, 3),
    );
    f1.is_async = true;
    let f2 = make_func(
        "ba",
        "conc::ba",
        2,
        "src/conc.rs",
        Language::Rust,
        (8, 12),
        (3, 5),
    );
    rs.functions = vec![f1, f2];
    rs.ops = vec![
        UirOp::LockAcquire {
            target: "lock_a".to_string(),
            lock_kind: "lock".to_string(),
            guard_var: Some("ga".to_string()),
            span: Span::synthetic("src/conc.rs", 2),
        },
        UirOp::LockAcquire {
            target: "lock_b".to_string(),
            lock_kind: "lock".to_string(),
            guard_var: Some("gb".to_string()),
            span: Span::synthetic("src/conc.rs", 3),
        },
        UirOp::Await {
            expr: "flush()".to_string(),
            result_var: None,
            span: Span::synthetic("src/conc.rs", 4),
        },
        UirOp::LockAcquire {
            target: "lock_b".to_string(),
            lock_kind: "lock".to_string(),
            guard_var: Some("gb".to_string()),
            span: Span::synthetic("src/conc.rs", 9),
        },
        UirOp::LockAcquire {
            target: "lock_a".to_string(),
            lock_kind: "lock".to_string(),
            guard_var: Some("ga".to_string()),
            span: Span::synthetic("src/conc.rs", 10),
        },
    ];

    ir.insert_module(py);
    ir.insert_module(rs);

    let findings = run_rules(
        &ir,
        &empty_effects(),
        &empty_graph(),
        &[],
        &no_pattern_cfg(),
    );
    let state: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "STATE-001")
        .collect();
    assert!(
        state
            .iter()
            .any(|f| f.span.file == "pkg/locks.py" && f.span.start_line == 2)
    );
    assert!(
        !state
            .iter()
            .any(|f| f.span.file == "pkg/locks.py" && f.span.start_line == 8)
    );
    assert!(
        state
            .iter()
            .any(|f| f.span.file == "src/conc.rs" && f.message.contains("lock_a <-> lock_b"))
    );
    assert!(
        state
            .iter()
            .any(|f| f.span.file == "src/conc.rs" && f.tags.contains(&"concurrency".to_string()))
    );
}

#[test]
fn slop_unwrap_suppress_and_complexity() {
    let mut ir = WorkspaceIr::new(".");

    let mut rs = make_module(1, "src/service.rs", Language::Rust);
    let prod_fn = make_func(
        "process",
        "service::process",
        1,
        "src/service.rs",
        Language::Rust,
        (1, 10),
        (0, 1),
    );
    let mut test_fn = make_func(
        "test_process",
        "service::test_process",
        2,
        "src/service.rs",
        Language::Rust,
        (12, 20),
        (1, 2),
    );
    test_fn.is_test = true;
    let mut complex_fn = make_func(
        "monolith",
        "service::monolith",
        3,
        "src/service.rs",
        Language::Rust,
        (22, 90),
        (2, 2),
    );
    complex_fn.cognitive_complexity = 26;
    let mut border_fn = make_func(
        "at_limit",
        "service::at_limit",
        4,
        "src/service.rs",
        Language::Rust,
        (92, 120),
        (2, 2),
    );
    border_fn.cognitive_complexity = 25;

    rs.functions = vec![prod_fn, test_fn, complex_fn, border_fn];
    rs.ops = vec![
        UirOp::UnwrapOrDeref {
            kind: "unwrap".to_string(),
            target: "val".to_string(),
            span: Span::synthetic("src/service.rs", 4),
        },
        UirOp::UnwrapOrDeref {
            kind: "unwrap".to_string(),
            target: "res".to_string(),
            span: Span::synthetic("src/service.rs", 15),
        },
    ];
    rs.suppressions = vec![
        SuppressionNote {
            kind: "allow".to_string(),
            rules: vec!["dead_code".to_string()],
            reason: None,
            span: Span::synthetic("src/service.rs", 1),
        },
        SuppressionNote {
            kind: "allow".to_string(),
            rules: vec!["dead_code".to_string()],
            reason: Some("public API kept for callers".to_string()),
            span: Span::synthetic("src/service.rs", 2),
        },
        SuppressionNote {
            kind: "allow".to_string(),
            rules: vec!["dead_code".to_string()],
            reason: None,
            span: Span::synthetic("src/service.rs", 3),
        },
    ];
    // Line 3 has inline Rust `reason = "..."`, so it must NOT trigger SLOP-SUPPRESS-001.
    rs.tokens = make_tokens(
        &[
            "#",
            "[",
            "allow",
            "(",
            "dead_code",
            ",",
            "reason",
            "=",
            "\"kept\"",
            ")",
            "]",
        ],
        "src/service.rs",
        3,
    );

    let mut test_file = make_module(2, "tests/integration.rs", Language::Rust);
    test_file.ops.push(UirOp::UnwrapOrDeref {
        kind: "unwrap".to_string(),
        target: "fixture".to_string(),
        span: Span::synthetic("tests/integration.rs", 4),
    });

    let mut py = make_module(3, "pkg/sup.py", Language::Python);
    py.suppressions = vec![
        SuppressionNote {
            kind: "noqa".to_string(),
            rules: vec!["E501".to_string()],
            reason: None,
            span: Span::synthetic("pkg/sup.py", 1),
        },
        SuppressionNote {
            kind: "type: ignore".to_string(),
            rules: Vec::new(),
            reason: None,
            span: Span::synthetic("pkg/sup.py", 2),
        },
        SuppressionNote {
            kind: "nosec".to_string(),
            rules: vec!["B101".to_string()],
            reason: Some("assert only checks invariant".to_string()),
            span: Span::synthetic("pkg/sup.py", 3),
        },
    ];

    ir.insert_module(rs);
    ir.insert_module(test_file);
    ir.insert_module(py);

    // Include full default patterns to also verify PAT-RS-UNWRAP doesn't double-report line 4.
    let mut cfg = ReviewConfig::default();
    cfg.patterns.retain(|p| p.id == "PAT-RS-UNWRAP");

    // Add `val.unwrap()` tokens on line 4 to test dedup against SLOP-UNWRAP-001.
    if let Some(m) = ir.modules.get_mut("src/service.rs") {
        m.tokens.extend(make_tokens(
            &["val", ".", "unwrap", "(", ")"],
            "src/service.rs",
            4,
        ));
    }

    let findings = run_rules(&ir, &empty_effects(), &empty_graph(), &[], &cfg);

    let unwraps: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "SLOP-UNWRAP-001")
        .collect();
    assert_eq!(unwraps.len(), 1);
    assert_eq!(unwraps[0].span.file, "src/service.rs");
    assert_eq!(unwraps[0].span.start_line, 4);
    assert_eq!(unwraps[0].pillar, Pillar::Hygiene);
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "PAT-RS-UNWRAP" && f.span.start_line == 4)
    );

    let supps: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "SLOP-SUPPRESS-001")
        .collect();
    assert_eq!(supps.len(), 3);
    assert!(supps.iter().all(|f| f.severity == Severity::Low));
    assert!(
        supps
            .iter()
            .any(|f| f.span.file == "src/service.rs" && f.span.start_line == 1)
    );
    assert!(
        supps
            .iter()
            .any(|f| f.span.file == "pkg/sup.py" && f.span.start_line == 1)
    );
    assert!(
        supps
            .iter()
            .any(|f| f.span.file == "pkg/sup.py" && f.span.start_line == 2)
    );

    let complex: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "SLOP-COMPLEX-001")
        .collect();
    assert_eq!(complex.len(), 1);
    assert_eq!(complex[0].symbol.as_deref(), Some("service::monolith"));
    assert_eq!(complex[0].pillar, Pillar::Complexity);
}

#[test]
fn bridge_rule_detects_ffi_pyo3_and_ctypes_only_when_real() {
    let mut ir = WorkspaceIr::new(".");

    let mut rs = make_module(1, "src/ffi.rs", Language::Rust);
    rs.tokens = make_tokens(
        &["extern", "\"C\"", "fn", "c_add", "(", ")", ";"],
        "src/ffi.rs",
        2,
    );
    rs.tokens
        .extend(make_tokens(&["#", "[", "pyfunction", "]"], "src/ffi.rs", 5));
    // String literal & `extern crate` must NOT trigger BRIDGE-001.
    rs.tokens.extend(make_tokens(
        &["extern", "crate", "alloc", ";"],
        "src/ffi.rs",
        8,
    ));
    rs.tokens.extend(make_tokens(
        &["let", "s", "=", "\"extern \\\"C\\\" pyo3\"", ";"],
        "src/ffi.rs",
        9,
    ));

    let mut py = make_module(2, "pkg/bridge.py", Language::Python);
    py.imports.push(UirImport {
        raw: "from ctypes import CDLL".to_string(),
        module: "ctypes".to_string(),
        items: vec!["CDLL".to_string()],
        alias: None,
        is_wildcard: false,
        is_relative: false,
        span: Span::synthetic("pkg/bridge.py", 1),
    });
    py.tokens = make_tokens(
        &["lib", "=", "ctypes", ".", "CDLL", "(", "\"foo.so\"", ")"],
        "pkg/bridge.py",
        3,
    );
    py.tokens.extend(make_tokens(
        &["note", "=", "\"ctypes.CDLL\""],
        "pkg/bridge.py",
        4,
    ));

    let mut clean = make_module(3, "src/pure.rs", Language::Rust);
    clean.tokens = make_tokens(&["fn", "add", "(", ")", "{", "}"], "src/pure.rs", 1);

    ir.insert_module(rs);
    ir.insert_module(py);
    ir.insert_module(clean);

    let findings = run_rules(
        &ir,
        &empty_effects(),
        &empty_graph(),
        &[],
        &no_pattern_cfg(),
    );
    let bridges: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "BRIDGE-001")
        .collect();
    assert_eq!(bridges.len(), 4);
    assert!(bridges.iter().all(|f| f.pillar == Pillar::Architecture));
    assert!(bridges.iter().all(|f| f.severity == Severity::Low));
    assert!(
        bridges
            .iter()
            .any(|f| f.span.file == "src/ffi.rs" && f.span.start_line == 2)
    );
    assert!(
        bridges
            .iter()
            .any(|f| f.span.file == "src/ffi.rs" && f.span.start_line == 5)
    );
    assert!(
        bridges
            .iter()
            .any(|f| f.span.file == "pkg/bridge.py" && f.span.start_line == 1)
    );
    assert!(
        bridges
            .iter()
            .any(|f| f.span.file == "pkg/bridge.py" && f.span.start_line == 3)
    );
}

#[test]
fn match_pattern_tokens_supports_metavars_ellipsis_and_ignores_strings() {
    // 1. eval($VAR)
    let eval_toks = make_tokens(&["eval", "(", "user_input", ")"], "a.py", 1);
    let m = match_pattern_tokens("eval($VAR)", &eval_toks, Language::Python);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].len(), 4);

    // String literal `"eval(user_input)"` must NOT match.
    let str_toks = make_tokens(&["msg", "=", "\"eval(user_input)\""], "a.py", 2);
    assert!(match_pattern_tokens("eval($VAR)", &str_toks, Language::Python).is_empty());

    // 2. subprocess.run($CMD, ...) with balanced list literal argument.
    let sub_toks = make_tokens(
        &[
            "subprocess",
            ".",
            "run",
            "(",
            "[",
            "\"ls\"",
            ",",
            "\"-la\"",
            "]",
            ",",
            "shell",
            "=",
            "True",
            ")",
        ],
        "a.py",
        3,
    );
    let m = match_pattern_tokens("subprocess.run($CMD, ...)", &sub_toks, Language::Python);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].len(), sub_toks.len());

    // Ellipsis must allow exactly 0..=32 tokens (32 matches, 33 does not).
    let mut toks_32 = vec!["subprocess", ".", "run", "(", "cmd", ","];
    toks_32.extend(std::iter::repeat_n("x", 32));
    toks_32.push(")");
    let nt_32 = make_tokens(&toks_32, "a.py", 4);
    assert_eq!(
        match_pattern_tokens("subprocess.run($CMD, ...)", &nt_32, Language::Python).len(),
        1
    );

    let mut toks_33 = vec!["subprocess", ".", "run", "(", "cmd", ","];
    toks_33.extend(std::iter::repeat_n("x", 33));
    toks_33.push(")");
    let nt_33 = make_tokens(&toks_33, "a.py", 5);
    assert!(match_pattern_tokens("subprocess.run($CMD, ...)", &nt_33, Language::Python).is_empty());

    // 3. pickle.loads($VAR)
    let pickle_toks = make_tokens(&["pickle", ".", "loads", "(", "raw_bytes", ")"], "a.py", 6);
    assert_eq!(
        match_pattern_tokens("pickle.loads($VAR)", &pickle_toks, Language::Python).len(),
        1
    );

    // 4. todo!($MSG) matches real macro call, NOT string literal `"todo!()"`.
    let todo_toks = make_tokens(&["todo", "!", "(", "\"finish later\"", ")"], "a.rs", 1);
    assert_eq!(
        match_pattern_tokens("todo!($MSG)", &todo_toks, Language::Rust).len(),
        1
    );
    let todo_str = make_tokens(&["let", "s", "=", "\"todo!()\"", ";"], "a.rs", 2);
    assert!(match_pattern_tokens("todo!($MSG)", &todo_str, Language::Rust).is_empty());

    // 5. Repeated metavariable `$VAR` enforces exact token-sequence equality.
    let same_toks = make_tokens(&["a", "+", "1", "==", "a", "+", "1"], "a.py", 7);
    assert_eq!(
        match_pattern_tokens("$VAR == $VAR", &same_toks, Language::Python).len(),
        1
    );
    let diff_toks = make_tokens(&["a", "+", "1", "==", "a", "+", "2"], "a.py", 8);
    assert!(match_pattern_tokens("$VAR == $VAR", &diff_toks, Language::Python).is_empty());
}

#[test]
fn run_pattern_rules_deduplicates_per_line_and_skips_tests_and_decls() {
    let mut ir = WorkspaceIr::new(".");
    let mut rs = make_module(1, "src/lib.rs", Language::Rust);
    // Two unwrap() calls on line 3 -> single finding; fn unwrap() on line 5 -> skipped;
    // #[cfg(test)] mod tests { fn t() { x.unwrap(); } } -> skipped; string "todo!()" -> skipped.
    rs.tokens = make_tokens(
        &["a", ".", "unwrap", "(", ")", ".", "unwrap", "(", ")"],
        "src/lib.rs",
        3,
    );
    rs.tokens.extend(make_tokens(
        &["fn", "unwrap", "(", ")", "{", "}"],
        "src/lib.rs",
        5,
    ));
    rs.tokens.extend(make_tokens(
        &[
            "#", "[", "cfg", "(", "test", ")", "]", "mod", "tests", "{", "fn", "t", "(", ")", "{",
            "x", ".", "unwrap", "(", ")", ";", "}", "}",
        ],
        "src/lib.rs",
        7,
    ));
    rs.tokens.extend(make_tokens(
        &["let", "s", "=", "\"todo!()\"", ";"],
        "src/lib.rs",
        9,
    ));
    rs.tokens.extend(make_tokens(
        &["todo", "!", "(", "\"fix\"", ")", ";"],
        "src/lib.rs",
        10,
    ));

    let mut rs_test_file = make_module(2, "tests/smoke.rs", Language::Rust);
    rs_test_file.tokens = make_tokens(&["x", ".", "unwrap", "(", ")"], "tests/smoke.rs", 2);

    ir.insert_module(rs);
    ir.insert_module(rs_test_file);

    let patterns = vec![
        PatternRule {
            id: "PAT-RS-UNWRAP".to_string(),
            pillar: Pillar::Hygiene,
            severity: Severity::Medium,
            language: Language::Rust,
            pattern: "unwrap()".to_string(),
            message: "No bare unwrap.".to_string(),
        },
        PatternRule {
            id: "PAT-RS-TODO".to_string(),
            pillar: Pillar::Hygiene,
            severity: Severity::Medium,
            language: Language::Rust,
            pattern: "todo!($MSG)".to_string(),
            message: "No todo macro.".to_string(),
        },
    ];

    let findings = run_pattern_rules(&ir, &patterns);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].rule_id, "PAT-RS-UNWRAP");
    assert_eq!(findings[0].span.start_line, 3);
    assert!(findings[0].fingerprint.starts_with("sha256:"));
    assert_eq!(findings[0].fingerprint.len(), "sha256:".len() + 16);
    assert_eq!(findings[1].rule_id, "PAT-RS-TODO");
    assert_eq!(findings[1].span.start_line, 10);
}

#[test]
fn determinism_sorting_and_trailing_metavar_edge_cases() {
    let mut ir = WorkspaceIr::new(".");
    let mut py = make_module(1, "pkg/eval_mod.py", Language::Python);
    py.tokens = make_tokens(&["eval", "(", "expr", ")"], "pkg/eval_mod.py", 4);
    py.tokens.extend(make_tokens(
        &["pickle", ".", "loads", "(", "blob", ")"],
        "pkg/eval_mod.py",
        2,
    ));
    let mut rs = make_module(2, "src/a_mod.rs", Language::Rust);
    rs.tokens = make_tokens(
        &["std", "::", "mem", "::", "transmute", "(", "v", ")"],
        "src/a_mod.rs",
        6,
    );
    ir.insert_module(py);
    ir.insert_module(rs);

    let cfg = ReviewConfig::default();
    let run_a = run_rules(&ir, &empty_effects(), &empty_graph(), &[], &cfg);
    let run_b = run_rules(&ir, &empty_effects(), &empty_graph(), &[], &cfg);
    assert_eq!(run_a, run_b);
    assert_eq!(run_a.len(), 3);

    // Strictly sorted by (file, start_line, rule_id, fingerprint).
    let keys: Vec<_> = run_a
        .iter()
        .map(|f| {
            (
                f.span.file.as_str(),
                f.span.start_line,
                f.rule_id.as_str(),
                f.fingerprint.as_str(),
            )
        })
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);

    // Empty pattern / empty tokens yield no matches.
    assert!(match_pattern_tokens("", &[], Language::Rust).is_empty());
    let ret_toks = make_tokens(&["return", "(", "a", "+", "1", ")"], "x.py", 1);
    let ret_matches = match_pattern_tokens("return $VAL", &ret_toks, Language::Python);
    assert_eq!(ret_matches.len(), 1);
    assert_eq!(ret_matches[0].len(), 6);
}

#[test]
fn split_module_and_summary_rules_match_run_rules_identically() {
    let mut ir = WorkspaceIr::new(".");

    // Rich Rust module exercising async blocking (transitive + direct), unsafe,
    // global mut, AB-BA locks + lock across await, bridge, unwrap dedup,
    // suppression, complexity, literal-anchor patterns, and meta-leading pattern.
    let mut handler = make_module(1, "src/handler.rs", Language::Rust);
    let mut fn_req = make_func(
        "handle_req",
        "handler::handle_req",
        1,
        "src/handler.rs",
        Language::Rust,
        (1, 20),
        (0, 8),
    );
    fn_req.is_async = true;
    fn_req.cognitive_complexity = 30;
    let fn_ba = make_func(
        "lock_ba",
        "handler::lock_ba",
        2,
        "src/handler.rs",
        Language::Rust,
        (22, 30),
        (8, 10),
    );
    handler.functions = vec![fn_req, fn_ba];
    handler.ops = vec![
        UirOp::Call {
            callee: "storage::read_config".to_string(),
            receiver: None,
            args: Vec::new(),
            kwargs: Vec::new(),
            result_var: None,
            is_method: false,
            span: Span::synthetic("src/handler.rs", 2),
        },
        UirOp::Call {
            callee: "read_to_string".to_string(),
            receiver: Some("std::fs".to_string()),
            args: vec!["\"cfg.toml\"".to_string()],
            kwargs: Vec::new(),
            result_var: None,
            is_method: false,
            span: Span::synthetic("src/handler.rs", 3),
        },
        UirOp::UnwrapOrDeref {
            kind: "unwrap".to_string(),
            target: "val".to_string(),
            span: Span::synthetic("src/handler.rs", 4),
        },
        UirOp::GlobalMut {
            target: "STATE".to_string(),
            kind: "static_mut".to_string(),
            span: Span::synthetic("src/handler.rs", 5),
        },
        UirOp::UnsafeOp {
            kind: "transmute".to_string(),
            detail: "std::mem::transmute".to_string(),
            span: Span::synthetic("src/handler.rs", 8),
        },
        UirOp::LockAcquire {
            target: "lock_a".to_string(),
            lock_kind: "lock".to_string(),
            guard_var: Some("ga".to_string()),
            span: Span::synthetic("src/handler.rs", 9),
        },
        UirOp::LockAcquire {
            target: "lock_b".to_string(),
            lock_kind: "lock".to_string(),
            guard_var: Some("gb".to_string()),
            span: Span::synthetic("src/handler.rs", 10),
        },
        UirOp::Await {
            expr: "io()".to_string(),
            result_var: None,
            span: Span::synthetic("src/handler.rs", 11),
        },
        UirOp::LockAcquire {
            target: "lock_b".to_string(),
            lock_kind: "lock".to_string(),
            guard_var: Some("gb".to_string()),
            span: Span::synthetic("src/handler.rs", 23),
        },
        UirOp::LockAcquire {
            target: "lock_a".to_string(),
            lock_kind: "lock".to_string(),
            guard_var: Some("ga".to_string()),
            span: Span::synthetic("src/handler.rs", 24),
        },
    ];
    handler.suppressions.push(SuppressionNote {
        kind: "allow".to_string(),
        rules: vec!["dead_code".to_string()],
        reason: None,
        span: Span::synthetic("src/handler.rs", 1),
    });
    handler.tokens = make_tokens(
        &["extern", "\"C\"", "fn", "hook", "(", ")", ";"],
        "src/handler.rs",
        12,
    );
    // Line 4 overlaps SLOP-UNWRAP-001 (must be deduped); line 6 is token-only PAT-RS-UNWRAP.
    handler.tokens.extend(make_tokens(
        &["val", ".", "unwrap", "(", ")"],
        "src/handler.rs",
        4,
    ));
    handler.tokens.extend(make_tokens(
        &["other", ".", "unwrap", "(", ")"],
        "src/handler.rs",
        6,
    ));
    handler.tokens.extend(make_tokens(
        &["todo", "!", "(", "\"later\"", ")", ";"],
        "src/handler.rs",
        7,
    ));
    handler.tokens.extend(make_tokens(
        &["a", "+", "1", "==", "a", "+", "1"],
        "src/handler.rs",
        13,
    ));

    let mut storage = make_module(2, "src/storage.rs", Language::Rust);
    storage.ops.push(UirOp::Call {
        callee: "sleep".to_string(),
        receiver: Some("std::thread".to_string()),
        args: vec!["dur".to_string()],
        kwargs: Vec::new(),
        result_var: None,
        is_method: false,
        span: Span::synthetic("src/storage.rs", 3),
    });
    storage.functions.push(make_func(
        "read_config",
        "storage::read_config",
        3,
        "src/storage.rs",
        Language::Rust,
        (1, 5),
        (0, 1),
    ));

    let mut py = make_module(3, "pkg/app.py", Language::Python);
    let mut py_fn = make_func(
        "run",
        "app.run",
        4,
        "pkg/app.py",
        Language::Python,
        (1, 15),
        (0, 4),
    );
    py_fn.params.push(UirParam {
        name: "items".to_string(),
        type_hint: None,
        default_value: Some("[]".to_string()),
        is_mut: false,
        is_self: false,
        is_variadic: false,
        span: Span::synthetic("pkg/app.py", 1),
    });
    py.functions.push(py_fn);
    py.imports.push(UirImport {
        raw: "from ctypes import CDLL".to_string(),
        module: "ctypes".to_string(),
        items: vec!["CDLL".to_string()],
        alias: None,
        is_wildcard: false,
        is_relative: false,
        span: Span::synthetic("pkg/app.py", 2),
    });
    py.ops = vec![
        UirOp::GlobalMut {
            target: "CACHE".to_string(),
            kind: "global".to_string(),
            span: Span::synthetic("pkg/app.py", 3),
        },
        UirOp::ExceptHandler {
            exception_types: Vec::new(),
            binding: None,
            is_bare: true,
            is_swallowed: true,
            span: Span::synthetic("pkg/app.py", 4),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "provided_sig".to_string(),
            rhs: "expected_sig".to_string(),
            span: Span::synthetic("pkg/app.py", 5),
        },
        UirOp::LockAcquire {
            target: "mu".to_string(),
            lock_kind: "acquire".to_string(),
            guard_var: None,
            span: Span::synthetic("pkg/app.py", 6),
        },
    ];
    py.suppressions.push(SuppressionNote {
        kind: "noqa".to_string(),
        rules: vec!["E501".to_string()],
        reason: None,
        span: Span::synthetic("pkg/app.py", 7),
    });
    py.tokens = make_tokens(&["eval", "(", "expr", ")"], "pkg/app.py", 8);
    py.tokens.extend(make_tokens(
        &["pickle", ".", "loads", "(", "raw", ")"],
        "pkg/app.py",
        9,
    ));

    ir.insert_module(handler);
    ir.insert_module(storage);
    ir.insert_module(py);

    let effects = build_effect_index(&ir, 8);
    let graph = GraphSummary {
        node_count: 2,
        edge_count: 2,
        nodes: vec!["src/handler.rs".to_string(), "src/storage.rs".to_string()],
        edges: vec![
            ("src/handler.rs".to_string(), "src/storage.rs".to_string()),
            ("src/storage.rs".to_string(), "src/handler.rs".to_string()),
        ],
        cycles: vec![GraphCycle {
            scc_id: "C-1".to_string(),
            nodes: vec!["src/storage.rs".to_string(), "src/handler.rs".to_string()],
            edges: vec![("src/handler.rs".to_string(), "src/storage.rs".to_string())],
            recommended_cut: None,
        }],
        layer_violations: vec![LayerViolation {
            from_file: "src/storage.rs".to_string(),
            to_file: "src/handler.rs".to_string(),
            from_layer: "domain".to_string(),
            to_layer: "api".to_string(),
            rule: "domain -> api".to_string(),
            span: Span::synthetic("src/storage.rs", 1),
        }],
    };
    let clones = vec![CloneCluster {
        cluster_id: "CL-1".to_string(),
        similarity: 0.9,
        members: vec![
            CloneMember {
                file: "src/storage.rs".to_string(),
                function: "dup_b".to_string(),
                span: Span::synthetic("src/storage.rs", 1),
                token_count: 20,
            },
            CloneMember {
                file: "src/handler.rs".to_string(),
                function: "dup_a".to_string(),
                span: Span::synthetic("src/handler.rs", 1),
                token_count: 20,
            },
        ],
    }];

    let mut cfg = ReviewConfig::default();
    cfg.patterns.push(PatternRule {
        id: "PAT-RS-SELF-EQ".to_string(),
        pillar: Pillar::Correctness,
        severity: Severity::Low,
        language: Language::Rust,
        pattern: "$VAR == $VAR".to_string(),
        message: "Self-comparison detected.".to_string(),
    });
    cfg.patterns.push(PatternRule {
        id: "PAT-RS-ABSENT".to_string(),
        pillar: Pillar::Hygiene,
        severity: Severity::Low,
        language: Language::Rust,
        pattern: "never_present_sym($X)".to_string(),
        message: "Should never match.".to_string(),
    });

    let combined = run_rules(&ir, &effects, &graph, &clones, &cfg);

    let mut split = run_workspace_summary_rules(&effects, &graph, &clones);
    for module in ir.modules.values() {
        let mod_findings = run_module_rules(module, &cfg);
        let mod_keys: Vec<_> = mod_findings
            .iter()
            .map(|f| {
                (
                    f.span.file.as_str(),
                    f.span.start_line,
                    f.rule_id.as_str(),
                    f.fingerprint.as_str(),
                )
            })
            .collect();
        let mut sorted_mod_keys = mod_keys.clone();
        sorted_mod_keys.sort();
        assert_eq!(mod_keys, sorted_mod_keys);
        split.extend(mod_findings);
    }
    dedup_and_sort_findings(&mut split);

    assert_eq!(split, combined);

    // Ensure every major rule family was actually exercised in this parity test.
    for expected_rule in [
        "EFF-ASYNC-BLOCK-001",
        "ARCH-CYCLE-001",
        "LAYER-001",
        "CLONE-001",
        "BUG-MUT-DEFAULT-001",
        "BUG-GLOBAL-MUT-001",
        "BUG-EXCEPT-SWALLOW-001",
        "BUG-UNSAFE-001",
        "SEC-TIMING-001",
        "STATE-001",
        "BRIDGE-001",
        "SLOP-UNWRAP-001",
        "SLOP-SUPPRESS-001",
        "SLOP-COMPLEX-001",
        "PAT-RS-UNWRAP",
        "PAT-RS-TODO",
        "PAT-RS-SELF-EQ",
        "PAT-PY-EVAL",
        "PAT-PY-PICKLE",
    ] {
        assert!(
            combined.iter().any(|f| f.rule_id == expected_rule),
            "expected rule {expected_rule} in combined findings"
        );
    }
    assert!(
        !combined
            .iter()
            .any(|f| f.rule_id == "PAT-RS-UNWRAP" && f.span.start_line == 4),
        "PAT-RS-UNWRAP must remain deduped against SLOP-UNWRAP-001 on line 4"
    );
    assert!(
        combined
            .iter()
            .any(|f| f.rule_id == "PAT-RS-UNWRAP" && f.span.start_line == 6),
        "PAT-RS-UNWRAP must still fire on token-only line 6"
    );
    assert!(!combined.iter().any(|f| f.rule_id == "PAT-RS-ABSENT"));
}

#[test]
fn run_workspace_summary_rules_sorts_and_deduplicates() {
    let graph = GraphSummary {
        node_count: 2,
        edge_count: 2,
        nodes: vec!["src/b.rs".to_string(), "src/a.rs".to_string()],
        edges: Vec::new(),
        cycles: vec![GraphCycle {
            scc_id: "C-2".to_string(),
            nodes: vec!["src/b.rs".to_string(), "src/a.rs".to_string()],
            edges: Vec::new(),
            recommended_cut: None,
        }],
        layer_violations: vec![
            LayerViolation {
                from_file: "src/z.rs".to_string(),
                to_file: "src/a.rs".to_string(),
                from_layer: "domain".to_string(),
                to_layer: "infra".to_string(),
                rule: "domain -> infra".to_string(),
                span: Span::synthetic("src/z.rs", 9),
            },
            LayerViolation {
                from_file: "src/a.rs".to_string(),
                to_file: "src/z.rs".to_string(),
                from_layer: "core".to_string(),
                to_layer: "ui".to_string(),
                rule: "core -> ui".to_string(),
                span: Span::synthetic("src/a.rs", 2),
            },
        ],
    };
    let dup_cluster = CloneCluster {
        cluster_id: "CL-DUP".to_string(),
        similarity: 1.0,
        members: vec![CloneMember {
            file: "src/m.rs".to_string(),
            function: "f".to_string(),
            span: Span::synthetic("src/m.rs", 4),
            token_count: 10,
        }],
    };
    let findings = run_workspace_summary_rules(
        &empty_effects(),
        &graph,
        &[dup_cluster.clone(), dup_cluster],
    );
    assert_eq!(findings.len(), 4);
    let keys: Vec<_> = findings
        .iter()
        .map(|f| {
            (
                f.span.file.as_str(),
                f.span.start_line,
                f.rule_id.as_str(),
                f.fingerprint.as_str(),
            )
        })
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
    assert_eq!(
        findings.iter().filter(|f| f.rule_id == "CLONE-001").count(),
        1
    );
}

#[test]
fn sec_timing_excludes_enum_variants_minhash_slices_and_lexer_tokens() {
    let mut ir = WorkspaceIr::new(".");
    let mut rs = make_module(1, "src/lex.rs", Language::Rust);
    rs.ops = vec![
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "t.kind".to_string(),
            rhs: "TokenKind::CharLit".to_string(),
            span: Span::synthetic("src/lex.rs", 10),
        },
        UirOp::Compare {
            op: "!=".to_string(),
            lhs: "out.last()".to_string(),
            rhs: "Some(&GlobToken::Star)".to_string(),
            span: Span::synthetic("src/lex.rs", 11),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "sig_a[start..end]".to_string(),
            rhs: "sig_b[start..end]".to_string(),
            span: Span::synthetic("src/lex.rs", 12),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "tokens[i].token".to_string(),
            rhs: "\"mod\"".to_string(),
            span: Span::synthetic("src/lex.rs", 13),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "auth_token".to_string(),
            rhs: "req_token".to_string(),
            span: Span::synthetic("src/lex.rs", 14),
        },
    ];
    ir.insert_module(rs);

    let findings = run_rules(
        &ir,
        &empty_effects(),
        &empty_graph(),
        &[],
        &no_pattern_cfg(),
    );
    let timing: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "SEC-TIMING-001")
        .collect();
    assert_eq!(timing.len(), 1);
    assert_eq!(timing[0].span.start_line, 14);
}

#[test]
fn bug_unsafe_suppresses_redundant_unsafe_block_on_same_line_as_raw_deref() {
    let mut ir = WorkspaceIr::new(".");
    let mut rs = make_module(1, "src/raw.rs", Language::Rust);
    rs.ops = vec![
        UirOp::UnsafeOp {
            kind: "unsafe_block".to_string(),
            detail: String::new(),
            span: Span::synthetic("src/raw.rs", 15),
        },
        UirOp::UnsafeOp {
            kind: "raw_deref".to_string(),
            detail: "p".to_string(),
            span: Span::synthetic("src/raw.rs", 15),
        },
    ];
    ir.insert_module(rs);

    let findings = run_rules(
        &ir,
        &empty_effects(),
        &empty_graph(),
        &[],
        &no_pattern_cfg(),
    );
    let unsafes: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "BUG-UNSAFE-001")
        .collect();
    assert_eq!(unsafes.len(), 1);
    assert_eq!(unsafes[0].severity, Severity::High);
}
