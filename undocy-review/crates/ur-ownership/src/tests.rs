//! Unit and adversarial boundary tests for `ur-ownership`.

use ur_core::types::{FileId, Language, Pillar, Severity, Span, SymId};
use ur_core::uir::{ScopeKind, UirFunction, UirModule, UirOp, WorkspaceIr};

use crate::{
    CRATE_VERSION, analyze_module_ownership, analyze_workspace_ownership, collect_lock_edges,
};

fn span(file: &str, line: u32) -> Span {
    Span::synthetic(file, line)
}

fn scope_enter(kind: ScopeKind, depth: u32, file: &str, line: u32) -> UirOp {
    UirOp::ScopeEnter {
        kind,
        depth,
        label: None,
        span: span(file, line),
    }
}

fn scope_exit(kind: ScopeKind, depth: u32, file: &str, line: u32) -> UirOp {
    UirOp::ScopeExit {
        kind,
        depth,
        span: span(file, line),
    }
}

fn lock_acq(target: &str, kind: &str, guard: Option<&str>, file: &str, line: u32) -> UirOp {
    UirOp::LockAcquire {
        target: target.to_string(),
        lock_kind: kind.to_string(),
        guard_var: guard.map(str::to_string),
        span: span(file, line),
    }
}

fn lock_rel(target: &str, file: &str, line: u32) -> UirOp {
    UirOp::LockRelease {
        target: target.to_string(),
        span: span(file, line),
    }
}

fn res_acq(
    target: &str,
    kind: &str,
    var: Option<&str>,
    scoped: bool,
    file: &str,
    line: u32,
) -> UirOp {
    UirOp::ResourceAcquire {
        target: target.to_string(),
        kind: kind.to_string(),
        var: var.map(str::to_string),
        scoped,
        span: span(file, line),
    }
}

fn res_rel(target: &str, file: &str, line: u32) -> UirOp {
    UirOp::ResourceRelease {
        target: target.to_string(),
        span: span(file, line),
    }
}

fn call(callee: &str, file: &str, line: u32) -> UirOp {
    UirOp::Call {
        callee: callee.to_string(),
        receiver: None,
        args: Vec::new(),
        kwargs: Vec::new(),
        result_var: None,
        is_method: false,
        span: span(file, line),
    }
}

fn branch_cond(kind: &str, cond: &str, file: &str, line: u32) -> UirOp {
    UirOp::BranchCond {
        kind: kind.to_string(),
        cond: cond.to_string(),
        is_guard: false,
        span: span(file, line),
    }
}

fn ret(expr: Option<&str>, file: &str, line: u32) -> UirOp {
    UirOp::Return {
        expr: expr.map(str::to_string),
        span: span(file, line),
    }
}

fn raise(exc: Option<&str>, file: &str, line: u32) -> UirOp {
    UirOp::Raise {
        exception_type: exc.map(str::to_string),
        expr: None,
        span: span(file, line),
    }
}

fn await_op(expr: &str, file: &str, line: u32) -> UirOp {
    UirOp::Await {
        expr: expr.to_string(),
        result_var: None,
        span: span(file, line),
    }
}

fn make_module_with_funcs(
    file_id: u32,
    path: &str,
    language: Language,
    specs: Vec<(&str, bool, u32, u32, Vec<UirOp>)>,
) -> UirModule {
    let mut ops = Vec::new();
    let mut functions = Vec::new();

    for (idx, (name, is_async, start_line, end_line, fn_ops)) in specs.into_iter().enumerate() {
        let op_start = ops.len();
        ops.extend(fn_ops);
        let op_end = ops.len();
        functions.push(UirFunction {
            name: name.to_string(),
            qualified_name: name.to_string(),
            sym_id: SymId(file_id * 100 + idx as u32),
            file: path.to_string(),
            language,
            span: Span {
                file: path.to_string(),
                start_byte: 0,
                end_byte: 0,
                start_line,
                start_col: 1,
                end_line,
                end_col: 1,
            },
            params: Vec::new(),
            return_type: None,
            is_async,
            is_public: true,
            is_test: false,
            is_method: false,
            parent_type: None,
            decorators: Vec::new(),
            cognitive_complexity: 1,
            cyclomatic_complexity: 1,
            max_nesting_depth: 1,
            sloc: end_line.saturating_sub(start_line) as usize + 1,
            op_start,
            op_end,
            has_docstring: false,
            body_hash: String::new(),
        });
    }

    UirModule {
        file_id: FileId(file_id),
        path: path.to_string(),
        language,
        sha256: String::new(),
        sloc: 10,
        blank_lines: 0,
        comment_lines: 0,
        imports: Vec::new(),
        type_defs: Vec::new(),
        functions,
        ops,
        suppressions: Vec::new(),
        diagnostics: Vec::new(),
        tokens: Vec::new(),
        max_nesting_depth: 1,
    }
}

#[test]
fn crate_version_is_non_empty() {
    assert!(!CRATE_VERSION.is_empty());
}

#[test]
fn cross_function_abba_deadlock_emits_critical_conc_001() {
    let mut ir = WorkspaceIr::new(".");
    ir.insert_module(make_module_with_funcs(
        1,
        "src/a.rs",
        Language::Rust,
        vec![(
            "f1",
            false,
            1,
            6,
            vec![
                scope_enter(ScopeKind::Function, 0, "src/a.rs", 1),
                lock_acq("lock_a", "lock", Some("ga"), "src/a.rs", 2),
                lock_acq("lock_b", "lock", Some("gb"), "src/a.rs", 3),
                scope_exit(ScopeKind::Function, 0, "src/a.rs", 6),
            ],
        )],
    ));
    ir.insert_module(make_module_with_funcs(
        2,
        "src/b.rs",
        Language::Rust,
        vec![(
            "f2",
            false,
            10,
            15,
            vec![
                scope_enter(ScopeKind::Function, 0, "src/b.rs", 10),
                lock_acq("lock_b", "lock", Some("gb"), "src/b.rs", 11),
                lock_acq("lock_a", "lock", Some("ga"), "src/b.rs", 12),
                scope_exit(ScopeKind::Function, 0, "src/b.rs", 15),
            ],
        )],
    ));

    let (edges, edge_spans) = collect_lock_edges(&ir);
    assert_eq!(
        edges,
        vec![
            ("lock_a".to_string(), "lock_b".to_string()),
            ("lock_b".to_string(), "lock_a".to_string()),
        ]
    );
    assert_eq!(
        edge_spans
            .get(&("lock_a".to_string(), "lock_b".to_string()))
            .expect("edge a->b span")
            .start_line,
        3
    );
    assert_eq!(
        edge_spans
            .get(&("lock_b".to_string(), "lock_a".to_string()))
            .expect("edge b->a span")
            .start_line,
        12
    );

    let findings = analyze_workspace_ownership(&ir);
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.rule_id, "CONC-001");
    assert_eq!(f.pillar, Pillar::Correctness);
    assert_eq!(f.severity, Severity::Critical);
    assert!(f.fingerprint.starts_with("sha256:"));
    assert_eq!(f.fingerprint.len(), "sha256:".len() + 16);
    assert!(f.message.contains("lock_a -> lock_b -> lock_a"));
    assert!(f.remediation.is_some());

    // Determinism check: repeated invocation yields identical output.
    assert_eq!(findings, analyze_workspace_ownership(&ir));
}

#[test]
fn three_lock_cycle_detected_across_functions() {
    let module = make_module_with_funcs(
        1,
        "src/ring.rs",
        Language::Rust,
        vec![
            (
                "ab",
                false,
                1,
                5,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/ring.rs", 1),
                    lock_acq("m_a", "lock", Some("ga"), "src/ring.rs", 2),
                    lock_acq("m_b", "lock", Some("gb"), "src/ring.rs", 3),
                    scope_exit(ScopeKind::Function, 0, "src/ring.rs", 5),
                ],
            ),
            (
                "bc",
                false,
                7,
                11,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/ring.rs", 7),
                    lock_acq("m_b", "lock", Some("gb"), "src/ring.rs", 8),
                    lock_acq("m_c", "lock", Some("gc"), "src/ring.rs", 9),
                    scope_exit(ScopeKind::Function, 0, "src/ring.rs", 11),
                ],
            ),
            (
                "ca",
                false,
                13,
                17,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/ring.rs", 13),
                    lock_acq("m_c", "lock", Some("gc"), "src/ring.rs", 14),
                    lock_acq("m_a", "lock", Some("ga"), "src/ring.rs", 15),
                    scope_exit(ScopeKind::Function, 0, "src/ring.rs", 17),
                ],
            ),
        ],
    );

    let findings = analyze_module_ownership(&module);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "CONC-001");
    assert_eq!(findings[0].severity, Severity::Critical);
    assert!(findings[0].message.contains("m_a -> m_b -> m_c -> m_a"));
}

#[test]
fn consistent_lock_order_emits_zero_conc_001() {
    let mut ir = WorkspaceIr::new(".");
    ir.insert_module(make_module_with_funcs(
        1,
        "src/consistent.rs",
        Language::Rust,
        vec![
            (
                "f1",
                false,
                1,
                5,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/consistent.rs", 1),
                    lock_acq("lock_a", "lock", Some("ga"), "src/consistent.rs", 2),
                    lock_acq("lock_b", "lock", Some("gb"), "src/consistent.rs", 3),
                    scope_exit(ScopeKind::Function, 0, "src/consistent.rs", 5),
                ],
            ),
            (
                "f2",
                false,
                7,
                11,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/consistent.rs", 7),
                    lock_acq("lock_a", "lock", Some("ga"), "src/consistent.rs", 8),
                    lock_acq("lock_b", "lock", Some("gb"), "src/consistent.rs", 9),
                    scope_exit(ScopeKind::Function, 0, "src/consistent.rs", 11),
                ],
            ),
        ],
    ));

    let (edges, _) = collect_lock_edges(&ir);
    assert_eq!(edges, vec![("lock_a".to_string(), "lock_b".to_string())]);
    assert!(analyze_workspace_ownership(&ir).is_empty());
}

#[test]
fn sequential_non_nested_locks_emit_zero_conc_001() {
    let mut ir = WorkspaceIr::new(".");
    ir.insert_module(make_module_with_funcs(
        1,
        "src/seq.rs",
        Language::Rust,
        vec![
            (
                "f1",
                false,
                1,
                8,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/seq.rs", 1),
                    lock_acq("lock_a", "lock", Some("ga"), "src/seq.rs", 2),
                    lock_rel("ga", "src/seq.rs", 3),
                    lock_acq("lock_b", "lock", Some("gb"), "src/seq.rs", 4),
                    lock_rel("gb", "src/seq.rs", 5),
                    scope_exit(ScopeKind::Function, 0, "src/seq.rs", 8),
                ],
            ),
            (
                "f2_raii",
                false,
                10,
                18,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/seq.rs", 10),
                    scope_enter(ScopeKind::Block, 1, "src/seq.rs", 11),
                    lock_acq("lock_b", "lock", Some("gb"), "src/seq.rs", 12),
                    scope_exit(ScopeKind::Block, 1, "src/seq.rs", 13),
                    lock_acq("lock_a", "lock", Some("ga"), "src/seq.rs", 14),
                    scope_exit(ScopeKind::Function, 0, "src/seq.rs", 18),
                ],
            ),
        ],
    ));

    let (edges, _) = collect_lock_edges(&ir);
    assert!(edges.is_empty());
    assert!(analyze_workspace_ownership(&ir).is_empty());
}

#[test]
fn rust_async_fn_holding_guard_across_await_emits_high_conc_002() {
    let module = make_module_with_funcs(
        1,
        "src/async_bad.rs",
        Language::Rust,
        vec![(
            "update_state",
            true,
            1,
            7,
            vec![
                scope_enter(ScopeKind::Function, 0, "src/async_bad.rs", 1),
                lock_acq("self.state", "lock", Some("guard"), "src/async_bad.rs", 2),
                await_op("flush_io()", "src/async_bad.rs", 4),
                scope_exit(ScopeKind::Function, 0, "src/async_bad.rs", 7),
            ],
        )],
    );

    let findings = analyze_module_ownership(&module);
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.rule_id, "CONC-002");
    assert_eq!(f.pillar, Pillar::Correctness);
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.span.start_line, 4);
    assert!(f.message.contains("self.state"));
    assert!(f.message.contains("guard"));
    assert!(f.fingerprint.starts_with("sha256:"));
}

#[test]
fn rust_async_fn_dropping_guard_before_await_emits_zero_conc_002() {
    let module = make_module_with_funcs(
        1,
        "src/async_ok.rs",
        Language::Rust,
        vec![
            (
                "drop_explicit",
                true,
                1,
                7,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/async_ok.rs", 1),
                    lock_acq("self.state", "lock", Some("guard"), "src/async_ok.rs", 2),
                    lock_rel("guard", "src/async_ok.rs", 3),
                    await_op("flush_io()", "src/async_ok.rs", 5),
                    scope_exit(ScopeKind::Function, 0, "src/async_ok.rs", 7),
                ],
            ),
            (
                "drop_by_scope",
                true,
                9,
                16,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/async_ok.rs", 9),
                    scope_enter(ScopeKind::Block, 1, "src/async_ok.rs", 10),
                    lock_acq("self.state", "write", Some("w"), "src/async_ok.rs", 11),
                    scope_exit(ScopeKind::Block, 1, "src/async_ok.rs", 12),
                    await_op("flush_io()", "src/async_ok.rs", 14),
                    scope_exit(ScopeKind::Function, 0, "src/async_ok.rs", 16),
                ],
            ),
        ],
    );

    assert!(analyze_module_ownership(&module).is_empty());
}

#[test]
fn python_leaked_open_without_with_or_close_emits_high_res_001() {
    let module = make_module_with_funcs(
        1,
        "app/leak.py",
        Language::Python,
        vec![(
            "read_all",
            false,
            1,
            4,
            vec![
                scope_enter(ScopeKind::Function, 0, "app/leak.py", 1),
                res_acq("open", "open", Some("f"), false, "app/leak.py", 2),
                call("f.read", "app/leak.py", 3),
                scope_exit(ScopeKind::Function, 0, "app/leak.py", 4),
            ],
        )],
    );

    let findings = analyze_module_ownership(&module);
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.rule_id, "RES-001");
    assert_eq!(f.pillar, Pillar::Correctness);
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.span.start_line, 2);
    assert!(f.message.contains("`f`"));
    assert!(f.message.contains("`open`"));
    assert!(f.fingerprint.starts_with("sha256:"));
}

#[test]
fn python_early_return_and_raise_leak_resource_before_close() {
    let module = make_module_with_funcs(
        1,
        "app/early.py",
        Language::Python,
        vec![
            (
                "early_ret",
                false,
                1,
                7,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/early.py", 1),
                    res_acq("open", "file", Some("fh"), false, "app/early.py", 2),
                    scope_enter(ScopeKind::If, 1, "app/early.py", 3),
                    branch_cond("if", "bad", "app/early.py", 3),
                    ret(Some("None"), "app/early.py", 4),
                    scope_exit(ScopeKind::If, 1, "app/early.py", 4),
                    res_rel("fh", "app/early.py", 6),
                    scope_exit(ScopeKind::Function, 0, "app/early.py", 7),
                ],
            ),
            (
                "early_raise",
                false,
                9,
                15,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/early.py", 9),
                    res_acq(
                        "socket.socket",
                        "socket",
                        Some("sock"),
                        false,
                        "app/early.py",
                        10,
                    ),
                    scope_enter(ScopeKind::If, 1, "app/early.py", 11),
                    branch_cond("if", "err", "app/early.py", 11),
                    raise(Some("RuntimeError"), "app/early.py", 12),
                    scope_exit(ScopeKind::If, 1, "app/early.py", 12),
                    res_rel("sock", "app/early.py", 14),
                    scope_exit(ScopeKind::Function, 0, "app/early.py", 15),
                ],
            ),
        ],
    );

    let findings = analyze_module_ownership(&module);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].rule_id, "RES-001");
    assert_eq!(findings[0].span.start_line, 2);
    assert!(findings[0].message.contains("early return"));
    assert!(findings[0].message.contains("`fh`"));
    assert_eq!(findings[1].rule_id, "RES-001");
    assert_eq!(findings[1].span.start_line, 10);
    assert!(findings[1].message.contains("exception raise"));
    assert!(findings[1].message.contains("`sock`"));
}

#[test]
fn python_with_context_manager_emits_zero_res_001() {
    let module = make_module_with_funcs(
        1,
        "app/ctx.py",
        Language::Python,
        vec![(
            "safe_read",
            false,
            1,
            5,
            vec![
                scope_enter(ScopeKind::Function, 0, "app/ctx.py", 1),
                scope_enter(ScopeKind::With, 1, "app/ctx.py", 2),
                res_acq("open", "file", Some("f"), true, "app/ctx.py", 2),
                ret(Some("f.read()"), "app/ctx.py", 3),
                res_rel("f", "app/ctx.py", 4),
                scope_exit(ScopeKind::With, 1, "app/ctx.py", 4),
                scope_exit(ScopeKind::Function, 0, "app/ctx.py", 5),
            ],
        )],
    );

    assert!(analyze_module_ownership(&module).is_empty());
}

#[test]
fn python_try_finally_close_emits_zero_res_001() {
    let module = make_module_with_funcs(
        1,
        "app/try_fin.py",
        Language::Python,
        vec![
            (
                "open_in_try",
                false,
                1,
                8,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/try_fin.py", 1),
                    scope_enter(ScopeKind::Try, 1, "app/try_fin.py", 2),
                    res_acq("open", "file", Some("f"), false, "app/try_fin.py", 3),
                    ret(Some("f.read()"), "app/try_fin.py", 4),
                    scope_exit(ScopeKind::Try, 1, "app/try_fin.py", 4),
                    scope_enter(ScopeKind::Finally, 1, "app/try_fin.py", 5),
                    res_rel("f", "app/try_fin.py", 6),
                    scope_exit(ScopeKind::Finally, 1, "app/try_fin.py", 6),
                    scope_exit(ScopeKind::Function, 0, "app/try_fin.py", 8),
                ],
            ),
            (
                "guarded_finally_close",
                false,
                10,
                20,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/try_fin.py", 10),
                    scope_enter(ScopeKind::Try, 1, "app/try_fin.py", 11),
                    res_acq(
                        "sqlite3.connect",
                        "connection",
                        Some("conn"),
                        false,
                        "app/try_fin.py",
                        12,
                    ),
                    call("conn.execute", "app/try_fin.py", 13),
                    scope_exit(ScopeKind::Try, 1, "app/try_fin.py", 13),
                    scope_enter(ScopeKind::Except, 1, "app/try_fin.py", 14),
                    call("log", "app/try_fin.py", 15),
                    scope_exit(ScopeKind::Except, 1, "app/try_fin.py", 15),
                    scope_enter(ScopeKind::Finally, 1, "app/try_fin.py", 16),
                    scope_enter(ScopeKind::If, 2, "app/try_fin.py", 17),
                    branch_cond("if", "conn is not None", "app/try_fin.py", 17),
                    res_rel("conn", "app/try_fin.py", 18),
                    scope_exit(ScopeKind::If, 2, "app/try_fin.py", 18),
                    scope_exit(ScopeKind::Finally, 1, "app/try_fin.py", 18),
                    scope_exit(ScopeKind::Function, 0, "app/try_fin.py", 20),
                ],
            ),
        ],
    );

    assert!(analyze_module_ownership(&module).is_empty());
}

#[test]
fn python_straight_line_open_and_close_emits_zero_res_001() {
    let module = make_module_with_funcs(
        1,
        "app/straight.py",
        Language::Python,
        vec![(
            "copy_text",
            false,
            1,
            5,
            vec![
                scope_enter(ScopeKind::Function, 0, "app/straight.py", 1),
                res_acq("open", "file", Some("f"), false, "app/straight.py", 2),
                call("f.read", "app/straight.py", 3),
                res_rel("f", "app/straight.py", 4),
                scope_exit(ScopeKind::Function, 0, "app/straight.py", 5),
            ],
        )],
    );

    assert!(analyze_module_ownership(&module).is_empty());
}

#[test]
fn python_diamond_branch_intersection_detects_partial_close() {
    let module = make_module_with_funcs(
        1,
        "app/diamond.py",
        Language::Python,
        vec![
            (
                "partial_close",
                false,
                1,
                9,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/diamond.py", 1),
                    res_acq("open", "file", Some("f"), false, "app/diamond.py", 2),
                    scope_enter(ScopeKind::If, 1, "app/diamond.py", 3),
                    branch_cond("if", "cond", "app/diamond.py", 3),
                    res_rel("f", "app/diamond.py", 4),
                    scope_exit(ScopeKind::If, 1, "app/diamond.py", 4),
                    scope_enter(ScopeKind::Else, 1, "app/diamond.py", 5),
                    call("noop", "app/diamond.py", 6),
                    scope_exit(ScopeKind::Else, 1, "app/diamond.py", 6),
                    scope_exit(ScopeKind::Function, 0, "app/diamond.py", 9),
                ],
            ),
            (
                "all_branches_close",
                false,
                11,
                21,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/diamond.py", 11),
                    res_acq("open", "file", Some("g"), false, "app/diamond.py", 12),
                    scope_enter(ScopeKind::If, 1, "app/diamond.py", 13),
                    branch_cond("if", "a", "app/diamond.py", 13),
                    res_rel("g", "app/diamond.py", 14),
                    scope_exit(ScopeKind::If, 1, "app/diamond.py", 14),
                    scope_enter(ScopeKind::If, 1, "app/diamond.py", 15),
                    branch_cond("elif", "b", "app/diamond.py", 15),
                    res_rel("g", "app/diamond.py", 16),
                    scope_exit(ScopeKind::If, 1, "app/diamond.py", 16),
                    scope_enter(ScopeKind::Else, 1, "app/diamond.py", 17),
                    res_rel("g", "app/diamond.py", 18),
                    scope_exit(ScopeKind::Else, 1, "app/diamond.py", 18),
                    scope_exit(ScopeKind::Function, 0, "app/diamond.py", 21),
                ],
            ),
        ],
    );

    let findings = analyze_module_ownership(&module);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "RES-001");
    assert!(findings[0].message.contains("`f`"));
}

#[test]
fn python_lock_resource_kind_is_ignored_by_res_001() {
    let module = make_module_with_funcs(
        1,
        "app/lock_res.py",
        Language::Python,
        vec![(
            "manual_lock",
            false,
            1,
            6,
            vec![
                scope_enter(ScopeKind::Function, 0, "app/lock_res.py", 1),
                lock_acq("mu", "lock", None, "app/lock_res.py", 2),
                res_acq("mu.acquire", "lock", None, false, "app/lock_res.py", 2),
                lock_rel("mu", "app/lock_res.py", 4),
                scope_exit(ScopeKind::Function, 0, "app/lock_res.py", 6),
            ],
        )],
    );

    assert!(analyze_module_ownership(&module).is_empty());
}

#[test]
fn findings_are_sorted_deterministically_and_deep_nesting_does_not_overflow() {
    let mut ops = vec![scope_enter(ScopeKind::Function, 0, "app/deep.py", 1)];
    ops.push(res_acq("open", "file", Some("f"), false, "app/deep.py", 2));
    let depth = 500u32;
    for d in 1..=depth {
        ops.push(scope_enter(ScopeKind::Block, d, "app/deep.py", d + 2));
    }
    ops.push(res_rel("f", "app/deep.py", depth + 3));
    for d in (1..=depth).rev() {
        ops.push(scope_exit(ScopeKind::Block, d, "app/deep.py", depth + 4));
    }
    ops.push(scope_exit(ScopeKind::Function, 0, "app/deep.py", depth + 5));

    let deep_mod = make_module_with_funcs(
        1,
        "app/deep.py",
        Language::Python,
        vec![("deep_ok", false, 1, depth + 5, ops)],
    );
    assert!(analyze_module_ownership(&deep_mod).is_empty());

    // Multi-file sorting order: (file, start_line, rule_id, fingerprint).
    let mut ir = WorkspaceIr::new(".");
    ir.insert_module(make_module_with_funcs(
        2,
        "z/last.py",
        Language::Python,
        vec![(
            "leak_z",
            false,
            1,
            3,
            vec![
                scope_enter(ScopeKind::Function, 0, "z/last.py", 1),
                res_acq("open", "file", Some("fz"), false, "z/last.py", 2),
                scope_exit(ScopeKind::Function, 0, "z/last.py", 3),
            ],
        )],
    ));
    ir.insert_module(make_module_with_funcs(
        1,
        "a/first.rs",
        Language::Rust,
        vec![(
            "async_leak",
            true,
            1,
            6,
            vec![
                scope_enter(ScopeKind::Function, 0, "a/first.rs", 1),
                lock_acq("mu", "lock", Some("g"), "a/first.rs", 2),
                await_op("step()", "a/first.rs", 4),
                scope_exit(ScopeKind::Function, 0, "a/first.rs", 6),
            ],
        )],
    ));

    let findings = analyze_workspace_ownership(&ir);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].span.file, "a/first.rs");
    assert_eq!(findings[0].rule_id, "CONC-002");
    assert_eq!(findings[1].span.file, "z/last.py");
    assert_eq!(findings[1].rule_id, "RES-001");
}

#[test]
fn nested_function_scopes_do_not_bleed_locks_or_resources() {
    let mut ir = WorkspaceIr::new(".");
    ir.insert_module(make_module_with_funcs(
        1,
        "src/nested.rs",
        Language::Rust,
        vec![
            (
                "outer",
                true,
                1,
                12,
                vec![
                    scope_enter(ScopeKind::Function, 0, "src/nested.rs", 1),
                    lock_acq("lock_a", "lock", Some("ga"), "src/nested.rs", 2),
                    scope_enter(ScopeKind::Function, 1, "src/nested.rs", 3),
                    lock_acq("lock_b", "lock", Some("gb"), "src/nested.rs", 4),
                    await_op("inner_io()", "src/nested.rs", 5),
                    scope_exit(ScopeKind::Function, 1, "src/nested.rs", 6),
                    scope_exit(ScopeKind::Function, 0, "src/nested.rs", 12),
                ],
            ),
            (
                "inner",
                false,
                3,
                6,
                vec![
                    scope_enter(ScopeKind::Function, 1, "src/nested.rs", 3),
                    lock_acq("lock_b", "lock", Some("gb"), "src/nested.rs", 4),
                    await_op("inner_io()", "src/nested.rs", 5),
                    scope_exit(ScopeKind::Function, 1, "src/nested.rs", 6),
                ],
            ),
        ],
    ));

    let (edges, _) = collect_lock_edges(&ir);
    assert!(edges.is_empty());
    assert!(analyze_workspace_ownership(&ir).is_empty());
}

#[test]
fn python_finally_edge_cases_unrelated_guard_and_nested_try_close() {
    let module = make_module_with_funcs(
        1,
        "app/finally_edges.py",
        Language::Python,
        vec![
            (
                "unrelated_guard_still_leaks",
                false,
                1,
                10,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/finally_edges.py", 1),
                    scope_enter(ScopeKind::Try, 1, "app/finally_edges.py", 2),
                    res_acq("open", "file", Some("f"), false, "app/finally_edges.py", 3),
                    ret(Some("f.read()"), "app/finally_edges.py", 4),
                    scope_exit(ScopeKind::Try, 1, "app/finally_edges.py", 4),
                    scope_enter(ScopeKind::Finally, 1, "app/finally_edges.py", 5),
                    scope_enter(ScopeKind::If, 2, "app/finally_edges.py", 6),
                    branch_cond("if", "should_close", "app/finally_edges.py", 6),
                    res_rel("f", "app/finally_edges.py", 7),
                    scope_exit(ScopeKind::If, 2, "app/finally_edges.py", 7),
                    scope_exit(ScopeKind::Finally, 1, "app/finally_edges.py", 7),
                    scope_exit(ScopeKind::Function, 0, "app/finally_edges.py", 10),
                ],
            ),
            (
                "finally_try_close_except_pass_is_clean",
                false,
                12,
                22,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/finally_edges.py", 12),
                    scope_enter(ScopeKind::Try, 1, "app/finally_edges.py", 13),
                    res_acq("open", "file", Some("g"), false, "app/finally_edges.py", 14),
                    call("work", "app/finally_edges.py", 15),
                    scope_exit(ScopeKind::Try, 1, "app/finally_edges.py", 15),
                    scope_enter(ScopeKind::Finally, 1, "app/finally_edges.py", 16),
                    scope_enter(ScopeKind::Try, 2, "app/finally_edges.py", 17),
                    res_rel("g", "app/finally_edges.py", 18),
                    scope_exit(ScopeKind::Try, 2, "app/finally_edges.py", 18),
                    scope_enter(ScopeKind::Except, 2, "app/finally_edges.py", 19),
                    call("ignore", "app/finally_edges.py", 20),
                    scope_exit(ScopeKind::Except, 2, "app/finally_edges.py", 20),
                    scope_exit(ScopeKind::Finally, 1, "app/finally_edges.py", 20),
                    scope_exit(ScopeKind::Function, 0, "app/finally_edges.py", 22),
                ],
            ),
        ],
    );

    let findings = analyze_module_ownership(&module);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "RES-001");
    assert_eq!(findings[0].span.start_line, 3);
    assert!(findings[0].message.contains("`f`"));
}

#[test]
fn python_reassignment_and_loop_conditional_close_emit_res_001() {
    let module = make_module_with_funcs(
        1,
        "app/overwrite_loop.py",
        Language::Python,
        vec![
            (
                "overwrite_handle",
                false,
                1,
                5,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/overwrite_loop.py", 1),
                    res_acq("open", "file", Some("f"), false, "app/overwrite_loop.py", 2),
                    res_acq("open", "file", Some("f"), false, "app/overwrite_loop.py", 3),
                    res_rel("f", "app/overwrite_loop.py", 4),
                    scope_exit(ScopeKind::Function, 0, "app/overwrite_loop.py", 5),
                ],
            ),
            (
                "close_only_in_loop",
                false,
                7,
                12,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/overwrite_loop.py", 7),
                    res_acq(
                        "socket.socket",
                        "socket",
                        Some("s"),
                        false,
                        "app/overwrite_loop.py",
                        8,
                    ),
                    scope_enter(ScopeKind::Loop, 1, "app/overwrite_loop.py", 9),
                    res_rel("s", "app/overwrite_loop.py", 10),
                    scope_exit(ScopeKind::Loop, 1, "app/overwrite_loop.py", 10),
                    scope_exit(ScopeKind::Function, 0, "app/overwrite_loop.py", 12),
                ],
            ),
            (
                "open_and_close_inside_loop_ok",
                false,
                14,
                19,
                vec![
                    scope_enter(ScopeKind::Function, 0, "app/overwrite_loop.py", 14),
                    scope_enter(ScopeKind::Loop, 1, "app/overwrite_loop.py", 15),
                    res_acq(
                        "open",
                        "file",
                        Some("item"),
                        false,
                        "app/overwrite_loop.py",
                        16,
                    ),
                    res_rel("item", "app/overwrite_loop.py", 17),
                    scope_exit(ScopeKind::Loop, 1, "app/overwrite_loop.py", 17),
                    scope_exit(ScopeKind::Function, 0, "app/overwrite_loop.py", 19),
                ],
            ),
        ],
    );

    let findings = analyze_module_ownership(&module);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].span.start_line, 2);
    assert!(findings[0].message.contains("overwritten before close"));
    assert_eq!(findings[1].span.start_line, 8);
    assert!(findings[1].message.contains("`s`"));
}

#[test]
fn rust_async_fn_multiple_locks_across_await_emits_finding_per_lock() {
    let module = make_module_with_funcs(
        1,
        "src/multi_await.rs",
        Language::Rust,
        vec![(
            "hold_two",
            true,
            1,
            8,
            vec![
                scope_enter(ScopeKind::Function, 0, "src/multi_await.rs", 1),
                lock_acq("lock_a", "lock", Some("ga"), "src/multi_await.rs", 2),
                lock_acq("lock_b", "write", Some("gb"), "src/multi_await.rs", 3),
                await_op("do_io()", "src/multi_await.rs", 5),
                scope_exit(ScopeKind::Function, 0, "src/multi_await.rs", 8),
            ],
        )],
    );

    let findings = analyze_module_ownership(&module);
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|f| f.rule_id == "CONC-002"));
    assert!(
        findings
            .iter()
            .any(|f| f.message.contains("lock_a") && f.message.contains("ga"))
    );
    assert!(
        findings
            .iter()
            .any(|f| f.message.contains("lock_b") && f.message.contains("gb"))
    );
    assert_ne!(findings[0].fingerprint, findings[1].fingerprint);
}

#[test]
fn unrelated_files_sharing_bare_param_lock_names_do_not_collide() {
    let mut ir = WorkspaceIr::new(".");
    let mut mod_tn = make_module_with_funcs(
        1,
        "tests/corpus/rust/golden_tn.rs",
        Language::Rust,
        vec![(
            "consistent_locks_one",
            false,
            12,
            16,
            vec![
                scope_enter(ScopeKind::Function, 0, "tests/corpus/rust/golden_tn.rs", 12),
                lock_acq(
                    "a",
                    "lock",
                    Some("_g1"),
                    "tests/corpus/rust/golden_tn.rs",
                    13,
                ),
                lock_acq(
                    "b",
                    "lock",
                    Some("_g2"),
                    "tests/corpus/rust/golden_tn.rs",
                    14,
                ),
                scope_exit(ScopeKind::Function, 0, "tests/corpus/rust/golden_tn.rs", 16),
            ],
        )],
    );
    for p in ["a", "b"] {
        mod_tn.functions[0].params.push(ur_core::UirParam {
            name: p.to_string(),
            type_hint: None,
            default_value: None,
            is_mut: false,
            is_self: false,
            is_variadic: false,
            span: span("tests/corpus/rust/golden_tn.rs", 12),
        });
    }

    let mut mod_tp = make_module_with_funcs(
        2,
        "tests/corpus/rust/golden_tp.rs",
        Language::Rust,
        vec![
            (
                "lock_order_a_then_b",
                false,
                14,
                18,
                vec![
                    scope_enter(ScopeKind::Function, 0, "tests/corpus/rust/golden_tp.rs", 14),
                    lock_acq(
                        "a",
                        "lock",
                        Some("_g1"),
                        "tests/corpus/rust/golden_tp.rs",
                        15,
                    ),
                    lock_acq(
                        "b",
                        "lock",
                        Some("_g2"),
                        "tests/corpus/rust/golden_tp.rs",
                        16,
                    ),
                    scope_exit(ScopeKind::Function, 0, "tests/corpus/rust/golden_tp.rs", 18),
                ],
            ),
            (
                "lock_order_b_then_a",
                false,
                19,
                23,
                vec![
                    scope_enter(ScopeKind::Function, 0, "tests/corpus/rust/golden_tp.rs", 19),
                    lock_acq(
                        "b",
                        "lock",
                        Some("_g1"),
                        "tests/corpus/rust/golden_tp.rs",
                        20,
                    ),
                    lock_acq(
                        "a",
                        "lock",
                        Some("_g2"),
                        "tests/corpus/rust/golden_tp.rs",
                        21,
                    ),
                    scope_exit(ScopeKind::Function, 0, "tests/corpus/rust/golden_tp.rs", 23),
                ],
            ),
        ],
    );
    for func in &mut mod_tp.functions {
        for p in ["a", "b"] {
            func.params.push(ur_core::UirParam {
                name: p.to_string(),
                type_hint: None,
                default_value: None,
                is_mut: false,
                is_self: false,
                is_variadic: false,
                span: span("tests/corpus/rust/golden_tp.rs", func.span.start_line),
            });
        }
    }

    ir.insert_module(mod_tn);
    ir.insert_module(mod_tp);

    let findings = analyze_workspace_ownership(&ir);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "CONC-001");
    assert_eq!(findings[0].span.file, "tests/corpus/rust/golden_tp.rs");
}
