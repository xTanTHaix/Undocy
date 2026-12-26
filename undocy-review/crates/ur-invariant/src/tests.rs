use ur_core::{
    EffectSummary, FileId, Language, Pillar, ScopeKind, Severity, Span, SymId, TypeKind,
    UirFunction, UirModule, UirOp, UirParam, WorkspaceIr,
};
use ur_effects::build_effect_index;

use crate::{
    CRATE_VERSION, Interval, MAX_WIDENING_ITERS, Nullability, RULE_DIV_BY_ZERO, RULE_INDEX_OOB,
    RULE_NULL_DEREF, analyze_module_invariants, analyze_workspace_invariants,
};

fn empty_effects() -> EffectSummary {
    build_effect_index(&WorkspaceIr::new("."), 4)
}

fn make_param(
    name: &str,
    type_hint: Option<TypeKind>,
    default_value: Option<&str>,
    file: &str,
) -> UirParam {
    UirParam {
        name: name.to_string(),
        type_hint,
        default_value: default_value.map(str::to_string),
        is_mut: false,
        is_self: false,
        is_variadic: false,
        span: Span::synthetic(file, 1),
    }
}

fn make_module(
    path: &str,
    language: Language,
    fn_name: &str,
    params: Vec<UirParam>,
    return_type: Option<TypeKind>,
    ops: Vec<UirOp>,
) -> UirModule {
    let op_end = ops.len();
    let func = UirFunction {
        name: fn_name.to_string(),
        qualified_name: fn_name.to_string(),
        sym_id: SymId(1),
        file: path.to_string(),
        language,
        span: Span::synthetic(path, 1),
        params,
        return_type,
        is_async: false,
        is_public: true,
        is_test: false,
        is_method: false,
        parent_type: None,
        decorators: Vec::new(),
        cognitive_complexity: 1,
        cyclomatic_complexity: 1,
        max_nesting_depth: 1,
        sloc: 10,
        op_start: 0,
        op_end,
        has_docstring: false,
        body_hash: "0".repeat(16),
    };
    UirModule {
        file_id: FileId(1),
        path: path.to_string(),
        language,
        sha256: "0".repeat(64),
        sloc: 10,
        blank_lines: 0,
        comment_lines: 0,
        imports: Vec::new(),
        type_defs: Vec::new(),
        functions: vec![func],
        ops,
        suppressions: Vec::new(),
        diagnostics: Vec::new(),
        tokens: Vec::new(),
        max_nesting_depth: 1,
    }
}

#[test]
fn crate_version_and_constants() {
    assert!(!CRATE_VERSION.is_empty());
    assert_eq!(MAX_WIDENING_ITERS, 3);
}

#[test]
fn interval_lattice_algebra_and_overflow_safety() {
    // Identity / bottom / top properties.
    assert!(Interval::Empty.is_empty());
    assert!(!Interval::Empty.contains_zero());
    assert!(Interval::Unknown.contains_zero());
    assert!(Interval::const_val(0).definitely_zero());
    assert!(Interval::const_val(0).contains_zero());
    assert!(!Interval::const_val(3).contains_zero());
    assert!(Interval::range(-2, 2).contains_zero());
    assert!(!Interval::range(-5, -1).contains_zero());
    assert!(Interval::non_negative().contains_zero());
    assert_eq!(Interval::range(5, 3), Interval::Empty);

    // Join and meet.
    assert_eq!(
        Interval::Empty.join(&Interval::const_val(4)),
        Interval::const_val(4)
    );
    assert_eq!(
        Interval::const_val(4).join(&Interval::Empty),
        Interval::const_val(4)
    );
    assert_eq!(
        Interval::range(-3, 1).join(&Interval::range(4, 9)),
        Interval::range(-3, 9)
    );
    assert_eq!(
        Interval::range(0, 5).join(&Interval::Unknown),
        Interval::Unknown
    );
    assert_eq!(
        Interval::range(0, 10).meet(&Interval::range(5, 15)),
        Interval::range(5, 10)
    );
    assert_eq!(
        Interval::range(0, 2).meet(&Interval::range(5, 8)),
        Interval::Empty
    );

    // Widening (self = new, prev = prior iteration).
    assert_eq!(
        Interval::range(0, 1).widen(&Interval::range(0, 0)),
        Interval::Range {
            lo: 0,
            hi: i128::MAX
        }
    );
    assert_eq!(
        Interval::range(-1, 5).widen(&Interval::range(0, 5)),
        Interval::Range {
            lo: i128::MIN,
            hi: 5
        }
    );
    assert_eq!(
        Interval::range(-1, 6).widen(&Interval::range(0, 5)),
        Interval::Unknown
    );
    assert_eq!(
        Interval::range(0, 5).widen(&Interval::range(0, 5)),
        Interval::range(0, 5)
    );
    assert_eq!(
        Interval::Empty.widen(&Interval::const_val(2)),
        Interval::const_val(2)
    );
    assert_eq!(
        Interval::const_val(2).widen(&Interval::Empty),
        Interval::const_val(2)
    );

    // Arithmetic including mixed signs and overflow widening to Unknown.
    assert_eq!(
        Interval::range(1, 3).add(&Interval::range(10, 20)),
        Interval::range(11, 23)
    );
    assert_eq!(
        Interval::range(1, 5).sub(&Interval::range(2, 4)),
        Interval::range(-3, 3)
    );
    assert_eq!(
        Interval::range(-3, 2).mul(&Interval::range(-4, 5)),
        Interval::range(-15, 12)
    );
    assert_eq!(
        Interval::Unknown.mul(&Interval::const_val(0)),
        Interval::const_val(0)
    );
    assert_eq!(
        Interval::const_val(i128::MAX).add(&Interval::const_val(1)),
        Interval::Unknown
    );
    assert_eq!(
        Interval::const_val(i128::MIN).sub(&Interval::const_val(1)),
        Interval::Unknown
    );
    assert_eq!(
        Interval::const_val(i128::MAX).mul(&Interval::const_val(2)),
        Interval::Unknown
    );
    assert_eq!(Interval::const_val(i128::MIN).neg(), Interval::Unknown);
    assert_eq!(Interval::range(-2, 7).neg(), Interval::range(-7, 2));

    // Narrowing predicates.
    assert_eq!(Interval::const_val(0).narrow_ne_zero(), Interval::Empty);
    assert_eq!(
        Interval::range(0, 5).narrow_ne_zero(),
        Interval::range(1, 5)
    );
    assert_eq!(
        Interval::range(-5, 0).narrow_ne_zero(),
        Interval::range(-5, -1)
    );
    assert_eq!(
        Interval::range(-5, 5).narrow_ne_zero(),
        Interval::range(-5, 5)
    );
    assert_eq!(Interval::range(0, 10).narrow_lt(5), Interval::range(0, 4));
    assert_eq!(Interval::range(0, 10).narrow_le(5), Interval::range(0, 5));
    assert_eq!(Interval::range(0, 10).narrow_gt(5), Interval::range(6, 10));
    assert_eq!(Interval::range(0, 10).narrow_ge(5), Interval::range(5, 10));
    assert_eq!(Interval::range(0, 10).narrow_eq(7), Interval::const_val(7));
    assert_eq!(Interval::Unknown.narrow_lt(i128::MIN), Interval::Empty);
    assert_eq!(Interval::Unknown.narrow_gt(i128::MAX), Interval::Empty);
}

#[test]
fn nullability_semilattice_laws() {
    let all = [
        Nullability::NonNull,
        Nullability::MaybeNull,
        Nullability::Null,
        Nullability::Unknown,
    ];
    for &a in &all {
        assert_eq!(a.join(a), a);
        for &b in &all {
            assert_eq!(a.join(b), b.join(a));
            for &c in &all {
                assert_eq!(a.join(b).join(c), a.join(b.join(c)));
            }
        }
    }
    assert_eq!(
        Nullability::MaybeNull.join(Nullability::NonNull),
        Nullability::MaybeNull
    );
    assert_eq!(
        Nullability::Null.join(Nullability::NonNull),
        Nullability::MaybeNull
    );
    assert_eq!(
        Nullability::NonNull.join(Nullability::Unknown),
        Nullability::Unknown
    );
    assert!(Nullability::MaybeNull.is_nullable());
    assert!(Nullability::Null.is_nullable());
    assert!(!Nullability::NonNull.is_nullable());
    assert!(!Nullability::Unknown.is_nullable());
}

#[test]
fn div_by_zero_literal_and_zero_interval_detected() {
    let file = "math.rs";
    let ops = vec![
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "0".to_string(),
            result_var: None,
            span: Span::synthetic(file, 2),
        },
        UirOp::Assign {
            target: "x".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 3),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "x".to_string(),
            result_var: Some("y".to_string()),
            span: Span::synthetic(file, 4),
        },
        // Branch creates range [0, 4] containing zero without guard.
        UirOp::Assign {
            target: "d".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 5),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "flag".to_string(),
            is_guard: false,
            span: Span::synthetic(file, 6),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 6),
        },
        UirOp::Assign {
            target: "d".to_string(),
            value_expr: "4".to_string(),
            source_vars: Vec::new(),
            is_decl: false,
            is_mut: false,
            span: Span::synthetic(file, 7),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 8),
        },
        UirOp::BinOp {
            op: "%".to_string(),
            lhs: "10".to_string(),
            rhs: "d".to_string(),
            result_var: None,
            span: Span::synthetic(file, 9),
        },
        // `items.len()` has interval [0, i128::MAX] without non-zero guard.
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "total".to_string(),
            rhs: "items.len()".to_string(),
            result_var: None,
            span: Span::synthetic(file, 10),
        },
    ];
    let module = make_module(file, Language::Rust, "calc", Vec::new(), None, ops);
    let findings = analyze_module_invariants(&module, &empty_effects(), MAX_WIDENING_ITERS);
    assert_eq!(findings.len(), 4, "findings: {findings:#?}");
    assert!(findings.iter().all(|f| f.rule_id == RULE_DIV_BY_ZERO));
    assert!(findings.iter().all(|f| f.pillar == Pillar::Correctness));
    assert!(
        findings
            .iter()
            .all(|f| f.fingerprint.starts_with("sha256:"))
    );
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[1].severity, Severity::Critical);
    assert_eq!(findings[2].severity, Severity::High);
    assert_eq!(findings[3].severity, Severity::High);
}

#[test]
fn guarded_divisions_produce_zero_false_positives() {
    let file = "guarded.rs";
    let ops = vec![
        // Start with b = 0, then guard in three different ways.
        UirOp::Assign {
            target: "b".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 2),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "flag".to_string(),
            is_guard: false,
            span: Span::synthetic(file, 3),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 3),
        },
        UirOp::Assign {
            target: "b".to_string(),
            value_expr: "5".to_string(),
            source_vars: Vec::new(),
            is_decl: false,
            is_mut: false,
            span: Span::synthetic(file, 4),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 5),
        },
        // Guard 1: `if b != 0 { 10 / b }`
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "b != 0".to_string(),
            is_guard: true,
            span: Span::synthetic(file, 6),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 6),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "b".to_string(),
            result_var: None,
            span: Span::synthetic(file, 7),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 8),
        },
        // Guard 2: `if b > 0 { 10 / b }`
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "b > 0".to_string(),
            is_guard: true,
            span: Span::synthetic(file, 9),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 9),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "b".to_string(),
            result_var: None,
            span: Span::synthetic(file, 10),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 11),
        },
        // Guard 3: `if b == 0 { return; } 10 / b`
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "b == 0".to_string(),
            is_guard: true,
            span: Span::synthetic(file, 12),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 12),
        },
        UirOp::Return {
            expr: None,
            span: Span::synthetic(file, 13),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 14),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "b".to_string(),
            result_var: None,
            span: Span::synthetic(file, 15),
        },
        // Guard 4: `assert!(b != 0); 10 / b` (also test with a fresh ranged variable c).
        UirOp::Assign {
            target: "c".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 16),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "flag".to_string(),
            is_guard: false,
            span: Span::synthetic(file, 17),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 17),
        },
        UirOp::Assign {
            target: "c".to_string(),
            value_expr: "-3".to_string(),
            source_vars: Vec::new(),
            is_decl: false,
            is_mut: false,
            span: Span::synthetic(file, 18),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 19),
        },
        UirOp::Assert {
            cond: "c != 0".to_string(),
            message: None,
            is_test_assert: false,
            span: Span::synthetic(file, 20),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "c".to_string(),
            result_var: None,
            span: Span::synthetic(file, 21),
        },
        // Unknown unannotated parameter divided without prior range should not spam FP.
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "unknown_param".to_string(),
            result_var: None,
            span: Span::synthetic(file, 22),
        },
    ];
    let module = make_module(file, Language::Rust, "guarded", Vec::new(), None, ops);
    let findings = analyze_module_invariants(&module, &empty_effects(), MAX_WIDENING_ITERS);
    assert!(findings.is_empty(), "expected zero FPs, got: {findings:#?}");
}

#[test]
fn short_circuit_and_compound_assignment_precision() {
    let file = "compound.rs";
    let ops = vec![
        // `let mut x = 5; x -= 5; let y = 10 / x;` (compound assign pair).
        UirOp::Assign {
            target: "x".to_string(),
            value_expr: "5".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 2),
        },
        UirOp::Assign {
            target: "x".to_string(),
            value_expr: "5".to_string(),
            source_vars: Vec::new(),
            is_decl: false,
            is_mut: false,
            span: Span::synthetic(file, 3),
        },
        UirOp::BinOp {
            op: "-".to_string(),
            lhs: "x".to_string(),
            rhs: "5".to_string(),
            result_var: Some("x".to_string()),
            span: Span::synthetic(file, 3),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "x".to_string(),
            result_var: None,
            span: Span::synthetic(file, 4),
        },
        // `let mut z = 10; z -= 5; 10 / z;` -> z == 5 (TN).
        UirOp::Assign {
            target: "z".to_string(),
            value_expr: "10".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 5),
        },
        UirOp::Assign {
            target: "z".to_string(),
            value_expr: "5".to_string(),
            source_vars: Vec::new(),
            is_decl: false,
            is_mut: false,
            span: Span::synthetic(file, 6),
        },
        UirOp::BinOp {
            op: "-".to_string(),
            lhs: "z".to_string(),
            rhs: "5".to_string(),
            result_var: Some("z".to_string()),
            span: Span::synthetic(file, 6),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "z".to_string(),
            result_var: None,
            span: Span::synthetic(file, 7),
        },
        // Short-circuit `if x != 0 && 10 / x > 1` -> TN.
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "x != 0 && 10 / x > 1".to_string(),
            is_guard: true,
            span: Span::synthetic(file, 8),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "x".to_string(),
            result_var: None,
            span: Span::synthetic(file, 8),
        },
    ];
    let module = make_module(file, Language::Rust, "compound", Vec::new(), None, ops);
    let findings = analyze_module_invariants(&module, &empty_effects(), MAX_WIDENING_ITERS);
    assert_eq!(findings.len(), 1, "findings: {findings:#?}");
    assert_eq!(findings[0].span.start_line, 4);
    assert_eq!(findings[0].severity, Severity::Critical);
}

#[test]
fn index_out_of_bounds_and_guarded_access() {
    let file = "bounds.rs";
    let ops = vec![
        UirOp::Assign {
            target: "a".to_string(),
            value_expr: "[1, 2, 3]".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 2),
        },
        // TP: index 5 >= len 3.
        UirOp::Index {
            target: "a".to_string(),
            index: "5".to_string(),
            result_var: Some("bad".to_string()),
            span: Span::synthetic(file, 3),
        },
        // TP: negative index in Rust.
        UirOp::Index {
            target: "a".to_string(),
            index: "-1".to_string(),
            result_var: Some("neg".to_string()),
            span: Span::synthetic(file, 4),
        },
        // TN: valid literal index.
        UirOp::Index {
            target: "a".to_string(),
            index: "2".to_string(),
            result_var: Some("ok".to_string()),
            span: Span::synthetic(file, 5),
        },
        // TN: guarded by `if i < a.len()`.
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "i < a.len()".to_string(),
            is_guard: false,
            span: Span::synthetic(file, 6),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 6),
        },
        UirOp::Index {
            target: "a".to_string(),
            index: "i".to_string(),
            result_var: Some("guarded".to_string()),
            span: Span::synthetic(file, 7),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 8),
        },
        // TN: `if j < 3 { a[j] }` must not trigger synthetic negative-index FP.
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "j < 3".to_string(),
            is_guard: false,
            span: Span::synthetic(file, 9),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 9),
        },
        UirOp::Index {
            target: "a".to_string(),
            index: "j".to_string(),
            result_var: Some("guarded_lit".to_string()),
            span: Span::synthetic(file, 10),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 11),
        },
        // TN: `vec![]` followed by `.push(1)` invalidates length 0 so `v[0]` is not flagged.
        UirOp::Assign {
            target: "v".to_string(),
            value_expr: "vec![]".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 12),
        },
        UirOp::Call {
            callee: "vec!".to_string(),
            receiver: None,
            args: Vec::new(),
            kwargs: Vec::new(),
            result_var: Some("v".to_string()),
            is_method: false,
            span: Span::synthetic(file, 12),
        },
        UirOp::Call {
            callee: "push".to_string(),
            receiver: Some("v".to_string()),
            args: vec!["1".to_string()],
            kwargs: Vec::new(),
            result_var: None,
            is_method: true,
            span: Span::synthetic(file, 13),
        },
        UirOp::Index {
            target: "v".to_string(),
            index: "0".to_string(),
            result_var: Some("pushed".to_string()),
            span: Span::synthetic(file, 14),
        },
    ];
    let module = make_module(
        file,
        Language::Rust,
        "bounds",
        vec![
            make_param(
                "i",
                Some(TypeKind::Primitive("usize".to_string())),
                None,
                file,
            ),
            make_param(
                "j",
                Some(TypeKind::Primitive("usize".to_string())),
                None,
                file,
            ),
        ],
        None,
        ops,
    );
    let findings = analyze_module_invariants(&module, &empty_effects(), MAX_WIDENING_ITERS);
    assert_eq!(findings.len(), 2, "findings: {findings:#?}");
    assert!(findings.iter().all(|f| f.rule_id == RULE_INDEX_OOB));
    assert_eq!(findings[0].span.start_line, 3);
    assert_eq!(findings[1].span.start_line, 4);
}

#[test]
fn cross_file_optional_return_rust_unwrap_and_guard() {
    let repo_mod = make_module(
        "src/repo.rs",
        Language::Rust,
        "find_user",
        Vec::new(),
        Some(TypeKind::Optional("User".to_string())),
        Vec::new(),
    );

    let caller_file = "src/service.rs";
    let caller_ops = vec![
        // Unguarded cross-file optional unwrap -> TP.
        UirOp::Assign {
            target: "u".to_string(),
            value_expr: "find_user()".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(caller_file, 2),
        },
        UirOp::Call {
            callee: "find_user".to_string(),
            receiver: None,
            args: Vec::new(),
            kwargs: Vec::new(),
            result_var: Some("u".to_string()),
            is_method: false,
            span: Span::synthetic(caller_file, 2),
        },
        UirOp::UnwrapOrDeref {
            kind: "unwrap".to_string(),
            target: "u".to_string(),
            span: Span::synthetic(caller_file, 3),
        },
        // `.expect("reason")` is intentionally allowed per workspace policy -> TN.
        UirOp::UnwrapOrDeref {
            kind: "expect".to_string(),
            target: "u".to_string(),
            span: Span::synthetic(caller_file, 4),
        },
        // Guarded by `if u.is_some()` -> TN.
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "u.is_some()".to_string(),
            is_guard: true,
            span: Span::synthetic(caller_file, 5),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(caller_file, 5),
        },
        UirOp::UnwrapOrDeref {
            kind: "unwrap".to_string(),
            target: "u".to_string(),
            span: Span::synthetic(caller_file, 6),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(caller_file, 7),
        },
        // Guarded by `if let Some(val) = u` -> TN.
        UirOp::BranchCond {
            kind: "if_let".to_string(),
            cond: "let Some(val) = u".to_string(),
            is_guard: true,
            span: Span::synthetic(caller_file, 8),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(caller_file, 8),
        },
        UirOp::UnwrapOrDeref {
            kind: "unwrap".to_string(),
            target: "val".to_string(),
            span: Span::synthetic(caller_file, 9),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(caller_file, 10),
        },
        // Direct chained unwrap on cross-file optional call -> TP.
        UirOp::UnwrapOrDeref {
            kind: "unwrap_unchecked".to_string(),
            target: "find_user()".to_string(),
            span: Span::synthetic(caller_file, 11),
        },
    ];
    let caller_mod = make_module(
        caller_file,
        Language::Rust,
        "handle",
        Vec::new(),
        None,
        caller_ops,
    );

    let mut ws = WorkspaceIr::new(".");
    ws.insert_module(repo_mod);
    ws.insert_module(caller_mod);
    let effects = build_effect_index(&ws, 8);
    let findings = analyze_workspace_invariants(&ws, &effects, MAX_WIDENING_ITERS);

    assert_eq!(findings.len(), 2, "findings: {findings:#?}");
    assert!(findings.iter().all(|f| f.rule_id == RULE_NULL_DEREF));
    assert_eq!(findings[0].span.start_line, 3);
    assert_eq!(findings[1].span.start_line, 11);
}

#[test]
fn cross_file_optional_return_python_deref_and_guard() {
    let provider_file = "pkg/lookup.py";
    let provider_ops = vec![UirOp::Return {
        expr: Some("None".to_string()),
        span: Span::synthetic(provider_file, 2),
    }];
    let provider_mod = make_module(
        provider_file,
        Language::Python,
        "get_account",
        Vec::new(),
        None,
        provider_ops,
    );

    let app_file = "pkg/app.py";
    let app_ops = vec![
        UirOp::Assign {
            target: "acct".to_string(),
            value_expr: "get_account()".to_string(),
            source_vars: Vec::new(),
            is_decl: false,
            is_mut: true,
            span: Span::synthetic(app_file, 2),
        },
        UirOp::Call {
            callee: "get_account".to_string(),
            receiver: None,
            args: Vec::new(),
            kwargs: Vec::new(),
            result_var: Some("acct".to_string()),
            is_method: false,
            span: Span::synthetic(app_file, 2),
        },
        // TP: unguarded attribute access on MaybeNull variable.
        UirOp::Assign {
            target: "name".to_string(),
            value_expr: "acct.name".to_string(),
            source_vars: vec!["acct".to_string(), "acct.name".to_string()],
            is_decl: false,
            is_mut: true,
            span: Span::synthetic(app_file, 3),
        },
        // TP: unguarded subscript access on MaybeNull variable.
        UirOp::Index {
            target: "acct".to_string(),
            index: "\"id\"".to_string(),
            result_var: Some("aid".to_string()),
            span: Span::synthetic(app_file, 4),
        },
        // Python-order `if acct is not None:` (`ScopeEnter` before `BranchCond`) -> TN.
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(app_file, 5),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "acct is not None".to_string(),
            is_guard: true,
            span: Span::synthetic(app_file, 5),
        },
        UirOp::Call {
            callee: "acct.save".to_string(),
            receiver: Some("acct".to_string()),
            args: Vec::new(),
            kwargs: Vec::new(),
            result_var: None,
            is_method: true,
            span: Span::synthetic(app_file, 6),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(app_file, 6),
        },
        // Early-return guard: `if acct is None: return` -> subsequent access TN.
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(app_file, 7),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "acct is None".to_string(),
            is_guard: true,
            span: Span::synthetic(app_file, 7),
        },
        UirOp::Return {
            expr: None,
            span: Span::synthetic(app_file, 8),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(app_file, 8),
        },
        UirOp::Return {
            expr: Some("acct.email".to_string()),
            span: Span::synthetic(app_file, 9),
        },
    ];
    let app_mod = make_module(app_file, Language::Python, "run", Vec::new(), None, app_ops);

    let mut ws = WorkspaceIr::new(".");
    ws.insert_module(provider_mod);
    ws.insert_module(app_mod);
    let effects = build_effect_index(&ws, 8);
    let findings = analyze_workspace_invariants(&ws, &effects, MAX_WIDENING_ITERS);

    assert_eq!(findings.len(), 2, "findings: {findings:#?}");
    assert!(findings.iter().all(|f| f.rule_id == RULE_NULL_DEREF));
    assert_eq!(findings[0].span.start_line, 3);
    assert_eq!(findings[1].span.start_line, 4);
}

#[test]
fn loop_widening_terminates_and_catches_oob_and_div_zero() {
    let file = "loops.rs";
    let ops = vec![
        // `let arr = [10, 20, 30]; let mut i = 0; while i < 5 { let v = arr[i]; let q = 10 / i; i += 1; }`
        UirOp::Assign {
            target: "arr".to_string(),
            value_expr: "[10, 20, 30]".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 2),
        },
        UirOp::Assign {
            target: "i".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 3),
        },
        UirOp::BranchCond {
            kind: "while".to_string(),
            cond: "i < 5".to_string(),
            is_guard: false,
            span: Span::synthetic(file, 4),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::Loop,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 4),
        },
        UirOp::Index {
            target: "arr".to_string(),
            index: "i".to_string(),
            result_var: Some("v".to_string()),
            span: Span::synthetic(file, 5),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "i".to_string(),
            result_var: Some("q".to_string()),
            span: Span::synthetic(file, 6),
        },
        UirOp::Assign {
            target: "i".to_string(),
            value_expr: "1".to_string(),
            source_vars: Vec::new(),
            is_decl: false,
            is_mut: false,
            span: Span::synthetic(file, 7),
        },
        UirOp::BinOp {
            op: "+".to_string(),
            lhs: "i".to_string(),
            rhs: "1".to_string(),
            result_var: Some("i".to_string()),
            span: Span::synthetic(file, 7),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::Loop,
            depth: 1,
            span: Span::synthetic(file, 8),
        },
        // Loop with `if` inside first statement: verifies Rust replay doesn't skip inner BranchCond.
        UirOp::Assign {
            target: "k".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 9),
        },
        UirOp::BranchCond {
            kind: "while".to_string(),
            cond: "k < 4".to_string(),
            is_guard: false,
            span: Span::synthetic(file, 10),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::Loop,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 10),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "k != 0".to_string(),
            is_guard: true,
            span: Span::synthetic(file, 11),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 2,
            label: None,
            span: Span::synthetic(file, 11),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "100".to_string(),
            rhs: "k".to_string(),
            result_var: None,
            span: Span::synthetic(file, 12),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 2,
            span: Span::synthetic(file, 13),
        },
        UirOp::Assign {
            target: "k".to_string(),
            value_expr: "1".to_string(),
            source_vars: Vec::new(),
            is_decl: false,
            is_mut: false,
            span: Span::synthetic(file, 14),
        },
        UirOp::BinOp {
            op: "+".to_string(),
            lhs: "k".to_string(),
            rhs: "1".to_string(),
            result_var: Some("k".to_string()),
            span: Span::synthetic(file, 14),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::Loop,
            depth: 1,
            span: Span::synthetic(file, 15),
        },
    ];
    let module = make_module(file, Language::Rust, "loop_fn", Vec::new(), None, ops);
    let findings = analyze_module_invariants(&module, &empty_effects(), 3);

    // Expect: OOB at line 5 (widened i in [0, 4] >= 3) and div-by-zero at line 6 (initial i == 0).
    // Line 12 must NOT trigger because `if k != 0` was preserved across loop replay!
    assert_eq!(findings.len(), 2, "findings: {findings:#?}");
    assert_eq!(findings[0].rule_id, RULE_INDEX_OOB);
    assert_eq!(findings[0].span.start_line, 5);
    assert_eq!(findings[1].rule_id, RULE_DIV_BY_ZERO);
    assert_eq!(findings[1].span.start_line, 6);
    assert_eq!(findings[1].severity, Severity::Critical);
}

#[test]
fn deterministic_fingerprints_and_ordering() {
    let file_a = "a.rs";
    let file_b = "b.rs";
    let mod_a = make_module(
        file_a,
        Language::Rust,
        "fa",
        Vec::new(),
        None,
        vec![UirOp::BinOp {
            op: "/".to_string(),
            lhs: "1".to_string(),
            rhs: "0".to_string(),
            result_var: None,
            span: Span::synthetic(file_a, 5),
        }],
    );
    let mod_b = make_module(
        file_b,
        Language::Rust,
        "fb",
        Vec::new(),
        None,
        vec![UirOp::BinOp {
            op: "/".to_string(),
            lhs: "2".to_string(),
            rhs: "0".to_string(),
            result_var: None,
            span: Span::synthetic(file_b, 2),
        }],
    );

    let mut ws1 = WorkspaceIr::new(".");
    ws1.insert_module(mod_b.clone());
    ws1.insert_module(mod_a.clone());

    let mut ws2 = WorkspaceIr::new(".");
    ws2.insert_module(mod_a);
    ws2.insert_module(mod_b);

    let f1 = analyze_workspace_invariants(&ws1, &empty_effects(), 0);
    let f2 = analyze_workspace_invariants(&ws2, &empty_effects(), 99);
    assert_eq!(f1, f2);
    assert_eq!(f1.len(), 2);
    assert_eq!(f1[0].span.file, "a.rs");
    assert_eq!(f1[1].span.file, "b.rs");
}

#[test]
fn for_ranges_de_morgan_else_join_and_optional_params() {
    // 1. De Morgan: `if b == 0 || c == 0 { return; } 10 / b + 10 / c` -> TN.
    //    Also `for i in 0..arr.len() { arr[i] }` -> TN, `for j in 0..5 { arr[j] }` -> TP.
    let rs_file = "extra.rs";
    let rs_ops = vec![
        UirOp::Assign {
            target: "b".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(rs_file, 2),
        },
        UirOp::Assign {
            target: "c".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(rs_file, 3),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "b == 0 || c == 0".to_string(),
            is_guard: true,
            span: Span::synthetic(rs_file, 4),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(rs_file, 4),
        },
        UirOp::Return {
            expr: None,
            span: Span::synthetic(rs_file, 5),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(rs_file, 6),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "b".to_string(),
            result_var: None,
            span: Span::synthetic(rs_file, 7),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "c".to_string(),
            result_var: None,
            span: Span::synthetic(rs_file, 8),
        },
        // Optional parameter unguarded unwrap -> TP, then reassigned to Some(1) -> TN.
        UirOp::UnwrapOrDeref {
            kind: "unwrap".to_string(),
            target: "opt".to_string(),
            span: Span::synthetic(rs_file, 9),
        },
        UirOp::Assign {
            target: "opt".to_string(),
            value_expr: "Some(1)".to_string(),
            source_vars: Vec::new(),
            is_decl: false,
            is_mut: false,
            span: Span::synthetic(rs_file, 10),
        },
        UirOp::UnwrapOrDeref {
            kind: "unwrap".to_string(),
            target: "opt".to_string(),
            span: Span::synthetic(rs_file, 11),
        },
        // `for i in 0..arr.len()` -> TN, `for j in 0..5` against len 3 -> TP.
        UirOp::Assign {
            target: "arr".to_string(),
            value_expr: "[1, 2, 3]".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(rs_file, 12),
        },
        UirOp::BranchCond {
            kind: "for".to_string(),
            cond: "i in 0..arr.len()".to_string(),
            is_guard: false,
            span: Span::synthetic(rs_file, 13),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::Loop,
            depth: 1,
            label: None,
            span: Span::synthetic(rs_file, 13),
        },
        UirOp::Index {
            target: "arr".to_string(),
            index: "i".to_string(),
            result_var: None,
            span: Span::synthetic(rs_file, 14),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::Loop,
            depth: 1,
            span: Span::synthetic(rs_file, 15),
        },
        UirOp::BranchCond {
            kind: "for".to_string(),
            cond: "j in 0..5".to_string(),
            is_guard: false,
            span: Span::synthetic(rs_file, 16),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::Loop,
            depth: 1,
            label: None,
            span: Span::synthetic(rs_file, 16),
        },
        UirOp::Index {
            target: "arr".to_string(),
            index: "j".to_string(),
            result_var: None,
            span: Span::synthetic(rs_file, 17),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::Loop,
            depth: 1,
            span: Span::synthetic(rs_file, 18),
        },
    ];
    let rs_mod = make_module(
        rs_file,
        Language::Rust,
        "extra_rs",
        vec![make_param(
            "opt",
            Some(TypeKind::Named("Option<i32>".to_string())),
            None,
            rs_file,
        )],
        None,
        rs_ops,
    );
    let rs_findings = analyze_module_invariants(&rs_mod, &empty_effects(), MAX_WIDENING_ITERS);
    assert_eq!(rs_findings.len(), 2, "rs_findings: {rs_findings:#?}");
    assert_eq!(rs_findings[0].rule_id, RULE_NULL_DEREF);
    assert_eq!(rs_findings[0].span.start_line, 9);
    assert_eq!(rs_findings[1].rule_id, RULE_INDEX_OOB);
    assert_eq!(rs_findings[1].span.start_line, 17);

    // 2. Python `if/else` nullability join + default `None` param.
    let py_file = "extra.py";
    let py_ops = vec![
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(py_file, 2),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "user is None".to_string(),
            is_guard: true,
            span: Span::synthetic(py_file, 2),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(py_file, 3),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::Else,
            depth: 1,
            label: None,
            span: Span::synthetic(py_file, 4),
        },
        // Safe inside else!
        UirOp::Return {
            expr: Some("user.name".to_string()),
            span: Span::synthetic(py_file, 5),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::Else,
            depth: 1,
            span: Span::synthetic(py_file, 5),
        },
        // Since else returned, fallthrough only comes from `if user is None` -> Null!
        UirOp::Return {
            expr: Some("user.id".to_string()),
            span: Span::synthetic(py_file, 6),
        },
    ];
    let py_mod = make_module(
        py_file,
        Language::Python,
        "extra_py",
        vec![make_param("user", None, Some("None"), py_file)],
        None,
        py_ops,
    );
    let py_findings = analyze_module_invariants(&py_mod, &empty_effects(), MAX_WIDENING_ITERS);
    assert_eq!(py_findings.len(), 1, "py_findings: {py_findings:#?}");
    assert_eq!(py_findings[0].rule_id, RULE_NULL_DEREF);
    assert_eq!(py_findings[0].span.start_line, 6);
}

#[test]
fn deeply_nested_loops_terminate_within_budget() {
    let file = "nested.rs";
    let depth = 25usize;
    let mut ops = Vec::with_capacity(depth * 4 + 2);
    ops.push(UirOp::Assign {
        target: "x".to_string(),
        value_expr: "0".to_string(),
        source_vars: Vec::new(),
        is_decl: true,
        is_mut: true,
        span: Span::synthetic(file, 1),
    });
    for d in 0..depth {
        ops.push(UirOp::ScopeEnter {
            kind: ScopeKind::Loop,
            depth: d as u32,
            label: None,
            span: Span::synthetic(file, (d + 2) as u32),
        });
        ops.push(UirOp::BinOp {
            op: "+".to_string(),
            lhs: "x".to_string(),
            rhs: "1".to_string(),
            result_var: Some("x".to_string()),
            span: Span::synthetic(file, (d + 2) as u32),
        });
    }
    for d in (0..depth).rev() {
        ops.push(UirOp::ScopeExit {
            kind: ScopeKind::Loop,
            depth: d as u32,
            span: Span::synthetic(file, (depth + 3) as u32),
        });
    }
    ops.push(UirOp::BinOp {
        op: "/".to_string(),
        lhs: "10".to_string(),
        rhs: "x".to_string(),
        result_var: None,
        span: Span::synthetic(file, (depth + 4) as u32),
    });

    let module = make_module(file, Language::Rust, "nested", Vec::new(), None, ops);
    let findings = analyze_module_invariants(&module, &empty_effects(), 3);
    assert!(findings.len() <= 1);
}

#[test]
fn len_subtraction_guards_and_genuine_negative_indices() {
    let file = "len_guards.rs";
    let ops = vec![
        // TN: `while slice.len() >= 2 { let _ = slice[slice.len() - 1]; }`
        UirOp::BranchCond {
            kind: "while".to_string(),
            cond: "slice.len() >= 2".to_string(),
            is_guard: false,
            span: Span::synthetic(file, 2),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::Loop,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 2),
        },
        UirOp::Index {
            target: "slice".to_string(),
            index: "slice.len() - 1".to_string(),
            result_var: None,
            span: Span::synthetic(file, 3),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::Loop,
            depth: 1,
            span: Span::synthetic(file, 4),
        },
        // TN: real `ur-parser-py/src/expr.rs` short-circuit condition form.
        UirOp::BranchCond {
            kind: "while".to_string(),
            cond: "slice.len() >= 2 && slice[0] == 1 && slice[slice.len() - 1] == 2".to_string(),
            is_guard: false,
            span: Span::synthetic(file, 5),
        },
        UirOp::Index {
            target: "slice".to_string(),
            index: "slice.len() - 1".to_string(),
            result_var: None,
            span: Span::synthetic(file, 5),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::Loop,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 5),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::Loop,
            depth: 1,
            span: Span::synthetic(file, 6),
        },
        // TN: `if !slice.is_empty() { let _ = slice[slice.len() - 1]; }`
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "!slice.is_empty()".to_string(),
            is_guard: true,
            span: Span::synthetic(file, 7),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 7),
        },
        UirOp::Index {
            target: "slice".to_string(),
            index: "slice.len() - 1".to_string(),
            result_var: None,
            span: Span::synthetic(file, 8),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 9),
        },
        // TN: `if i > 0 { let _ = arr[i - 1]; }`
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "i > 0".to_string(),
            is_guard: true,
            span: Span::synthetic(file, 10),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 10),
        },
        UirOp::Index {
            target: "arr".to_string(),
            index: "i - 1".to_string(),
            result_var: None,
            span: Span::synthetic(file, 11),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 12),
        },
        // TN: unguarded `slice[slice.len() - 1]` must not be mislabeled as negative index.
        UirOp::Index {
            target: "slice".to_string(),
            index: "slice.len() - 1".to_string(),
            result_var: None,
            span: Span::synthetic(file, 13),
        },
        // TN: early-return `if slice.is_empty() { return; }` proves `slice.len() >= 1` after.
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "slice.is_empty()".to_string(),
            is_guard: true,
            span: Span::synthetic(file, 14),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 14),
        },
        UirOp::Return {
            expr: None,
            span: Span::synthetic(file, 15),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 16),
        },
        UirOp::Index {
            target: "slice".to_string(),
            index: "slice.len() - 1".to_string(),
            result_var: None,
            span: Span::synthetic(file, 17),
        },
        // TP cases on fixed-length array `let a = [1, 2, 3];`.
        UirOp::Assign {
            target: "a".to_string(),
            value_expr: "[1, 2, 3]".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 18),
        },
        // TP: `a[-1]` -> "Negative index"
        UirOp::Index {
            target: "a".to_string(),
            index: "-1".to_string(),
            result_var: None,
            span: Span::synthetic(file, 19),
        },
        // TP: `a[5]` -> "Index out of bounds"
        UirOp::Index {
            target: "a".to_string(),
            index: "5".to_string(),
            result_var: None,
            span: Span::synthetic(file, 20),
        },
        // TP: `let neg_i = -2; a[neg_i]` -> "Negative index"
        UirOp::Assign {
            target: "neg_i".to_string(),
            value_expr: "-2".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 21),
        },
        UirOp::Index {
            target: "a".to_string(),
            index: "neg_i".to_string(),
            result_var: None,
            span: Span::synthetic(file, 22),
        },
        // TP: `a[a.len() - 5]` -> "Negative index" (3 - 5 = -2)
        UirOp::Index {
            target: "a".to_string(),
            index: "a.len() - 5".to_string(),
            result_var: None,
            span: Span::synthetic(file, 23),
        },
        // Mutation invalidation: `if v.len() >= 2 { v.clear(); 10 / v.len(); }` -> Critical div-by-zero.
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "v.len() >= 2".to_string(),
            is_guard: true,
            span: Span::synthetic(file, 24),
        },
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(file, 24),
        },
        UirOp::Call {
            callee: "clear".to_string(),
            receiver: Some("v".to_string()),
            args: Vec::new(),
            kwargs: Vec::new(),
            result_var: None,
            is_method: true,
            span: Span::synthetic(file, 25),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "v.len()".to_string(),
            result_var: None,
            span: Span::synthetic(file, 26),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(file, 27),
        },
    ];
    let module = make_module(
        file,
        Language::Rust,
        "len_guards",
        vec![
            make_param("slice", None, None, file),
            make_param("arr", None, None, file),
            make_param("v", None, None, file),
            make_param("i", None, None, file),
        ],
        None,
        ops,
    );
    let findings = analyze_module_invariants(&module, &empty_effects(), MAX_WIDENING_ITERS);
    assert_eq!(findings.len(), 5, "findings: {findings:#?}");

    assert_eq!(findings[0].rule_id, RULE_INDEX_OOB);
    assert_eq!(findings[0].span.start_line, 19);
    assert!(findings[0].title.contains("Negative index"));

    assert_eq!(findings[1].rule_id, RULE_INDEX_OOB);
    assert_eq!(findings[1].span.start_line, 20);
    assert!(findings[1].title.contains("Index out of bounds"));

    assert_eq!(findings[2].rule_id, RULE_INDEX_OOB);
    assert_eq!(findings[2].span.start_line, 22);
    assert!(findings[2].title.contains("Negative index"));

    assert_eq!(findings[3].rule_id, RULE_INDEX_OOB);
    assert_eq!(findings[3].span.start_line, 23);
    assert!(findings[3].title.contains("Negative index"));

    assert_eq!(findings[4].rule_id, RULE_DIV_BY_ZERO);
    assert_eq!(findings[4].span.start_line, 26);
    assert_eq!(findings[4].severity, Severity::Critical);
}

#[test]
fn len_guard_intervals_and_python_len_bounds() {
    use crate::guard::{GuardAtom, eval_expr_interval, parse_guard_cond};
    use std::collections::BTreeMap;

    // Confirm `len(s) > 0` canonicalizes to `s.len()` and `eval_expr_interval` uses narrowed bounds.
    let cond = parse_guard_cond("len(s) > 0", Language::Python);
    assert_eq!(cond.true_atoms().len(), 1);
    assert!(matches!(
        &cond.true_atoms()[0],
        GuardAtom::CmpConst { var, .. } if var == "s.len()"
    ));

    let mut vars = BTreeMap::new();
    vars.insert("slice.len()".to_string(), Interval::range(2, i128::MAX));
    let iv = eval_expr_interval(
        "slice.len() - 1",
        &|k| vars.get(k).copied().unwrap_or(Interval::Unknown),
        &|_| None,
    );
    assert_eq!(iv, Interval::range(1, i128::MAX - 1));

    vars.insert("s.len()".to_string(), Interval::range(1, i128::MAX));
    let py_iv = eval_expr_interval(
        "len(s) - 1",
        &|k| vars.get(k).copied().unwrap_or(Interval::Unknown),
        &|_| None,
    );
    assert_eq!(py_iv, Interval::range(0, i128::MAX - 1));

    // Python: `if len(s) > 0:` guards both `10 / len(s)` and `s[len(s) - 1]`.
    let py_file = "len_bounds.py";
    let py_ops = vec![
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(py_file, 2),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "len(s) > 0".to_string(),
            is_guard: true,
            span: Span::synthetic(py_file, 2),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "len(s)".to_string(),
            result_var: None,
            span: Span::synthetic(py_file, 3),
        },
        UirOp::Index {
            target: "s".to_string(),
            index: "len(s) - 1".to_string(),
            result_var: None,
            span: Span::synthetic(py_file, 4),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(py_file, 4),
        },
    ];
    let py_mod = make_module(
        py_file,
        Language::Python,
        "py_len",
        vec![make_param("s", None, None, py_file)],
        None,
        py_ops,
    );
    let findings = analyze_module_invariants(&py_mod, &empty_effects(), MAX_WIDENING_ITERS);
    assert!(findings.is_empty(), "expected zero FPs, got: {findings:#?}");

    // Ensure `len(s) > 0` does not leak out of the `if` scope.
    let py_leak_ops = vec![
        UirOp::ScopeEnter {
            kind: ScopeKind::If,
            depth: 1,
            label: None,
            span: Span::synthetic(py_file, 2),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "len(s) > 0".to_string(),
            is_guard: true,
            span: Span::synthetic(py_file, 2),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::If,
            depth: 1,
            span: Span::synthetic(py_file, 3),
        },
        UirOp::BinOp {
            op: "/".to_string(),
            lhs: "10".to_string(),
            rhs: "len(s)".to_string(),
            result_var: None,
            span: Span::synthetic(py_file, 4),
        },
    ];
    let py_leak_mod = make_module(
        py_file,
        Language::Python,
        "py_len_leak",
        vec![make_param("s", None, None, py_file)],
        None,
        py_leak_ops,
    );
    let leak_findings =
        analyze_module_invariants(&py_leak_mod, &empty_effects(), MAX_WIDENING_ITERS);
    assert_eq!(leak_findings.len(), 1, "findings: {leak_findings:#?}");
    assert_eq!(leak_findings[0].rule_id, RULE_DIV_BY_ZERO);
    assert_eq!(leak_findings[0].span.start_line, 4);
}

#[test]
fn short_circuit_or_guard_and_same_line_index_dedup() {
    let file = "short_or.rs";
    let ops = vec![
        UirOp::Assign {
            target: "idx".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 2),
        },
        UirOp::BranchCond {
            kind: "if".to_string(),
            cond: "idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_')"
                .to_string(),
            is_guard: true,
            span: Span::synthetic(file, 3),
        },
        UirOp::Index {
            target: "bytes".to_string(),
            index: "idx - 1".to_string(),
            result_var: None,
            span: Span {
                file: file.to_string(),
                start_byte: 0,
                end_byte: 0,
                start_line: 3,
                start_col: 26,
                end_line: 3,
                end_col: 40,
            },
        },
        // Two unguarded negative accesses on the same line should emit only one INV-IDX-001 finding.
        UirOp::Assign {
            target: "k".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 6),
        },
        UirOp::Index {
            target: "bytes".to_string(),
            index: "k - 1".to_string(),
            result_var: None,
            span: Span {
                file: file.to_string(),
                start_byte: 0,
                end_byte: 0,
                start_line: 7,
                start_col: 10,
                end_line: 7,
                end_col: 22,
            },
        },
        UirOp::Index {
            target: "bytes".to_string(),
            index: "k - 1".to_string(),
            result_var: None,
            span: Span {
                file: file.to_string(),
                start_byte: 0,
                end_byte: 0,
                start_line: 7,
                start_col: 30,
                end_line: 7,
                end_col: 42,
            },
        },
    ];
    let module = make_module(file, Language::Rust, "scan", Vec::new(), None, ops);
    let findings = analyze_module_invariants(&module, &empty_effects(), MAX_WIDENING_ITERS);
    assert_eq!(findings.len(), 1, "findings: {findings:#?}");
    assert_eq!(findings[0].rule_id, RULE_INDEX_OOB);
    assert_eq!(findings[0].span.start_line, 7);
}

#[test]
fn python_short_circuit_none_guard_in_assign_return_and_branch() {
    let file = "assess.py";
    let span_line = |line: u32, start_byte: usize, end_byte: usize| Span {
        file: file.to_string(),
        start_byte,
        end_byte,
        start_line: line,
        start_col: 1,
        end_line: line,
        end_col: (end_byte.saturating_sub(start_byte) as u32).max(1),
    };
    let ops = vec![
        // Safe Assign + lowered Compare on same span: `ok = signal is not None and signal.severity == "high"`.
        UirOp::Assign {
            target: "ok".to_string(),
            value_expr: "signal is not None and signal.severity == \"high\"".to_string(),
            source_vars: vec!["signal".to_string()],
            is_decl: true,
            is_mut: true,
            span: span_line(2, 10, 62),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "signal.severity".to_string(),
            rhs: "\"high\"".to_string(),
            span: span_line(2, 39, 62),
        },
        // Safe `or` guard: `bad = signal is None or signal.severity == "high"`.
        UirOp::Assign {
            target: "bad".to_string(),
            value_expr: "signal is None or signal.severity == \"high\"".to_string(),
            source_vars: vec!["signal".to_string()],
            is_decl: true,
            is_mut: true,
            span: span_line(3, 70, 118),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "signal.severity".to_string(),
            rhs: "\"high\"".to_string(),
            span: span_line(3, 96, 118),
        },
        // Disjoint statement on same line must NOT inherit the previous guard.
        UirOp::Assign {
            target: "leak".to_string(),
            value_expr: "signal.kind".to_string(),
            source_vars: vec!["signal".to_string()],
            is_decl: true,
            is_mut: true,
            span: span_line(3, 120, 140),
        },
        // Reversed `and` order MUST still fire (deref occurs before guard).
        UirOp::Assign {
            target: "rev".to_string(),
            value_expr: "signal.severity == \"high\" and signal is not None".to_string(),
            source_vars: vec!["signal".to_string()],
            is_decl: true,
            is_mut: true,
            span: span_line(4, 150, 204),
        },
        // `is not None or signal.severity` MUST still fire (RHS runs when signal is None).
        UirOp::Assign {
            target: "wrong_or".to_string(),
            value_expr: "signal is not None or signal.severity == \"high\"".to_string(),
            source_vars: vec!["signal".to_string()],
            is_decl: true,
            is_mut: true,
            span: span_line(5, 210, 265),
        },
        // Safe Return + lowered Compare.
        UirOp::Return {
            expr: Some("signal is not None and signal.severity == \"high\"".to_string()),
            span: span_line(6, 270, 326),
        },
        UirOp::Compare {
            op: "==".to_string(),
            lhs: "signal.severity".to_string(),
            rhs: "\"high\"".to_string(),
            span: span_line(6, 303, 326),
        },
    ];

    let module = make_module(
        file,
        Language::Python,
        "check_signal",
        vec![make_param("signal", None, Some("None"), file)],
        None,
        ops,
    );
    let findings = analyze_module_invariants(&module, &empty_effects(), MAX_WIDENING_ITERS);
    let hit_lines: Vec<u32> = findings
        .iter()
        .filter(|f| f.rule_id == RULE_NULL_DEREF)
        .map(|f| f.span.start_line)
        .collect();
    assert_eq!(hit_lines, vec![3, 4, 5], "findings: {findings:#?}");
}

#[test]
fn module_const_non_empty_collections_suppress_div_by_zero_fp_only_when_immutable() {
    let file = "demo.py";
    let fn_ops_start = 7usize;
    let ops = vec![
        // Module-level immutable non-empty constants.
        UirOp::Assign {
            target: "_SPINNER".to_string(),
            value_expr: "[\"|\", \"/\", \"-\", \"\\\\\"]".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 1),
        },
        UirOp::Assign {
            target: "_MODES".to_string(),
            value_expr: "(\"a\", \"b\", \"c\")".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 2),
        },
        UirOp::Assign {
            target: "_CHARS".to_string(),
            value_expr: "\"|/-\"".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 3),
        },
        UirOp::Assign {
            target: "_MAP".to_string(),
            value_expr: "{\"k\": \"v\"}".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 4),
        },
        // Mutable module list (mutated inside function) MUST still trigger INV-DIV-001.
        UirOp::Assign {
            target: "_MUTABLE".to_string(),
            value_expr: "[\"x\"]".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: Span::synthetic(file, 5),
        },
        // Empty constant MUST still trigger INV-DIV-001.
        UirOp::Assign {
            target: "_EMPTY".to_string(),
            value_expr: "[]".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: false,
            span: Span::synthetic(file, 6),
        },
        // Placeholder top-level op boundary.
        UirOp::StringLit {
            value: String::new(),
            is_format: false,
            is_raw: false,
            span: Span::synthetic(file, 7),
        },
        // Function ops (indices 7..14).
        UirOp::BinOp {
            op: "%".to_string(),
            lhs: "index".to_string(),
            rhs: "len(_SPINNER)".to_string(),
            result_var: None,
            span: Span::synthetic(file, 10),
        },
        UirOp::BinOp {
            op: "%".to_string(),
            lhs: "index".to_string(),
            rhs: "len(_MODES)".to_string(),
            result_var: None,
            span: Span::synthetic(file, 11),
        },
        UirOp::BinOp {
            op: "%".to_string(),
            lhs: "index".to_string(),
            rhs: "len(_CHARS)".to_string(),
            result_var: None,
            span: Span::synthetic(file, 12),
        },
        UirOp::BinOp {
            op: "%".to_string(),
            lhs: "index".to_string(),
            rhs: "len(_MAP)".to_string(),
            result_var: None,
            span: Span::synthetic(file, 13),
        },
        UirOp::Call {
            callee: "_MUTABLE.pop".to_string(),
            receiver: Some("_MUTABLE".to_string()),
            args: Vec::new(),
            kwargs: Vec::new(),
            result_var: None,
            is_method: true,
            span: Span::synthetic(file, 14),
        },
        UirOp::BinOp {
            op: "%".to_string(),
            lhs: "index".to_string(),
            rhs: "len(_MUTABLE)".to_string(),
            result_var: None,
            span: Span::synthetic(file, 15),
        },
        UirOp::BinOp {
            op: "%".to_string(),
            lhs: "index".to_string(),
            rhs: "len(_EMPTY)".to_string(),
            result_var: None,
            span: Span::synthetic(file, 16),
        },
    ];
    let op_end = ops.len();
    let func = UirFunction {
        name: "spin".to_string(),
        qualified_name: "spin".to_string(),
        sym_id: SymId(1),
        file: file.to_string(),
        language: Language::Python,
        span: Span::synthetic(file, 9),
        params: vec![make_param("index", None, None, file)],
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
        sloc: 8,
        op_start: fn_ops_start,
        op_end,
        has_docstring: false,
        body_hash: "0".repeat(16),
    };
    let module = UirModule {
        file_id: FileId(1),
        path: file.to_string(),
        language: Language::Python,
        sha256: "0".repeat(64),
        sloc: 16,
        blank_lines: 0,
        comment_lines: 0,
        imports: Vec::new(),
        type_defs: Vec::new(),
        functions: vec![func],
        ops,
        suppressions: Vec::new(),
        diagnostics: Vec::new(),
        tokens: Vec::new(),
        max_nesting_depth: 1,
    };

    let findings = analyze_module_invariants(&module, &empty_effects(), MAX_WIDENING_ITERS);
    let div_lines: Vec<u32> = findings
        .iter()
        .filter(|f| f.rule_id == RULE_DIV_BY_ZERO)
        .map(|f| f.span.start_line)
        .collect();
    assert_eq!(div_lines, vec![15, 16], "findings: {findings:#?}");
}
