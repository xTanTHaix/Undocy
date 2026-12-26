//! Unit tests for `ur-clones`.

use ur_core::{
    CloneCluster, CloneConfig, CloneMember, FileId, Language, NormalizedToken, ScopeKind, Span,
    SymId, UirFunction, UirModule, UirOp, UirParam, WorkspaceIr,
};

use crate::normalize::{AlphaRenamer, format_var_bytes, normalize_raw_token};
use crate::winnow::{jaccard_similarity_sorted, winnow_shingles_into};
use crate::{
    CRATE_VERSION, FunctionCloneCandidate, cluster_clone_candidates, detect_clones,
    extract_module_clone_candidates, filter_clone_clusters, jaccard_similarity,
    normalize_function_tokens, winnow_shingles,
};

fn make_tokens(
    file: &str,
    start_byte: usize,
    start_line: u32,
    raw: &[&str],
) -> (Vec<NormalizedToken>, usize) {
    let mut cursor = start_byte;
    let mut tokens = Vec::with_capacity(raw.len());
    for (idx, &text) in raw.iter().enumerate() {
        let end = cursor + text.len();
        tokens.push(NormalizedToken {
            token: text.to_string(),
            span: Span {
                file: file.to_string(),
                start_byte: cursor,
                end_byte: end,
                start_line: start_line + (idx as u32 / 8),
                start_col: 1 + (idx as u32 % 8),
                end_line: start_line + (idx as u32 / 8),
                end_col: 1 + (idx as u32 % 8) + text.len() as u32,
            },
        });
        cursor = end + 1;
    }
    (tokens, cursor)
}

fn make_function(
    file: &str,
    name: &str,
    language: Language,
    sym_id: u32,
    byte_range: (usize, usize),
    start_line: u32,
    op_range: (usize, usize),
) -> UirFunction {
    let (start_byte, end_byte) = byte_range;
    let (op_start, op_end) = op_range;
    UirFunction {
        name: name.to_string(),
        qualified_name: format!("{file}::{name}"),
        sym_id: SymId(sym_id),
        file: file.to_string(),
        language,
        span: Span {
            file: file.to_string(),
            start_byte,
            end_byte,
            start_line,
            start_col: 1,
            end_line: start_line + 10,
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
        cognitive_complexity: 2,
        cyclomatic_complexity: 2,
        max_nesting_depth: 1,
        sloc: 8,
        op_start,
        op_end,
        has_docstring: false,
        body_hash: String::new(),
    }
}

fn make_module(
    file_id: u32,
    path: &str,
    language: Language,
    functions: Vec<UirFunction>,
    ops: Vec<UirOp>,
    tokens: Vec<NormalizedToken>,
) -> UirModule {
    UirModule {
        file_id: FileId(file_id),
        path: path.to_string(),
        language,
        sha256: "0".repeat(64),
        sloc: 20,
        blank_lines: 2,
        comment_lines: 1,
        imports: Vec::new(),
        type_defs: Vec::new(),
        functions,
        ops,
        suppressions: Vec::new(),
        diagnostics: Vec::new(),
        tokens,
        max_nesting_depth: 2,
    }
}

const RUST_CLONE_A: &[&str] = &[
    "fn",
    "compute_invoice_total",
    "(",
    "prices",
    ",",
    "tax_rate",
    ",",
    "label",
    ")",
    "{",
    "let",
    "mut",
    "subtotal",
    "=",
    "0",
    ";",
    "for",
    "item",
    "in",
    "prices",
    "{",
    "if",
    "item",
    ">",
    "0",
    "{",
    "subtotal",
    "=",
    "subtotal",
    "+",
    "item",
    ";",
    "}",
    "}",
    "let",
    "tag",
    "=",
    "\"invoice\"",
    ";",
    "let",
    "total",
    "=",
    "subtotal",
    "*",
    "tax_rate",
    "+",
    "10",
    ";",
    "return",
    "total",
    ";",
    "}",
];

const RUST_CLONE_B: &[&str] = &[
    "fn",
    "calc_order_amount",
    "(",
    "costs",
    ",",
    "vat_pct",
    ",",
    "title",
    ")",
    "{",
    "let",
    "mut",
    "running_sum",
    "=",
    "99",
    ";",
    "for",
    "entry",
    "in",
    "costs",
    "{",
    "if",
    "entry",
    ">",
    "5",
    "{",
    "running_sum",
    "=",
    "running_sum",
    "+",
    "entry",
    ";",
    "}",
    "}",
    "let",
    "note",
    "=",
    "\"receipt\"",
    ";",
    "let",
    "grand",
    "=",
    "running_sum",
    "*",
    "vat_pct",
    "+",
    "42",
    ";",
    "return",
    "grand",
    ";",
    "}",
];

const RUST_CLONE_C: &[&str] = &[
    "fn",
    "tally_cart_balance",
    "(",
    "lines",
    ",",
    "fee_mult",
    ",",
    "caption",
    ")",
    "{",
    "let",
    "mut",
    "acc",
    "=",
    "1",
    ";",
    "for",
    "amount",
    "in",
    "lines",
    "{",
    "if",
    "amount",
    ">",
    "3",
    "{",
    "acc",
    "=",
    "acc",
    "+",
    "amount",
    ";",
    "}",
    "}",
    "let",
    "prefix",
    "=",
    "\"cart\"",
    ";",
    "let",
    "result",
    "=",
    "acc",
    "*",
    "fee_mult",
    "+",
    "7",
    ";",
    "return",
    "result",
    ";",
    "}",
];

const RUST_UNRELATED: &[&str] = &[
    "fn",
    "parse_header_flag",
    "(",
    "raw_text",
    ")",
    "{",
    "match",
    "raw_text",
    "{",
    "\"alpha\"",
    "=>",
    "true",
    ",",
    "\"beta\"",
    "=>",
    "false",
    ",",
    "_",
    "=>",
    "false",
    ",",
    "}",
    "while",
    "check",
    "(",
    ")",
    "&&",
    "ready",
    "{",
    "break",
    ";",
    "}",
    "}",
];

#[test]
fn crate_version_is_populated() {
    assert!(!CRATE_VERSION.is_empty());
}

#[test]
fn detects_type_2_renamed_clone_pair() {
    let mut ir = WorkspaceIr::new("repo");
    let (toks_a, end_a) = make_tokens("src/billing.rs", 0, 1, RUST_CLONE_A);
    let (toks_b, end_b) = make_tokens("src/billing.rs", end_a + 10, 20, RUST_CLONE_B);
    let fn_a = make_function(
        "src/billing.rs",
        "compute_invoice_total",
        Language::Rust,
        1,
        (0, end_a),
        1,
        (0, 0),
    );
    let fn_b = make_function(
        "src/billing.rs",
        "calc_order_amount",
        Language::Rust,
        2,
        (end_a + 10, end_b),
        20,
        (0, 0),
    );
    let mut all_toks = toks_a;
    all_toks.extend(toks_b);
    ir.insert_module(make_module(
        1,
        "src/billing.rs",
        Language::Rust,
        vec![fn_a, fn_b],
        Vec::new(),
        all_toks,
    ));

    let cfg = CloneConfig::default();
    let clusters = detect_clones(&ir, &cfg);
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].cluster_id, "CL1");
    assert!(
        clusters[0].similarity >= 0.85,
        "expected similarity >= 0.85, got {}",
        clusters[0].similarity
    );
    assert_eq!(clusters[0].similarity, 1.0);
    assert_eq!(clusters[0].members.len(), 2);
    assert_eq!(clusters[0].members[0].function, "compute_invoice_total");
    assert_eq!(clusters[0].members[1].function, "calc_order_amount");
    assert_eq!(clusters[0].members[0].token_count, RUST_CLONE_A.len());
}

#[test]
fn unrelated_functions_yield_zero_clones() {
    let mut ir = WorkspaceIr::new("repo");
    let (toks_a, end_a) = make_tokens("src/a.rs", 0, 1, RUST_CLONE_A);
    let (toks_b, end_b) = make_tokens("src/b.rs", 0, 1, RUST_UNRELATED);
    let fn_a = make_function(
        "src/a.rs",
        "compute_invoice_total",
        Language::Rust,
        1,
        (0, end_a),
        1,
        (0, 0),
    );
    let fn_b = make_function(
        "src/b.rs",
        "parse_header_flag",
        Language::Rust,
        2,
        (0, end_b),
        1,
        (0, 0),
    );

    ir.insert_module(make_module(
        1,
        "src/a.rs",
        Language::Rust,
        vec![fn_a],
        Vec::new(),
        toks_a,
    ));
    ir.insert_module(make_module(
        2,
        "src/b.rs",
        Language::Rust,
        vec![fn_b],
        Vec::new(),
        toks_b,
    ));

    let clusters = detect_clones(&ir, &CloneConfig::default());
    assert!(clusters.is_empty());
}

#[test]
fn tiny_boilerplate_functions_are_skipped() {
    let tiny_a = &["fn", "get_a", "(", "self", ")", "{", "self", ".", "a", "}"];
    let tiny_b = &["fn", "get_b", "(", "self", ")", "{", "self", ".", "b", "}"];
    assert!(tiny_a.len() < 16);

    let mut ir = WorkspaceIr::new("repo");
    let (toks_a, end_a) = make_tokens("src/a.rs", 0, 1, tiny_a);
    let (toks_b, end_b) = make_tokens("src/b.rs", 0, 1, tiny_b);
    let fn_a = make_function(
        "src/a.rs",
        "get_a",
        Language::Rust,
        1,
        (0, end_a),
        1,
        (0, 0),
    );
    let fn_b = make_function(
        "src/b.rs",
        "get_b",
        Language::Rust,
        2,
        (0, end_b),
        1,
        (0, 0),
    );

    ir.insert_module(make_module(
        1,
        "src/a.rs",
        Language::Rust,
        vec![fn_a],
        Vec::new(),
        toks_a,
    ));
    ir.insert_module(make_module(
        2,
        "src/b.rs",
        Language::Rust,
        vec![fn_b],
        Vec::new(),
        toks_b,
    ));

    let clusters = detect_clones(&ir, &CloneConfig::default());
    assert!(clusters.is_empty());
}

#[test]
fn three_way_clone_across_three_files_forms_one_cluster() {
    let mut ir = WorkspaceIr::new("repo");
    let (toks_a, end_a) = make_tokens("src/one.rs", 0, 5, RUST_CLONE_A);
    let (toks_b, end_b) = make_tokens("src/two.rs", 0, 10, RUST_CLONE_B);
    let (toks_c, end_c) = make_tokens("src/three.rs", 0, 15, RUST_CLONE_C);

    ir.insert_module(make_module(
        1,
        "src/one.rs",
        Language::Rust,
        vec![make_function(
            "src/one.rs",
            "compute_invoice_total",
            Language::Rust,
            1,
            (0, end_a),
            5,
            (0, 0),
        )],
        Vec::new(),
        toks_a,
    ));
    ir.insert_module(make_module(
        2,
        "src/two.rs",
        Language::Rust,
        vec![make_function(
            "src/two.rs",
            "calc_order_amount",
            Language::Rust,
            2,
            (0, end_b),
            10,
            (0, 0),
        )],
        Vec::new(),
        toks_b,
    ));
    ir.insert_module(make_module(
        3,
        "src/three.rs",
        Language::Rust,
        vec![make_function(
            "src/three.rs",
            "tally_cart_balance",
            Language::Rust,
            3,
            (0, end_c),
            15,
            (0, 0),
        )],
        Vec::new(),
        toks_c,
    ));

    let clusters = detect_clones(&ir, &CloneConfig::default());
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].cluster_id, "CL1");
    assert_eq!(clusters[0].members.len(), 3);
    assert_eq!(clusters[0].similarity, 1.0);
    let files: Vec<&str> = clusters[0]
        .members
        .iter()
        .map(|m| m.file.as_str())
        .collect();
    assert_eq!(files, vec!["src/one.rs", "src/three.rs", "src/two.rs"]);
}

#[test]
fn output_is_deterministic_regardless_of_module_insertion_order() {
    let build_ir = |reverse: bool| {
        let mut ir = WorkspaceIr::new("repo");
        let (toks_a, end_a) = make_tokens("src/a.rs", 0, 1, RUST_CLONE_A);
        let (toks_b, end_b) = make_tokens("src/b.rs", 0, 1, RUST_CLONE_B);
        let (toks_c, end_c) = make_tokens("src/c.rs", 0, 1, RUST_CLONE_C);

        let mod_a = make_module(
            1,
            "src/a.rs",
            Language::Rust,
            vec![make_function(
                "src/a.rs",
                "compute_invoice_total",
                Language::Rust,
                1,
                (0, end_a),
                1,
                (0, 0),
            )],
            Vec::new(),
            toks_a,
        );
        let mod_b = make_module(
            2,
            "src/b.rs",
            Language::Rust,
            vec![make_function(
                "src/b.rs",
                "calc_order_amount",
                Language::Rust,
                2,
                (0, end_b),
                1,
                (0, 0),
            )],
            Vec::new(),
            toks_b,
        );
        let mod_c = make_module(
            3,
            "src/c.rs",
            Language::Rust,
            vec![make_function(
                "src/c.rs",
                "tally_cart_balance",
                Language::Rust,
                3,
                (0, end_c),
                1,
                (0, 0),
            )],
            Vec::new(),
            toks_c,
        );

        let modules = if reverse {
            vec![mod_c, mod_b, mod_a]
        } else {
            vec![mod_a, mod_b, mod_c]
        };
        for m in modules {
            ir.insert_module(m);
        }
        ir
    };

    let cfg = CloneConfig::default();
    let forward = detect_clones(&build_ir(false), &cfg);
    let backward = detect_clones(&build_ir(true), &cfg);
    assert_eq!(forward, backward);
}

#[test]
fn filter_clone_clusters_respects_similarity_and_limit() {
    let make_cluster = |id: &str, sim: f64| CloneCluster {
        cluster_id: id.to_string(),
        similarity: sim,
        members: vec![CloneMember {
            file: "src/a.rs".to_string(),
            function: "f".to_string(),
            span: Span::synthetic("src/a.rs", 1),
            token_count: 20,
        }],
    };
    let clusters = vec![
        make_cluster("CL1", 0.99),
        make_cluster("CL2", 0.90),
        make_cluster("CL3", 0.85),
        make_cluster("CL4", 0.72),
    ];

    let filtered = filter_clone_clusters(&clusters, 0.85, 2);
    let ids: Vec<&str> = filtered.iter().map(|c| c.cluster_id.as_str()).collect();
    assert_eq!(ids, vec!["CL1", "CL2"]);

    let all_above = filter_clone_clusters(&clusters, 0.85, 10);
    assert_eq!(all_above.len(), 3);
    assert!(filter_clone_clusters(&clusters, 0.85, 0).is_empty());
    assert!(filter_clone_clusters(&clusters, f64::NAN, 5).is_empty());
}

#[test]
fn winnowing_reduces_shingle_count_compared_to_raw_k_grams() {
    let mut raw: Vec<String> = Vec::new();
    for i in 0..80 {
        raw.push(format!("tok_{i}"));
    }
    let raw_grams = winnow_shingles(&raw, 5, 1);
    let winnowed = winnow_shingles(&raw, 5, 4);

    assert_eq!(raw_grams.len(), raw.len() - 5 + 1);
    assert!(!winnowed.is_empty());
    assert!(
        winnowed.len() < raw_grams.len(),
        "expected winnowed ({}) < raw ({})",
        winnowed.len(),
        raw_grams.len()
    );
}

#[test]
fn fallback_flattens_function_ops_when_module_tokens_empty() {
    let build_ops = |file: &str, lhs: &str, rhs: &str, acc: &str, limit: &str, msg: &str| {
        let sp = Span::synthetic(file, 1);
        vec![
            UirOp::ScopeEnter {
                kind: ScopeKind::Function,
                depth: 1,
                label: None,
                span: sp.clone(),
            },
            UirOp::Assign {
                target: acc.to_string(),
                value_expr: "0".to_string(),
                source_vars: Vec::new(),
                is_decl: true,
                is_mut: true,
                span: sp.clone(),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Loop,
                depth: 2,
                label: None,
                span: sp.clone(),
            },
            UirOp::Compare {
                op: ">".to_string(),
                lhs: lhs.to_string(),
                rhs: limit.to_string(),
                span: sp.clone(),
            },
            UirOp::BinOp {
                op: "+".to_string(),
                lhs: acc.to_string(),
                rhs: rhs.to_string(),
                result_var: Some(acc.to_string()),
                span: sp.clone(),
            },
            UirOp::Call {
                callee: "log_event".to_string(),
                receiver: None,
                args: vec![msg.to_string()],
                kwargs: Vec::new(),
                result_var: None,
                is_method: false,
                span: sp.clone(),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Loop,
                depth: 2,
                span: sp.clone(),
            },
            UirOp::Return {
                expr: Some(acc.to_string()),
                span: sp.clone(),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Function,
                depth: 1,
                span: sp,
            },
        ]
    };

    let mut ir = WorkspaceIr::new("repo");
    let ops_a = build_ops("src/x.py", "item", "item", "total", "10", "\"ok_a\"");
    let ops_b = build_ops("src/y.py", "elem", "elem", "sum_val", "99", "\"ok_b\"");

    let mut fn_a = make_function(
        "src/x.py",
        "process_a",
        Language::Python,
        1,
        (0, 0),
        1,
        (0, ops_a.len()),
    );
    fn_a.params.push(UirParam {
        name: "items".to_string(),
        type_hint: None,
        default_value: None,
        is_mut: false,
        is_self: false,
        is_variadic: false,
        span: Span::synthetic("src/x.py", 1),
    });
    let mut fn_b = make_function(
        "src/y.py",
        "process_b",
        Language::Python,
        2,
        (0, 0),
        1,
        (0, ops_b.len()),
    );
    fn_b.params.push(UirParam {
        name: "records".to_string(),
        type_hint: None,
        default_value: None,
        is_mut: false,
        is_self: false,
        is_variadic: false,
        span: Span::synthetic("src/y.py", 1),
    });

    ir.insert_module(make_module(
        1,
        "src/x.py",
        Language::Python,
        vec![fn_a],
        ops_a,
        Vec::new(),
    ));
    ir.insert_module(make_module(
        2,
        "src/y.py",
        Language::Python,
        vec![fn_b],
        ops_b,
        Vec::new(),
    ));

    let clusters = detect_clones(&ir, &CloneConfig::default());
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].similarity, 1.0);
    assert_eq!(clusters[0].members.len(), 2);
}

#[test]
fn normalize_handles_comments_raw_idents_lifetimes_and_python_fstrings() {
    let rust_raw: Vec<String> = [
        "// note",
        "let",
        "'a",
        "r#type",
        "=",
        "r#\"hello\"#",
        ";",
        "let",
        "c",
        "=",
        "'z'",
        ";",
        "123",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let norm_rs = normalize_function_tokens(&rust_raw, Language::Rust);
    assert_eq!(
        norm_rs,
        vec![
            "let", "'a", "$V0", "=", "$STR", ";", "let", "$V1", "=", "$STR", ";", "$NUM",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>()
    );

    // Note: `"'a"` is treated as a lifetime (not closed with `'`), so keep intact.
    let rust_life: Vec<String> = [
        "fn", "f", "<", "'a", ">", "(", "x", ":", "&", "'a", "str", ")",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let norm_life = normalize_function_tokens(&rust_life, Language::Rust);
    assert_eq!(norm_life[3], "'a");
    assert_eq!(norm_life[9], "'a");

    let py_raw: Vec<String> = [
        "# note",
        "def",
        "greet",
        "(",
        "name",
        ")",
        ":",
        "return",
        "f\"hi {name}\"",
        "+",
        "3.14",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let norm_py = normalize_function_tokens(&py_raw, Language::Python);
    assert_eq!(
        norm_py,
        vec![
            "def", "$V0", "(", "$V1", ")", ":", "return", "$STR", "+", "$NUM"
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>()
    );
}

#[test]
fn near_clone_cluster_sorting_and_ids() {
    // Pair 1: exact Type-2 clone (similarity 1.0) in src/z.rs -> CL1.
    // Pair 2: Type-3 near-clone (< 1.0, >= 0.65) in src/a.rs -> CL2.
    let base_long: Vec<&str> = vec![
        "fn",
        "pipeline_alpha",
        "(",
        "items",
        ",",
        "factor",
        ",",
        "offset",
        ")",
        "{",
        "let",
        "mut",
        "acc",
        "=",
        "0",
        ";",
        "for",
        "row",
        "in",
        "items",
        "{",
        "if",
        "row",
        ">",
        "0",
        "{",
        "acc",
        "=",
        "acc",
        "+",
        "row",
        "*",
        "factor",
        ";",
        "}",
        "}",
        "let",
        "scaled",
        "=",
        "acc",
        "+",
        "offset",
        ";",
        "if",
        "scaled",
        ">",
        "100",
        "{",
        "return",
        "100",
        ";",
        "}",
        "let",
        "msg",
        "=",
        "\"done\"",
        ";",
        "log",
        "(",
        "msg",
        ")",
        ";",
        "return",
        "scaled",
        ";",
        "}",
    ];
    let mut near_long = base_long.clone();
    // Append one extra call statement before the closing brace so Jaccard is high but < 1.0.
    let insert_at = near_long.len() - 1;
    near_long.splice(insert_at..insert_at, ["bump", "(", ")", ";"]);

    let mut ir = WorkspaceIr::new("repo");
    let (toks_a1, end_a1) = make_tokens("src/a.rs", 0, 1, &base_long);
    let (toks_a2, end_a2) = make_tokens("src/a.rs", end_a1 + 8, 20, &near_long);
    let mut a_toks = toks_a1;
    a_toks.extend(toks_a2);
    ir.insert_module(make_module(
        1,
        "src/a.rs",
        Language::Rust,
        vec![
            make_function(
                "src/a.rs",
                "near_one",
                Language::Rust,
                1,
                (0, end_a1),
                1,
                (0, 0),
            ),
            make_function(
                "src/a.rs",
                "near_two",
                Language::Rust,
                2,
                (end_a1 + 8, end_a2),
                20,
                (0, 0),
            ),
        ],
        Vec::new(),
        a_toks,
    ));

    let (toks_z1, end_z1) = make_tokens("src/z.rs", 0, 1, RUST_CLONE_A);
    let (toks_z2, end_z2) = make_tokens("src/z.rs", end_z1 + 8, 20, RUST_CLONE_B);
    let mut z_toks = toks_z1;
    z_toks.extend(toks_z2);
    ir.insert_module(make_module(
        2,
        "src/z.rs",
        Language::Rust,
        vec![
            make_function(
                "src/z.rs",
                "exact_one",
                Language::Rust,
                3,
                (0, end_z1),
                1,
                (0, 0),
            ),
            make_function(
                "src/z.rs",
                "exact_two",
                Language::Rust,
                4,
                (end_z1 + 8, end_z2),
                20,
                (0, 0),
            ),
        ],
        Vec::new(),
        z_toks,
    ));

    let cfg = CloneConfig {
        min_similarity: 0.65,
        ..CloneConfig::default()
    };
    let clusters = detect_clones(&ir, &cfg);
    assert_eq!(clusters.len(), 2);
    assert_eq!(clusters[0].cluster_id, "CL1");
    assert_eq!(clusters[0].similarity, 1.0);
    assert_eq!(clusters[0].members[0].file, "src/z.rs");
    assert_eq!(clusters[1].cluster_id, "CL2");
    assert!(clusters[1].similarity >= 0.65 && clusters[1].similarity < 1.0);
    assert_eq!(clusters[1].members[0].file, "src/a.rs");
}

#[test]
fn jaccard_and_invalid_config_edge_cases() {
    let empty_a = std::collections::BTreeSet::new();
    let empty_b = std::collections::BTreeSet::new();
    assert_eq!(jaccard_similarity(&empty_a, &empty_b), 0.0);

    let set_a: std::collections::BTreeSet<u64> = [1, 2, 3, 4].into_iter().collect();
    let set_b: std::collections::BTreeSet<u64> = [3, 4, 5, 6].into_iter().collect();
    assert!((jaccard_similarity(&set_a, &set_b) - (2.0 / 6.0)).abs() < 1e-12);

    let ir = WorkspaceIr::new("repo");
    let bad_cfg = CloneConfig {
        k_gram: 0,
        ..CloneConfig::default()
    };
    assert!(detect_clones(&ir, &bad_cfg).is_empty());

    let bad_bands = CloneConfig {
        num_hashes: 4,
        num_bands: 8,
        ..CloneConfig::default()
    };
    assert!(detect_clones(&ir, &bad_bands).is_empty());
}

#[test]
fn massive_exact_duplicate_functions_cluster_cleanly() {
    let mut ir = WorkspaceIr::new("repo");
    let mut tokens = Vec::new();
    let mut functions = Vec::new();
    let mut cursor = 0usize;

    for i in 0..160u32 {
        let (toks, end) = make_tokens("src/gen.rs", cursor, i * 10 + 1, RUST_CLONE_A);
        functions.push(make_function(
            "src/gen.rs",
            &format!("dup_{i}"),
            Language::Rust,
            i + 1,
            (cursor, end),
            i * 10 + 1,
            (0, 0),
        ));
        tokens.extend(toks);
        cursor = end + 4;
    }

    ir.insert_module(make_module(
        1,
        "src/gen.rs",
        Language::Rust,
        functions,
        Vec::new(),
        tokens,
    ));

    let clusters = detect_clones(&ir, &CloneConfig::default());
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].members.len(), 160);
    assert_eq!(clusters[0].similarity, 1.0);
}

#[test]
fn extract_and_cluster_matches_detect_clones_identically() {
    let mut base_near: Vec<&str> = RUST_CLONE_A.to_vec();
    let mut variant_near: Vec<&str> = RUST_CLONE_B.to_vec();
    let insert_at = variant_near.len() - 1;
    variant_near.splice(insert_at..insert_at, ["bump", "(", ")", ";"]);
    base_near.insert(1, "extra_a");
    base_near.remove(1);

    let (toks_a, end_a) = make_tokens("src/a.rs", 0, 1, &base_near);
    let (toks_b, end_b) = make_tokens("src/b.rs", 0, 1, RUST_CLONE_C);
    let (toks_c, end_c) = make_tokens("src/c.rs", 0, 1, &variant_near);
    let (toks_u, end_u) = make_tokens("src/u.rs", 0, 1, RUST_UNRELATED);

    let mod_a = make_module(
        1,
        "src/a.rs",
        Language::Rust,
        vec![make_function(
            "src/a.rs",
            "fn_a",
            Language::Rust,
            1,
            (0, end_a),
            1,
            (0, 0),
        )],
        Vec::new(),
        toks_a,
    );
    let mod_b = make_module(
        2,
        "src/b.rs",
        Language::Rust,
        vec![make_function(
            "src/b.rs",
            "fn_b",
            Language::Rust,
            2,
            (0, end_b),
            1,
            (0, 0),
        )],
        Vec::new(),
        toks_b,
    );
    let mod_c = make_module(
        3,
        "src/c.rs",
        Language::Rust,
        vec![make_function(
            "src/c.rs",
            "fn_c",
            Language::Rust,
            3,
            (0, end_c),
            1,
            (0, 0),
        )],
        Vec::new(),
        toks_c,
    );
    let mod_u = make_module(
        4,
        "src/u.rs",
        Language::Rust,
        vec![make_function(
            "src/u.rs",
            "fn_u",
            Language::Rust,
            4,
            (0, end_u),
            1,
            (0, 0),
        )],
        Vec::new(),
        toks_u,
    );

    let sp_fb = Span::synthetic("src/fb.py", 1);
    let fb_ops = vec![
        UirOp::ScopeEnter {
            kind: ScopeKind::Function,
            depth: 1,
            label: None,
            span: sp_fb.clone(),
        },
        UirOp::Assign {
            target: "acc".to_string(),
            value_expr: "0".to_string(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut: true,
            span: sp_fb.clone(),
        },
        UirOp::BinOp {
            op: "+".to_string(),
            lhs: "acc".to_string(),
            rhs: "1".to_string(),
            result_var: Some("acc".to_string()),
            span: sp_fb.clone(),
        },
        UirOp::Call {
            callee: "transform".to_string(),
            receiver: None,
            args: vec!["acc".to_string(), "2".to_string()],
            kwargs: Vec::new(),
            result_var: Some("acc".to_string()),
            is_method: false,
            span: sp_fb.clone(),
        },
        UirOp::Call {
            callee: "emit".to_string(),
            receiver: None,
            args: vec!["acc".to_string(), "1".to_string()],
            kwargs: Vec::new(),
            result_var: None,
            is_method: false,
            span: sp_fb.clone(),
        },
        UirOp::Return {
            expr: Some("acc".to_string()),
            span: sp_fb.clone(),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::Function,
            depth: 1,
            span: sp_fb,
        },
    ];
    let mod_fb1 = make_module(
        5,
        "src/fb1.py",
        Language::Python,
        vec![make_function(
            "src/fb1.py",
            "fb_one",
            Language::Python,
            5,
            (0, 0),
            1,
            (0, fb_ops.len()),
        )],
        fb_ops.clone(),
        Vec::new(),
    );
    let mod_fb2 = make_module(
        6,
        "src/fb2.py",
        Language::Python,
        vec![make_function(
            "src/fb2.py",
            "fb_two",
            Language::Python,
            6,
            (0, 0),
            1,
            (0, fb_ops.len()),
        )],
        fb_ops,
        Vec::new(),
    );

    let modules = vec![mod_a, mod_b, mod_c, mod_u, mod_fb1, mod_fb2];
    let cfg = CloneConfig {
        min_similarity: 0.65,
        ..CloneConfig::default()
    };

    // Extract per module in reverse order and drop modules before clustering.
    let mut extracted = Vec::new();
    for module in modules.iter().rev() {
        extracted.extend(extract_module_clone_candidates(module, &cfg));
    }
    let split_clusters = cluster_clone_candidates(extracted, &cfg);

    let mut ir = WorkspaceIr::new("repo");
    for module in modules {
        ir.insert_module(module);
    }
    let direct_clusters = detect_clones(&ir, &cfg);

    assert_eq!(split_clusters, direct_clusters);
    assert!(split_clusters.len() >= 2);
}

#[test]
fn handles_unsorted_tokens_nested_functions_overlapping_tokens_and_comment_only_spans() {
    // 1. Nested & unsorted functions plus an overlapping token that extends past end_byte.
    let (toks_outer_head, end_head) = make_tokens("src/nested.rs", 0, 1, RUST_CLONE_A);
    let (toks_inner, end_inner) = make_tokens("src/nested.rs", end_head + 1, 20, RUST_CLONE_B);
    let (toks_adj, end_adj) = make_tokens("src/nested.rs", end_inner, 40, RUST_CLONE_C);

    let mut all_toks = toks_outer_head;
    // Inject a token starting inside inner but ending after inner.end_byte, followed by valid tokens.
    let mut toks_with_overlap = Vec::new();
    toks_with_overlap.push(NormalizedToken {
        token: "overlap_ignored".to_string(),
        span: Span {
            file: "src/nested.rs".to_string(),
            start_byte: end_head + 1,
            end_byte: end_inner + 500,
            start_line: 20,
            start_col: 1,
            end_line: 99,
            end_col: 1,
        },
    });
    toks_with_overlap.extend(toks_inner);
    all_toks.extend(toks_with_overlap);
    all_toks.extend(toks_adj);

    let fn_inner = make_function(
        "src/nested.rs",
        "inner_fn",
        Language::Rust,
        1,
        (end_head + 1, end_inner),
        20,
        (0, 0),
    );
    let fn_head = make_function(
        "src/nested.rs",
        "head_fn",
        Language::Rust,
        2,
        (0, end_head),
        1,
        (0, 0),
    );
    // Adjacent function starts at exact `end_inner` (zero byte gap).
    let fn_adj = make_function(
        "src/nested.rs",
        "adj_fn",
        Language::Rust,
        3,
        (end_inner, end_adj),
        40,
        (0, 0),
    );

    let cfg = CloneConfig::default();
    let sorted_mod = make_module(
        1,
        "src/nested.rs",
        Language::Rust,
        vec![fn_inner.clone(), fn_head.clone(), fn_adj.clone()],
        Vec::new(),
        all_toks.clone(),
    );
    let mut unsorted_toks = all_toks;
    unsorted_toks.reverse();
    let unsorted_mod = make_module(
        1,
        "src/nested.rs",
        Language::Rust,
        vec![fn_inner, fn_head, fn_adj],
        Vec::new(),
        unsorted_toks,
    );

    let cands_sorted = extract_module_clone_candidates(&sorted_mod, &cfg);
    let cands_unsorted = extract_module_clone_candidates(&unsorted_mod, &cfg);
    assert_eq!(cands_sorted.len(), 3);
    // Confirm the overlapping token extending past end_byte was excluded.
    let inner_cand = cands_sorted
        .iter()
        .find(|c| c.function == "inner_fn")
        .expect("inner_fn candidate must exist");
    assert_eq!(inner_cand.token_count, RUST_CLONE_B.len());
    assert_eq!(
        cluster_clone_candidates(cands_sorted, &cfg),
        cluster_clone_candidates(cands_unsorted, &cfg)
    );

    // 2. Comment-only raw span must NOT fall back to module.function_ops.
    let sp = Span::synthetic("src/comment.rs", 1);
    let comment_ops = vec![
        UirOp::ScopeEnter {
            kind: ScopeKind::Function,
            depth: 1,
            label: None,
            span: sp.clone(),
        },
        UirOp::Call {
            callee: "work".to_string(),
            receiver: None,
            args: vec!["a".to_string(), "b".to_string(), "c".to_string()],
            kwargs: Vec::new(),
            result_var: Some("r".to_string()),
            is_method: false,
            span: sp.clone(),
        },
        UirOp::Return {
            expr: Some("r".to_string()),
            span: sp.clone(),
        },
        UirOp::ScopeExit {
            kind: ScopeKind::Function,
            depth: 1,
            span: sp,
        },
    ];
    let (comment_toks, comment_end) = make_tokens("src/comment.rs", 0, 1, &["// only comment"]);
    let comment_mod = make_module(
        2,
        "src/comment.rs",
        Language::Rust,
        vec![make_function(
            "src/comment.rs",
            "comment_only",
            Language::Rust,
            10,
            (0, comment_end),
            1,
            (0, comment_ops.len()),
        )],
        comment_ops,
        comment_toks,
    );
    assert!(extract_module_clone_candidates(&comment_mod, &cfg).is_empty());
}

#[test]
fn borrowed_winnow_and_var_formatting_match_public_api_bit_for_bit() {
    let mut buf = [0u8; 22];
    for id in [0usize, 9, 10, 999, 1_234_567, usize::MAX] {
        let expected = format!("$V{id}");
        assert_eq!(format_var_bytes(id, &mut buf), expected.as_bytes());
    }

    // Exercise > 100 distinct identifiers so multi-digit `$V100`+ paths are hashed.
    let mut raw_tokens: Vec<String> = Vec::new();
    for i in 0..120usize {
        raw_tokens.push(format!("ident_{i}"));
        raw_tokens.push("=".to_string());
        raw_tokens.push(format!("{i}"));
        raw_tokens.push(";".to_string());
    }
    let normalized = normalize_function_tokens(&raw_tokens, Language::Rust);
    let public_shingles = winnow_shingles(&normalized, 5, 4);

    let mut renamer = AlphaRenamer::default();
    let borrowed: Vec<_> = raw_tokens
        .iter()
        .filter_map(|tok| normalize_raw_token(tok.as_str(), Language::Rust, &mut renamer))
        .collect();
    let mut hashes = Vec::new();
    let mut deque = std::collections::VecDeque::new();
    let mut picked = Vec::new();
    winnow_shingles_into(&borrowed, 5, 4, &mut hashes, &mut deque, &mut picked);
    let borrowed_set: std::collections::BTreeSet<u64> = picked.iter().copied().collect();

    assert_eq!(borrowed_set, public_shingles);
    assert_eq!(
        jaccard_similarity_sorted(&picked, &picked),
        jaccard_similarity(&public_shingles, &public_shingles)
    );
}

#[test]
fn near_duplicate_band_buckets_min_sim_one_and_unsorted_candidates() {
    let make_cand = |idx: usize, shingles: Vec<u64>| FunctionCloneCandidate {
        file: format!("src/f_{idx:03}.rs"),
        function: format!("fn_{idx:03}"),
        qualified_name: format!("src/f_{idx:03}.rs::fn_{idx:03}"),
        sym_id: idx as u32,
        span: Span::synthetic(format!("src/f_{idx:03}.rs"), 1),
        token_count: 64,
        shingles,
    };

    // Unsorted duplicate shingles passed externally must canonicalize identically.
    let sorted_pair = vec![
        make_cand(1, vec![1, 2, 3, 4, 5]),
        make_cand(2, vec![1, 2, 3, 4, 5]),
    ];
    let unsorted_pair = vec![
        make_cand(1, vec![5, 3, 1, 4, 2, 3, 1]),
        make_cand(2, vec![4, 5, 2, 1, 3, 5]),
    ];
    let cfg_exact = CloneConfig {
        min_similarity: 1.0,
        ..CloneConfig::default()
    };
    assert_eq!(
        cluster_clone_candidates(sorted_pair, &cfg_exact),
        cluster_clone_candidates(unsorted_pair, &cfg_exact)
    );

    // At min_similarity = 1.0, near clones are excluded while exact duplicates cluster.
    let mixed = vec![
        make_cand(1, (1..=20).collect()),
        make_cand(2, (1..=20).collect()),
        make_cand(3, (1..=19).chain(std::iter::once(999)).collect()),
    ];
    let exact_only = cluster_clone_candidates(mixed.clone(), &cfg_exact);
    assert_eq!(exact_only.len(), 1);
    assert_eq!(exact_only[0].members.len(), 2);
    assert_eq!(exact_only[0].similarity, 1.0);

    // Large near-duplicate band bucket clusters deterministically with exact Jaccard mean.
    let mut near_bucket = Vec::new();
    for i in 0..80usize {
        let mut s: Vec<u64> = (1..=24).collect();
        s.push(10_000 + i as u64);
        near_bucket.push(make_cand(i, s));
    }
    let cfg_near = CloneConfig {
        min_similarity: 0.85,
        ..CloneConfig::default()
    };
    let clusters_a = cluster_clone_candidates(near_bucket.clone(), &cfg_near);
    near_bucket.reverse();
    let clusters_b = cluster_clone_candidates(near_bucket, &cfg_near);
    assert_eq!(clusters_a, clusters_b);
    assert_eq!(clusters_a.len(), 1);
    assert_eq!(clusters_a[0].members.len(), 80);
    // Every pair shares 24 of 26 shingles: 24 / 26.
    assert!((clusters_a[0].similarity - (24.0 / 26.0)).abs() < 1e-12);
}
