//! Comprehensive unit tests for `ur-taint` lattice algebra, classifiers,
//! diamond branch merging, bounded loop fixed-point iteration, and trace output.

use ur_core::{
    FileId, Language, Pillar, SanitizerMask, ScopeKind, Severity, Span, SymId, TaintLevel,
    TaintStep, TypeKind, UirFunction, UirModule, UirOp, UirParam, WorkspaceIr,
};

use crate::{
    CRATE_VERSION, TaintState, analyze_module_taint, analyze_workspace_taint, classify_sanitizer,
    classify_sink, classify_source,
};

fn sp(file: &str, line: u32) -> Span {
    Span::synthetic(file, line)
}

fn make_module(path: &str, language: Language, func_name: &str, ops: Vec<UirOp>) -> UirModule {
    make_module_with_params(path, language, func_name, Vec::new(), ops)
}

fn make_module_with_params(
    path: &str,
    language: Language,
    func_name: &str,
    params: Vec<UirParam>,
    ops: Vec<UirOp>,
) -> UirModule {
    let op_end = ops.len();
    let func = UirFunction {
        name: func_name.to_string(),
        qualified_name: func_name.to_string(),
        sym_id: SymId(1),
        file: path.to_string(),
        language,
        span: sp(path, 1),
        params,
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
        sloc: op_end,
        op_start: 0,
        op_end,
        has_docstring: false,
        body_hash: "test".to_string(),
    };

    UirModule {
        file_id: FileId(1),
        path: path.to_string(),
        language,
        sha256: "test".to_string(),
        sloc: op_end,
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

fn assign(file: &str, line: u32, target: &str, value_expr: &str, source_vars: &[&str]) -> UirOp {
    UirOp::Assign {
        target: target.to_string(),
        value_expr: value_expr.to_string(),
        source_vars: source_vars.iter().map(|s| (*s).to_string()).collect(),
        is_decl: true,
        is_mut: false,
        span: sp(file, line),
    }
}

fn call(
    file: &str,
    line: u32,
    callee: &str,
    receiver: Option<&str>,
    args: &[&str],
    kwargs: &[(&str, &str)],
    result_var: Option<&str>,
) -> UirOp {
    UirOp::Call {
        callee: callee.to_string(),
        receiver: receiver.map(str::to_string),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        kwargs: kwargs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
        result_var: result_var.map(str::to_string),
        is_method: receiver.is_some(),
        span: sp(file, line),
    }
}

fn enter(file: &str, line: u32, kind: ScopeKind, depth: u32) -> UirOp {
    UirOp::ScopeEnter {
        kind,
        depth,
        label: None,
        span: sp(file, line),
    }
}

fn exit(file: &str, line: u32, kind: ScopeKind, depth: u32) -> UirOp {
    UirOp::ScopeExit {
        kind,
        depth,
        span: sp(file, line),
    }
}

fn binop(file: &str, line: u32, op: &str, lhs: &str, rhs: &str, result_var: &str) -> UirOp {
    UirOp::BinOp {
        op: op.to_string(),
        lhs: lhs.to_string(),
        rhs: rhs.to_string(),
        result_var: Some(result_var.to_string()),
        span: sp(file, line),
    }
}

fn branch(file: &str, line: u32, kind: &str, cond: &str) -> UirOp {
    UirOp::BranchCond {
        kind: kind.to_string(),
        cond: cond.to_string(),
        is_guard: false,
        span: sp(file, line),
    }
}

#[test]
fn crate_version_is_populated() {
    assert!(!CRATE_VERSION.is_empty());
}

#[test]
fn taint_state_join_algebra() {
    let clean = TaintState::clean();
    let validated = TaintState {
        level: TaintLevel::Validated,
        mask: SanitizerMask::HTML_ESC.union(SanitizerMask::SQL_PARAM),
        origin: "val_src".to_string(),
        steps: Vec::new(),
    };
    let ambiguous = TaintState {
        level: TaintLevel::Ambiguous,
        mask: SanitizerMask::SQL_PARAM.union(SanitizerMask::PATH_CANON),
        origin: "amb_src".to_string(),
        steps: Vec::new(),
    };
    let tainted_san = TaintState {
        level: TaintLevel::Tainted,
        mask: SanitizerMask::HTML_ESC,
        origin: "req_san".to_string(),
        steps: vec![TaintStep {
            kind: "sanitize".to_string(),
            symbol: "html.escape".to_string(),
            span: sp("a.py", 2),
            level: TaintLevel::Tainted,
            mask: SanitizerMask::HTML_ESC,
            note: "escaped".to_string(),
        }],
    };
    let tainted_raw = TaintState {
        level: TaintLevel::Tainted,
        mask: SanitizerMask::NONE,
        origin: "req_raw".to_string(),
        steps: vec![TaintStep {
            kind: "source".to_string(),
            symbol: "request.args".to_string(),
            span: sp("a.py", 1),
            level: TaintLevel::Tainted,
            mask: SanitizerMask::NONE,
            note: "raw".to_string(),
        }],
    };

    // Diamond join: level = max(a, b), mask = a & b.
    let v_a = validated.join(&ambiguous);
    assert_eq!(v_a.level, TaintLevel::Ambiguous);
    assert_eq!(v_a.mask, SanitizerMask::SQL_PARAM);
    assert_eq!(v_a.origin, "amb_src");

    // Commutativity on level and mask.
    let a_v = ambiguous.join(&validated);
    assert_eq!(a_v.level, v_a.level);
    assert_eq!(a_v.mask, v_a.mask);

    // Mismatched sanitizer on equal level chooses unsanitized witness.
    let mismatch = tainted_san.join(&tainted_raw);
    assert_eq!(mismatch.level, TaintLevel::Tainted);
    assert_eq!(mismatch.mask, SanitizerMask::NONE);
    assert_eq!(mismatch.origin, "req_raw");
    assert_eq!(mismatch.steps.len(), 1);
    assert_eq!(mismatch.steps[0].kind, "source");

    // Wrong sanitizers intersect to NONE.
    let wrong_pair = TaintState {
        level: TaintLevel::Tainted,
        mask: SanitizerMask::SQL_PARAM,
        origin: "sql".to_string(),
        steps: Vec::new(),
    };
    let cross = tainted_san.join(&wrong_pair);
    assert_eq!(cross.level, TaintLevel::Tainted);
    assert_eq!(cross.mask, SanitizerMask::NONE);

    // Idempotence.
    assert_eq!(tainted_san.join(&tainted_san), tainted_san);
    assert_eq!(clean.join(&clean), clean);
    let c_t = clean.join(&tainted_san);
    assert_eq!(c_t.level, TaintLevel::Tainted);
    assert_eq!(c_t.mask, SanitizerMask::NONE);
}

#[test]
fn classifier_sources_python_and_rust() {
    let py_cases = [
        ("input", "input()"),
        ("request.args.get", "request.args.get('id')"),
        ("request.form", "request.form['name']"),
        ("request.json", "request.json"),
        ("request.GET", "request.GET.get('q')"),
        ("request.POST", "request.POST['k']"),
        ("request.data", "request.data"),
        ("request.cookies", "request.cookies.get('sid')"),
        ("request.headers", "request.headers['User-Agent']"),
        ("sys.argv", "sys.argv[1]"),
        ("os.environ", "os.environ['CMD']"),
        ("os.getenv", "os.getenv('CMD')"),
        ("flask.request", "flask.request.args"),
    ];
    for (callee, expr) in py_cases {
        assert!(
            classify_source(Language::Python, callee, expr).is_some(),
            "expected Python source for {callee} / {expr}"
        );
    }
    assert_eq!(
        classify_source(Language::Python, "user_input", "user_input()"),
        None
    );
    assert_eq!(
        classify_source(Language::Python, "log", "log('request.args')"),
        None
    );

    let rs_cases = [
        ("std::env::args", "std::env::args()"),
        ("env::args", "env::args()"),
        ("env::var", "env::var(\"KEY\")"),
        ("stdin", "std::io::stdin()"),
        ("read_line", "stdin.read_line(&mut buf)"),
        ("Query", "Query(params)"),
        ("axum::extract::Path", "axum::extract::Path(id)"),
        ("Json", "Json(payload)"),
        ("Form", "Form(data)"),
        ("headers", "req.headers()"),
        ("req.param", "req.param(\"id\")"),
    ];
    for (callee, expr) in rs_cases {
        assert!(
            classify_source(Language::Rust, callee, expr).is_some(),
            "expected Rust source for {callee} / {expr}"
        );
    }
    assert_eq!(
        classify_source(
            Language::Rust,
            "std::path::Path::new",
            "std::path::Path::new(\"a\")"
        ),
        None
    );
    assert_eq!(
        classify_source(Language::Rust, "PathBuf::from", "PathBuf::from(\"a\")"),
        None
    );
}

#[test]
fn classifier_sanitizers_and_sinks() {
    assert!(
        classify_sanitizer(Language::Python, "sql_escape", "sql_escape(x)")
            .contains(SanitizerMask::SQL_PARAM)
    );
    assert!(
        classify_sanitizer(Language::Rust, "bind", "q.bind(x)").contains(SanitizerMask::SQL_PARAM)
    );
    assert!(
        classify_sanitizer(Language::Python, "shlex.quote", "shlex.quote(x)")
            .contains(SanitizerMask::SHELL_ESC)
    );
    assert!(
        classify_sanitizer(Language::Rust, "arg", "Command::new(\"ls\").arg(user_arg)")
            .contains(SanitizerMask::SHELL_ESC)
    );
    assert!(
        !classify_sanitizer(
            Language::Rust,
            "arg",
            "Command::new(\"sh\").arg(\"-c\").arg(user_cmd)"
        )
        .contains(SanitizerMask::SHELL_ESC)
    );
    assert!(
        classify_sanitizer(Language::Rust, "canonicalize", "p.canonicalize()")
            .contains(SanitizerMask::PATH_CANON)
    );
    assert!(
        classify_sanitizer(Language::Python, "secure_filename", "secure_filename(f)")
            .contains(SanitizerMask::PATH_CANON)
    );
    assert!(
        classify_sanitizer(Language::Python, "html.escape", "html.escape(s)")
            .contains(SanitizerMask::HTML_ESC)
    );
    assert!(
        classify_sanitizer(
            Language::Python,
            "markupsafe.escape",
            "markupsafe.escape(s)"
        )
        .contains(SanitizerMask::HTML_ESC)
    );
    assert!(
        classify_sanitizer(Language::Python, "yaml.safe_load", "yaml.safe_load(d)")
            .contains(SanitizerMask::DESER_SAFE)
    );
    assert!(
        classify_sanitizer(
            Language::Rust,
            "serde_json::from_str",
            "serde_json::from_str(d)"
        )
        .contains(SanitizerMask::DESER_SAFE)
    );

    // 2-arg parameterized SQL is safe unless query arg is formatted.
    assert_eq!(
        classify_sink(
            Language::Python,
            "cursor.execute",
            Some("cursor"),
            &[
                "\"SELECT * FROM u WHERE id = %s\"".into(),
                "(user_id,)".into()
            ],
        ),
        None
    );
    assert_eq!(
        classify_sink(
            Language::Python,
            "cursor.execute",
            Some("cursor"),
            &[
                "f\"SELECT * FROM u WHERE id = {user_id}\"".into(),
                "()".into()
            ],
        )
        .map(|(id, _, sev, mask)| (id, sev, mask)),
        Some(("SEC-SQLI-001", Severity::Critical, SanitizerMask::SQL_PARAM))
    );
    assert_eq!(
        classify_sink(
            Language::Python,
            "yaml.load",
            Some("yaml"),
            &["data".into(), "Loader=yaml.SafeLoader".into()],
        ),
        None
    );
    assert_eq!(
        classify_sink(
            Language::Python,
            "yaml.load",
            Some("yaml"),
            &["data".into()],
        )
        .map(|(id, _, _, _)| id),
        Some("SEC-DESER-001")
    );
    assert_eq!(
        classify_sink(
            Language::Rust,
            "arg",
            Some("Command::new(\"sh\").arg(\"-c\")"),
            &["cmd".into()],
        )
        .map(|(id, _, _, _)| id),
        Some("SEC-CMDI-001")
    );
    assert_eq!(
        classify_sink(
            Language::Rust,
            "arg",
            Some("Command::new(\"ls\")"),
            &["user_arg".into()],
        ),
        None
    );
}

#[test]
fn direct_tp_all_five_classes_python() {
    let f = "vuln.py";
    let ops = vec![
        assign(f, 1, "u", "request.args.get('u')", &[]),
        // SQLi via f-string temp var even with 2nd params arg.
        assign(
            f,
            2,
            "q",
            "f\"SELECT * FROM users WHERE name='{u}'\"",
            &["u"],
        ),
        call(
            f,
            3,
            "cursor.execute",
            Some("cursor"),
            &["q", "()"],
            &[],
            None,
        ),
        // SQLi inline via + concatenation.
        call(
            f,
            4,
            "cursor.execute",
            Some("cursor"),
            &["\"SELECT \" + u"],
            &[],
            None,
        ),
        // CMDi via subprocess with kwargs shell=True.
        call(
            f,
            5,
            "subprocess.run",
            Some("subprocess"),
            &["u"],
            &[("shell", "True")],
            None,
        ),
        // Path traversal.
        call(f, 6, "open", None, &["u", "\"r\""], &[], None),
        // XSS.
        call(f, 7, "render_template_string", None, &["u"], &[], None),
        // Unsafe deserialization.
        call(f, 8, "pickle.loads", Some("pickle"), &["u"], &[], None),
        // yaml.load without SafeLoader.
        call(
            f,
            9,
            "yaml.load",
            Some("yaml"),
            &["u"],
            &[("Loader", "yaml.FullLoader")],
            None,
        ),
    ];

    let findings = analyze_module_taint(&make_module(f, Language::Python, "handle", ops));
    let rules: Vec<&str> = findings.iter().map(|fi| fi.rule_id.as_str()).collect();
    assert_eq!(
        rules,
        vec![
            "SEC-SQLI-001",
            "SEC-SQLI-001",
            "SEC-CMDI-001",
            "SEC-PATH-001",
            "SEC-XSS-001",
            "SEC-DESER-001",
            "SEC-DESER-001",
        ]
    );

    // Verify fingerprint format matches exact SHA-256 prefix contract.
    let first = &findings[0];
    let expected_fp = format!(
        "sha256:{}",
        ur_sha256::sha256_prefix(b"SEC-SQLI-001|vuln.py|3|handle", 16)
    );
    assert_eq!(first.fingerprint, expected_fp);
    assert_eq!(first.pillar, Pillar::Security);
    assert_eq!(first.severity, Severity::Critical);
    let trace = first.taint_trace.as_ref().expect("taint trace attached");
    assert_eq!(trace.source, "request.args");
    assert_eq!(trace.required_sanitizer, SanitizerMask::SQL_PARAM);
    assert_eq!(trace.missing_sanitizer, SanitizerMask::SQL_PARAM);
    assert!(trace.steps.iter().any(|s| s.kind == "sink"));
}

#[test]
fn direct_tp_rust_sources_and_sinks() {
    let f = "vuln.rs";
    let ops = vec![
        // Extractor param + format! SQLi.
        assign(
            f,
            2,
            "sql",
            "format!(\"SELECT * FROM u WHERE id = {}\", user_id)",
            &["user_id"],
        ),
        call(f, 3, "sqlx::query", None, &["sql"], &[], None),
        // read_line mutates &mut buf -> Command::new("sh").arg("-c").arg(&buf).
        call(
            f,
            4,
            "read_line",
            Some("std::io::stdin()"),
            &["&mut buf"],
            &[],
            None,
        ),
        assign(f, 5, "c", "Command::new(\"sh\")", &[]),
        call(f, 6, "arg", Some("c"), &["\"-c\""], &[], None),
        call(f, 7, "arg", Some("c"), &["&buf"], &[], None),
        // Inline Command::new("sh").arg("-c").arg(env_cmd).
        assign(
            f,
            8,
            "env_cmd",
            "std::env::var(\"CMD\").unwrap_or_default()",
            &[],
        ),
        call(
            f,
            9,
            "arg",
            Some("Command::new(\"sh\").arg(\"-c\")"),
            &["env_cmd"],
            &[],
            None,
        ),
        // Path traversal.
        call(
            f,
            10,
            "std::fs::read_to_string",
            None,
            &["user_id"],
            &[],
            None,
        ),
        // XSS via Actix HttpResponse::Ok().body(...).
        call(
            f,
            11,
            "body",
            Some("HttpResponse::Ok()"),
            &["user_id"],
            &[],
            None,
        ),
        // XSS via Axum Html(...).
        call(f, 12, "Html", None, &["user_id"], &[], None),
    ];
    let params = vec![UirParam {
        name: "Path(user_id)".to_string(),
        type_hint: Some(TypeKind::Named("axum::extract::Path<String>".to_string())),
        default_value: None,
        is_mut: false,
        is_self: false,
        is_variadic: false,
        span: sp(f, 1),
    }];

    let findings = analyze_module_taint(&make_module_with_params(
        f,
        Language::Rust,
        "endpoint",
        params,
        ops,
    ));
    let rules: Vec<(u32, &str)> = findings
        .iter()
        .map(|fi| (fi.span.start_line, fi.rule_id.as_str()))
        .collect();
    assert_eq!(
        rules,
        vec![
            (3, "SEC-SQLI-001"),
            (7, "SEC-CMDI-001"),
            (9, "SEC-CMDI-001"),
            (10, "SEC-PATH-001"),
            (11, "SEC-XSS-001"),
            (12, "SEC-XSS-001"),
        ]
    );
}

#[test]
fn clean_parameterized_and_sanitized_zero_false_positives() {
    let f = "safe.py";
    let py_ops = vec![
        assign(f, 1, "u", "request.args.get('u')", &[]),
        // Clean SQL literal.
        call(
            f,
            2,
            "cursor.execute",
            Some("cursor"),
            &["\"SELECT 1\""],
            &[],
            None,
        ),
        // 2-arg parameterized SQL with clean template variable and tainted param.
        assign(f, 3, "q", "\"SELECT * FROM users WHERE name = %s\"", &[]),
        call(
            f,
            4,
            "cursor.execute",
            Some("cursor"),
            &["q", "(u,)"],
            &[],
            None,
        ),
        // Fully sanitized SQL.
        assign(f, 5, "sq", "sql_escape(u)", &["u"]),
        call(f, 6, "sql_escape", None, &["u"], &[], Some("sq")),
        call(f, 7, "cursor.execute", Some("cursor"), &["sq"], &[], None),
        // Safe argv list subprocess.
        call(
            f,
            8,
            "subprocess.run",
            Some("subprocess"),
            &["[\"echo\", u]"],
            &[("shell", "False")],
            None,
        ),
        // Escaped shell arg.
        assign(f, 9, "sh_u", "shlex.quote(u)", &["u"]),
        call(f, 10, "os.system", Some("os"), &["sh_u"], &[], None),
        // Canonicalized path.
        assign(f, 11, "safe_path", "os.path.realpath(u)", &["u"]),
        call(f, 12, "open", None, &["safe_path"], &[], None),
        // Escaped HTML.
        assign(f, 13, "safe_html", "html.escape(u)", &["u"]),
        call(f, 14, "Markup", None, &["safe_html"], &[], None),
        // Safe Jinja2 template with keyword argument.
        call(
            f,
            15,
            "render_template_string",
            None,
            &["\"<h1>{{ name }}</h1>\""],
            &[("name", "u")],
            None,
        ),
        // Safe YAML load.
        call(
            f,
            16,
            "yaml.load",
            Some("yaml"),
            &["u"],
            &[("Loader", "yaml.SafeLoader")],
            None,
        ),
        // Reassignment to clean literal clears taint.
        assign(f, 17, "x", "input()", &[]),
        assign(f, 18, "x", "\"constant\"", &[]),
        call(f, 19, "os.system", Some("os"), &["x"], &[], None),
        // Predicate method clears taint.
        assign(f, 20, "flag", "u.isdigit()", &["u"]),
        call(f, 21, "os.system", Some("os"), &["flag"], &[], None),
    ];
    let py_findings = analyze_module_taint(&make_module(f, Language::Python, "safe_py", py_ops));
    assert!(
        py_findings.is_empty(),
        "unexpected Python FPs: {py_findings:#?}"
    );

    let rf = "safe.rs";
    let rs_ops = vec![
        assign(rf, 1, "u", "env::var(\"ARG\").unwrap_or_default()", &[]),
        // Direct argv without shell -c.
        call(
            rf,
            2,
            "arg",
            Some("Command::new(\"ls\")"),
            &["u"],
            &[],
            None,
        ),
        // Writing tainted content to a literal path is not path traversal.
        call(
            rf,
            3,
            "std::fs::write",
            None,
            &["\"report.txt\"", "u"],
            &[],
            None,
        ),
        // Canonicalized path before File::open.
        assign(rf, 4, "cp", "p.canonicalize()", &["u"]),
        call(rf, 5, "File::open", None, &["cp"], &[], None),
        // Bound SQL query.
        assign(
            rf,
            6,
            "q",
            "sqlx::query(\"SELECT * FROM u WHERE id = $1\").bind(u)",
            &["u"],
        ),
        call(rf, 7, "execute", Some("q"), &["&pool"], &[], None),
    ];
    let rs_findings = analyze_module_taint(&make_module(rf, Language::Rust, "safe_rs", rs_ops));
    assert!(
        rs_findings.is_empty(),
        "unexpected Rust FPs: {rs_findings:#?}"
    );
}

#[test]
fn diamond_branch_sanitizer_mismatch_tp() {
    let f = "diamond_bad.py";
    let ops = vec![
        assign(f, 1, "x", "request.args.get('x')", &[]),
        branch(f, 2, "if", "cond"),
        enter(f, 2, ScopeKind::If, 1),
        assign(f, 3, "s", "html_escape(x)", &["x"]),
        call(f, 3, "html_escape", None, &["x"], &[], Some("s")),
        exit(f, 4, ScopeKind::If, 0),
        enter(f, 4, ScopeKind::Else, 1),
        assign(f, 5, "s", "x", &["x"]),
        exit(f, 6, ScopeKind::Else, 0),
        // After diamond: HTML_ESC & NONE = NONE -> TP!
        call(f, 7, "Markup", None, &["s"], &[], None),
    ];
    let findings = analyze_module_taint(&make_module(f, Language::Python, "render", ops));
    assert_eq!(findings.len(), 1, "expected 1 TP: {findings:#?}");
    assert_eq!(findings[0].rule_id, "SEC-XSS-001");
    let trace = findings[0].taint_trace.as_ref().expect("trace present");
    assert_eq!(trace.required_sanitizer, SanitizerMask::HTML_ESC);
    assert_eq!(trace.missing_sanitizer, SanitizerMask::HTML_ESC);
}

#[test]
fn diamond_branch_both_sanitized_tn() {
    let f = "diamond_ok.py";
    let ops = vec![
        assign(f, 1, "x", "request.args.get('x')", &[]),
        branch(f, 2, "if", "cond"),
        enter(f, 2, ScopeKind::If, 1),
        assign(f, 3, "s", "html.escape(x)", &["x"]),
        call(f, 3, "html.escape", Some("html"), &["x"], &[], Some("s")),
        exit(f, 4, ScopeKind::If, 0),
        branch(f, 4, "elif", "other"),
        enter(f, 4, ScopeKind::If, 1),
        assign(f, 5, "s", "bleach.clean(x)", &["x"]),
        call(f, 5, "bleach.clean", Some("bleach"), &["x"], &[], Some("s")),
        exit(f, 6, ScopeKind::If, 0),
        enter(f, 6, ScopeKind::Else, 1),
        assign(f, 7, "s", "markupsafe.escape(x)", &["x"]),
        call(
            f,
            7,
            "markupsafe.escape",
            Some("markupsafe"),
            &["x"],
            &[],
            Some("s"),
        ),
        exit(f, 8, ScopeKind::Else, 0),
        // After diamond: HTML_ESC & HTML_ESC & HTML_ESC = HTML_ESC -> TN!
        call(f, 9, "Markup", None, &["s"], &[], None),
    ];
    let findings = analyze_module_taint(&make_module(f, Language::Python, "render_safe", ops));
    assert!(findings.is_empty(), "expected 0 FP: {findings:#?}");
}

#[test]
fn if_without_else_sanitizer_bypass_and_guard_return() {
    let f = "partial.py";
    let ops = vec![
        assign(f, 1, "s", "request.args.get('s')", &[]),
        branch(f, 2, "if", "should_escape"),
        enter(f, 2, ScopeKind::If, 1),
        assign(f, 3, "s", "html.escape(s)", &["s"]),
        exit(f, 4, ScopeKind::If, 0),
        // Without `else`, `s` may bypass escaping -> TP!
        call(f, 5, "Markup", None, &["s"], &[], None),
        // Dead branch with early return must not leak tainted `dead_v`.
        branch(f, 6, "if", "abort"),
        enter(f, 6, ScopeKind::If, 1),
        assign(f, 7, "dead_v", "request.args.get('d')", &[]),
        UirOp::Return {
            expr: None,
            span: sp(f, 8),
        },
        exit(f, 8, ScopeKind::If, 0),
        call(f, 9, "os.system", Some("os"), &["dead_v"], &[], None),
    ];
    let findings = analyze_module_taint(&make_module(f, Language::Python, "check", ops));
    assert_eq!(findings.len(), 1, "only line 5 XSS expected: {findings:#?}");
    assert_eq!(findings[0].rule_id, "SEC-XSS-001");
    assert_eq!(findings[0].span.start_line, 5);
}

#[test]
fn wrong_sanitizer_mismatch_tp() {
    let f = "wrong_san.py";
    let ops = vec![
        assign(f, 1, "u", "request.args.get('u')", &[]),
        assign(f, 2, "escaped", "html.escape(u)", &["u"]),
        call(
            f,
            2,
            "html.escape",
            Some("html"),
            &["u"],
            &[],
            Some("escaped"),
        ),
        // HTML_ESC does NOT satisfy SQL_PARAM.
        assign(
            f,
            3,
            "q",
            "\"SELECT * FROM u WHERE id = \" + escaped",
            &["escaped"],
        ),
        call(f, 4, "cursor.execute", Some("cursor"), &["q"], &[], None),
    ];
    let findings = analyze_module_taint(&make_module(f, Language::Python, "bad_san", ops));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "SEC-SQLI-001");
    assert!(findings[0].message.contains("HTML_ESC"));
    assert!(findings[0].message.contains("SQL_PARAM"));
    let trace = findings[0].taint_trace.as_ref().expect("trace present");
    assert_eq!(trace.required_sanitizer, SanitizerMask::SQL_PARAM);
    assert_eq!(trace.missing_sanitizer, SanitizerMask::SQL_PARAM);
}

#[test]
fn python_ternary_and_format_method_propagation() {
    let f = "ternary.py";
    let ops = vec![
        assign(f, 1, "u", "request.form['u']", &[]),
        assign(f, 2, "bad", "html.escape(u) if cond else u", &["u"]),
        call(f, 3, "Html", None, &["bad"], &[], None),
        assign(
            f,
            4,
            "good",
            "html.escape(u) if cond else markupsafe.escape(u)",
            &["u"],
        ),
        call(f, 5, "Html", None, &["good"], &[], None),
        assign(
            f,
            6,
            "q",
            "\"SELECT * FROM t WHERE a = {}\".format(u)",
            &["u"],
        ),
        call(
            f,
            7,
            "cursor.execute",
            Some("cursor"),
            &["q", "()"],
            &[],
            None,
        ),
    ];
    let findings = analyze_module_taint(&make_module(f, Language::Python, "tern", ops));
    let lines: Vec<(u32, &str)> = findings
        .iter()
        .map(|fi| (fi.span.start_line, fi.rule_id.as_str()))
        .collect();
    assert_eq!(lines, vec![(3, "SEC-XSS-001"), (7, "SEC-SQLI-001")]);
}

#[test]
fn loop_fixed_point_chain_and_nested_convergence() {
    // 3-step chain across loop requires multiple iterations to reach fixed point.
    let f = "loops.py";
    let ops = vec![
        assign(f, 1, "a", "\"clean\"", &[]),
        assign(f, 2, "b", "\"clean\"", &[]),
        assign(f, 3, "c", "request.args.get('c')", &[]),
        enter(f, 4, ScopeKind::Loop, 1),
        assign(f, 5, "a", "b", &["b"]),
        assign(f, 6, "b", "c", &["c"]),
        exit(f, 7, ScopeKind::Loop, 0),
        call(f, 8, "cursor.execute", Some("cursor"), &["a"], &[], None),
        // Sanitizer inside loop can be skipped on 0 iterations -> TP after loop!
        assign(f, 9, "s", "request.args.get('s')", &[]),
        enter(f, 10, ScopeKind::Loop, 1),
        assign(f, 11, "s", "html.escape(s)", &["s"]),
        exit(f, 12, ScopeKind::Loop, 0),
        call(f, 13, "Markup", None, &["s"], &[], None),
    ];
    let findings = analyze_module_taint(&make_module(f, Language::Python, "loop_fn", ops));
    let lines: Vec<(u32, &str)> = findings
        .iter()
        .map(|fi| (fi.span.start_line, fi.rule_id.as_str()))
        .collect();
    assert_eq!(lines, vec![(8, "SEC-SQLI-001"), (13, "SEC-XSS-001")]);

    // 12 deeply nested loops with shifting taint vars must terminate cleanly under visit budget.
    let nf = "nested.rs";
    let mut nested_ops = vec![assign(nf, 1, "v0", "env::var(\"X\")", &[])];
    for depth in 1..=12u32 {
        nested_ops.push(enter(nf, 1 + depth, ScopeKind::Loop, depth));
        let prev = format!("v{}", depth - 1);
        let cur = format!("v{depth}");
        nested_ops.push(assign(nf, 1 + depth, &cur, &prev, &[&prev]));
    }
    for depth in (1..=12u32).rev() {
        nested_ops.push(exit(nf, 30 - depth, ScopeKind::Loop, depth - 1));
    }
    nested_ops.push(call(nf, 40, "std::fs::read", None, &["v12"], &[], None));
    let nested_findings =
        analyze_module_taint(&make_module(nf, Language::Rust, "nested_loops", nested_ops));
    assert_eq!(nested_findings.len(), 1);
    assert_eq!(nested_findings[0].rule_id, "SEC-PATH-001");
}

#[test]
fn binop_formatting_and_loop_sink_dedup() {
    let f = "binop.py";
    let ops = vec![
        assign(f, 1, "u", "sys.argv[1]", &[]),
        binop(f, 2, "+", "\"SELECT * FROM u WHERE k = \"", "u", "sql_plus"),
        call(
            f,
            3,
            "cursor.execute",
            Some("cursor"),
            &["sql_plus", "()"],
            &[],
            None,
        ),
        binop(
            f,
            4,
            "%",
            "\"SELECT * FROM u WHERE k = %s\"",
            "u",
            "sql_mod",
        ),
        call(
            f,
            5,
            "cursor.executemany",
            Some("cursor"),
            &["sql_mod", "[]"],
            &[],
            None,
        ),
        // Sink inside loop must be deduplicated to a single finding across iterations.
        assign(f, 6, "a", "\"clean\"", &[]),
        assign(f, 7, "b", "\"clean\"", &[]),
        enter(f, 8, ScopeKind::Loop, 1),
        assign(f, 9, "a", "b", &["b"]),
        assign(f, 10, "b", "u", &["u"]),
        call(f, 11, "eval", None, &["a"], &[], None),
        exit(f, 12, ScopeKind::Loop, 0),
        // Also cover marshal.loads and send_file.
        call(f, 13, "marshal.loads", Some("marshal"), &["u"], &[], None),
        call(f, 14, "flask.send_file", Some("flask"), &["u"], &[], None),
        // Rust 2021+ implicit format capture is tested separately below.
    ];
    let findings = analyze_module_taint(&make_module(f, Language::Python, "binop_fn", ops));
    let lines: Vec<(u32, &str)> = findings
        .iter()
        .map(|fi| (fi.span.start_line, fi.rule_id.as_str()))
        .collect();
    assert_eq!(
        lines,
        vec![
            (3, "SEC-SQLI-001"),
            (5, "SEC-SQLI-001"),
            (11, "SEC-CMDI-001"),
            (13, "SEC-DESER-001"),
            (14, "SEC-PATH-001"),
        ]
    );
}

#[test]
fn rust_implicit_format_capture_and_reverse_nested_loops() {
    let f = "implicit.rs";
    let ops = vec![
        assign(f, 1, "user", "req.param(\"user\")", &[]),
        assign(
            f,
            2,
            "q",
            "format!(\"SELECT * FROM users WHERE name = '{user}'\")",
            &["user"],
        ),
        call(f, 3, "query_raw", Some("db"), &["q", "params"], &[], None),
        // Reverse-order chain in nested loops stresses bounded iteration without hang.
        assign(f, 4, "v0", "env::var(\"P\")", &[]),
        assign(f, 5, "v1", "\"\"", &[]),
        assign(f, 6, "v2", "\"\"", &[]),
        assign(f, 7, "v3", "\"\"", &[]),
        enter(f, 8, ScopeKind::Loop, 1),
        enter(f, 9, ScopeKind::Loop, 2),
        assign(f, 10, "v3", "v2", &["v2"]),
        assign(f, 11, "v2", "v1", &["v1"]),
        assign(f, 12, "v1", "v0", &["v0"]),
        exit(f, 13, ScopeKind::Loop, 1),
        exit(f, 14, ScopeKind::Loop, 0),
        call(f, 15, "File::create", None, &["v3"], &[], None),
    ];
    let findings = analyze_module_taint(&make_module(f, Language::Rust, "rev_loops", ops));
    let lines: Vec<(u32, &str)> = findings
        .iter()
        .map(|fi| (fi.span.start_line, fi.rule_id.as_str()))
        .collect();
    assert_eq!(lines, vec![(3, "SEC-SQLI-001"), (15, "SEC-PATH-001")]);
}

#[test]
fn workspace_sorting_module_level_and_deep_if_nesting() {
    let mut ir = WorkspaceIr::new("/repo");

    // Module-level Python statements outside any function.
    let py_mod = UirModule {
        file_id: FileId(1),
        path: "z_script.py".to_string(),
        language: Language::Python,
        sha256: "a".to_string(),
        sloc: 2,
        blank_lines: 0,
        comment_lines: 0,
        imports: Vec::new(),
        type_defs: Vec::new(),
        functions: Vec::new(),
        ops: vec![
            assign("z_script.py", 1, "x", "input()", &[]),
            assign("z_script.py", 2, "el.innerHTML", "x", &["x"]),
        ],
        suppressions: Vec::new(),
        diagnostics: Vec::new(),
        tokens: Vec::new(),
        max_nesting_depth: 0,
    };

    // Deeply nested `if` blocks must not overflow the call stack.
    let rf = "a_deep.rs";
    let mut deep_ops = vec![assign(rf, 1, "x", "env::var(\"Q\")", &[])];
    for depth in 1..=300u32 {
        deep_ops.push(enter(rf, 1 + depth, ScopeKind::If, depth));
    }
    deep_ops.push(call(rf, 302, "File::open", None, &["x"], &[], None));
    for depth in (1..=300u32).rev() {
        deep_ops.push(exit(rf, 603 - depth, ScopeKind::If, depth - 1));
    }
    let rs_mod = make_module(rf, Language::Rust, "deep_fn", deep_ops);

    ir.insert_module(py_mod);
    ir.insert_module(rs_mod);

    let findings = analyze_workspace_taint(&ir);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].span.file, "a_deep.rs");
    assert_eq!(findings[0].rule_id, "SEC-PATH-001");
    assert_eq!(findings[1].span.file, "z_script.py");
    assert_eq!(findings[1].rule_id, "SEC-XSS-001");
    assert_eq!(findings[1].symbol.as_deref(), Some("<module>"));
}

#[test]
fn direct_python_sql_interpolation_detected_without_external_taint_source() {
    let f = "db.py";
    let ops = vec![
        call(
            f,
            3,
            "cur.execute",
            Some("cur"),
            &["f\"SELECT * FROM users WHERE id = {user_id}\""],
            &[],
            None,
        ),
        assign(
            f,
            6,
            "q",
            "\"DELETE FROM sessions WHERE sid = %s\" % sid",
            &["sid"],
        ),
        call(f, 7, "cur.execute", Some("cur"), &["q"], &[], None),
        call(
            f,
            10,
            "cur.execute",
            Some("cur"),
            &["\"SELECT * FROM users WHERE name = {}\".format(name)"],
            &[],
            None,
        ),
        // Safe parameterized query and static f-string must NOT trigger.
        call(
            f,
            13,
            "cur.execute",
            Some("cur"),
            &["\"SELECT * FROM users WHERE id = %s\"", "(user_id,)"],
            &[],
            None,
        ),
        call(
            f,
            14,
            "cur.execute",
            Some("cur"),
            &["f\"SELECT 1\""],
            &[],
            None,
        ),
    ];
    let findings = analyze_module_taint(&make_module(f, Language::Python, "query_user", ops));
    let sqli_lines: Vec<(u32, Severity)> = findings
        .iter()
        .filter(|fi| fi.rule_id == "SEC-SQLI-001")
        .map(|fi| (fi.span.start_line, fi.severity))
        .collect();
    assert_eq!(
        sqli_lines,
        vec![
            (3, Severity::High),
            (7, Severity::High),
            (10, Severity::High),
        ]
    );
}

#[test]
fn chained_dbapi_calls_and_comprehensions_detect_sqli_without_param_fps() {
    let f = "chained_db.py";
    let ops = vec![
        assign(f, 2, "user", "request.args.get('user')", &[]),
        assign(
            f,
            3,
            "query",
            "f\"SELECT * FROM users WHERE name = '{user}'\"",
            &["user"],
        ),
        // Case 1: un-lowered chained call IR node (`rows = conn.execute(query).fetchall()`).
        call(
            f,
            4,
            "conn.execute(query).fetchall",
            Some("conn.execute(query)"),
            &[],
            &[],
            Some("rows"),
        ),
        // Case 2: un-lowered multi-hop attr chain (`conn.execute(query).cursor.fetchone()`).
        call(
            f,
            5,
            "conn.execute(query).cursor.fetchone",
            Some("conn.execute(query).cursor"),
            &[],
            &[],
            Some("row"),
        ),
        // Case 3: un-lowered dynamic f-string SQL without external taint source.
        call(
            f,
            6,
            "conn.execute(f\"SELECT * FROM items WHERE k = '{k}'\").fetchall",
            Some("conn.execute(f\"SELECT * FROM items WHERE k = '{k}'\")"),
            &[],
            &[],
            None,
        ),
        // Case 4: lowered sequence (outer + inner call on same line) must deduplicate to 1 hit.
        call(
            f,
            7,
            "conn.execute(query).fetchall",
            Some("conn.execute(query)"),
            &[],
            &[],
            None,
        ),
        call(f, 7, "conn.execute", Some("conn"), &["query"], &[], None),
        // Negative case: safe parameterized chained query must NOT trigger.
        call(
            f,
            8,
            "conn.execute(\"SELECT * FROM users WHERE name = ?\", (user,)).fetchall",
            Some("conn.execute(\"SELECT * FROM users WHERE name = ?\", (user,))"),
            &[],
            &[],
            Some("safe_rows"),
        ),
    ];

    let findings = analyze_module_taint(&make_module(f, Language::Python, "list_items", ops));
    let sqli: Vec<(u32, Severity)> = findings
        .iter()
        .filter(|fi| fi.rule_id == "SEC-SQLI-001")
        .map(|fi| (fi.span.start_line, fi.severity))
        .collect();
    assert_eq!(
        sqli,
        vec![
            (4, Severity::Critical),
            (5, Severity::Critical),
            (6, Severity::High),
            (7, Severity::Critical),
        ],
        "findings: {findings:#?}"
    );
}

#[test]
fn looks_like_sql_statement_handles_bounds_and_end_matches() {
    use crate::classify::{is_dynamic_sql_statement, looks_like_sql_statement};

    // Empty and shorter-than-verb inputs.
    assert!(!looks_like_sql_statement(""));
    assert!(!looks_like_sql_statement("sel"));
    // Exact verb length without trailing whitespace must return false.
    assert!(!looks_like_sql_statement("select"));
    // Match at index 0 with trailing whitespace at end of slice.
    assert!(looks_like_sql_statement("select "));
    assert!(looks_like_sql_statement("SELECT\t1"));
    assert!(looks_like_sql_statement("DROP\n"));
    // Alphanumeric prefix rejected; later valid match at end accepted.
    assert!(!looks_like_sql_statement("myselect "));
    assert!(looks_like_sql_statement("myselect drop "));
    // Non-alphanumeric prefix allowed.
    assert!(looks_like_sql_statement("\"UPDATE \" + name"));
    assert!(looks_like_sql_statement("prefix_delete "));
    // End-to-end check through dynamic SQL gate.
    assert!(!is_dynamic_sql_statement(""));
    assert!(!is_dynamic_sql_statement("f\"SELECT\""));
    assert!(is_dynamic_sql_statement("f\"SELECT {uid}\""));
    assert!(!is_dynamic_sql_statement("f\"myselect {uid}\""));
}

#[test]
fn has_segment_handles_empty_oob_and_boundary_matches() {
    use crate::classify::has_segment;

    // Empty and needle-longer-than-haystack inputs.
    assert!(!has_segment("", ""));
    assert!(!has_segment("", "foo"));
    assert!(!has_segment("foo", ""));
    assert!(!has_segment("fo", "foo"));
    // Exact match, start match, and end match.
    assert!(has_segment("foo", "foo"));
    assert!(has_segment("foo.bar", "foo"));
    assert!(has_segment("bar.foo", "foo"));
    // Adjacent identifier chars rejected.
    assert!(!has_segment("afoo", "foo"));
    assert!(!has_segment("fooa", "foo"));
    assert!(!has_segment("a_foo", "foo"));
    assert!(!has_segment("foo_a", "foo"));
    // First occurrence rejected, second occurrence at very end matches.
    assert!(has_segment("afoo.foo", "foo"));
    // Longer multi-char segment at start and end.
    assert!(has_segment("Command::new(\"sh\")", "Command::new"));
    assert!(has_segment("std::process::Command::new", "Command::new"));
    assert!(!has_segment("Command::new_extra", "Command::new"));
}
