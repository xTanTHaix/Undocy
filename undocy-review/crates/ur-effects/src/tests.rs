use std::collections::BTreeMap;
use std::ops::Range;

use ur_core::{
    EffectFlags, EffectSummary, FileId, FunctionEffect, Language, Span, SymId, TypeKind,
    UirFunction, UirModule, UirOp, WorkspaceIr,
};

use crate::{
    CRATE_VERSION, build_effect_index, function_returns_optional, is_known_blocking_call,
    resolve_callee_effects,
};

fn make_span(file: &str, line: u32) -> Span {
    Span::synthetic(file, line)
}

fn make_call(
    file: &str,
    line: u32,
    callee: &str,
    receiver: Option<&str>,
    is_method: bool,
    result_var: Option<&str>,
) -> UirOp {
    UirOp::Call {
        callee: callee.to_string(),
        receiver: receiver.map(str::to_string),
        args: Vec::new(),
        kwargs: Vec::new(),
        result_var: result_var.map(str::to_string),
        is_method,
        span: make_span(file, line),
    }
}

fn make_func(
    file: &str,
    name: &str,
    qualified_name: &str,
    sym_id: u32,
    language: Language,
    ops: Range<usize>,
) -> UirFunction {
    UirFunction {
        name: name.to_string(),
        qualified_name: qualified_name.to_string(),
        sym_id: SymId(sym_id),
        file: file.to_string(),
        language,
        span: make_span(file, 1),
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
        sloc: 5,
        op_start: ops.start,
        op_end: ops.end,
        has_docstring: false,
        body_hash: format!("hash-{sym_id}"),
    }
}

fn with_async(mut func: UirFunction) -> UirFunction {
    func.is_async = true;
    func
}

fn with_return(mut func: UirFunction, return_type: TypeKind) -> UirFunction {
    func.return_type = Some(return_type);
    func
}

fn make_module(
    file_id: u32,
    path: &str,
    language: Language,
    funcs: Vec<UirFunction>,
    ops: Vec<UirOp>,
) -> UirModule {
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
        functions: funcs,
        ops,
        suppressions: Vec::new(),
        diagnostics: Vec::new(),
        tokens: Vec::new(),
        max_nesting_depth: 1,
    }
}

#[test]
fn crate_version_is_populated() {
    assert!(!CRATE_VERSION.is_empty());
}

#[test]
fn direct_rust_blocking_call_detection_and_async_exclusions() {
    let blocking_cases = [
        ("std::thread::sleep", None),
        ("sleep", Some("std::thread")),
        ("thread::sleep", None),
        ("sleep", Some("thread")),
        ("std::fs::read", None),
        ("std::fs::read::<&str>", None),
        ("fs::read", None),
        ("std::fs::read_to_string", None),
        ("read_to_string", Some("std::fs")),
        ("std::fs::write", None),
        ("fs::read_to_string", None),
        ("fs::write", None),
        ("std::fs::File::open", None),
        ("open", Some("std::fs::File")),
        ("fs::File::open", None),
        ("File::open", None),
        ("Command::new", None),
        ("std::process::Command::new", None),
        ("new", Some("Command")),
        (".output", None),
        (".output", Some("cmd")),
        ("output", Some("cmd")),
        ("cmd.output", None),
        (".status", None),
        ("status", Some("cmd")),
        ("cmd.status", None),
        ("TcpStream::connect", None),
        ("std::net::TcpStream::connect", None),
        ("connect", Some("TcpStream")),
        ("block_on", None),
        ("block_on", Some("rt")),
        ("futures::executor::block_on", None),
        ("tokio::runtime::Runtime::block_on", None),
        ("tokio::runtime::Handle::current().block_on", None),
        ("reqwest::blocking", None),
        ("reqwest::blocking::get", None),
        ("get", Some("reqwest::blocking")),
    ];
    for (callee, recv) in blocking_cases {
        assert!(
            is_known_blocking_call(Language::Rust, callee, recv),
            "expected Rust call callee={callee:?} recv={recv:?} to be blocking"
        );
    }

    let non_blocking_cases = [
        ("", None),
        ("tokio::time::sleep", None),
        ("sleep", Some("tokio::time")),
        ("tokio::fs::read_to_string", None),
        ("read_to_string", Some("tokio::fs")),
        ("tokio::net::TcpStream::connect", None),
        ("new", Some("tokio::process::Command")),
        (".output", Some("tokio::process::Command::new(\"ls\")")),
        ("output", Some("tokio::process::Command::new(\"ls\")")),
        ("async_std::fs::read", None),
        ("tokio::task::spawn_blocking", None),
        ("reqwest::get", None),
        ("my_fs::read", None),
        ("output", None),
        ("status", None),
        ("status", Some("self")),
        ("self.status", None),
    ];
    for (callee, recv) in non_blocking_cases {
        assert!(
            !is_known_blocking_call(Language::Rust, callee, recv),
            "expected Rust call callee={callee:?} recv={recv:?} to be non-blocking"
        );
    }
}

#[test]
fn direct_python_blocking_call_detection_and_async_exclusions() {
    let blocking_cases = [
        ("time.sleep", None),
        ("sleep", Some("time")),
        ("sleep", None),
        ("subprocess.run", None),
        ("run", Some("subprocess")),
        ("subprocess.call", None),
        ("subprocess.check_output", None),
        ("subprocess.Popen", None),
        ("os.system", None),
        ("os.popen", None),
        ("requests.get", None),
        ("requests.post", None),
        ("requests.put", None),
        ("requests.delete", None),
        ("delete", Some("requests")),
        ("urllib.request.urlopen", None),
        ("urlopen", Some("urllib.request")),
        ("socket.create_connection", None),
        ("open", None),
        ("open", Some("builtins")),
        ("io.open", None),
        ("sqlite3.connect", None),
    ];
    for (callee, recv) in blocking_cases {
        assert!(
            is_known_blocking_call(Language::Python, callee, recv),
            "expected Python call callee={callee:?} recv={recv:?} to be blocking"
        );
    }

    let non_blocking_cases = [
        ("", None),
        ("open", Some("aiofiles")),
        ("aiofiles.open", None),
        ("open", Some("aiofiles.threadpool")),
        ("asyncio.sleep", None),
        ("sleep", Some("asyncio")),
        ("trio.sleep", None),
        ("anyio.sleep", None),
        ("aiosqlite.connect", None),
        ("sleep", Some("self")),
        ("open", Some("modal")),
        ("httpx.get", None),
    ];
    for (callee, recv) in non_blocking_cases {
        assert!(
            !is_known_blocking_call(Language::Python, callee, recv),
            "expected Python call callee={callee:?} recv={recv:?} to be non-blocking"
        );
    }
}

#[test]
fn python_awaited_ambiguous_sleep_and_open_are_skipped_but_time_sleep_is_flagged() {
    let file = "async_ops.py";
    let s = make_span(file, 1);
    let ops = vec![
        // Function 1: `await sleep(1)` via adjacent Await (non-blocking)
        make_call(file, 2, "sleep", None, false, None),
        UirOp::Await {
            expr: "sleep(1)".to_string(),
            result_var: None,
            span: s.clone(),
        },
        // Function 2: `t = open("x"); await t` via result_var (non-blocking)
        make_call(file, 5, "open", None, false, Some("t")),
        UirOp::Await {
            expr: "t".to_string(),
            result_var: None,
            span: s.clone(),
        },
        // Function 3: `await time.sleep(1)` (still blocking!)
        make_call(file, 8, "sleep", Some("time"), true, None),
        UirOp::Await {
            expr: "time.sleep(1)".to_string(),
            result_var: None,
            span: s,
        },
        // Function 4: `await sleep(0.1)` AND unawaited `sleep(5.0)` (still blocking!)
        make_call(file, 11, "sleep", None, false, Some("a1")),
        UirOp::Await {
            expr: "a1".to_string(),
            result_var: None,
            span: make_span(file, 12),
        },
        make_call(file, 13, "sleep", None, false, None),
    ];

    let funcs = vec![
        with_async(make_func(file, "f1", "f1", 1, Language::Python, 0..2)),
        with_async(make_func(file, "f2", "f2", 2, Language::Python, 2..4)),
        with_async(make_func(file, "f3", "f3", 3, Language::Python, 4..6)),
        with_async(make_func(file, "f4", "f4", 4, Language::Python, 6..9)),
    ];

    let mut ir = WorkspaceIr::new(".");
    ir.insert_module(make_module(1, file, Language::Python, funcs, ops));

    let summary = build_effect_index(&ir, 8);
    assert!(
        !summary.functions["async_ops.py::f1"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );
    assert!(
        !summary.functions["async_ops.py::f2"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );
    assert!(
        summary.functions["async_ops.py::f3"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );
    assert_eq!(
        summary.functions["async_ops.py::f3"].blocking_callees,
        vec!["time.sleep"]
    );
    assert!(
        summary.functions["async_ops.py::f4"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );
}

#[test]
fn cross_file_async_to_sync_helper_chain_propagates_blocking_io() {
    // Deliberately reverse alphabetical order (z -> b -> a) to verify Jacobi order-independence.
    let mut ir = WorkspaceIr::new(".");

    let handler_file = "z_api.py";
    ir.insert_module(make_module(
        1,
        handler_file,
        Language::Python,
        vec![with_async(make_func(
            handler_file,
            "handler",
            "api.handler",
            1,
            Language::Python,
            0..1,
        ))],
        vec![make_call(handler_file, 2, "helper_a", None, false, None)],
    ));

    let helper_a_file = "b_mid.py";
    ir.insert_module(make_module(
        2,
        helper_a_file,
        Language::Python,
        vec![make_func(
            helper_a_file,
            "helper_a",
            "mid.helper_a",
            2,
            Language::Python,
            0..1,
        )],
        vec![make_call(
            helper_a_file,
            2,
            "helper_b",
            Some("low"),
            false,
            None,
        )],
    ));

    let helper_b_file = "a_low.py";
    ir.insert_module(make_module(
        3,
        helper_b_file,
        Language::Python,
        vec![make_func(
            helper_b_file,
            "helper_b",
            "low.helper_b",
            3,
            Language::Python,
            0..1,
        )],
        vec![make_call(
            helper_b_file,
            2,
            "sleep",
            Some("time"),
            true,
            None,
        )],
    ));

    let summary = build_effect_index(&ir, 10);
    assert!(summary.converged);
    assert_eq!(summary.iterations, 3);

    let handler = &summary.functions["z_api.py::api.handler"];
    assert!(handler.flags.has(EffectFlags::IS_ASYNC));
    assert!(handler.flags.has(EffectFlags::CALLS_BLOCKING_IO));
    assert_eq!(handler.blocking_callees, vec!["time.sleep"]);

    let mid = &summary.functions["b_mid.py::mid.helper_a"];
    assert!(!mid.flags.has(EffectFlags::IS_ASYNC));
    assert!(mid.flags.has(EffectFlags::CALLS_BLOCKING_IO));
    assert_eq!(mid.blocking_callees, vec!["time.sleep"]);

    let low = &summary.functions["a_low.py::low.helper_b"];
    assert!(!low.flags.has(EffectFlags::IS_ASYNC));
    assert!(low.flags.has(EffectFlags::CALLS_BLOCKING_IO));
    assert_eq!(low.blocking_callees, vec!["time.sleep"]);
}

#[test]
fn offload_boundary_stops_blocking_io_propagation() {
    let mut ir = WorkspaceIr::new(".");
    let file = "pool.rs";
    let ops = vec![
        make_call(file, 2, "spawn_blocking", Some("tokio::task"), false, None),
        make_call(file, 5, "sleep", Some("std::thread"), false, None),
    ];
    let funcs = vec![
        with_async(make_func(
            file,
            "handler",
            "handler",
            1,
            Language::Rust,
            0..1,
        )),
        make_func(
            file,
            "spawn_blocking",
            "spawn_blocking",
            2,
            Language::Rust,
            1..2,
        ),
    ];
    ir.insert_module(make_module(1, file, Language::Rust, funcs, ops));

    let summary = build_effect_index(&ir, 8);
    assert!(summary.converged);
    assert!(
        !summary.functions["pool.rs::handler"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );
    assert!(
        summary.functions["pool.rs::spawn_blocking"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );
}

#[test]
fn mutual_recursion_converges_cleanly() {
    let mut ir = WorkspaceIr::new(".");
    let file = "cycle.rs";
    let ops = vec![
        // a calls b and acquires a lock
        make_call(file, 2, "b", None, false, None),
        UirOp::LockAcquire {
            target: "mu_a".to_string(),
            lock_kind: "Mutex".to_string(),
            guard_var: Some("g".to_string()),
            span: make_span(file, 3),
        },
        // b calls a and calls blocking sleep
        make_call(file, 6, "a", None, false, None),
        make_call(file, 7, "std::thread::sleep", None, false, None),
    ];
    let funcs = vec![
        make_func(file, "a", "a", 1, Language::Rust, 0..2),
        make_func(file, "b", "b", 2, Language::Rust, 2..4),
    ];
    ir.insert_module(make_module(1, file, Language::Rust, funcs, ops));

    let summary = build_effect_index(&ir, 10);
    assert!(summary.converged);
    assert_eq!(summary.iterations, 2);

    let a = &summary.functions["cycle.rs::a"];
    let b = &summary.functions["cycle.rs::b"];
    assert!(a.flags.has(EffectFlags::CALLS_BLOCKING_IO));
    assert!(a.flags.has(EffectFlags::ACQUIRES_LOCK));
    assert_eq!(a.blocking_callees, vec!["std::thread::sleep"]);
    assert_eq!(a.lock_targets, vec!["mu_a"]);

    assert!(b.flags.has(EffectFlags::CALLS_BLOCKING_IO));
    assert!(b.flags.has(EffectFlags::ACQUIRES_LOCK));
    assert_eq!(b.blocking_callees, vec!["std::thread::sleep"]);
    assert!(b.lock_targets.is_empty());
}

#[test]
fn iteration_bound_cap_reports_non_convergence_on_deep_chain() {
    // Chain: f0 -> f1 -> f2 -> f3 -> std::thread::sleep (3 propagation hops).
    let mut ir = WorkspaceIr::new(".");
    let file = "chain.rs";
    let ops = vec![
        make_call(file, 1, "f1", None, false, None),
        make_call(file, 2, "f2", None, false, None),
        make_call(file, 3, "f3", None, false, None),
        make_call(file, 4, "std::thread::sleep", None, false, None),
    ];
    let funcs = vec![
        with_async(make_func(file, "f0", "f0", 1, Language::Rust, 0..1)),
        make_func(file, "f1", "f1", 2, Language::Rust, 1..2),
        make_func(file, "f2", "f2", 3, Language::Rust, 2..3),
        make_func(file, "f3", "f3", 4, Language::Rust, 3..4),
    ];
    ir.insert_module(make_module(1, file, Language::Rust, funcs, ops));

    let capped = build_effect_index(&ir, 1);
    assert!(!capped.converged);
    assert_eq!(capped.iterations, 1);
    assert!(
        capped.functions["chain.rs::f2"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );
    assert!(
        !capped.functions["chain.rs::f1"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );
    assert!(
        !capped.functions["chain.rs::f0"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );

    // max_iters = 0 clamps to 1 iteration safely.
    let zero_cap = build_effect_index(&ir, 0);
    assert!(!zero_cap.converged);
    assert_eq!(zero_cap.iterations, 1);

    // 4th iteration detects quiescence and marks converged = true.
    let full = build_effect_index(&ir, 4);
    assert!(full.converged);
    assert_eq!(full.iterations, 4);
    assert!(
        full.functions["chain.rs::f0"]
            .flags
            .has(EffectFlags::CALLS_BLOCKING_IO)
    );
    assert_eq!(
        full.functions["chain.rs::f0"].blocking_callees,
        vec!["std::thread::sleep"]
    );

    // Empty workspace converges in 1 iteration even when max_iters = 1.
    let empty = build_effect_index(&WorkspaceIr::new("."), 1);
    assert!(empty.converged);
    assert_eq!(empty.iterations, 1);
}

#[test]
fn returns_optional_covers_rust_python_and_return_none_literal() {
    let rs_opt = with_return(
        make_func("opt.rs", "opt", "opt", 1, Language::Rust, 0..0),
        TypeKind::Optional("T".to_string()),
    );
    assert!(function_returns_optional(&rs_opt));

    let rs_named_opt = with_return(
        make_func("opt.rs", "named_opt", "named_opt", 2, Language::Rust, 0..0),
        TypeKind::Named("std::option::Option<i32>".to_string()),
    );
    assert!(function_returns_optional(&rs_named_opt));

    let rs_result_opt = with_return(
        make_func("opt.rs", "res_opt", "res_opt", 3, Language::Rust, 0..0),
        TypeKind::Named("Result<Option<i32>, Error>".to_string()),
    );
    assert!(!function_returns_optional(&rs_result_opt));

    let py_opt = with_return(
        make_func("opt.py", "opt", "opt", 4, Language::Python, 0..0),
        TypeKind::Optional("int".to_string()),
    );
    assert!(function_returns_optional(&py_opt));

    let py_named_opt = with_return(
        make_func(
            "opt.py",
            "named_opt",
            "named_opt",
            5,
            Language::Python,
            0..0,
        ),
        TypeKind::Named("typing.Optional[str]".to_string()),
    );
    assert!(function_returns_optional(&py_named_opt));

    let py_union_pipe = with_return(
        make_func("opt.py", "pipe_opt", "pipe_opt", 6, Language::Python, 0..0),
        TypeKind::Named("int | None".to_string()),
    );
    assert!(function_returns_optional(&py_union_pipe));

    let py_union_generic = with_return(
        make_func(
            "opt.py",
            "union_opt",
            "union_opt",
            7,
            Language::Python,
            0..0,
        ),
        TypeKind::Named("Union[str, None]".to_string()),
    );
    assert!(function_returns_optional(&py_union_generic));

    let py_void = with_return(
        make_func("opt.py", "void_fn", "void_fn", 8, Language::Python, 0..0),
        TypeKind::Named("None".to_string()),
    );
    assert!(!function_returns_optional(&py_void));

    let py_callable_nested = with_return(
        make_func("opt.py", "cb", "cb", 9, Language::Python, 0..0),
        TypeKind::Named("Callable[[int | None], str]".to_string()),
    );
    assert!(!function_returns_optional(&py_callable_nested));

    // Pass-1 body inspection detects Python `return None` and `return (None)`.
    let file = "ret_none.py";
    let ops = vec![
        UirOp::Return {
            expr: Some("None".to_string()),
            span: make_span(file, 2),
        },
        UirOp::Return {
            expr: Some("(None)".to_string()),
            span: make_span(file, 5),
        },
        UirOp::Return {
            expr: Some("None == x".to_string()),
            span: make_span(file, 8),
        },
    ];
    let funcs = vec![
        make_func(file, "r1", "r1", 10, Language::Python, 0..1),
        make_func(file, "r2", "r2", 11, Language::Python, 1..2),
        make_func(file, "r3", "r3", 12, Language::Python, 2..3),
    ];
    let mut ir = WorkspaceIr::new(".");
    ir.insert_module(make_module(1, file, Language::Python, funcs, ops));

    let summary = build_effect_index(&ir, 4);
    assert!(
        summary.functions["ret_none.py::r1"]
            .flags
            .has(EffectFlags::RETURNS_OPTIONAL)
    );
    assert!(
        summary.functions["ret_none.py::r2"]
            .flags
            .has(EffectFlags::RETURNS_OPTIONAL)
    );
    assert!(
        !summary.functions["ret_none.py::r3"]
            .flags
            .has(EffectFlags::RETURNS_OPTIONAL)
    );
}

#[test]
fn all_nine_effect_flags_propagation_rules_and_determinism() {
    let mut ir = WorkspaceIr::new(".");
    let file = "effects.py";
    let ops = vec![
        // caller invokes callee
        make_call(file, 2, "callee", None, false, None),
        // callee triggers every remaining flag
        make_call(file, 5, "time.sleep", None, true, None),
        make_call(file, 6, "os.system", None, true, None),
        make_call(file, 7, "time.sleep", None, true, None), // duplicate for dedup test
        UirOp::Return {
            expr: Some("None".to_string()),
            span: make_span(file, 8),
        },
        UirOp::SpawnTask {
            callee: "bg_worker".to_string(),
            detached: true,
            span: make_span(file, 9),
        },
        UirOp::GlobalMut {
            target: "STATE".to_string(),
            kind: "global".to_string(),
            span: make_span(file, 10),
        },
        UirOp::LockAcquire {
            target: "z_lock".to_string(),
            lock_kind: "Lock".to_string(),
            guard_var: None,
            span: make_span(file, 11),
        },
        UirOp::LockAcquire {
            target: "a_lock".to_string(),
            lock_kind: "Lock".to_string(),
            guard_var: None,
            span: make_span(file, 12),
        },
        UirOp::ResourceAcquire {
            target: "fh".to_string(),
            kind: "file".to_string(),
            var: Some("f".to_string()),
            scoped: true,
            span: make_span(file, 13),
        },
        UirOp::UnsafeOp {
            kind: "ffi".to_string(),
            detail: "ctypes".to_string(),
            span: make_span(file, 14),
        },
        UirOp::ExceptHandler {
            exception_types: vec!["Exception".to_string()],
            binding: None,
            is_bare: false,
            is_swallowed: true,
            span: make_span(file, 15),
        },
    ];
    let funcs = vec![
        make_func(file, "caller", "caller", 1, Language::Python, 0..1),
        with_async(make_func(
            file,
            "callee",
            "callee",
            2,
            Language::Python,
            1..12,
        )),
    ];
    ir.insert_module(make_module(1, file, Language::Python, funcs, ops));

    let summary = build_effect_index(&ir, 8);
    let callee = &summary.functions["effects.py::callee"];
    assert_eq!(
        callee.flags.names(),
        vec![
            "IS_ASYNC",
            "CALLS_BLOCKING_IO",
            "RETURNS_OPTIONAL",
            "SPAWNS_TASK",
            "HOLDS_GLOBAL_MUT",
            "ACQUIRES_LOCK",
            "OPENS_RESOURCE",
            "UNSAFE_BLOCK",
            "SWALLOWS_EXCEPTION",
        ]
    );
    assert_eq!(callee.blocking_callees, vec!["os.system", "time.sleep"]);
    assert_eq!(callee.lock_targets, vec!["a_lock", "z_lock"]);
    assert_eq!(callee.callees, vec!["os.system", "time.sleep"]);

    let caller = &summary.functions["effects.py::caller"];
    assert_eq!(
        caller.flags.names(),
        vec![
            "CALLS_BLOCKING_IO",
            "SPAWNS_TASK",
            "HOLDS_GLOBAL_MUT",
            "ACQUIRES_LOCK",
        ]
    );
    assert_eq!(caller.blocking_callees, vec!["os.system", "time.sleep"]);
    assert!(caller.lock_targets.is_empty());
}

#[test]
fn resolve_callee_effects_handles_exact_qualified_parent_unique_ambiguous_and_stdlib() {
    let mut ir = WorkspaceIr::new(".");

    // File a.rs has two structs implementing `work` and a caller `Worker::run` calling `self.work`.
    let ops_a = vec![make_call("a.rs", 2, "work", Some("self"), true, None)];
    let mut caller_fn = make_func("a.rs", "run", "Worker::run", 1, Language::Rust, 0..1);
    caller_fn.is_method = true;
    caller_fn.parent_type = Some("Worker".to_string());

    let mut worker_work = make_func("a.rs", "work", "Worker::work", 2, Language::Rust, 1..2);
    worker_work.parent_type = Some("Worker".to_string());

    let mut other_work = make_func("a.rs", "work", "Other::work", 3, Language::Rust, 2..3);
    other_work.parent_type = Some("Other".to_string());

    let mut ops_a_full = ops_a;
    ops_a_full.push(make_call(
        "a.rs",
        10,
        "std::thread::sleep",
        None,
        false,
        None,
    ));
    ops_a_full.push(UirOp::LockAcquire {
        target: "other_mu".to_string(),
        lock_kind: "Mutex".to_string(),
        guard_var: None,
        span: make_span("a.rs", 12),
    });
    ir.insert_module(make_module(
        1,
        "a.rs",
        Language::Rust,
        vec![caller_fn, worker_work, other_work],
        ops_a_full,
    ));

    // File b.py has unique `only_here` and duplicate `dup`.
    ir.insert_module(make_module(
        2,
        "b.py",
        Language::Python,
        vec![
            make_func(
                "b.py",
                "only_here",
                "mod_b.only_here",
                4,
                Language::Python,
                0..0,
            ),
            make_func("b.py", "dup", "mod_b.dup", 5, Language::Python, 0..0),
            make_func("b.py", "sleep", "mod_b.sleep", 6, Language::Python, 0..0),
        ],
        Vec::new(),
    ));

    // File c.py also has `dup`.
    ir.insert_module(make_module(
        3,
        "c.py",
        Language::Python,
        vec![make_func(
            "c.py",
            "dup",
            "mod_c.dup",
            7,
            Language::Python,
            0..0,
        )],
        Vec::new(),
    ));

    let summary = build_effect_index(&ir, 8);

    // Exact key lookup.
    let exact = resolve_callee_effects(&summary, "c.py", "b.py::mod_b.only_here");
    assert_eq!(exact.len(), 1);
    assert_eq!(exact[0].qualified_name, "mod_b.only_here");

    // Same-file exact qualified lookup.
    let local_q = resolve_callee_effects(&summary, "a.rs", "Other::work");
    assert_eq!(local_q.len(), 1);
    assert_eq!(local_q[0].qualified_name, "Other::work");

    // Same-file multiple matches returned in deterministic sorted key order.
    let local_multi = resolve_callee_effects(&summary, "a.rs", "work");
    assert_eq!(
        local_multi
            .iter()
            .map(|f| f.qualified_name.as_str())
            .collect::<Vec<_>>(),
        vec!["Other::work", "Worker::work"]
    );

    // Pass 2 used `parent_type = Some("Worker")` so `Worker::run` gets Worker::work's blocking
    // flag without inheriting Other::work's lock.
    let worker_run = &summary.functions["a.rs::Worker::run"];
    assert!(worker_run.flags.has(EffectFlags::CALLS_BLOCKING_IO));
    assert!(!worker_run.flags.has(EffectFlags::ACQUIRES_LOCK));

    // `self.only_here` must NOT escape to b.py.
    assert!(resolve_callee_effects(&summary, "a.rs", "self.only_here").is_empty());

    // Unique short-name fallback across files succeeds.
    let unique = resolve_callee_effects(&summary, "a.rs", "only_here");
    assert_eq!(unique.len(), 1);
    assert_eq!(unique[0].file, "b.py");

    // Qualified cross-file lookup disambiguates `dup`.
    let cross_q = resolve_callee_effects(&summary, "a.rs", "mod_c.dup");
    assert_eq!(cross_q.len(), 1);
    assert_eq!(cross_q[0].file, "c.py");

    // Ambiguous unqualified short-name fallback returns empty.
    assert!(resolve_callee_effects(&summary, "a.rs", "dup").is_empty());

    // Known external stdlib prefix does not jump to `b.py::mod_b.sleep`.
    assert!(resolve_callee_effects(&summary, "a.rs", "time.sleep").is_empty());

    // Manually unsorted `by_short_name` list still returns deterministic sorted output.
    let mut manual_funcs = BTreeMap::new();
    for (key, qn) in [("a.rs::S2::f", "S2::f"), ("a.rs::S1::f", "S1::f")] {
        manual_funcs.insert(
            key.to_string(),
            FunctionEffect {
                file: "a.rs".to_string(),
                name: "f".to_string(),
                qualified_name: qn.to_string(),
                sym_id: SymId(1),
                span: make_span("a.rs", 1),
                flags: EffectFlags::NONE,
                callees: Vec::new(),
                blocking_callees: Vec::new(),
                lock_targets: Vec::new(),
            },
        );
    }
    let mut manual_short = BTreeMap::new();
    manual_short.insert(
        "f".to_string(),
        vec!["a.rs::S2::f".to_string(), "a.rs::S1::f".to_string()],
    );
    let manual = EffectSummary {
        functions: manual_funcs,
        by_short_name: manual_short,
        iterations: 1,
        converged: true,
    };
    let manual_res = resolve_callee_effects(&manual, "a.rs", "f");
    assert_eq!(
        manual_res
            .iter()
            .map(|f| f.qualified_name.as_str())
            .collect::<Vec<_>>(),
        vec!["S1::f", "S2::f"]
    );
}

#[test]
fn qualified_callee_with_matching_receiver_is_not_doubled() {
    assert!(is_known_blocking_call(
        Language::Python,
        "time.sleep",
        Some("time")
    ));
    assert!(is_known_blocking_call(
        Language::Rust,
        "fs::read_to_string",
        Some("fs")
    ));

    let mut ir = WorkspaceIr::new(".");
    let ops = vec![make_call(
        "py/app.py",
        2,
        "time.sleep",
        Some("time"),
        true,
        None,
    )];
    let func = make_func("py/app.py", "block", "block", 1, Language::Python, 0..1);
    ir.insert_module(make_module(
        1,
        "py/app.py",
        Language::Python,
        vec![func],
        ops,
    ));
    let summary = build_effect_index(&ir, 4);
    let fe = summary
        .functions
        .get("py/app.py::block")
        .expect("block effect");
    assert!(fe.flags.has(EffectFlags::CALLS_BLOCKING_IO));
    assert_eq!(fe.callees, vec!["time.sleep"]);
    assert_eq!(fe.blocking_callees, vec!["time.sleep"]);
}
