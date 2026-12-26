use ur_core::{Language, ScopeKind, TypeKind, UirFunction, UirModule, UirOp, UirTypeDef};
use ur_lexer::lex_rust;

use crate::{CRATE_VERSION, parse_rust, parse_rust_tokens};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn parse(src: &[u8]) -> UirModule {
    parse_rust("src/sample.rs", src, SHA)
}

fn find_fn<'a>(module: &'a UirModule, name: &str) -> &'a UirFunction {
    module
        .functions
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| {
            panic!(
                "function `{name}` not found; available: {:?}",
                module
                    .functions
                    .iter()
                    .map(|f| f.name.as_str())
                    .collect::<Vec<_>>()
            )
        })
}

fn find_type<'a>(module: &'a UirModule, kind: &str, name: &str) -> &'a UirTypeDef {
    module
        .type_defs
        .iter()
        .find(|t| t.kind == kind && t.name == name)
        .unwrap_or_else(|| {
            panic!(
                "type `{kind} {name}` not found; available: {:?}",
                module
                    .type_defs
                    .iter()
                    .map(|t| (t.kind.as_str(), t.name.as_str()))
                    .collect::<Vec<_>>()
            )
        })
}

#[test]
fn crate_version_and_token_entry_point_parity() {
    assert!(!CRATE_VERSION.is_empty());
    let src = b"pub fn alpha(x: i32) -> i32 { x + 1 }\n";
    let lex = lex_rust(src);
    let via_src = parse_rust("src/lib.rs", src, SHA);
    let via_tok = parse_rust_tokens("src/lib.rs", src, SHA, &lex);
    assert_eq!(via_src, via_tok);
    assert_eq!(via_src.language, Language::Rust);
    assert_eq!(via_src.sha256, SHA);
    assert_eq!(via_src.path, "src/lib.rs");
    assert_ne!(via_src.file_id.0, 0);
}

#[test]
fn use_and_mod_extraction_grouped_aliased_wildcard_nested() {
    let src = br#"
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as IoRead;
use crate::prelude::*;
use std::{fs::File, path::{Path, PathBuf}};
use super::utils::helper;
mod child;
pub mod inline_mod {
    pub fn inner() {}
}
"#;
    let m = parse(src);
    assert!(
        m.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        m.diagnostics
    );

    let grouped = m
        .imports
        .iter()
        .find(|i| i.module == "std::collections")
        .expect("grouped std::collections import");
    assert_eq!(grouped.items, vec!["BTreeMap", "BTreeSet"]);
    assert!(!grouped.is_wildcard);
    assert!(!grouped.is_relative);
    assert_eq!(grouped.alias, None);

    let aliased = m
        .imports
        .iter()
        .find(|i| i.module == "std::io::Read")
        .expect("aliased std::io::Read import");
    assert_eq!(aliased.alias.as_deref(), Some("IoRead"));
    assert!(!aliased.is_wildcard);

    let wild = m
        .imports
        .iter()
        .find(|i| i.module == "crate::prelude")
        .expect("wildcard crate::prelude import");
    assert!(wild.is_wildcard);
    assert!(wild.is_relative);
    assert_eq!(wild.items, vec!["*"]);

    let nested_fs = m
        .imports
        .iter()
        .find(|i| i.module == "std::fs")
        .expect("nested std::fs import");
    assert_eq!(nested_fs.items, vec!["File"]);

    let nested_path = m
        .imports
        .iter()
        .find(|i| i.module == "std::path")
        .expect("nested std::path import");
    assert_eq!(nested_path.items, vec!["Path", "PathBuf"]);

    let rel = m
        .imports
        .iter()
        .find(|i| i.module == "super::utils::helper")
        .expect("relative super import");
    assert!(rel.is_relative);

    let mod_decl = m
        .imports
        .iter()
        .find(|i| i.module == "child")
        .expect("mod child import");
    assert!(mod_decl.is_relative);
    assert_eq!(mod_decl.items, vec!["child"]);

    let inner = find_fn(&m, "inner");
    assert!(inner.is_public);
    assert_eq!(inner.qualified_name, "sample::inline_mod::inner");
}

#[test]
fn structs_enums_traits_impl_methods_and_tests() {
    let src = br#"
pub trait Runner: Send + Sync {
    fn run(&self, limit: usize) -> Result<i32, String>;
}

#[derive(Debug)]
pub struct Worker {
    pub id: u64,
    name: String,
}

pub enum State {
    Idle,
    Running(u32),
    Stopped { code: i32 },
}

impl Worker {
    pub fn new(id: u64, name: String) -> Self {
        Self { id, name }
    }

    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Runner for Worker {
    fn run(&self, limit: usize) -> Result<i32, String> {
        Ok(limit as i32)
    }
}

#[test]
fn unit_check() {
    assert_eq!(1 + 1, 2);
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn async_unit_check() {
        assert!(true);
    }
}
"#;
    let m = parse(src);
    assert!(
        m.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        m.diagnostics
    );

    let runner = find_type(&m, "trait", "Runner");
    assert!(runner.is_public);
    assert_eq!(runner.bases, vec!["Send", "Sync"]);
    assert_eq!(runner.methods, vec!["run"]);

    let worker = find_type(&m, "struct", "Worker");
    assert!(worker.is_public);
    assert_eq!(worker.fields, vec!["id", "name"]);
    assert!(worker.bases.contains(&"Runner".to_string()));
    assert!(worker.methods.contains(&"new".to_string()));
    assert!(worker.methods.contains(&"id".to_string()));
    assert!(worker.methods.contains(&"run".to_string()));
    assert!(worker.decorators.iter().any(|d| d.contains("derive")));

    let state = find_type(&m, "enum", "State");
    assert_eq!(state.fields, vec!["Idle", "Running", "Stopped"]);

    let new_fn = find_fn(&m, "new");
    assert!(new_fn.is_method);
    assert!(new_fn.is_public);
    assert_eq!(new_fn.parent_type.as_deref(), Some("Worker"));
    assert_eq!(new_fn.params.len(), 2);

    let run_method = m
        .functions
        .iter()
        .find(|f| f.name == "run" && f.parent_type.as_deref() == Some("Worker"))
        .expect("Worker::run");
    assert!(run_method.is_method);
    assert!(run_method.params[0].is_self);
    assert_eq!(
        run_method.return_type,
        Some(TypeKind::Result("i32, String".to_string()))
    );

    let unit_check = find_fn(&m, "unit_check");
    assert!(unit_check.is_test);
    let unit_ops = &m.ops[unit_check.op_start..unit_check.op_end];
    assert!(unit_ops.iter().any(|op| matches!(
        op,
        UirOp::Assert {
            is_test_assert: true,
            ..
        }
    )));

    let async_check = find_fn(&m, "async_unit_check");
    assert!(async_check.is_test);
    assert!(async_check.is_async);
}

#[test]
fn rust_lifetimes_bug_rs_004() {
    let src = br#"
pub fn version() -> &'static str {
    "0.1.0"
}

pub fn pick<'a, 'b: 'a>(left: &'a str, right: &'b mut String) -> &'a str {
    'outer: loop {
        break 'outer left;
    }
}
"#;
    let m = parse(src);
    assert!(
        m.diagnostics.is_empty(),
        "unexpected diagnostics for lifetimes: {:?}",
        m.diagnostics
    );

    let version = find_fn(&m, "version");
    assert!(version.is_public);
    assert_eq!(
        version.return_type,
        Some(TypeKind::Reference {
            mutable: false,
            target: "str".to_string(),
        })
    );

    let pick = find_fn(&m, "pick");
    assert_eq!(pick.params.len(), 2);
    assert_eq!(
        pick.params[0].type_hint,
        Some(TypeKind::Reference {
            mutable: false,
            target: "str".to_string(),
        })
    );
    assert_eq!(
        pick.params[1].type_hint,
        Some(TypeKind::Reference {
            mutable: true,
            target: "String".to_string(),
        })
    );
    assert_eq!(
        pick.return_type,
        Some(TypeKind::Reference {
            mutable: false,
            target: "str".to_string(),
        })
    );
}

#[test]
fn async_locks_drop_and_spawns() {
    let src = br#"
pub async fn process(mu: &Mutex<i32>) {
    let guard = mu.lock().await;
    work().await;
    drop(guard);
    thread::spawn(|| {
        bg();
    });
    tokio::spawn(async move {
        task().await;
    });
}
"#;
    let m = parse(src);
    assert!(
        m.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        m.diagnostics
    );

    let f = find_fn(&m, "process");
    assert!(f.is_async);
    let ops = &m.ops[f.op_start..f.op_end];

    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::LockAcquire {
            target,
            lock_kind,
            guard_var: Some(g),
            ..
        } if target == "mu" && lock_kind == "lock" && g == "guard"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::Await { expr, .. } if expr == "mu.lock()"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::LockRelease { target, .. } if target == "guard"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::SpawnTask { callee, detached: true, .. } if callee == "thread::spawn"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::SpawnTask { callee, detached: true, .. } if callee == "tokio::spawn"
    )));
}

#[test]
fn arith_index_guard_unsafe_static_mut_and_unwrap() {
    let src = br#"
static mut G: i32 = 0;

pub fn risky(a: i32, b: i32, arr: &[i32], i: usize, opt: Option<i32>) -> i32 {
    if b != 0 {
        let x = a / b;
        let y = arr[i];
        let z = opt.unwrap();
        unsafe {
            G = x + y + z;
        }
        return x;
    }
    0
}
"#;
    let m = parse(src);
    assert!(
        m.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        m.diagnostics
    );

    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::GlobalMut { target, kind, .. } if target == "G" && kind == "static_mut"
    )));

    let f = find_fn(&m, "risky");
    let ops = &m.ops[f.op_start..f.op_end];

    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::BranchCond { kind, cond, is_guard: true, .. }
            if kind == "if" && cond.contains("b != 0")
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::Compare { op: cmp, lhs, rhs, .. } if cmp == "!=" && lhs == "b" && rhs == "0"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::BinOp { op: bop, lhs, rhs, result_var: Some(rv), .. }
            if bop == "/" && lhs == "a" && rhs == "b" && rv == "x"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::Index { target, index, result_var: Some(rv), .. }
            if target == "arr" && index == "i" && rv == "y"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::UnwrapOrDeref { kind, target, .. } if kind == "unwrap" && target == "opt"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::UnsafeOp { kind, .. } if kind == "unsafe_block"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::ScopeEnter {
            kind: ScopeKind::Unsafe,
            ..
        }
    )));
}

#[test]
fn format_macro_and_sqlx_query() {
    let src = br#"
pub async fn load_user(pool: &Pool, user_id: &str) {
    let q = format!("SELECT * FROM t WHERE id = {}", user_id);
    sqlx::query(&q).fetch_one(pool).await;
}
"#;
    let m = parse(src);
    assert!(
        m.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        m.diagnostics
    );

    let f = find_fn(&m, "load_user");
    let ops = &m.ops[f.op_start..f.op_end];

    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::Call { callee, .. } if callee == "format!"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::StringLit { value, is_format: true, is_raw: false, .. }
            if value == "SELECT * FROM t WHERE id = {}"
    )));
    assert!(ops.iter().any(|op| matches!(
        op,
        UirOp::Call { callee, is_method: false, .. } if callee == "sqlx::query"
    )));
}

#[test]
fn allow_attribute_and_ur_ignore_suppressions() {
    let src = br#"
#[allow(dead_code, clippy::unwrap_used)]
pub fn suppressed() {
    // ur-ignore: SQLI-001 -- validated upstream
    let x = 1;
}
"#;
    let m = parse(src);
    assert!(
        m.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        m.diagnostics
    );

    assert!(m.suppressions.iter().any(|s| {
        s.kind == "allow"
            && s.rules.iter().any(|r| r == "dead_code")
            && s.rules.iter().any(|r| r == "clippy::unwrap_used")
    }));
    assert!(m.suppressions.iter().any(|s| {
        s.kind == "ur-ignore"
            && s.rules == vec!["SQLI-001"]
            && s.reason.as_deref() == Some("validated upstream")
    }));
    assert!(
        m.ops
            .iter()
            .filter(|op| matches!(op, UirOp::Suppression { .. }))
            .count()
            >= 2
    );
}

#[test]
fn ten_thousand_nested_braces_and_parens_no_stack_overflow() {
    const DEPTH: usize = 10_000;

    let mut braces = String::with_capacity(DEPTH * 2 + 32);
    braces.push_str("pub fn deep_braces() { ");
    for _ in 0..DEPTH {
        braces.push('{');
    }
    braces.push_str("let x = 1;");
    for _ in 0..DEPTH {
        braces.push('}');
    }
    braces.push_str(" }\n");

    let m_braces = parse(braces.as_bytes());
    assert!(m_braces.max_nesting_depth >= DEPTH as u32);
    let enters = m_braces
        .ops
        .iter()
        .filter(|op| matches!(op, UirOp::ScopeEnter { .. }))
        .count();
    let exits = m_braces
        .ops
        .iter()
        .filter(|op| matches!(op, UirOp::ScopeExit { .. }))
        .count();
    assert_eq!(enters, exits);
    assert!(enters > DEPTH);
    let fb = find_fn(&m_braces, "deep_braces");
    assert_eq!(fb.name, "deep_braces");
    drop(m_braces);

    let mut parens = String::with_capacity(DEPTH * 2 + 48);
    parens.push_str("pub fn deep_parens() { let x = ");
    for _ in 0..DEPTH {
        parens.push('(');
    }
    parens.push('1');
    for _ in 0..DEPTH {
        parens.push(')');
    }
    parens.push_str("; }\n");

    let m_parens = parse(parens.as_bytes());
    let fp = find_fn(&m_parens, "deep_parens");
    let ops = &m_parens.ops[fp.op_start..fp.op_end];
    assert!(
        ops.iter()
            .any(|op| matches!(op, UirOp::Assign { target, is_decl: true, .. } if target == "x"))
    );
    drop(m_parens);
}

#[test]
fn broken_syntax_recovery_extracts_subsequent_good_fn() {
    let src = br#"
fn broken() {
    let missing_semi = 123
    let after = 456;
}
}
fn good() -> i32 {
    7
}
"#;
    let m = parse(src);
    assert!(
        !m.diagnostics.is_empty(),
        "expected diagnostic for stray closing brace"
    );
    let good = find_fn(&m, "good");
    assert_eq!(
        good.return_type,
        Some(TypeKind::Primitive("i32".to_string()))
    );

    // Determinism check: identical input yields identical UirModule output.
    let m2 = parse(src);
    assert_eq!(m, m2);

    // Unclosed brace at EOF unwinds cleanly with balanced scopes and diagnostic.
    let unclosed = parse(b"fn open() { let x = 1;");
    assert!(
        unclosed
            .diagnostics
            .iter()
            .any(|d| d.message.contains("unclosed"))
    );
    let u_enters = unclosed
        .ops
        .iter()
        .filter(|op| matches!(op, UirOp::ScopeEnter { .. }))
        .count();
    let u_exits = unclosed
        .ops
        .iter()
        .filter(|op| matches!(op, UirOp::ScopeExit { .. }))
        .count();
    assert_eq!(u_enters, u_exits);
}

#[test]
fn invalid_utf8_bytes_and_crlf_spans() {
    let mut src = Vec::new();
    src.extend_from_slice(b"// comment \xff\xfe bytes\r\n");
    src.extend_from_slice(b"pub fn crlf_ok() {\r\n");
    src.extend_from_slice(b"    let s = \"bad\x80utf8\";\r\n");
    src.extend_from_slice(b"}\r\n");

    let m = parse(&src);
    let f = find_fn(&m, "crlf_ok");
    assert_eq!(f.span.start_line, 2);
    assert_eq!(f.span.start_col, 1);
    assert_eq!(f.span.end_line, 4);

    let ops = &m.ops[f.op_start..f.op_end];
    let lit = ops
        .iter()
        .find_map(|op| match op {
            UirOp::StringLit { value, span, .. } => Some((value, span)),
            _ => None,
        })
        .expect("lossy string literal op");
    assert!(lit.0.contains('\u{FFFD}'));
    assert_eq!(lit.1.start_line, 3);
}
