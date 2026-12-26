//! Comprehensive unit tests for `ur-parser-py`.

use ur_core::{Language, ScopeKind, TypeKind, UirOp};
use ur_lexer::{LexOutput, Token, TokenKind};

use crate::{parse_python, parse_python_tokens};

fn sha_stub() -> &'static str {
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}

fn assert_balanced_scopes(ops: &[UirOp]) {
    let mut stack: Vec<(ScopeKind, u32)> = Vec::new();
    for op in ops {
        match op {
            UirOp::ScopeEnter { kind, depth, .. } => {
                assert_eq!(*depth, stack.len() as u32, "ScopeEnter depth mismatch");
                stack.push((*kind, *depth));
            }
            UirOp::ScopeExit { kind, depth, .. } => {
                let (open_kind, open_depth) = stack.pop().expect("unexpected ScopeExit");
                assert_eq!(*kind, open_kind, "ScopeExit kind mismatch");
                assert_eq!(*depth, open_depth, "ScopeExit depth mismatch");
            }
            _ => {}
        }
    }
    assert!(stack.is_empty(), "unclosed scopes remain: {stack:?}");
}

#[test]
fn imports_absolute_aliased_relative_and_wildcard() {
    let src = br#"
import os, sys as s
from pkg.sub import a, b as c
from . import rel
from ..utils import *
from typing import (
    Optional,
    List,
)
from mod import foo as bar
"#;
    let m = parse_python("pkg/mod.py", src, sha_stub());
    assert_eq!(m.language, Language::Python);
    assert!(m.diagnostics.is_empty(), "diags: {:?}", m.diagnostics);
    assert_eq!(m.imports.len(), 7);

    assert_eq!(m.imports[0].module, "os");
    assert_eq!(m.imports[0].alias, None);
    assert!(!m.imports[0].is_relative);
    assert!(!m.imports[0].is_wildcard);

    assert_eq!(m.imports[1].module, "sys");
    assert_eq!(m.imports[1].alias.as_deref(), Some("s"));

    assert_eq!(m.imports[2].module, "pkg.sub");
    assert_eq!(m.imports[2].items, vec!["a", "b"]);
    assert!(!m.imports[2].is_relative);
    assert!(!m.imports[2].is_wildcard);

    assert_eq!(m.imports[3].module, ".");
    assert_eq!(m.imports[3].items, vec!["rel"]);
    assert!(m.imports[3].is_relative);
    assert!(!m.imports[3].is_wildcard);

    assert_eq!(m.imports[4].module, "..utils");
    assert_eq!(m.imports[4].items, vec!["*"]);
    assert!(m.imports[4].is_relative);
    assert!(m.imports[4].is_wildcard);

    assert_eq!(m.imports[5].module, "typing");
    assert_eq!(m.imports[5].items, vec!["Optional", "List"]);
    assert_eq!(m.imports[6].module, "mod");
    assert_eq!(m.imports[6].items, vec!["foo"]);
    assert_eq!(m.imports[6].alias.as_deref(), Some("bar"));
    assert_balanced_scopes(&m.ops);
}

#[test]
fn classes_methods_async_decorators_defaults_and_optional_types() {
    let src = br#"
@dataclass
class Worker(BaseWorker, Mixin):
    count: int = 0
    label: Optional[str] = None

    def __init__(self, name: str):
        """Initialize worker."""
        self.name = name
        self.items = []

    @staticmethod
    def build(items: list = [], cache: dict = {}, tags: set = set()) -> Optional[int]:
        return None

    async def fetch(self, key: str | None) -> int | None:
        return await load(key)

def _helper():
    pass

@pytest.fixture
def sample_fixture():
    return 1
"#;
    let m = parse_python("worker.py", src, sha_stub());
    assert!(m.diagnostics.is_empty(), "diags: {:?}", m.diagnostics);
    assert_balanced_scopes(&m.ops);

    assert_eq!(m.type_defs.len(), 1);
    let cls = &m.type_defs[0];
    assert_eq!(cls.name, "Worker");
    assert_eq!(cls.bases, vec!["BaseWorker", "Mixin"]);
    assert_eq!(cls.decorators, vec!["@dataclass"]);
    assert_eq!(cls.methods, vec!["__init__", "build", "fetch"]);
    assert!(cls.fields.contains(&"count".to_string()));
    assert!(cls.fields.contains(&"label".to_string()));
    assert!(cls.fields.contains(&"name".to_string()));
    assert!(cls.fields.contains(&"items".to_string()));
    assert!(cls.is_public);

    let init_fn = m
        .functions
        .iter()
        .find(|f| f.name == "__init__")
        .expect("__init__ must exist");
    assert!(init_fn.is_method);
    assert!(!init_fn.is_public);
    assert!(init_fn.has_docstring);
    assert_eq!(init_fn.parent_type.as_deref(), Some("Worker"));
    assert_eq!(init_fn.qualified_name, "Worker.__init__");
    assert!(init_fn.params[0].is_self);

    let build_fn = m
        .functions
        .iter()
        .find(|f| f.name == "build")
        .expect("build must exist");
    assert_eq!(build_fn.decorators, vec!["@staticmethod"]);
    assert_eq!(
        build_fn.return_type,
        Some(TypeKind::Optional("int".to_string()))
    );
    assert_eq!(build_fn.params[0].default_value.as_deref(), Some("[]"));
    assert_eq!(build_fn.params[1].default_value.as_deref(), Some("{}"));
    assert_eq!(build_fn.params[2].default_value.as_deref(), Some("set()"));

    let fetch_fn = m
        .functions
        .iter()
        .find(|f| f.name == "fetch")
        .expect("fetch must exist");
    assert!(fetch_fn.is_async);
    assert_eq!(
        fetch_fn.params[1].type_hint,
        Some(TypeKind::Optional("str".to_string()))
    );
    assert_eq!(
        fetch_fn.return_type,
        Some(TypeKind::Optional("int".to_string()))
    );
    assert!(
        m.function_ops(fetch_fn)
            .iter()
            .any(|op| matches!(op, UirOp::Await { .. }))
    );

    let fix_fn = m
        .functions
        .iter()
        .find(|f| f.name == "sample_fixture")
        .expect("sample_fixture must exist");
    assert_eq!(fix_fn.decorators, vec!["@pytest.fixture"]);
    assert!(fix_fn.is_public);
    assert!(!fix_fn.is_method);
    assert!(!fix_fn.body_hash.is_empty());
}

#[test]
fn resources_with_leaks_try_except_swallowed_and_finally() {
    let src = br#"
def io_patterns(path):
    with open(path, "r") as f:
        data = f.read()
    leaked = open("leak.txt", "w")
    try:
        conn = sqlite3.connect(":memory:")
        cur = conn.cursor()
        cur.execute("SELECT 1")
    except:
        pass
    finally:
        leaked.close()

def ellipsis_swallow():
    try:
        risky()
    except ValueError as err:
        ...

def inline_swallow():
    try:
        risky()
    except: pass

def handled():
    try:
        risky()
    except RuntimeError as e:
        raise ValueError("wrapped") from e
"#;
    let m = parse_python("io_mod.py", src, sha_stub());
    assert!(m.diagnostics.is_empty(), "diags: {:?}", m.diagnostics);
    assert_balanced_scopes(&m.ops);

    let scoped_open = m.ops.iter().any(|op| {
        matches!(
            op,
            UirOp::ResourceAcquire {
                target,
                scoped: true,
                var: Some(v),
                ..
            } if target == "open" && v == "f"
        )
    });
    assert!(scoped_open, "expected scoped with open(...) as f");

    let leaked_open = m.ops.iter().any(|op| {
        matches!(
            op,
            UirOp::ResourceAcquire {
                target,
                scoped: false,
                var: Some(v),
                ..
            } if target == "open" && v == "leaked"
        )
    });
    assert!(leaked_open, "expected unscoped leaked open(...)");

    let sqlite_conn = m.ops.iter().any(|op| {
        matches!(
            op,
            UirOp::ResourceAcquire {
                target,
                scoped: false,
                var: Some(v),
                ..
            } if target == "sqlite3.connect" && v == "conn"
        )
    });
    assert!(sqlite_conn, "expected sqlite3.connect resource acquire");

    let releases: Vec<&str> = m
        .ops
        .iter()
        .filter_map(|op| match op {
            UirOp::ResourceRelease { target, .. } => Some(target.as_str()),
            _ => None,
        })
        .collect();
    assert!(releases.contains(&"f"));
    assert!(releases.contains(&"leaked"));

    let excepts: Vec<(bool, bool, Vec<String>, Option<String>)> = m
        .ops
        .iter()
        .filter_map(|op| match op {
            UirOp::ExceptHandler {
                exception_types,
                binding,
                is_bare,
                is_swallowed,
                ..
            } => Some((
                *is_bare,
                *is_swallowed,
                exception_types.clone(),
                binding.clone(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(excepts.len(), 4);
    assert_eq!(excepts[0], (true, true, vec![], None));
    assert_eq!(
        excepts[1],
        (
            false,
            true,
            vec!["ValueError".to_string()],
            Some("err".to_string())
        )
    );
    assert_eq!(excepts[2], (true, true, vec![], None));
    assert_eq!(
        excepts[3],
        (
            false,
            false,
            vec!["RuntimeError".to_string()],
            Some("e".to_string())
        )
    );

    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::Raise {
            exception_type: Some(t),
            ..
        } if t == "ValueError"
    )));
}

#[test]
fn security_sinks_and_format_and_raw_strings() {
    let src = br#"
def danger(cmd, x, data, uid):
    subprocess.run(cmd, shell=True)
    a = eval(x)
    exec(x)
    obj = pickle.loads(data)
    q = f"SELECT * FROM t WHERE id={uid}"
    r = r"raw\npath"
    rf = rf"fmt\t{uid}"
    return a, obj, q, r, rf
"#;
    let m = parse_python("sec.py", src, sha_stub());
    assert!(m.diagnostics.is_empty(), "diags: {:?}", m.diagnostics);
    assert_balanced_scopes(&m.ops);

    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::Call {
            callee,
            receiver: Some(recv),
            args,
            kwargs,
            is_method: true,
            ..
        } if callee == "subprocess.run"
            && recv == "subprocess"
            && args == &vec!["cmd".to_string()]
            && kwargs == &vec![("shell".to_string(), "True".to_string())]
    )));

    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::Call {
            callee,
            result_var: Some(rv),
            ..
        } if callee == "eval" && rv == "a"
    )));
    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::Call { callee, .. } if callee == "exec"
    )));
    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::Call {
            callee,
            receiver: Some(recv),
            result_var: Some(rv),
            ..
        } if callee == "pickle.loads" && recv == "pickle" && rv == "obj"
    )));

    let fmt_sql = m.ops.iter().any(|op| {
        matches!(
            op,
            UirOp::StringLit {
                value,
                is_format: true,
                is_raw: false,
                ..
            } if value == "SELECT * FROM t WHERE id={uid}"
        )
    });
    assert!(fmt_sql, "expected format SQL string literal");

    let raw_str = m.ops.iter().any(|op| {
        matches!(
            op,
            UirOp::StringLit {
                value,
                is_format: false,
                is_raw: true,
                ..
            } if value == r"raw\npath"
        )
    });
    assert!(raw_str, "expected raw string literal");

    let raw_fmt = m.ops.iter().any(|op| {
        matches!(
            op,
            UirOp::StringLit {
                is_format: true,
                is_raw: true,
                ..
            }
        )
    });
    assert!(raw_fmt, "expected raw format string literal");
}

#[test]
fn locks_spawn_globals_and_test_asserts() {
    let src = br#"
counter = 0

def run_concurrent(lock, coro):
    global counter
    lock.acquire()
    counter += 1
    lock.release()
    with lock as guard:
        task = asyncio.create_task(coro)
    threading.Thread(target=worker)

def test_foo():
    x = 1
    assert x == 1, "must be one"
"#;
    let m = parse_python("conc.py", src, sha_stub());
    assert!(m.diagnostics.is_empty(), "diags: {:?}", m.diagnostics);
    assert_balanced_scopes(&m.ops);

    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::GlobalMut { target, kind, .. } if target == "counter" && kind == "global"
    )));

    let lock_acqs: Vec<(&str, Option<&str>)> = m
        .ops
        .iter()
        .filter_map(|op| match op {
            UirOp::LockAcquire {
                target, guard_var, ..
            } => Some((target.as_str(), guard_var.as_deref())),
            _ => None,
        })
        .collect();
    assert_eq!(lock_acqs.len(), 2);
    assert_eq!(lock_acqs[0], ("lock", None));
    assert_eq!(lock_acqs[1], ("lock", Some("guard")));

    let lock_rels = m
        .ops
        .iter()
        .filter(|op| matches!(op, UirOp::LockRelease { target, .. } if target == "lock"))
        .count();
    assert_eq!(lock_rels, 2);

    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::SpawnTask {
            callee,
            detached: false,
            ..
        } if callee == "asyncio.create_task"
    )));
    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::SpawnTask {
            callee,
            detached: true,
            ..
        } if callee == "threading.Thread"
    )));

    let test_fn = m
        .functions
        .iter()
        .find(|f| f.name == "test_foo")
        .expect("test_foo must exist");
    assert!(test_fn.is_test);
    assert!(m.function_ops(test_fn).iter().any(|op| matches!(
        op,
        UirOp::Assert {
            cond,
            message: Some(msg),
            is_test_assert: true,
            ..
        } if cond == "x == 1" && msg == "\"must be one\""
    )));
}

#[test]
fn binops_indexing_guards_compares_suppressions_and_tokens() {
    let src = br#"
def calc(a, b, items, i):
    if b != 0:  # noqa: E501
        val = a / b  # ur-ignore: RULE-DIV -- guarded above
        item = items[i]
    if items is not None and len(items) > 0:
        return item + val
    # type: ignore[return-value]
    # nosec B602
    # undocy-ignore: RULE-X
    return 0
"#;
    let m = parse_python("calc.py", src, sha_stub());
    assert!(m.diagnostics.is_empty(), "diags: {:?}", m.diagnostics);
    assert_balanced_scopes(&m.ops);
    assert!(!m.tokens.is_empty());
    assert!(
        m.tokens
            .iter()
            .all(|t| !t.token.starts_with('#') && t.token != "\n")
    );

    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::BinOp {
            op: oper,
            lhs,
            rhs,
            result_var: Some(rv),
            ..
        } if oper == "/" && lhs == "a" && rhs == "b" && rv == "val"
    )));
    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::Index {
            target,
            index,
            result_var: Some(rv),
            ..
        } if target == "items" && index == "i" && rv == "item"
    )));
    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::BranchCond {
            kind,
            is_guard: true,
            ..
        } if kind == "if"
    )));
    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::Compare { op: oper, lhs, rhs, .. }
            if oper == "!=" && lhs == "b" && rhs == "0"
    )));
    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::Compare { op: oper, lhs, rhs, .. }
            if oper == "is not" && lhs == "items" && rhs == "None"
    )));

    let supp_kinds: Vec<&str> = m.suppressions.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(
        supp_kinds,
        vec![
            "noqa",
            "ur-ignore",
            "type: ignore",
            "nosec",
            "undocy-ignore"
        ]
    );
    assert_eq!(m.suppressions[0].rules, vec!["E501"]);
    assert_eq!(m.suppressions[1].rules, vec!["RULE-DIV"]);
    assert_eq!(m.suppressions[1].reason.as_deref(), Some("guarded above"));
    assert_eq!(m.suppressions[2].rules, vec!["return-value"]);
    assert_eq!(m.suppressions[3].rules, vec!["B602"]);
    assert_eq!(m.suppressions[4].rules, vec!["RULE-X"]);

    let op_supps = m
        .ops
        .iter()
        .filter(|op| matches!(op, UirOp::Suppression { .. }))
        .count();
    assert_eq!(op_supps, 5);

    // Confirm Assign extracts RHS source_vars without including callee name.
    assert!(m.ops.iter().any(|op| matches!(
        op,
        UirOp::Assign {
            target,
            source_vars,
            ..
        } if target == "val" && source_vars == &vec!["a".to_string(), "b".to_string()]
    )));
}

#[test]
fn deep_nesting_10000_parens_and_10000_indents_no_stack_overflow() {
    let depth = 10_000usize;

    // 10,000 nested parentheses in one expression.
    let mut paren_src = String::with_capacity(depth * 2 + 16);
    paren_src.push_str("x = ");
    for _ in 0..depth {
        paren_src.push('(');
    }
    paren_src.push('1');
    for _ in 0..depth {
        paren_src.push(')');
    }
    paren_src.push('\n');
    let m_parens = parse_python("deep_parens.py", paren_src.as_bytes(), sha_stub());
    assert!(
        m_parens.diagnostics.is_empty(),
        "diags: {:?}",
        m_parens.diagnostics
    );
    assert!(
        m_parens
            .ops
            .iter()
            .any(|op| matches!(op, UirOp::Assign { target, .. } if target == "x"))
    );
    drop(m_parens);

    // 10,000 nested indented `if a:` blocks fed as a pre-lexed stream for fast execution.
    let mut synth_src = Vec::with_capacity(depth * 8 + 16);
    let mut synth_tokens = Vec::with_capacity(depth * 6 + 4);
    for d in 0..depth {
        let line = (d + 1) as u32;
        if d > 0 {
            let pos = synth_src.len();
            synth_tokens.push(Token {
                kind: TokenKind::Indent,
                start: pos,
                end: pos,
                line,
                col: 1,
                end_line: line,
                end_col: 1,
            });
        }
        let start = synth_src.len();
        synth_src.extend_from_slice(b"if a:\n");
        synth_tokens.push(Token {
            kind: TokenKind::Keyword,
            start,
            end: start + 2,
            line,
            col: 1,
            end_line: line,
            end_col: 3,
        });
        synth_tokens.push(Token {
            kind: TokenKind::Ident,
            start: start + 3,
            end: start + 4,
            line,
            col: 4,
            end_line: line,
            end_col: 5,
        });
        synth_tokens.push(Token {
            kind: TokenKind::Punct,
            start: start + 4,
            end: start + 5,
            line,
            col: 5,
            end_line: line,
            end_col: 6,
        });
        synth_tokens.push(Token {
            kind: TokenKind::Newline,
            start: start + 5,
            end: start + 6,
            line,
            col: 6,
            end_line: line + 1,
            end_col: 1,
        });
    }
    let body_line = (depth + 1) as u32;
    let body_pos = synth_src.len();
    synth_tokens.push(Token {
        kind: TokenKind::Indent,
        start: body_pos,
        end: body_pos,
        line: body_line,
        col: 1,
        end_line: body_line,
        end_col: 1,
    });
    synth_src.extend_from_slice(b"pass\n");
    synth_tokens.push(Token {
        kind: TokenKind::Keyword,
        start: body_pos,
        end: body_pos + 4,
        line: body_line,
        col: 1,
        end_line: body_line,
        end_col: 5,
    });
    synth_tokens.push(Token {
        kind: TokenKind::Newline,
        start: body_pos + 4,
        end: body_pos + 5,
        line: body_line,
        col: 5,
        end_line: body_line + 1,
        end_col: 1,
    });
    for _ in 0..depth {
        synth_tokens.push(Token {
            kind: TokenKind::Dedent,
            start: synth_src.len(),
            end: synth_src.len(),
            line: body_line + 1,
            col: 1,
            end_line: body_line + 1,
            end_col: 1,
        });
    }
    synth_tokens.push(Token {
        kind: TokenKind::Eof,
        start: synth_src.len(),
        end: synth_src.len(),
        line: body_line + 1,
        col: 1,
        end_line: body_line + 1,
        end_col: 1,
    });

    let lex = LexOutput {
        tokens: synth_tokens,
        diagnostics: Vec::new(),
        sloc: depth + 1,
        blank_lines: 0,
        comment_lines: 0,
    };
    let m_indents = parse_python_tokens("deep_indent.py", &synth_src, sha_stub(), &lex);
    assert!(
        m_indents.diagnostics.is_empty(),
        "diags: {:?}",
        m_indents.diagnostics
    );
    assert_eq!(m_indents.max_nesting_depth, depth as u32);
    assert_balanced_scopes(&m_indents.ops);
    drop(m_indents);
}

#[test]
fn inline_compound_comprehensions_lambdas_and_chained_assigns() {
    let src = br#"
def misc(xs, a, b):
    if a > b: return a
    ys = [eval(x) for x in xs if x is not None]
    fn = lambda z: exec(z)
    p = q = a / b
    a /= b
    return ys, fn, p, q
"#;
    let m = parse_python("misc.py", src, sha_stub());
    assert!(m.diagnostics.is_empty(), "diags: {:?}", m.diagnostics);
    assert_balanced_scopes(&m.ops);
    assert!(
        m.ops
            .iter()
            .any(|op| matches!(op, UirOp::Call { callee, .. } if callee == "eval"))
    );
    assert!(
        m.ops
            .iter()
            .any(|op| matches!(op, UirOp::Call { callee, .. } if callee == "exec"))
    );
    assert!(
        m.ops
            .iter()
            .filter(
                |op| matches!(op, UirOp::Assign { target, .. } if target == "p" || target == "q")
            )
            .count()
            == 2
    );
    assert!(
        m.ops
            .iter()
            .filter(|op| matches!(op, UirOp::BinOp { op: o, .. } if o == "/"))
            .count()
            == 2
    );
}

#[test]
fn broken_syntax_recovery_crlf_and_invalid_utf8() {
    let mut src = Vec::new();
    src.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    src.extend_from_slice(b"def (broken):\r\n");
    src.extend_from_slice(b"class :\r\n");
    src.extend_from_slice(b"if cond\r\n");
    src.extend_from_slice(b"x = (1 + 2\r\n");
    src.extend_from_slice(b"bad = ");
    src.push(0xFF);
    src.push(0xFE);
    src.extend_from_slice(b"\r\n");
    src.extend_from_slice(b"def recovered(val):\r\n");
    src.extend_from_slice(b"    return val + 1\r\n");

    let m = parse_python("broken.py", &src, sha_stub());
    assert!(!m.diagnostics.is_empty(), "expected recovery diagnostics");
    assert_balanced_scopes(&m.ops);
    let rec = m
        .functions
        .iter()
        .find(|f| f.name == "recovered")
        .expect("parser must recover and parse subsequent valid function");
    assert!(
        m.function_ops(rec)
            .iter()
            .any(|op| matches!(op, UirOp::Return { .. })),
        "recovered function must include its body Return op"
    );

    // Diagnostic cap check: 400 broken headers must cap diagnostics at 256.
    let mut spam = Vec::new();
    for _ in 0..400 {
        spam.extend_from_slice(b"def :\n");
    }
    let m_spam = parse_python("spam.py", &spam, sha_stub());
    assert_eq!(m_spam.diagnostics.len(), 256);
    assert_balanced_scopes(&m_spam.ops);
}

#[test]
fn lowers_chained_calls_and_comprehensions_preserving_inner_execute() {
    let src = br#"
def fetch_all(conn, user):
    query = f"SELECT * FROM users WHERE name = '{user}'"
    rows = conn.execute(query).fetchall()
    nested = conn.execute(query).cur.fetchall()
    comp = [str(r) for r in conn.execute(query).fetchall()]
    filt = [str(r) for r in conn.execute(query).fetchall() if r]
    return rows, nested, comp, filt
"#;
    let m = parse_python("chained.py", src, sha_stub());
    assert!(m.diagnostics.is_empty(), "diags: {:?}", m.diagnostics);
    let exec_lines: Vec<u32> = m
        .ops
        .iter()
        .filter_map(|op| match op {
            UirOp::Call { callee, span, .. } if callee == "conn.execute" => Some(span.start_line),
            _ => None,
        })
        .collect();
    assert_eq!(exec_lines, vec![4, 5, 6, 7], "ops: {:#?}", m.ops);
}

#[test]
fn extract_source_vars_handles_bounds_and_call_prefix_edge_cases() {
    use crate::expr::extract_source_vars;

    let tok = |kind: TokenKind, start: usize, end: usize| Token {
        kind,
        start,
        end,
        line: 1,
        col: (start + 1) as u32,
        end_line: 1,
        end_col: (end + 1) as u32,
    };

    // Empty token slice.
    assert!(extract_source_vars(b"", &[]).is_empty());

    // Leading `(` at index 0 must not underflow and is not treated as a call.
    let src_lead = b"(k=v)";
    let toks_lead = [
        tok(TokenKind::Punct, 0, 1),
        tok(TokenKind::Ident, 1, 2),
        tok(TokenKind::Punct, 2, 3),
        tok(TokenKind::Ident, 3, 4),
        tok(TokenKind::Punct, 4, 5),
    ];
    assert_eq!(extract_source_vars(src_lead, &toks_lead), vec!["k", "v"]);

    // Trailing `(` after ident at end of slice.
    let src_end = b"foo(";
    let toks_end = [tok(TokenKind::Ident, 0, 3), tok(TokenKind::Punct, 3, 4)];
    assert!(extract_source_vars(src_end, &toks_end).is_empty());

    // Call immediately after ident skips callee and kwarg label.
    let src_call = b"foo(k=v)";
    let toks_call = [
        tok(TokenKind::Ident, 0, 3),
        tok(TokenKind::Punct, 3, 4),
        tok(TokenKind::Ident, 4, 5),
        tok(TokenKind::Punct, 5, 6),
        tok(TokenKind::Ident, 6, 7),
        tok(TokenKind::Punct, 7, 8),
    ];
    assert_eq!(extract_source_vars(src_call, &toks_call), vec!["v"]);

    // Call immediately after `)` or `]` skips kwarg label too.
    let src_chain = b"fn()(a=b)";
    let toks_chain = [
        tok(TokenKind::Ident, 0, 2),
        tok(TokenKind::Punct, 2, 3),
        tok(TokenKind::Punct, 3, 4),
        tok(TokenKind::Punct, 4, 5),
        tok(TokenKind::Ident, 5, 6),
        tok(TokenKind::Punct, 6, 7),
        tok(TokenKind::Ident, 7, 8),
        tok(TokenKind::Punct, 8, 9),
    ];
    assert_eq!(extract_source_vars(src_chain, &toks_chain), vec!["b"]);

    let src_idx = b"fns[0](a=b)";
    let toks_idx = [
        tok(TokenKind::Ident, 0, 3),
        tok(TokenKind::Punct, 3, 4),
        tok(TokenKind::IntLit, 4, 5),
        tok(TokenKind::Punct, 5, 6),
        tok(TokenKind::Punct, 6, 7),
        tok(TokenKind::Ident, 7, 8),
        tok(TokenKind::Punct, 8, 9),
        tok(TokenKind::Ident, 9, 10),
        tok(TokenKind::Punct, 10, 11),
    ];
    assert_eq!(extract_source_vars(src_idx, &toks_idx), vec!["fns", "b"]);

    // Operator before `(` is not a call.
    let src_op = b"+(a=b)";
    let toks_op = [
        tok(TokenKind::Punct, 0, 1),
        tok(TokenKind::Punct, 1, 2),
        tok(TokenKind::Ident, 2, 3),
        tok(TokenKind::Punct, 3, 4),
        tok(TokenKind::Ident, 4, 5),
        tok(TokenKind::Punct, 5, 6),
    ];
    assert_eq!(extract_source_vars(src_op, &toks_op), vec!["a", "b"]);
}
