//! Call classification, optional-return detection, and callee name helpers.

use std::borrow::Cow;

use ur_core::{Language, TypeKind, UirFunction, UirOp};

const RUST_ASYNC_NAMESPACES: &[&str] = &[
    "tokio",
    "async_std",
    "smol",
    "async_process",
    "futures",
    "async_io",
];

const RUST_BLOCKING_PATHS: &[&str] = &[
    "std::thread::sleep",
    "thread::sleep",
    "std::fs::read",
    "fs::read",
    "std::fs::read_to_string",
    "fs::read_to_string",
    "std::fs::write",
    "fs::write",
    "std::fs::File::open",
    "fs::File::open",
    "File::open",
    "std::process::Command::new",
    "process::Command::new",
    "Command::new",
    "std::net::TcpStream::connect",
    "net::TcpStream::connect",
    "TcpStream::connect",
];

const PYTHON_ASYNC_NAMESPACES: &[&str] = &["asyncio", "trio", "anyio", "aiosqlite"];

const PYTHON_BLOCKING_CALLS: &[&str] = &[
    "time.sleep",
    "sleep",
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_output",
    "subprocess.Popen",
    "os.system",
    "os.popen",
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "urllib.request.urlopen",
    "socket.create_connection",
    "open",
    "builtins.open",
    "io.open",
    "sqlite3.connect",
];

const BLOCKING_OFFLOAD_NAMES: &[&str] = &["spawn_blocking", "run_in_executor", "to_thread"];

const EXTERNAL_PREFIXES: &[&str] = &[
    "std::",
    "core::",
    "alloc::",
    "tokio::",
    "async_std::",
    "futures::",
    "reqwest::",
    "time.",
    "os.",
    "subprocess.",
    "requests.",
    "urllib.",
    "socket.",
    "sqlite3.",
    "asyncio.",
    "aiofiles.",
    "builtins.",
    "io.",
    "trio.",
    "anyio.",
];

/// Returns `true` if invoking `callee` (with optional `receiver`) in `language`
/// is a known synchronous blocking I/O, sleep, subprocess, network, or runtime-blocking call.
///
/// Async runtime equivalents (for example `tokio::fs::*`, `tokio::time::sleep`,
/// `asyncio.sleep`, and `aiofiles.open`) are explicitly excluded so they do not
/// trigger false positives in async handlers.
pub fn is_known_blocking_call(language: Language, callee: &str, receiver: Option<&str>) -> bool {
    let callee_trim = callee.trim();
    if callee_trim.is_empty() {
        return false;
    }
    let recv_trim = receiver.map(str::trim).filter(|r| !r.is_empty());

    match language {
        Language::Rust => is_rust_blocking_call(callee_trim, recv_trim),
        Language::Python => is_python_blocking_call(callee_trim, recv_trim),
    }
}

/// Returns `true` if `func`'s declared return type denotes an optional value
/// (`Option<T>`, `Optional[T]`, or Python `T | None` / `Union[T, None]`).
///
/// For Python body-level `return None` detection, `build_effect_index` also
/// inspects `UirOp::Return` operations from the owning [`ur_core::UirModule`].
pub fn function_returns_optional(func: &UirFunction) -> bool {
    let Some(ret) = func.return_type.as_ref() else {
        return false;
    };
    match ret {
        TypeKind::Optional(_) => true,
        TypeKind::Named(raw) | TypeKind::Primitive(raw) => match func.language {
            Language::Rust => is_rust_option_type_name(raw),
            Language::Python => is_python_optional_type_name(raw),
        },
        TypeKind::Result(_)
        | TypeKind::Collection(_)
        | TypeKind::Tuple(_)
        | TypeKind::Reference { .. }
        | TypeKind::Unknown => false,
    }
}

/// Formats a `UirOp::Call`'s receiver and callee into a canonical display/lookup string.
pub(crate) fn format_call_name(
    language: Language,
    callee: &str,
    receiver: Option<&str>,
    is_method: bool,
) -> String {
    let callee_trim = callee.trim();
    let Some(recv_trim) = receiver.map(str::trim).filter(|r| !r.is_empty()) else {
        return callee_trim.to_string();
    };
    if callee_trim.starts_with('.') {
        let recv_clean = recv_trim.trim_end_matches('.');
        return format!("{recv_clean}{callee_trim}");
    }
    if is_method || language == Language::Python || recv_trim.contains('.') {
        let recv_clean = recv_trim.trim_end_matches('.');
        if callee_trim == recv_clean
            || callee_trim
                .strip_prefix(recv_clean)
                .is_some_and(|rest| rest.starts_with('.'))
        {
            return callee_trim.to_string();
        }
        return format!("{recv_clean}.{callee_trim}");
    }
    let recv_clean = recv_trim.trim_end_matches(':');
    let callee_clean = callee_trim.trim_start_matches(':');
    if callee_clean == recv_clean
        || callee_clean
            .strip_prefix(recv_clean)
            .is_some_and(|rest| rest.starts_with("::"))
    {
        return callee_clean.to_string();
    }
    format!("{recv_clean}::{callee_clean}")
}

/// Returns `true` if `callee` names a blocking-offload boundary whose transitive
/// `CALLS_BLOCKING_IO` effect should not propagate back to async callers.
pub(crate) fn is_blocking_offload_boundary(callee: &str) -> bool {
    let short = short_name(callee);
    BLOCKING_OFFLOAD_NAMES.contains(&short.as_ref())
}

/// Returns `true` if `callee` carries a known stdlib/async-runtime prefix that
/// must not fall back to an unrelated same-short-name user function across files.
pub(crate) fn is_known_external_prefix(callee: &str) -> bool {
    let trimmed = callee.trim().trim_start_matches("::");
    EXTERNAL_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

/// Strips a leading `self.`, `Self::`, or `cls.` qualifier when present.
pub(crate) fn strip_self_prefix(callee: &str) -> (bool, &str) {
    let trimmed = callee.trim();
    for prefix in ["self.", "Self::", "cls.", "self::"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return (true, rest.trim());
        }
    }
    (false, trimmed)
}

/// Extracts the final identifier segment after `::` and `.`, stripping any Rust turbofish.
pub(crate) fn short_name(callee: &str) -> Cow<'_, str> {
    let trimmed = callee.trim();
    if trimmed.contains("::<") {
        let stripped = strip_turbofish(trimmed);
        return Cow::Owned(extract_last_segment(&stripped).to_string());
    }
    Cow::Borrowed(extract_last_segment(trimmed))
}

fn extract_last_segment(s: &str) -> &str {
    let after_colons = s.rsplit("::").next().unwrap_or(s);
    let candidate = if after_colons.contains('.') {
        after_colons.rsplit('.').next().unwrap_or(after_colons)
    } else {
        after_colons
    };
    candidate.trim().trim_start_matches('.')
}

/// Returns `true` if `qualified` equals `suffix` or ends with `suffix` at a `.` or `::` boundary.
pub(crate) fn has_qualified_suffix(qualified: &str, suffix: &str) -> bool {
    if qualified == suffix {
        return true;
    }
    if let Some(prefix) = qualified.strip_suffix(suffix) {
        return prefix.ends_with('.') || prefix.ends_with("::");
    }
    false
}

/// Returns `true` if `expr` represents a Python `None` literal (optionally parenthesized).
pub(crate) fn is_python_none_literal(expr: &str) -> bool {
    strip_outer_parens(expr.trim()) == "None"
}

/// Returns `true` when an unqualified Python `sleep` or `open` call at `ops[idx]`
/// is directly awaited, indicating an async import such as `asyncio.sleep` or `aiofiles.open`.
pub(crate) fn is_awaited_python_ambiguous_call(
    ops: &[UirOp],
    idx: usize,
    callee: &str,
    receiver: Option<&str>,
    result_var: Option<&str>,
) -> bool {
    if receiver.is_some_and(|r| !r.trim().is_empty()) {
        return false;
    }
    let callee_clean = callee.trim();
    if callee_clean != "sleep" && callee_clean != "open" {
        return false;
    }

    if let Some(var) = result_var.map(str::trim).filter(|v| !v.is_empty()) {
        let var_awaited = ops.iter().any(|op| match op {
            UirOp::Await { expr, .. } => expr.trim() == var,
            _ => false,
        });
        if var_awaited {
            return true;
        }
    }

    let neighbor_indices = [idx.checked_sub(1), idx.checked_add(1)];
    for maybe_n in neighbor_indices.into_iter().flatten() {
        if let Some(UirOp::Await { expr, .. }) = ops.get(maybe_n) {
            if await_expr_targets_callee(expr, callee_clean) {
                return true;
            }
        }
    }
    false
}

fn await_expr_targets_callee(expr: &str, callee: &str) -> bool {
    let trimmed = strip_outer_parens(expr.trim());
    if trimmed == callee {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix(callee) {
        return rest.trim_start().starts_with('(');
    }
    false
}

fn is_rust_blocking_call(callee: &str, receiver: Option<&str>) -> bool {
    let callee_clean = callee.trim_start_matches("::");
    let combined = combine_rust_call(callee_clean, receiver);
    let normalized = strip_turbofish(&combined);

    // Runtime `block_on` is always blocking even on `tokio::runtime::*` or `futures::*`.
    if ends_with_rust_segment(&normalized, "block_on") {
        return true;
    }

    // Async runtime namespaces are non-blocking (except `block_on`, handled above).
    if contains_rust_namespace(&normalized, RUST_ASYNC_NAMESPACES) {
        return false;
    }
    if let Some(recv) = receiver {
        if contains_rust_namespace(recv, RUST_ASYNC_NAMESPACES) {
            return false;
        }
    }

    // Any call inside `reqwest::blocking` performs synchronous HTTP I/O.
    if contains_rust_subpath(&normalized, "reqwest::blocking") {
        return true;
    }

    // Process execution methods `.output` and `.status` (excluding `self.status()` getters).
    if is_rust_command_method(callee_clean, receiver, &normalized) {
        return true;
    }

    RUST_BLOCKING_PATHS
        .iter()
        .any(|pat| normalized == *pat || has_rust_path_suffix(&normalized, pat))
}

fn is_rust_command_method(callee: &str, receiver: Option<&str>, normalized: &str) -> bool {
    if callee == ".output" || callee == ".status" {
        return true;
    }
    if let Some((recv_part, method_part)) = normalized.rsplit_once('.') {
        if method_part == "output" || method_part == "status" {
            let recv_clean = recv_part.trim();
            return recv_clean != "self" && recv_clean != "Self";
        }
    }
    if callee == "output" || callee == "status" {
        if let Some(recv) = receiver {
            return recv != "self" && recv != "Self";
        }
    }
    false
}

fn is_python_blocking_call(callee: &str, receiver: Option<&str>) -> bool {
    let callee_clean = callee.trim_start_matches('.');
    let combined = match receiver {
        Some(recv) => {
            let recv_clean = recv.trim_end_matches('.');
            if callee_clean == recv_clean
                || callee_clean
                    .strip_prefix(recv_clean)
                    .is_some_and(|rest| rest.starts_with('.'))
            {
                callee_clean.to_string()
            } else {
                format!("{recv_clean}.{callee_clean}")
            }
        }
        None => callee_clean.to_string(),
    };

    // Explicitly exclude `aiofiles` and known async Python libraries.
    if contains_dot_segment(&combined, "aiofiles") {
        return false;
    }
    if let Some(first_seg) = combined.split('.').next() {
        if PYTHON_ASYNC_NAMESPACES.contains(&first_seg) {
            return false;
        }
    }

    PYTHON_BLOCKING_CALLS.contains(&combined.as_str())
}

fn combine_rust_call(callee: &str, receiver: Option<&str>) -> String {
    let Some(recv) = receiver else {
        return callee.to_string();
    };
    if callee.starts_with('.') {
        return format!("{}{callee}", recv.trim_end_matches('.'));
    }
    let recv_clean = recv.trim_end_matches(':');
    if callee == recv_clean
        || callee
            .strip_prefix(recv_clean)
            .is_some_and(|rest| rest.starts_with("::") || rest.starts_with('.'))
    {
        return callee.to_string();
    }
    if recv.contains('.') {
        return format!("{}.{callee}", recv.trim_end_matches('.'));
    }
    format!("{}::{callee}", recv.trim_end_matches(':'))
}

fn has_rust_path_suffix(path: &str, suffix: &str) -> bool {
    path.strip_suffix(suffix)
        .is_some_and(|prefix| prefix.ends_with("::"))
}

fn ends_with_rust_segment(path: &str, target: &str) -> bool {
    let seg = path
        .rsplit("::")
        .next()
        .unwrap_or(path)
        .rsplit('.')
        .next()
        .unwrap_or(path);
    seg == target
}

fn contains_rust_namespace(path: &str, namespaces: &[&str]) -> bool {
    path.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != ':')
        .any(|chunk| {
            let mut parts = chunk.split("::").peekable();
            while let Some(seg) = parts.next() {
                if parts.peek().is_some() && namespaces.contains(&seg) {
                    return true;
                }
            }
            false
        })
}

fn contains_rust_subpath(path: &str, subpath: &str) -> bool {
    path == subpath
        || path.starts_with(&format!("{subpath}::"))
        || path.contains(&format!("::{subpath}::"))
        || path.ends_with(&format!("::{subpath}"))
}

fn contains_dot_segment(path: &str, target: &str) -> bool {
    path.split('.').any(|seg| seg == target)
}

fn strip_turbofish(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i] == ':' && chars[i + 1] == ':' && chars[i + 2] == '<' {
            let mut depth = 1usize;
            i += 3;
            while i < chars.len() && depth > 0 {
                match chars[i] {
                    '<' => depth += 1,
                    '>' => depth -= 1,
                    _ => {}
                }
                i += 1;
            }
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        if !(s.starts_with('(') && s.ends_with(')')) {
            return s;
        }
        let mut depth = 0usize;
        let mut wraps_all = true;
        for (idx, ch) in s.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && idx + ch.len_utf8() < s.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            s = s[1..s.len() - 1].trim();
        } else {
            return s;
        }
    }
}

fn is_rust_option_type_name(raw: &str) -> bool {
    let s = raw.trim();
    let Some(head) = s.split('<').next().map(str::trim) else {
        return false;
    };
    if !s.contains('<') {
        return false;
    }
    head == "Option" || head == "std::option::Option" || head == "core::option::Option"
}

fn is_python_optional_type_name(raw: &str) -> bool {
    let s = raw.trim();
    if let Some((head, rest)) = s.split_once('[') {
        let head = head.trim();
        if head == "Optional" || head.ends_with(".Optional") {
            return true;
        }
        if head == "Union" || head.ends_with(".Union") {
            if let Some(inner) = rest.strip_suffix(']') {
                return split_top_level(inner, ',')
                    .into_iter()
                    .any(|part| part.trim() == "None");
            }
        }
    }
    let union_parts = split_top_level(s, '|');
    if union_parts.len() > 1 {
        return union_parts.iter().any(|part| part.trim() == "None")
            && union_parts.iter().any(|part| part.trim() != "None");
    }
    false
}

fn split_top_level(s: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '[' | '(' | '<' => depth += 1,
            ']' | ')' | '>' => depth = depth.saturating_sub(1),
            c if c == delim && depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}
