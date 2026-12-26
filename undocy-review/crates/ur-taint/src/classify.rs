//! Source, sanitizer, and sink classification helpers plus expression scanners.
//!
//! All scanners are strictly iterative and operate on bounded string slices so
//! deeply nested expressions never overflow the call stack.

use ur_core::{Language, SanitizerMask, Severity};

/// Maximum bracket/call nesting depth inspected during expression scanning.
pub(crate) const MAX_EXPR_DEPTH: usize = 32;

/// Classifies whether a call or expression introduces untrusted external data.
///
/// Returns the canonical source label when matched, or `None` otherwise.
pub fn classify_source(language: Language, callee: &str, expr: &str) -> Option<&'static str> {
    let callee_trim = callee.trim();
    let expr_trim = expr.trim();

    match language {
        Language::Python => classify_python_source(callee_trim, expr_trim),
        Language::Rust => classify_rust_source(callee_trim, expr_trim),
    }
}

/// Classifies sanitizers applied by a call or expression into a [`SanitizerMask`].
pub fn classify_sanitizer(language: Language, callee: &str, expr: &str) -> SanitizerMask {
    let callee_trim = callee.trim();
    let expr_trim = expr.trim();
    let mut mask = SanitizerMask::NONE;

    // SQL parameterization and escaping sanitizers.
    const SQL_SANITIZERS: [&str; 5] = [
        "parameterized",
        "bind",
        "prepare",
        "execute_params",
        "sql_escape",
    ];
    if matches_any_segment(callee_trim, &SQL_SANITIZERS)
        || matches_any_segment_outside_quotes(expr_trim, &SQL_SANITIZERS)
    {
        mask = mask.union(SanitizerMask::SQL_PARAM);
    }

    // Shell escaping and direct argv execution without a shell wrapper.
    const SHELL_SANITIZERS: [&str; 2] = ["shlex.quote", "shell_escape"];
    if matches_any_segment(callee_trim, &SHELL_SANITIZERS)
        || matches_any_segment_outside_quotes(expr_trim, &SHELL_SANITIZERS)
    {
        mask = mask.union(SanitizerMask::SHELL_ESC);
    }
    if language == Language::Rust && is_safe_rust_command_argv(callee_trim, expr_trim) {
        mask = mask.union(SanitizerMask::SHELL_ESC);
    }

    // Path canonicalization and containment checks.
    const PATH_SANITIZERS: [&str; 6] = [
        "canonicalize",
        "PathJail",
        "os.path.realpath",
        "os.path.abspath",
        "secure_filename",
        "validate_relative",
    ];
    if matches_any_segment(callee_trim, &PATH_SANITIZERS)
        || matches_any_segment_outside_quotes(expr_trim, &PATH_SANITIZERS)
    {
        mask = mask.union(SanitizerMask::PATH_CANON);
    }

    // HTML / XSS escaping sanitizers.
    const HTML_SANITIZERS: [&str; 6] = [
        "html.escape",
        "html_escape",
        "markupsafe.escape",
        "bleach.clean",
        "escape_html",
        "encode_text",
    ];
    if matches_any_segment(callee_trim, &HTML_SANITIZERS)
        || matches_any_segment_outside_quotes(expr_trim, &HTML_SANITIZERS)
    {
        mask = mask.union(SanitizerMask::HTML_ESC);
    }

    // Safe deserialization helpers.
    const DESER_SANITIZERS: [&str; 4] = [
        "ast.literal_eval",
        "yaml.safe_load",
        "serde_json::from_str",
        "parse_json",
    ];
    if matches_any_segment(callee_trim, &DESER_SANITIZERS)
        || matches_any_segment_outside_quotes(expr_trim, &DESER_SANITIZERS)
    {
        mask = mask.union(SanitizerMask::DESER_SAFE);
    }

    mask
}

/// Classifies whether a call invokes a security-sensitive sink.
///
/// Returns `(rule_id, title, severity, required_sanitizer)` when matched.
/// Parameterized SQL calls with 2+ arguments and non-formatted query text,
/// `yaml.load` with `SafeLoader`, and direct `Command::new` argv invocations
/// without a shell `-c` flag return `None`.
pub fn classify_sink(
    language: Language,
    callee: &str,
    receiver: Option<&str>,
    args: &[String],
) -> Option<(&'static str, &'static str, Severity, SanitizerMask)> {
    let callee_trim = callee.trim();
    let recv_trim = receiver.map(str::trim).filter(|s| !s.is_empty());
    let short = callee_short_name(callee_trim);

    // SQL injection sinks.
    if is_sql_sink_name(callee_trim, recv_trim, short) {
        let is_two_arg_param = args.len() >= 2
            && args
                .first()
                .is_some_and(|query| !is_formatted_sql_expr(query));
        if !is_two_arg_param {
            return Some((
                "SEC-SQLI-001",
                "Potential SQL injection",
                Severity::Critical,
                SanitizerMask::SQL_PARAM,
            ));
        }
        return None;
    }

    // Command injection sinks.
    if is_cmd_sink(language, callee_trim, recv_trim, short, args) {
        return Some((
            "SEC-CMDI-001",
            "Potential command injection",
            Severity::Critical,
            SanitizerMask::SHELL_ESC,
        ));
    }

    // Path traversal sinks.
    if is_path_sink(language, callee_trim, recv_trim, short) {
        return Some((
            "SEC-PATH-001",
            "Potential path traversal",
            Severity::High,
            SanitizerMask::PATH_CANON,
        ));
    }

    // Cross-site scripting sinks.
    if is_xss_sink(callee_trim, recv_trim, short) {
        return Some((
            "SEC-XSS-001",
            "Potential cross-site scripting (XSS)",
            Severity::High,
            SanitizerMask::HTML_ESC,
        ));
    }

    // Unsafe deserialization sinks.
    if is_deser_sink(callee_trim, recv_trim, short, args) {
        return Some((
            "SEC-DESER-001",
            "Potential unsafe deserialization",
            Severity::Critical,
            SanitizerMask::DESER_SAFE,
        ));
    }

    None
}

/// Returns `true` for raw SQL sink names regardless of parameterization.
pub(crate) fn is_sql_sink_name(callee: &str, receiver: Option<&str>, short: &str) -> bool {
    if matches!(short, "execute" | "executemany" | "query_raw" | "raw") {
        return true;
    }
    if short == "query" && (callee == "sqlx::query" || callee.ends_with("::sqlx::query")) {
        return true;
    }
    if short == "query" && receiver.is_some_and(|r| r == "sqlx" || r.ends_with("::sqlx")) {
        return true;
    }
    callee.ends_with("::query_raw") || callee.ends_with(".query_raw")
}

/// Returns `true` when `callee` is a Python `subprocess.*` execution function.
pub(crate) fn is_subprocess_call(callee: &str, receiver: Option<&str>) -> bool {
    let short = callee_short_name(callee);
    if !matches!(short, "run" | "Popen" | "call" | "check_output") {
        return false;
    }
    callee.starts_with("subprocess.")
        || callee.contains(".subprocess.")
        || receiver.is_some_and(|r| r == "subprocess" || r.ends_with(".subprocess"))
}

/// Returns `true` when `args` or `kwargs` explicitly enable `SafeLoader` / `BaseLoader`.
pub(crate) fn has_yaml_safe_loader(args: &[String], kwargs: &[(String, String)]) -> bool {
    const SAFE_LOADERS: [&str; 3] = ["SafeLoader", "CSafeLoader", "BaseLoader"];
    if args
        .iter()
        .any(|arg| matches_any_segment(arg, &SAFE_LOADERS))
    {
        return true;
    }
    kwargs
        .iter()
        .any(|(k, v)| k == "Loader" && matches_any_segment(v, &SAFE_LOADERS))
}

/// Returns `true` when `expr` indicates string formatting or concatenation (`format!`, f-string, `.format(`, `+`, `%`).
pub(crate) fn is_formatted_sql_expr(expr: &str) -> bool {
    let trimmed = strip_outer_parens(expr.trim());
    if trimmed.is_empty() {
        return false;
    }
    if has_fstring_prefix(trimmed) {
        return true;
    }
    if matches_any_segment_outside_quotes(trimmed, &["format!"])
        || contains_outside_quotes(trimmed, ".format(")
        || contains_outside_quotes(trimmed, "format!")
    {
        return true;
    }
    if has_top_level_binop(trimmed, '+') || has_top_level_binop(trimmed, '%') {
        return true;
    }
    false
}

/// Returns `true` when `expr` performs dynamic interpolation (not a constant f-string
/// without `{...}` placeholders) and contains a SQL DML/DDL verb keyword.
pub(crate) fn is_dynamic_sql_statement(expr: &str) -> bool {
    let trimmed = strip_outer_parens(expr.trim());
    if trimmed.is_empty() || !looks_like_sql_statement(trimmed) {
        return false;
    }
    if has_fstring_prefix(trimmed) {
        return !extract_fstring_exprs(trimmed).is_empty();
    }
    contains_outside_quotes(trimmed, ".format(")
        || has_top_level_binop(trimmed, '+')
        || has_top_level_binop(trimmed, '%')
}

pub(crate) fn looks_like_sql_statement(expr: &str) -> bool {
    let lower = expr.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    const VERBS: &[&[u8]] = &[
        b"select",
        b"insert",
        b"update",
        b"delete",
        b"drop",
        b"alter",
        b"create",
        b"replace",
        b"merge",
        b"truncate",
    ];
    for verb in VERBS {
        // Window of `verb.len() + 1` requires a trailing whitespace byte and avoids raw index arithmetic.
        for (i, window) in bytes.windows(verb.len() + 1).enumerate() {
            if let Some((&next, word)) = window.split_last()
                && word == *verb
                && next.is_ascii_whitespace()
            {
                let prev_ok = i
                    .checked_sub(1)
                    .and_then(|idx| bytes.get(idx))
                    .is_none_or(|b| !b.is_ascii_alphanumeric());
                if prev_ok {
                    return true;
                }
            }
        }
    }
    false
}

/// Returns `true` when `expr` is a Python/Rust string literal with no interpolation.
pub(crate) fn is_plain_string_literal(expr: &str) -> bool {
    let s = strip_outer_parens(expr.trim());
    if s.is_empty() || has_fstring_prefix(s) {
        return false;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b'r' | b'R' | b'b' | b'B' | b'u' | b'U') {
        i += 1;
    }
    if i >= bytes.len() {
        return false;
    }
    let quote = bytes[i];
    if quote != b'"' && quote != b'\'' {
        return false;
    }
    let is_triple = bytes.get(i + 1) == Some(&quote) && bytes.get(i + 2) == Some(&quote);
    let is_raw = s[..i].bytes().any(|b| b == b'r' || b == b'R');

    if is_triple {
        let mut j = i + 3;
        while j + 2 < bytes.len() {
            if !is_raw && bytes[j] == b'\\' {
                j += 2;
                continue;
            }
            if bytes[j] == quote && bytes[j + 1] == quote && bytes[j + 2] == quote {
                return j + 3 == bytes.len();
            }
            j += 1;
        }
        false
    } else {
        let mut j = i + 1;
        while j < bytes.len() {
            if !is_raw && bytes[j] == b'\\' {
                j += 2;
                continue;
            }
            if bytes[j] == quote {
                return j + 1 == bytes.len();
            }
            j += 1;
        }
        false
    }
}

/// Returns `true` when `expr` is a pure scalar literal (number, bool, None/null, or plain string).
pub(crate) fn is_scalar_literal(expr: &str) -> bool {
    let s = strip_outer_parens(expr.trim());
    if s.is_empty() {
        return true;
    }
    if is_plain_string_literal(s) {
        return true;
    }
    if matches!(
        s,
        "None" | "True" | "False" | "true" | "false" | "null" | "()"
    ) {
        return true;
    }
    let stripped = s.trim_start_matches('-').replace('_', "");
    !stripped.is_empty() && stripped.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Returns `true` when `expr` starts with a Python f-string literal (`f"..."`, `rf"..."`, etc.).
pub(crate) fn has_fstring_prefix(expr: &str) -> bool {
    let s = strip_outer_parens(expr.trim());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut saw_f = false;
    while i < bytes.len() && matches!(bytes[i], b'f' | b'F' | b'r' | b'R') {
        if matches!(bytes[i], b'f' | b'F') {
            saw_f = true;
        }
        i += 1;
    }
    saw_f && i < bytes.len() && matches!(bytes[i], b'"' | b'\'')
}

/// Returns `true` when `callee`/`expr` represents a Rust `Command::new("<shell>")` construction.
pub(crate) fn is_rust_shell_command_init(expr: &str) -> bool {
    if !has_segment_outside_quotes(expr, "Command::new") {
        return false;
    }
    let Some(pos) = find_segment_outside_quotes(expr, "Command::new") else {
        return false;
    };
    let rest = expr[pos + "Command::new".len()..].trim_start();
    if !rest.starts_with('(') {
        return false;
    }
    let Some(close) = find_matching_close(rest, 0) else {
        return false;
    };
    let cmd_arg = rest[1..close].trim().trim_matches('"').trim_matches('\'');
    is_shell_binary_name(cmd_arg)
}

/// Returns `true` when `receiver`/`callee`/`args` invoke a shell command with `-c` / `/c`.
pub(crate) fn is_rust_shell_dash_c(callee: &str, receiver: Option<&str>, args: &[String]) -> bool {
    let combined = match receiver {
        Some(recv) if !recv.is_empty() => format!("{recv}.{callee}"),
        _ => callee.to_string(),
    };
    if is_rust_shell_command_init(&combined) {
        return has_dash_c_flag(&combined) || args.iter().any(|a| is_dash_c_literal(a));
    }
    // Also handle stateless `classify_sink(Rust, "Command::new", None, &["\"sh\"", "\"-c\"", ...])`.
    if has_segment_outside_quotes(&combined, "Command::new")
        && let Some(first) = args.first()
    {
        let cmd_arg = first.trim().trim_matches('"').trim_matches('\'');
        if is_shell_binary_name(cmd_arg) {
            return has_dash_c_flag(&combined) || args.iter().skip(1).any(|a| is_dash_c_literal(a));
        }
    }
    false
}

/// Returns `true` when `arg` is a shell execution flag literal (`"-c"`, `"/c"`, `"/C"`, `"-Command"`).
pub(crate) fn is_dash_c_literal(arg: &str) -> bool {
    let unquoted = arg.trim().trim_matches('"').trim_matches('\'');
    matches!(unquoted, "-c" | "/c" | "/C" | "-Command" | "-command")
}

/// Returns `true` when `expr` is a direct `Command::new(...).arg(...)` call without shell `-c`.
fn is_safe_rust_command_argv(callee: &str, expr: &str) -> bool {
    let has_command_new = has_segment_outside_quotes(expr, "Command::new")
        || has_segment_outside_quotes(callee, "Command::new");
    if !has_command_new {
        return false;
    }
    let has_arg = expr.contains(".arg(") || callee == "arg";
    if !has_arg {
        return false;
    }
    !(is_rust_shell_command_init(expr) && has_dash_c_flag(expr))
}

fn has_dash_c_flag(expr: &str) -> bool {
    expr.contains("\"-c\"")
        || expr.contains("'-c'")
        || expr.contains("\"/c\"")
        || expr.contains("\"/C\"")
        || expr.contains("\"-Command\"")
        || expr.contains("\"-command\"")
}

fn is_shell_binary_name(name: &str) -> bool {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ash"
            | "ksh"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
    )
}

fn classify_python_source(callee: &str, expr: &str) -> Option<&'static str> {
    const PY_SOURCES: [&str; 13] = [
        "flask.request",
        "request.args",
        "request.form",
        "request.json",
        "request.GET",
        "request.POST",
        "request.data",
        "request.cookies",
        "request.headers",
        "sys.argv",
        "os.environ",
        "os.getenv",
        "input",
    ];

    PY_SOURCES
        .into_iter()
        .find(|&source| has_segment(callee, source) || has_segment_outside_quotes(expr, source))
}

fn classify_rust_source(callee: &str, expr: &str) -> Option<&'static str> {
    const RS_SOURCES: [&str; 7] = [
        "std::env::args",
        "env::args",
        "env::var",
        "read_line",
        "stdin",
        "headers",
        "req.param",
    ];
    for source in RS_SOURCES {
        if has_segment(callee, source) || has_segment_outside_quotes(expr, source) {
            return Some(source);
        }
    }

    // Match web extractor types without flagging filesystem `std::path::Path` / `PathBuf`.
    for extractor in ["Query", "Json", "Form"] {
        if has_segment(callee, extractor) || has_segment_outside_quotes(expr, extractor) {
            return Some(extractor);
        }
    }
    if is_rust_path_extractor(callee) || is_rust_path_extractor(expr) {
        return Some("Path");
    }

    None
}

fn is_rust_path_extractor(text: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"Path";
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while start < bytes.len() {
        let b = bytes[start];
        if escaped {
            escaped = false;
            start += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            start += 1;
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            start += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            start += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            start += 1;
            continue;
        }

        if bytes[start..].starts_with(needle) {
            let prev_ok = start == 0 || !is_ident_char(bytes[start - 1]);
            let end = start + needle.len();
            let next_ok = end == bytes.len() || !is_ident_char(bytes[end]);
            if prev_ok && next_ok {
                let prefix = &text[..start];
                let suffix = &text[end..];
                let is_std_path = prefix.ends_with("path::") || prefix.ends_with("Path::");
                let is_fs_method = suffix.starts_with("::new")
                    || suffix.starts_with("::from")
                    || suffix.starts_with("::join")
                    || suffix.starts_with("::exists");
                if !is_std_path && !is_fs_method {
                    return true;
                }
            }
            start = end;
            continue;
        }
        start += 1;
    }

    false
}

fn is_cmd_sink(
    language: Language,
    callee: &str,
    receiver: Option<&str>,
    short: &str,
    args: &[String],
) -> bool {
    match language {
        Language::Python => {
            if matches!(callee, "os.system" | "os.popen")
                || (receiver == Some("os") && matches!(short, "system" | "popen"))
            {
                return true;
            }
            if is_subprocess_call(callee, receiver) {
                let shell_true = args.iter().any(|a| is_shell_true_arg(a));
                let shell_false = args.iter().any(|a| is_shell_false_arg(a));
                if shell_true {
                    return true;
                }
                if shell_false {
                    return false;
                }
                // Argv list literals without `shell=True` avoid shell interpretation.
                if args
                    .first()
                    .is_some_and(|first| first.trim_start().starts_with('['))
                {
                    return false;
                }
                return true;
            }
            matches!(callee, "eval" | "exec") && matches!(receiver, None | Some("builtins"))
        }
        Language::Rust => is_rust_shell_dash_c(callee, receiver, args),
    }
}

pub(crate) fn is_shell_true_arg(arg: &str) -> bool {
    let compact: String = arg.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "shell=True"
}

pub(crate) fn is_shell_false_arg(arg: &str) -> bool {
    let compact: String = arg.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "shell=False"
}

fn is_path_sink(language: Language, callee: &str, receiver: Option<&str>, short: &str) -> bool {
    match language {
        Language::Python => {
            if short == "send_file" {
                return true;
            }
            if short == "open" {
                return matches!(
                    receiver,
                    None | Some("io") | Some("builtins") | Some("os") | Some("pathlib")
                ) || receiver.is_some_and(|r| r.contains("Path("));
            }
            false
        }
        Language::Rust => {
            if matches!(
                callee,
                "File::open"
                    | "File::create"
                    | "std::fs::File::open"
                    | "std::fs::File::create"
                    | "fs::File::open"
                    | "fs::File::create"
                    | "std::fs::read"
                    | "std::fs::read_to_string"
                    | "std::fs::write"
                    | "fs::read"
                    | "fs::read_to_string"
                    | "fs::write"
            ) {
                return true;
            }
            if matches!(short, "open" | "create")
                && receiver.is_some_and(|r| r == "File" || r.ends_with("::File"))
            {
                return true;
            }
            if matches!(short, "read" | "read_to_string" | "write")
                && receiver.is_some_and(|r| r == "fs" || r.ends_with("::fs"))
            {
                return true;
            }
            false
        }
    }
}

fn is_xss_sink(callee: &str, receiver: Option<&str>, short: &str) -> bool {
    if matches!(
        short,
        "render_template_string" | "Markup" | "HttpResponse" | "innerHTML" | "Html"
    ) {
        return true;
    }
    // Actix-style `HttpResponse::Ok().body(tainted)`.
    if short == "body" && receiver.is_some_and(|r| has_segment_outside_quotes(r, "HttpResponse")) {
        return true;
    }
    callee.ends_with(".innerHTML")
}

fn is_deser_sink(callee: &str, receiver: Option<&str>, short: &str, args: &[String]) -> bool {
    if matches!(callee, "pickle.loads" | "pickle.load" | "marshal.loads")
        || (receiver == Some("pickle") && matches!(short, "loads" | "load"))
        || (receiver == Some("marshal") && short == "loads")
    {
        return true;
    }
    let is_yaml_load = callee == "yaml.load" || (receiver == Some("yaml") && short == "load");
    if is_yaml_load {
        return !has_yaml_safe_loader(args, &[]);
    }
    false
}

/// Returns the final `.` or `::` segment of a callee string.
pub(crate) fn callee_short_name(callee: &str) -> &str {
    let after_dot = callee.rsplit('.').next().unwrap_or(callee);
    after_dot.rsplit("::").next().unwrap_or(after_dot)
}

/// Strips balanced outer parentheses around `s` in O(N) time without recursion.
pub(crate) fn strip_outer_parens(mut s: &str) -> &str {
    s = s.trim();
    while s.starts_with('(') && s.ends_with(')') {
        if find_matching_close(s, 0) == Some(s.len() - 1) {
            s = s[1..s.len() - 1].trim();
        } else {
            break;
        }
    }
    s
}

/// Finds the matching closing bracket index for the opening delimiter at byte offset `open`.
pub(crate) fn find_matching_close(s: &str, open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let open_b = *bytes.get(open)?;
    if !matches!(open_b, b'(' | b'[' | b'{') {
        return None;
    }
    let mut stack = vec![open_b];
    let mut i = open + 1;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'(' | b'[' | b'{' => stack.push(b),
            b')' | b']' | b'}' => {
                let want = match b {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if stack.pop() != Some(want) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Splits `s` on top-level occurrences of `sep` outside quotes and brackets.
pub(crate) fn split_top_level(s: &str, sep: char) -> Vec<&str> {
    let bytes = s.as_bytes();
    let sep_b = sep as u8;
    let mut parts = Vec::new();
    let mut stack: Vec<u8> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'(' | b'[' | b'{' => stack.push(b),
            b')' | b']' | b'}' => {
                let want = match b {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if stack.last().copied() == Some(want) {
                    stack.pop();
                }
            }
            _ if stack.is_empty() && b == sep_b => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    if start <= s.len() {
        let tail = s[start..].trim();
        if !tail.is_empty() || !parts.is_empty() {
            parts.push(tail);
        }
    }
    parts
}

/// Splits a Python conditional expression `a if cond else b` into `Some((a, b))`.
pub(crate) fn split_python_ternary(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut if_pos: Option<usize> = None;
    let mut else_pos: Option<usize> = None;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'(' | b'[' | b'{' => stack.push(b),
            b')' | b']' | b'}' => {
                let want = match b {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if stack.last().copied() == Some(want) {
                    stack.pop();
                }
            }
            _ if stack.is_empty() => {
                if if_pos.is_none() && matches_keyword_at(bytes, i, b"if") {
                    // Reject Rust block `if c { ... }` starting at index 0.
                    if s[..i].trim().is_empty() {
                        return None;
                    }
                    if_pos = Some(i);
                } else if if_pos.is_some() && matches_keyword_at(bytes, i, b"else") {
                    else_pos = Some(i);
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let (ip, ep) = (if_pos?, else_pos?);
    let true_branch = s[..ip].trim();
    let false_branch = s[ep + 4..].trim();
    if true_branch.is_empty() || false_branch.is_empty() {
        return None;
    }
    Some((true_branch, false_branch))
}

/// Extracts interpolated `{expr}` slices from a Python f-string literal.
pub(crate) fn extract_fstring_exprs(expr: &str) -> Vec<&str> {
    let s = strip_outer_parens(expr.trim());
    if !has_fstring_prefix(s) {
        return Vec::new();
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b'f' | b'F' | b'r' | b'R') {
        i += 1;
    }
    if i >= bytes.len() || !matches!(bytes[i], b'"' | b'\'') {
        return Vec::new();
    }
    let quote = bytes[i];
    let is_triple = bytes.get(i + 1) == Some(&quote) && bytes.get(i + 2) == Some(&quote);
    i += if is_triple { 3 } else { 1 };

    let mut out = Vec::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if is_triple
            && i + 2 < bytes.len()
            && bytes[i] == quote
            && bytes[i + 1] == quote
            && bytes[i + 2] == quote
        {
            break;
        }
        if !is_triple && bytes[i] == quote {
            break;
        }
        if bytes[i] == b'{' {
            // Skip escaped `{{` literal braces.
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            if let Some(close) = find_matching_close(s, i) {
                let raw = s[i + 1..close].trim();
                let cleaned = strip_fstring_format_spec(raw);
                if !cleaned.is_empty() {
                    out.push(cleaned);
                }
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Extracts implicit Rust 2021+ captured identifiers from format template literals (e.g., `"{user}"`).
pub(crate) fn extract_rust_format_captures(template: &str) -> Vec<&str> {
    let s = strip_outer_parens(template.trim());
    if !is_plain_string_literal(s) {
        return Vec::new();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'}' {
                j += 1;
            }
            if j < bytes.len() {
                let inner = s[start..j].trim();
                let name = inner.split(':').next().unwrap_or(inner).trim();
                if is_simple_ident(name) {
                    out.push(name);
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Splits a call expression `callee(arg1, arg2)` into `(callee, raw_args_inside_parens)`.
pub(crate) fn split_outer_call(expr: &str) -> Option<(&str, &str)> {
    let s = strip_outer_parens(expr.trim());
    if !s.ends_with(')') {
        return None;
    }
    // Scan forward so backslash escapes inside quoted literals are exact.
    let bytes = s.as_bytes();
    let mut stack: Vec<(u8, usize)> = Vec::new();
    let mut open_idx: Option<usize> = None;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let last_idx = bytes.len().checked_sub(1)?;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'(' | b'[' | b'{' => stack.push((b, i)),
            b')' | b']' | b'}' => {
                let want = match b {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if let Some((open_b, pos)) = stack.last().copied()
                    && open_b == want
                {
                    stack.pop();
                    if i == last_idx && open_b == b'(' {
                        open_idx = Some(pos);
                    }
                } else {
                    return None;
                }
            }
            _ => {}
        }
    }

    if !stack.is_empty() {
        return None;
    }
    let open = open_idx?;
    let callee = s[..open].trim();
    if callee.is_empty() {
        return None;
    }
    // Reject expressions like `a + f(b)` where the leading part is not a single call chain.
    if has_top_level_binop(callee, '+') || has_top_level_binop(callee, '%') {
        return None;
    }
    let args_slice = s[open + 1..last_idx].trim();
    Some((callee, args_slice))
}

/// Splits a call chain `receiver.method` at the final top-level `.` outside quotes and brackets.
pub(crate) fn split_method_receiver(callee: &str) -> Option<(&str, &str)> {
    let bytes = callee.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut last_dot: Option<usize> = None;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'(' | b'[' | b'{' => stack.push(b),
            b')' | b']' | b'}' => {
                let want = match b {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if stack.last().copied() == Some(want) {
                    stack.pop();
                }
            }
            b'.' if stack.is_empty() => {
                last_dot = Some(i);
            }
            _ => {}
        }
    }

    let dot = last_dot?;
    let recv = callee[..dot].trim();
    let meth = callee[dot + 1..].trim();
    if recv.is_empty() || meth.is_empty() {
        return None;
    }
    Some((recv, meth))
}

/// Returns `true` when `expr` contains a top-level binary `+` or `%` outside quotes and brackets.
pub(crate) fn has_top_level_binop(expr: &str, op: char) -> bool {
    split_top_level_binop(expr, op).len() >= 2
}

/// Splits `expr` by a top-level binary `+` or `%` operator outside quotes and brackets.
pub(crate) fn split_top_level_binop(expr: &str, op: char) -> Vec<&str> {
    let bytes = expr.as_bytes();
    let op_b = op as u8;
    let mut parts = Vec::new();
    let mut stack: Vec<u8> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'(' | b'[' | b'{' => stack.push(b),
            b')' | b']' | b'}' => {
                let want = match b {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if stack.last().copied() == Some(want) {
                    stack.pop();
                }
            }
            _ if stack.is_empty() && b == op_b => {
                // Skip leading unary `+`.
                let left = expr[start..i].trim();
                if !left.is_empty() {
                    parts.push(left);
                    start = i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let tail = expr[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

/// Checks whether `name` is a clean identifier (`[A-Za-z_][A-Za-z0-9_]*`).
pub(crate) fn is_simple_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() && first != '_' {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Strips reference/mut wrappers (`&mut x`, `&x`, `mut x`) to recover the underlying variable name.
pub(crate) fn strip_ref_prefix(expr: &str) -> &str {
    let mut s = strip_outer_parens(expr.trim());
    loop {
        if let Some(rest) = s.strip_prefix("&mut ") {
            s = rest.trim();
        } else if let Some(rest) = s.strip_prefix("& mut ") {
            s = rest.trim();
        } else if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim();
        } else if let Some(rest) = s.strip_prefix("mut ") {
            s = rest.trim();
        } else {
            break;
        }
    }
    s
}

/// Returns the base identifier before any `[index]` subscript or `.field` access.
pub(crate) fn base_var_name(expr: &str) -> Option<&str> {
    let s = strip_ref_prefix(expr);
    let end = s
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(s.len());
    let head = &s[..end];
    if is_simple_ident(head) {
        Some(head)
    } else {
        None
    }
}

/// Checks if `needle` occurs in `haystack` bounded by non-identifier characters.
pub(crate) fn has_segment(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).enumerate().any(|(i, window)| {
        if window != n {
            return false;
        }
        let prev_ok = i
            .checked_sub(1)
            .and_then(|idx| h.get(idx))
            .is_none_or(|&b| !is_ident_char(b));
        let next_ok = h.get(i + n.len()).is_none_or(|&b| !is_ident_char(b));
        prev_ok && next_ok
    })
}

/// Checks if `needle` occurs in `haystack` outside quoted string literals on segment boundaries.
pub(crate) fn has_segment_outside_quotes(haystack: &str, needle: &str) -> bool {
    find_segment_outside_quotes(haystack, needle).is_some()
}

fn find_segment_outside_quotes(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < h.len() {
        let b = h[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if i + n.len() <= h.len() && &h[i..i + n.len()] == n {
            let prev_ok = i == 0 || !is_ident_char(h[i - 1]);
            let next_ok = i + n.len() == h.len() || !is_ident_char(h[i + n.len()]);
            if prev_ok && next_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn contains_outside_quotes(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < h.len() {
        let b = h[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if i + n.len() <= h.len() && &h[i..i + n.len()] == n {
            return true;
        }
        i += 1;
    }
    false
}

fn matches_any_segment(haystack: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| has_segment(haystack, p))
}

fn matches_any_segment_outside_quotes(haystack: &str, patterns: &[&str]) -> bool {
    patterns
        .iter()
        .any(|p| has_segment_outside_quotes(haystack, p))
}

fn strip_fstring_format_spec(raw: &str) -> &str {
    // Strip trailing `:spec` and `!r`/`!s`/`!a` conversion flags at bracket depth 0.
    let bytes = raw.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'(' | b'[' | b'{' => stack.push(b),
            b')' | b']' | b'}' => {
                let want = match b {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if stack.last().copied() == Some(want) {
                    stack.pop();
                }
            }
            b':' if stack.is_empty() && bytes.get(i + 1) != Some(&b':') => {
                if i == 0 || bytes[i - 1] != b':' {
                    return raw[..i].trim();
                }
            }
            b'!' if stack.is_empty()
                && matches!(bytes.get(i + 1), Some(b'r' | b's' | b'a'))
                && bytes
                    .get(i + 2)
                    .is_none_or(|n| *n == b':' || n.is_ascii_whitespace()) =>
            {
                return raw[..i].trim();
            }
            _ => {}
        }
    }
    raw
}

fn matches_keyword_at(bytes: &[u8], pos: usize, kw: &[u8]) -> bool {
    if pos + kw.len() > bytes.len() || &bytes[pos..pos + kw.len()] != kw {
        return false;
    }
    let prev_ok = pos == 0 || !is_ident_char(bytes[pos - 1]);
    let next_ok = pos + kw.len() == bytes.len() || !is_ident_char(bytes[pos + kw.len()]);
    prev_ok && next_ok
}

#[inline]
fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
