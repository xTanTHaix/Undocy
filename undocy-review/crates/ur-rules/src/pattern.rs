//! Declarative Mini-Semgrep structural matcher operating on normalized token
//! streams (`NormalizedToken`) so comments and string literals never cause
//! regex-style false positives.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::is_test_path;
use ur_core::{Finding, Language, NormalizedToken, PatternRule, UirModule, WorkspaceIr};

use crate::{FindingSpec, compute_cfg_test_token_mask, dedup_and_sort_findings, make_finding};

/// Maximum number of tokens skipped by a single `...` ellipsis wildcard.
const MAX_ELLIPSIS_SKIP: usize = 32;

/// Maximum number of tokens captured by a single unbound metavariable `$VAR`.
const MAX_META_CAPTURE: usize = 32;

/// Per-start backtracking step limit preventing pathological quadratic blowups.
const MAX_BACKTRACK_STEPS: usize = 4096;

/// Compiled element of a structural token pattern.
#[derive(Clone, Debug, Eq, PartialEq)]
enum PatElem {
    /// Exact literal token match (identifier, keyword, punctuation, or quoted literal).
    Lit(String),
    /// Named metavariable (`$VAR`, `$ERR`, `$CMD`, `$MSG`, ...) with binding equality.
    Meta(String),
    /// Balanced wildcard skipping `0..=32` tokens without crossing outer closing delimiters.
    Ellipsis,
}

/// Matches a structural token pattern against `tokens` without raw regex scanning.
///
/// Comments are absent from [`NormalizedToken`] streams, and string literals
/// arrive as single quoted tokens, so patterns such as `eval($VAR)` or
/// `todo!($MSG)` never match inside comments or strings.
///
/// Supported constructs:
/// - Metavariables (`$VAR`, `$ERR`, `$CMD`, `$MSG`, ...): capture a non-empty
///   delimiter-balanced token subsequence (1..=32 tokens). Repeated occurrences
///   of the same metavariable must match the exact same token sequence.
/// - Ellipsis (`...`): skips `0..=32` tokens while staying balanced within the
///   enclosing delimiters.
///
/// Returns one `Vec<NormalizedToken>` slice per starting position where the
/// pattern matches.
pub fn match_pattern_tokens(
    pattern: &str,
    tokens: &[NormalizedToken],
    language: Language,
) -> Vec<Vec<NormalizedToken>> {
    let compiled = tokenize_pattern(pattern, language);
    if compiled.is_empty() || tokens.is_empty() {
        return Vec::new();
    }

    let mut matches = Vec::new();
    for start in 0..tokens.len() {
        // Fast literal anchor rejection skips non-matching positions in O(1).
        if let PatElem::Lit(first_lit) = &compiled[0]
            && tokens[start].token != *first_lit
        {
            continue;
        }
        if let Some(end) = match_at(&compiled, tokens, start) {
            matches.push(tokens[start..end].to_vec());
        }
    }

    matches
}

/// Precompiled declarative pattern paired with its source rule metadata.
struct CompiledRule<'a> {
    rule: &'a PatternRule,
    elems: Vec<PatElem>,
}

/// Evaluates declarative [`PatternRule`] definitions against a single module.
///
/// Findings are deduplicated by `(rule_id, file, start_line)` and sorted
/// deterministically by `(file, start_line, rule_id, fingerprint)`.
pub(crate) fn run_module_pattern_rules(
    module: &UirModule,
    patterns: &[PatternRule],
) -> Vec<Finding> {
    if module.tokens.is_empty() || patterns.is_empty() {
        return Vec::new();
    }
    let test_file = is_test_path(&module.path);
    let compiled_rules: Vec<CompiledRule<'_>> = patterns
        .iter()
        .filter(|rule| rule.language == module.language)
        .filter(|rule| !(test_file && rule.id == "PAT-RS-UNWRAP"))
        .filter_map(|rule| {
            let elems = tokenize_pattern(&rule.pattern, rule.language);
            (!elems.is_empty()).then_some(CompiledRule { rule, elems })
        })
        .collect();
    if compiled_rules.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let mut seen_line_keys: BTreeSet<(&str, &str, u32)> = BTreeSet::new();
    collect_module_pattern_findings(module, &compiled_rules, &mut seen_line_keys, &mut findings);
    dedup_and_sort_findings(&mut findings);
    findings
}

/// Evaluates declarative [`PatternRule`] definitions against all matching-language
/// modules in `ir`.
///
/// Findings are deduplicated by `(rule_id, file, start_line)` and sorted
/// deterministically by `(file, start_line, rule_id, fingerprint)`.
pub fn run_pattern_rules(ir: &WorkspaceIr, patterns: &[PatternRule]) -> Vec<Finding> {
    if patterns.is_empty() || ir.modules.is_empty() {
        return Vec::new();
    }

    // Compile each pattern once and partition by language to avoid retokenizing per module.
    let mut rust_rules = Vec::new();
    let mut python_rules = Vec::new();
    for rule in patterns {
        let elems = tokenize_pattern(&rule.pattern, rule.language);
        if elems.is_empty() {
            continue;
        }
        let compiled = CompiledRule { rule, elems };
        match rule.language {
            Language::Rust => rust_rules.push(compiled),
            Language::Python => python_rules.push(compiled),
        }
    }

    let mut findings = Vec::new();
    let mut seen_line_keys: BTreeSet<(&str, &str, u32)> = BTreeSet::new();

    for module in ir.modules.values() {
        let rules = match module.language {
            Language::Rust => &rust_rules,
            Language::Python => &python_rules,
        };
        collect_module_pattern_findings(module, rules, &mut seen_line_keys, &mut findings);
    }

    dedup_and_sort_findings(&mut findings);
    findings
}

/// Runs precompiled same-language rules against `module`, using a single-pass
/// anchor index when multiple rules apply so non-matching literal anchors bail
/// immediately without scanning the full token stream per rule.
fn collect_module_pattern_findings<'m, 'r>(
    module: &'m UirModule,
    compiled_rules: &[CompiledRule<'r>],
    seen_line_keys: &mut BTreeSet<(&'r str, &'m str, u32)>,
    findings: &mut Vec<Finding>,
) {
    if module.tokens.is_empty() || compiled_rules.is_empty() {
        return;
    }

    let test_file = is_test_path(&module.path);
    let active_rules: Vec<&CompiledRule<'r>> = compiled_rules
        .iter()
        .filter(|compiled| {
            compiled.rule.language == module.language
                && !(test_file && compiled.rule.id == "PAT-RS-UNWRAP")
        })
        .collect();
    if active_rules.is_empty() {
        return;
    }

    let needs_cfg_mask = module.language == Language::Rust
        && !test_file
        && active_rules.iter().any(|c| c.rule.id == "PAT-RS-UNWRAP");
    let cfg_test_mask = if needs_cfg_mask {
        compute_cfg_test_token_mask(&module.tokens)
    } else {
        Vec::new()
    };

    let anchor_lits: BTreeSet<&str> = active_rules
        .iter()
        .filter_map(|c| match c.elems.first()? {
            PatElem::Lit(lit) => Some(lit.as_str()),
            PatElem::Meta(_) | PatElem::Ellipsis => None,
        })
        .collect();

    // Build a deterministic anchor map once when multiple rules scan the same module.
    let use_anchor_index = active_rules.len() >= 2 && !anchor_lits.is_empty();
    let anchor_positions: BTreeMap<&str, Vec<usize>> = if use_anchor_index {
        let mut map: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (idx, tok) in module.tokens.iter().enumerate() {
            if anchor_lits.contains(tok.token.as_str()) {
                map.entry(tok.token.as_str()).or_default().push(idx);
            }
        }
        map
    } else {
        BTreeMap::new()
    };

    let mut try_start = |compiled: &CompiledRule<'r>, start: usize| {
        let rule = compiled.rule;
        let is_unwrap_rule = rule.id == "PAT-RS-UNWRAP";
        let first_tok = &module.tokens[start];
        let line = first_tok.span.start_line;
        let file = first_tok.span.file.as_str();

        if is_unwrap_rule
            && (cfg_test_mask.get(start).copied().unwrap_or(false)
                || is_in_test_function(module, line))
        {
            return;
        }

        // Skip function/class declaration headers such as `fn unwrap()` or `def eval(x):`.
        if is_declaration_header(&module.tokens, start, module.language) {
            return;
        }

        // Skip backtracking altogether if this `(rule_id, file, line)` already matched.
        let key = (rule.id.as_str(), file, line);
        if seen_line_keys.contains(&key) {
            return;
        }

        let Some(end) = match_at(&compiled.elems, &module.tokens, start) else {
            return;
        };
        seen_line_keys.insert(key);

        let matched_slice = &module.tokens[start..end];
        let snippet = format_matched_tokens(matched_slice);
        let title = format!("Pattern rule {} matched `{}`", rule.id, rule.pattern);
        let discriminator = format!("{}:{}", rule.pattern, snippet);
        let span = merge_token_span(matched_slice);
        let symbol = find_function_name_for_line(module, line);

        findings.push(make_finding(FindingSpec {
            rule_id: &rule.id,
            pillar: rule.pillar,
            severity: rule.severity,
            title,
            message: rule.message.clone(),
            span,
            symbol,
            snippet,
            tags: vec!["pattern".to_string(), rule.language.as_str().to_string()],
            remediation: None,
            discriminator: &discriminator,
        }));
    };

    for compiled in active_rules {
        let Some(first_elem) = compiled.elems.first() else {
            continue;
        };
        if let PatElem::Lit(first_lit) = first_elem {
            if use_anchor_index {
                let Some(starts) = anchor_positions.get(first_lit.as_str()) else {
                    continue;
                };
                for &start in starts {
                    try_start(compiled, start);
                }
            } else {
                for (start, tok) in module.tokens.iter().enumerate() {
                    if tok.token != *first_lit {
                        continue;
                    }
                    try_start(compiled, start);
                }
            }
        } else {
            for start in 0..module.tokens.len() {
                try_start(compiled, start);
            }
        }
    }
}

/// Tokenizes a Mini-Semgrep pattern string into [`PatElem`] entries using
/// language-compatible multi-character punctuation rules.
fn tokenize_pattern(pattern: &str, language: Language) -> Vec<PatElem> {
    let bytes = pattern.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Ellipsis wildcard `...`.
        if bytes[i..].starts_with(b"...") {
            out.push(PatElem::Ellipsis);
            i += 3;
            continue;
        }

        // Metavariable `$IDENT`.
        if b == b'$' {
            let start = i + 1;
            if let Some(&next) = bytes.get(start)
                && (next.is_ascii_alphabetic() || next == b'_')
            {
                let mut end = start + 1;
                while let Some(&ch) = bytes.get(end) {
                    if ch.is_ascii_alphanumeric() || ch == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let name = String::from_utf8_lossy(&bytes[start..end]).into_owned();
                out.push(PatElem::Meta(name));
                i = end;
                continue;
            }
        }

        // Quoted string literal (`"..."` or `'...'`) with backslash escapes.
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(PatElem::Lit(
                String::from_utf8_lossy(&bytes[start..i]).into_owned(),
            ));
            continue;
        }

        // Identifier or keyword.
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(PatElem::Lit(
                String::from_utf8_lossy(&bytes[start..i]).into_owned(),
            ));
            continue;
        }

        // Numeric literal.
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                // Keep trailing `..` range or `...` ellipsis separate from integer literals.
                if bytes[i..].starts_with(b"..") {
                    break;
                }
                i += 1;
            }
            out.push(PatElem::Lit(
                String::from_utf8_lossy(&bytes[start..i]).into_owned(),
            ));
            continue;
        }

        // Punctuation (longest match aligned with `ur-lexer`).
        let len = punct_len(&bytes[i..], language);
        out.push(PatElem::Lit(
            String::from_utf8_lossy(&bytes[i..i + len]).into_owned(),
        ));
        i += len;
    }

    out
}

fn punct_len(rest: &[u8], language: Language) -> usize {
    match language {
        Language::Rust => {
            if rest.starts_with(b"..=") || rest.starts_with(b"<<=") || rest.starts_with(b">>=") {
                3
            } else if rest.starts_with(b"::")
                || rest.starts_with(b"->")
                || rest.starts_with(b"=>")
                || rest.starts_with(b"..")
                || rest.starts_with(b"==")
                || rest.starts_with(b"!=")
                || rest.starts_with(b"<=")
                || rest.starts_with(b">=")
                || rest.starts_with(b"&&")
                || rest.starts_with(b"||")
                || rest.starts_with(b"<<")
                || rest.starts_with(b">>")
                || rest.starts_with(b"+=")
                || rest.starts_with(b"-=")
                || rest.starts_with(b"*=")
                || rest.starts_with(b"/=")
                || rest.starts_with(b"%=")
                || rest.starts_with(b"&=")
                || rest.starts_with(b"|=")
                || rest.starts_with(b"^=")
            {
                2
            } else {
                1
            }
        }
        Language::Python => {
            if rest.starts_with(b"**=")
                || rest.starts_with(b"//=")
                || rest.starts_with(b"<<=")
                || rest.starts_with(b">>=")
            {
                3
            } else if rest.starts_with(b"==")
                || rest.starts_with(b"!=")
                || rest.starts_with(b"<=")
                || rest.starts_with(b">=")
                || rest.starts_with(b"//")
                || rest.starts_with(b"**")
                || rest.starts_with(b"<<")
                || rest.starts_with(b">>")
                || rest.starts_with(b"+=")
                || rest.starts_with(b"-=")
                || rest.starts_with(b"*=")
                || rest.starts_with(b"/=")
                || rest.starts_with(b"%=")
                || rest.starts_with(b"&=")
                || rest.starts_with(b"|=")
                || rest.starts_with(b"^=")
                || rest.starts_with(b"@=")
                || rest.starts_with(b"->")
                || rest.starts_with(b":=")
            {
                2
            } else {
                1
            }
        }
    }
}

/// Iterative backtracking frame for matching `compiled` against `tokens`.
struct MatchFrame {
    pi: usize,
    ti: usize,
    bindings: BTreeMap<String, Vec<String>>,
}

/// Attempts to match `compiled` starting exactly at `start`.
///
/// Uses an explicit heap stack so deeply nested or lengthy patterns never
/// overflow the call stack, and enforces [`MAX_BACKTRACK_STEPS`].
fn match_at(compiled: &[PatElem], tokens: &[NormalizedToken], start: usize) -> Option<usize> {
    let mut stack = vec![MatchFrame {
        pi: 0,
        ti: start,
        bindings: BTreeMap::new(),
    }];
    let mut steps = 0usize;

    while let Some(frame) = stack.pop() {
        steps += 1;
        if steps > MAX_BACKTRACK_STEPS {
            return None;
        }
        if frame.pi == compiled.len() {
            return Some(frame.ti);
        }

        match &compiled[frame.pi] {
            PatElem::Lit(expected) => {
                if let Some(tok) = tokens.get(frame.ti)
                    && tok.token == *expected
                {
                    stack.push(MatchFrame {
                        pi: frame.pi + 1,
                        ti: frame.ti + 1,
                        bindings: frame.bindings,
                    });
                }
            }
            PatElem::Ellipsis => {
                let candidates = collect_balanced_skips(tokens, frame.ti, MAX_ELLIPSIS_SKIP, true);
                // Push in reverse so the shortest (lazy) skip is popped first.
                for next_ti in candidates.into_iter().rev() {
                    stack.push(MatchFrame {
                        pi: frame.pi + 1,
                        ti: next_ti,
                        bindings: frame.bindings.clone(),
                    });
                }
            }
            PatElem::Meta(name) => {
                if let Some(bound) = frame.bindings.get(name) {
                    let end = frame.ti.saturating_add(bound.len());
                    if end <= tokens.len()
                        && bound
                            .iter()
                            .enumerate()
                            .all(|(idx, exp)| tokens[frame.ti + idx].token == *exp)
                    {
                        stack.push(MatchFrame {
                            pi: frame.pi + 1,
                            ti: end,
                            bindings: frame.bindings,
                        });
                    }
                } else if frame.pi + 1 == compiled.len() {
                    // Trailing metavariable binds a single balanced atom (or delimiter group).
                    if let Some(end) = capture_single_atom(tokens, frame.ti) {
                        let captured: Vec<String> = tokens[frame.ti..end]
                            .iter()
                            .map(|t| t.token.clone())
                            .collect();
                        let mut next_bindings = frame.bindings;
                        next_bindings.insert(name.clone(), captured);
                        stack.push(MatchFrame {
                            pi: frame.pi + 1,
                            ti: end,
                            bindings: next_bindings,
                        });
                    }
                } else {
                    let candidates =
                        collect_balanced_skips(tokens, frame.ti, MAX_META_CAPTURE, false);
                    for end in candidates.into_iter().rev() {
                        let captured: Vec<String> = tokens[frame.ti..end]
                            .iter()
                            .map(|t| t.token.clone())
                            .collect();
                        let mut next_bindings = frame.bindings.clone();
                        next_bindings.insert(name.clone(), captured);
                        stack.push(MatchFrame {
                            pi: frame.pi + 1,
                            ti: end,
                            bindings: next_bindings,
                        });
                    }
                }
            }
        }
    }

    None
}

/// Collects valid end indices reachable from `start` while skipping `0..=max_skip`
/// (if `allow_empty`) or `1..=max_skip` tokens without closing an outer delimiter.
fn collect_balanced_skips(
    tokens: &[NormalizedToken],
    start: usize,
    max_skip: usize,
    allow_empty: bool,
) -> Vec<usize> {
    let mut out = Vec::new();
    let mut delim_stack: Vec<&'static str> = Vec::new();

    if allow_empty {
        out.push(start);
    }

    let limit = tokens.len().min(start.saturating_add(max_skip));
    let mut idx = start;
    while idx < limit {
        let tok = tokens[idx].token.as_str();
        // Do not let a metavariable swallow a top-level statement terminator.
        if !allow_empty && delim_stack.is_empty() && tok == ";" {
            break;
        }
        match tok {
            "(" => delim_stack.push(")"),
            "[" => delim_stack.push("]"),
            "{" => delim_stack.push("}"),
            ")" | "]" | "}" => {
                if delim_stack.last().copied() == Some(tok) {
                    delim_stack.pop();
                } else {
                    // Hit the closing delimiter of an outer enclosing construct.
                    break;
                }
            }
            _ => {}
        }
        idx += 1;
        if delim_stack.is_empty() {
            out.push(idx);
        }
    }

    out
}

/// Captures one balanced atom starting at `start` (a delimiter group or a single token).
fn capture_single_atom(tokens: &[NormalizedToken], start: usize) -> Option<usize> {
    let first = tokens.get(start)?.token.as_str();
    let expected_close = match first {
        "(" => ")",
        "[" => "]",
        "{" => "}",
        ")" | "]" | "}" => return None,
        _ => return Some(start + 1),
    };

    let mut stack = vec![expected_close];
    let limit = tokens.len().min(start.saturating_add(MAX_META_CAPTURE));
    for (idx, tok) in tokens.iter().enumerate().take(limit).skip(start + 1) {
        match tok.token.as_str() {
            "(" => stack.push(")"),
            "[" => stack.push("]"),
            "{" => stack.push("}"),
            ")" | "]" | "}" => {
                if stack.last().copied() == Some(tok.token.as_str()) {
                    stack.pop();
                    if stack.is_empty() {
                        return Some(idx + 1);
                    }
                } else {
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

fn is_declaration_header(tokens: &[NormalizedToken], start: usize, language: Language) -> bool {
    if start == 0 {
        return false;
    }
    let prev = tokens[start - 1].token.as_str();
    match language {
        Language::Rust => matches!(prev, "fn" | "struct" | "enum" | "trait"),
        Language::Python => matches!(prev, "def" | "class"),
    }
}

fn is_in_test_function(module: &UirModule, line: u32) -> bool {
    module
        .functions
        .iter()
        .any(|f| f.is_test && line >= f.span.start_line && line <= f.span.end_line)
}

fn find_function_name_for_line(module: &UirModule, line: u32) -> Option<String> {
    module
        .functions
        .iter()
        .filter(|f| line >= f.span.start_line && line <= f.span.end_line)
        .min_by_key(|f| f.span.end_line.saturating_sub(f.span.start_line))
        .map(|f| f.qualified_name.clone())
}

fn merge_token_span(tokens: &[NormalizedToken]) -> ur_core::Span {
    let first = &tokens[0].span;
    let last = &tokens[tokens.len() - 1].span;
    ur_core::Span {
        file: first.file.clone(),
        start_byte: first.start_byte,
        end_byte: last.end_byte.max(first.start_byte),
        start_line: first.start_line,
        start_col: first.start_col,
        end_line: last.end_line.max(first.start_line),
        end_col: if last.end_line > first.start_line {
            last.end_col
        } else {
            last.end_col.max(first.start_col)
        },
    }
}

fn format_matched_tokens(tokens: &[NormalizedToken]) -> String {
    let mut out = String::new();
    for (i, tok) in tokens.iter().enumerate() {
        let cur = tok.token.as_str();
        if i > 0 {
            let prev = tokens[i - 1].token.as_str();
            let no_space = matches!(prev, "." | "::" | "(" | "[" | "!" | "#")
                || matches!(
                    cur,
                    "." | "::" | "(" | ")" | "[" | "]" | "," | ";" | "!" | ":"
                );
            if !no_space {
                out.push(' ');
            }
        }
        out.push_str(cur);
    }
    out
}
