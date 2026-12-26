//! Purely iterative Python expression analyzers and UIR operation emitters.
//!
//! Every helper operates with explicit heap stacks (`Vec`) so 10,000-deep
//! parenthesized expressions never overflow the call stack and avoid quadratic
//! string reconstruction.

use std::collections::BTreeSet;

use ur_core::{Span, UirOp};
use ur_lexer::{Token, TokenKind, compute_span};

use crate::types::unquote_python_string;

/// Maximum rendered expression length stored in string fields to prevent
/// pathological O(N^2) allocations on adversarial inputs.
const MAX_EXPR_TEXT_BYTES: usize = 512;

/// Explicit frame pushed onto the heap stack during iterative expression lowering.
struct ExprFrame<'a> {
    tokens: &'a [Token],
    result_var: Option<String>,
    is_with_item: bool,
    with_alias: Option<String>,
    with_locks: Option<&'a mut Vec<String>>,
    with_resources: Option<&'a mut Vec<String>>,
}

/// Strips all matching outer parentheses `(...)` in strictly O(N) time without recursion.
pub(crate) fn strip_outer_parens<'a>(src: &[u8], mut slice: &'a [Token]) -> &'a [Token] {
    while slice.len() >= 2
        && slice[0].slice(src) == b"("
        && slice[slice.len() - 1].slice(src) == b")"
    {
        // Count symmetric leading `(` and trailing `)` candidates once.
        let mut lead = 0usize;
        while lead < slice.len() && slice[lead].slice(src) == b"(" {
            lead += 1;
        }
        let mut trail = 0usize;
        while trail < slice.len() && slice[slice.len() - 1 - trail].slice(src) == b")" {
            trail += 1;
        }
        let cand = lead.min(trail).min(slice.len() / 2);
        if cand == 0 {
            break;
        }

        // Track how many candidate leading `(` remain unclosed throughout the interior.
        let mut stack: Vec<u8> = vec![b'('; cand];
        let mut min_outer_len = cand;
        let mut balanced = true;
        let interior = &slice[cand..slice.len() - cand];

        for tok in interior {
            match tok.slice(src) {
                b"(" => stack.push(b'('),
                b"[" => stack.push(b'['),
                b"{" => stack.push(b'{'),
                b")" => {
                    if stack.pop() != Some(b'(') {
                        balanced = false;
                        break;
                    }
                    if stack.len() < min_outer_len {
                        min_outer_len = stack.len();
                    }
                }
                b"]" => {
                    if stack.pop() != Some(b'[') {
                        balanced = false;
                        break;
                    }
                }
                b"}" if stack.pop() != Some(b'{') => {
                    balanced = false;
                    break;
                }
                _ => {}
            }
        }

        if !balanced || stack.len() != cand || min_outer_len == 0 {
            break;
        }
        slice = &slice[min_outer_len..slice.len() - min_outer_len];
    }

    slice
}

/// Splits `slice` by a single punctuator token (`b","`, `b"|"`, `b";"`, etc.) at bracket depth 0.
pub(crate) fn split_top_level_by_punct<'a>(
    src: &[u8],
    slice: &'a [Token],
    delim: &[u8],
) -> Vec<&'a [Token]> {
    let mut parts = Vec::new();
    let mut depth: Vec<u8> = Vec::new();
    let mut start = 0usize;

    for (i, tok) in slice.iter().enumerate() {
        let raw = tok.slice(src);
        match raw {
            b"(" | b"[" | b"{" => depth.push(raw[0]),
            b")" | b"]" | b"}" => {
                if let Some(expected) = matching_open(raw[0])
                    && depth.last().copied() == Some(expected)
                {
                    depth.pop();
                }
            }
            _ if depth.is_empty() && raw == delim => {
                parts.push(&slice[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }

    if start <= slice.len() {
        parts.push(&slice[start..]);
    }
    parts
}

/// Finds the first top-level token index matching `predicate` at bracket depth 0.
pub(crate) fn find_top_level_pos<F>(src: &[u8], slice: &[Token], mut predicate: F) -> Option<usize>
where
    F: FnMut(&Token, &[u8]) -> bool,
{
    let mut depth: Vec<u8> = Vec::new();
    for (i, tok) in slice.iter().enumerate() {
        let raw = tok.slice(src);
        match raw {
            b"(" | b"[" | b"{" => depth.push(raw[0]),
            b")" | b"]" | b"}" => {
                if let Some(expected) = matching_open(raw[0])
                    && depth.last().copied() == Some(expected)
                {
                    depth.pop();
                }
            }
            _ if depth.is_empty() && predicate(tok, raw) => return Some(i),
            _ => {}
        }
    }
    None
}

/// Finds the matching closing bracket index for `open_idx`, or `None` if unmatched.
pub(crate) fn find_matching_close(src: &[u8], slice: &[Token], open_idx: usize) -> Option<usize> {
    let open_raw = slice.get(open_idx)?.slice(src);
    let open_byte = match open_raw {
        b"(" | b"[" | b"{" => open_raw[0],
        _ => return None,
    };
    let mut stack: Vec<u8> = vec![open_byte];

    for (i, tok) in slice.iter().enumerate().skip(open_idx + 1) {
        let raw = tok.slice(src);
        match raw {
            b"(" | b"[" | b"{" => stack.push(raw[0]),
            b")" | b"]" | b"}" => {
                let expected = matching_open(raw[0])?;
                if stack.pop() != Some(expected) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

#[inline]
fn matching_open(close: u8) -> Option<u8> {
    match close {
        b')' => Some(b'('),
        b']' => Some(b'['),
        b'}' => Some(b'{'),
        _ => None,
    }
}

/// Renders a token slice into readable Python source text (capped for safety).
pub(crate) fn render_tokens(src: &[u8], slice: &[Token]) -> String {
    let mut out = String::new();
    let mut prev_raw: Option<&[u8]> = None;
    let mut prev_kind: Option<TokenKind> = None;

    for tok in slice {
        if out.len() >= MAX_EXPR_TEXT_BYTES {
            out.push_str("...");
            break;
        }
        let raw = tok.slice(src);
        let text = tok.text_lossy(src);

        let needs_space = match (prev_kind, prev_raw) {
            (None, _) => false,
            (Some(_), Some(pr)) => {
                !matches!(raw, b"." | b"," | b":" | b")" | b"]" | b"}" | b"(" | b"[")
                    && !matches!(pr, b"." | b"(" | b"[" | b"{")
            }
            _ => false,
        };

        if needs_space {
            out.push(' ');
        }
        out.push_str(&text);
        prev_raw = Some(raw);
        prev_kind = Some(tok.kind);
    }

    out
}

/// Computes a [`Span`] covering all tokens in `slice`, falling back to `fallback`.
pub(crate) fn slice_span(file: &str, src: &[u8], slice: &[Token], fallback: &Span) -> Span {
    let (Some(first), Some(last)) = (slice.first(), slice.last()) else {
        return fallback.clone();
    };
    let start = compute_span(file, src, first);
    let end = compute_span(file, src, last);
    Span {
        file: file.to_string(),
        start_byte: start.start_byte,
        end_byte: end.end_byte,
        start_line: start.start_line,
        start_col: start.start_col,
        end_line: end.end_line,
        end_col: end.end_col,
    }
}

/// Checks if a token slice represents a guard condition such as `x is None`,
/// `x is not None`, `b != 0`, `b == 0`, or `len(xs) > 0`.
pub(crate) fn is_guard_condition(src: &[u8], tokens: &[Token]) -> bool {
    let slice = strip_outer_parens(src, tokens);
    if slice.is_empty() {
        return false;
    }

    let len = slice.len();
    for i in 0..len {
        let raw = slice[i].slice(src);
        // `is None` or `is not None`
        if raw == b"is" {
            if slice.get(i + 1).is_some_and(|t| t.slice(src) == b"None") {
                return true;
            }
            if slice.get(i + 1).is_some_and(|t| t.slice(src) == b"not")
                && slice.get(i + 2).is_some_and(|t| t.slice(src) == b"None")
            {
                return true;
            }
        }
        // `!= 0` / `== 0` / `!= 0.0` / `== 0.0`
        if matches!(raw, b"!=" | b"==")
            && slice
                .get(i + 1)
                .is_some_and(|t| matches!(t.slice(src), b"0" | b"0.0"))
        {
            return true;
        }
        // `len(...) > ...` / `len(...) >= ...` / `len(...) != ...`
        if raw == b"len"
            && slice.get(i + 1).is_some_and(|t| t.slice(src) == b"(")
            && let Some(close_idx) = find_matching_close(src, slice, i + 1)
            && slice
                .get(close_idx + 1)
                .is_some_and(|t| matches!(t.slice(src), b">" | b">=" | b"!="))
        {
            return true;
        }
    }

    false
}

/// Extracts referenced identifier names on an RHS expression in deterministic order.
///
/// Omits function callee names immediately preceding `(`, keyword argument labels
/// immediately preceding `=`, and Python literals/keywords.
pub(crate) fn extract_source_vars(src: &[u8], tokens: &[Token]) -> Vec<String> {
    let mut vars = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut call_depth: Vec<bool> = Vec::new();

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        let raw = tok.slice(src);

        match raw {
            b"(" => {
                let is_call = i
                    .checked_sub(1)
                    .and_then(|prev_idx| tokens.get(prev_idx))
                    .is_some_and(|prev| {
                        prev.kind == TokenKind::Ident || matches!(prev.slice(src), b")" | b"]")
                    });
                call_depth.push(is_call);
                i += 1;
                continue;
            }
            b"[" | b"{" => {
                call_depth.push(false);
                i += 1;
                continue;
            }
            b")" | b"]" | b"}" => {
                call_depth.pop();
                i += 1;
                continue;
            }
            _ => {}
        }

        if tok.kind != TokenKind::Ident {
            i += 1;
            continue;
        }

        // Skip keyword argument labels (`foo(shell=True)`).
        let in_call = call_depth.last().copied().unwrap_or(false);
        if in_call && tokens.get(i + 1).is_some_and(|t| t.slice(src) == b"=") {
            i += 2;
            continue;
        }

        // Read optional dotted chain `a.b.c`.
        let mut chain = vec![tok.text_lossy(src).into_owned()];
        let mut j = i + 1;
        while j + 1 < tokens.len()
            && tokens[j].slice(src) == b"."
            && tokens[j + 1].kind == TokenKind::Ident
        {
            chain.push(tokens[j + 1].text_lossy(src).into_owned());
            j += 2;
        }

        let followed_by_call = tokens.get(j).is_some_and(|t| t.slice(src) == b"(");
        if followed_by_call {
            // For `obj.method(args)`, include `obj` (unless it looks like a module call `self.m` kept too).
            if chain.len() >= 2 {
                let receiver = chain[..chain.len() - 1].join(".");
                if receiver != "self" && receiver != "cls" && seen.insert(receiver.clone()) {
                    vars.push(receiver);
                }
            }
        } else {
            let root = &chain[0];
            if chain.len() == 1 {
                if seen.insert(root.clone()) {
                    vars.push(root.clone());
                }
            } else {
                let full = chain.join(".");
                if root != "self" && root != "cls" && seen.insert(root.clone()) {
                    vars.push(root.clone());
                }
                if seen.insert(full.clone()) {
                    vars.push(full);
                }
            }
        }

        i = j;
    }

    vars
}

/// Parses a function-call argument slice into positional `args` and keyword `kwargs`.
pub(crate) fn parse_call_args(
    src: &[u8],
    arg_slice: &[Token],
) -> (Vec<String>, Vec<(String, String)>) {
    let mut args = Vec::new();
    let mut kwargs = Vec::new();

    for part in split_top_level_by_punct(src, arg_slice, b",") {
        if part.is_empty() {
            continue;
        }
        if part.len() >= 3 && part[0].kind == TokenKind::Ident && part[1].slice(src) == b"=" {
            let key = part[0].text_lossy(src).into_owned();
            let val = render_tokens(src, strip_outer_parens(src, &part[2..]));
            kwargs.push((key, val));
        } else {
            args.push(render_tokens(src, strip_outer_parens(src, part)));
        }
    }

    (args, kwargs)
}

/// Lowers an expression slice iteratively, emitting flat [`UirOp`] records into `ops`.
///
/// When `with_locks` / `with_resources` are `Some`, the expression is treated as a
/// `with` context manager header item: matching resources are marked `scoped: true`
/// and lock/resource targets are pushed for release emission on `ScopeExit(With)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_expr_ops(
    file: &str,
    src: &[u8],
    tokens: &[Token],
    result_var: Option<String>,
    fallback_span: &Span,
    ops: &mut Vec<UirOp>,
    with_locks: Option<&mut Vec<String>>,
    with_resources: Option<&mut Vec<String>>,
    with_alias: Option<String>,
) {
    let is_with_item = with_locks.is_some() || with_resources.is_some();
    let mut stack: Vec<ExprFrame<'_>> = vec![ExprFrame {
        tokens,
        result_var,
        is_with_item,
        with_alias,
        with_locks,
        with_resources,
    }];

    while let Some(frame) = stack.pop() {
        let slice = strip_outer_parens(src, frame.tokens);
        if slice.is_empty() {
            continue;
        }
        let span = slice_span(file, src, slice, fallback_span);

        // Single literal string token.
        if slice.len() == 1 && is_string_token(slice[0].kind) {
            emit_string_lit(src, &slice[0], file, ops);
            continue;
        }

        // `with lock:` where the entire context expression is a bare or dotted identifier.
        if frame.is_with_item && is_bare_or_dotted_ident(src, slice) {
            let target = render_tokens(src, slice);
            if looks_like_lock_name(&target) {
                ops.push(UirOp::LockAcquire {
                    target: target.clone(),
                    lock_kind: "lock".to_string(),
                    guard_var: frame.with_alias,
                    span,
                });
                if let Some(locks) = frame.with_locks {
                    locks.push(target);
                }
            }
            continue;
        }

        // `await <expr>` prefix.
        if slice[0].slice(src) == b"await" && slice.len() > 1 {
            let rest = &slice[1..];
            ops.push(UirOp::Await {
                expr: render_tokens(src, strip_outer_parens(src, rest)),
                result_var: frame.result_var.clone(),
                span,
            });
            stack.push(ExprFrame {
                tokens: rest,
                result_var: frame.result_var,
                is_with_item: frame.is_with_item,
                with_alias: frame.with_alias,
                with_locks: frame.with_locks,
                with_resources: frame.with_resources,
            });
            continue;
        }

        // `lambda args: body` expression.
        if slice[0].slice(src) == b"lambda"
            && let Some(colon_idx) = find_top_level_pos(src, slice, |_t, r| r == b":")
            && colon_idx + 1 < slice.len()
        {
            stack.push(ExprFrame {
                tokens: &slice[colon_idx + 1..],
                result_var: None,
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            continue;
        }

        // Top-level ternary `a if cond else b`.
        if let Some((body_s, cond_s, else_s)) = split_ternary(src, slice) {
            let cond_span = slice_span(file, src, cond_s, fallback_span);
            ops.push(UirOp::BranchCond {
                kind: "ternary".to_string(),
                cond: render_tokens(src, strip_outer_parens(src, cond_s)),
                is_guard: is_guard_condition(src, cond_s),
                span: cond_span,
            });
            stack.push(ExprFrame {
                tokens: else_s,
                result_var: frame.result_var.clone(),
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            stack.push(ExprFrame {
                tokens: cond_s,
                result_var: None,
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            stack.push(ExprFrame {
                tokens: body_s,
                result_var: frame.result_var,
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            continue;
        }

        // Top-level boolean split (`and` / `or`).
        if let Some(op_idx) = find_top_level_pos(src, slice, |_t, r| matches!(r, b"and" | b"or")) {
            stack.push(ExprFrame {
                tokens: &slice[op_idx + 1..],
                result_var: None,
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            stack.push(ExprFrame {
                tokens: &slice[..op_idx],
                result_var: None,
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            continue;
        }

        // Leading unary `not <expr>`.
        if slice[0].slice(src) == b"not" && slice.len() > 1 {
            stack.push(ExprFrame {
                tokens: &slice[1..],
                result_var: None,
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            continue;
        }

        // Top-level comparison (`==`, `!=`, `<`, `<=`, `>`, `>=`, `is`, `is not`, `in`, `not in`).
        if let Some((op_start, op_end, op_str)) = find_top_level_compare(src, slice) {
            let lhs = &slice[..op_start];
            let rhs = &slice[op_end..];
            if !lhs.is_empty() && !rhs.is_empty() {
                ops.push(UirOp::Compare {
                    op: op_str,
                    lhs: render_tokens(src, strip_outer_parens(src, lhs)),
                    rhs: render_tokens(src, strip_outer_parens(src, rhs)),
                    span,
                });
                stack.push(ExprFrame {
                    tokens: rhs,
                    result_var: None,
                    is_with_item: false,
                    with_alias: None,
                    with_locks: None,
                    with_resources: None,
                });
                stack.push(ExprFrame {
                    tokens: lhs,
                    result_var: None,
                    is_with_item: false,
                    with_alias: None,
                    with_locks: None,
                    with_resources: None,
                });
                continue;
            }
        }

        // Top-level binary arithmetic (`+`, `-` lowest precedence, then `*`, `/`, `//`, `%`).
        if let Some((op_idx, op_str)) = find_top_level_binop(src, slice) {
            let lhs = &slice[..op_idx];
            let rhs = &slice[op_idx + 1..];
            if !lhs.is_empty() && !rhs.is_empty() {
                ops.push(UirOp::BinOp {
                    op: op_str,
                    lhs: render_tokens(src, strip_outer_parens(src, lhs)),
                    rhs: render_tokens(src, strip_outer_parens(src, rhs)),
                    result_var: frame.result_var.clone(),
                    span,
                });
                stack.push(ExprFrame {
                    tokens: rhs,
                    result_var: None,
                    is_with_item: false,
                    with_alias: None,
                    with_locks: None,
                    with_resources: None,
                });
                stack.push(ExprFrame {
                    tokens: lhs,
                    result_var: None,
                    is_with_item: false,
                    with_alias: None,
                    with_locks: None,
                    with_resources: None,
                });
                continue;
            }
        }

        // Leading unary `+` or `-`.
        if matches!(slice[0].slice(src), b"+" | b"-" | b"~") && slice.len() > 1 {
            stack.push(ExprFrame {
                tokens: &slice[1..],
                result_var: None,
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            continue;
        }

        // Full postfix call `callee(args)` (including chained calls `a.b().c(d)`).
        if let Some((callee_slice, open_idx, close_idx)) = match_outer_call(src, slice) {
            let arg_slice = &slice[open_idx + 1..close_idx];
            let (args, kwargs) = parse_call_args(src, arg_slice);
            let (receiver, callee_full, short_name, is_method) =
                extract_callee_info(src, callee_slice);

            let effective_result = frame
                .result_var
                .clone()
                .or_else(|| frame.with_alias.clone());

            ops.push(UirOp::Call {
                callee: callee_full.clone(),
                receiver: receiver.clone(),
                args,
                kwargs,
                result_var: effective_result.clone(),
                is_method,
                span: span.clone(),
            });

            // Classify special calls: LockAcquire / LockRelease / ResourceAcquire / ResourceRelease / SpawnTask.
            classify_special_call(
                &callee_full,
                receiver.as_deref(),
                &short_name,
                effective_result.as_deref(),
                frame.is_with_item,
                frame.with_alias.as_deref(),
                frame.with_locks,
                frame.with_resources,
                &span,
                ops,
            );

            // Push call arguments in reverse order so nested ops preserve left-to-right source order.
            let arg_parts = split_top_level_by_punct(src, arg_slice, b",");
            for part in arg_parts.into_iter().rev() {
                if part.is_empty() {
                    continue;
                }
                let expr_part = if part.len() >= 3
                    && part[0].kind == TokenKind::Ident
                    && part[1].slice(src) == b"="
                {
                    &part[2..]
                } else {
                    part
                };
                stack.push(ExprFrame {
                    tokens: expr_part,
                    result_var: None,
                    is_with_item: false,
                    with_alias: None,
                    with_locks: None,
                    with_resources: None,
                });
            }

            // If callee itself is a chained expression (`conn.execute(q).fetchall()`, `get_db().connect()`),
            // walk back across trailing `.attr` segments so the inner call/index is lowered too.
            if let Some(chain_prefix) = strip_trailing_attr_chain(src, callee_slice)
                && chain_prefix
                    .iter()
                    .any(|t| matches!(t.slice(src), b"(" | b"["))
            {
                stack.push(ExprFrame {
                    tokens: chain_prefix,
                    result_var: None,
                    is_with_item: false,
                    with_alias: None,
                    with_locks: None,
                    with_resources: None,
                });
            }
            continue;
        }

        // Full postfix indexing `target[index]`.
        if let Some((target_slice, open_idx, close_idx)) = match_outer_index(src, slice) {
            let index_slice = &slice[open_idx + 1..close_idx];
            ops.push(UirOp::Index {
                target: render_tokens(src, strip_outer_parens(src, target_slice)),
                index: render_tokens(src, strip_outer_parens(src, index_slice)),
                result_var: frame.result_var.clone(),
                span,
            });
            stack.push(ExprFrame {
                tokens: index_slice,
                result_var: None,
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            stack.push(ExprFrame {
                tokens: target_slice,
                result_var: None,
                is_with_item: false,
                with_alias: None,
                with_locks: None,
                with_resources: None,
            });
            continue;
        }

        // Bracketed container literal `(...)`, `[...]`, `{...}` — lower elements in source order.
        if slice.len() >= 2
            && matches!(slice[0].slice(src), b"(" | b"[" | b"{")
            && find_matching_close(src, slice, 0) == Some(slice.len() - 1)
        {
            let inner = &slice[1..slice.len() - 1];
            // Comprehension: `[body for x in iter (if cond)?]`.
            if let Some(for_idx) = find_top_level_pos(src, inner, |_t, r| r == b"for")
                && let Some(in_rel) =
                    find_top_level_pos(src, &inner[for_idx + 1..], |_t, r| r == b"in")
            {
                let iter_start = for_idx + 1 + in_rel + 1;
                let rest = inner.get(iter_start..).unwrap_or(&[]);
                if let Some(if_rel) = find_top_level_pos(src, rest, |_t, r| r == b"if") {
                    stack.push(ExprFrame {
                        tokens: &rest[if_rel + 1..],
                        result_var: None,
                        is_with_item: false,
                        with_alias: None,
                        with_locks: None,
                        with_resources: None,
                    });
                    stack.push(ExprFrame {
                        tokens: &rest[..if_rel],
                        result_var: None,
                        is_with_item: false,
                        with_alias: None,
                        with_locks: None,
                        with_resources: None,
                    });
                } else {
                    stack.push(ExprFrame {
                        tokens: rest,
                        result_var: None,
                        is_with_item: false,
                        with_alias: None,
                        with_locks: None,
                        with_resources: None,
                    });
                }
                stack.push(ExprFrame {
                    tokens: &inner[..for_idx],
                    result_var: None,
                    is_with_item: false,
                    with_alias: None,
                    with_locks: None,
                    with_resources: None,
                });
                continue;
            }
            let items = split_top_level_by_punct(src, inner, b",");
            for item in items.into_iter().rev() {
                if !item.is_empty() {
                    stack.push(ExprFrame {
                        tokens: item,
                        result_var: None,
                        is_with_item: false,
                        with_alias: None,
                        with_locks: None,
                        with_resources: None,
                    });
                }
            }
            continue;
        }

        // Fallback linear scan for any remaining embedded string literals (e.g., comprehensions, dicts).
        for tok in slice {
            if is_string_token(tok.kind) {
                emit_string_lit(src, tok, file, ops);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_special_call(
    callee_full: &str,
    receiver: Option<&str>,
    short_name: &str,
    result_var: Option<&str>,
    is_with_item: bool,
    with_alias: Option<&str>,
    with_locks: Option<&mut Vec<String>>,
    with_resources: Option<&mut Vec<String>>,
    span: &Span,
    ops: &mut Vec<UirOp>,
) {
    // Lock acquisition: `.acquire()` or `acquire()` or lock-constructor in `with`.
    if short_name == "acquire" {
        let target = receiver.unwrap_or("lock").to_string();
        ops.push(UirOp::LockAcquire {
            target: target.clone(),
            lock_kind: "lock".to_string(),
            guard_var: result_var.map(str::to_string),
            span: span.clone(),
        });
        ops.push(UirOp::ResourceAcquire {
            target: callee_full.to_string(),
            kind: "lock".to_string(),
            var: result_var.map(str::to_string),
            scoped: is_with_item,
            span: span.clone(),
        });
        if is_with_item {
            if let Some(locks) = with_locks {
                locks.push(target);
            }
            if let Some(resources) = with_resources {
                resources.push(with_alias.unwrap_or(callee_full).to_string());
            }
        }
        return;
    }

    if short_name == "release" && receiver.is_some() {
        let target = receiver.unwrap_or("lock").to_string();
        ops.push(UirOp::LockRelease {
            target,
            span: span.clone(),
        });
        return;
    }

    if short_name == "close" && receiver.is_some() {
        let target = receiver.unwrap_or("resource").to_string();
        ops.push(UirOp::ResourceRelease {
            target,
            span: span.clone(),
        });
        return;
    }

    // Resource acquisition: `open(...)`, `connect(...)`, `sqlite3.connect(...)`, `socket.socket(...)`, etc.
    if let Some(kind) = classify_resource_kind(callee_full, short_name) {
        ops.push(UirOp::ResourceAcquire {
            target: callee_full.to_string(),
            kind: kind.to_string(),
            var: result_var.map(str::to_string),
            scoped: is_with_item,
            span: span.clone(),
        });
        if is_with_item && let Some(resources) = with_resources {
            resources.push(with_alias.unwrap_or(callee_full).to_string());
        }
    } else if is_with_item && looks_like_lock_name(callee_full) {
        let target = callee_full.to_string();
        ops.push(UirOp::LockAcquire {
            target: target.clone(),
            lock_kind: "lock".to_string(),
            guard_var: with_alias.map(str::to_string),
            span: span.clone(),
        });
        if let Some(locks) = with_locks {
            locks.push(target);
        }
    }

    // Task / thread / executor spawning.
    if is_spawn_callee(callee_full, short_name) {
        ops.push(UirOp::SpawnTask {
            callee: callee_full.to_string(),
            detached: result_var.is_none(),
            span: span.clone(),
        });
    }
}

fn classify_resource_kind(callee_full: &str, short_name: &str) -> Option<&'static str> {
    if short_name == "open" || callee_full.ends_with(".open") {
        return Some("file");
    }
    if short_name == "connect" || callee_full.ends_with(".connect") {
        return Some("connection");
    }
    if callee_full == "socket.socket"
        || callee_full == "socket.create_connection"
        || short_name == "socket"
    {
        return Some("socket");
    }
    if short_name == "urlopen" || callee_full.ends_with(".urlopen") {
        return Some("stream");
    }
    if matches!(short_name, "NamedTemporaryFile" | "TemporaryFile") {
        return Some("tempfile");
    }
    None
}

fn is_spawn_callee(callee_full: &str, short_name: &str) -> bool {
    matches!(
        callee_full,
        "threading.Thread"
            | "Thread"
            | "asyncio.create_task"
            | "create_task"
            | "ProcessPoolExecutor"
            | "ThreadPoolExecutor"
            | "concurrent.futures.ProcessPoolExecutor"
            | "concurrent.futures.ThreadPoolExecutor"
            | "multiprocessing.Process"
    ) || short_name == "run_in_executor"
        || matches!(
            short_name,
            "create_task" | "ProcessPoolExecutor" | "ThreadPoolExecutor"
        )
}

fn looks_like_lock_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("lock")
        || lower.contains("mutex")
        || lower.contains("sem")
        || lower.contains("semaphore")
}

fn is_bare_or_dotted_ident(src: &[u8], slice: &[Token]) -> bool {
    if slice.is_empty() || slice[0].kind != TokenKind::Ident {
        return false;
    }
    let mut expect_ident = false;
    for tok in &slice[1..] {
        if expect_ident {
            if tok.kind != TokenKind::Ident {
                return false;
            }
            expect_ident = false;
        } else if tok.slice(src) == b"." {
            expect_ident = true;
        } else {
            return false;
        }
    }
    !expect_ident
}

fn is_string_token(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::StringLit
            | TokenKind::RawStringLit
            | TokenKind::FormatStringLit
            | TokenKind::ByteStringLit
    )
}

fn emit_string_lit(src: &[u8], tok: &Token, file: &str, ops: &mut Vec<UirOp>) {
    let raw = tok.text_lossy(src);
    let (value, fmt_prefix, raw_prefix) = unquote_python_string(&raw);
    ops.push(UirOp::StringLit {
        value,
        is_format: tok.kind == TokenKind::FormatStringLit || fmt_prefix,
        is_raw: tok.kind == TokenKind::RawStringLit || raw_prefix,
        span: compute_span(file, src, tok),
    });
}

/// Splits a top-level conditional expression `body if cond else else_expr`.
fn split_ternary<'a>(
    src: &[u8],
    slice: &'a [Token],
) -> Option<(&'a [Token], &'a [Token], &'a [Token])> {
    let if_idx = find_top_level_pos(src, slice, |_t, r| r == b"if")?;
    if if_idx == 0 {
        return None;
    }
    let else_rel = find_top_level_pos(src, &slice[if_idx + 1..], |_t, r| r == b"else")?;
    let else_idx = if_idx + 1 + else_rel;
    if else_idx + 1 >= slice.len() {
        return None;
    }
    Some((
        &slice[..if_idx],
        &slice[if_idx + 1..else_idx],
        &slice[else_idx + 1..],
    ))
}

/// Finds the lowest-precedence rightmost comparison operator at bracket depth 0.
fn find_top_level_compare(src: &[u8], slice: &[Token]) -> Option<(usize, usize, String)> {
    let mut depth: Vec<u8> = Vec::new();
    let mut found: Option<(usize, usize, String)> = None;
    let mut i = 0usize;

    while i < slice.len() {
        let raw = slice[i].slice(src);
        match raw {
            b"(" | b"[" | b"{" => depth.push(raw[0]),
            b")" | b"]" | b"}" => {
                if let Some(expected) = matching_open(raw[0])
                    && depth.last().copied() == Some(expected)
                {
                    depth.pop();
                }
            }
            _ if depth.is_empty() => {
                if matches!(raw, b"==" | b"!=" | b"<" | b"<=" | b">" | b">=") {
                    let op = String::from_utf8_lossy(raw).into_owned();
                    found = Some((i, i + 1, op));
                } else if raw == b"is" {
                    if slice.get(i + 1).is_some_and(|t| t.slice(src) == b"not") {
                        found = Some((i, i + 2, "is not".to_string()));
                        i += 2;
                        continue;
                    }
                    found = Some((i, i + 1, "is".to_string()));
                } else if raw == b"not" && slice.get(i + 1).is_some_and(|t| t.slice(src) == b"in") {
                    found = Some((i, i + 2, "not in".to_string()));
                    i += 2;
                    continue;
                } else if raw == b"in" {
                    found = Some((i, i + 1, "in".to_string()));
                }
            }
            _ => {}
        }
        i += 1;
    }

    found
}

/// Finds the rightmost lowest-precedence arithmetic binary operator at bracket depth 0.
fn find_top_level_binop(src: &[u8], slice: &[Token]) -> Option<(usize, String)> {
    let mut depth: Vec<u8> = Vec::new();
    let mut add_sub: Option<(usize, String)> = None;
    let mut mul_div: Option<(usize, String)> = None;

    for (i, tok) in slice.iter().enumerate() {
        let raw = tok.slice(src);
        match raw {
            b"(" | b"[" | b"{" => depth.push(raw[0]),
            b")" | b"]" | b"}" => {
                if let Some(expected) = matching_open(raw[0])
                    && depth.last().copied() == Some(expected)
                {
                    depth.pop();
                }
            }
            _ if depth.is_empty() && i > 0 && i + 1 < slice.len() => {
                let prev = slice[i - 1].slice(src);
                // Ignore unary +/- after another operator or keyword.
                let prev_is_value_end =
                    matches!(
                        slice[i - 1].kind,
                        TokenKind::Ident
                            | TokenKind::IntLit
                            | TokenKind::FloatLit
                            | TokenKind::StringLit
                            | TokenKind::RawStringLit
                            | TokenKind::FormatStringLit
                            | TokenKind::ByteStringLit
                    ) || matches!(prev, b")" | b"]" | b"}" | b"True" | b"False" | b"None");

                if !prev_is_value_end {
                    continue;
                }
                if matches!(raw, b"+" | b"-") {
                    add_sub = Some((i, String::from_utf8_lossy(raw).into_owned()));
                } else if matches!(raw, b"*" | b"/" | b"//" | b"%") {
                    mul_div = Some((i, String::from_utf8_lossy(raw).into_owned()));
                }
            }
            _ => {}
        }
    }

    add_sub.or(mul_div)
}

/// Checks if `slice` ends with a postfix call `(<args>)` anchored to the whole expression.
fn match_outer_call<'a>(src: &[u8], slice: &'a [Token]) -> Option<(&'a [Token], usize, usize)> {
    if slice.len() < 3 || slice[slice.len() - 1].slice(src) != b")" {
        return None;
    }
    let close_idx = slice.len() - 1;
    let open_idx = find_matching_open_from_end(src, slice, close_idx)?;
    if open_idx == 0 {
        return None;
    }
    // Verify the callee prefix before `(` is a valid expression tail (ident, `)`, or `]`).
    let prev = &slice[open_idx - 1];
    if prev.kind != TokenKind::Ident && !matches!(prev.slice(src), b")" | b"]") {
        return None;
    }
    Some((&slice[..open_idx], open_idx, close_idx))
}

/// Checks if `slice` ends with a postfix index `[<expr>]` anchored to the whole expression.
fn match_outer_index<'a>(src: &[u8], slice: &'a [Token]) -> Option<(&'a [Token], usize, usize)> {
    if slice.len() < 4 || slice[slice.len() - 1].slice(src) != b"]" {
        return None;
    }
    let close_idx = slice.len() - 1;
    let open_idx = find_matching_open_from_end(src, slice, close_idx)?;
    if open_idx == 0 {
        return None;
    }
    let prev = &slice[open_idx - 1];
    if prev.kind != TokenKind::Ident && !matches!(prev.slice(src), b")" | b"]") {
        return None;
    }
    Some((&slice[..open_idx], open_idx, close_idx))
}

fn find_matching_open_from_end(src: &[u8], slice: &[Token], close_idx: usize) -> Option<usize> {
    let close_raw = slice.get(close_idx)?.slice(src);
    let close_byte = match close_raw {
        b")" | b"]" | b"}" => close_raw[0],
        _ => return None,
    };
    let mut stack: Vec<u8> = vec![close_byte];
    let mut i = close_idx;
    while i > 0 {
        i -= 1;
        let raw = slice[i].slice(src);
        match raw {
            b")" | b"]" | b"}" => stack.push(raw[0]),
            b"(" | b"[" | b"{" => {
                let top = stack.pop()?;
                if matching_open(top) != Some(raw[0]) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_callee_info(
    src: &[u8],
    callee_slice: &[Token],
) -> (Option<String>, String, String, bool) {
    let full = render_tokens(src, callee_slice);
    if let Some(dot_idx) = find_last_top_level_dot(src, callee_slice) {
        let receiver_slice = &callee_slice[..dot_idx];
        let name_slice = &callee_slice[dot_idx + 1..];
        let receiver = render_tokens(src, receiver_slice);
        let short = render_tokens(src, name_slice);
        (
            if receiver.is_empty() {
                None
            } else {
                Some(receiver)
            },
            full,
            short,
            true,
        )
    } else {
        (None, full.clone(), full, false)
    }
}

fn strip_trailing_attr_chain<'a>(src: &[u8], mut slice: &'a [Token]) -> Option<&'a [Token]> {
    if slice
        .last()
        .is_some_and(|t| matches!(t.slice(src), b")" | b"]"))
    {
        return Some(slice);
    }
    while let Some(dot_idx) = find_last_top_level_dot(src, slice) {
        slice = &slice[..dot_idx];
        if slice
            .last()
            .is_some_and(|t| matches!(t.slice(src), b")" | b"]"))
        {
            return Some(slice);
        }
    }
    None
}

fn find_last_top_level_dot(src: &[u8], slice: &[Token]) -> Option<usize> {
    let mut depth: Vec<u8> = Vec::new();
    let mut last_dot: Option<usize> = None;
    for (i, tok) in slice.iter().enumerate() {
        let raw = tok.slice(src);
        match raw {
            b"(" | b"[" | b"{" => depth.push(raw[0]),
            b")" | b"]" | b"}" => {
                if let Some(expected) = matching_open(raw[0])
                    && depth.last().copied() == Some(expected)
                {
                    depth.pop();
                }
            }
            b"." if depth.is_empty() => last_dot = Some(i),
            _ => {}
        }
    }
    last_dot
}
