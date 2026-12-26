//! Strictly iterative Rust statement and expression lowering into flat [`UirOp`]s.
//!
//! Uses an explicit heap worklist (`Vec<WorkItem>`) and a precomputed O(N)
//! delimiter map so deeply nested parentheses, blocks, calls, or closures
//! never overflow the call stack and avoid quadratic string copying.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::{ScopeKind, Span, UirOp};
use ur_lexer::{Token, TokenKind};

use crate::types_and_imports::split_top_level_commas;
use crate::util::{
    MAX_EXPR_TEXT, build_bracket_map, find_matching_delim, format_tokens, is_ident, is_ident_like,
    is_kw, is_non_var_keyword, is_punct, span_between, tok_bytes, tok_text,
};

/// Mutable analysis context shared across iterative statement/expression lowering.
pub(crate) struct ExprCtx<'a> {
    pub(crate) file: &'a str,
    pub(crate) src: &'a [u8],
    pub(crate) ops: &'a mut Vec<UirOp>,
    pub(crate) resource_vars: &'a mut BTreeMap<String, usize>,
    pub(crate) in_test_fn: bool,
    pub(crate) scope_depth: &'a mut u32,
    pub(crate) max_nesting: &'a mut u32,
    pub(crate) unsafe_depth: &'a mut u32,
    pub(crate) cognitive: &'a mut u32,
    pub(crate) cyclomatic: &'a mut u32,
    pub(crate) control_nesting: &'a mut u32,
}

enum WorkItem {
    Block {
        start: usize,
        end: usize,
        is_match_body: bool,
    },
    Stmt {
        start: usize,
        end: usize,
        is_match_arm: bool,
    },
    Expr {
        start: usize,
        end: usize,
        result_var: Option<String>,
        in_format: bool,
    },
    ExitScope {
        kind: ScopeKind,
        span: Span,
        exits_unsafe: bool,
        exits_control: bool,
    },
}

/// Lowers a single statement token slice into flat [`UirOp`]s iteratively.
pub(crate) fn analyze_statement(ctx: &mut ExprCtx<'_>, tokens: &[Token]) {
    if tokens.is_empty() {
        return;
    }
    let bmap = build_bracket_map(tokens, ctx.src);
    let mut stack = vec![WorkItem::Stmt {
        start: 0,
        end: tokens.len(),
        is_match_arm: false,
    }];
    drain_worklist(ctx, tokens, &bmap, &mut stack);
}

/// Lowers a standalone expression token slice (e.g., a branch condition or `for` iterator).
pub(crate) fn analyze_expression(
    ctx: &mut ExprCtx<'_>,
    tokens: &[Token],
    result_var: Option<String>,
) {
    if tokens.is_empty() {
        return;
    }
    let bmap = build_bracket_map(tokens, ctx.src);
    let mut stack = vec![WorkItem::Expr {
        start: 0,
        end: tokens.len(),
        result_var,
        in_format: false,
    }];
    drain_worklist(ctx, tokens, &bmap, &mut stack);
}

/// Returns `true` when an `if`/`while` condition or body represents a defensive guard clause.
pub(crate) fn detect_branch_guard(
    cond_tokens: &[Token],
    body_tokens: Option<&[Token]>,
    src: &[u8],
) -> bool {
    if let Some(body) = body_tokens {
        if let Some(first) = body.first() {
            if is_kw(first, src, b"return")
                || is_kw(first, src, b"break")
                || is_kw(first, src, b"continue")
            {
                return true;
            }
        }
    }

    let cond = format_tokens(cond_tokens, src, MAX_EXPR_TEXT);
    cond.contains("!= 0")
        || cond.contains("> 0")
        || cond.contains(">= 1")
        || cond.contains(".is_some()")
        || cond.contains(".is_ok()")
        || cond.contains(".is_none()")
        || cond.contains(".is_err()")
        || cond.starts_with("let Some(")
        || cond.starts_with("let Ok(")
}

/// Extracts deduplicated variable identifiers read in `tokens` while preserving order.
pub(crate) fn extract_source_vars(tokens: &[Token], src: &[u8]) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut vars = Vec::new();

    for (i, tok) in tokens.iter().enumerate() {
        let bytes = tok_bytes(tok, src);
        let is_candidate =
            (tok.kind == TokenKind::Ident) || (tok.kind == TokenKind::Keyword && bytes == b"self");
        if !is_candidate || is_non_var_keyword(bytes) {
            continue;
        }
        // Skip field/method names immediately after `.`.
        if i > 0 && is_punct(&tokens[i.saturating_sub(1)], src, b".") {
            continue;
        }
        // Skip module/type path prefixes (`sqlx::query`) and direct free-call/macro names.
        if let Some(next) = tokens.get(i.saturating_add(1)) {
            if is_punct(next, src, b"::") || is_punct(next, src, b"!") || is_punct(next, src, b"(")
            {
                continue;
            }
        }
        let name = tok_text(tok, src);
        if seen.insert(name.clone()) {
            vars.push(name);
        }
    }

    vars
}

fn drain_worklist(
    ctx: &mut ExprCtx<'_>,
    tokens: &[Token],
    bmap: &[Option<usize>],
    stack: &mut Vec<WorkItem>,
) {
    while let Some(item) = stack.pop() {
        match item {
            WorkItem::ExitScope {
                kind,
                span,
                exits_unsafe,
                exits_control,
            } => {
                *ctx.scope_depth = ctx.scope_depth.saturating_sub(1);
                if exits_unsafe {
                    *ctx.unsafe_depth = ctx.unsafe_depth.saturating_sub(1);
                }
                if exits_control {
                    *ctx.control_nesting = ctx.control_nesting.saturating_sub(1);
                }
                ctx.ops.push(UirOp::ScopeExit {
                    kind,
                    depth: *ctx.scope_depth,
                    span,
                });
            }
            WorkItem::Block {
                start,
                end,
                is_match_body,
            } => {
                let stmts =
                    split_block_statements(tokens, bmap, ctx.src, start, end, is_match_body);
                for (s, e) in stmts.into_iter().rev() {
                    if s < e {
                        stack.push(WorkItem::Stmt {
                            start: s,
                            end: e,
                            is_match_arm: is_match_body,
                        });
                    }
                }
            }
            WorkItem::Stmt {
                start,
                end,
                is_match_arm,
            } => {
                process_stmt(ctx, tokens, bmap, stack, start, end, is_match_arm);
            }
            WorkItem::Expr {
                start,
                end,
                result_var,
                in_format,
            } => {
                process_expr(ctx, tokens, bmap, stack, start, end, result_var, in_format);
            }
        }
    }
}

fn split_block_statements(
    tokens: &[Token],
    bmap: &[Option<usize>],
    src: &[u8],
    start: usize,
    end: usize,
    is_match_body: bool,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut cur = start;
    let mut i = start;

    while i < end {
        let tok = &tokens[i];
        if tok.kind == TokenKind::Punct {
            let b = tok.slice(src);
            if matches!(b, b"(" | b"[" | b"{") {
                if let Some(close) = bmap.get(i).copied().flatten() {
                    // For block-ending constructs like `if c { ... }` without trailing `;`,
                    // split right after `}` when not followed by `else` or `,` / `;`.
                    if b == b"{" && close < end && !is_match_body {
                        let next_idx = close.saturating_add(1);
                        let continues = tokens.get(next_idx).is_some_and(|nt| {
                            is_kw(nt, src, b"else")
                                || is_punct(nt, src, b";")
                                || is_punct(nt, src, b",")
                                || is_punct(nt, src, b".")
                                || is_punct(nt, src, b"?")
                        });
                        if !continues && starts_with_block_expr(&tokens[cur..i], src) {
                            out.push((cur, next_idx));
                            cur = next_idx;
                            i = next_idx;
                            continue;
                        }
                    }
                    i = close.saturating_add(1).min(end);
                    continue;
                }
            }
            if b == b";" || (is_match_body && b == b",") {
                if cur < i {
                    out.push((cur, i));
                }
                i = i.saturating_add(1);
                cur = i;
                continue;
            }
        }
        i = i.saturating_add(1);
    }

    if cur < end {
        out.push((cur, end));
    }
    out
}

fn starts_with_block_expr(prefix: &[Token], src: &[u8]) -> bool {
    matches!(
        prefix.first().map(|t| tok_bytes(t, src)),
        Some(b"if" | b"while" | b"for" | b"loop" | b"match" | b"unsafe")
    )
}

fn trim_outer_semis(
    tokens: &[Token],
    src: &[u8],
    mut start: usize,
    mut end: usize,
) -> (usize, usize) {
    while start < end && is_punct(&tokens[start], src, b";") {
        start = start.saturating_add(1);
    }
    while end > start && is_punct(&tokens[end.saturating_sub(1)], src, b";") {
        end = end.saturating_sub(1);
    }
    (start, end)
}

fn process_stmt(
    ctx: &mut ExprCtx<'_>,
    tokens: &[Token],
    bmap: &[Option<usize>],
    stack: &mut Vec<WorkItem>,
    raw_start: usize,
    raw_end: usize,
    is_match_arm: bool,
) {
    let (mut start, end) = trim_outer_semis(tokens, ctx.src, raw_start, raw_end);
    if start >= end {
        return;
    }

    // Match arm: `pattern [if guard] => body`.
    if is_match_arm {
        if let Some(arrow) = find_top_level_punct(tokens, bmap, ctx.src, start, end, b"=>") {
            if let Some(if_pos) = find_top_level_kw(tokens, bmap, ctx.src, start, arrow, b"if") {
                let g_start = if_pos.saturating_add(1);
                if g_start < arrow {
                    let g_slice = &tokens[g_start..arrow];
                    let span = span_between(
                        ctx.file,
                        ctx.src,
                        &tokens[if_pos],
                        &tokens[arrow.saturating_sub(1)],
                    );
                    ctx.ops.push(UirOp::BranchCond {
                        kind: "match_guard".to_string(),
                        cond: format_tokens(g_slice, ctx.src, MAX_EXPR_TEXT),
                        is_guard: false,
                        span,
                    });
                    stack.push(WorkItem::Expr {
                        start: g_start,
                        end: arrow,
                        result_var: None,
                        in_format: false,
                    });
                }
            }
            let body_start = arrow.saturating_add(1);
            if body_start < end {
                stack.push(WorkItem::Stmt {
                    start: body_start,
                    end,
                    is_match_arm: false,
                });
            }
            return;
        }
    }

    // Skip leading statement-level attributes `#[...]` or `pub`.
    while start < end && is_punct(&tokens[start], ctx.src, b"#") {
        if tokens
            .get(start.saturating_add(1))
            .is_some_and(|t| is_punct(t, ctx.src, b"["))
        {
            if let Some(close) = bmap.get(start.saturating_add(1)).copied().flatten() {
                start = close.saturating_add(1);
                continue;
            }
        }
        break;
    }
    if start >= end {
        return;
    }

    let first = &tokens[start];

    // `static mut NAME: Ty = expr;`
    if is_kw(first, ctx.src, b"static") {
        let mut idx = start.saturating_add(1);
        if idx < end && is_kw(&tokens[idx], ctx.src, b"mut") {
            idx = idx.saturating_add(1);
            if let Some(name_tok) = tokens.get(idx) {
                if is_ident(name_tok) {
                    let span =
                        span_between(ctx.file, ctx.src, first, &tokens[end.saturating_sub(1)]);
                    ctx.ops.push(UirOp::GlobalMut {
                        target: tok_text(name_tok, ctx.src),
                        kind: "static_mut".to_string(),
                        span,
                    });
                }
            }
        }
        if let Some(eq_pos) = find_top_level_assign(tokens, bmap, ctx.src, start, end) {
            stack.push(WorkItem::Expr {
                start: eq_pos.0.saturating_add(1),
                end,
                result_var: None,
                in_format: false,
            });
        }
        return;
    }

    // `let [mut] pat [: Ty] = expr [else { ... }];`
    if is_kw(first, ctx.src, b"let") {
        process_let_stmt(ctx, tokens, bmap, stack, start, end);
        return;
    }

    // `return [expr];`
    if is_kw(first, ctx.src, b"return") {
        let expr_start = start.saturating_add(1);
        let span = span_between(ctx.file, ctx.src, first, &tokens[end.saturating_sub(1)]);
        let expr_text = if expr_start < end {
            Some(format_tokens(
                &tokens[expr_start..end],
                ctx.src,
                MAX_EXPR_TEXT,
            ))
        } else {
            None
        };
        ctx.ops.push(UirOp::Return {
            expr: expr_text,
            span,
        });
        if expr_start < end {
            stack.push(WorkItem::Expr {
                start: expr_start,
                end,
                result_var: None,
                in_format: false,
            });
        }
        return;
    }

    // Assignment or compound assignment (`x = expr`, `x += expr`, `a /= b`, etc.).
    if let Some((assign_pos, assign_op)) = find_top_level_assign(tokens, bmap, ctx.src, start, end)
    {
        let lhs_slice = &tokens[start..assign_pos];
        let rhs_start = assign_pos.saturating_add(1);
        let rhs_slice = &tokens[rhs_start..end];
        let target = format_tokens(lhs_slice, ctx.src, MAX_EXPR_TEXT);
        let value_expr = format_tokens(rhs_slice, ctx.src, MAX_EXPR_TEXT);
        let source_vars = extract_source_vars(rhs_slice, ctx.src);
        let span = span_between(ctx.file, ctx.src, first, &tokens[end.saturating_sub(1)]);
        let simple_target = if lhs_slice.len() == 1 && is_ident(&lhs_slice[0]) {
            Some(target.clone())
        } else {
            None
        };

        ctx.ops.push(UirOp::Assign {
            target: target.clone(),
            value_expr: value_expr.clone(),
            source_vars,
            is_decl: false,
            is_mut: false,
            span: span.clone(),
        });

        // Emit BinOp for compound arithmetic assignments like `a /= b` or `x %= y`.
        if let Some(bin_op) = compound_to_bin_op(assign_op) {
            ctx.ops.push(UirOp::BinOp {
                op: bin_op.to_string(),
                lhs: target.clone(),
                rhs: value_expr,
                result_var: simple_target.clone(),
                span,
            });
        }

        if rhs_start < end {
            stack.push(WorkItem::Expr {
                start: rhs_start,
                end,
                result_var: simple_target,
                in_format: false,
            });
        }
        // Also analyze LHS for indexing or dereference (`arr[i] = val` or `*p = val`).
        if assign_pos > start.saturating_add(1) || is_punct(&tokens[start], ctx.src, b"*") {
            stack.push(WorkItem::Expr {
                start,
                end: assign_pos,
                result_var: None,
                in_format: false,
            });
        }
        return;
    }

    // Fallback: expression statement (may itself contain `if`, `unsafe`, closures, calls, etc.).
    stack.push(WorkItem::Expr {
        start,
        end,
        result_var: None,
        in_format: false,
    });
}

fn process_let_stmt(
    ctx: &mut ExprCtx<'_>,
    tokens: &[Token],
    bmap: &[Option<usize>],
    stack: &mut Vec<WorkItem>,
    start: usize,
    end: usize,
) {
    let mut i = start.saturating_add(1);
    let mut is_mut = false;
    if i < end && is_kw(&tokens[i], ctx.src, b"mut") {
        is_mut = true;
        i = i.saturating_add(1);
    }

    // Locate top-level `=` (if initialized).
    let eq_pos = find_top_level_assign(tokens, bmap, ctx.src, i, end).map(|(p, _)| p);
    let pat_end = eq_pos.unwrap_or(end);
    // Strip optional `: Type` annotation from the binding pattern.
    let name_end =
        find_top_level_colon_in_range(tokens, bmap, ctx.src, i, pat_end).unwrap_or(pat_end);
    let pat_slice = tokens.get(i..name_end).unwrap_or(&[]);
    let target = extract_let_target(pat_slice, ctx.src);
    let result_var = if target.is_empty() || target == "_" {
        None
    } else {
        Some(target.clone())
    };

    if let Some(eq) = eq_pos {
        let rhs_start = eq.saturating_add(1);
        let rhs_slice = tokens.get(rhs_start..end).unwrap_or(&[]);
        let value_expr = format_tokens(rhs_slice, ctx.src, MAX_EXPR_TEXT);
        let source_vars = extract_source_vars(rhs_slice, ctx.src);
        let span = span_between(
            ctx.file,
            ctx.src,
            &tokens[start],
            &tokens[end.saturating_sub(1)],
        );

        ctx.ops.push(UirOp::Assign {
            target,
            value_expr,
            source_vars,
            is_decl: true,
            is_mut,
            span,
        });

        // Push RHS expression (splitting off optional `let ... else { ... }` fallback).
        if rhs_start < end {
            if let Some(else_pos) =
                find_top_level_kw(tokens, bmap, ctx.src, rhs_start, end, b"else")
            {
                if else_pos > rhs_start {
                    stack.push(WorkItem::Expr {
                        start: else_pos.saturating_add(1),
                        end,
                        result_var: None,
                        in_format: false,
                    });
                    stack.push(WorkItem::Expr {
                        start: rhs_start,
                        end: else_pos,
                        result_var,
                        in_format: false,
                    });
                } else {
                    stack.push(WorkItem::Expr {
                        start: rhs_start,
                        end,
                        result_var,
                        in_format: false,
                    });
                }
            } else {
                stack.push(WorkItem::Expr {
                    start: rhs_start,
                    end,
                    result_var,
                    in_format: false,
                });
            }
        }
    } else {
        let span = span_between(
            ctx.file,
            ctx.src,
            &tokens[start],
            &tokens[end.saturating_sub(1)],
        );
        ctx.ops.push(UirOp::Assign {
            target,
            value_expr: String::new(),
            source_vars: Vec::new(),
            is_decl: true,
            is_mut,
            span,
        });
    }
}

fn extract_let_target(pat: &[Token], src: &[u8]) -> String {
    if pat.is_empty() {
        return String::new();
    }
    let mut i: usize = 0;
    while i < pat.len() && (is_kw(&pat[i], src, b"mut") || is_kw(&pat[i], src, b"ref")) {
        i = i.saturating_add(1);
    }
    let rest = pat.get(i..).unwrap_or(&[]);
    if rest.len() == 1 && is_ident_like(&rest[0]) {
        tok_text(&rest[0], src)
    } else {
        format_tokens(rest, src, MAX_EXPR_TEXT)
    }
}

#[allow(clippy::too_many_arguments)]
fn process_expr(
    ctx: &mut ExprCtx<'_>,
    tokens: &[Token],
    bmap: &[Option<usize>],
    stack: &mut Vec<WorkItem>,
    mut start: usize,
    mut end: usize,
    result_var: Option<String>,
    in_format: bool,
) {
    // Peel outer balanced parentheses in O(1) per layer (handles 10,000-deep parens).
    while end > start.saturating_add(1)
        && is_punct(&tokens[start], ctx.src, b"(")
        && bmap.get(start).copied().flatten() == Some(end.saturating_sub(1))
    {
        start = start.saturating_add(1);
        end = end.saturating_sub(1);
    }

    if start >= end {
        return;
    }

    // Single-token leaf: emit string literal if applicable.
    if start.saturating_add(1) == end {
        let tok = &tokens[start];
        if matches!(
            tok.kind,
            TokenKind::StringLit | TokenKind::RawStringLit | TokenKind::ByteStringLit
        ) {
            let raw = tok_text(tok, ctx.src);
            let is_raw = tok.kind == TokenKind::RawStringLit
                || raw.starts_with("br\"")
                || raw.starts_with("br#");
            let value = unquote_rust_string(&raw);
            let span = span_between(ctx.file, ctx.src, tok, tok);
            ctx.ops.push(UirOp::StringLit {
                value,
                is_format: in_format,
                is_raw,
                span,
            });
        }
        return;
    }

    let first = &tokens[start];

    // Embedded `unsafe { ... }` block.
    if is_kw(first, ctx.src, b"unsafe")
        && tokens
            .get(start.saturating_add(1))
            .is_some_and(|t| is_punct(t, ctx.src, b"{"))
    {
        let open = start.saturating_add(1);
        if let Some(close) = bmap.get(open).copied().flatten() {
            if close < end {
                let span = span_between(ctx.file, ctx.src, first, &tokens[close]);
                ctx.ops.push(UirOp::UnsafeOp {
                    kind: "unsafe_block".to_string(),
                    detail: String::new(),
                    span: span.clone(),
                });
                push_embedded_scope(
                    ctx,
                    stack,
                    ScopeKind::Unsafe,
                    span,
                    true,
                    false,
                    open,
                    close,
                    false,
                );
                if close.saturating_add(1) < end {
                    // Handle trailing `.method()` or `;` after `unsafe { ... }`.
                    stack.push(WorkItem::Expr {
                        start: close.saturating_add(1),
                        end,
                        result_var: None,
                        in_format: false,
                    });
                }
                return;
            }
        }
    }

    // Embedded `async [move] { ... }` block.
    if is_kw(first, ctx.src, b"async") {
        let mut idx = start.saturating_add(1);
        if idx < end && is_kw(&tokens[idx], ctx.src, b"move") {
            idx = idx.saturating_add(1);
        }
        if idx < end && is_punct(&tokens[idx], ctx.src, b"{") {
            if let Some(close) = bmap.get(idx).copied().flatten() {
                if close < end {
                    let span = span_between(ctx.file, ctx.src, first, &tokens[close]);
                    push_embedded_scope(
                        ctx,
                        stack,
                        ScopeKind::Block,
                        span,
                        false,
                        false,
                        idx,
                        close,
                        false,
                    );
                    return;
                }
            }
        }
    }

    // Embedded closure `[async] [move] |params| [-> Ret] { body }` or `|| expr`.
    if let Some((body_start, body_end, is_block)) =
        try_parse_closure(tokens, bmap, ctx.src, start, end)
    {
        let span = span_between(ctx.file, ctx.src, first, &tokens[end.saturating_sub(1)]);
        if is_block {
            push_embedded_scope(
                ctx,
                stack,
                ScopeKind::Closure,
                span,
                false,
                true,
                body_start,
                body_end,
                false,
            );
        } else {
            let depth = *ctx.scope_depth;
            *ctx.scope_depth = ctx.scope_depth.saturating_add(1);
            *ctx.max_nesting = (*ctx.max_nesting).max(*ctx.scope_depth);
            *ctx.control_nesting = ctx.control_nesting.saturating_add(1);
            ctx.ops.push(UirOp::ScopeEnter {
                kind: ScopeKind::Closure,
                depth,
                label: None,
                span: span.clone(),
            });
            stack.push(WorkItem::ExitScope {
                kind: ScopeKind::Closure,
                span,
                exits_unsafe: false,
                exits_control: true,
            });
            stack.push(WorkItem::Expr {
                start: body_start,
                end: body_end,
                result_var: None,
                in_format: false,
            });
        }
        return;
    }

    // Embedded control-flow expressions (`if`, `while`, `for`, `loop`, `match`).
    if try_process_control_expr(ctx, tokens, bmap, stack, start, end) {
        return;
    }

    // Bare block expression `{ stmt1; stmt2; ... }`.
    if is_punct(first, ctx.src, b"{")
        && bmap.get(start).copied().flatten() == Some(end.saturating_sub(1))
    {
        let span = span_between(ctx.file, ctx.src, first, &tokens[end.saturating_sub(1)]);
        push_embedded_scope(
            ctx,
            stack,
            ScopeKind::Block,
            span,
            false,
            false,
            start,
            end.saturating_sub(1),
            false,
        );
        return;
    }

    // Binary logical (`||`, `&&`), comparison (`==`, `!=`, `<`, `<=`, `>`, `>=`),
    // additive (`+`, `-`), and multiplicative (`*`, `/`, `%`) operators at top level.
    if let Some((op_pos, op_str, is_cmp, is_logic)) =
        find_lowest_precedence_binop(tokens, bmap, ctx.src, start, end)
    {
        let lhs_slice = &tokens[start..op_pos];
        let rhs_start = op_pos.saturating_add(1);
        let rhs_slice = &tokens[rhs_start..end];
        let lhs_text = format_tokens(lhs_slice, ctx.src, MAX_EXPR_TEXT);
        let rhs_text = format_tokens(rhs_slice, ctx.src, MAX_EXPR_TEXT);
        let span = span_between(
            ctx.file,
            ctx.src,
            &tokens[start],
            &tokens[end.saturating_sub(1)],
        );

        if is_cmp {
            ctx.ops.push(UirOp::Compare {
                op: op_str.to_string(),
                lhs: lhs_text,
                rhs: rhs_text,
                span,
            });
        } else if is_logic {
            *ctx.cyclomatic = ctx.cyclomatic.saturating_add(1);
            *ctx.cognitive = ctx.cognitive.saturating_add(1);
        } else {
            ctx.ops.push(UirOp::BinOp {
                op: op_str.to_string(),
                lhs: lhs_text,
                rhs: rhs_text,
                result_var,
                span,
            });
        }

        // Push RHS first so LHS pops first (left-to-right emission order).
        stack.push(WorkItem::Expr {
            start: rhs_start,
            end,
            result_var: None,
            in_format: false,
        });
        stack.push(WorkItem::Expr {
            start,
            end: op_pos,
            result_var: None,
            in_format: false,
        });
        return;
    }

    // Unary prefix operators (`*`, `&`, `&mut`, `!`, `-`).
    if is_punct(first, ctx.src, b"*") {
        if *ctx.unsafe_depth > 0 {
            let target = format_tokens(
                &tokens[start.saturating_add(1)..end],
                ctx.src,
                MAX_EXPR_TEXT,
            );
            let span = span_between(ctx.file, ctx.src, first, &tokens[end.saturating_sub(1)]);
            ctx.ops.push(UirOp::UnsafeOp {
                kind: "raw_deref".to_string(),
                detail: target,
                span,
            });
        }
        stack.push(WorkItem::Expr {
            start: start.saturating_add(1),
            end,
            result_var,
            in_format: false,
        });
        return;
    }
    if is_punct(first, ctx.src, b"&") {
        let mut next = start.saturating_add(1);
        if next < end && is_kw(&tokens[next], ctx.src, b"mut") {
            next = next.saturating_add(1);
        }
        stack.push(WorkItem::Expr {
            start: next,
            end,
            result_var,
            in_format: false,
        });
        return;
    }
    if is_punct(first, ctx.src, b"!") || is_punct(first, ctx.src, b"-") {
        stack.push(WorkItem::Expr {
            start: start.saturating_add(1),
            end,
            result_var: None,
            in_format: false,
        });
        return;
    }

    // Trailing try operator `?`.
    if is_punct(&tokens[end.saturating_sub(1)], ctx.src, b"?") {
        stack.push(WorkItem::Expr {
            start,
            end: end.saturating_sub(1),
            result_var,
            in_format: false,
        });
        return;
    }

    // Macro invocation spanning `[start, end)`: `name!(...)`, `path::mac![...]`, `mac!{...}`.
    if let Some(mac) = match_macro_call(tokens, bmap, ctx.src, start, end) {
        emit_macro_call(ctx, tokens, stack, &mac, start, result_var);
        return;
    }

    // Trailing `.await`.
    if end >= start.saturating_add(2)
        && is_punct(&tokens[end.saturating_sub(2)], ctx.src, b".")
        && is_kw(&tokens[end.saturating_sub(1)], ctx.src, b"await")
    {
        let recv_end = end.saturating_sub(2);
        let expr_text = format_tokens(&tokens[start..recv_end], ctx.src, MAX_EXPR_TEXT);
        let span = span_between(
            ctx.file,
            ctx.src,
            &tokens[start],
            &tokens[end.saturating_sub(1)],
        );
        ctx.ops.push(UirOp::Await {
            expr: expr_text,
            result_var: result_var.clone(),
            span,
        });
        stack.push(WorkItem::Expr {
            start,
            end: recv_end,
            result_var,
            in_format: false,
        });
        return;
    }

    // Trailing call `callee(args)` / `recv.method(args)` / `recv.method::<T>(args)`.
    if is_punct(&tokens[end.saturating_sub(1)], ctx.src, b")") {
        if let Some(open_paren) = bmap.get(end.saturating_sub(1)).copied().flatten() {
            if open_paren > start {
                emit_call_expr(
                    ctx,
                    tokens,
                    bmap,
                    stack,
                    start,
                    open_paren,
                    end.saturating_sub(1),
                    result_var,
                );
                return;
            }
        }
    }

    // Trailing index expression `arr[idx]`.
    if is_punct(&tokens[end.saturating_sub(1)], ctx.src, b"]") {
        if let Some(open_bracket) = bmap.get(end.saturating_sub(1)).copied().flatten() {
            if open_bracket > start {
                let target = format_tokens(&tokens[start..open_bracket], ctx.src, MAX_EXPR_TEXT);
                let idx_start = open_bracket.saturating_add(1);
                let idx_end = end.saturating_sub(1);
                let index = format_tokens(&tokens[idx_start..idx_end], ctx.src, MAX_EXPR_TEXT);
                let span = span_between(
                    ctx.file,
                    ctx.src,
                    &tokens[start],
                    &tokens[end.saturating_sub(1)],
                );
                ctx.ops.push(UirOp::Index {
                    target,
                    index,
                    result_var,
                    span,
                });
                stack.push(WorkItem::Expr {
                    start: idx_start,
                    end: idx_end,
                    result_var: None,
                    in_format: false,
                });
                stack.push(WorkItem::Expr {
                    start,
                    end: open_bracket,
                    result_var: None,
                    in_format: false,
                });
                return;
            }
        }
    }

    // Array / tuple / struct literal or residual compound expression: scan nested
    // delimiter groups and string literals iteratively.
    let mut i = start;
    while i < end {
        let tok = &tokens[i];
        if matches!(
            tok.kind,
            TokenKind::StringLit | TokenKind::RawStringLit | TokenKind::ByteStringLit
        ) {
            let raw = tok_text(tok, ctx.src);
            let is_raw = tok.kind == TokenKind::RawStringLit
                || raw.starts_with("br\"")
                || raw.starts_with("br#");
            let span = span_between(ctx.file, ctx.src, tok, tok);
            ctx.ops.push(UirOp::StringLit {
                value: unquote_rust_string(&raw),
                is_format: in_format,
                is_raw,
                span,
            });
        } else if is_punct(tok, ctx.src, b"(") || is_punct(tok, ctx.src, b"[") {
            if let Some(close) = bmap.get(i).copied().flatten() {
                if close < end {
                    let parts = split_top_level_commas(tokens, ctx.src, i.saturating_add(1), close);
                    for (ps, pe) in parts.into_iter().rev() {
                        if ps < pe {
                            stack.push(WorkItem::Expr {
                                start: ps,
                                end: pe,
                                result_var: None,
                                in_format: false,
                            });
                        }
                    }
                    i = close.saturating_add(1);
                    continue;
                }
            }
        } else if is_punct(tok, ctx.src, b"{") {
            if let Some(close) = bmap.get(i).copied().flatten() {
                if close < end {
                    stack.push(WorkItem::Block {
                        start: i.saturating_add(1),
                        end: close,
                        is_match_body: false,
                    });
                    i = close.saturating_add(1);
                    continue;
                }
            }
        }
        i = i.saturating_add(1);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_embedded_scope(
    ctx: &mut ExprCtx<'_>,
    stack: &mut Vec<WorkItem>,
    kind: ScopeKind,
    span: Span,
    enters_unsafe: bool,
    enters_control: bool,
    open_brace: usize,
    close_brace: usize,
    is_match_body: bool,
) {
    let depth = *ctx.scope_depth;
    *ctx.scope_depth = ctx.scope_depth.saturating_add(1);
    *ctx.max_nesting = (*ctx.max_nesting).max(*ctx.scope_depth);
    if enters_unsafe {
        *ctx.unsafe_depth = ctx.unsafe_depth.saturating_add(1);
    }
    if enters_control {
        *ctx.control_nesting = ctx.control_nesting.saturating_add(1);
    }
    ctx.ops.push(UirOp::ScopeEnter {
        kind,
        depth,
        label: None,
        span: span.clone(),
    });
    stack.push(WorkItem::ExitScope {
        kind,
        span,
        exits_unsafe: enters_unsafe,
        exits_control: enters_control,
    });
    stack.push(WorkItem::Block {
        start: open_brace.saturating_add(1),
        end: close_brace,
        is_match_body,
    });
}

fn try_parse_closure(
    tokens: &[Token],
    bmap: &[Option<usize>],
    src: &[u8],
    start: usize,
    end: usize,
) -> Option<(usize, usize, bool)> {
    let mut i = start;
    if i < end && is_kw(&tokens[i], src, b"async") {
        i = i.saturating_add(1);
    }
    if i < end && is_kw(&tokens[i], src, b"move") {
        i = i.saturating_add(1);
    }
    if i >= end {
        return None;
    }

    // Either `||` (zero-param closure) or `| ... |`.
    let after_params = if is_punct(&tokens[i], src, b"||") {
        i.saturating_add(1)
    } else if is_punct(&tokens[i], src, b"|") {
        let mut j = i.saturating_add(1);
        let mut found = None;
        while j < end {
            if is_punct(&tokens[j], src, b"|") {
                found = Some(j.saturating_add(1));
                break;
            }
            if is_punct(&tokens[j], src, b"(")
                || is_punct(&tokens[j], src, b"[")
                || is_punct(&tokens[j], src, b"{")
            {
                if let Some(close) = bmap.get(j).copied().flatten() {
                    j = close.saturating_add(1);
                    continue;
                }
            }
            j = j.saturating_add(1);
        }
        found?
    } else {
        return None;
    };

    let mut body_start = after_params;
    // Skip optional `-> RetType` before `{`.
    if body_start < end && is_punct(&tokens[body_start], src, b"->") {
        body_start = body_start.saturating_add(1);
        while body_start < end && !is_punct(&tokens[body_start], src, b"{") {
            if is_punct(&tokens[body_start], src, b"(") || is_punct(&tokens[body_start], src, b"[")
            {
                if let Some(close) = bmap.get(body_start).copied().flatten() {
                    body_start = close.saturating_add(1);
                    continue;
                }
            }
            body_start = body_start.saturating_add(1);
        }
    }

    if body_start >= end {
        return None;
    }

    if is_punct(&tokens[body_start], src, b"{") {
        let close = bmap.get(body_start).copied().flatten()?;
        if close < end {
            return Some((body_start, close, true));
        }
    }
    Some((body_start, end, false))
}

fn try_process_control_expr(
    ctx: &mut ExprCtx<'_>,
    tokens: &[Token],
    bmap: &[Option<usize>],
    stack: &mut Vec<WorkItem>,
    start: usize,
    end: usize,
) -> bool {
    let first = &tokens[start];
    let kw = tok_bytes(first, ctx.src);
    if !matches!(kw, b"if" | b"while" | b"for" | b"loop" | b"match") {
        return false;
    }

    if kw == b"loop" {
        if let Some(open) = tokens
            .get(start.saturating_add(1))
            .filter(|t| is_punct(t, ctx.src, b"{"))
        {
            let _ = open;
            let open_idx = start.saturating_add(1);
            if let Some(close) = bmap.get(open_idx).copied().flatten() {
                if close < end {
                    let span = span_between(ctx.file, ctx.src, first, &tokens[close]);
                    *ctx.cognitive = ctx.cognitive.saturating_add(1 + *ctx.control_nesting);
                    push_embedded_scope(
                        ctx,
                        stack,
                        ScopeKind::Loop,
                        span,
                        false,
                        true,
                        open_idx,
                        close,
                        false,
                    );
                    return true;
                }
            }
        }
        return false;
    }

    let is_let = matches!(kw, b"if" | b"while")
        && tokens
            .get(start.saturating_add(1))
            .is_some_and(|t| is_kw(t, ctx.src, b"let"));
    let body_open =
        find_control_body_brace(tokens, bmap, ctx.src, start.saturating_add(1), end, is_let);
    let Some(open_idx) = body_open else {
        return false;
    };
    let Some(close_idx) = bmap.get(open_idx).copied().flatten() else {
        return false;
    };
    if close_idx >= end {
        return false;
    }

    let cond_start = start.saturating_add(1);
    let cond_slice = tokens.get(cond_start..open_idx).unwrap_or(&[]);
    let body_slice = tokens
        .get(open_idx.saturating_add(1)..close_idx)
        .unwrap_or(&[]);
    let cond_span = span_between(
        ctx.file,
        ctx.src,
        first,
        &tokens[open_idx.saturating_sub(1).max(start)],
    );
    let scope_span = span_between(ctx.file, ctx.src, first, &tokens[close_idx]);

    let (kind_str, scope_kind, is_match_body) = match (kw, is_let) {
        (b"if", true) => ("if_let", ScopeKind::If, false),
        (b"if", false) => ("if", ScopeKind::If, false),
        (b"while", true) => ("while_let", ScopeKind::Loop, false),
        (b"while", false) => ("while", ScopeKind::Loop, false),
        (b"for", _) => ("for", ScopeKind::Loop, false),
        _ => ("match", ScopeKind::Match, true),
    };
    let is_guard = matches!(kw, b"if" | b"while")
        && detect_branch_guard(cond_slice, Some(body_slice), ctx.src);
    *ctx.cognitive = ctx.cognitive.saturating_add(1 + *ctx.control_nesting);
    *ctx.cyclomatic = ctx.cyclomatic.saturating_add(1);

    ctx.ops.push(UirOp::BranchCond {
        kind: kind_str.to_string(),
        cond: format_tokens(cond_slice, ctx.src, MAX_EXPR_TEXT),
        is_guard,
        span: cond_span,
    });

    // Push `else` / `else if` tail first (so it executes after the `if` body).
    let after = close_idx.saturating_add(1);
    if kw == b"if" && after < end && is_kw(&tokens[after], ctx.src, b"else") {
        let else_start = after.saturating_add(1);
        if else_start < end && is_kw(&tokens[else_start], ctx.src, b"if") {
            stack.push(WorkItem::Expr {
                start: else_start,
                end,
                result_var: None,
                in_format: false,
            });
        } else if else_start < end && is_punct(&tokens[else_start], ctx.src, b"{") {
            if let Some(else_close) = bmap.get(else_start).copied().flatten() {
                if else_close < end {
                    let e_span =
                        span_between(ctx.file, ctx.src, &tokens[after], &tokens[else_close]);
                    *ctx.cognitive = ctx.cognitive.saturating_add(1);
                    push_embedded_scope(
                        ctx,
                        stack,
                        ScopeKind::Else,
                        e_span,
                        false,
                        true,
                        else_start,
                        else_close,
                        false,
                    );
                }
            }
        }
    }

    push_embedded_scope(
        ctx,
        stack,
        scope_kind,
        scope_span,
        false,
        true,
        open_idx,
        close_idx,
        is_match_body,
    );

    // Analyze condition / scrutinee / `for` iterator expression before the body executes.
    if kw == b"for" {
        if let Some(in_pos) = find_top_level_kw(tokens, bmap, ctx.src, cond_start, open_idx, b"in")
        {
            stack.push(WorkItem::Expr {
                start: in_pos.saturating_add(1),
                end: open_idx,
                result_var: None,
                in_format: false,
            });
        }
    } else if is_let {
        if let Some((eq_pos, _)) =
            find_top_level_assign(tokens, bmap, ctx.src, cond_start, open_idx)
        {
            stack.push(WorkItem::Expr {
                start: eq_pos.saturating_add(1),
                end: open_idx,
                result_var: None,
                in_format: false,
            });
        }
    } else if cond_start < open_idx {
        stack.push(WorkItem::Expr {
            start: cond_start,
            end: open_idx,
            result_var: None,
            in_format: false,
        });
    }

    true
}

fn find_control_body_brace(
    tokens: &[Token],
    bmap: &[Option<usize>],
    src: &[u8],
    start: usize,
    end: usize,
    is_let: bool,
) -> Option<usize> {
    let mut saw_eq = !is_let;
    let mut i = start;
    while i < end {
        let tok = &tokens[i];
        if tok.kind == TokenKind::Punct {
            let b = tok.slice(src);
            if b == b"(" || b == b"[" {
                if let Some(close) = bmap.get(i).copied().flatten() {
                    i = close.saturating_add(1);
                    continue;
                }
            } else if b == b"=" && !saw_eq {
                saw_eq = true;
            } else if b == b"{" {
                if saw_eq {
                    return Some(i);
                }
                if let Some(close) = bmap.get(i).copied().flatten() {
                    i = close.saturating_add(1);
                    continue;
                }
            }
        }
        i = i.saturating_add(1);
    }
    None
}

struct MacroCall {
    name: String,
    open_pos: usize,
    close_pos: usize,
}

fn match_macro_call(
    tokens: &[Token],
    bmap: &[Option<usize>],
    src: &[u8],
    start: usize,
    end: usize,
) -> Option<MacroCall> {
    if end < start.saturating_add(4) {
        return None;
    }
    let last = end.saturating_sub(1);
    if !matches!(tok_bytes(&tokens[last], src), b")" | b"]" | b"}") {
        return None;
    }
    let open_pos = bmap.get(last).copied().flatten()?;
    if open_pos < start.saturating_add(2) {
        return None;
    }
    let bang_pos = open_pos.saturating_sub(1);
    if !is_punct(&tokens[bang_pos], src, b"!") {
        return None;
    }
    // Verify `[start..bang_pos]` is a pure path (`foo` or `sqlx::query`).
    let mut i = start;
    let mut expect_ident = true;
    while i < bang_pos {
        let tok = &tokens[i];
        if expect_ident {
            if !is_ident_like(tok) {
                return None;
            }
            expect_ident = false;
        } else if is_punct(tok, src, b"::") {
            expect_ident = true;
        } else {
            return None;
        }
        i = i.saturating_add(1);
    }
    if expect_ident {
        return None;
    }
    let base_name = format_tokens(&tokens[start..bang_pos], src, MAX_EXPR_TEXT);
    Some(MacroCall {
        name: format!("{base_name}!"),
        open_pos,
        close_pos: last,
    })
}

fn emit_macro_call(
    ctx: &mut ExprCtx<'_>,
    tokens: &[Token],
    stack: &mut Vec<WorkItem>,
    mac: &MacroCall,
    start: usize,
    result_var: Option<String>,
) {
    let args_start = mac.open_pos.saturating_add(1);
    let args_end = mac.close_pos;
    let parts = split_top_level_commas(tokens, ctx.src, args_start, args_end);
    let args: Vec<String> = parts
        .iter()
        .map(|&(s, e)| format_tokens(tokens.get(s..e).unwrap_or(&[]), ctx.src, MAX_EXPR_TEXT))
        .collect();
    let span = span_between(ctx.file, ctx.src, &tokens[start], &tokens[mac.close_pos]);

    ctx.ops.push(UirOp::Call {
        callee: mac.name.clone(),
        receiver: None,
        args: args.clone(),
        kwargs: Vec::new(),
        result_var,
        is_method: false,
        span: span.clone(),
    });

    let short = mac.name.rsplit("::").next().unwrap_or(&mac.name);

    // Assertions (`assert!`, `assert_eq!`, `assert_ne!`, `debug_assert*!`).
    if matches!(
        short,
        "assert!"
            | "assert_eq!"
            | "assert_ne!"
            | "debug_assert!"
            | "debug_assert_eq!"
            | "debug_assert_ne!"
    ) {
        let (cond, message) = if short.contains("_eq!") || short.contains("_ne!") {
            let lhs = args.first().cloned().unwrap_or_default();
            let rhs = args.get(1).cloned().unwrap_or_default();
            let op = if short.contains("_eq!") { "==" } else { "!=" };
            let msg = if args.len() > 2 {
                Some(args[2..].join(", "))
            } else {
                None
            };
            (format!("{lhs} {op} {rhs}"), msg)
        } else {
            let cond = args.first().cloned().unwrap_or_default();
            let msg = if args.len() > 1 {
                Some(args[1..].join(", "))
            } else {
                None
            };
            (cond, msg)
        };
        ctx.ops.push(UirOp::Assert {
            cond,
            message,
            is_test_assert: ctx.in_test_fn,
            span,
        });
    }

    let is_fmt_macro = matches!(
        short,
        "format!"
            | "format_args!"
            | "println!"
            | "print!"
            | "eprintln!"
            | "eprint!"
            | "panic!"
            | "unreachable!"
            | "write!"
            | "writeln!"
    );
    let fmt_arg_idx = if matches!(short, "write!" | "writeln!") {
        1
    } else {
        0
    };

    for (idx, &(ps, pe)) in parts.iter().enumerate().rev() {
        if ps < pe {
            stack.push(WorkItem::Expr {
                start: ps,
                end: pe,
                result_var: None,
                in_format: is_fmt_macro && idx == fmt_arg_idx,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_call_expr(
    ctx: &mut ExprCtx<'_>,
    tokens: &[Token],
    bmap: &[Option<usize>],
    stack: &mut Vec<WorkItem>,
    start: usize,
    open_paren: usize,
    close_paren: usize,
    result_var: Option<String>,
) {
    // Strip optional turbofish `::<...>` immediately preceding `(`.
    let mut name_end = open_paren;
    if name_end >= start.saturating_add(3)
        && is_punct(&tokens[name_end.saturating_sub(1)], ctx.src, b">")
    {
        let mut scan = name_end.saturating_sub(1);
        let mut depth: usize = 0;
        while scan > start {
            if is_punct(&tokens[scan], ctx.src, b">") {
                depth = depth.saturating_add(1);
            } else if is_punct(&tokens[scan], ctx.src, b">>") {
                depth = depth.saturating_add(2);
            } else if is_punct(&tokens[scan], ctx.src, b"<") {
                depth = depth.saturating_sub(1);
                if depth == 0
                    && scan > start
                    && is_punct(&tokens[scan.saturating_sub(1)], ctx.src, b"::")
                {
                    name_end = scan.saturating_sub(1);
                    break;
                }
            }
            scan = scan.saturating_sub(1);
        }
    }

    // Do not classify keyword-headed parenthesized groups (e.g., `if (x)`) as calls.
    if name_end == start {
        return;
    }
    let last_callee_tok = &tokens[name_end.saturating_sub(1)];
    if last_callee_tok.kind == TokenKind::Keyword
        && !matches!(
            tok_bytes(last_callee_tok, ctx.src),
            b"self" | b"Self" | b"super" | b"crate"
        )
    {
        let args_start = open_paren.saturating_add(1);
        if args_start < close_paren {
            stack.push(WorkItem::Expr {
                start: args_start,
                end: close_paren,
                result_var: None,
                in_format: false,
            });
        }
        return;
    }

    let args_start = open_paren.saturating_add(1);
    let parts = split_top_level_commas(tokens, ctx.src, args_start, close_paren);
    let args: Vec<String> = parts
        .iter()
        .map(|&(s, e)| format_tokens(tokens.get(s..e).unwrap_or(&[]), ctx.src, MAX_EXPR_TEXT))
        .collect();
    let span = span_between(ctx.file, ctx.src, &tokens[start], &tokens[close_paren]);

    // Determine whether this is a method call `recv.method(...)` by checking top-level dot.
    let mut dot_pos: Option<usize> = None;
    let mut i = start;
    while i < name_end {
        let tok = &tokens[i];
        if is_punct(tok, ctx.src, b"(")
            || is_punct(tok, ctx.src, b"[")
            || is_punct(tok, ctx.src, b"{")
        {
            if let Some(close) = bmap.get(i).copied().flatten() {
                i = close.saturating_add(1);
                continue;
            }
        } else if is_punct(tok, ctx.src, b".") {
            dot_pos = Some(i);
        }
        i = i.saturating_add(1);
    }

    let (callee, receiver, is_method, recv_range) = if let Some(dp) = dot_pos {
        let recv_text = format_tokens(&tokens[start..dp], ctx.src, MAX_EXPR_TEXT);
        let meth_text = format_tokens(
            &tokens[dp.saturating_add(1)..name_end],
            ctx.src,
            MAX_EXPR_TEXT,
        );
        (meth_text, Some(recv_text), true, Some((start, dp)))
    } else {
        let callee_text = format_tokens(&tokens[start..name_end], ctx.src, MAX_EXPR_TEXT);
        (callee_text, None, false, None)
    };

    ctx.ops.push(UirOp::Call {
        callee: callee.clone(),
        receiver: receiver.clone(),
        args: args.clone(),
        kwargs: Vec::new(),
        result_var: result_var.clone(),
        is_method,
        span: span.clone(),
    });

    // Semantic post-classification for locks, resources, unwraps, unsafe intrinsics, and spawns.
    let pass_var_to_recv = classify_special_call(
        ctx,
        &callee,
        receiver.as_deref(),
        &args,
        result_var.as_deref(),
        is_method,
        &span,
    );

    // Push argument expressions in reverse order so they emit left-to-right.
    for &(ps, pe) in parts.iter().rev() {
        if ps < pe {
            stack.push(WorkItem::Expr {
                start: ps,
                end: pe,
                result_var: None,
                in_format: false,
            });
        }
    }

    if let Some((rs, re)) = recv_range {
        if rs < re {
            stack.push(WorkItem::Expr {
                start: rs,
                end: re,
                result_var: if pass_var_to_recv { result_var } else { None },
                in_format: false,
            });
        }
    }
}

fn classify_special_call(
    ctx: &mut ExprCtx<'_>,
    callee: &str,
    receiver: Option<&str>,
    args: &[String],
    result_var: Option<&str>,
    is_method: bool,
    span: &Span,
) -> bool {
    let mut pass_var_to_recv = false;

    if is_method {
        let recv = receiver.unwrap_or("");
        if matches!(
            callee,
            "lock"
                | "write"
                | "read"
                | "try_lock"
                | "try_write"
                | "try_read"
                | "blocking_lock"
                | "blocking_read"
                | "blocking_write"
        ) {
            ctx.ops.push(UirOp::LockAcquire {
                target: recv.to_string(),
                lock_kind: callee.to_string(),
                guard_var: result_var.map(str::to_string),
                span: span.clone(),
            });
        }
        if matches!(
            callee,
            "unwrap" | "expect" | "unwrap_unchecked" | "expect_unchecked"
        ) {
            ctx.ops.push(UirOp::UnwrapOrDeref {
                kind: callee.to_string(),
                target: recv.to_string(),
                span: span.clone(),
            });
            pass_var_to_recv = true;
        }
        if callee == "spawn" && (recv.contains("Builder") || recv.contains("thread")) {
            ctx.ops.push(UirOp::SpawnTask {
                callee: format!("{recv}.{callee}"),
                detached: result_var.is_none(),
                span: span.clone(),
            });
        }
        if matches!(callee, "offset" | "add" | "sub") && *ctx.unsafe_depth > 0 {
            ctx.ops.push(UirOp::UnsafeOp {
                kind: callee.to_string(),
                detail: recv.to_string(),
                span: span.clone(),
            });
        }
        return pass_var_to_recv;
    }

    // Free or qualified calls.
    if matches!(
        callee,
        "drop" | "std::mem::drop" | "core::mem::drop" | "mem::drop"
    ) {
        let target = args.first().cloned().unwrap_or_default();
        ctx.ops.push(UirOp::LockRelease {
            target,
            span: span.clone(),
        });
    }

    if matches!(
        callee,
        "mem::forget" | "std::mem::forget" | "core::mem::forget" | "forget"
    ) {
        if let Some(arg0) = args.first() {
            let trimmed = arg0.trim();
            if let Some(&op_idx) = ctx.resource_vars.get(trimmed) {
                if let Some(UirOp::ResourceAcquire { scoped, .. }) = ctx.ops.get_mut(op_idx) {
                    *scoped = false;
                }
            }
        }
    }

    if is_resource_acquire_callee(callee) {
        let target = args.first().cloned().unwrap_or_else(|| callee.to_string());
        let op_idx = ctx.ops.len();
        ctx.ops.push(UirOp::ResourceAcquire {
            target,
            kind: callee.to_string(),
            var: result_var.map(str::to_string),
            scoped: true,
            span: span.clone(),
        });
        if let Some(v) = result_var {
            ctx.resource_vars.insert(v.to_string(), op_idx);
        }
    }

    if is_spawn_callee(callee) {
        ctx.ops.push(UirOp::SpawnTask {
            callee: callee.to_string(),
            detached: result_var.is_none(),
            span: span.clone(),
        });
    }

    if is_unsafe_intrinsic_callee(callee) {
        ctx.ops.push(UirOp::UnsafeOp {
            kind: callee.rsplit("::").next().unwrap_or(callee).to_string(),
            detail: callee.to_string(),
            span: span.clone(),
        });
    }

    false
}

fn is_resource_acquire_callee(callee: &str) -> bool {
    callee.ends_with("File::open")
        || callee.ends_with("File::create")
        || callee.ends_with("File::create_new")
        || callee.ends_with("TcpStream::connect")
        || callee.ends_with("TcpStream::connect_timeout")
        || callee.ends_with("TcpListener::bind")
        || callee.ends_with("UnixStream::connect")
        || callee.ends_with("UnixListener::bind")
        || callee.ends_with("Connection::open")
        || callee.ends_with("Connection::open_in_memory")
}

fn is_spawn_callee(callee: &str) -> bool {
    matches!(
        callee,
        "thread::spawn"
            | "std::thread::spawn"
            | "tokio::spawn"
            | "tokio::task::spawn"
            | "tokio::task::spawn_blocking"
            | "spawn_blocking"
            | "async_std::task::spawn"
            | "async_std::task::spawn_blocking"
            | "smol::spawn"
    ) || callee.ends_with("::thread::spawn")
        || callee.ends_with("::spawn_blocking")
}

fn is_unsafe_intrinsic_callee(callee: &str) -> bool {
    let short = callee.rsplit("::").next().unwrap_or(callee);
    matches!(
        short,
        "transmute" | "transmute_copy" | "from_raw_parts" | "from_raw_parts_mut"
    ) || matches!(
        callee,
        "ptr::read"
            | "ptr::write"
            | "ptr::copy"
            | "ptr::copy_nonoverlapping"
            | "std::ptr::read"
            | "std::ptr::write"
            | "core::ptr::read"
            | "core::ptr::write"
    )
}

fn find_lowest_precedence_binop<'a>(
    tokens: &'a [Token],
    bmap: &[Option<usize>],
    src: &'a [u8],
    start: usize,
    end: usize,
) -> Option<(usize, &'static str, bool, bool)> {
    // Precedence tiers (lower value = splits first / binds looser).
    let mut best: Option<(u8, usize, &'static str, bool, bool)> = None;
    let mut i = start;

    while i < end {
        let tok = &tokens[i];
        if tok.kind == TokenKind::Punct {
            let b = tok.slice(src);
            if matches!(b, b"(" | b"[" | b"{") {
                if let Some(close) = bmap.get(i).copied().flatten() {
                    i = close.saturating_add(1);
                    continue;
                }
            }

            // Skip operators at expression start (unary `-`, `*`, closure `||`).
            if i > start {
                let prev = &tokens[i.saturating_sub(1)];
                let prev_is_value = !matches!(prev.kind, TokenKind::Punct)
                    || matches!(tok_bytes(prev, src), b")" | b"]" | b"}" | b"?");
                let prev_is_kw_blocker = prev.kind == TokenKind::Keyword
                    && !matches!(tok_bytes(prev, src), b"self" | b"Self" | b"true" | b"false");

                if prev_is_value && !prev_is_kw_blocker {
                    let candidate = match b {
                        b"||" => Some((1, "||", false, true)),
                        b"&&" => Some((2, "&&", false, true)),
                        b"==" => Some((3, "==", true, false)),
                        b"!=" => Some((3, "!=", true, false)),
                        b"<=" => Some((3, "<=", true, false)),
                        b">=" => Some((3, ">=", true, false)),
                        b"<" if is_comparison_lt(tokens, src, i, end) => {
                            Some((3, "<", true, false))
                        }
                        b">" if is_comparison_gt(tokens, src, start, i) => {
                            Some((3, ">", true, false))
                        }
                        b"+" => Some((4, "+", false, false)),
                        b"-" => Some((4, "-", false, false)),
                        b"*" => Some((5, "*", false, false)),
                        b"/" => Some((5, "/", false, false)),
                        b"%" => Some((5, "%", false, false)),
                        _ => None,
                    };
                    if let Some((prec, op_str, is_cmp, is_logic)) = candidate {
                        // Prefer leftmost for lower precedence, rightmost for equal precedence (left-assoc).
                        let replace = match best {
                            None => true,
                            Some((best_prec, _, _, _, _)) => prec <= best_prec,
                        };
                        if replace {
                            best = Some((prec, i, op_str, is_cmp, is_logic));
                        }
                    }
                }
            }
        }
        i = i.saturating_add(1);
    }

    best.map(|(_, pos, op, is_cmp, is_logic)| (pos, op, is_cmp, is_logic))
}

fn is_comparison_lt(tokens: &[Token], src: &[u8], pos: usize, end: usize) -> bool {
    if pos > 0 && is_punct(&tokens[pos.saturating_sub(1)], src, b"::") {
        return false;
    }
    // Check if `<...>` matches a generic argument list followed by `::` or `(`.
    if let Some(close) = find_matching_delim(tokens, src, pos) {
        if close < end {
            let after = tokens.get(close.saturating_add(1));
            if after.is_some_and(|t| is_punct(t, src, b"::") || is_punct(t, src, b"(")) {
                let inner_ok = tokens
                    .get(pos.saturating_add(1)..close)
                    .unwrap_or(&[])
                    .iter()
                    .all(|t| {
                        is_ident_like(t)
                            || matches!(
                                tok_bytes(t, src),
                                b"," | b"::" | b"&" | b"'" | b"<" | b">" | b"[" | b"]"
                            )
                    });
                if inner_ok {
                    return false;
                }
            }
        }
    }
    true
}

fn is_comparison_gt(tokens: &[Token], src: &[u8], start: usize, pos: usize) -> bool {
    // Reject closing `>` belonging to a preceding turbofish `::<...>`.
    let mut scan = pos;
    let mut depth: usize = 1;
    while scan > start {
        scan = scan.saturating_sub(1);
        let tok = &tokens[scan];
        if is_punct(tok, src, b">") {
            depth = depth.saturating_add(1);
        } else if is_punct(tok, src, b"<") {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                if scan > start && is_punct(&tokens[scan.saturating_sub(1)], src, b"::") {
                    return false;
                }
                break;
            }
        } else if matches!(tok_bytes(tok, src), b"&&" | b"||" | b";" | b"{" | b"}") {
            break;
        }
    }
    true
}

fn find_top_level_assign<'a>(
    tokens: &[Token],
    bmap: &[Option<usize>],
    src: &'a [u8],
    start: usize,
    end: usize,
) -> Option<(usize, &'a [u8])> {
    let mut i = start;
    while i < end {
        let tok = &tokens[i];
        if tok.kind == TokenKind::Punct {
            let b = tok.slice(src);
            if matches!(b, b"(" | b"[" | b"{") {
                if let Some(close) = bmap.get(i).copied().flatten() {
                    i = close.saturating_add(1);
                    continue;
                }
            }
            if matches!(
                b,
                b"=" | b"+="
                    | b"-="
                    | b"*="
                    | b"/="
                    | b"%="
                    | b"&="
                    | b"|="
                    | b"^="
                    | b"<<="
                    | b">>="
            ) {
                return Some((i, b));
            }
        }
        i = i.saturating_add(1);
    }
    None
}

fn compound_to_bin_op(assign_op: &[u8]) -> Option<&'static str> {
    match assign_op {
        b"+=" => Some("+"),
        b"-=" => Some("-"),
        b"*=" => Some("*"),
        b"/=" => Some("/"),
        b"%=" => Some("%"),
        _ => None,
    }
}

fn find_top_level_punct(
    tokens: &[Token],
    bmap: &[Option<usize>],
    src: &[u8],
    start: usize,
    end: usize,
    needle: &[u8],
) -> Option<usize> {
    let mut i = start;
    while i < end {
        let tok = &tokens[i];
        if tok.kind == TokenKind::Punct {
            let b = tok.slice(src);
            if matches!(b, b"(" | b"[" | b"{") {
                if let Some(close) = bmap.get(i).copied().flatten() {
                    i = close.saturating_add(1);
                    continue;
                }
            }
            if b == needle {
                return Some(i);
            }
        }
        i = i.saturating_add(1);
    }
    None
}

fn find_top_level_kw(
    tokens: &[Token],
    bmap: &[Option<usize>],
    src: &[u8],
    start: usize,
    end: usize,
    needle: &[u8],
) -> Option<usize> {
    let mut i = start;
    while i < end {
        let tok = &tokens[i];
        if tok.kind == TokenKind::Punct && matches!(tok.slice(src), b"(" | b"[" | b"{") {
            if let Some(close) = bmap.get(i).copied().flatten() {
                i = close.saturating_add(1);
                continue;
            }
        } else if is_kw(tok, src, needle) {
            return Some(i);
        }
        i = i.saturating_add(1);
    }
    None
}

fn find_top_level_colon_in_range(
    tokens: &[Token],
    bmap: &[Option<usize>],
    src: &[u8],
    start: usize,
    end: usize,
) -> Option<usize> {
    find_top_level_punct(tokens, bmap, src, start, end, b":")
}

fn unquote_rust_string(raw: &str) -> String {
    let rest = if let Some(r) = raw.strip_prefix("br") {
        r
    } else if let Some(r) = raw.strip_prefix("cr") {
        r
    } else if let Some(r) = raw.strip_prefix('r') {
        r
    } else if let Some(r) = raw.strip_prefix('b') {
        r
    } else if let Some(r) = raw.strip_prefix('c') {
        r
    } else {
        raw
    };
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    let after_hashes = rest.get(hashes..).unwrap_or(rest);
    let inner = after_hashes.strip_prefix('"').unwrap_or(after_hashes);
    if hashes > 0 {
        let suffix = format!("\"{}", "#".repeat(hashes));
        inner.strip_suffix(&suffix).unwrap_or(inner).to_string()
    } else {
        inner.strip_suffix('"').unwrap_or(inner).to_string()
    }
}
