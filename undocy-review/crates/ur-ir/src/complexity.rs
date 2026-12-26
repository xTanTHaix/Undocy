//! Iterative complexity scoring and canonical SHA-256 body hashing over flat UIR.
//!
//! All scans run in a single flat loop with an explicit heap scope stack so
//! 10,000-deep nesting never overflows the call stack.

use ur_core::{ScopeKind, UirModule, UirOp};
use ur_sha256::sha256_hex;

/// Pending pre-scope operation emitted immediately before its matching `ScopeEnter`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum PendingHeader {
    If,
    Loop,
    Except,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum BranchClass {
    IfLike,
    LoopLike,
    MatchArm,
    ElseLike,
    OtherBranch,
}

struct ScopeFrame {
    kind: ScopeKind,
    outer_nesting: u32,
    counted_header: bool,
    at_header: bool,
}

const fn increases_nesting(kind: ScopeKind) -> bool {
    matches!(
        kind,
        ScopeKind::If
            | ScopeKind::Else
            | ScopeKind::Loop
            | ScopeKind::Match
            | ScopeKind::Except
            | ScopeKind::Closure
    )
}

fn classify_branch_kind(kind: &str) -> BranchClass {
    match kind.trim().to_ascii_lowercase().as_str() {
        "if" | "elif" | "else_if" | "else if" | "elsif" => BranchClass::IfLike,
        "while" | "for" | "loop" => BranchClass::LoopLike,
        "match_arm" | "arm" | "case" => BranchClass::MatchArm,
        "else" => BranchClass::ElseLike,
        _ => BranchClass::OtherBranch,
    }
}

fn header_matches_scope(header: PendingHeader, scope: ScopeKind) -> bool {
    matches!(
        (header, scope),
        (PendingHeader::If, ScopeKind::If)
            | (PendingHeader::Loop, ScopeKind::Loop)
            | (PendingHeader::Except, ScopeKind::Except)
    )
}

fn mark_top_not_at_header(stack: &mut [ScopeFrame]) {
    if let Some(top) = stack.last_mut() {
        top.at_header = false;
    }
}

fn charge_uncounted_frame(frame: &ScopeFrame, cognitive: &mut u32, cyclomatic: &mut u32) {
    if frame.counted_header {
        return;
    }
    match frame.kind {
        ScopeKind::If | ScopeKind::Loop => {
            *cognitive = cognitive.saturating_add(1u32.saturating_add(frame.outer_nesting));
            *cyclomatic = cyclomatic.saturating_add(1);
        }
        ScopeKind::Except => {
            *cognitive = cognitive.saturating_add(1);
            *cyclomatic = cyclomatic.saturating_add(1);
        }
        ScopeKind::Else => {
            *cognitive = cognitive.saturating_add(1);
        }
        _ => {}
    }
}

/// Computes `(cognitive_complexity, cyclomatic_complexity, max_nesting_depth)`
/// from a contiguous slice of flat [`UirOp`] records.
///
/// Handles both `BranchCond`/`ExceptHandler`-before-`ScopeEnter` and
/// `ScopeEnter`-before-header emission orders without double-counting, as well
/// as bare `ScopeEnter`/`ScopeExit` control-flow scopes.
#[must_use]
pub fn score_function_complexity(ops: &[UirOp]) -> (u32, u32, u32) {
    let mut cognitive = 0u32;
    let mut cyclomatic = 1u32;
    let mut nesting = 0u32;
    let mut max_nesting = 0u32;
    let mut scope_stack: Vec<ScopeFrame> = Vec::new();
    let mut pending: Option<PendingHeader> = None;

    for op in ops {
        match op {
            UirOp::Suppression { .. } => {
                // Suppressions do not alter control flow or separate a header from its scope.
            }
            UirOp::Compare { .. } => {
                mark_top_not_at_header(&mut scope_stack);
            }
            UirOp::BranchCond { kind, cond, .. } => {
                pending = None;
                let class = classify_branch_kind(kind);
                let bool_ops = count_boolean_ops(cond);

                match class {
                    BranchClass::ElseLike => {
                        cognitive = cognitive.saturating_add(1).saturating_add(bool_ops);
                        cyclomatic = cyclomatic.saturating_add(bool_ops);
                        mark_top_not_at_header(&mut scope_stack);
                    }
                    BranchClass::MatchArm => {
                        // A match arm directly inside a `Match` scope uses the match's outer
                        // nesting so top-level arms score +1 rather than +2.
                        let mut effective_nesting = nesting;
                        if let Some(frame) = scope_stack
                            .iter_mut()
                            .rev()
                            .find(|f| increases_nesting(f.kind))
                        {
                            if frame.kind == ScopeKind::Match {
                                frame.counted_header = true;
                                effective_nesting = frame.outer_nesting;
                            }
                        }
                        cognitive = cognitive
                            .saturating_add(1u32.saturating_add(effective_nesting))
                            .saturating_add(bool_ops);
                        cyclomatic = cyclomatic.saturating_add(1).saturating_add(bool_ops);
                        mark_top_not_at_header(&mut scope_stack);
                    }
                    BranchClass::IfLike | BranchClass::LoopLike | BranchClass::OtherBranch => {
                        let expected_scope = match class {
                            BranchClass::IfLike => Some(ScopeKind::If),
                            BranchClass::LoopLike => Some(ScopeKind::Loop),
                            _ => None,
                        };
                        let consumed_top_scope = if let Some(target_kind) = expected_scope {
                            match scope_stack.last_mut() {
                                Some(top)
                                    if top.kind == target_kind
                                        && top.at_header
                                        && !top.counted_header =>
                                {
                                    let outer = top.outer_nesting;
                                    top.counted_header = true;
                                    top.at_header = false;
                                    Some(outer)
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };

                        let effective_nesting = match consumed_top_scope {
                            Some(outer) => outer,
                            None => {
                                mark_top_not_at_header(&mut scope_stack);
                                pending = match class {
                                    BranchClass::IfLike => Some(PendingHeader::If),
                                    BranchClass::LoopLike => Some(PendingHeader::Loop),
                                    _ => None,
                                };
                                nesting
                            }
                        };

                        cognitive = cognitive
                            .saturating_add(1u32.saturating_add(effective_nesting))
                            .saturating_add(bool_ops);
                        cyclomatic = cyclomatic.saturating_add(1).saturating_add(bool_ops);
                    }
                }
            }
            UirOp::ExceptHandler { .. } => {
                pending = None;
                let consumed_top_except = match scope_stack.last_mut() {
                    Some(top)
                        if top.kind == ScopeKind::Except
                            && top.at_header
                            && !top.counted_header =>
                    {
                        top.counted_header = true;
                        top.at_header = false;
                        true
                    }
                    _ => false,
                };

                if !consumed_top_except {
                    mark_top_not_at_header(&mut scope_stack);
                    pending = Some(PendingHeader::Except);
                }
                cognitive = cognitive.saturating_add(1);
                cyclomatic = cyclomatic.saturating_add(1);
            }
            UirOp::ScopeEnter { kind, .. } => {
                mark_top_not_at_header(&mut scope_stack);
                let consumed = pending.is_some_and(|h| header_matches_scope(h, *kind));
                pending = None;

                let outer_nesting = nesting;
                if increases_nesting(*kind) {
                    nesting = nesting.saturating_add(1);
                    max_nesting = max_nesting.max(nesting);
                }

                let mut counted_header = consumed || !increases_nesting(*kind);
                if *kind == ScopeKind::Else {
                    cognitive = cognitive.saturating_add(1);
                    counted_header = true;
                } else if *kind == ScopeKind::Closure {
                    counted_header = true;
                }

                let at_header = !counted_header
                    && matches!(*kind, ScopeKind::If | ScopeKind::Loop | ScopeKind::Except);

                scope_stack.push(ScopeFrame {
                    kind: *kind,
                    outer_nesting,
                    counted_header,
                    at_header,
                });
            }
            UirOp::ScopeExit { kind, .. } => {
                pending = None;
                if scope_stack.last().is_some_and(|top| top.kind == *kind) {
                    if let Some(frame) = scope_stack.pop() {
                        charge_uncounted_frame(&frame, &mut cognitive, &mut cyclomatic);
                        nesting = frame.outer_nesting;
                    }
                } else if let Some(pos) = scope_stack.iter().rposition(|f| f.kind == *kind) {
                    while scope_stack.len() > pos {
                        if let Some(frame) = scope_stack.pop() {
                            charge_uncounted_frame(&frame, &mut cognitive, &mut cyclomatic);
                            nesting = frame.outer_nesting;
                        }
                    }
                }
            }
            _ => {
                pending = None;
                mark_top_not_at_header(&mut scope_stack);
            }
        }
    }

    while let Some(frame) = scope_stack.pop() {
        charge_uncounted_frame(&frame, &mut cognitive, &mut cyclomatic);
    }

    (cognitive, cyclomatic, max_nesting)
}

/// Counts boolean operators (`&&`, `||`, `and`, `or`) outside string literals
/// and identifier substrings.
fn count_boolean_ops(cond: &str) -> u32 {
    let bytes = cond.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut count = 0u32;

    while i < len {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let is_raw = is_raw_string_prefix(bytes, i);
            if let Some(end) = find_closing_quote(bytes, i, b, is_raw) {
                i = end + 1;
                continue;
            }
            // No matching closing quote (e.g. a Rust lifetime `'a`); skip just this byte.
            i += 1;
            continue;
        }

        if b == b'&' && bytes.get(i + 1) == Some(&b'&') {
            count = count.saturating_add(1);
            i += 2;
            continue;
        }
        if b == b'|' && bytes.get(i + 1) == Some(&b'|') {
            count = count.saturating_add(1);
            i += 2;
            continue;
        }

        if is_ident_byte(b) {
            let start = i;
            while i < len && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let preceded_by_dot = start > 0 && bytes[start - 1] == b'.';
            if !preceded_by_dot && matches!(&bytes[start..i], b"and" | b"or") {
                count = count.saturating_add(1);
            }
            continue;
        }

        i += 1;
    }

    count
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_raw_string_prefix(bytes: &[u8], quote_pos: usize) -> bool {
    if quote_pos == 0 {
        return false;
    }
    let mut start = quote_pos;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    matches!(
        &bytes[start..quote_pos],
        b"r" | b"R" | b"br" | b"rb" | b"rB" | b"bR"
    )
}

fn find_closing_quote(bytes: &[u8], open_pos: usize, quote: u8, is_raw: bool) -> Option<usize> {
    let mut i = open_pos + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if !is_raw && b == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if b == quote {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Computes a deterministic SHA-256 hex digest over the semantic contents of `ops`.
///
/// Uses unambiguous length-prefixed framing and intentionally excludes source
/// spans so formatting or line-number shifts do not alter a function's body hash.
#[must_use]
pub fn compute_body_hash(ops: &[UirOp]) -> String {
    let mut buf = Vec::with_capacity(ops.len().saturating_mul(24).saturating_add(8));
    push_usize(&mut buf, ops.len());

    for op in ops {
        match op {
            UirOp::ScopeEnter {
                kind, depth, label, ..
            } => {
                push_tag(&mut buf, b"ScopeEnter");
                push_str(&mut buf, kind.as_str());
                push_u32(&mut buf, *depth);
                push_opt_str(&mut buf, label.as_deref());
            }
            UirOp::ScopeExit { kind, depth, .. } => {
                push_tag(&mut buf, b"ScopeExit");
                push_str(&mut buf, kind.as_str());
                push_u32(&mut buf, *depth);
            }
            UirOp::Assign {
                target,
                value_expr,
                source_vars,
                is_decl,
                is_mut,
                ..
            } => {
                push_tag(&mut buf, b"Assign");
                push_str(&mut buf, target);
                push_str(&mut buf, value_expr);
                push_str_slice(&mut buf, source_vars);
                push_bool(&mut buf, *is_decl);
                push_bool(&mut buf, *is_mut);
            }
            UirOp::Call {
                callee,
                receiver,
                args,
                kwargs,
                result_var,
                is_method,
                ..
            } => {
                push_tag(&mut buf, b"Call");
                push_str(&mut buf, callee);
                push_opt_str(&mut buf, receiver.as_deref());
                push_str_slice(&mut buf, args);
                push_usize(&mut buf, kwargs.len());
                for (k, v) in kwargs {
                    push_str(&mut buf, k);
                    push_str(&mut buf, v);
                }
                push_opt_str(&mut buf, result_var.as_deref());
                push_bool(&mut buf, *is_method);
            }
            UirOp::Return { expr, .. } => {
                push_tag(&mut buf, b"Return");
                push_opt_str(&mut buf, expr.as_deref());
            }
            UirOp::Raise {
                exception_type,
                expr,
                ..
            } => {
                push_tag(&mut buf, b"Raise");
                push_opt_str(&mut buf, exception_type.as_deref());
                push_opt_str(&mut buf, expr.as_deref());
            }
            UirOp::Await {
                expr, result_var, ..
            } => {
                push_tag(&mut buf, b"Await");
                push_str(&mut buf, expr);
                push_opt_str(&mut buf, result_var.as_deref());
            }
            UirOp::LockAcquire {
                target,
                lock_kind,
                guard_var,
                ..
            } => {
                push_tag(&mut buf, b"LockAcquire");
                push_str(&mut buf, target);
                push_str(&mut buf, lock_kind);
                push_opt_str(&mut buf, guard_var.as_deref());
            }
            UirOp::LockRelease { target, .. } => {
                push_tag(&mut buf, b"LockRelease");
                push_str(&mut buf, target);
            }
            UirOp::ResourceAcquire {
                target,
                kind,
                var,
                scoped,
                ..
            } => {
                push_tag(&mut buf, b"ResourceAcquire");
                push_str(&mut buf, target);
                push_str(&mut buf, kind);
                push_opt_str(&mut buf, var.as_deref());
                push_bool(&mut buf, *scoped);
            }
            UirOp::ResourceRelease { target, .. } => {
                push_tag(&mut buf, b"ResourceRelease");
                push_str(&mut buf, target);
            }
            UirOp::BinOp {
                op,
                lhs,
                rhs,
                result_var,
                ..
            } => {
                push_tag(&mut buf, b"BinOp");
                push_str(&mut buf, op);
                push_str(&mut buf, lhs);
                push_str(&mut buf, rhs);
                push_opt_str(&mut buf, result_var.as_deref());
            }
            UirOp::Index {
                target,
                index,
                result_var,
                ..
            } => {
                push_tag(&mut buf, b"Index");
                push_str(&mut buf, target);
                push_str(&mut buf, index);
                push_opt_str(&mut buf, result_var.as_deref());
            }
            UirOp::BranchCond {
                kind,
                cond,
                is_guard,
                ..
            } => {
                push_tag(&mut buf, b"BranchCond");
                push_str(&mut buf, kind);
                push_str(&mut buf, cond);
                push_bool(&mut buf, *is_guard);
            }
            UirOp::Compare { op, lhs, rhs, .. } => {
                push_tag(&mut buf, b"Compare");
                push_str(&mut buf, op);
                push_str(&mut buf, lhs);
                push_str(&mut buf, rhs);
            }
            UirOp::UnwrapOrDeref { kind, target, .. } => {
                push_tag(&mut buf, b"UnwrapOrDeref");
                push_str(&mut buf, kind);
                push_str(&mut buf, target);
            }
            UirOp::ExceptHandler {
                exception_types,
                binding,
                is_bare,
                is_swallowed,
                ..
            } => {
                push_tag(&mut buf, b"ExceptHandler");
                push_str_slice(&mut buf, exception_types);
                push_opt_str(&mut buf, binding.as_deref());
                push_bool(&mut buf, *is_bare);
                push_bool(&mut buf, *is_swallowed);
            }
            UirOp::UnsafeOp { kind, detail, .. } => {
                push_tag(&mut buf, b"UnsafeOp");
                push_str(&mut buf, kind);
                push_str(&mut buf, detail);
            }
            UirOp::GlobalMut { target, kind, .. } => {
                push_tag(&mut buf, b"GlobalMut");
                push_str(&mut buf, target);
                push_str(&mut buf, kind);
            }
            UirOp::SpawnTask {
                callee, detached, ..
            } => {
                push_tag(&mut buf, b"SpawnTask");
                push_str(&mut buf, callee);
                push_bool(&mut buf, *detached);
            }
            UirOp::Assert {
                cond,
                message,
                is_test_assert,
                ..
            } => {
                push_tag(&mut buf, b"Assert");
                push_str(&mut buf, cond);
                push_opt_str(&mut buf, message.as_deref());
                push_bool(&mut buf, *is_test_assert);
            }
            UirOp::Suppression { note } => {
                push_tag(&mut buf, b"Suppression");
                push_str(&mut buf, &note.kind);
                push_str_slice(&mut buf, &note.rules);
                push_opt_str(&mut buf, note.reason.as_deref());
            }
            UirOp::StringLit {
                value,
                is_format,
                is_raw,
                ..
            } => {
                push_tag(&mut buf, b"StringLit");
                push_str(&mut buf, value);
                push_bool(&mut buf, *is_format);
                push_bool(&mut buf, *is_raw);
            }
        }
    }

    sha256_hex(&buf)
}

fn push_tag(buf: &mut Vec<u8>, tag: &[u8]) {
    push_usize(buf, tag.len());
    buf.extend_from_slice(tag);
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    push_usize(buf, s.len());
    buf.extend_from_slice(s.as_bytes());
}

fn push_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.push(1);
            push_str(buf, s);
        }
        None => buf.push(0),
    }
}

fn push_str_slice(buf: &mut Vec<u8>, items: &[String]) {
    push_usize(buf, items.len());
    for item in items {
        push_str(buf, item);
    }
}

fn push_bool(buf: &mut Vec<u8>, v: bool) {
    buf.push(u8::from(v));
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_usize(buf: &mut Vec<u8>, v: usize) {
    buf.extend_from_slice(&(v as u64).to_le_bytes());
}

/// Recomputes complexity metrics and canonical body hashes for every function
/// in `module`, and updates `module.max_nesting_depth`.
pub fn apply_complexity_metrics(module: &mut UirModule) {
    let ops_len = module.ops.len();
    let mut module_max_depth = 0u32;

    for func in &mut module.functions {
        let slice = if func.op_start <= func.op_end && func.op_end <= ops_len {
            &module.ops[func.op_start..func.op_end]
        } else {
            &[]
        };
        let (cognitive, cyclomatic, fn_max_depth) = score_function_complexity(slice);
        func.cognitive_complexity = cognitive;
        func.cyclomatic_complexity = cyclomatic;
        func.max_nesting_depth = fn_max_depth;
        func.body_hash = compute_body_hash(slice);
        module_max_depth = module_max_depth.max(fn_max_depth);
    }

    let (_, _, all_ops_depth) = score_function_complexity(&module.ops);
    module.max_nesting_depth = module_max_depth.max(all_ops_depth);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ur_core::{FileId, Language, Span, SuppressionNote, SymId, UirFunction};

    fn span(line: u32) -> Span {
        Span::synthetic("test.rs", line)
    }

    #[test]
    fn empty_and_flat_functions_score_baseline() {
        assert_eq!(score_function_complexity(&[]), (0, 1, 0));

        let ops = vec![
            UirOp::Assign {
                target: "x".to_owned(),
                value_expr: "1".to_owned(),
                source_vars: Vec::new(),
                is_decl: true,
                is_mut: false,
                span: span(1),
            },
            UirOp::Call {
                callee: "work".to_owned(),
                receiver: None,
                args: vec!["x".to_owned()],
                kwargs: Vec::new(),
                result_var: Some("y".to_owned()),
                is_method: false,
                span: span(2),
            },
            UirOp::Return {
                expr: Some("y".to_owned()),
                span: span(3),
            },
        ];
        assert_eq!(score_function_complexity(&ops), (0, 1, 0));
    }

    #[test]
    fn nested_if_loop_else_matches_across_emission_orders() {
        // Order 1: BranchCond immediately before ScopeEnter.
        let before = vec![
            UirOp::BranchCond {
                kind: "if".to_owned(),
                cond: "ready".to_owned(),
                is_guard: false,
                span: span(1),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 0,
                label: None,
                span: span(1),
            },
            UirOp::BranchCond {
                kind: "for".to_owned(),
                cond: "item in items".to_owned(),
                is_guard: false,
                span: span(2),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Loop,
                depth: 1,
                label: None,
                span: span(2),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Loop,
                depth: 1,
                span: span(3),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 0,
                span: span(4),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Else,
                depth: 0,
                label: None,
                span: span(5),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Else,
                depth: 0,
                span: span(6),
            },
        ];

        // Order 2: ScopeEnter immediately before BranchCond.
        let inside = vec![
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 0,
                label: None,
                span: span(1),
            },
            UirOp::BranchCond {
                kind: "if".to_owned(),
                cond: "ready".to_owned(),
                is_guard: false,
                span: span(1),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Loop,
                depth: 1,
                label: None,
                span: span(2),
            },
            UirOp::BranchCond {
                kind: "for".to_owned(),
                cond: "item in items".to_owned(),
                is_guard: false,
                span: span(2),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Loop,
                depth: 1,
                span: span(3),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 0,
                span: span(4),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Else,
                depth: 0,
                label: None,
                span: span(5),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Else,
                depth: 0,
                span: span(6),
            },
        ];

        // Order 3: Bare ScopeEnter/ScopeExit scopes without BranchCond.
        let bare = vec![
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 0,
                label: None,
                span: span(1),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Loop,
                depth: 1,
                label: None,
                span: span(2),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Loop,
                depth: 1,
                span: span(3),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 0,
                span: span(4),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Else,
                depth: 0,
                label: None,
                span: span(5),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Else,
                depth: 0,
                span: span(6),
            },
        ];

        // if: +1 (nesting 0), for: +2 (nesting 1), else: +1 (flat) => cog 4
        // base 1 + if 1 + for 1 => cyc 3, max_nesting 2
        assert_eq!(score_function_complexity(&before), (4, 3, 2));
        assert_eq!(score_function_complexity(&inside), (4, 3, 2));
        assert_eq!(score_function_complexity(&bare), (4, 3, 2));
    }

    #[test]
    fn boolean_chains_and_false_positive_filtering() {
        assert_eq!(count_boolean_ops("a && b || c"), 2);
        assert_eq!(count_boolean_ops("a and b or c and d"), 3);
        assert_eq!(count_boolean_ops("(a)and(b)"), 1);
        assert_eq!(
            count_boolean_ops(r#"order == "and" || standard && !a_or_b"#),
            2
        );
        assert_eq!(count_boolean_ops(r#"s == "x\" && y" && flag"#), 1);
        assert_eq!(count_boolean_ops(r#"raw == r"a && b" || obj.and"#), 1);
        assert_eq!(count_boolean_ops("a & b | c"), 0);
        assert_eq!(count_boolean_ops("c == 'a' || 'b' == c"), 1);

        let ops = vec![
            UirOp::BranchCond {
                kind: "if".to_owned(),
                cond: "a && b".to_owned(),
                is_guard: false,
                span: span(1),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 0,
                label: None,
                span: span(1),
            },
            UirOp::BranchCond {
                kind: "if".to_owned(),
                cond: "x || y && z".to_owned(),
                is_guard: false,
                span: span(2),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 1,
                label: None,
                span: span(2),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 1,
                span: span(3),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 0,
                span: span(4),
            },
        ];
        // Outer: cog 1 + 0 + 1 = 2, cyc +1 + 1 = 3.
        // Inner: cog 1 + 1 + 2 = 4, cyc +1 + 2 = 6.
        assert_eq!(score_function_complexity(&ops), (6, 6, 2));
    }

    #[test]
    fn elif_chain_and_unbalanced_scopes_score_safely() {
        let elif_ops = vec![
            UirOp::BranchCond {
                kind: "if".to_owned(),
                cond: "a".to_owned(),
                is_guard: false,
                span: span(1),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 0,
                label: None,
                span: span(1),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 0,
                span: span(2),
            },
            UirOp::BranchCond {
                kind: "elif".to_owned(),
                cond: "b".to_owned(),
                is_guard: false,
                span: span(3),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 0,
                label: None,
                span: span(3),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 0,
                span: span(4),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Else,
                depth: 0,
                label: None,
                span: span(5),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Else,
                depth: 0,
                span: span(6),
            },
        ];
        assert_eq!(score_function_complexity(&elif_ops), (3, 3, 1));

        // Stray ScopeExit plus unclosed ScopeEnter(If) must not panic or drop the open frame.
        let malformed = vec![
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 0,
                span: span(1),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 0,
                label: None,
                span: span(2),
            },
        ];
        assert_eq!(score_function_complexity(&malformed), (1, 2, 1));
    }

    #[test]
    fn try_except_match_and_closure_scoring() {
        let ops = vec![
            UirOp::ScopeEnter {
                kind: ScopeKind::Try,
                depth: 0,
                label: None,
                span: span(1),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Try,
                depth: 0,
                span: span(2),
            },
            UirOp::ExceptHandler {
                exception_types: vec!["ValueError".to_owned()],
                binding: Some("err".to_owned()),
                is_bare: false,
                is_swallowed: false,
                span: span(3),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Except,
                depth: 0,
                label: None,
                span: span(3),
            },
            UirOp::BranchCond {
                kind: "if".to_owned(),
                cond: "fatal".to_owned(),
                is_guard: false,
                span: span(4),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 1,
                label: None,
                span: span(4),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 1,
                span: span(5),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Except,
                depth: 0,
                span: span(6),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Match,
                depth: 0,
                label: None,
                span: span(7),
            },
            UirOp::BranchCond {
                kind: "match_arm".to_owned(),
                cond: "Some(v) if v > 0 && v < 10".to_owned(),
                is_guard: false,
                span: span(8),
            },
            UirOp::BranchCond {
                kind: "match_arm".to_owned(),
                cond: "None".to_owned(),
                is_guard: false,
                span: span(9),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Match,
                depth: 0,
                span: span(10),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::Closure,
                depth: 0,
                label: None,
                span: span(11),
            },
            UirOp::BranchCond {
                kind: "if".to_owned(),
                cond: "ok".to_owned(),
                is_guard: false,
                span: span(12),
            },
            UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: 1,
                label: None,
                span: span(12),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: 1,
                span: span(13),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Closure,
                depth: 0,
                span: span(14),
            },
        ];

        // except: cog +1, cyc +1, nesting 1
        // inner if: cog +(1+1)=2, cyc +1, max_nesting 2
        // match arm 1 (outer_nesting 0): cog +(1+0+1)=2, cyc +(1+1)=2
        // match arm 2 (outer_nesting 0): cog +(1+0)=1, cyc +1
        // closure: nesting 1 (no increment)
        // if in closure: cog +(1+1)=2, cyc +1
        // total: cog = 8, cyc = 1 + 1 + 1 + 2 + 1 + 1 = 7, max_nesting = 2
        assert_eq!(score_function_complexity(&ops), (8, 7, 2));
    }

    #[test]
    fn ten_thousand_deep_flat_ops_do_not_overflow_stack() {
        let depth: u32 = 10_000;
        let mut ops = Vec::with_capacity((depth as usize) * 2 + 1);
        let s = span(1);
        for d in 0..depth {
            ops.push(UirOp::ScopeEnter {
                kind: ScopeKind::If,
                depth: d,
                label: None,
                span: s.clone(),
            });
        }
        ops.push(UirOp::Return {
            expr: Some("42".to_owned()),
            span: s.clone(),
        });
        for d in (0..depth).rev() {
            ops.push(UirOp::ScopeExit {
                kind: ScopeKind::If,
                depth: d,
                span: s.clone(),
            });
        }

        let (cog, cyc, max_depth) = score_function_complexity(&ops);
        assert_eq!(max_depth, depth);
        assert_eq!(cyc, depth + 1);
        // Sum of (1 + k) for k in 0..10_000 = 10_000 * 10_001 / 2 = 50_005_000.
        assert_eq!(cog, 50_005_000);
    }

    #[test]
    fn body_hash_is_span_insensitive_and_framing_safe() {
        let a = vec![UirOp::BinOp {
            op: "ab".to_owned(),
            lhs: "c".to_owned(),
            rhs: "z".to_owned(),
            result_var: None,
            span: Span::synthetic("a.rs", 1),
        }];
        let a_moved = vec![UirOp::BinOp {
            op: "ab".to_owned(),
            lhs: "c".to_owned(),
            rhs: "z".to_owned(),
            result_var: None,
            span: Span::synthetic("b.rs", 999),
        }];
        let b = vec![UirOp::BinOp {
            op: "a".to_owned(),
            lhs: "bc".to_owned(),
            rhs: "z".to_owned(),
            result_var: None,
            span: Span::synthetic("a.rs", 1),
        }];

        assert_eq!(compute_body_hash(&a), compute_body_hash(&a_moved));
        assert_ne!(compute_body_hash(&a), compute_body_hash(&b));
        assert_eq!(compute_body_hash(&a).len(), 64);
    }

    #[test]
    fn apply_complexity_metrics_handles_invalid_ranges_and_top_level_ops() {
        let s = span(1);
        let mut module = UirModule {
            file_id: FileId(0),
            path: "test.rs".to_owned(),
            language: Language::Rust,
            sha256: ur_sha256::sha256_str("test"),
            sloc: 10,
            blank_lines: 0,
            comment_lines: 0,
            imports: Vec::new(),
            type_defs: Vec::new(),
            functions: vec![UirFunction {
                name: "bad_range".to_owned(),
                qualified_name: "test::bad_range".to_owned(),
                sym_id: SymId(0),
                file: "test.rs".to_owned(),
                language: Language::Rust,
                span: s.clone(),
                params: Vec::new(),
                return_type: None,
                is_async: false,
                is_public: true,
                is_test: false,
                is_method: false,
                parent_type: None,
                decorators: Vec::new(),
                cognitive_complexity: 99,
                cyclomatic_complexity: 99,
                max_nesting_depth: 99,
                sloc: 1,
                op_start: 5,
                op_end: 2,
                has_docstring: false,
                body_hash: "stale".to_owned(),
            }],
            ops: vec![
                UirOp::Suppression {
                    note: SuppressionNote {
                        kind: "allow".to_owned(),
                        rules: vec!["UR-001".to_owned()],
                        reason: None,
                        span: s.clone(),
                    },
                },
                UirOp::ScopeEnter {
                    kind: ScopeKind::If,
                    depth: 0,
                    label: None,
                    span: s.clone(),
                },
                UirOp::ScopeEnter {
                    kind: ScopeKind::Loop,
                    depth: 1,
                    label: None,
                    span: s.clone(),
                },
                UirOp::ScopeExit {
                    kind: ScopeKind::Loop,
                    depth: 1,
                    span: s.clone(),
                },
                UirOp::ScopeExit {
                    kind: ScopeKind::If,
                    depth: 0,
                    span: s,
                },
            ],
            suppressions: Vec::new(),
            diagnostics: Vec::new(),
            tokens: Vec::new(),
            max_nesting_depth: 0,
        };

        apply_complexity_metrics(&mut module);
        assert_eq!(module.functions[0].cognitive_complexity, 0);
        assert_eq!(module.functions[0].cyclomatic_complexity, 1);
        assert_eq!(module.functions[0].max_nesting_depth, 0);
        assert_eq!(module.functions[0].body_hash, compute_body_hash(&[]));
        assert_eq!(module.max_nesting_depth, 2);
    }
}
