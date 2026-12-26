//! Strictly iterative heap-stack Rust parser producing a flat [`UirModule`].
//!
//! All scope nesting (`mod`, `trait`, `impl`, `fn`, `if`, `else`, `loop`,
//! `match`, `unsafe`, and bare `{ ... }` blocks) lives on an explicit
//! `Vec<ScopeFrame>` on the heap, guaranteeing constant call-stack depth even
//! on 10,000-level nested torture files during both parsing and `Drop`.

use std::collections::BTreeMap;

use ur_core::{
    Language, NormalizedToken, ParseDiagnostic, ScopeKind, Severity, Span, SuppressionNote, SymId,
    TypeKind, UirFunction, UirImport, UirModule, UirOp, UirTypeDef,
};
use ur_lexer::{LexOutput, Token, TokenKind, compute_span};

use crate::expr::{self, ExprCtx, detect_branch_guard};
use crate::types_and_imports::{
    ParsedAttr, parse_attribute, parse_enum_variants, parse_fn_params, parse_impl_header,
    parse_struct_fields, parse_trait_bases, parse_type_kind, parse_use_tree, skip_generic_list,
    skip_visibility,
};
use crate::util::{
    MAX_EXPR_TEXT, extract_comment_suppression, file_id_from_path, find_matching_delim,
    format_tokens, is_ident, is_ident_like, is_kw, is_punct, is_resync_item_start,
    module_prefix_from_path, push_diag, span_between, tok_bytes, tok_text,
};

struct ScopeFrame {
    kind: FrameKind,
    scope_kind: ScopeKind,
    emitted_scope: bool,
    enters_unsafe: bool,
    enters_control: bool,
    is_test_context: bool,
    enter_span: Span,
}

enum FrameKind {
    Mod {
        pushed_mod_name: bool,
    },
    Trait {
        type_idx: usize,
        name: String,
    },
    Impl {
        type_idx: usize,
        parent_type: String,
        struct_idx: Option<usize>,
    },
    Function {
        func_idx: usize,
    },
    Block,
}

struct FnState {
    base_scope_depth: u32,
    is_test: bool,
    cognitive: u32,
    cyclomatic: u32,
    max_nesting: u32,
    control_nesting: u32,
    resource_vars: BTreeMap<String, usize>,
    last_sloc_line: u32,
    sloc: usize,
}

#[derive(Default)]
struct PendingModifiers {
    is_public: bool,
    is_async: bool,
    is_unsafe: bool,
    is_const: bool,
    is_extern: bool,
    has_doc: bool,
    is_test_attr: bool,
    is_cfg_test: bool,
    decorators: Vec<String>,
    start_pos: Option<usize>,
}

impl PendingModifiers {
    fn is_empty(&self) -> bool {
        !self.is_public
            && !self.is_async
            && !self.is_unsafe
            && !self.is_const
            && !self.is_extern
            && !self.has_doc
            && !self.is_test_attr
            && !self.is_cfg_test
            && self.decorators.is_empty()
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn mark_start(&mut self, pos: usize) {
        if self.start_pos.is_none() {
            self.start_pos = Some(pos);
        }
    }
}

struct Parser<'a> {
    file: &'a str,
    src: &'a [u8],
    tokens: Vec<Token>,
    doc_before: Vec<bool>,
    comment_supps: Vec<(usize, SuppressionNote)>,
    supp_cursor: usize,
    mod_prefix: String,
    mod_name_stack: Vec<String>,
    module_is_test: bool,
    next_sym_id: u32,

    imports: Vec<UirImport>,
    type_defs: Vec<UirTypeDef>,
    functions: Vec<UirFunction>,
    ops: Vec<UirOp>,
    suppressions: Vec<SuppressionNote>,
    diagnostics: Vec<ParseDiagnostic>,
    normalized_tokens: Vec<NormalizedToken>,

    frames: Vec<ScopeFrame>,
    fn_stack: Vec<FnState>,
    scope_depth: u32,
    max_nesting_depth: u32,
    unsafe_depth: u32,
    pos: usize,
}

/// Parses a Rust module from pre-lexed tokens into a flat [`UirModule`].
pub(crate) fn parse_module(rel_path: &str, src: &[u8], sha256: &str, lex: &LexOutput) -> UirModule {
    let mut parser = Parser::new(rel_path, src, lex);
    parser.run();

    UirModule {
        file_id: file_id_from_path(rel_path),
        path: rel_path.to_string(),
        language: Language::Rust,
        sha256: sha256.to_string(),
        sloc: lex.sloc,
        blank_lines: lex.blank_lines,
        comment_lines: lex.comment_lines,
        imports: parser.imports,
        type_defs: parser.type_defs,
        functions: parser.functions,
        ops: parser.ops,
        suppressions: parser.suppressions,
        diagnostics: parser.diagnostics,
        tokens: parser.normalized_tokens,
        max_nesting_depth: parser.max_nesting_depth,
    }
}

impl<'a> Parser<'a> {
    fn new(file: &'a str, src: &'a [u8], lex: &LexOutput) -> Self {
        let mut tokens = Vec::with_capacity(lex.tokens.len());
        let mut doc_before = Vec::with_capacity(lex.tokens.len());
        let mut normalized_tokens = Vec::with_capacity(lex.tokens.len());
        let mut comment_supps = Vec::new();
        let mut suppressions = Vec::new();
        let mut diagnostics = Vec::new();
        let mut pending_doc = false;

        for ld in &lex.diagnostics {
            let span = Span {
                file: file.to_string(),
                start_byte: ld.offset,
                end_byte: ld.offset.saturating_add(1),
                start_line: ld.line,
                start_col: ld.col,
                end_line: ld.line,
                end_col: ld.col.saturating_add(1),
            };
            push_diag(
                &mut diagnostics,
                file,
                span,
                Severity::Low,
                "LEX",
                ld.message.clone(),
            );
        }

        for tok in &lex.tokens {
            match tok.kind {
                TokenKind::DocComment => {
                    pending_doc = true;
                }
                TokenKind::Comment => {
                    if let Some(note) = extract_comment_suppression(file, src, tok) {
                        suppressions.push(note.clone());
                        comment_supps.push((tok.start, note));
                    }
                }
                TokenKind::Eof | TokenKind::Newline | TokenKind::Indent | TokenKind::Dedent => {}
                _ => {
                    let span = compute_span(file, src, tok);
                    normalized_tokens.push(NormalizedToken {
                        token: tok.text_lossy(src).into_owned(),
                        span,
                    });
                    tokens.push(*tok);
                    doc_before.push(pending_doc);
                    pending_doc = false;
                }
            }
        }

        Self {
            file,
            src,
            tokens,
            doc_before,
            comment_supps,
            supp_cursor: 0,
            mod_prefix: module_prefix_from_path(file),
            mod_name_stack: Vec::new(),
            module_is_test: false,
            next_sym_id: 1,
            imports: Vec::new(),
            type_defs: Vec::new(),
            functions: Vec::new(),
            ops: Vec::new(),
            suppressions,
            diagnostics,
            normalized_tokens,
            frames: Vec::new(),
            fn_stack: Vec::new(),
            scope_depth: 0,
            max_nesting_depth: 0,
            unsafe_depth: 0,
            pos: 0,
        }
    }

    fn alloc_sym_id(&mut self) -> SymId {
        let id = SymId(self.next_sym_id);
        self.next_sym_id = self.next_sym_id.saturating_add(1);
        id
    }

    fn current_qualified_prefix(&self, parent_type: Option<&str>) -> String {
        let mut parts = vec![self.mod_prefix.as_str()];
        for m in &self.mod_name_stack {
            parts.push(m.as_str());
        }
        if let Some(pt) = parent_type {
            if !pt.is_empty() {
                parts.push(pt);
            }
        }
        parts.join("::")
    }

    fn in_test_context(&self) -> bool {
        self.module_is_test || self.frames.iter().any(|f| f.is_test_context)
    }

    fn in_fn(&self) -> bool {
        !self.fn_stack.is_empty()
    }

    fn top_scope_is_match(&self) -> bool {
        self.frames
            .last()
            .is_some_and(|f| f.scope_kind == ScopeKind::Match)
    }

    fn flush_comment_suppressions(&mut self, up_to_byte: usize) {
        while let Some((offset, _)) = self.comment_supps.get(self.supp_cursor) {
            if *offset > up_to_byte {
                break;
            }
            let note = self.comment_supps[self.supp_cursor].1.clone();
            self.ops.push(UirOp::Suppression { note });
            self.supp_cursor = self.supp_cursor.saturating_add(1);
        }
    }

    fn flush_all_comment_suppressions(&mut self) {
        while self.supp_cursor < self.comment_supps.len() {
            let note = self.comment_supps[self.supp_cursor].1.clone();
            self.ops.push(UirOp::Suppression { note });
            self.supp_cursor = self.supp_cursor.saturating_add(1);
        }
    }

    fn record_fn_lines(&mut self, start: usize, end: usize) {
        if let Some(fn_state) = self.fn_stack.last_mut() {
            for tok in self.tokens.get(start..end).unwrap_or(&[]) {
                if tok.line != fn_state.last_sloc_line && tok.line > 0 {
                    fn_state.last_sloc_line = tok.line;
                    fn_state.sloc = fn_state.sloc.saturating_add(1);
                }
            }
        }
    }

    fn run(&mut self) {
        let mut mods = PendingModifiers::default();

        while self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos];
            self.flush_comment_suppressions(tok.start);
            self.record_fn_lines(self.pos, self.pos.saturating_add(1));

            // Carry doc-comment marker across attributes and declaration modifiers.
            if self.doc_before[self.pos] {
                mods.has_doc = true;
            }

            // Skip stray semicolons cleanly.
            if is_punct(&tok, self.src, b";") {
                mods.clear();
                self.pos = self.pos.saturating_add(1);
                continue;
            }

            // Closing brace pops the active scope frame (or recovers from unmatched `}`).
            if is_punct(&tok, self.src, b"}") {
                mods.clear();
                self.handle_close_brace(tok);
                self.pos = self.pos.saturating_add(1);
                continue;
            }

            // Attributes: `#[...]` and `#![...]`.
            if is_punct(&tok, self.src, b"#") {
                if let Some((attr, next_pos)) =
                    parse_attribute(&self.tokens, self.src, self.pos, self.file)
                {
                    self.apply_attribute(&mut mods, attr, self.pos);
                    self.pos = next_pos;
                    continue;
                }
                // Malformed `#` without `[...]`: record diagnostic and advance.
                push_diag(
                    &mut self.diagnostics,
                    self.file,
                    compute_span(self.file, self.src, &tok),
                    Severity::Medium,
                    "SYN",
                    "malformed attribute syntax",
                );
                self.pos = self.pos.saturating_add(1);
                continue;
            }

            // Visibility and item modifiers (`pub`, `async`, `unsafe`, `const`, `extern`, `default`).
            if self.try_consume_modifier(&mut mods) {
                continue;
            }

            // `extern ["ABI"] { ... }` block (after consuming `extern`).
            if mods.is_extern && is_punct(&tok, self.src, b"{") {
                let span = compute_span(self.file, self.src, &tok);
                self.frames.push(ScopeFrame {
                    kind: FrameKind::Mod {
                        pushed_mod_name: false,
                    },
                    scope_kind: ScopeKind::Module,
                    emitted_scope: false,
                    enters_unsafe: false,
                    enters_control: false,
                    is_test_context: self.in_test_context() || mods.is_cfg_test,
                    enter_span: span,
                });
                mods.clear();
                self.pos = self.pos.saturating_add(1);
                continue;
            }

            // `unsafe { ... }` block (NOT followed by `fn`, `trait`, or `impl`).
            if mods.is_unsafe && is_punct(&tok, self.src, b"{") {
                let span = compute_span(self.file, self.src, &tok);
                self.ops.push(UirOp::UnsafeOp {
                    kind: "unsafe_block".to_string(),
                    detail: String::new(),
                    span: span.clone(),
                });
                self.push_emitted_scope(
                    FrameKind::Block,
                    ScopeKind::Unsafe,
                    true,
                    false,
                    false,
                    span,
                );
                mods.clear();
                self.pos = self.pos.saturating_add(1);
                continue;
            }

            // Item keywords allowed at module, trait, impl, or function scope.
            let kw = if tok.kind == TokenKind::Keyword {
                Some(tok_bytes(&tok, self.src))
            } else {
                None
            };

            match kw {
                Some(b"use") => {
                    self.parse_use_decl(&mods);
                    mods.clear();
                    continue;
                }
                Some(b"mod") => {
                    self.parse_mod_decl(&mods);
                    mods.clear();
                    continue;
                }
                Some(b"struct") => {
                    self.parse_struct_decl(&mods);
                    mods.clear();
                    continue;
                }
                Some(b"enum") => {
                    self.parse_enum_decl(&mods);
                    mods.clear();
                    continue;
                }
                Some(b"trait") => {
                    self.parse_trait_decl(&mods);
                    mods.clear();
                    continue;
                }
                Some(b"impl") => {
                    self.parse_impl_decl(&mods);
                    mods.clear();
                    continue;
                }
                Some(b"fn") => {
                    self.parse_fn_decl(&mods);
                    mods.clear();
                    continue;
                }
                Some(b"static") => {
                    self.parse_static_decl();
                    mods.clear();
                    continue;
                }
                Some(b"type") => {
                    self.skip_item_to_semi();
                    mods.clear();
                    continue;
                }
                _ => {}
            }

            // Discard pending declaration modifiers if they do not precede an item.
            if !mods.is_empty() && !self.in_fn() && !matches!(kw, Some(b"where")) {
                mods.clear();
            }

            // Match arm handling inside `match expr { pat [if guard] => body }`.
            if self.top_scope_is_match() {
                mods.clear();
                self.parse_match_arm();
                continue;
            }

            // Control-flow blocks and bare `{ ... }` blocks inside functions (or anywhere).
            if is_punct(&tok, self.src, b"{") {
                mods.clear();
                let span = compute_span(self.file, self.src, &tok);
                self.push_emitted_scope(
                    FrameKind::Block,
                    ScopeKind::Block,
                    false,
                    false,
                    false,
                    span,
                );
                self.pos = self.pos.saturating_add(1);
                continue;
            }

            if self.in_fn() {
                mods.clear();
                if self.try_parse_control_header() {
                    continue;
                }
                self.parse_statement();
                continue;
            }

            // Unrecognized top-level token or macro invocation outside a function (e.g., `macro_rules!` or `const`).
            if matches!(kw, Some(b"const")) {
                self.skip_item_to_semi();
                mods.clear();
                continue;
            }
            if is_ident_like(&tok)
                && self
                    .tokens
                    .get(self.pos.saturating_add(1))
                    .is_some_and(|t| is_punct(t, self.src, b"!"))
            {
                self.skip_macro_invocation();
                mods.clear();
                continue;
            }

            // Record diagnostic for stray unexpected token outside a function and resync.
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &tok),
                Severity::Medium,
                "SYN",
                format!("unexpected token `{}`", tok_text(&tok, self.src)),
            );
            mods.clear();
            self.resync_after_error();
        }

        // Flush any trailing comment suppressions and close all remaining open frames cleanly.
        self.flush_all_comment_suppressions();
        self.unwind_unclosed_frames();
    }

    fn apply_attribute(&mut self, mods: &mut PendingModifiers, attr: ParsedAttr, attr_pos: usize) {
        if let Some(note) = attr.suppression {
            self.suppressions.push(note.clone());
            self.ops.push(UirOp::Suppression { note });
        }
        if attr.is_inner {
            if attr.is_cfg_test {
                if let Some(top) = self.frames.last_mut() {
                    top.is_test_context = true;
                } else {
                    self.module_is_test = true;
                }
            }
            return;
        }
        mods.mark_start(attr_pos);
        if attr.is_test {
            mods.is_test_attr = true;
        }
        if attr.is_cfg_test {
            mods.is_cfg_test = true;
        }
        mods.decorators.push(attr.raw);
    }

    fn try_consume_modifier(&mut self, mods: &mut PendingModifiers) -> bool {
        let tok = self.tokens[self.pos];
        if tok.kind != TokenKind::Keyword {
            return false;
        }
        match tok_bytes(&tok, self.src) {
            b"pub" => {
                mods.mark_start(self.pos);
                let (is_pub, next_pos) = skip_visibility(&self.tokens, self.src, self.pos);
                mods.is_public = is_pub;
                self.pos = next_pos;
                true
            }
            b"async" => {
                // Only treat `async` as a modifier before `fn` or `unsafe fn`;
                // inside a function `async { ... }` or `async move { ... }` is an expression!
                let next = self.tokens.get(self.pos.saturating_add(1));
                let is_fn_mod = next
                    .is_some_and(|t| is_kw(t, self.src, b"fn") || is_kw(t, self.src, b"unsafe"));
                if is_fn_mod {
                    mods.mark_start(self.pos);
                    mods.is_async = true;
                    self.pos = self.pos.saturating_add(1);
                    true
                } else {
                    false
                }
            }
            b"unsafe" => {
                mods.mark_start(self.pos);
                mods.is_unsafe = true;
                self.pos = self.pos.saturating_add(1);
                true
            }
            b"const" => {
                let next = self.tokens.get(self.pos.saturating_add(1));
                if next.is_some_and(|t| is_kw(t, self.src, b"fn") || is_kw(t, self.src, b"unsafe"))
                {
                    mods.mark_start(self.pos);
                    mods.is_const = true;
                    self.pos = self.pos.saturating_add(1);
                    true
                } else {
                    false
                }
            }
            b"extern" => {
                mods.mark_start(self.pos);
                mods.is_extern = true;
                self.pos = self.pos.saturating_add(1);
                // Optional ABI literal, e.g., `extern "C"`.
                if self
                    .tokens
                    .get(self.pos)
                    .is_some_and(|t| t.kind == TokenKind::StringLit)
                {
                    self.pos = self.pos.saturating_add(1);
                }
                true
            }
            _ => false,
        }
    }

    fn push_emitted_scope(
        &mut self,
        kind: FrameKind,
        scope_kind: ScopeKind,
        enters_unsafe: bool,
        enters_control: bool,
        is_test_context: bool,
        enter_span: Span,
    ) {
        let depth = self.scope_depth;
        self.scope_depth = self.scope_depth.saturating_add(1);
        self.max_nesting_depth = self.max_nesting_depth.max(self.scope_depth);
        if enters_unsafe {
            self.unsafe_depth = self.unsafe_depth.saturating_add(1);
        }
        if let Some(fn_state) = self.fn_stack.last_mut() {
            if enters_control {
                fn_state.control_nesting = fn_state.control_nesting.saturating_add(1);
            }
            let rel = self.scope_depth.saturating_sub(fn_state.base_scope_depth);
            fn_state.max_nesting = fn_state.max_nesting.max(rel);
        }

        self.ops.push(UirOp::ScopeEnter {
            kind: scope_kind,
            depth,
            label: None,
            span: enter_span.clone(),
        });
        self.frames.push(ScopeFrame {
            kind,
            scope_kind,
            emitted_scope: true,
            enters_unsafe,
            enters_control,
            is_test_context,
            enter_span,
        });
    }

    fn handle_close_brace(&mut self, close_tok: Token) {
        let Some(frame) = self.frames.pop() else {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &close_tok),
                Severity::Medium,
                "SYN",
                "unmatched closing brace `}`",
            );
            return;
        };

        let close_span = compute_span(self.file, self.src, &close_tok);
        self.finish_frame(frame, close_span);
    }

    fn finish_frame(&mut self, frame: ScopeFrame, close_span: Span) {
        if frame.enters_unsafe {
            self.unsafe_depth = self.unsafe_depth.saturating_sub(1);
        }
        if frame.emitted_scope {
            self.scope_depth = self.scope_depth.saturating_sub(1);
            self.ops.push(UirOp::ScopeExit {
                kind: frame.scope_kind,
                depth: self.scope_depth,
                span: close_span.clone(),
            });
        }

        match frame.kind {
            FrameKind::Mod { pushed_mod_name } => {
                if pushed_mod_name {
                    self.mod_name_stack.pop();
                }
            }
            FrameKind::Trait { type_idx, .. } | FrameKind::Impl { type_idx, .. } => {
                if let Some(td) = self.type_defs.get_mut(type_idx) {
                    extend_span(&mut td.span, &close_span);
                }
            }
            FrameKind::Function { func_idx } => {
                if let Some(fn_state) = self.fn_stack.pop() {
                    if let Some(func) = self.functions.get_mut(func_idx) {
                        func.op_end = self.ops.len();
                        func.cognitive_complexity = fn_state.cognitive;
                        func.cyclomatic_complexity = fn_state.cyclomatic;
                        func.max_nesting_depth = fn_state.max_nesting;
                        func.sloc = fn_state.sloc.max(1);
                        extend_span(&mut func.span, &close_span);
                    }
                }
            }
            FrameKind::Block => {
                if frame.enters_control {
                    if let Some(fn_state) = self.fn_stack.last_mut() {
                        fn_state.control_nesting = fn_state.control_nesting.saturating_sub(1);
                    }
                }
            }
        }
    }

    fn unwind_unclosed_frames(&mut self) {
        let eof_span = if let Some(last) = self.tokens.last() {
            compute_span(self.file, self.src, last)
        } else {
            Span::synthetic(self.file, 1)
        };
        while let Some(frame) = self.frames.pop() {
            if frame.emitted_scope {
                push_diag(
                    &mut self.diagnostics,
                    self.file,
                    frame.enter_span.clone(),
                    Severity::Medium,
                    "SYN",
                    format!(
                        "unclosed {} scope at end of file",
                        frame.scope_kind.as_str()
                    ),
                );
            }
            self.finish_frame(frame, eof_span.clone());
        }
    }

    fn parse_use_decl(&mut self, mods: &PendingModifiers) {
        let start_pos = mods.start_pos.unwrap_or(self.pos);
        let tree_start = self.pos.saturating_add(1);
        let mut i = tree_start;
        let mut brace_depth: usize = 0;

        while i < self.tokens.len() {
            let tok = &self.tokens[i];
            if is_punct(tok, self.src, b"{") {
                brace_depth = brace_depth.saturating_add(1);
            } else if is_punct(tok, self.src, b"}") {
                if brace_depth == 0 {
                    break;
                }
                brace_depth = brace_depth.saturating_sub(1);
            } else if is_punct(tok, self.src, b";") && brace_depth == 0 {
                break;
            }
            i = i.saturating_add(1);
        }

        let end_tok_idx = if i < self.tokens.len() && is_punct(&self.tokens[i], self.src, b";") {
            i
        } else {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &self.tokens[self.pos]),
                Severity::Medium,
                "SYN",
                "missing `;` after `use` declaration",
            );
            i.saturating_sub(1).max(self.pos)
        };

        let raw = format_tokens(
            self.tokens.get(start_pos..=end_tok_idx).unwrap_or(&[]),
            self.src,
            MAX_EXPR_TEXT,
        );
        let span = span_between(
            self.file,
            self.src,
            &self.tokens[start_pos],
            &self.tokens[end_tok_idx],
        );
        let tree = self.tokens.get(tree_start..i).unwrap_or(&[]);
        self.imports
            .extend(parse_use_tree(tree, self.src, raw, span));

        self.pos = if i < self.tokens.len() && is_punct(&self.tokens[i], self.src, b";") {
            i.saturating_add(1)
        } else {
            i
        };
    }

    fn parse_mod_decl(&mut self, mods: &PendingModifiers) {
        let start_pos = mods.start_pos.unwrap_or(self.pos);
        let name_pos = self.pos.saturating_add(1);
        let Some(name_tok) = self.tokens.get(name_pos).copied() else {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &self.tokens[self.pos]),
                Severity::Medium,
                "SYN",
                "expected module name after `mod`",
            );
            self.pos = self.pos.saturating_add(1);
            return;
        };
        if !is_ident_like(&name_tok) {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &name_tok),
                Severity::Medium,
                "SYN",
                "expected module identifier after `mod`",
            );
            self.resync_after_error();
            return;
        }
        let mod_name = tok_text(&name_tok, self.src);
        let next_pos = name_pos.saturating_add(1);

        if let Some(delim) = self.tokens.get(next_pos).copied() {
            if is_punct(&delim, self.src, b";") {
                let raw = format_tokens(
                    self.tokens.get(start_pos..=next_pos).unwrap_or(&[]),
                    self.src,
                    MAX_EXPR_TEXT,
                );
                let span = span_between(self.file, self.src, &self.tokens[start_pos], &delim);
                self.imports.push(UirImport {
                    raw,
                    module: mod_name.clone(),
                    items: vec![mod_name],
                    alias: None,
                    is_wildcard: false,
                    is_relative: true,
                    span,
                });
                self.pos = next_pos.saturating_add(1);
                return;
            }
            if is_punct(&delim, self.src, b"{") {
                let is_test = self.in_test_context() || mods.is_cfg_test;
                let span = span_between(self.file, self.src, &self.tokens[start_pos], &delim);
                self.mod_name_stack.push(mod_name);
                self.frames.push(ScopeFrame {
                    kind: FrameKind::Mod {
                        pushed_mod_name: true,
                    },
                    scope_kind: ScopeKind::Module,
                    emitted_scope: false,
                    enters_unsafe: false,
                    enters_control: false,
                    is_test_context: is_test,
                    enter_span: span,
                });
                self.pos = next_pos.saturating_add(1);
                return;
            }
        }

        push_diag(
            &mut self.diagnostics,
            self.file,
            compute_span(self.file, self.src, &name_tok),
            Severity::Medium,
            "SYN",
            "expected `;` or `{` after module declaration",
        );
        self.resync_after_error();
    }

    fn parse_struct_decl(&mut self, mods: &PendingModifiers) {
        let start_pos = mods.start_pos.unwrap_or(self.pos);
        let name_pos = self.pos.saturating_add(1);
        let Some(name_tok) = self.tokens.get(name_pos).copied() else {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &self.tokens[self.pos]),
                Severity::Medium,
                "SYN",
                "expected struct name",
            );
            self.pos = self.pos.saturating_add(1);
            return;
        };
        if !is_ident(&name_tok) {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &name_tok),
                Severity::Medium,
                "SYN",
                "expected struct identifier",
            );
            self.resync_after_error();
            return;
        }

        let name = tok_text(&name_tok, self.src);
        let mut i = skip_generic_list(&self.tokens, self.src, name_pos.saturating_add(1));
        let mut fields = Vec::new();
        let mut end_pos = name_pos;

        // Tuple struct: `struct Foo(A, B) [where ...] ;`.
        if self
            .tokens
            .get(i)
            .is_some_and(|t| is_punct(t, self.src, b"("))
        {
            if let Some(close) = find_matching_delim(&self.tokens, self.src, i) {
                let parts = crate::types_and_imports::split_top_level_commas(
                    &self.tokens,
                    self.src,
                    i.saturating_add(1),
                    close,
                );
                fields = (0..parts.len()).map(|idx| idx.to_string()).collect();
                i = close.saturating_add(1);
                end_pos = close;
            }
        }

        // Skip optional `where` clause to `{` or `;`.
        while i < self.tokens.len()
            && !is_punct(&self.tokens[i], self.src, b"{")
            && !is_punct(&self.tokens[i], self.src, b";")
        {
            i = i.saturating_add(1);
        }

        if let Some(delim) = self.tokens.get(i).copied() {
            if is_punct(&delim, self.src, b"{") {
                if let Some(close) = find_matching_delim(&self.tokens, self.src, i) {
                    fields =
                        parse_struct_fields(&self.tokens, self.src, i.saturating_add(1), close);
                    end_pos = close;
                    self.pos = close.saturating_add(1);
                } else {
                    push_diag(
                        &mut self.diagnostics,
                        self.file,
                        compute_span(self.file, self.src, &delim),
                        Severity::Medium,
                        "SYN",
                        "unclosed struct body",
                    );
                    end_pos = i;
                    self.pos = i.saturating_add(1);
                }
            } else {
                end_pos = i;
                self.pos = i.saturating_add(1);
            }
        } else {
            self.pos = i;
        }

        let span = span_between(
            self.file,
            self.src,
            &self.tokens[start_pos],
            &self.tokens[end_pos.min(self.tokens.len().saturating_sub(1))],
        );
        let qualified_name = format!("{}::{name}", self.current_qualified_prefix(None));
        let sym_id = self.alloc_sym_id();
        self.type_defs.push(UirTypeDef {
            name,
            qualified_name,
            sym_id,
            kind: "struct".to_string(),
            bases: Vec::new(),
            fields,
            methods: Vec::new(),
            decorators: mods.decorators.clone(),
            is_public: mods.is_public,
            span,
        });
    }

    fn parse_enum_decl(&mut self, mods: &PendingModifiers) {
        let start_pos = mods.start_pos.unwrap_or(self.pos);
        let name_pos = self.pos.saturating_add(1);
        let Some(name_tok) = self.tokens.get(name_pos).copied() else {
            self.pos = self.pos.saturating_add(1);
            return;
        };
        if !is_ident(&name_tok) {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &name_tok),
                Severity::Medium,
                "SYN",
                "expected enum identifier",
            );
            self.resync_after_error();
            return;
        }

        let name = tok_text(&name_tok, self.src);
        let mut i = skip_generic_list(&self.tokens, self.src, name_pos.saturating_add(1));
        while i < self.tokens.len()
            && !is_punct(&self.tokens[i], self.src, b"{")
            && !is_punct(&self.tokens[i], self.src, b";")
        {
            i = i.saturating_add(1);
        }

        let mut variants = Vec::new();
        let mut end_pos = name_pos;
        if let Some(delim) = self.tokens.get(i).copied() {
            if is_punct(&delim, self.src, b"{") {
                if let Some(close) = find_matching_delim(&self.tokens, self.src, i) {
                    variants =
                        parse_enum_variants(&self.tokens, self.src, i.saturating_add(1), close);
                    end_pos = close;
                    self.pos = close.saturating_add(1);
                } else {
                    push_diag(
                        &mut self.diagnostics,
                        self.file,
                        compute_span(self.file, self.src, &delim),
                        Severity::Medium,
                        "SYN",
                        "unclosed enum body",
                    );
                    self.pos = i.saturating_add(1);
                }
            } else {
                end_pos = i;
                self.pos = i.saturating_add(1);
            }
        } else {
            self.pos = i;
        }

        let span = span_between(
            self.file,
            self.src,
            &self.tokens[start_pos],
            &self.tokens[end_pos.min(self.tokens.len().saturating_sub(1))],
        );
        let qualified_name = format!("{}::{name}", self.current_qualified_prefix(None));
        let sym_id = self.alloc_sym_id();
        self.type_defs.push(UirTypeDef {
            name,
            qualified_name,
            sym_id,
            kind: "enum".to_string(),
            bases: Vec::new(),
            fields: variants,
            methods: Vec::new(),
            decorators: mods.decorators.clone(),
            is_public: mods.is_public,
            span,
        });
    }

    fn parse_trait_decl(&mut self, mods: &PendingModifiers) {
        let start_pos = mods.start_pos.unwrap_or(self.pos);
        let name_pos = self.pos.saturating_add(1);
        let Some(name_tok) = self.tokens.get(name_pos).copied() else {
            self.pos = self.pos.saturating_add(1);
            return;
        };
        if !is_ident(&name_tok) {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &name_tok),
                Severity::Medium,
                "SYN",
                "expected trait identifier",
            );
            self.resync_after_error();
            return;
        }

        let name = tok_text(&name_tok, self.src);
        let mut i = skip_generic_list(&self.tokens, self.src, name_pos.saturating_add(1));
        let mut bases = Vec::new();
        if self
            .tokens
            .get(i)
            .is_some_and(|t| is_punct(t, self.src, b":"))
        {
            let bases_start = i.saturating_add(1);
            let mut bases_end = bases_start;
            while bases_end < self.tokens.len()
                && !is_punct(&self.tokens[bases_end], self.src, b"{")
                && !is_punct(&self.tokens[bases_end], self.src, b";")
                && !is_kw(&self.tokens[bases_end], self.src, b"where")
            {
                bases_end = bases_end.saturating_add(1);
            }
            bases = parse_trait_bases(&self.tokens, self.src, bases_start, bases_end);
            i = bases_end;
        }

        while i < self.tokens.len()
            && !is_punct(&self.tokens[i], self.src, b"{")
            && !is_punct(&self.tokens[i], self.src, b";")
        {
            i = i.saturating_add(1);
        }

        let span = span_between(
            self.file,
            self.src,
            &self.tokens[start_pos],
            &self.tokens[i.min(self.tokens.len().saturating_sub(1))],
        );
        let qualified_name = format!("{}::{name}", self.current_qualified_prefix(None));
        let sym_id = self.alloc_sym_id();
        let type_idx = self.type_defs.len();
        self.type_defs.push(UirTypeDef {
            name: name.clone(),
            qualified_name,
            sym_id,
            kind: "trait".to_string(),
            bases,
            fields: Vec::new(),
            methods: Vec::new(),
            decorators: mods.decorators.clone(),
            is_public: mods.is_public,
            span: span.clone(),
        });

        if self
            .tokens
            .get(i)
            .is_some_and(|t| is_punct(t, self.src, b"{"))
        {
            self.push_emitted_scope(
                FrameKind::Trait { type_idx, name },
                ScopeKind::Trait,
                mods.is_unsafe,
                false,
                self.in_test_context() || mods.is_cfg_test,
                span,
            );
            self.pos = i.saturating_add(1);
        } else {
            self.pos = i.saturating_add(1).min(self.tokens.len());
        }
    }

    fn parse_impl_decl(&mut self, mods: &PendingModifiers) {
        let start_pos = mods.start_pos.unwrap_or(self.pos);
        let hdr_start = self.pos.saturating_add(1);
        let mut i = hdr_start;
        while i < self.tokens.len()
            && !is_punct(&self.tokens[i], self.src, b"{")
            && !is_punct(&self.tokens[i], self.src, b";")
        {
            i = i.saturating_add(1);
        }
        let header_slice = self.tokens.get(hdr_start..i).unwrap_or(&[]);
        let header = parse_impl_header(header_slice, self.src);
        if header.parent_type.is_empty() {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &self.tokens[self.pos]),
                Severity::Medium,
                "SYN",
                "malformed `impl` header",
            );
            self.resync_after_error();
            return;
        }

        // Mirror trait bases and methods onto a matching same-file struct/enum definition.
        let struct_idx = self.type_defs.iter().position(|td| {
            matches!(td.kind.as_str(), "struct" | "enum") && td.name == header.parent_type
        });
        let bases = if let Some(tr) = &header.trait_name {
            if let Some(si) = struct_idx {
                if !self.type_defs[si].bases.contains(tr) {
                    self.type_defs[si].bases.push(tr.clone());
                }
            }
            vec![tr.clone()]
        } else {
            Vec::new()
        };

        let span = span_between(
            self.file,
            self.src,
            &self.tokens[start_pos],
            &self.tokens[i.min(self.tokens.len().saturating_sub(1))],
        );
        let qualified_name = format!(
            "{}::{}",
            self.current_qualified_prefix(None),
            header.parent_type
        );
        let sym_id = self.alloc_sym_id();
        let type_idx = self.type_defs.len();
        self.type_defs.push(UirTypeDef {
            name: header.parent_type.clone(),
            qualified_name,
            sym_id,
            kind: "impl".to_string(),
            bases,
            fields: Vec::new(),
            methods: Vec::new(),
            decorators: mods.decorators.clone(),
            is_public: mods.is_public,
            span: span.clone(),
        });

        if self
            .tokens
            .get(i)
            .is_some_and(|t| is_punct(t, self.src, b"{"))
        {
            self.push_emitted_scope(
                FrameKind::Impl {
                    type_idx,
                    parent_type: header.parent_type,
                    struct_idx,
                },
                ScopeKind::Impl,
                mods.is_unsafe,
                false,
                self.in_test_context() || mods.is_cfg_test,
                span,
            );
            self.pos = i.saturating_add(1);
        } else {
            self.pos = i.saturating_add(1).min(self.tokens.len());
        }
    }

    fn parse_fn_decl(&mut self, mods: &PendingModifiers) {
        let start_pos = mods.start_pos.unwrap_or(self.pos);
        let name_pos = self.pos.saturating_add(1);
        let Some(name_tok) = self.tokens.get(name_pos).copied() else {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &self.tokens[self.pos]),
                Severity::Medium,
                "SYN",
                "expected function name after `fn`",
            );
            self.pos = self.pos.saturating_add(1);
            return;
        };
        if !is_ident(&name_tok) {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &name_tok),
                Severity::Medium,
                "SYN",
                "expected function identifier after `fn`",
            );
            self.resync_after_error();
            return;
        }

        let name = tok_text(&name_tok, self.src);
        let mut i = skip_generic_list(&self.tokens, self.src, name_pos.saturating_add(1));

        let params = if self
            .tokens
            .get(i)
            .is_some_and(|t| is_punct(t, self.src, b"("))
        {
            if let Some(close_paren) = find_matching_delim(&self.tokens, self.src, i) {
                let parsed = parse_fn_params(&self.tokens, self.src, i, close_paren, self.file);
                i = close_paren.saturating_add(1);
                parsed
            } else {
                push_diag(
                    &mut self.diagnostics,
                    self.file,
                    compute_span(self.file, self.src, &self.tokens[i]),
                    Severity::Medium,
                    "SYN",
                    format!("unclosed parameter list for function `{name}`"),
                );
                self.resync_after_error();
                return;
            }
        } else {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &name_tok),
                Severity::Medium,
                "SYN",
                format!("expected `(` after function name `{name}`"),
            );
            self.resync_after_error();
            return;
        };

        // Optional return type: `-> Type` (handles `&'static str`, `Option<T>`, `Result<T, E>`).
        let mut return_type: Option<TypeKind> = None;
        if self
            .tokens
            .get(i)
            .is_some_and(|t| is_punct(t, self.src, b"->"))
        {
            let ret_start = i.saturating_add(1);
            let mut ret_end = ret_start;
            let mut paren: usize = 0;
            let mut bracket: usize = 0;
            let mut angle: usize = 0;
            while ret_end < self.tokens.len() {
                let t = &self.tokens[ret_end];
                if t.kind == TokenKind::Punct {
                    match t.slice(self.src) {
                        b"(" => paren = paren.saturating_add(1),
                        b")" => paren = paren.saturating_sub(1),
                        b"[" => bracket = bracket.saturating_add(1),
                        b"]" => bracket = bracket.saturating_sub(1),
                        b"<" => angle = angle.saturating_add(1),
                        b">" => angle = angle.saturating_sub(1),
                        b">>" => angle = angle.saturating_sub(2),
                        b"{" | b";" if paren == 0 && bracket == 0 && angle == 0 => break,
                        _ => {}
                    }
                } else if paren == 0 && bracket == 0 && angle == 0 && is_kw(t, self.src, b"where") {
                    break;
                }
                ret_end = ret_end.saturating_add(1);
            }
            let ret_slice = self.tokens.get(ret_start..ret_end).unwrap_or(&[]);
            if !ret_slice.is_empty() {
                return_type = Some(parse_type_kind(ret_slice, self.src));
            }
            i = ret_end;
        }

        // Skip optional `where` clause up to `{` or `;`.
        while i < self.tokens.len()
            && !is_punct(&self.tokens[i], self.src, b"{")
            && !is_punct(&self.tokens[i], self.src, b";")
        {
            i = i.saturating_add(1);
        }

        // Determine method ownership only when directly inside a `Trait` or `Impl` frame.
        let (is_method, parent_type) = match self.frames.last().map(|f| &f.kind) {
            Some(FrameKind::Trait {
                type_idx,
                name: tr_name,
            }) => {
                if let Some(td) = self.type_defs.get_mut(*type_idx) {
                    if !td.methods.contains(&name) {
                        td.methods.push(name.clone());
                    }
                }
                (true, Some(tr_name.clone()))
            }
            Some(FrameKind::Impl {
                type_idx,
                parent_type,
                struct_idx,
            }) => {
                if let Some(td) = self.type_defs.get_mut(*type_idx) {
                    if !td.methods.contains(&name) {
                        td.methods.push(name.clone());
                    }
                }
                if let Some(si) = *struct_idx {
                    if let Some(td) = self.type_defs.get_mut(si) {
                        if !td.methods.contains(&name) {
                            td.methods.push(name.clone());
                        }
                    }
                }
                (true, Some(parent_type.clone()))
            }
            _ => (false, None),
        };

        let is_test = self.in_test_context() || mods.is_test_attr || mods.is_cfg_test;
        let qualified_name = format!(
            "{}::{name}",
            self.current_qualified_prefix(parent_type.as_deref())
        );
        let sym_id = self.alloc_sym_id();
        let header_end = i.min(self.tokens.len().saturating_sub(1));
        let span = span_between(
            self.file,
            self.src,
            &self.tokens[start_pos],
            &self.tokens[header_end],
        );
        let func_idx = self.functions.len();
        let op_start = self.ops.len();

        self.functions.push(UirFunction {
            name: name.clone(),
            qualified_name,
            sym_id,
            file: self.file.to_string(),
            language: Language::Rust,
            span: span.clone(),
            params,
            return_type,
            is_async: mods.is_async,
            is_public: mods.is_public,
            is_test,
            is_method,
            parent_type,
            decorators: mods.decorators.clone(),
            cognitive_complexity: 0,
            cyclomatic_complexity: 1,
            max_nesting_depth: 0,
            sloc: 1,
            op_start,
            op_end: op_start,
            has_docstring: mods.has_doc,
            body_hash: String::new(),
        });

        if self
            .tokens
            .get(i)
            .is_some_and(|t| is_punct(t, self.src, b"{"))
        {
            let base_depth = self.scope_depth.saturating_add(1);
            let fn_start_line = self.tokens[start_pos].line;
            self.push_emitted_scope(
                FrameKind::Function { func_idx },
                ScopeKind::Function,
                mods.is_unsafe,
                false,
                is_test,
                span.clone(),
            );
            self.fn_stack.push(FnState {
                base_scope_depth: base_depth,
                is_test,
                cognitive: 0,
                cyclomatic: 1,
                max_nesting: 0,
                control_nesting: 0,
                resource_vars: BTreeMap::new(),
                last_sloc_line: fn_start_line,
                sloc: 1,
            });
            if mods.is_unsafe {
                self.ops.push(UirOp::UnsafeOp {
                    kind: "unsafe_fn".to_string(),
                    detail: name,
                    span,
                });
            }
            self.pos = i.saturating_add(1);
        } else if self
            .tokens
            .get(i)
            .is_some_and(|t| is_punct(t, self.src, b";"))
        {
            self.pos = i.saturating_add(1);
        } else {
            push_diag(
                &mut self.diagnostics,
                self.file,
                compute_span(self.file, self.src, &name_tok),
                Severity::Medium,
                "SYN",
                format!("expected `{{` or `;` after function `{name}`"),
            );
            self.pos = i;
        }
    }

    fn parse_static_decl(&mut self) {
        let start_pos = self.pos;
        let mut i = self.pos.saturating_add(1);
        let is_mut = if self
            .tokens
            .get(i)
            .is_some_and(|t| is_kw(t, self.src, b"mut"))
        {
            i = i.saturating_add(1);
            true
        } else {
            false
        };
        let target_name = self
            .tokens
            .get(i)
            .filter(|t| is_ident(t))
            .map(|t| tok_text(t, self.src));

        let mut eq_pos: Option<usize> = None;
        let mut brace_depth: usize = 0;
        let mut paren_depth: usize = 0;
        let mut scan = i;
        while scan < self.tokens.len() {
            let t = &self.tokens[scan];
            if is_punct(t, self.src, b"{") {
                brace_depth = brace_depth.saturating_add(1);
            } else if is_punct(t, self.src, b"}") {
                if brace_depth == 0 {
                    break;
                }
                brace_depth = brace_depth.saturating_sub(1);
            } else if is_punct(t, self.src, b"(") {
                paren_depth = paren_depth.saturating_add(1);
            } else if is_punct(t, self.src, b")") {
                paren_depth = paren_depth.saturating_sub(1);
            } else if brace_depth == 0 && paren_depth == 0 {
                if is_punct(t, self.src, b"=") && eq_pos.is_none() {
                    eq_pos = Some(scan);
                } else if is_punct(t, self.src, b";") {
                    break;
                }
            }
            scan = scan.saturating_add(1);
        }

        if is_mut {
            if let Some(target) = target_name {
                let end_idx = scan.min(self.tokens.len().saturating_sub(1));
                let span = span_between(
                    self.file,
                    self.src,
                    &self.tokens[start_pos],
                    &self.tokens[end_idx],
                );
                self.ops.push(UirOp::GlobalMut {
                    target,
                    kind: "static_mut".to_string(),
                    span,
                });
            }
        }

        if let Some(ep) = eq_pos {
            let rhs_start = ep.saturating_add(1);
            if rhs_start < scan {
                let slice = self.tokens.get(rhs_start..scan).unwrap_or(&[]);
                let in_test = self.fn_stack.last().is_some_and(|f| f.is_test);
                let mut dummy_res = BTreeMap::new();
                let mut dummy_cog: u32 = 0;
                let mut dummy_cyc: u32 = 0;
                let mut dummy_ctrl: u32 = 0;
                let mut expr_max = self.max_nesting_depth;
                let mut ctx = ExprCtx {
                    file: self.file,
                    src: self.src,
                    ops: &mut self.ops,
                    resource_vars: &mut dummy_res,
                    in_test_fn: in_test,
                    scope_depth: &mut self.scope_depth,
                    max_nesting: &mut expr_max,
                    unsafe_depth: &mut self.unsafe_depth,
                    cognitive: &mut dummy_cog,
                    cyclomatic: &mut dummy_cyc,
                    control_nesting: &mut dummy_ctrl,
                };
                expr::analyze_expression(&mut ctx, slice, None);
                self.max_nesting_depth = self.max_nesting_depth.max(expr_max);
            }
        }

        self.record_fn_lines(start_pos, scan.min(self.tokens.len()));
        self.pos = if scan < self.tokens.len() && is_punct(&self.tokens[scan], self.src, b";") {
            scan.saturating_add(1)
        } else {
            scan
        };
    }

    fn try_parse_control_header(&mut self) -> bool {
        let tok = self.tokens[self.pos];
        if tok.kind != TokenKind::Keyword {
            return false;
        }
        let kw = tok_bytes(&tok, self.src);
        if !matches!(kw, b"if" | b"else" | b"while" | b"for" | b"loop" | b"match") {
            return false;
        }

        // `else if ... {` or `else {`.
        let (effective_kw, is_else_if) = if kw == b"else" {
            let next = self.tokens.get(self.pos.saturating_add(1));
            if next.is_some_and(|t| is_kw(t, self.src, b"if")) {
                self.pos = self.pos.saturating_add(1);
                (b"if".as_slice(), true)
            } else if next.is_some_and(|t| is_punct(t, self.src, b"{")) {
                let open = self.pos.saturating_add(1);
                let span = span_between(self.file, self.src, &tok, &self.tokens[open]);
                if let Some(fn_state) = self.fn_stack.last_mut() {
                    fn_state.cognitive = fn_state.cognitive.saturating_add(1);
                }
                self.push_emitted_scope(
                    FrameKind::Block,
                    ScopeKind::Else,
                    false,
                    true,
                    false,
                    span,
                );
                self.pos = open.saturating_add(1);
                return true;
            } else {
                return false;
            }
        } else {
            (kw, false)
        };

        let head_start = self.pos;
        if effective_kw == b"loop" {
            if self
                .tokens
                .get(head_start.saturating_add(1))
                .is_some_and(|t| is_punct(t, self.src, b"{"))
            {
                let open = head_start.saturating_add(1);
                let span = span_between(
                    self.file,
                    self.src,
                    &self.tokens[head_start],
                    &self.tokens[open],
                );
                if let Some(fn_state) = self.fn_stack.last_mut() {
                    fn_state.cognitive = fn_state
                        .cognitive
                        .saturating_add(1 + fn_state.control_nesting);
                }
                self.push_emitted_scope(
                    FrameKind::Block,
                    ScopeKind::Loop,
                    false,
                    true,
                    false,
                    span,
                );
                self.pos = open.saturating_add(1);
                return true;
            }
            return false;
        }

        let is_let = matches!(effective_kw, b"if" | b"while")
            && self
                .tokens
                .get(head_start.saturating_add(1))
                .is_some_and(|t| is_kw(t, self.src, b"let"));
        let Some(open_brace) = self.find_header_brace(head_start.saturating_add(1), is_let) else {
            return false;
        };

        let cond_start = head_start.saturating_add(1);
        let cond_slice = self.tokens.get(cond_start..open_brace).unwrap_or(&[]);
        let body_preview = self
            .tokens
            .get(open_brace.saturating_add(1)..open_brace.saturating_add(4).min(self.tokens.len()));
        let is_guard = matches!(effective_kw, b"if" | b"while")
            && detect_branch_guard(cond_slice, body_preview, self.src);
        let (kind_str, scope_kind) = match (effective_kw, is_else_if, is_let) {
            (b"if", true, true) => ("else_if_let", ScopeKind::If),
            (b"if", true, false) => ("else_if", ScopeKind::If),
            (b"if", false, true) => ("if_let", ScopeKind::If),
            (b"if", false, false) => ("if", ScopeKind::If),
            (b"while", _, true) => ("while_let", ScopeKind::Loop),
            (b"while", _, false) => ("while", ScopeKind::Loop),
            (b"for", _, _) => ("for", ScopeKind::Loop),
            _ => ("match", ScopeKind::Match),
        };
        let cond_span = span_between(
            self.file,
            self.src,
            &self.tokens[head_start],
            &self.tokens[open_brace.saturating_sub(1).max(head_start)],
        );

        self.ops.push(UirOp::BranchCond {
            kind: kind_str.to_string(),
            cond: format_tokens(cond_slice, self.src, MAX_EXPR_TEXT),
            is_guard,
            span: cond_span.clone(),
        });
        if let Some(fn_state) = self.fn_stack.last_mut() {
            fn_state.cognitive = fn_state
                .cognitive
                .saturating_add(1 + fn_state.control_nesting);
            fn_state.cyclomatic = fn_state.cyclomatic.saturating_add(1);
        }

        // Analyze condition / scrutinee / `for` iterator expression.
        let expr_range = if effective_kw == b"for" {
            find_in_keyword(&self.tokens, self.src, cond_start, open_brace)
                .map(|p| (p.saturating_add(1), open_brace))
        } else if is_let {
            find_plain_eq(&self.tokens, self.src, cond_start, open_brace)
                .map(|p| (p.saturating_add(1), open_brace))
        } else if cond_start < open_brace {
            Some((cond_start, open_brace))
        } else {
            None
        };
        if let Some((es, ee)) = expr_range {
            if es < ee {
                self.run_expr_analysis(es, ee, true);
            }
        }

        self.record_fn_lines(head_start, open_brace.saturating_add(1));
        self.push_emitted_scope(FrameKind::Block, scope_kind, false, true, false, cond_span);
        self.pos = open_brace.saturating_add(1);
        true
    }

    fn find_header_brace(&self, start: usize, is_let: bool) -> Option<usize> {
        let mut i = start;
        let mut paren: usize = 0;
        let mut bracket: usize = 0;
        let mut brace_skip: usize = 0;
        let mut saw_eq = !is_let;

        while i < self.tokens.len() {
            let t = &self.tokens[i];
            if t.kind == TokenKind::Punct {
                match t.slice(self.src) {
                    b"(" => paren = paren.saturating_add(1),
                    b")" => paren = paren.saturating_sub(1),
                    b"[" => bracket = bracket.saturating_add(1),
                    b"]" => bracket = bracket.saturating_sub(1),
                    b"=" if paren == 0 && bracket == 0 && brace_skip == 0 && !saw_eq => {
                        saw_eq = true;
                    }
                    b"{" if paren == 0 && bracket == 0 && brace_skip == 0 => {
                        if saw_eq {
                            return Some(i);
                        }
                        brace_skip = brace_skip.saturating_add(1);
                    }
                    b"{" if brace_skip > 0 => brace_skip = brace_skip.saturating_add(1),
                    b"}" if brace_skip > 0 => brace_skip = brace_skip.saturating_sub(1),
                    b"}" | b";" if paren == 0 && bracket == 0 && brace_skip == 0 => return None,
                    _ => {}
                }
            }
            i = i.saturating_add(1);
        }
        None
    }

    fn parse_match_arm(&mut self) {
        let start = self.pos;
        let mut i = start;
        let mut paren: usize = 0;
        let mut bracket: usize = 0;
        let mut brace: usize = 0;
        let mut arrow_pos: Option<usize> = None;

        while i < self.tokens.len() {
            let t = &self.tokens[i];
            if t.kind == TokenKind::Punct {
                match t.slice(self.src) {
                    b"(" => paren = paren.saturating_add(1),
                    b")" => paren = paren.saturating_sub(1),
                    b"[" => bracket = bracket.saturating_add(1),
                    b"]" => bracket = bracket.saturating_sub(1),
                    b"{" => {
                        if paren == 0 && bracket == 0 && brace == 0 && arrow_pos.is_some() {
                            break;
                        }
                        brace = brace.saturating_add(1);
                    }
                    b"}" => {
                        if brace == 0 && paren == 0 && bracket == 0 {
                            break;
                        }
                        brace = brace.saturating_sub(1);
                    }
                    b"=>" if paren == 0 && bracket == 0 && brace == 0 && arrow_pos.is_none() => {
                        arrow_pos = Some(i);
                    }
                    b"," | b";"
                        if paren == 0 && bracket == 0 && brace == 0 && arrow_pos.is_some() =>
                    {
                        break;
                    }
                    b"," if paren == 0 && bracket == 0 && brace == 0 => {
                        // Skip stray comma between arms.
                        self.pos = i.saturating_add(1);
                        return;
                    }
                    _ => {}
                }
            }
            i = i.saturating_add(1);
        }

        if let Some(ap) = arrow_pos {
            // Optional match guard: `pat if cond =>`.
            if let Some(if_pos) = find_top_kw_simple(&self.tokens, self.src, start, ap, b"if") {
                let g_start = if_pos.saturating_add(1);
                if g_start < ap {
                    let g_slice = self.tokens.get(g_start..ap).unwrap_or(&[]);
                    let span = span_between(
                        self.file,
                        self.src,
                        &self.tokens[if_pos],
                        &self.tokens[ap.saturating_sub(1)],
                    );
                    self.ops.push(UirOp::BranchCond {
                        kind: "match_guard".to_string(),
                        cond: format_tokens(g_slice, self.src, MAX_EXPR_TEXT),
                        is_guard: false,
                        span,
                    });
                    self.run_expr_analysis(g_start, ap, true);
                }
            }
            let body_start = ap.saturating_add(1);
            if body_start < i {
                self.run_expr_analysis(body_start, i, false);
            }
            self.record_fn_lines(start, i);
            if self
                .tokens
                .get(i)
                .is_some_and(|t| is_punct(t, self.src, b"{"))
            {
                let span = compute_span(self.file, self.src, &self.tokens[i]);
                self.push_emitted_scope(
                    FrameKind::Block,
                    ScopeKind::Block,
                    false,
                    false,
                    false,
                    span,
                );
                self.pos = i.saturating_add(1);
            } else if self
                .tokens
                .get(i)
                .is_some_and(|t| is_punct(t, self.src, b",") || is_punct(t, self.src, b";"))
            {
                self.pos = i.saturating_add(1);
            } else {
                self.pos = i;
            }
            return;
        }

        // No `=>` found: advance safely without looping.
        self.pos = i.max(start.saturating_add(1));
    }

    fn parse_statement(&mut self) {
        let start = self.pos;
        let mut i = start;
        let mut paren: usize = 0;
        let mut bracket: usize = 0;
        let mut brace: usize = 0;

        while i < self.tokens.len() {
            let t = &self.tokens[i];
            if t.kind == TokenKind::Punct {
                match t.slice(self.src) {
                    b"(" => paren = paren.saturating_add(1),
                    b")" => paren = paren.saturating_sub(1),
                    b"[" => bracket = bracket.saturating_add(1),
                    b"]" => bracket = bracket.saturating_sub(1),
                    b"{" => brace = brace.saturating_add(1),
                    b"}" => {
                        if brace == 0 && paren == 0 && bracket == 0 {
                            break;
                        }
                        brace = brace.saturating_sub(1);
                    }
                    b";" if paren == 0 && bracket == 0 && brace == 0 => {
                        break;
                    }
                    _ => {}
                }
            }
            i = i.saturating_add(1);
        }

        if start < i {
            self.flush_comment_suppressions(self.tokens[i.saturating_sub(1)].end);
            self.record_fn_lines(start, i);
            self.run_expr_analysis(start, i, false);
        }

        if i < self.tokens.len() && is_punct(&self.tokens[i], self.src, b";") {
            self.pos = i.saturating_add(1);
        } else {
            self.pos = i.max(start.saturating_add(1));
        }
    }

    fn run_expr_analysis(&mut self, start: usize, end: usize, is_expr_only: bool) {
        let slice = self.tokens.get(start..end).unwrap_or(&[]);
        if slice.is_empty() {
            return;
        }
        let mut expr_max = self.max_nesting_depth;
        if let Some(fn_state) = self.fn_stack.last_mut() {
            let mut ctx = ExprCtx {
                file: self.file,
                src: self.src,
                ops: &mut self.ops,
                resource_vars: &mut fn_state.resource_vars,
                in_test_fn: fn_state.is_test,
                scope_depth: &mut self.scope_depth,
                max_nesting: &mut expr_max,
                unsafe_depth: &mut self.unsafe_depth,
                cognitive: &mut fn_state.cognitive,
                cyclomatic: &mut fn_state.cyclomatic,
                control_nesting: &mut fn_state.control_nesting,
            };
            if is_expr_only {
                expr::analyze_expression(&mut ctx, slice, None);
            } else {
                expr::analyze_statement(&mut ctx, slice);
            }
            let rel = expr_max.saturating_sub(fn_state.base_scope_depth);
            fn_state.max_nesting = fn_state.max_nesting.max(rel);
        } else {
            let mut dummy_res = BTreeMap::new();
            let mut dummy_cog: u32 = 0;
            let mut dummy_cyc: u32 = 0;
            let mut dummy_ctrl: u32 = 0;
            let in_test_fn = self.in_test_context();
            let mut ctx = ExprCtx {
                file: self.file,
                src: self.src,
                ops: &mut self.ops,
                resource_vars: &mut dummy_res,
                in_test_fn,
                scope_depth: &mut self.scope_depth,
                max_nesting: &mut expr_max,
                unsafe_depth: &mut self.unsafe_depth,
                cognitive: &mut dummy_cog,
                cyclomatic: &mut dummy_cyc,
                control_nesting: &mut dummy_ctrl,
            };
            if is_expr_only {
                expr::analyze_expression(&mut ctx, slice, None);
            } else {
                expr::analyze_statement(&mut ctx, slice);
            }
        }
        self.max_nesting_depth = self.max_nesting_depth.max(expr_max);
    }

    fn skip_item_to_semi(&mut self) {
        let mut i = self.pos.saturating_add(1);
        let mut brace: usize = 0;
        let mut paren: usize = 0;
        let mut bracket: usize = 0;
        while i < self.tokens.len() {
            let t = &self.tokens[i];
            if t.kind == TokenKind::Punct {
                match t.slice(self.src) {
                    b"{" => brace = brace.saturating_add(1),
                    b"}" => {
                        if brace == 0 && paren == 0 && bracket == 0 {
                            self.pos = i;
                            return;
                        }
                        brace = brace.saturating_sub(1);
                    }
                    b"(" => paren = paren.saturating_add(1),
                    b")" => paren = paren.saturating_sub(1),
                    b"[" => bracket = bracket.saturating_add(1),
                    b"]" => bracket = bracket.saturating_sub(1),
                    b";" if brace == 0 && paren == 0 && bracket == 0 => {
                        self.pos = i.saturating_add(1);
                        return;
                    }
                    _ => {}
                }
            }
            i = i.saturating_add(1);
        }
        self.pos = i;
    }

    fn skip_macro_invocation(&mut self) {
        let mut i = self.pos.saturating_add(2); // skip `name` and `!`
        if let Some(delim) = self.tokens.get(i) {
            if matches!(tok_bytes(delim, self.src), b"(" | b"[" | b"{") {
                if let Some(close) = find_matching_delim(&self.tokens, self.src, i) {
                    i = close.saturating_add(1);
                } else {
                    i = i.saturating_add(1);
                }
            }
        }
        if self
            .tokens
            .get(i)
            .is_some_and(|t| is_punct(t, self.src, b";"))
        {
            i = i.saturating_add(1);
        }
        self.pos = i.max(self.pos.saturating_add(1));
    }

    fn resync_after_error(&mut self) {
        let mut i = self.pos.saturating_add(1);
        while i < self.tokens.len() {
            let t = &self.tokens[i];
            if is_punct(t, self.src, b";") {
                self.pos = i.saturating_add(1);
                return;
            }
            if is_punct(t, self.src, b"}") || is_resync_item_start(t, self.src) {
                self.pos = i;
                return;
            }
            i = i.saturating_add(1);
        }
        self.pos = self.tokens.len();
    }
}

fn extend_span(target: &mut Span, end: &Span) {
    target.end_byte = target.end_byte.max(end.end_byte);
    if end.end_line > target.end_line {
        target.end_line = end.end_line;
        target.end_col = end.end_col;
    } else if end.end_line == target.end_line {
        target.end_col = target.end_col.max(end.end_col);
    }
}

fn find_in_keyword(tokens: &[Token], src: &[u8], start: usize, end: usize) -> Option<usize> {
    find_top_kw_simple(tokens, src, start, end, b"in")
}

fn find_plain_eq(tokens: &[Token], src: &[u8], start: usize, end: usize) -> Option<usize> {
    let mut i = start;
    let mut paren: usize = 0;
    let mut bracket: usize = 0;
    while i < end {
        let t = &tokens[i];
        if t.kind == TokenKind::Punct {
            match t.slice(src) {
                b"(" => paren = paren.saturating_add(1),
                b")" => paren = paren.saturating_sub(1),
                b"[" => bracket = bracket.saturating_add(1),
                b"]" => bracket = bracket.saturating_sub(1),
                b"=" if paren == 0 && bracket == 0 => return Some(i),
                _ => {}
            }
        }
        i = i.saturating_add(1);
    }
    None
}

fn find_top_kw_simple(
    tokens: &[Token],
    src: &[u8],
    start: usize,
    end: usize,
    needle: &[u8],
) -> Option<usize> {
    let mut i = start;
    let mut paren: usize = 0;
    let mut bracket: usize = 0;
    while i < end {
        let t = &tokens[i];
        if t.kind == TokenKind::Punct {
            match t.slice(src) {
                b"(" => paren = paren.saturating_add(1),
                b")" => paren = paren.saturating_sub(1),
                b"[" => bracket = bracket.saturating_add(1),
                b"]" => bracket = bracket.saturating_sub(1),
                _ => {}
            }
        } else if paren == 0 && bracket == 0 && is_kw(t, src, needle) {
            return Some(i);
        }
        i = i.saturating_add(1);
    }
    None
}
