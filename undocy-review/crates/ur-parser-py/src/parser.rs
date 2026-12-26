//! Iterative heap-stack Python parser lowering `ur-lexer` tokens to flat UIR.
//!
//! Uses an explicit `Vec<IndentFrame>` scope stack driven by `Indent`, `Dedent`,
//! and `Newline` tokens with zero recursion so arbitrarily deep nesting never
//! overflows the call stack during parsing or `Drop`.

use std::collections::BTreeSet;

use ur_core::{
    Language, NormalizedToken, ParseDiagnostic, ScopeKind, Severity, Span, SuppressionNote,
    UirFunction, UirImport, UirModule, UirOp, UirParam, UirTypeDef, normalize_rel_path,
};
use ur_lexer::{LexOutput, Token, TokenKind, compute_span};

use crate::expr::{
    emit_expr_ops, extract_source_vars, find_matching_close, find_top_level_pos,
    is_guard_condition, render_tokens, slice_span, split_top_level_by_punct, strip_outer_parens,
};
use crate::hash::{Fnv1a64, compute_file_id, compute_sym_id};
use crate::types::parse_type_hint;

/// Hard cap on non-fatal diagnostics recorded per module.
const MAX_DIAGNOSTICS: usize = 256;

/// Maximum tokens hashed linearly for a function body before switching to count+checksum summary.
const MAX_DIRECT_BODY_HASH_TOKENS: usize = 512;

/// Explicit frame stored on the heap scope stack.
struct IndentFrame {
    kind: ScopeKind,
    depth: u32,
    awaits_indent: bool,
    func_idx: Option<usize>,
    class_idx: Option<usize>,
    with_locks: Vec<String>,
    with_resources: Vec<String>,
    except_op_idx: Option<usize>,
    except_has_meaningful_body: bool,
    body_stmt_count: usize,
    start_code_lines: usize,
    body_tok_start: usize,
    body_tok_checksum_start: u64,
    fn_rel_depth: u32,
    cyclomatic: u32,
    cognitive: u32,
    max_nested: u32,
    header_span: Span,
}

/// Parses Python source bytes into a flat [`UirModule`] using `ur_lexer::lex_python`.
pub fn parse_python(rel_path: &str, src: &[u8], sha256: &str) -> UirModule {
    let lex = ur_lexer::lex_python(src);
    parse_python_tokens(rel_path, src, sha256, &lex)
}

/// Parses pre-lexed Python tokens into a flat [`UirModule`].
pub fn parse_python_tokens(rel_path: &str, src: &[u8], sha256: &str, lex: &LexOutput) -> UirModule {
    let norm_path = normalize_rel_path(rel_path);
    let mut parser = PyParser::new(norm_path, src, sha256, lex);
    parser.run(lex);
    parser.finish(lex)
}

struct PyParser<'a> {
    file: String,
    src: &'a [u8],
    sha256: String,
    imports: Vec<UirImport>,
    type_defs: Vec<UirTypeDef>,
    class_fields_seen: Vec<BTreeSet<String>>,
    functions: Vec<UirFunction>,
    ops: Vec<UirOp>,
    suppressions: Vec<SuppressionNote>,
    diagnostics: Vec<ParseDiagnostic>,
    tokens: Vec<NormalizedToken>,
    token_checksum: u64,
    scope_stack: Vec<IndentFrame>,
    pending_decorators: Vec<String>,
    max_nesting_depth: u32,
    last_code_line: u32,
    code_lines_seen: usize,
    last_code_span: Span,
}

impl<'a> PyParser<'a> {
    fn new(file: String, src: &'a [u8], sha256: &str, lex: &LexOutput) -> Self {
        let mut diagnostics = Vec::new();
        for diag in &lex.diagnostics {
            if diagnostics.len() >= MAX_DIAGNOSTICS {
                break;
            }
            diagnostics.push(ParseDiagnostic {
                file: file.clone(),
                span: Span {
                    file: file.clone(),
                    start_byte: diag.offset,
                    end_byte: diag.offset,
                    start_line: diag.line,
                    start_col: diag.col,
                    end_line: diag.line,
                    end_col: diag.col,
                },
                severity: Severity::Low,
                message: diag.message.clone(),
                code: "PY-LEX".to_string(),
            });
        }

        let fallback_span = Span::synthetic(file.clone(), 1);
        Self {
            file,
            src,
            sha256: sha256.to_string(),
            imports: Vec::new(),
            type_defs: Vec::new(),
            class_fields_seen: Vec::new(),
            functions: Vec::new(),
            ops: Vec::with_capacity(lex.tokens.len()),
            suppressions: Vec::new(),
            diagnostics,
            tokens: Vec::with_capacity(lex.tokens.len()),
            token_checksum: 0,
            scope_stack: Vec::new(),
            pending_decorators: Vec::new(),
            max_nesting_depth: 0,
            last_code_line: 0,
            code_lines_seen: 0,
            last_code_span: fallback_span,
        }
    }

    fn run(&mut self, lex: &LexOutput) {
        let mut stmt_buf: Vec<Token> = Vec::new();
        let mut bracket_stack: Vec<u8> = Vec::new();
        let mut desync_col_stack: Vec<u32> = Vec::new();

        for &tok in &lex.tokens {
            // While recovering from an unclosed bracket (where the lexer suppresses
            // Newline/Indent/Dedent), split statements on physical line changes so
            // subsequent top-level `def`/`class` declarations and bodies still parse.
            if !desync_col_stack.is_empty()
                && !matches!(tok.kind, TokenKind::Comment | TokenKind::Eof)
                && self.last_code_line > 0
                && tok.line > self.last_code_line
                && !stmt_buf.is_empty()
            {
                let stmt = std::mem::take(&mut stmt_buf);
                self.resolve_missing_indent(&stmt);
                self.parse_logical_line(&stmt);

                let next_col = tok.col;
                if !self.scope_stack.last().is_some_and(|f| f.awaits_indent) {
                    while let Some(&top_col) = desync_col_stack.last() {
                        if next_col <= top_col {
                            desync_col_stack.pop();
                            if !self.scope_stack.is_empty() {
                                let span = self.last_code_span.clone();
                                self.pop_scope(span);
                            }
                        } else {
                            break;
                        }
                    }
                } else if let Some(&top_col) = desync_col_stack.last()
                    && next_col > top_col
                {
                    if let Some(top) = self.scope_stack.last_mut() {
                        top.awaits_indent = false;
                    }
                    desync_col_stack.push(next_col);
                }
            }

            // Detect a `def`/`class` starting at column 1 on a fresh line while brackets are unclosed.
            if desync_col_stack.is_empty()
                && !bracket_stack.is_empty()
                && tok.line > self.last_code_line
                && tok.col == 1
                && matches!(tok.slice(self.src), b"def" | b"class" | b"async")
            {
                let span = compute_span(&self.file, self.src, &tok);
                self.push_diag(
                    "PY-BRACKET",
                    "unclosed bracket before top-level declaration",
                    span,
                );
                bracket_stack.clear();
                if !stmt_buf.is_empty() {
                    let stmt = std::mem::take(&mut stmt_buf);
                    self.resolve_missing_indent(&stmt);
                    self.parse_logical_line(&stmt);
                }
                desync_col_stack.push(tok.col);
            }

            match tok.kind {
                TokenKind::Comment => {
                    self.handle_comment(&tok);
                }
                TokenKind::Newline => {
                    desync_col_stack.clear();
                    if !bracket_stack.is_empty() {
                        let span = compute_span(&self.file, self.src, &tok);
                        self.push_diag("PY-BRACKET", "unclosed bracket at end of line", span);
                        bracket_stack.clear();
                    }
                    if !stmt_buf.is_empty() {
                        let stmt = std::mem::take(&mut stmt_buf);
                        self.resolve_missing_indent(&stmt);
                        self.parse_logical_line(&stmt);
                    }
                }
                TokenKind::Indent => {
                    desync_col_stack.clear();
                    if !stmt_buf.is_empty() {
                        let stmt = std::mem::take(&mut stmt_buf);
                        self.resolve_missing_indent(&stmt);
                        self.parse_logical_line(&stmt);
                    }
                    if let Some(top) = self.scope_stack.last_mut()
                        && top.awaits_indent
                    {
                        top.awaits_indent = false;
                    } else {
                        let span = compute_span(&self.file, self.src, &tok);
                        self.push_diag("PY-INDENT", "unexpected indentation", span.clone());
                        self.push_recovery_block(span);
                    }
                }
                TokenKind::Dedent => {
                    desync_col_stack.clear();
                    if !bracket_stack.is_empty() {
                        let span = compute_span(&self.file, self.src, &tok);
                        self.push_diag("PY-BRACKET", "unclosed bracket before dedent", span);
                        bracket_stack.clear();
                    }
                    if !stmt_buf.is_empty() {
                        let stmt = std::mem::take(&mut stmt_buf);
                        self.resolve_missing_indent(&stmt);
                        self.parse_logical_line(&stmt);
                    }
                    // If a header right before dedent never received its indented block, pop it first.
                    if self.scope_stack.last().is_some_and(|f| f.awaits_indent) {
                        let span = compute_span(&self.file, self.src, &tok);
                        self.push_diag(
                            "PY-BLOCK",
                            "expected indented block before dedent",
                            span.clone(),
                        );
                        self.pop_scope(span);
                    }
                    if self.scope_stack.is_empty() {
                        let span = compute_span(&self.file, self.src, &tok);
                        self.push_diag("PY-INDENT", "unexpected dedent at top level", span);
                    } else {
                        let span = self.last_code_span.clone();
                        self.pop_scope(span);
                    }
                }
                TokenKind::Eof => {
                    desync_col_stack.clear();
                    if !bracket_stack.is_empty() {
                        let span = compute_span(&self.file, self.src, &tok);
                        self.push_diag("PY-BRACKET", "unclosed bracket at end of file", span);
                        bracket_stack.clear();
                    }
                    if !stmt_buf.is_empty() {
                        let stmt = std::mem::take(&mut stmt_buf);
                        self.resolve_missing_indent(&stmt);
                        self.parse_logical_line(&stmt);
                    }
                    if !self.pending_decorators.is_empty() {
                        let span = compute_span(&self.file, self.src, &tok);
                        self.push_diag(
                            "PY-HEADER",
                            "dangling decorator without def or class",
                            span,
                        );
                        self.pending_decorators.clear();
                    }
                    let eof_span = self.last_code_span.clone();
                    while !self.scope_stack.is_empty() {
                        if self.scope_stack.last().is_some_and(|f| f.awaits_indent) {
                            self.push_diag(
                                "PY-BLOCK",
                                "expected indented block before end of file",
                                compute_span(&self.file, self.src, &tok),
                            );
                        }
                        self.pop_scope(eof_span.clone());
                    }
                    break;
                }
                _ => {
                    // Track brackets iteratively and record normalized token for clones/rules.
                    let raw = tok.slice(self.src);
                    match raw {
                        b"(" | b"[" | b"{" => bracket_stack.push(raw[0]),
                        b")" | b"]" | b"}" => {
                            let expected = match raw[0] {
                                b')' => b'(',
                                b']' => b'[',
                                _ => b'{',
                            };
                            if bracket_stack.last().copied() == Some(expected) {
                                bracket_stack.pop();
                            } else {
                                let span = compute_span(&self.file, self.src, &tok);
                                self.push_diag("PY-BRACKET", "unmatched closing bracket", span);
                            }
                        }
                        _ => {}
                    }

                    let span = compute_span(&self.file, self.src, &tok);
                    let text = tok.text_lossy(self.src).into_owned();
                    let mut h = Fnv1a64::new();
                    h.update_field(text.as_bytes());
                    self.token_checksum = self.token_checksum.wrapping_add(h.finish());
                    self.tokens.push(NormalizedToken {
                        token: text,
                        span: span.clone(),
                    });

                    if tok.line != self.last_code_line {
                        self.last_code_line = tok.line;
                        self.code_lines_seen = self.code_lines_seen.saturating_add(1);
                    }
                    self.last_code_span = span;
                    stmt_buf.push(tok);
                }
            }
        }
    }

    fn finish(self, lex: &LexOutput) -> UirModule {
        let file_id = compute_file_id(&self.file, &self.sha256);
        UirModule {
            file_id,
            path: self.file,
            language: Language::Python,
            sha256: self.sha256,
            sloc: lex.sloc,
            blank_lines: lex.blank_lines,
            comment_lines: lex.comment_lines,
            imports: self.imports,
            type_defs: self.type_defs,
            functions: self.functions,
            ops: self.ops,
            suppressions: self.suppressions,
            diagnostics: self.diagnostics,
            tokens: self.tokens,
            max_nesting_depth: self.max_nesting_depth,
        }
    }

    fn push_diag(&mut self, code: &str, message: impl Into<String>, span: Span) {
        if self.diagnostics.len() >= MAX_DIAGNOSTICS {
            return;
        }
        self.diagnostics.push(ParseDiagnostic {
            file: self.file.clone(),
            span,
            severity: Severity::Low,
            message: message.into(),
            code: code.to_string(),
        });
    }

    fn handle_comment(&mut self, tok: &Token) {
        let text = tok.text_lossy(self.src);
        let span = compute_span(&self.file, self.src, tok);
        if let Some(note) = parse_suppression_comment(&text, span) {
            self.suppressions.push(note.clone());
            self.ops.push(UirOp::Suppression { note });
        }
    }

    fn resolve_missing_indent(&mut self, next_stmt: &[Token]) {
        while self.scope_stack.last().is_some_and(|f| f.awaits_indent) {
            let span = slice_span(&self.file, self.src, next_stmt, &self.last_code_span);
            self.push_diag(
                "PY-BLOCK",
                "expected indented block after ':'",
                span.clone(),
            );
            self.pop_scope(span);
        }
    }

    fn parse_logical_line(&mut self, stmt: &[Token]) {
        if stmt.is_empty() {
            return;
        }

        // Decorator lines attach to the following `def`, `async def`, or `class`.
        if stmt[0].slice(self.src) == b"@" {
            let dec = format!("@{}", render_tokens(self.src, &stmt[1..]));
            self.pending_decorators.push(dec);
            return;
        }

        // Check for compound statement headers first (must not split on `;` before header `:`).
        if self.is_compound_header_start(stmt) {
            self.parse_compound_stmt(stmt);
            return;
        }

        if !self.pending_decorators.is_empty() {
            let span = slice_span(&self.file, self.src, stmt, &self.last_code_span);
            self.push_diag(
                "PY-HEADER",
                "decorator must be followed by def or class",
                span,
            );
            self.pending_decorators.clear();
        }

        // Simple statements may be chained with `;` at bracket depth 0.
        for part in split_top_level_by_punct(self.src, stmt, b";") {
            if !part.is_empty() {
                self.parse_simple_stmt(part);
            }
        }
    }

    fn is_compound_header_start(&self, stmt: &[Token]) -> bool {
        let first = stmt[0].slice(self.src);
        if matches!(
            first,
            b"def"
                | b"class"
                | b"if"
                | b"elif"
                | b"else"
                | b"for"
                | b"while"
                | b"try"
                | b"except"
                | b"finally"
                | b"with"
                | b"match"
                | b"case"
        ) {
            return true;
        }
        first == b"async"
            && stmt
                .get(1)
                .is_some_and(|t| matches!(t.slice(self.src), b"def" | b"for" | b"with"))
    }

    fn parse_compound_stmt(&mut self, stmt: &[Token]) {
        let stmt_span = slice_span(&self.file, self.src, stmt, &self.last_code_span);
        let Some(colon_idx) = find_header_colon(self.src, stmt) else {
            self.push_diag(
                "PY-HEADER",
                "missing ':' in compound statement header",
                stmt_span,
            );
            self.pending_decorators.clear();
            return;
        };

        let header = &stmt[..colon_idx];
        let inline_suite = &stmt[colon_idx + 1..];
        let header_span = slice_span(&self.file, self.src, header, &stmt_span);
        let first = header[0].slice(self.src);

        let opened = match first {
            b"def" => {
                self.bump_meaningful_body();
                self.open_function(header, false, header_span)
            }
            b"async" if header.get(1).is_some_and(|t| t.slice(self.src) == b"def") => {
                self.bump_meaningful_body();
                self.open_function(&header[1..], true, header_span)
            }
            b"class" => {
                self.bump_meaningful_body();
                self.open_class(header, header_span)
            }
            b"if" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.open_branch("if", ScopeKind::If, &header[1..], header_span, true)
            }
            b"elif" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.open_branch("elif", ScopeKind::If, &header[1..], header_span, false)
            }
            b"else" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.add_complexity(0, 1);
                self.push_scope(ScopeKind::Else, None, header_span, None, None);
                true
            }
            b"for" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.open_for_loop("for", &header[1..], header_span)
            }
            b"async" if header.get(1).is_some_and(|t| t.slice(self.src) == b"for") => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.open_for_loop("async for", &header[2..], header_span)
            }
            b"while" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.open_branch("while", ScopeKind::Loop, &header[1..], header_span, true)
            }
            b"try" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.push_scope(ScopeKind::Try, None, header_span, None, None);
                true
            }
            b"except" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.open_except(&header[1..], header_span)
            }
            b"finally" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.push_scope(ScopeKind::Finally, None, header_span, None, None);
                true
            }
            b"with" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.open_with(&header[1..], header_span)
            }
            b"async" if header.get(1).is_some_and(|t| t.slice(self.src) == b"with") => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.open_with(&header[2..], header_span)
            }
            b"match" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                self.add_complexity(0, self.current_fn_nesting().saturating_add(1));
                self.push_scope(ScopeKind::Match, None, header_span.clone(), None, None);
                if header.len() > 1 {
                    emit_expr_ops(
                        &self.file,
                        self.src,
                        &header[1..],
                        None,
                        &header_span,
                        &mut self.ops,
                        None,
                        None,
                        None,
                    );
                }
                true
            }
            b"case" => {
                self.clear_unexpected_decorators(&header_span);
                self.bump_meaningful_body();
                let is_wildcard = header.len() == 2 && header[1].slice(self.src) == b"_";
                if !is_wildcard {
                    self.add_complexity(1, 0);
                }
                self.push_scope(
                    ScopeKind::Block,
                    Some("case".to_string()),
                    header_span.clone(),
                    None,
                    None,
                );
                if let Some(if_idx) = find_top_level_pos(self.src, &header[1..], |_t, r| r == b"if")
                {
                    let guard_slice = &header[1 + if_idx + 1..];
                    self.ops.push(UirOp::BranchCond {
                        kind: "case".to_string(),
                        cond: render_tokens(self.src, strip_outer_parens(self.src, guard_slice)),
                        is_guard: is_guard_condition(self.src, guard_slice),
                        span: header_span.clone(),
                    });
                    emit_expr_ops(
                        &self.file,
                        self.src,
                        guard_slice,
                        None,
                        &header_span,
                        &mut self.ops,
                        None,
                        None,
                        None,
                    );
                }
                true
            }
            _ => false,
        };

        if !opened {
            return;
        }

        if !inline_suite.is_empty() {
            if let Some(top) = self.scope_stack.last_mut() {
                top.awaits_indent = false;
            }
            for part in split_top_level_by_punct(self.src, inline_suite, b";") {
                if !part.is_empty() {
                    self.parse_simple_stmt(part);
                }
            }
            let end_span = slice_span(&self.file, self.src, inline_suite, &stmt_span);
            self.pop_scope(end_span);
        }
    }

    fn clear_unexpected_decorators(&mut self, span: &Span) {
        if !self.pending_decorators.is_empty() {
            self.push_diag(
                "PY-HEADER",
                "decorator must be followed by def or class",
                span.clone(),
            );
            self.pending_decorators.clear();
        }
    }

    fn open_function(&mut self, def_header: &[Token], is_async: bool, header_span: Span) -> bool {
        let decorators = std::mem::take(&mut self.pending_decorators);
        let Some(name_tok) = def_header.get(1) else {
            self.push_diag(
                "PY-HEADER",
                "missing function name after 'def'",
                header_span,
            );
            return false;
        };
        if name_tok.kind != TokenKind::Ident {
            self.push_diag(
                "PY-HEADER",
                "invalid function name after 'def'",
                header_span,
            );
            return false;
        }
        let name = name_tok.text_lossy(self.src).into_owned();

        // Parse parameter list inside `(...)`.
        let mut params = Vec::new();
        let mut return_type = None;
        if let Some(open_rel) = def_header[2..]
            .iter()
            .position(|t| t.slice(self.src) == b"(")
        {
            let open_idx = 2 + open_rel;
            if let Some(close_idx) = find_matching_close(self.src, def_header, open_idx) {
                let param_slice = &def_header[open_idx + 1..close_idx];
                params = self.parse_params(param_slice);

                // Parse optional return annotation `-> Type`.
                let after_params = &def_header[close_idx + 1..];
                if after_params
                    .first()
                    .is_some_and(|t| t.slice(self.src) == b"->")
                    && after_params.len() > 1
                {
                    return_type = Some(parse_type_hint(self.src, &after_params[1..]));
                }
            } else {
                self.push_diag(
                    "PY-HEADER",
                    format!("unclosed parameter list for function '{name}'"),
                    header_span.clone(),
                );
            }
        } else {
            self.push_diag(
                "PY-HEADER",
                format!("missing '(' in signature of function '{name}'"),
                header_span.clone(),
            );
        }

        // Determine enclosing class (skipping control blocks like `if` directly inside a class).
        let (is_method, parent_type, qualified_name) = self.resolve_function_owner(&name);
        if is_method {
            if let Some(class_idx) = self.enclosing_direct_class_idx()
                && !self.type_defs[class_idx].methods.contains(&name)
            {
                self.type_defs[class_idx].methods.push(name.clone());
            }
            if let Some(first_param) = params.first_mut()
                && matches!(first_param.name.as_str(), "self" | "cls")
            {
                first_param.is_self = true;
            }
        }

        let sym_id = compute_sym_id(&self.file, &qualified_name);
        let is_public = !name.starts_with('_');
        let is_test = name.starts_with("test_");
        let op_start = self.ops.len();
        let func_idx = self.functions.len();

        self.functions.push(UirFunction {
            name: name.clone(),
            qualified_name,
            sym_id,
            file: self.file.clone(),
            language: Language::Python,
            span: header_span.clone(),
            params,
            return_type,
            is_async,
            is_public,
            is_test,
            is_method,
            parent_type,
            decorators,
            cognitive_complexity: 0,
            cyclomatic_complexity: 1,
            max_nesting_depth: 0,
            sloc: 0,
            op_start,
            op_end: op_start,
            has_docstring: false,
            body_hash: String::new(),
        });

        self.push_scope(
            ScopeKind::Function,
            Some(name),
            header_span,
            Some(func_idx),
            None,
        );
        true
    }

    fn open_class(&mut self, header: &[Token], header_span: Span) -> bool {
        let decorators = std::mem::take(&mut self.pending_decorators);
        let Some(name_tok) = header.get(1) else {
            self.push_diag("PY-HEADER", "missing class name after 'class'", header_span);
            return false;
        };
        if name_tok.kind != TokenKind::Ident {
            self.push_diag("PY-HEADER", "invalid class name after 'class'", header_span);
            return false;
        }
        let name = name_tok.text_lossy(self.src).into_owned();

        let mut bases = Vec::new();
        if header.get(2).is_some_and(|t| t.slice(self.src) == b"(") {
            if let Some(close_idx) = find_matching_close(self.src, header, 2) {
                let inner = &header[3..close_idx];
                for part in split_top_level_by_punct(self.src, inner, b",") {
                    if part.is_empty() {
                        continue;
                    }
                    // Skip keyword arguments like `metaclass=ABCMeta`.
                    if find_top_level_pos(self.src, part, |_t, r| r == b"=").is_some() {
                        continue;
                    }
                    bases.push(render_tokens(self.src, strip_outer_parens(self.src, part)));
                }
            } else {
                self.push_diag(
                    "PY-HEADER",
                    format!("unclosed base list for class '{name}'"),
                    header_span.clone(),
                );
            }
        }

        let qualified_name = if let Some(parent_idx) = self.enclosing_direct_class_idx() {
            format!("{}.{name}", self.type_defs[parent_idx].qualified_name)
        } else {
            name.clone()
        };
        let sym_id = compute_sym_id(&self.file, &qualified_name);
        let class_idx = self.type_defs.len();

        self.type_defs.push(UirTypeDef {
            name: name.clone(),
            qualified_name,
            sym_id,
            kind: "class".to_string(),
            bases,
            fields: Vec::new(),
            methods: Vec::new(),
            decorators,
            is_public: !name.starts_with('_'),
            span: header_span.clone(),
        });
        self.class_fields_seen.push(BTreeSet::new());

        self.push_scope(
            ScopeKind::Class,
            Some(name),
            header_span,
            None,
            Some(class_idx),
        );
        true
    }

    fn open_branch(
        &mut self,
        kind: &str,
        scope_kind: ScopeKind,
        cond_slice: &[Token],
        header_span: Span,
        increments_nesting: bool,
    ) -> bool {
        let bool_ops = count_bool_ops(self.src, cond_slice);
        let nesting_penalty = if increments_nesting {
            self.current_fn_nesting()
        } else {
            0
        };
        self.add_complexity(
            1u32.saturating_add(bool_ops),
            1u32.saturating_add(nesting_penalty)
                .saturating_add(bool_ops),
        );

        self.push_scope(scope_kind, None, header_span.clone(), None, None);
        self.ops.push(UirOp::BranchCond {
            kind: kind.to_string(),
            cond: render_tokens(self.src, strip_outer_parens(self.src, cond_slice)),
            is_guard: is_guard_condition(self.src, cond_slice),
            span: header_span.clone(),
        });
        emit_expr_ops(
            &self.file,
            self.src,
            cond_slice,
            None,
            &header_span,
            &mut self.ops,
            None,
            None,
            None,
        );
        true
    }

    fn open_for_loop(&mut self, kind: &str, slice: &[Token], header_span: Span) -> bool {
        self.add_complexity(1, 1u32.saturating_add(self.current_fn_nesting()));
        self.push_scope(ScopeKind::Loop, None, header_span.clone(), None, None);
        self.ops.push(UirOp::BranchCond {
            kind: kind.to_string(),
            cond: render_tokens(self.src, slice),
            is_guard: false,
            span: header_span.clone(),
        });
        // Lower only the iterable RHS after top-level `in` to avoid emitting a fake Compare.
        if let Some(in_idx) = find_top_level_pos(self.src, slice, |_t, r| r == b"in") {
            let iter_slice = &slice[in_idx + 1..];
            emit_expr_ops(
                &self.file,
                self.src,
                iter_slice,
                None,
                &header_span,
                &mut self.ops,
                None,
                None,
                None,
            );
        }
        true
    }

    fn open_except(&mut self, slice: &[Token], header_span: Span) -> bool {
        self.add_complexity(1, 1u32.saturating_add(self.current_fn_nesting()));
        let trimmed = if slice.first().is_some_and(|t| t.slice(self.src) == b"*") {
            &slice[1..]
        } else {
            slice
        };

        let is_bare = trimmed.is_empty();
        let mut exception_types = Vec::new();
        let mut binding = None;

        if !is_bare {
            let (type_part, alias_part) =
                if let Some(as_idx) = find_top_level_pos(self.src, trimmed, |_t, r| r == b"as") {
                    (&trimmed[..as_idx], Some(&trimmed[as_idx + 1..]))
                } else {
                    (trimmed, None)
                };
            let clean_types = strip_outer_parens(self.src, type_part);
            for item in split_top_level_by_punct(self.src, clean_types, b",") {
                if !item.is_empty() {
                    exception_types
                        .push(render_tokens(self.src, strip_outer_parens(self.src, item)));
                }
            }
            if let Some(alias) = alias_part
                && !alias.is_empty()
            {
                binding = Some(render_tokens(self.src, alias));
            }
        }

        self.push_scope(ScopeKind::Except, None, header_span.clone(), None, None);
        let op_idx = self.ops.len();
        self.ops.push(UirOp::ExceptHandler {
            exception_types,
            binding,
            is_bare,
            is_swallowed: false,
            span: header_span,
        });
        if let Some(top) = self.scope_stack.last_mut() {
            top.except_op_idx = Some(op_idx);
            top.except_has_meaningful_body = false;
        }
        true
    }

    fn open_with(&mut self, slice: &[Token], header_span: Span) -> bool {
        let mut with_locks = Vec::new();
        let mut with_resources = Vec::new();
        let mut label = None;

        let enter_idx = self.ops.len();
        self.push_scope(ScopeKind::With, None, header_span.clone(), None, None);

        let clean = strip_outer_parens(self.src, slice);
        for item in split_top_level_by_punct(self.src, clean, b",") {
            if item.is_empty() {
                continue;
            }
            let (ctx_expr, alias_var) =
                if let Some(as_idx) = find_top_level_pos(self.src, item, |_t, r| r == b"as") {
                    let alias = item.get(as_idx + 1..).and_then(|s| {
                        (!s.is_empty())
                            .then(|| render_tokens(self.src, strip_outer_parens(self.src, s)))
                    });
                    (&item[..as_idx], alias)
                } else {
                    (item, None)
                };
            if label.is_none() {
                label = alias_var.clone();
            }
            emit_expr_ops(
                &self.file,
                self.src,
                ctx_expr,
                None,
                &header_span,
                &mut self.ops,
                Some(&mut with_locks),
                Some(&mut with_resources),
                alias_var,
            );
        }

        if let Some(top) = self.scope_stack.last_mut() {
            top.with_locks = with_locks;
            top.with_resources = with_resources;
        }
        if let Some(lbl) = label
            && let Some(UirOp::ScopeEnter {
                kind: ScopeKind::With,
                label: enter_lbl,
                ..
            }) = self.ops.get_mut(enter_idx)
        {
            *enter_lbl = Some(lbl);
        }
        true
    }

    fn parse_params(&self, param_slice: &[Token]) -> Vec<UirParam> {
        let mut out = Vec::new();
        for raw_part in split_top_level_by_punct(self.src, param_slice, b",") {
            if raw_part.is_empty() {
                continue;
            }
            if raw_part.len() == 1 && matches!(raw_part[0].slice(self.src), b"*" | b"/") {
                continue;
            }
            let span = slice_span(&self.file, self.src, raw_part, &self.last_code_span);

            let mut idx = 0usize;
            let mut is_variadic = false;
            while idx < raw_part.len() && matches!(raw_part[idx].slice(self.src), b"*" | b"**") {
                is_variadic = true;
                idx += 1;
            }
            let rest = &raw_part[idx..];
            let Some(name_tok) = rest.first() else {
                continue;
            };
            if name_tok.kind != TokenKind::Ident {
                continue;
            }
            let name = name_tok.text_lossy(self.src).into_owned();
            let tail = &rest[1..];

            let (type_hint, default_value) = if let Some(eq_idx) =
                find_top_level_pos(self.src, tail, |_t, r| r == b"=")
            {
                let before_eq = &tail[..eq_idx];
                let after_eq = &tail[eq_idx + 1..];
                let hint = if before_eq.first().is_some_and(|t| t.slice(self.src) == b":")
                    && before_eq.len() > 1
                {
                    Some(parse_type_hint(self.src, &before_eq[1..]))
                } else {
                    None
                };
                let default = (!after_eq.is_empty())
                    .then(|| render_tokens(self.src, strip_outer_parens(self.src, after_eq)));
                (hint, default)
            } else if tail.first().is_some_and(|t| t.slice(self.src) == b":") && tail.len() > 1 {
                (Some(parse_type_hint(self.src, &tail[1..])), None)
            } else {
                (None, None)
            };

            out.push(UirParam {
                name,
                type_hint,
                default_value,
                is_mut: false,
                is_self: false,
                is_variadic,
                span,
            });
        }
        out
    }

    fn parse_simple_stmt(&mut self, stmt: &[Token]) {
        if stmt.is_empty() {
            return;
        }
        let span = slice_span(&self.file, self.src, stmt, &self.last_code_span);
        let first = stmt[0].slice(self.src);

        // Record docstring on the very first statement of a function body.
        let is_bare_string = stmt.len() == 1
            && matches!(
                stmt[0].kind,
                TokenKind::StringLit | TokenKind::RawStringLit | TokenKind::FormatStringLit
            );
        if let Some(top) = self.scope_stack.last_mut() {
            let is_first = top.body_stmt_count == 0;
            top.body_stmt_count = top.body_stmt_count.saturating_add(1);
            if is_first
                && is_bare_string
                && let Some(func_idx) = top.func_idx
            {
                self.functions[func_idx].has_docstring = true;
            }
        }

        // `pass` and `...` are no-ops (must NOT clear `is_swallowed` in `except`).
        if first == b"pass" || (stmt.len() == 1 && first == b"...") {
            return;
        }

        self.bump_meaningful_body();

        match first {
            b"import" => {
                self.parse_import_stmt(stmt, &span);
                return;
            }
            b"from" => {
                self.parse_from_import_stmt(stmt, &span);
                return;
            }
            b"return" => {
                let expr_slice = &stmt[1..];
                let expr = (!expr_slice.is_empty()).then(|| render_tokens(self.src, expr_slice));
                self.ops.push(UirOp::Return {
                    expr,
                    span: span.clone(),
                });
                if !expr_slice.is_empty() {
                    emit_expr_ops(
                        &self.file,
                        self.src,
                        expr_slice,
                        None,
                        &span,
                        &mut self.ops,
                        None,
                        None,
                        None,
                    );
                }
                return;
            }
            b"raise" => {
                let expr_slice = &stmt[1..];
                let (exc_type, expr_str) = if expr_slice.is_empty() {
                    (None, None)
                } else {
                    let main_slice = if let Some(from_idx) =
                        find_top_level_pos(self.src, expr_slice, |_t, r| r == b"from")
                    {
                        &expr_slice[..from_idx]
                    } else {
                        expr_slice
                    };
                    let exc_name = extract_raised_exception_type(self.src, main_slice);
                    (exc_name, Some(render_tokens(self.src, expr_slice)))
                };
                self.ops.push(UirOp::Raise {
                    exception_type: exc_type,
                    expr: expr_str,
                    span: span.clone(),
                });
                if !expr_slice.is_empty() {
                    emit_expr_ops(
                        &self.file,
                        self.src,
                        expr_slice,
                        None,
                        &span,
                        &mut self.ops,
                        None,
                        None,
                        None,
                    );
                }
                return;
            }
            b"global" | b"nonlocal" => {
                let kind = if first == b"global" {
                    "global"
                } else {
                    "nonlocal"
                };
                for part in split_top_level_by_punct(self.src, &stmt[1..], b",") {
                    if let Some(tok) = part.first()
                        && tok.kind == TokenKind::Ident
                    {
                        self.ops.push(UirOp::GlobalMut {
                            target: tok.text_lossy(self.src).into_owned(),
                            kind: kind.to_string(),
                            span: compute_span(&self.file, self.src, tok),
                        });
                    }
                }
                return;
            }
            b"assert" => {
                let rest = &stmt[1..];
                let parts = split_top_level_by_punct(self.src, rest, b",");
                let cond_slice = parts.first().copied().unwrap_or(&[]);
                let msg_slice = parts.get(1).copied();
                let is_test_assert = self.is_inside_test_function();
                self.ops.push(UirOp::Assert {
                    cond: render_tokens(self.src, cond_slice),
                    message: msg_slice
                        .filter(|s| !s.is_empty())
                        .map(|s| render_tokens(self.src, s)),
                    is_test_assert,
                    span: span.clone(),
                });
                if !cond_slice.is_empty() {
                    emit_expr_ops(
                        &self.file,
                        self.src,
                        cond_slice,
                        None,
                        &span,
                        &mut self.ops,
                        None,
                        None,
                        None,
                    );
                }
                if let Some(msg) = msg_slice
                    && !msg.is_empty()
                {
                    emit_expr_ops(
                        &self.file,
                        self.src,
                        msg,
                        None,
                        &span,
                        &mut self.ops,
                        None,
                        None,
                        None,
                    );
                }
                return;
            }
            b"break" | b"continue" => return,
            b"del" => {
                if stmt.len() > 1 {
                    emit_expr_ops(
                        &self.file,
                        self.src,
                        &stmt[1..],
                        None,
                        &span,
                        &mut self.ops,
                        None,
                        None,
                        None,
                    );
                }
                return;
            }
            b"yield" => {
                let rest = if stmt.get(1).is_some_and(|t| t.slice(self.src) == b"from") {
                    &stmt[2..]
                } else {
                    &stmt[1..]
                };
                if !rest.is_empty() {
                    emit_expr_ops(
                        &self.file,
                        self.src,
                        rest,
                        None,
                        &span,
                        &mut self.ops,
                        None,
                        None,
                        None,
                    );
                }
                return;
            }
            _ => {}
        }

        // Check augmented assignment (`a += b`, `a /= b`, etc.).
        if let Some(aug_idx) = find_top_level_pos(self.src, stmt, |_t, r| is_aug_assign_op(r)) {
            let lhs = &stmt[..aug_idx];
            let rhs = &stmt[aug_idx + 1..];
            let op_raw = stmt[aug_idx].slice(self.src);
            let target = render_tokens(self.src, lhs);
            let value_expr = render_tokens(self.src, rhs);
            let mut source_vars = extract_source_vars(self.src, rhs);
            if !target.is_empty() && !source_vars.contains(&target) {
                source_vars.insert(0, target.clone());
            }
            self.record_class_field_from_target(lhs);
            self.ops.push(UirOp::Assign {
                target: target.clone(),
                value_expr: value_expr.clone(),
                source_vars,
                is_decl: false,
                is_mut: true,
                span: span.clone(),
            });
            if let Some(bin_op) = aug_assign_binop(op_raw) {
                self.ops.push(UirOp::BinOp {
                    op: bin_op.to_string(),
                    lhs: target.clone(),
                    rhs: value_expr,
                    result_var: Some(target),
                    span: span.clone(),
                });
            }
            emit_expr_ops(
                &self.file,
                self.src,
                rhs,
                None,
                &span,
                &mut self.ops,
                None,
                None,
                None,
            );
            return;
        }

        // Check plain or annotated assignment (`x = expr`, `x: T = expr`, `a = b = expr`).
        if let Some(eq_idx) = find_top_level_pos(self.src, stmt, |_t, r| r == b"=") {
            let lhs_full = &stmt[..eq_idx];
            let rhs = &stmt[eq_idx + 1..];
            let (lhs_target, is_decl) = if let Some(colon_idx) =
                find_top_level_pos(self.src, lhs_full, |_t, r| r == b":")
            {
                (&lhs_full[..colon_idx], true)
            } else {
                (lhs_full, false)
            };

            // Support chained assignment `a = b = expr`.
            let chain_parts = split_top_level_by_punct(self.src, rhs, b"=");
            let actual_rhs = chain_parts.last().copied().unwrap_or(rhs);
            let value_expr = render_tokens(self.src, actual_rhs);
            let source_vars = extract_source_vars(self.src, actual_rhs);

            let mut primary_target = None;
            let mut all_targets = vec![lhs_target];
            if chain_parts.len() > 1 {
                all_targets.extend_from_slice(&chain_parts[..chain_parts.len() - 1]);
            }

            for t_slice in all_targets {
                if t_slice.is_empty() {
                    continue;
                }
                self.record_class_field_from_target(t_slice);
                let target_str = render_tokens(self.src, strip_outer_parens(self.src, t_slice));
                if primary_target.is_none() {
                    primary_target = Some(target_str.clone());
                }
                self.ops.push(UirOp::Assign {
                    target: target_str,
                    value_expr: value_expr.clone(),
                    source_vars: source_vars.clone(),
                    is_decl,
                    is_mut: true,
                    span: span.clone(),
                });
            }

            emit_expr_ops(
                &self.file,
                self.src,
                actual_rhs,
                primary_target,
                &span,
                &mut self.ops,
                None,
                None,
                None,
            );
            return;
        }

        // Annotation-only statement `x: int` (records class fields inside a class body).
        if let Some(colon_idx) = find_top_level_pos(self.src, stmt, |_t, r| r == b":") {
            let lhs = &stmt[..colon_idx];
            if !lhs.is_empty() {
                self.record_class_field_from_target(lhs);
                return;
            }
        }

        // Standalone expression statement.
        emit_expr_ops(
            &self.file,
            self.src,
            stmt,
            None,
            &span,
            &mut self.ops,
            None,
            None,
            None,
        );
    }

    fn parse_import_stmt(&mut self, stmt: &[Token], span: &Span) {
        let raw = render_tokens(self.src, stmt);
        for part in split_top_level_by_punct(self.src, &stmt[1..], b",") {
            if part.is_empty() {
                continue;
            }
            let (mod_part, alias) =
                if let Some(as_idx) = find_top_level_pos(self.src, part, |_t, r| r == b"as") {
                    let al = part
                        .get(as_idx + 1..)
                        .and_then(|s| (!s.is_empty()).then(|| render_tokens(self.src, s)));
                    (&part[..as_idx], al)
                } else {
                    (part, None)
                };
            let module = compact_dotted_path(self.src, mod_part);
            if !module.is_empty() {
                self.imports.push(UirImport {
                    raw: raw.clone(),
                    module,
                    items: Vec::new(),
                    alias,
                    is_wildcard: false,
                    is_relative: false,
                    span: span.clone(),
                });
            }
        }
    }

    fn parse_from_import_stmt(&mut self, stmt: &[Token], span: &Span) {
        let raw = render_tokens(self.src, stmt);
        let Some(import_rel) = stmt[1..]
            .iter()
            .position(|t| t.slice(self.src) == b"import")
        else {
            self.push_diag(
                "PY-HEADER",
                "missing 'import' in from-import statement",
                span.clone(),
            );
            return;
        };
        let import_idx = 1 + import_rel;
        let mod_slice = &stmt[1..import_idx];
        let items_slice = strip_outer_parens(self.src, &stmt[import_idx + 1..]);

        let module = compact_dotted_path(self.src, mod_slice);
        let is_relative = module.starts_with('.');

        let mut items = Vec::new();
        let mut single_alias = None;
        let mut is_wildcard = false;
        let parts: Vec<&[Token]> = split_top_level_by_punct(self.src, items_slice, b",")
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect();

        for part in &parts {
            if part.len() == 1 && part[0].slice(self.src) == b"*" {
                is_wildcard = true;
                items.push("*".to_string());
                continue;
            }
            let (name_part, alias) =
                if let Some(as_idx) = find_top_level_pos(self.src, part, |_t, r| r == b"as") {
                    let al = part
                        .get(as_idx + 1..)
                        .and_then(|s| (!s.is_empty()).then(|| render_tokens(self.src, s)));
                    (&part[..as_idx], al)
                } else {
                    (*part, None)
                };
            let item_name = render_tokens(self.src, name_part);
            if !item_name.is_empty() {
                items.push(item_name);
            }
            if parts.len() == 1 {
                single_alias = alias;
            }
        }

        self.imports.push(UirImport {
            raw,
            module,
            items,
            alias: single_alias,
            is_wildcard,
            is_relative,
            span: span.clone(),
        });
    }

    fn record_class_field_from_target(&mut self, lhs: &[Token]) {
        let target = strip_outer_parens(self.src, lhs);
        // `self.field = ...` inside a method.
        if target.len() == 3
            && target[0].slice(self.src) == b"self"
            && target[1].slice(self.src) == b"."
            && target[2].kind == TokenKind::Ident
            && let Some(class_idx) = self.enclosing_any_class_idx()
        {
            let field = target[2].text_lossy(self.src).into_owned();
            if self.class_fields_seen[class_idx].insert(field.clone()) {
                self.type_defs[class_idx].fields.push(field);
            }
            return;
        }
        // Class-body attribute `field: T = ...` or `field = ...`.
        if target.len() == 1
            && target[0].kind == TokenKind::Ident
            && let Some(top) = self.scope_stack.last()
            && let Some(class_idx) = top.class_idx
        {
            let field = target[0].text_lossy(self.src).into_owned();
            if self.class_fields_seen[class_idx].insert(field.clone()) {
                self.type_defs[class_idx].fields.push(field);
            }
        }
    }

    fn resolve_function_owner(&self, name: &str) -> (bool, Option<String>, String) {
        if let Some(class_idx) = self.enclosing_direct_class_idx() {
            let parent = &self.type_defs[class_idx];
            return (
                true,
                Some(parent.name.clone()),
                format!("{}.{name}", parent.qualified_name),
            );
        }
        (false, None, name.to_string())
    }

    fn enclosing_direct_class_idx(&self) -> Option<usize> {
        for frame in self.scope_stack.iter().rev() {
            match frame.kind {
                ScopeKind::Class => return frame.class_idx,
                ScopeKind::Function => return None,
                ScopeKind::If | ScopeKind::Else | ScopeKind::Block | ScopeKind::Try => continue,
                _ => return None,
            }
        }
        None
    }

    fn enclosing_any_class_idx(&self) -> Option<usize> {
        self.scope_stack.iter().rev().find_map(|f| f.class_idx)
    }

    fn is_inside_test_function(&self) -> bool {
        self.scope_stack
            .iter()
            .rev()
            .find_map(|f| f.func_idx)
            .is_some_and(|idx| self.functions[idx].is_test)
    }

    fn current_fn_nesting(&self) -> u32 {
        self.scope_stack.last().map_or(0, |f| f.fn_rel_depth)
    }

    fn add_complexity(&mut self, cyclomatic_delta: u32, cognitive_delta: u32) {
        if let Some(top) = self.scope_stack.last_mut() {
            top.cyclomatic = top.cyclomatic.saturating_add(cyclomatic_delta);
            top.cognitive = top.cognitive.saturating_add(cognitive_delta);
        }
    }

    fn bump_meaningful_body(&mut self) {
        if let Some(top) = self.scope_stack.last_mut()
            && top.kind == ScopeKind::Except
        {
            top.except_has_meaningful_body = true;
        }
    }

    fn push_recovery_block(&mut self, span: Span) {
        self.push_scope(
            ScopeKind::Block,
            Some("recovery".to_string()),
            span,
            None,
            None,
        );
        if let Some(top) = self.scope_stack.last_mut() {
            top.awaits_indent = false;
        }
    }

    fn push_scope(
        &mut self,
        kind: ScopeKind,
        label: Option<String>,
        span: Span,
        func_idx: Option<usize>,
        class_idx: Option<usize>,
    ) {
        let depth = self.scope_stack.len() as u32;
        let next_depth = depth.saturating_add(1);
        if next_depth > self.max_nesting_depth {
            self.max_nesting_depth = next_depth;
        }

        let fn_rel_depth = match kind {
            ScopeKind::Function | ScopeKind::Class => 0,
            _ => self.current_fn_nesting().saturating_add(1),
        };

        self.ops.push(UirOp::ScopeEnter {
            kind,
            depth,
            label,
            span: span.clone(),
        });

        self.scope_stack.push(IndentFrame {
            kind,
            depth,
            awaits_indent: true,
            func_idx,
            class_idx,
            with_locks: Vec::new(),
            with_resources: Vec::new(),
            except_op_idx: None,
            except_has_meaningful_body: false,
            body_stmt_count: 0,
            start_code_lines: self.code_lines_seen.saturating_sub(1),
            body_tok_start: self.tokens.len(),
            body_tok_checksum_start: self.token_checksum,
            fn_rel_depth,
            cyclomatic: 0,
            cognitive: 0,
            max_nested: 0,
            header_span: span,
        });
    }

    fn pop_scope(&mut self, end_span: Span) {
        let Some(frame) = self.scope_stack.pop() else {
            return;
        };

        // Patch `is_swallowed` on empty / `pass` / `...` except handlers in O(1).
        if frame.kind == ScopeKind::Except
            && !frame.except_has_meaningful_body
            && let Some(op_idx) = frame.except_op_idx
            && let Some(UirOp::ExceptHandler { is_swallowed, .. }) = self.ops.get_mut(op_idx)
        {
            *is_swallowed = true;
        }

        // Release context-managed locks and resources in LIFO order on `with` exit.
        if frame.kind == ScopeKind::With {
            for target in frame.with_resources.into_iter().rev() {
                self.ops.push(UirOp::ResourceRelease {
                    target,
                    span: end_span.clone(),
                });
            }
            for target in frame.with_locks.into_iter().rev() {
                self.ops.push(UirOp::LockRelease {
                    target,
                    span: end_span.clone(),
                });
            }
        }

        self.ops.push(UirOp::ScopeExit {
            kind: frame.kind,
            depth: frame.depth,
            span: end_span.clone(),
        });

        let final_end_line = end_span.end_line.max(frame.header_span.end_line);
        let final_end_col = if end_span.end_line >= frame.header_span.end_line {
            end_span.end_col
        } else {
            frame.header_span.end_col
        };
        let final_end_byte = end_span.end_byte.max(frame.header_span.end_byte);

        if let Some(func_idx) = frame.func_idx {
            let body_hash = compute_body_hash(
                &self.tokens,
                frame.body_tok_start,
                self.token_checksum
                    .wrapping_sub(frame.body_tok_checksum_start),
            );
            let op_end = self.ops.len();
            let sloc = self
                .code_lines_seen
                .saturating_sub(frame.start_code_lines)
                .max(1);
            let func = &mut self.functions[func_idx];
            func.op_end = op_end;
            func.sloc = sloc;
            func.cyclomatic_complexity = 1u32.saturating_add(frame.cyclomatic);
            func.cognitive_complexity = frame.cognitive;
            func.max_nesting_depth = frame.max_nested;
            func.body_hash = body_hash;
            func.span.end_line = final_end_line;
            func.span.end_col = final_end_col;
            func.span.end_byte = final_end_byte;
        } else if let Some(class_idx) = frame.class_idx {
            let td = &mut self.type_defs[class_idx];
            td.span.end_line = final_end_line;
            td.span.end_col = final_end_col;
            td.span.end_byte = final_end_byte;
        } else if let Some(parent) = self.scope_stack.last_mut() {
            // Propagate complexity and nesting upward in O(1) without walking the full stack.
            parent.cyclomatic = parent.cyclomatic.saturating_add(frame.cyclomatic);
            parent.cognitive = parent.cognitive.saturating_add(frame.cognitive);
            let candidate_depth = frame.max_nested.max(frame.fn_rel_depth);
            if candidate_depth > parent.max_nested {
                parent.max_nested = candidate_depth;
            }
        }
    }
}

fn compute_body_hash(tokens: &[NormalizedToken], body_start: usize, checksum_delta: u64) -> String {
    let mut h = Fnv1a64::new();
    let end = tokens.len();
    let len = end.saturating_sub(body_start);
    h.update(&(len as u64).to_le_bytes());

    let direct_end = body_start
        .saturating_add(MAX_DIRECT_BODY_HASH_TOKENS)
        .min(end);
    for tok in tokens.get(body_start..direct_end).unwrap_or(&[]) {
        h.update_field(tok.token.as_bytes());
    }
    if len > MAX_DIRECT_BODY_HASH_TOKENS {
        h.update(&checksum_delta.to_le_bytes());
    }
    h.finish_hex()
}

fn compact_dotted_path(src: &[u8], slice: &[Token]) -> String {
    let mut out = String::new();
    for tok in slice {
        out.push_str(&tok.text_lossy(src));
    }
    out
}

fn find_header_colon(src: &[u8], stmt: &[Token]) -> Option<usize> {
    let mut depth: Vec<u8> = Vec::new();
    let mut lambda_pending = false;

    for (i, tok) in stmt.iter().enumerate() {
        let raw = tok.slice(src);
        match raw {
            b"(" | b"[" | b"{" => depth.push(raw[0]),
            b")" | b"]" | b"}" => {
                let expected = match raw[0] {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if depth.last().copied() == Some(expected) {
                    depth.pop();
                }
            }
            b"lambda" if depth.is_empty() => {
                lambda_pending = true;
            }
            b":" if depth.is_empty() => {
                if lambda_pending {
                    lambda_pending = false;
                } else {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn count_bool_ops(src: &[u8], slice: &[Token]) -> u32 {
    let mut count = 0u32;
    for tok in slice {
        if matches!(tok.slice(src), b"and" | b"or") {
            count = count.saturating_add(1);
        }
    }
    count
}

fn is_aug_assign_op(raw: &[u8]) -> bool {
    matches!(
        raw,
        b"+="
            | b"-="
            | b"*="
            | b"/="
            | b"//="
            | b"%="
            | b"**="
            | b"&="
            | b"|="
            | b"^="
            | b"<<="
            | b">>="
            | b"@="
    )
}

fn aug_assign_binop(raw: &[u8]) -> Option<&'static str> {
    match raw {
        b"+=" => Some("+"),
        b"-=" => Some("-"),
        b"*=" => Some("*"),
        b"/=" => Some("/"),
        b"//=" => Some("//"),
        b"%=" => Some("%"),
        _ => None,
    }
}

fn extract_raised_exception_type(src: &[u8], slice: &[Token]) -> Option<String> {
    if slice.is_empty() {
        return None;
    }
    let end = slice
        .iter()
        .position(|t| t.slice(src) == b"(")
        .unwrap_or(slice.len());
    let name_slice = &slice[..end];
    if name_slice.is_empty() {
        return None;
    }
    Some(compact_dotted_path(src, name_slice))
}

/// Parses inline Python suppression comments (`# noqa`, `# type: ignore`,
/// `# ur-ignore`, `# undocy-ignore`, `# nosec`).
fn parse_suppression_comment(comment: &str, span: Span) -> Option<SuppressionNote> {
    let body = comment.trim_start_matches('#').trim();
    let lower = body.to_ascii_lowercase();

    let (kind, rest) = if let Some(after) = strip_directive_prefix(&lower, body, "noqa") {
        ("noqa", after)
    } else if let Some(after) = strip_directive_prefix(&lower, body, "type: ignore") {
        ("type: ignore", after)
    } else if let Some(after) = strip_directive_prefix(&lower, body, "ur-ignore") {
        ("ur-ignore", after)
    } else if let Some(after) = strip_directive_prefix(&lower, body, "undocy-ignore") {
        ("undocy-ignore", after)
    } else {
        let after = strip_directive_prefix(&lower, body, "nosec")?;
        ("nosec", after)
    };

    let (rules_raw, reason) = split_rules_and_reason(rest);
    let mut rules = Vec::new();
    let cleaned = rules_raw
        .trim()
        .trim_start_matches([':', '['])
        .trim_end_matches(']')
        .trim();
    if !cleaned.is_empty() {
        for piece in cleaned.split([',', ' ', '\t']) {
            let trimmed = piece.trim();
            if !trimmed.is_empty() {
                rules.push(trimmed.to_string());
            }
        }
    }

    Some(SuppressionNote {
        kind: kind.to_string(),
        rules,
        reason,
        span,
    })
}

fn strip_directive_prefix<'a>(lower: &str, original: &'a str, prefix: &str) -> Option<&'a str> {
    if !lower.starts_with(prefix) {
        return None;
    }
    let after = original.get(prefix.len()..)?;
    if after.is_empty()
        || after.starts_with(|c: char| c.is_whitespace() || matches!(c, ':' | '[' | '-'))
    {
        Some(after)
    } else {
        None
    }
}

fn split_rules_and_reason(rest: &str) -> (&str, Option<String>) {
    if let Some(idx) = rest.find("--") {
        let reason = rest[idx + 2..].trim();
        return (
            rest[..idx].trim(),
            (!reason.is_empty()).then(|| reason.to_string()),
        );
    }
    if let Some(idx) = rest.find(" - ") {
        let reason = rest[idx + 3..].trim();
        return (
            rest[..idx].trim(),
            (!reason.is_empty()).then(|| reason.to_string()),
        );
    }
    if let Some(idx) = rest.find('#') {
        let reason = rest[idx + 1..].trim();
        return (
            rest[..idx].trim(),
            (!reason.is_empty()).then(|| reason.to_string()),
        );
    }
    (rest.trim(), None)
}
