//! Tree-sitter JavaScript, TypeScript, and TSX static analyzer for Undocy discovery,
//! import/call graphs, data contracts, side-effect hints, code smells, and AST fingerprints.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use tree_sitter::{Language, Node, Parser};

use crate::graph_ir::{
    CallSite, CodeSmell, ContractEntity, ContractField, DuplicateFingerprint, ExportSymbol,
    FunctionMetrics, JsImport, UnusedImport,
};
use crate::manifest::{
    DiscoverError, FileAnalysis, SideEffectHint, SideEffectKind, blake3_hex, normalize_rel_path,
    strip_utf8_bom,
};

/// Maximum AST recursion/stack depth guarding against pathological nesting.
const MAX_AST_DEPTH: usize = 128;

/// Minimum normalized AST token count required to emit a duplicate-logic fingerprint.
const MIN_DUPLICATE_TOKENS: usize = 24;

/// Maximum character length for compact side-effect detail strings.
const MAX_DETAIL_LEN: usize = 96;

/// Maximum character length for compact contract field type expressions.
const MAX_TYPE_EXPR_LEN: usize = 160;

/// HTTP verbs recognized for Express/Fastify route registrations.
const ROUTE_VERBS: &[&str] = &[
    "get", "post", "put", "delete", "patch", "options", "head", "all", "route",
];

/// Receiver identifiers commonly representing Express/Fastify routers or app instances.
const ROUTE_RECEIVERS: &[&str] = &["app", "router", "fastify", "server", "api"];

/// HTTP verbs recognized on `axios.<verb>(...)` client calls.
const AXIOS_VERBS: &[&str] = &[
    "get", "post", "put", "delete", "patch", "head", "options", "request",
];

/// `child_process` functions unconditionally treated as subprocess execution.
const UNCONDITIONAL_SUBPROCESS_FNS: &[&str] =
    &["execFile", "execFileSync", "execSync", "spawn", "spawnSync"];

/// `child_process` functions flagged when `child_process` is imported or named as receiver.
const CONTEXTUAL_SUBPROCESS_FNS: &[&str] = &["exec", "fork"];

/// Filesystem write helpers flagged on `fs`/`fs.promises` or when imported from `fs`.
const FS_WRITE_FNS: &[&str] = &[
    "writeFile",
    "writeFileSync",
    "appendFile",
    "appendFileSync",
    "createWriteStream",
];

/// Built-in/utility TS types excluded from [`ContractEntity::related_entities`].
const IGNORED_TS_TYPE_NAMES: &[&str] = &[
    "Array",
    "ReadonlyArray",
    "Record",
    "Partial",
    "Required",
    "Readonly",
    "Pick",
    "Omit",
    "Exclude",
    "Extract",
    "NonNullable",
    "ReturnType",
    "Parameters",
    "ConstructorParameters",
    "InstanceType",
    "Promise",
    "PromiseLike",
    "Map",
    "Set",
    "WeakMap",
    "WeakSet",
    "Date",
    "RegExp",
    "Error",
    "Buffer",
    "Uint8Array",
    "Int8Array",
    "Uint16Array",
    "Int16Array",
    "Uint32Array",
    "Int32Array",
    "Float32Array",
    "Float64Array",
    "ArrayBuffer",
    "React",
    "FC",
    "FunctionComponent",
    "ReactNode",
    "ReactElement",
    "JSX",
    "HTMLElement",
    "Element",
    "Node",
    "Event",
    "Request",
    "Response",
    "Headers",
    "URL",
    "URLSearchParams",
];

/// JS/TS grammar flavor selected by source file extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsTsFlavor {
    JavaScript,
    TypeScript,
    Tsx,
}

impl JsTsFlavor {
    fn from_rel_path(norm_rel: &str) -> Self {
        let ext = Path::new(norm_rel)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("ts" | "mts" | "cts") => Self::TypeScript,
            Some("tsx") => Self::Tsx,
            _ => Self::JavaScript,
        }
    }

    const fn language_tag(self) -> &'static str {
        match self {
            Self::JavaScript => "javascript",
            Self::TypeScript | Self::Tsx => "typescript",
        }
    }

    const fn is_typescript(self) -> bool {
        matches!(self, Self::TypeScript | Self::Tsx)
    }
}

/// Stateful tree-sitter analyzer holding reusable JS, TS, and TSX parsers.
pub struct JsTsAnalyzer {
    js_parser: Parser,
    ts_parser: Parser,
    tsx_parser: Parser,
}

impl JsTsAnalyzer {
    /// Construct a new [`JsTsAnalyzer`] initialized with JavaScript, TypeScript, and TSX grammars.
    ///
    /// # Errors
    /// Returns [`DiscoverError::GrammarInit`] if any tree-sitter grammar fails to bind.
    pub fn new() -> Result<Self, DiscoverError> {
        let js_parser = init_parser(
            Language::from(tree_sitter_javascript::LANGUAGE),
            "javascript",
        )?;
        let ts_parser = init_parser(
            Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
            "typescript",
        )?;
        let tsx_parser = init_parser(Language::from(tree_sitter_typescript::LANGUAGE_TSX), "tsx")?;
        Ok(Self {
            js_parser,
            ts_parser,
            tsx_parser,
        })
    }

    /// Read and statically analyze a JS/TS/JSX/TSX source file relative to `root`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] if the file cannot be read. Syntax errors and invalid
    /// UTF-8 are recorded non-fatally in [`FileAnalysis::parse_warning`].
    pub fn analyze_file(
        &mut self,
        root: &Path,
        path: &Path,
    ) -> Result<FileAnalysis, DiscoverError> {
        let rel_path = normalize_rel_path(root, path);
        let raw_bytes = fs::read(path).map_err(|source| DiscoverError::Io {
            path: rel_path.clone(),
            source,
        })?;
        self.analyze_source(&rel_path, &raw_bytes)
    }

    /// Analyze raw JS/TS/JSX/TSX source bytes associated with workspace-relative `rel_path`.
    ///
    /// Never aborts on syntax errors or invalid UTF-8; problems are surfaced in
    /// [`FileAnalysis::parse_warning`] while best-effort extraction continues.
    ///
    /// # Errors
    /// Reserved for fatal analyzer errors; currently always returns `Ok`.
    pub fn analyze_source(
        &mut self,
        rel_path: &str,
        raw_bytes: &[u8],
    ) -> Result<FileAnalysis, DiscoverError> {
        let norm_rel = rel_path.replace('\\', "/");
        let flavor = JsTsFlavor::from_rel_path(&norm_rel);
        let digest = blake3_hex(raw_bytes);
        let is_test_file = is_test_rel_path(&norm_rel);
        let path_entrypoint = is_entrypoint_rel_path(&norm_rel, is_test_file);

        let mut parse_warning: Option<String> = None;
        let decoded = match std::str::from_utf8(raw_bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => {
                parse_warning = Some("invalid UTF-8 bytes decoded lossily".to_owned());
                String::from_utf8_lossy(raw_bytes).into_owned()
            }
        };
        let clean_src = strip_utf8_bom(&decoded);
        let loc = clean_src.lines().count();
        let src_bytes = clean_src.as_bytes();

        let parser = match flavor {
            JsTsFlavor::JavaScript => &mut self.js_parser,
            JsTsFlavor::TypeScript => &mut self.ts_parser,
            JsTsFlavor::Tsx => &mut self.tsx_parser,
        };

        let Some(tree) = parser.parse(clean_src, None) else {
            return Ok(FileAnalysis {
                rel_path: norm_rel,
                language: flavor.language_tag().to_owned(),
                loc,
                blake3_digest: digest,
                is_entrypoint: path_entrypoint,
                is_test_file,
                doc_coverage_ratio: 1.0,
                parse_warning: Some("tree-sitter failed to produce syntax tree".to_owned()),
                ..FileAnalysis::default()
            });
        };

        let root = tree.root_node();
        if root.has_error() && parse_warning.is_none() {
            parse_warning = Some("syntax error detected in JS/TS source".to_owned());
        }

        let mut ctx = AnalysisCtx::new(norm_rel, flavor, path_entrypoint, src_bytes);
        ctx.pre_scan_imports(root);
        ctx.visit_node(root, 0, true, false);
        Ok(ctx.into_analysis(is_test_file, loc, digest, parse_warning))
    }
}

fn init_parser(language: Language, label: &'static str) -> Result<Parser, DiscoverError> {
    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|err| DiscoverError::GrammarInit {
            language: label,
            reason: err.to_string(),
        })?;
    Ok(parser)
}

/// Internal per-file AST walk accumulator.
struct AnalysisCtx<'a> {
    rel_path: String,
    flavor: JsTsFlavor,
    is_entrypoint: bool,
    src: &'a [u8],
    caller_stack: Vec<String>,
    class_stack: Vec<String>,
    handled_require_calls: BTreeSet<usize>,
    tracked_import_bindings: Vec<(String, u32)>,
    used_identifiers: BTreeSet<String>,
    has_child_process_import: bool,
    has_fs_import: bool,
    has_http_import: bool,
    imported_subprocess_fns: BTreeSet<String>,
    imported_fs_write_fns: BTreeSet<String>,
    imported_http_fns: BTreeSet<String>,
    child_process_aliases: BTreeSet<String>,
    fs_aliases: BTreeSet<String>,
    http_aliases: BTreeSet<String>,
    axios_aliases: BTreeSet<String>,
    js_imports: Vec<JsImport>,
    defined_exports: Vec<ExportSymbol>,
    call_sites: Vec<CallSite>,
    contract_entities: Vec<ContractEntity>,
    dynamic_dispatch_hints: BTreeSet<String>,
    http_client_targets: BTreeSet<String>,
    env_reads: BTreeSet<String>,
    side_effects: Vec<SideEffectHint>,
    functions: Vec<FunctionMetrics>,
    code_smells: Vec<CodeSmell>,
    duplicate_fingerprints: Vec<DuplicateFingerprint>,
    top_or_exported_fn_total: usize,
    top_or_exported_fn_documented: usize,
}

impl<'a> AnalysisCtx<'a> {
    fn new(rel_path: String, flavor: JsTsFlavor, path_entrypoint: bool, src: &'a [u8]) -> Self {
        let mut dynamic_dispatch_hints = BTreeSet::new();
        if path_entrypoint && is_nextjs_route_path(&rel_path) {
            dynamic_dispatch_hints.insert("nextjs_route".to_owned());
        }
        Self {
            rel_path,
            flavor,
            is_entrypoint: path_entrypoint,
            src,
            caller_stack: Vec::new(),
            class_stack: Vec::new(),
            handled_require_calls: BTreeSet::new(),
            tracked_import_bindings: Vec::new(),
            used_identifiers: BTreeSet::new(),
            has_child_process_import: false,
            has_fs_import: false,
            has_http_import: false,
            imported_subprocess_fns: BTreeSet::new(),
            imported_fs_write_fns: BTreeSet::new(),
            imported_http_fns: BTreeSet::new(),
            child_process_aliases: BTreeSet::new(),
            fs_aliases: BTreeSet::new(),
            http_aliases: BTreeSet::new(),
            axios_aliases: BTreeSet::from(["axios".to_owned()]),
            js_imports: Vec::new(),
            defined_exports: Vec::new(),
            call_sites: Vec::new(),
            contract_entities: Vec::new(),
            dynamic_dispatch_hints,
            http_client_targets: BTreeSet::new(),
            env_reads: BTreeSet::new(),
            side_effects: Vec::new(),
            functions: Vec::new(),
            code_smells: Vec::new(),
            duplicate_fingerprints: Vec::new(),
            top_or_exported_fn_total: 0,
            top_or_exported_fn_documented: 0,
        }
    }

    fn current_caller(&self) -> &str {
        self.caller_stack.last().map_or("<module>", String::as_str)
    }

    /// Pre-collect module import aliases so side-effect attribution does not depend on order.
    fn pre_scan_imports(&mut self, root: Node<'_>) {
        let mut cursor = root.walk();
        for child in root.named_children(&mut cursor) {
            if child.kind() == "import_statement"
                && let Some(spec_node) = child.child_by_field_name("source")
                && let Some(spec) = unquote_string_node(spec_node, self.src)
            {
                let mut ns_or_default = Vec::new();
                let mut named_pairs = Vec::new();
                collect_import_clause_details(
                    child,
                    self.src,
                    &mut ns_or_default,
                    &mut named_pairs,
                );
                self.register_module_effects(&spec, &ns_or_default, &named_pairs);
            }
        }
    }

    fn register_module_effects(
        &mut self,
        specifier: &str,
        ns_or_default: &[String],
        named_pairs: &[(String, String)],
    ) {
        let normalized = specifier.strip_prefix("node:").unwrap_or(specifier);
        match normalized {
            "child_process" => {
                self.has_child_process_import = true;
                for alias in ns_or_default {
                    self.child_process_aliases.insert(alias.clone());
                }
                for (orig, local) in named_pairs {
                    if CONTEXTUAL_SUBPROCESS_FNS.contains(&orig.as_str())
                        || UNCONDITIONAL_SUBPROCESS_FNS.contains(&orig.as_str())
                    {
                        self.imported_subprocess_fns.insert(local.clone());
                    }
                }
            }
            "fs" | "fs/promises" => {
                self.has_fs_import = true;
                for alias in ns_or_default {
                    self.fs_aliases.insert(alias.clone());
                }
                for (orig, local) in named_pairs {
                    if FS_WRITE_FNS.contains(&orig.as_str()) {
                        self.imported_fs_write_fns.insert(local.clone());
                    }
                }
            }
            "http" | "https" => {
                self.has_http_import = true;
                for alias in ns_or_default {
                    self.http_aliases.insert(alias.clone());
                }
                for (orig, local) in named_pairs {
                    if matches!(orig.as_str(), "request" | "get") {
                        self.imported_http_fns.insert(local.clone());
                    }
                }
            }
            "axios" => {
                for alias in ns_or_default {
                    self.axios_aliases.insert(alias.clone());
                }
            }
            _ => {}
        }
    }

    fn push_side_effect(&mut self, kind: SideEffectKind, line: u32, detail: &str) {
        self.side_effects.push(SideEffectHint {
            kind,
            file: self.rel_path.clone(),
            line,
            detail: compact_text(detail, MAX_DETAIL_LEN),
        });
    }

    fn push_smell(&mut self, rule_id: &str, severity: &str, line: u32, message: &str) {
        self.code_smells.push(CodeSmell {
            rule_id: rule_id.to_owned(),
            severity: severity.to_owned(),
            file: self.rel_path.clone(),
            line,
            message: message.to_owned(),
        });
    }

    fn record_function(
        &mut self,
        name: &str,
        decl_node: Node<'_>,
        body_node: Node<'_>,
        has_docs: bool,
        is_top_or_exported: bool,
    ) {
        let line = line_of(decl_node);
        let loc = decl_node
            .end_position()
            .row
            .saturating_sub(decl_node.start_position().row)
            .saturating_add(1);
        let mut cyclomatic: u32 = 1;
        let mut max_nesting: u32 = 0;
        walk_complexity(
            body_node,
            self.src,
            0,
            0,
            &mut cyclomatic,
            &mut max_nesting,
            false,
        );

        self.functions.push(FunctionMetrics {
            name: name.to_owned(),
            line,
            loc,
            cyclomatic,
            max_nesting,
            has_docs,
        });

        if is_top_or_exported {
            self.top_or_exported_fn_total += 1;
            if has_docs {
                self.top_or_exported_fn_documented += 1;
            }
        }

        if let Some(fp) = build_duplicate_fingerprint(name, &self.rel_path, line, body_node) {
            self.duplicate_fingerprints.push(fp);
        }
    }

    fn visit_node(
        &mut self,
        node: Node<'_>,
        depth: usize,
        in_top_level: bool,
        export_context_docs: bool,
    ) {
        if depth > MAX_AST_DEPTH {
            return;
        }
        let kind = node.kind();

        // Record identifier occurrences outside `import_statement` subtrees for unused-import checks.
        if kind == "import_statement" {
            self.handle_import_statement(node);
            return;
        }

        match kind {
            "identifier" | "type_identifier" | "shorthand_property_identifier" => {
                let text = node_text(node, self.src);
                if !text.is_empty() {
                    self.used_identifiers.insert(text.to_owned());
                }
                if kind == "type_identifier"
                    && self.flavor.is_typescript()
                    && text.trim() == "any"
                    && node.parent().is_none_or(|p| p.kind() != "predefined_type")
                {
                    self.push_smell(
                        "ts_explicit_any",
                        "low",
                        line_of(node),
                        "Explicit TypeScript `any` type bypasses static type checking",
                    );
                }
            }
            "decorator" => {
                let dec_text = compact_text(node_text(node, self.src), 48);
                let hint = if dec_text.is_empty() {
                    "decorator".to_owned()
                } else {
                    format!("decorator:{dec_text}")
                };
                self.dynamic_dispatch_hints.insert(hint);
            }
            "predefined_type" => {
                if self.flavor.is_typescript() && node_text(node, self.src).trim() == "any" {
                    self.push_smell(
                        "ts_explicit_any",
                        "low",
                        line_of(node),
                        "Explicit TypeScript `any` type bypasses static type checking",
                    );
                }
            }
            "jsx_attribute" => {
                if let Some(attr_name) = node.named_child(0)
                    && node_text(attr_name, self.src) == "dangerouslySetInnerHTML"
                {
                    self.push_smell(
                        "react_dangerous_html",
                        "high",
                        line_of(node),
                        "Usage of React `dangerouslySetInnerHTML` may introduce XSS risk",
                    );
                }
            }
            "pair" => {
                if let Some(key_node) = node.child_by_field_name("key")
                    && node_text(key_node, self.src).trim_matches(['"', '\''])
                        == "dangerouslySetInnerHTML"
                {
                    self.push_smell(
                        "react_dangerous_html",
                        "high",
                        line_of(node),
                        "Usage of React `dangerouslySetInnerHTML` may introduce XSS risk",
                    );
                }
            }
            "catch_clause" => {
                if let Some(body) = node.child_by_field_name("body")
                    && is_empty_statement_block(body)
                {
                    self.push_smell(
                        "js_empty_catch",
                        "medium",
                        line_of(node),
                        "Empty `catch` block silently swallows thrown errors",
                    );
                }
            }
            "export_statement" => {
                self.handle_export_statement(node, depth, in_top_level);
                return;
            }
            "function_declaration" | "generator_function_declaration" => {
                self.handle_function_decl(node, depth, in_top_level, false, export_context_docs);
                return;
            }
            "class_declaration" | "abstract_class_declaration" => {
                self.handle_class_decl(node, depth, false, export_context_docs);
                return;
            }
            "interface_declaration" => {
                self.handle_interface_decl(node, depth, false, export_context_docs);
                return;
            }
            "type_alias_declaration" => {
                self.handle_type_alias_decl(node, depth, false, export_context_docs);
                return;
            }
            "enum_declaration" => {
                self.handle_enum_decl(node, depth, false, export_context_docs);
                return;
            }
            "method_definition" => {
                self.handle_method_def(node, depth);
                return;
            }
            "lexical_declaration" | "variable_declaration" => {
                self.handle_variable_decl(node, depth, in_top_level, false, export_context_docs);
                return;
            }
            "assignment_expression" => {
                self.handle_assignment_expression(node);
            }
            "call_expression" => {
                self.handle_call_expression(node);
            }
            "new_expression" => {
                self.handle_new_expression(node);
            }
            "member_expression" | "subscript_expression" if self.try_extract_env_read(node) => {
                return;
            }
            _ => {}
        }

        // Recurse into children for standard containers; statements inside `program` stay top-level.
        let child_top_level = in_top_level && kind == "program";
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.visit_node(child, depth + 1, child_top_level, false);
        }
    }

    fn handle_import_statement(&mut self, node: Node<'_>) {
        let Some(spec_node) = node.child_by_field_name("source") else {
            return;
        };
        let Some(specifier) = unquote_string_node(spec_node, self.src) else {
            return;
        };
        let line = line_of(node);
        let mut names = Vec::new();
        let mut tracked_names = Vec::new();
        let mut ns_or_default = Vec::new();
        let mut named_pairs = Vec::new();

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() == "import_clause" {
                let mut clause_cursor = child.walk();
                for item in child.named_children(&mut clause_cursor) {
                    match item.kind() {
                        "identifier" => {
                            let name = node_text(item, self.src).to_owned();
                            if !name.is_empty() {
                                names.push(name.clone());
                                tracked_names.push(name.clone());
                                ns_or_default.push(name);
                            }
                        }
                        "namespace_import" => {
                            if let Some(ident) = find_first_child_kind(item, "identifier") {
                                let name = node_text(ident, self.src).to_owned();
                                if !name.is_empty() {
                                    // Keep `JsImport::names` empty for `import *` per IR contract,
                                    // while still tracking the binding for `unused_imports`.
                                    tracked_names.push(name.clone());
                                    ns_or_default.push(name);
                                }
                            }
                        }
                        "named_imports" => {
                            let mut spec_cursor = item.walk();
                            for spec in item.named_children(&mut spec_cursor) {
                                if spec.kind() == "import_specifier"
                                    && let Some(orig_node) = spec.child_by_field_name("name")
                                {
                                    let orig = node_text(orig_node, self.src).to_owned();
                                    let local = spec.child_by_field_name("alias").map_or_else(
                                        || orig.clone(),
                                        |a| node_text(a, self.src).to_owned(),
                                    );
                                    if !local.is_empty() {
                                        names.push(local.clone());
                                        tracked_names.push(local.clone());
                                        named_pairs.push((orig, local));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // Also handle CommonJS-less module-level imports inside `register_module_effects`.
        self.register_module_effects(&specifier, &ns_or_default, &named_pairs);

        for binding in tracked_names {
            self.tracked_import_bindings.push((binding, line));
        }

        self.js_imports.push(JsImport {
            specifier,
            names,
            is_reexport: false,
            is_dynamic: false,
            line,
        });
    }

    fn handle_export_statement(&mut self, node: Node<'_>, depth: usize, in_top_level: bool) {
        if depth > MAX_AST_DEPTH {
            return;
        }
        let line = line_of(node);
        let export_docs = has_preceding_jsdoc(node, self.src);
        let is_default = has_direct_token(node, "default");

        // Re-export: `export ... from "spec"`
        if let Some(spec_node) = node.child_by_field_name("source")
            && let Some(specifier) = unquote_string_node(spec_node, self.src)
        {
            let mut names = Vec::new();
            if let Some(clause) = find_first_child_kind(node, "export_clause") {
                let mut cursor = clause.walk();
                for spec in clause.named_children(&mut cursor) {
                    if spec.kind() == "export_specifier"
                        && let Some(orig_node) = spec.child_by_field_name("name")
                    {
                        let local = spec.child_by_field_name("alias").unwrap_or(orig_node);
                        let name = node_text(local, self.src).to_owned();
                        if !name.is_empty() {
                            names.push(name);
                        }
                    }
                }
            }
            self.js_imports.push(JsImport {
                specifier,
                names,
                is_reexport: true,
                is_dynamic: false,
                line,
            });
            return;
        }

        // Local export clause: `export { foo, bar as baz }`
        if let Some(clause) = find_first_child_kind(node, "export_clause") {
            let mut cursor = clause.walk();
            for spec in clause.named_children(&mut cursor) {
                if spec.kind() == "export_specifier"
                    && let Some(orig_node) = spec.child_by_field_name("name")
                {
                    let orig = node_text(orig_node, self.src).to_owned();
                    if !orig.is_empty() {
                        self.used_identifiers.insert(orig.clone());
                    }
                    let exported = spec
                        .child_by_field_name("alias")
                        .map_or(orig, |a| node_text(a, self.src).to_owned());
                    if !exported.is_empty() {
                        self.defined_exports.push(ExportSymbol {
                            name: exported,
                            kind: "const".to_owned(),
                            line: line_of(spec),
                            has_docs: export_docs,
                        });
                    }
                }
            }
            return;
        }

        // Exported declaration: `export function ...`, `export interface ...`, etc.
        if let Some(decl) = node.child_by_field_name("declaration") {
            match decl.kind() {
                "function_declaration" | "generator_function_declaration" => {
                    self.handle_function_decl(decl, depth + 1, in_top_level, true, export_docs);
                    if is_default && decl.child_by_field_name("name").is_none() {
                        self.defined_exports.push(ExportSymbol {
                            name: "default".to_owned(),
                            kind: "default".to_owned(),
                            line,
                            has_docs: export_docs,
                        });
                    }
                }
                "class_declaration" | "abstract_class_declaration" => {
                    self.handle_class_decl(decl, depth + 1, true, export_docs);
                    if is_default && decl.child_by_field_name("name").is_none() {
                        self.defined_exports.push(ExportSymbol {
                            name: "default".to_owned(),
                            kind: "default".to_owned(),
                            line,
                            has_docs: export_docs,
                        });
                    }
                }
                "interface_declaration" => {
                    self.handle_interface_decl(decl, depth + 1, true, export_docs);
                }
                "type_alias_declaration" => {
                    self.handle_type_alias_decl(decl, depth + 1, true, export_docs);
                }
                "enum_declaration" => {
                    self.handle_enum_decl(decl, depth + 1, true, export_docs);
                }
                "lexical_declaration" | "variable_declaration" => {
                    self.handle_variable_decl(decl, depth + 1, in_top_level, true, export_docs);
                }
                _ => {
                    self.visit_node(decl, depth + 1, in_top_level, export_docs);
                }
            }
            return;
        }

        // `export default <expr>`
        if is_default {
            let value_node = node.child_by_field_name("value");
            let sym_name = value_node
                .and_then(|val| match val.kind() {
                    "identifier" => Some(node_text(val, self.src).to_owned()),
                    "function_expression"
                    | "generator_function"
                    | "class"
                    | "function_declaration"
                    | "class_declaration" => val
                        .child_by_field_name("name")
                        .map(|n| node_text(n, self.src).to_owned()),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "default".to_owned());

            self.defined_exports.push(ExportSymbol {
                name: sym_name.clone(),
                kind: "default".to_owned(),
                line,
                has_docs: export_docs,
            });

            if let Some(val) = value_node {
                if matches!(
                    val.kind(),
                    "arrow_function" | "function_expression" | "generator_function"
                ) && let Some(body) = val.child_by_field_name("body")
                {
                    self.record_function(&sym_name, val, body, export_docs, true);
                    self.caller_stack.push(sym_name);
                    self.visit_function_parts(val, depth + 1);
                    self.caller_stack.pop();
                } else {
                    self.visit_node(val, depth + 1, in_top_level, export_docs);
                }
            }
            return;
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.visit_node(child, depth + 1, in_top_level, export_docs);
        }
    }

    fn handle_function_decl(
        &mut self,
        node: Node<'_>,
        depth: usize,
        in_top_level: bool,
        is_exported: bool,
        export_context_docs: bool,
    ) {
        let name = node
            .child_by_field_name("name")
            .map(|n| node_text(n, self.src).to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let has_docs = export_context_docs || has_preceding_jsdoc(node, self.src);
        let line = line_of(node);

        if is_exported && name != "default" {
            self.defined_exports.push(ExportSymbol {
                name: name.clone(),
                kind: "fn".to_owned(),
                line,
                has_docs,
            });
        }

        if let Some(body) = node.child_by_field_name("body") {
            self.record_function(&name, node, body, has_docs, is_exported || in_top_level);
        }

        self.caller_stack.push(name);
        self.visit_function_parts(node, depth + 1);
        self.caller_stack.pop();
    }

    fn handle_method_def(&mut self, node: Node<'_>, depth: usize) {
        let method_name = node
            .child_by_field_name("name")
            .map(|n| node_text(n, self.src).trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "<method>".to_owned());
        let qualified = match self.class_stack.last() {
            Some(cls) => format!("{cls}.{method_name}"),
            None => method_name,
        };
        let has_docs = has_preceding_jsdoc(node, self.src);

        if let Some(body) = node.child_by_field_name("body") {
            self.record_function(&qualified, node, body, has_docs, false);
        }

        self.caller_stack.push(qualified);
        self.visit_function_parts(node, depth + 1);
        self.caller_stack.pop();
    }

    fn visit_function_parts(&mut self, node: Node<'_>, depth: usize) {
        if depth > MAX_AST_DEPTH {
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            // Avoid re-counting the function's own name as a usage of an imported binding.
            if node
                .child_by_field_name("name")
                .is_some_and(|n| n.id() == child.id())
            {
                continue;
            }
            self.visit_node(child, depth + 1, false, false);
        }
    }

    fn handle_variable_decl(
        &mut self,
        node: Node<'_>,
        depth: usize,
        in_top_level: bool,
        is_exported: bool,
        export_context_docs: bool,
    ) {
        if depth > MAX_AST_DEPTH {
            return;
        }
        let decl_docs = export_context_docs || has_preceding_jsdoc(node, self.src);
        let export_kind = if has_direct_token(node, "const") {
            "const"
        } else if has_direct_token(node, "let") {
            "let"
        } else {
            "var"
        };

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() != "variable_declarator" {
                self.visit_node(child, depth + 1, false, false);
                continue;
            }
            let name_node = child.child_by_field_name("name");
            let value_node = child.child_by_field_name("value");
            let type_node = child.child_by_field_name("type");

            if let Some(tn) = type_node {
                self.visit_node(tn, depth + 1, false, false);
            }

            if is_exported && let Some(nn) = name_node {
                for bound in extract_pattern_bindings(nn, self.src) {
                    self.defined_exports.push(ExportSymbol {
                        name: bound,
                        kind: export_kind.to_owned(),
                        line: line_of(child),
                        has_docs: decl_docs,
                    });
                }
            }

            if let Some(val) = value_node {
                // Capture CommonJS `const x = require("...")` bindings cleanly.
                if val.kind() == "call_expression"
                    && let Some(spec) = self.extract_require_specifier(val)
                {
                    let bindings = name_node
                        .map(|nn| extract_pattern_bindings(nn, self.src))
                        .unwrap_or_default();
                    let named_pairs = name_node
                        .map(|nn| extract_require_named_pairs(nn, self.src))
                        .unwrap_or_default();
                    let ns_aliases = if name_node.is_some_and(|nn| nn.kind() == "identifier") {
                        bindings.clone()
                    } else {
                        Vec::new()
                    };
                    self.register_module_effects(&spec, &ns_aliases, &named_pairs);
                    self.js_imports.push(JsImport {
                        specifier: spec,
                        names: bindings,
                        is_reexport: false,
                        is_dynamic: false,
                        line: line_of(val),
                    });
                    self.handled_require_calls.insert(val.id());
                    continue;
                }

                // Capture `const { KEY } = process.env` / `import.meta.env` destructuring.
                if let Some(nn) = name_node
                    && nn.kind() == "object_pattern"
                    && is_env_object(val, self.src)
                {
                    self.extract_env_destructuring(nn);
                    continue;
                }

                // Capture arrow/function expressions assigned to `const name = ...`.
                if matches!(
                    val.kind(),
                    "arrow_function" | "function_expression" | "generator_function"
                ) && let Some(nn) = name_node
                    && nn.kind() == "identifier"
                {
                    let fn_name = node_text(nn, self.src).to_owned();
                    let fn_docs = decl_docs || has_preceding_jsdoc(child, self.src);
                    if let Some(body) = val.child_by_field_name("body") {
                        self.record_function(
                            &fn_name,
                            child,
                            body,
                            fn_docs,
                            is_exported || in_top_level,
                        );
                    }
                    self.caller_stack.push(fn_name);
                    self.visit_function_parts(val, depth + 1);
                    self.caller_stack.pop();
                    continue;
                }

                self.visit_node(val, depth + 1, false, false);
            }
        }
    }

    fn handle_class_decl(
        &mut self,
        node: Node<'_>,
        depth: usize,
        is_exported: bool,
        export_context_docs: bool,
    ) {
        let class_name = node
            .child_by_field_name("name")
            .map(|n| node_text(n, self.src).to_owned())
            .filter(|s| !s.is_empty());
        let has_docs = export_context_docs || has_preceding_jsdoc(node, self.src);
        let line = line_of(node);

        if let Some(ref name) = class_name {
            if is_exported {
                self.defined_exports.push(ExportSymbol {
                    name: name.clone(),
                    kind: "class".to_owned(),
                    line,
                    has_docs,
                });
            }
            let fields = extract_class_fields(node, self.src);
            let related_entities = collect_related_from_fields(&fields, name);
            self.contract_entities.push(ContractEntity {
                id: format!("{}::{name}", self.rel_path),
                name: name.clone(),
                kind: "class".to_owned(),
                language: self.flavor.language_tag().to_owned(),
                file: self.rel_path.clone(),
                line,
                fields,
                related_entities,
            });
            self.class_stack.push(name.clone());
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if node
                .child_by_field_name("name")
                .is_some_and(|n| n.id() == child.id())
            {
                continue;
            }
            self.visit_node(child, depth + 1, false, false);
        }

        if class_name.is_some() {
            self.class_stack.pop();
        }
    }

    fn handle_interface_decl(
        &mut self,
        node: Node<'_>,
        depth: usize,
        is_exported: bool,
        export_context_docs: bool,
    ) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = node_text(name_node, self.src).to_owned();
        if name.is_empty() {
            return;
        }
        let has_docs = export_context_docs || has_preceding_jsdoc(node, self.src);
        let line = line_of(node);
        if is_exported {
            self.defined_exports.push(ExportSymbol {
                name: name.clone(),
                kind: "interface".to_owned(),
                line,
                has_docs,
            });
        }

        let fields = node
            .child_by_field_name("body")
            .map(|body| extract_object_type_fields(body, self.src))
            .unwrap_or_default();
        let related_entities = collect_related_from_fields(&fields, &name);

        self.contract_entities.push(ContractEntity {
            id: format!("{}::{name}", self.rel_path),
            name,
            kind: "interface".to_owned(),
            language: self.flavor.language_tag().to_owned(),
            file: self.rel_path.clone(),
            line,
            fields,
            related_entities,
        });

        // Visit body and heritage clauses for `ts_explicit_any` and `used_identifiers`.
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.id() == name_node.id() {
                continue;
            }
            self.visit_node(child, depth + 1, false, false);
        }
    }

    fn handle_type_alias_decl(
        &mut self,
        node: Node<'_>,
        depth: usize,
        is_exported: bool,
        export_context_docs: bool,
    ) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = node_text(name_node, self.src).to_owned();
        if name.is_empty() {
            return;
        }
        let has_docs = export_context_docs || has_preceding_jsdoc(node, self.src);
        let line = line_of(node);
        if is_exported {
            self.defined_exports.push(ExportSymbol {
                name: name.clone(),
                kind: "type".to_owned(),
                line,
                has_docs,
            });
        }

        let fields = if let Some(val_node) = node.child_by_field_name("value") {
            if matches!(val_node.kind(), "object_type" | "interface_body") {
                extract_object_type_fields(val_node, self.src)
            } else {
                let expr = compact_text(node_text(val_node, self.src), MAX_TYPE_EXPR_LEN);
                let optional = is_optional_type_expr(false, &expr);
                vec![ContractField {
                    name: "value".to_owned(),
                    type_expr: expr,
                    optional,
                }]
            }
        } else {
            Vec::new()
        };
        let related_entities = collect_related_from_fields(&fields, &name);

        self.contract_entities.push(ContractEntity {
            id: format!("{}::{name}", self.rel_path),
            name,
            kind: "type_alias".to_owned(),
            language: self.flavor.language_tag().to_owned(),
            file: self.rel_path.clone(),
            line,
            fields,
            related_entities,
        });

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.id() == name_node.id() {
                continue;
            }
            self.visit_node(child, depth + 1, false, false);
        }
    }

    fn handle_enum_decl(
        &mut self,
        node: Node<'_>,
        depth: usize,
        is_exported: bool,
        export_context_docs: bool,
    ) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = node_text(name_node, self.src).to_owned();
        if name.is_empty() {
            return;
        }
        let has_docs = export_context_docs || has_preceding_jsdoc(node, self.src);
        let line = line_of(node);
        if is_exported {
            self.defined_exports.push(ExportSymbol {
                name: name.clone(),
                kind: "enum".to_owned(),
                line,
                has_docs,
            });
        }

        let fields = node
            .child_by_field_name("body")
            .map(|body| extract_enum_fields(body, self.src))
            .unwrap_or_default();

        self.contract_entities.push(ContractEntity {
            id: format!("{}::{name}", self.rel_path),
            name,
            kind: "enum".to_owned(),
            language: self.flavor.language_tag().to_owned(),
            file: self.rel_path.clone(),
            line,
            fields,
            related_entities: Vec::new(),
        });

        if let Some(body) = node.child_by_field_name("body") {
            self.visit_node(body, depth + 1, false, false);
        }
    }

    fn handle_assignment_expression(&mut self, node: Node<'_>) {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        let left_text = compact_member_path(node_text(left, self.src));
        let line = line_of(node);
        let has_docs = has_preceding_jsdoc(node, self.src);

        if left_text == "module.exports" {
            match right.kind() {
                "object" => {
                    let mut emitted = false;
                    let mut cursor = right.walk();
                    for prop in right.named_children(&mut cursor) {
                        let prop_name = match prop.kind() {
                            "shorthand_property_identifier" => {
                                Some(node_text(prop, self.src).to_owned())
                            }
                            "pair" => prop.child_by_field_name("key").map(|k| {
                                node_text(k, self.src).trim_matches(['"', '\'']).to_owned()
                            }),
                            "method_definition" => prop
                                .child_by_field_name("name")
                                .map(|k| node_text(k, self.src).trim().to_owned()),
                            _ => None,
                        };
                        if let Some(name) = prop_name.filter(|s| !s.is_empty()) {
                            let kind = if prop.kind() == "method_definition" {
                                "fn"
                            } else {
                                "const"
                            };
                            self.defined_exports.push(ExportSymbol {
                                name,
                                kind: kind.to_owned(),
                                line: line_of(prop),
                                has_docs,
                            });
                            emitted = true;
                        }
                    }
                    if !emitted {
                        self.defined_exports.push(ExportSymbol {
                            name: "default".to_owned(),
                            kind: "default".to_owned(),
                            line,
                            has_docs,
                        });
                    }
                }
                "identifier" => {
                    let sym = node_text(right, self.src).to_owned();
                    self.defined_exports.push(ExportSymbol {
                        name: if sym.is_empty() {
                            "default".to_owned()
                        } else {
                            sym
                        },
                        kind: "default".to_owned(),
                        line,
                        has_docs,
                    });
                }
                "function_expression" | "generator_function" | "class" => {
                    let sym = right
                        .child_by_field_name("name")
                        .map(|n| node_text(n, self.src).to_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "default".to_owned());
                    self.defined_exports.push(ExportSymbol {
                        name: sym,
                        kind: "default".to_owned(),
                        line,
                        has_docs,
                    });
                }
                _ => {
                    self.defined_exports.push(ExportSymbol {
                        name: "default".to_owned(),
                        kind: "default".to_owned(),
                        line,
                        has_docs,
                    });
                }
            }
        } else if let Some(member) = left_text
            .strip_prefix("module.exports.")
            .or_else(|| left_text.strip_prefix("exports."))
            && !member.is_empty()
            && !member.contains('.')
        {
            let kind = if matches!(
                right.kind(),
                "arrow_function" | "function_expression" | "generator_function"
            ) {
                "fn"
            } else {
                "const"
            };
            self.defined_exports.push(ExportSymbol {
                name: member.to_owned(),
                kind: kind.to_owned(),
                line,
                has_docs,
            });
        }
    }

    fn handle_call_expression(&mut self, node: Node<'_>) {
        let Some(func_node) = node.child_by_field_name("function") else {
            return;
        };
        let line = line_of(node);

        // Dynamic `import("...")`
        if func_node.kind() == "import" {
            self.dynamic_dispatch_hints
                .insert("dynamic_import".to_owned());
            if let Some(first_arg) = first_call_arg(node)
                && let Some(specifier) = unquote_string_node(first_arg, self.src)
            {
                self.js_imports.push(JsImport {
                    specifier,
                    names: Vec::new(),
                    is_reexport: false,
                    is_dynamic: true,
                    line,
                });
            }
            return;
        }

        // CommonJS `require("...")` (unless already captured in `handle_variable_decl`)
        if !self.handled_require_calls.contains(&node.id())
            && let Some(specifier) = self.extract_require_specifier(node)
        {
            self.register_module_effects(&specifier, &[], &[]);
            self.js_imports.push(JsImport {
                specifier,
                names: Vec::new(),
                is_reexport: false,
                is_dynamic: false,
                line,
            });
        }

        let Some(callee) = extract_callee_name(func_node, self.src) else {
            return;
        };

        self.call_sites.push(CallSite {
            caller: self.current_caller().to_owned(),
            callee: callee.clone(),
            line,
        });

        // `eval(...)` / `window.eval(...)` / `globalThis.eval(...)`
        if matches!(callee.as_str(), "eval" | "window.eval" | "globalThis.eval") {
            self.dynamic_dispatch_hints.insert("eval".to_owned());
            self.push_smell(
                "js_eval_or_function",
                "high",
                line,
                "Dynamic code execution via `eval()` creates security and static-analysis risk",
            );
        }

        // `fetch(...)` / `window.fetch(...)` / `globalThis.fetch(...)`
        if matches!(
            callee.as_str(),
            "fetch" | "window.fetch" | "globalThis.fetch"
        ) {
            self.push_side_effect(SideEffectKind::NetworkEgress, line, &callee);
            if let Some(first_arg) = first_call_arg(node)
                && let Some(url) = unquote_string_node(first_arg, self.src)
            {
                self.http_client_targets.insert(url);
            }
            return;
        }

        // `axios(...)` or `axios.<verb>(...)`
        if self.is_axios_call(&callee) {
            self.push_side_effect(SideEffectKind::NetworkEgress, line, &callee);
            if let Some(url) = extract_axios_target(node, self.src) {
                self.http_client_targets.insert(url);
            }
            return;
        }

        // Express / Fastify route registration detection
        if let Some(route_hint) = detect_route_registration(node, &callee, self.src) {
            self.is_entrypoint = true;
            self.dynamic_dispatch_hints.insert(route_hint);
        }

        // `http.request` / `https.get` / imported `request`/`get`
        if self.is_http_egress_call(&callee) {
            self.push_side_effect(SideEffectKind::NetworkEgress, line, &callee);
        }

        // `child_process` subprocess calls
        if self.is_subprocess_call(&callee) {
            self.push_side_effect(SideEffectKind::SubprocessExec, line, &callee);
        }

        // `fs.writeFile*` / `fs.appendFile*` / `fs.createWriteStream`
        if self.is_fs_write_call(&callee) {
            self.push_side_effect(SideEffectKind::FilesystemWrite, line, &callee);
        }
    }

    fn handle_new_expression(&mut self, node: Node<'_>) {
        let Some(ctor) = node.child_by_field_name("constructor") else {
            return;
        };
        let Some(name) = extract_callee_name(ctor, self.src) else {
            return;
        };
        if matches!(
            name.as_str(),
            "Function" | "window.Function" | "globalThis.Function"
        ) {
            let line = line_of(node);
            self.dynamic_dispatch_hints
                .insert("new_function".to_owned());
            self.push_smell(
                "js_eval_or_function",
                "high",
                line,
                "Dynamic code construction via `new Function()` creates security and static-analysis risk",
            );
        }
    }

    fn try_extract_env_read(&mut self, node: Node<'_>) -> bool {
        let line = line_of(node);
        let Some(obj) = node.child_by_field_name("object") else {
            return false;
        };
        if !is_env_object(obj, self.src) {
            return false;
        }
        let key = match node.kind() {
            "member_expression" => node
                .child_by_field_name("property")
                .map(|p| node_text(p, self.src).trim().to_owned()),
            "subscript_expression" => node
                .child_by_field_name("index")
                .and_then(|idx| unquote_string_node(idx, self.src)),
            _ => None,
        };
        if let Some(env_key) = key.filter(|k| !k.is_empty()) {
            self.env_reads.insert(env_key.clone());
            self.push_side_effect(SideEffectKind::EnvRead, line, &format!("env:{env_key}"));
            // Still record root identifier usage (e.g. `process`) without visiting property name.
            if let Some(root_ident) = find_root_identifier(obj, self.src) {
                self.used_identifiers.insert(root_ident);
            }
            return true;
        }
        false
    }

    fn extract_env_destructuring(&mut self, pattern: Node<'_>) {
        let line = line_of(pattern);
        let mut cursor = pattern.walk();
        for child in pattern.named_children(&mut cursor) {
            let key = match child.kind() {
                "shorthand_property_identifier_pattern" => {
                    Some(node_text(child, self.src).to_owned())
                }
                "pair_pattern" => child
                    .child_by_field_name("key")
                    .map(|k| node_text(k, self.src).trim_matches(['"', '\'']).to_owned()),
                "object_assignment_pattern" => child
                    .child_by_field_name("left")
                    .map(|l| node_text(l, self.src).to_owned()),
                _ => None,
            };
            if let Some(env_key) = key.filter(|k| !k.is_empty()) {
                self.env_reads.insert(env_key.clone());
                self.push_side_effect(SideEffectKind::EnvRead, line, &format!("env:{env_key}"));
            }
        }
    }

    fn extract_require_specifier(&self, call_node: Node<'_>) -> Option<String> {
        let func = call_node.child_by_field_name("function")?;
        if func.kind() != "identifier" || node_text(func, self.src) != "require" {
            return None;
        }
        let first_arg = first_call_arg(call_node)?;
        unquote_string_node(first_arg, self.src)
    }

    fn is_axios_call(&self, callee: &str) -> bool {
        if self.axios_aliases.contains(callee) {
            return true;
        }
        if let Some((receiver, method)) = callee.split_once('.') {
            return self.axios_aliases.contains(receiver) && AXIOS_VERBS.contains(&method);
        }
        false
    }

    fn is_http_egress_call(&self, callee: &str) -> bool {
        if self.imported_http_fns.contains(callee) {
            return true;
        }
        if let Some((receiver, method)) = callee.split_once('.') {
            let is_http_obj =
                matches!(receiver, "http" | "https") || self.http_aliases.contains(receiver);
            return is_http_obj && matches!(method, "request" | "get") && self.has_http_import;
        }
        false
    }

    fn is_subprocess_call(&self, callee: &str) -> bool {
        if UNCONDITIONAL_SUBPROCESS_FNS.contains(&callee)
            || self.imported_subprocess_fns.contains(callee)
        {
            return true;
        }
        if self.has_child_process_import && CONTEXTUAL_SUBPROCESS_FNS.contains(&callee) {
            return true;
        }
        if let Some((receiver, method)) = callee.rsplit_once('.') {
            if UNCONDITIONAL_SUBPROCESS_FNS.contains(&method) {
                return true;
            }
            if CONTEXTUAL_SUBPROCESS_FNS.contains(&method) {
                return receiver == "child_process"
                    || receiver == "cp"
                    || self.child_process_aliases.contains(receiver);
            }
        }
        false
    }

    fn is_fs_write_call(&self, callee: &str) -> bool {
        if self.imported_fs_write_fns.contains(callee) {
            return true;
        }
        if let Some((receiver, method)) = callee.rsplit_once('.') {
            if method.starts_with("writeFile") || method.starts_with("appendFile") {
                return true;
            }
            if FS_WRITE_FNS.contains(&method) {
                return receiver == "fs"
                    || receiver == "fs.promises"
                    || receiver == "fsp"
                    || self.fs_aliases.contains(receiver)
                    || self.has_fs_import;
            }
        }
        false
    }

    fn into_analysis(
        mut self,
        is_test_file: bool,
        loc: usize,
        blake3_digest: String,
        parse_warning: Option<String>,
    ) -> FileAnalysis {
        let mut unused_imports: Vec<UnusedImport> = self
            .tracked_import_bindings
            .into_iter()
            .filter(|(name, _)| !self.used_identifiers.contains(name))
            .map(|(name, line)| UnusedImport {
                name,
                file: self.rel_path.clone(),
                line,
            })
            .collect();

        self.js_imports.sort();
        self.js_imports.dedup();
        self.defined_exports.sort();
        self.defined_exports.dedup();
        self.call_sites.sort();
        self.call_sites.dedup();
        self.contract_entities.sort();
        self.contract_entities.dedup();
        self.functions.sort();
        self.functions.dedup();
        self.code_smells.sort();
        self.code_smells.dedup();
        unused_imports.sort();
        unused_imports.dedup();
        self.duplicate_fingerprints.sort();
        self.duplicate_fingerprints.dedup();
        self.side_effects.sort_by(|a, b| {
            a.line
                .cmp(&b.line)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.detail.cmp(&b.detail))
        });
        self.side_effects.dedup();

        let doc_coverage_ratio = if self.top_or_exported_fn_total == 0 {
            1.0
        } else {
            self.top_or_exported_fn_documented as f64 / self.top_or_exported_fn_total as f64
        };

        FileAnalysis {
            rel_path: self.rel_path,
            language: self.flavor.language_tag().to_owned(),
            loc,
            blake3_digest,
            env_reads: self.env_reads.into_iter().collect(),
            side_effects: self.side_effects,
            js_imports: self.js_imports,
            defined_exports: self.defined_exports,
            call_sites: self.call_sites,
            contract_entities: self.contract_entities,
            dynamic_dispatch_hints: self.dynamic_dispatch_hints.into_iter().collect(),
            is_entrypoint: self.is_entrypoint,
            is_test_file,
            functions: self.functions,
            code_smells: self.code_smells,
            unused_imports,
            duplicate_fingerprints: self.duplicate_fingerprints,
            http_client_targets: self.http_client_targets.into_iter().collect(),
            doc_coverage_ratio,
            parse_warning,
            ..FileAnalysis::default()
        }
    }
}

fn node_text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn line_of(node: Node<'_>) -> u32 {
    u32::try_from(node.start_position().row.saturating_add(1)).unwrap_or(u32::MAX)
}

fn has_direct_token(node: Node<'_>, token_kind: &str) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == token_kind {
            return true;
        }
    }
    false
}

fn find_first_child_kind<'a>(node: Node<'a>, target_kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| child.kind() == target_kind)
}

fn compact_text(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    for ch in raw.trim().chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
        if out.chars().count() >= max_len {
            break;
        }
    }
    out.trim_end().to_owned()
}

fn compact_member_path(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != '?')
        .collect()
}

fn unquote_string_node(node: Node<'_>, src: &[u8]) -> Option<String> {
    match node.kind() {
        "string" => {
            let raw = node_text(node, src).trim();
            let inner = raw
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
            Some(inner.to_owned())
        }
        "template_string" => {
            // Skip interpolated template literals (`${...}`) so URLs/specifiers stay factual.
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "template_substitution" {
                    return None;
                }
            }
            let raw = node_text(node, src).trim();
            let inner = raw.strip_prefix('`').and_then(|s| s.strip_suffix('`'))?;
            Some(inner.to_owned())
        }
        _ => None,
    }
}

fn is_env_object(node: Node<'_>, src: &[u8]) -> bool {
    if node.kind() != "member_expression" {
        return false;
    }
    let path = compact_member_path(node_text(node, src));
    path == "process.env" || path == "import.meta.env"
}

fn find_root_identifier(node: Node<'_>, src: &[u8]) -> Option<String> {
    let mut cur = node;
    for _ in 0..8 {
        match cur.kind() {
            "identifier" => return Some(node_text(cur, src).to_owned()),
            "member_expression" | "subscript_expression" => {
                cur = cur.child_by_field_name("object")?;
            }
            _ => return None,
        }
    }
    None
}

fn first_call_arg(call_node: Node<'_>) -> Option<Node<'_>> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .find(|child| child.kind() != "comment")
}

fn call_arg_count(call_node: Node<'_>) -> usize {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return 0;
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .count()
}

fn extract_callee_name(func_node: Node<'_>, src: &[u8]) -> Option<String> {
    let mut parts = Vec::new();
    let mut cur = func_node;
    for _ in 0..6 {
        match cur.kind() {
            "identifier" | "super" | "this" => {
                let text = node_text(cur, src).trim();
                if !text.is_empty() {
                    parts.push(text.to_owned());
                }
                break;
            }
            "member_expression" => {
                if let Some(prop) = cur.child_by_field_name("property") {
                    let text = node_text(prop, src).trim();
                    if !text.is_empty() {
                        parts.push(text.to_owned());
                    }
                }
                if let Some(obj) = cur.child_by_field_name("object") {
                    cur = obj;
                } else {
                    break;
                }
            }
            "parenthesized_expression" => {
                if let Some(inner) = cur.named_child(0) {
                    cur = inner;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    if parts.is_empty() {
        return None;
    }
    parts.reverse();
    Some(parts.join("."))
}

fn extract_axios_target(call_node: Node<'_>, src: &[u8]) -> Option<String> {
    let first_arg = first_call_arg(call_node)?;
    if let Some(url) = unquote_string_node(first_arg, src) {
        return Some(url);
    }
    if first_arg.kind() == "object" {
        let mut cursor = first_arg.walk();
        for prop in first_arg.named_children(&mut cursor) {
            if prop.kind() == "pair"
                && let Some(key) = prop.child_by_field_name("key")
                && node_text(key, src).trim_matches(['"', '\'']) == "url"
                && let Some(val) = prop.child_by_field_name("value")
            {
                return unquote_string_node(val, src);
            }
        }
    }
    None
}

fn detect_route_registration(call_node: Node<'_>, callee: &str, src: &[u8]) -> Option<String> {
    let (receiver, verb) = callee.rsplit_once('.')?;
    let verb_lower = verb.to_ascii_lowercase();
    let recv_lower = receiver.to_ascii_lowercase();
    let recv_leaf = recv_lower.rsplit('.').next().unwrap_or(recv_lower.as_str());
    let looks_like_router = ROUTE_RECEIVERS.contains(&recv_leaf)
        || recv_leaf.ends_with("router")
        || recv_leaf.ends_with("app")
        || recv_leaf.ends_with("server")
        || recv_leaf.ends_with("fastify");

    if verb_lower == "route" && looks_like_router {
        if let Some(first_arg) = first_call_arg(call_node) {
            if let Some(path) = unquote_string_node(first_arg, src)
                && path.starts_with('/')
            {
                return Some(format!("http_route:ROUTE {path}"));
            }
            if first_arg.kind() == "object" {
                let mut cursor = first_arg.walk();
                for prop in first_arg.named_children(&mut cursor) {
                    if prop.kind() == "pair"
                        && let Some(key) = prop.child_by_field_name("key")
                        && node_text(key, src).trim_matches(['"', '\'']) == "url"
                        && let Some(val) = prop.child_by_field_name("value")
                        && let Some(path) = unquote_string_node(val, src)
                    {
                        return Some(format!("http_route:ROUTE {path}"));
                    }
                }
            }
        }
        return None;
    }

    if verb_lower == "use" && looks_like_router {
        if let Some(first_arg) = first_call_arg(call_node)
            && let Some(path) = unquote_string_node(first_arg, src)
            && path.starts_with('/')
        {
            return Some(format!("http_route:USE {path}"));
        }
        return None;
    }

    if !ROUTE_VERBS.contains(&verb_lower.as_str()) {
        return None;
    }
    let first_arg = first_call_arg(call_node)?;
    let path = unquote_string_node(first_arg, src)?;
    if !path.starts_with('/') {
        return None;
    }
    // Require either a router-like receiver or a handler argument (`>= 2` args) to avoid
    // misclassifying `map.get("/k")` or `axios.get("/api/x")`.
    if looks_like_router || call_arg_count(call_node) >= 2 {
        return Some(format!(
            "http_route:{} {path}",
            verb_lower.to_ascii_uppercase()
        ));
    }
    None
}

fn collect_import_clause_details(
    import_node: Node<'_>,
    src: &[u8],
    ns_or_default: &mut Vec<String>,
    named_pairs: &mut Vec<(String, String)>,
) {
    let mut cursor = import_node.walk();
    for child in import_node.named_children(&mut cursor) {
        if child.kind() != "import_clause" {
            continue;
        }
        let mut clause_cursor = child.walk();
        for item in child.named_children(&mut clause_cursor) {
            match item.kind() {
                "identifier" => {
                    let name = node_text(item, src).to_owned();
                    if !name.is_empty() {
                        ns_or_default.push(name);
                    }
                }
                "namespace_import" => {
                    if let Some(ident) = find_first_child_kind(item, "identifier") {
                        let name = node_text(ident, src).to_owned();
                        if !name.is_empty() {
                            ns_or_default.push(name);
                        }
                    }
                }
                "named_imports" => {
                    let mut spec_cursor = item.walk();
                    for spec in item.named_children(&mut spec_cursor) {
                        if spec.kind() == "import_specifier"
                            && let Some(orig_node) = spec.child_by_field_name("name")
                        {
                            let orig = node_text(orig_node, src).to_owned();
                            let local = spec
                                .child_by_field_name("alias")
                                .map_or_else(|| orig.clone(), |a| node_text(a, src).to_owned());
                            if !local.is_empty() {
                                named_pairs.push((orig, local));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn extract_pattern_bindings(pattern: Node<'_>, src: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    match pattern.kind() {
        "identifier" => {
            let name = node_text(pattern, src).to_owned();
            if !name.is_empty() {
                out.push(name);
            }
        }
        "object_pattern" => {
            let mut cursor = pattern.walk();
            for child in pattern.named_children(&mut cursor) {
                match child.kind() {
                    "shorthand_property_identifier_pattern" => {
                        let name = node_text(child, src).to_owned();
                        if !name.is_empty() {
                            out.push(name);
                        }
                    }
                    "pair_pattern" => {
                        if let Some(val) = child.child_by_field_name("value") {
                            out.extend(extract_pattern_bindings(val, src));
                        }
                    }
                    "object_assignment_pattern" => {
                        if let Some(left) = child.child_by_field_name("left") {
                            out.extend(extract_pattern_bindings(left, src));
                        }
                    }
                    "rest_pattern" => {
                        if let Some(inner) = child.named_child(0) {
                            out.extend(extract_pattern_bindings(inner, src));
                        }
                    }
                    _ => {}
                }
            }
        }
        "array_pattern" => {
            let mut cursor = pattern.walk();
            for child in pattern.named_children(&mut cursor) {
                out.extend(extract_pattern_bindings(child, src));
            }
        }
        "assignment_pattern" => {
            if let Some(left) = pattern.child_by_field_name("left") {
                out.extend(extract_pattern_bindings(left, src));
            }
        }
        _ => {}
    }
    out
}

fn extract_require_named_pairs(pattern: Node<'_>, src: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if pattern.kind() != "object_pattern" {
        return out;
    }
    let mut cursor = pattern.walk();
    for child in pattern.named_children(&mut cursor) {
        match child.kind() {
            "shorthand_property_identifier_pattern" => {
                let name = node_text(child, src).to_owned();
                if !name.is_empty() {
                    out.push((name.clone(), name));
                }
            }
            "pair_pattern" => {
                if let (Some(key), Some(val)) = (
                    child.child_by_field_name("key"),
                    child.child_by_field_name("value"),
                ) {
                    let orig = node_text(key, src).trim_matches(['"', '\'']).to_owned();
                    let local_names = extract_pattern_bindings(val, src);
                    if let Some(local) = local_names.into_iter().next() {
                        out.push((orig, local));
                    }
                }
            }
            "object_assignment_pattern" => {
                if let Some(left) = child.child_by_field_name("left") {
                    let name = node_text(left, src).to_owned();
                    if !name.is_empty() {
                        out.push((name.clone(), name));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn is_jsdoc_comment(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.starts_with("/**") && trimmed.len() >= 5 && trimmed.ends_with("*/")
}

fn has_preceding_jsdoc(node: Node<'_>, src: &[u8]) -> bool {
    let mut anchor_row = node.start_position().row;
    let mut cursor = node.prev_named_sibling();
    while let Some(sib) = cursor {
        match sib.kind() {
            "decorator" => {
                anchor_row = sib.start_position().row;
                cursor = sib.prev_named_sibling();
            }
            "comment" => {
                // Allow at most one blank line between the JSDoc block and the declaration.
                if sib.end_position().row.saturating_add(2) < anchor_row {
                    return false;
                }
                if is_jsdoc_comment(node_text(sib, src)) {
                    return true;
                }
                anchor_row = sib.start_position().row;
                cursor = sib.prev_named_sibling();
            }
            _ => return false,
        }
    }
    false
}

fn is_empty_statement_block(block: Node<'_>) -> bool {
    let mut cursor = block.walk();
    for child in block.named_children(&mut cursor) {
        if child.kind() != "comment" {
            return false;
        }
    }
    true
}

fn strip_type_annotation(type_node: Node<'_>, src: &[u8]) -> String {
    let raw = node_text(type_node, src).trim();
    let stripped = raw.strip_prefix(':').unwrap_or(raw);
    compact_text(stripped, MAX_TYPE_EXPR_LEN)
}

fn split_top_level_union(expr: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth_angle: usize = 0;
    let mut depth_paren: usize = 0;
    let mut depth_brace: usize = 0;
    let mut depth_bracket: usize = 0;
    let mut start = 0;

    for (idx, ch) in expr.char_indices() {
        match ch {
            '<' => depth_angle += 1,
            '>' => depth_angle = depth_angle.saturating_sub(1),
            '(' => depth_paren += 1,
            ')' => depth_paren = depth_paren.saturating_sub(1),
            '{' => depth_brace += 1,
            '}' => depth_brace = depth_brace.saturating_sub(1),
            '[' => depth_bracket += 1,
            ']' => depth_bracket = depth_bracket.saturating_sub(1),
            '|' if depth_angle == 0
                && depth_paren == 0
                && depth_brace == 0
                && depth_bracket == 0 =>
            {
                parts.push(&expr[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&expr[start..]);
    parts
}

fn is_optional_type_expr(has_qmark: bool, type_expr: &str) -> bool {
    if has_qmark {
        return true;
    }
    split_top_level_union(type_expr).into_iter().any(|part| {
        let trimmed = part.trim().trim_matches(|c| c == '(' || c == ')').trim();
        matches!(trimmed, "undefined" | "null")
    })
}

fn extract_object_type_fields(body: Node<'_>, src: &[u8]) -> Vec<ContractField> {
    let mut fields = Vec::new();
    let mut cursor = body.walk();
    for member in body.named_children(&mut cursor) {
        match member.kind() {
            "property_signature" => {
                let Some(name_node) = member.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_node, src).trim().to_owned();
                if name.is_empty() {
                    continue;
                }
                let has_qmark = has_direct_token(member, "?");
                let type_expr = member
                    .child_by_field_name("type")
                    .map(|t| strip_type_annotation(t, src))
                    .unwrap_or_default();
                let optional = is_optional_type_expr(has_qmark, &type_expr);
                fields.push(ContractField {
                    name,
                    type_expr,
                    optional,
                });
            }
            "method_signature" => {
                let Some(name_node) = member.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_node, src).trim().to_owned();
                if name.is_empty() {
                    continue;
                }
                let has_qmark = has_direct_token(member, "?");
                let params = member
                    .child_by_field_name("parameters")
                    .map(|p| node_text(p, src))
                    .unwrap_or("()");
                let ret = member
                    .child_by_field_name("return_type")
                    .map(|r| strip_type_annotation(r, src))
                    .unwrap_or_default();
                let type_expr = if ret.is_empty() {
                    compact_text(params, MAX_TYPE_EXPR_LEN)
                } else {
                    compact_text(&format!("{params} => {ret}"), MAX_TYPE_EXPR_LEN)
                };
                let optional = is_optional_type_expr(has_qmark, &type_expr);
                fields.push(ContractField {
                    name,
                    type_expr,
                    optional,
                });
            }
            _ => {}
        }
    }
    fields
}

fn extract_enum_fields(body: Node<'_>, src: &[u8]) -> Vec<ContractField> {
    let mut fields = Vec::new();
    let mut cursor = body.walk();
    for member in body.named_children(&mut cursor) {
        match member.kind() {
            "property_identifier" => {
                let name = node_text(member, src).trim().to_owned();
                if !name.is_empty() {
                    fields.push(ContractField {
                        name,
                        type_expr: String::new(),
                        optional: false,
                    });
                }
            }
            "enum_assignment" => {
                if let Some(name_node) = member.child_by_field_name("name") {
                    let name = node_text(name_node, src).trim().to_owned();
                    let type_expr = member
                        .child_by_field_name("value")
                        .map(|v| compact_text(node_text(v, src), MAX_TYPE_EXPR_LEN))
                        .unwrap_or_default();
                    if !name.is_empty() {
                        fields.push(ContractField {
                            name,
                            type_expr,
                            optional: false,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    fields
}

fn extract_class_fields(class_node: Node<'_>, src: &[u8]) -> Vec<ContractField> {
    let mut fields = Vec::new();
    let Some(body) = class_node.child_by_field_name("body") else {
        return fields;
    };
    let mut cursor = body.walk();
    for member in body.named_children(&mut cursor) {
        match member.kind() {
            "public_field_definition" | "field_definition" => {
                let name_node = member
                    .child_by_field_name("property")
                    .or_else(|| member.child_by_field_name("name"));
                let Some(nn) = name_node else {
                    continue;
                };
                let name = node_text(nn, src).trim().to_owned();
                if name.is_empty() {
                    continue;
                }
                let has_qmark = has_direct_token(member, "?");
                let type_expr = member
                    .child_by_field_name("type")
                    .map(|t| strip_type_annotation(t, src))
                    .unwrap_or_default();
                let optional = is_optional_type_expr(has_qmark, &type_expr);
                fields.push(ContractField {
                    name,
                    type_expr,
                    optional,
                });
            }
            "method_definition" => {
                let is_ctor = member
                    .child_by_field_name("name")
                    .is_some_and(|n| node_text(n, src).trim() == "constructor");
                if !is_ctor {
                    continue;
                }
                if let Some(params) = member.child_by_field_name("parameters") {
                    let mut pcursor = params.walk();
                    for param in params.named_children(&mut pcursor) {
                        if !matches!(param.kind(), "required_parameter" | "optional_parameter") {
                            continue;
                        }
                        let is_param_prop = find_first_child_kind(param, "accessibility_modifier")
                            .is_some()
                            || has_direct_token(param, "readonly");
                        if !is_param_prop {
                            continue;
                        }
                        let Some(pat) = param.child_by_field_name("pattern") else {
                            continue;
                        };
                        let name = node_text(pat, src).trim().to_owned();
                        if name.is_empty() {
                            continue;
                        }
                        let has_qmark =
                            param.kind() == "optional_parameter" || has_direct_token(param, "?");
                        let type_expr = param
                            .child_by_field_name("type")
                            .map(|t| strip_type_annotation(t, src))
                            .unwrap_or_default();
                        let optional = is_optional_type_expr(has_qmark, &type_expr);
                        fields.push(ContractField {
                            name,
                            type_expr,
                            optional,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    fields
}

fn collect_related_from_fields(fields: &[ContractField], self_name: &str) -> Vec<String> {
    let mut related = BTreeSet::new();
    for field in fields {
        let bytes = field.type_expr.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = idx;
                idx += 1;
                while idx < bytes.len()
                    && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_')
                {
                    idx += 1;
                }
                let token = &field.type_expr[start..idx];
                if token.len() > 1
                    && token.as_bytes()[0].is_ascii_uppercase()
                    && token != self_name
                    && !IGNORED_TS_TYPE_NAMES.contains(&token)
                {
                    related.insert(token.to_owned());
                }
            } else {
                idx += 1;
            }
        }
    }
    related.into_iter().collect()
}

fn walk_complexity(
    node: Node<'_>,
    src: &[u8],
    depth: usize,
    nesting: u32,
    cyclomatic: &mut u32,
    max_nesting: &mut u32,
    is_else_if: bool,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let kind = node.kind();
    // Do not fold nested function bodies into the enclosing function's metrics.
    if depth > 0
        && matches!(
            kind,
            "function_declaration"
                | "generator_function_declaration"
                | "function_expression"
                | "generator_function"
                | "arrow_function"
                | "method_definition"
        )
    {
        return;
    }

    let mut next_nesting = nesting;
    match kind {
        "if_statement" => {
            *cyclomatic = cyclomatic.saturating_add(1);
            if !is_else_if {
                next_nesting = nesting.saturating_add(1);
                if next_nesting > *max_nesting {
                    *max_nesting = next_nesting;
                }
            }
        }
        "for_statement" | "for_in_statement" | "while_statement" | "do_statement"
        | "catch_clause" => {
            *cyclomatic = cyclomatic.saturating_add(1);
            next_nesting = nesting.saturating_add(1);
            if next_nesting > *max_nesting {
                *max_nesting = next_nesting;
            }
        }
        "switch_statement" | "try_statement" => {
            next_nesting = nesting.saturating_add(1);
            if next_nesting > *max_nesting {
                *max_nesting = next_nesting;
            }
        }
        "switch_case" | "ternary_expression" => {
            *cyclomatic = cyclomatic.saturating_add(1);
        }
        "binary_expression" => {
            if let Some(op) = node.child_by_field_name("operator")
                && matches!(node_text(op, src), "&&" | "||" | "??")
            {
                *cyclomatic = cyclomatic.saturating_add(1);
            }
        }
        _ => {}
    }

    let alt_id = if kind == "if_statement" {
        node.child_by_field_name("alternative").map(|n| n.id())
    } else {
        None
    };

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        let child_is_else_if = (kind == "else_clause" && child.kind() == "if_statement")
            || (alt_id == Some(child.id()) && child.kind() == "if_statement");
        walk_complexity(
            child,
            src,
            depth + 1,
            next_nesting,
            cyclomatic,
            max_nesting,
            child_is_else_if,
        );
    }
}

fn build_duplicate_fingerprint(
    symbol: &str,
    rel_path: &str,
    line: u32,
    body_node: Node<'_>,
) -> Option<DuplicateFingerprint> {
    let mut stack: Vec<(Node<'_>, usize)> = vec![(body_node, 0)];
    let mut normalized = String::new();
    let mut token_count: usize = 0;

    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_AST_DEPTH || node.is_extra() {
            continue;
        }
        let kind = node.kind();
        if kind == "comment" {
            continue;
        }
        normalized.push_str(kind);
        normalized.push('\n');
        token_count += 1;

        let child_count = node.child_count();
        for idx in (0..child_count).rev() {
            if let Some(child) = node.child(idx) {
                stack.push((child, depth + 1));
            }
        }
    }

    if token_count < MIN_DUPLICATE_TOKENS {
        return None;
    }

    Some(DuplicateFingerprint {
        symbol: symbol.to_owned(),
        file: rel_path.to_owned(),
        line,
        token_count,
        hash: blake3_hex(normalized.as_bytes()),
    })
}

fn is_test_rel_path(norm_rel: &str) -> bool {
    let segments: Vec<&str> = norm_rel.split('/').collect();
    if segments.len() > 1
        && segments[..segments.len() - 1]
            .iter()
            .any(|seg| matches!(*seg, "__tests__" | "tests"))
    {
        return true;
    }
    let file_name = segments.last().copied().unwrap_or(norm_rel);
    let lower = file_name.to_ascii_lowercase();
    lower.contains(".test.") || lower.contains(".spec.")
}

fn is_nextjs_route_path(norm_rel: &str) -> bool {
    let segments: Vec<&str> = norm_rel.split('/').collect();
    let Some(file_name) = segments.last().copied() else {
        return false;
    };
    let stem = file_name
        .rsplit_once('.')
        .map_or(file_name, |(base, _)| base);
    let dirs = &segments[..segments.len().saturating_sub(1)];
    if dirs.contains(&"pages") {
        return true;
    }
    if dirs.contains(&"app") && matches!(stem, "page" | "layout") {
        return true;
    }
    false
}

fn is_entrypoint_rel_path(norm_rel: &str, is_test_file: bool) -> bool {
    if is_test_file {
        return false;
    }
    if is_nextjs_route_path(norm_rel) {
        return true;
    }
    let file_name = norm_rel.rsplit('/').next().unwrap_or(norm_rel);
    let stem = file_name
        .rsplit_once('.')
        .map_or(file_name, |(base, _)| base);
    matches!(stem, "index" | "main" | "server" | "app")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(rel_path: &str, src: &str) -> FileAnalysis {
        let mut analyzer = JsTsAnalyzer::new().expect("init JsTsAnalyzer");
        analyzer
            .analyze_source(rel_path, src.as_bytes())
            .expect("analyze_source")
    }

    #[test]
    fn parses_js_esm_commonjs_and_dynamic_import() {
        let src = r#"
import React, { useState as useLocalState } from "react";
import * as path from "node:path";
export { helper } from "./helpers";
const fs = require("node:fs");
const { spawn } = require("node:child_process");

/** Loads a feature module lazily. */
export async function loadFeature() {
  const mod = await import("./feature.js");
  fs.writeFileSync("out.txt", path.join("a", "b"));
  spawn("ls");
  return useLocalState(mod);
}

module.exports.loadFeature = loadFeature;
"#;
        let out = analyze("src/loader.mjs", src);
        assert_eq!(out.language, "javascript");
        assert!(out.parse_warning.is_none(), "{:?}", out.parse_warning);
        assert!(out.js_imports.iter().any(|i| i.specifier == "react"
            && i.names.contains(&"React".to_owned())
            && i.names.contains(&"useLocalState".to_owned())
            && !i.is_reexport
            && !i.is_dynamic));
        assert!(
            out.js_imports
                .iter()
                .any(|i| i.specifier == "./helpers" && i.is_reexport)
        );
        assert!(
            out.js_imports
                .iter()
                .any(|i| i.specifier == "node:fs" && i.names == vec!["fs".to_owned()])
        );
        assert!(out
            .js_imports
            .iter()
            .any(|i| i.specifier == "node:child_process" && i.names == vec!["spawn".to_owned()]));
        assert!(
            out.js_imports
                .iter()
                .any(|i| i.specifier == "./feature.js" && i.is_dynamic)
        );
        assert!(
            out.dynamic_dispatch_hints
                .iter()
                .any(|h| h == "dynamic_import")
        );
        assert!(
            out.side_effects
                .iter()
                .any(|s| s.kind == SideEffectKind::FilesystemWrite)
        );
        assert!(
            out.side_effects
                .iter()
                .any(|s| s.kind == SideEffectKind::SubprocessExec)
        );
        assert!(
            out.defined_exports
                .iter()
                .any(|e| e.name == "loadFeature" && e.has_docs)
        );
        assert!(out.unused_imports.iter().any(|u| u.name == "React"));
        assert!(!out.unused_imports.iter().any(|u| u.name == "path"));
    }

    #[test]
    fn extracts_ts_interfaces_generics_optional_fields_and_any_smell() {
        let src = r#"
export interface Profile {
  avatarUrl?: string;
}

export interface User<T> {
  id: string;
  profile?: Profile;
  bio: string | null;
  nickname: string | undefined;
  payload: T;
  extra: any;
}

export type UserId = string | null;

export enum Role {
  Admin = "admin",
  Member = "member",
}

export class UserService {
  constructor(public readonly apiKey: string, private note?: string) {}
  getUser(id: any): User<string> | null {
    return null;
  }
}
"#;
        let out = analyze("src/models.ts", src);
        assert_eq!(out.language, "typescript");
        assert!(out.parse_warning.is_none(), "{:?}", out.parse_warning);

        let user = out
            .contract_entities
            .iter()
            .find(|e| e.name == "User")
            .expect("User interface");
        assert_eq!(user.id, "src/models.ts::User");
        assert_eq!(user.kind, "interface");
        assert!(user.related_entities.contains(&"Profile".to_owned()));
        let field = |name: &str| {
            user.fields
                .iter()
                .find(|f| f.name == name)
                .expect("field present")
        };
        assert!(!field("id").optional);
        assert!(field("profile").optional);
        assert!(field("bio").optional);
        assert!(field("nickname").optional);
        assert!(!field("extra").optional);

        assert!(
            out.contract_entities
                .iter()
                .any(|e| e.name == "UserId" && e.kind == "type_alias")
        );
        assert!(
            out.contract_entities
                .iter()
                .any(|e| e.name == "Role" && e.kind == "enum" && e.fields.len() == 2)
        );
        let svc = out
            .contract_entities
            .iter()
            .find(|e| e.name == "UserService")
            .expect("UserService class");
        assert!(svc.fields.iter().any(|f| f.name == "apiKey" && !f.optional));
        assert!(svc.fields.iter().any(|f| f.name == "note" && f.optional));

        let any_smells: Vec<&CodeSmell> = out
            .code_smells
            .iter()
            .filter(|s| s.rule_id == "ts_explicit_any")
            .collect();
        assert_eq!(any_smells.len(), 2, "{any_smells:?}");
        assert!(any_smells.iter().all(|s| s.severity == "low"));
    }

    #[test]
    fn analyzes_tsx_react_component_fetch_and_dangerous_html() {
        let src = r#"
import axios from "axios";

/** Renders user banner fetched from API. */
export const UserCard = ({ html }: { html: string }) => {
  fetch("/api/users");
  axios.post("/api/audit", { ok: true });
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
};
"#;
        let out = analyze("src/app/page.tsx", src);
        assert_eq!(out.language, "typescript");
        assert!(out.is_entrypoint);
        assert!(
            out.dynamic_dispatch_hints
                .iter()
                .any(|h| h == "nextjs_route")
        );
        assert!(out.http_client_targets.contains(&"/api/users".to_owned()));
        assert!(out.http_client_targets.contains(&"/api/audit".to_owned()));
        assert!(
            out.side_effects
                .iter()
                .any(|s| s.kind == SideEffectKind::NetworkEgress)
        );
        assert!(
            out.code_smells
                .iter()
                .any(|s| s.rule_id == "react_dangerous_html" && s.severity == "high")
        );
        assert!(
            out.defined_exports
                .iter()
                .any(|e| e.name == "UserCard" && e.has_docs)
        );
        assert!((out.doc_coverage_ratio - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn detects_express_route_and_env_reads() {
        let src = r#"
import express from "express";
const app = express();
const key = process.env.API_KEY;
const secret = process.env["API_SECRET"];
const viteUrl = import.meta.env.VITE_BACKEND_URL;

app.get("/api/health", (req, res) => {
  res.json({ key: Boolean(key), secret: Boolean(secret), viteUrl });
});
"#;
        let out = analyze("src/routes/health.js", src);
        assert!(out.is_entrypoint);
        assert!(out.env_reads.contains(&"API_KEY".to_owned()));
        assert!(out.env_reads.contains(&"API_SECRET".to_owned()));
        assert!(out.env_reads.contains(&"VITE_BACKEND_URL".to_owned()));
        assert!(
            out.dynamic_dispatch_hints
                .iter()
                .any(|h| h == "http_route:GET /api/health")
        );
        assert_eq!(
            out.side_effects
                .iter()
                .filter(|s| s.kind == SideEffectKind::EnvRead)
                .count(),
            3
        );
    }

    #[test]
    fn flags_empty_catch_eval_and_new_function() {
        let src = r#"
function risky(code) {
  try {
    eval(code);
    const fnObj = new Function("return 1");
    return fnObj();
  } catch (err) {
  }
}
"#;
        let out = analyze("src/risky.js", src);
        assert!(
            out.code_smells
                .iter()
                .any(|s| s.rule_id == "js_empty_catch" && s.severity == "medium")
        );
        assert_eq!(
            out.code_smells
                .iter()
                .filter(|s| s.rule_id == "js_eval_or_function" && s.severity == "high")
                .count(),
            2
        );
        assert!(out.dynamic_dispatch_hints.contains(&"eval".to_owned()));
        assert!(
            out.dynamic_dispatch_hints
                .contains(&"new_function".to_owned())
        );
        assert!(
            out.call_sites
                .iter()
                .any(|c| c.caller == "risky" && c.callee == "eval")
        );
    }

    #[test]
    fn flags_unused_import_while_preserving_used_type_import() {
        let src = r#"
import { usedFn, unusedFn } from "./lib";
import type { User } from "./types";

export function greet(u: User): string {
  return usedFn(u.name);
}
"#;
        let out = analyze("src/greet.ts", src);
        assert!(out.unused_imports.iter().any(|u| u.name == "unusedFn"));
        assert!(!out.unused_imports.iter().any(|u| u.name == "usedFn"));
        assert!(!out.unused_imports.iter().any(|u| u.name == "User"));
    }

    #[test]
    fn computes_matching_duplicate_ast_fingerprints_across_renamed_bodies() {
        let src = r#"
function computeAlpha(value) {
  if (value > 0) {
    const step = value + 1;
    return step * 2;
  }
  return 0;
}

function computeBeta(amount) {
  if (amount > 10) {
    const total = amount + 5;
    return total * 3;
  }
  return 1;
}

function trivial(x) {
  return x;
}
"#;
        let out = analyze("src/dups.js", src);
        let alpha = out
            .duplicate_fingerprints
            .iter()
            .find(|f| f.symbol == "computeAlpha")
            .expect("alpha fingerprint");
        let beta = out
            .duplicate_fingerprints
            .iter()
            .find(|f| f.symbol == "computeBeta")
            .expect("beta fingerprint");
        assert!(alpha.token_count >= MIN_DUPLICATE_TOKENS);
        assert_eq!(alpha.token_count, beta.token_count);
        assert_eq!(alpha.hash, beta.hash);
        assert!(
            !out.duplicate_fingerprints
                .iter()
                .any(|f| f.symbol == "trivial")
        );
    }

    #[test]
    fn handles_utf8_bom_invalid_utf8_and_syntax_errors() {
        let bom_src = "\u{FEFF}export function ok() { return 42; }\n";
        let bom_out = analyze("src/bom.js", bom_src);
        assert!(bom_out.parse_warning.is_none());
        assert!(bom_out.defined_exports.iter().any(|e| e.name == "ok"));

        let broken_src = "export function broken( { if (";
        let broken_out = analyze("src/broken.ts", broken_src);
        assert!(broken_out.parse_warning.is_some());

        let mut analyzer = JsTsAnalyzer::new().expect("init JsTsAnalyzer");
        let invalid_utf8 = b"export const x = 1; // \xff\xfe\n";
        let utf8_out = analyzer
            .analyze_source("src/bad_utf8.js", invalid_utf8)
            .expect("analyze invalid utf8");
        assert!(
            utf8_out
                .parse_warning
                .as_deref()
                .is_some_and(|w| w.contains("invalid UTF-8"))
        );
        assert!(utf8_out.defined_exports.iter().any(|e| e.name == "x"));
    }

    #[test]
    fn classifies_test_files_and_nextjs_pages() {
        assert!(is_test_rel_path("src/__tests__/auth.ts"));
        assert!(is_test_rel_path("tests/helper.js"));
        assert!(is_test_rel_path("src/auth.test.tsx"));
        assert!(is_test_rel_path("src/auth.spec.mjs"));
        assert!(!is_test_rel_path("src/auth.ts"));

        assert!(is_entrypoint_rel_path("src/index.ts", false));
        assert!(is_entrypoint_rel_path("app/layout.tsx", false));
        assert!(is_entrypoint_rel_path("pages/api/users.ts", false));
        assert!(is_entrypoint_rel_path("pages/about.tsx", false));
        assert!(!is_entrypoint_rel_path("src/pages/about.test.tsx", true));
        assert!(!is_entrypoint_rel_path("src/utils/math.ts", false));
    }

    #[test]
    fn computes_cyclomatic_nesting_and_doc_coverage_ratio() {
        let src = r#"
/** Documented entry function. */
export function documented(x) {
  if (x > 0 && x < 10) {
    for (let i = 0; i < x; i++) {
      if (i % 2 === 0 || i === 5) {
        return i;
      }
    }
  } else if (x < 0) {
    return -1;
  }
  return x ?? 0;
}

export function undocumented(y) {
  return y ? 1 : 2;
}
"#;
        let out = analyze("src/metrics.js", src);
        let doc_fn = out
            .functions
            .iter()
            .find(|f| f.name == "documented")
            .expect("documented metrics");
        assert!(doc_fn.has_docs);
        assert_eq!(doc_fn.max_nesting, 3);
        assert!(doc_fn.cyclomatic >= 7, "cyclomatic={}", doc_fn.cyclomatic);
        assert!((out.doc_coverage_ratio - 0.5).abs() < f64::EPSILON);
    }
}
