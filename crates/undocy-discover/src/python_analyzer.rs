//! Tree-sitter Python static analyzer for workspace discovery, route extraction,
//! side-effect/hotspot detection, and Trap #4 magic-value literal seeding.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use tree_sitter::{Node, Parser};

use crate::graph_ir::{
    CallSite, CodeSmell, ContractEntity, ContractField, DuplicateFingerprint, ExportSymbol,
    FunctionMetrics, UnusedImport,
};
use crate::manifest::{
    DiscoverError, ExtractedAction, ExtractedParam, FileAnalysis, Hotspot, SideEffectHint,
    SideEffectKind, TargetEntry, TargetKind, blake3_hex, normalize_rel_path, strip_utf8_bom,
};

/// Maximum literal constants retained per action or target (Trap #4 / Trap #5 balance).
const MAX_LITERALS: usize = 32;

/// Maximum character length for extracted string literal constants.
const MAX_LITERAL_STR_LEN: usize = 64;

/// Maximum character length for side-effect detail snippets.
const MAX_DETAIL_LEN: usize = 96;

/// Attribute names on `self` treated as strong state-machine indicators.
const STATEFUL_ATTR_NAMES: &[&str] = &[
    "_state",
    "state",
    "_status",
    "status",
    "_role",
    "role",
    "_session",
    "session",
    "_authenticated",
    "authenticated",
    "is_authenticated",
    "logged_in",
    "_mode",
    "mode",
    "_phase",
    "phase",
    "_stage",
    "stage",
    "_locked",
    "locked",
    "_balance",
    "balance",
];

/// Decorator method names recognized as HTTP route bindings on app/router objects.
const HTTP_ROUTE_METHODS: &[&str] = &[
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "options",
    "head",
    "trace",
    "route",
    "api_route",
    "websocket",
];

/// Class base names denoting Python `Enum` subclasses.
const ENUM_BASES: &[&str] = &["Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"];

/// Class base names denoting class-based HTTP views.
const HTTP_VIEW_BASES: &[&str] = &[
    "APIView",
    "View",
    "ViewSet",
    "ModelViewSet",
    "GenericAPIView",
    "Resource",
    "MethodView",
    "BaseHTTPRequestHandler",
];

/// Constructors creating HTTP application or router objects.
const HTTP_APP_CTORS: &[&str] = &[
    "FastAPI",
    "Flask",
    "Starlette",
    "APIRouter",
    "Blueprint",
    "Quart",
    "Sanic",
    "Bottle",
];

/// Constructors producing mutable container objects.
const MUTABLE_CTORS: &[&str] = &[
    "list",
    "dict",
    "set",
    "defaultdict",
    "deque",
    "OrderedDict",
    "Counter",
    "collections.defaultdict",
    "collections.deque",
    "collections.OrderedDict",
    "collections.Counter",
];

/// Class/module metadata attributes excluded from mutable global-state flagging.
const IGNORED_MUTABLE_NAMES: &[&str] = &[
    "__all__",
    "__slots__",
    "__match_args__",
    "__annotations__",
    "urlpatterns",
];

/// Resolved Python import environment used for alias-aware side-effect and monkey-patch tracking.
#[derive(Debug, Default)]
struct ImportEnv {
    /// Canonical deduplicated import names exposed via [`FileAnalysis::python_imports`].
    exports: BTreeSet<String>,
    /// Local module binding -> canonical module prefix (`import subprocess as sp` -> `"sp": "subprocess"`).
    module_aliases: BTreeMap<String, String>,
    /// Local symbol binding -> canonical qualified path (`from os import getenv as ge` -> `"ge": "os.getenv"`).
    symbol_aliases: BTreeMap<String, String>,
    /// Top-level local identifiers introduced by any import statement.
    imported_roots: BTreeSet<String>,
}

impl ImportEnv {
    fn collect_from_tree(&mut self, root: Node<'_>, src: &str) {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "import_statement" => self.record_import_statement(node, src),
                "import_from_statement" => self.record_import_from_statement(node, src),
                _ => {
                    let mut cursor = node.walk();
                    for child in node.named_children(&mut cursor) {
                        stack.push(child);
                    }
                }
            }
        }
    }

    fn record_import_statement(&mut self, node: Node<'_>, src: &str) {
        let mut cursor = node.walk();
        for item in node.children_by_field_name("name", &mut cursor) {
            if item.kind() == "aliased_import" {
                let Some(name_node) = item.child_by_field_name("name") else {
                    continue;
                };
                let full_name = node_text(name_node, src).trim();
                self.insert_export_with_tail(full_name);
                if let Some(alias_node) = item.child_by_field_name("alias") {
                    let alias = node_text(alias_node, src).trim();
                    if !alias.is_empty() && !full_name.is_empty() {
                        self.module_aliases
                            .insert(alias.to_owned(), full_name.to_owned());
                        self.imported_roots.insert(alias.to_owned());
                    }
                }
            } else {
                let full_name = node_text(item, src).trim();
                self.insert_export_with_tail(full_name);
                if let Some(root_ident) = full_name.split('.').next()
                    && !root_ident.is_empty()
                {
                    self.module_aliases
                        .insert(root_ident.to_owned(), root_ident.to_owned());
                    self.imported_roots.insert(root_ident.to_owned());
                }
            }
        }
    }

    fn record_import_from_statement(&mut self, node: Node<'_>, src: &str) {
        let raw_module = node
            .child_by_field_name("module_name")
            .map(|n| node_text(n, src).trim())
            .unwrap_or("");
        let is_relative = raw_module.starts_with('.');
        let module_clean = raw_module.trim_start_matches('.');
        if !module_clean.is_empty() {
            self.insert_export_with_tail(module_clean);
        }

        let mut cursor = node.walk();
        for item in node.children_by_field_name("name", &mut cursor) {
            if item.kind() == "wildcard_import" {
                continue;
            }
            let (orig_name, local_name) = if item.kind() == "aliased_import" {
                let orig = item
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                let local = item
                    .child_by_field_name("alias")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or(orig);
                (orig, local)
            } else {
                let orig = node_text(item, src).trim();
                (orig, orig)
            };
            if orig_name.is_empty() {
                continue;
            }
            self.insert_export_with_tail(orig_name);
            if !local_name.is_empty() {
                self.imported_roots.insert(local_name.to_owned());
                // Only map absolute imports so relative `from . import os` does not spoof stdlib.
                if !is_relative && !module_clean.is_empty() {
                    let qualified = format!("{module_clean}.{orig_name}");
                    self.symbol_aliases.insert(local_name.to_owned(), qualified);
                }
            }
        }
    }

    fn insert_export_with_tail(&mut self, full_name: &str) {
        if full_name.is_empty() {
            return;
        }
        self.exports.insert(full_name.to_owned());
        if let Some(tail) = full_name.rsplit('.').next()
            && tail != full_name
            && !tail.is_empty()
        {
            self.exports.insert(tail.to_owned());
        }
    }

    fn resolve_dotted(&self, raw: &str) -> String {
        let trimmed = raw.trim();
        let (head, tail) = match trimmed.split_once('.') {
            Some((h, t)) => (h, Some(t)),
            None => (trimmed, None),
        };
        let mapped = self
            .symbol_aliases
            .get(head)
            .or_else(|| self.module_aliases.get(head));
        match (mapped, tail) {
            (Some(base), Some(rest)) => format!("{base}.{rest}"),
            (Some(base), None) => base.clone(),
            (None, _) => trimmed.to_owned(),
        }
    }

    fn is_imported_root(&self, ident: &str) -> bool {
        self.imported_roots.contains(ident)
    }

    fn into_sorted_exports(self) -> Vec<String> {
        self.exports.into_iter().collect()
    }
}

/// Priority tier ensuring magic-value comparison guards survive literal capping (Trap #4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LiteralTier {
    /// Non-trivial literal inside comparison operators or `match`/`case` patterns.
    ComparisonNonTrivial = 0,
    /// Non-trivial literal inside branch conditions or call arguments.
    BranchOrCallNonTrivial = 1,
    /// Common trivial integers (`0`, `1`, `-1`).
    TrivialInt = 2,
}

#[derive(Debug, Clone, Default)]
struct LiteralBag {
    entries: BTreeMap<String, LiteralTier>,
}

impl LiteralBag {
    fn insert(&mut self, value: String, tier: LiteralTier) {
        let effective_tier = if matches!(value.as_str(), "0" | "1" | "-1") {
            LiteralTier::TrivialInt
        } else {
            tier
        };
        self.entries
            .entry(value)
            .and_modify(|existing| {
                if effective_tier < *existing {
                    *existing = effective_tier;
                }
            })
            .or_insert(effective_tier);
    }

    fn merge_from(&mut self, other: &Self) {
        for (value, tier) in &other.entries {
            self.insert(value.clone(), *tier);
        }
    }

    fn into_sorted_vec(self, cap: usize) -> Vec<String> {
        let mut items: Vec<(LiteralTier, String)> = self
            .entries
            .into_iter()
            .map(|(val, tier)| (tier, val))
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        items.into_iter().take(cap).map(|(_, val)| val).collect()
    }
}

/// Aggregated deterministic static findings for a single class, function, module, or file scope.
#[derive(Debug, Default)]
struct ScopeCollector {
    env_reads: BTreeSet<String>,
    side_effects: BTreeMap<(u32, SideEffectKind, String), SideEffectHint>,
    hotspots: BTreeMap<(String, String), Hotspot>,
    stateful_hints: BTreeSet<String>,
    literals: LiteralBag,
}

impl ScopeCollector {
    fn add_side_effect(&mut self, file: &str, line: u32, kind: SideEffectKind, detail: String) {
        let key = (line, kind, detail.clone());
        self.side_effects
            .entry(key)
            .or_insert_with(|| SideEffectHint {
                kind,
                file: file.to_owned(),
                line,
                detail,
            });
    }

    fn add_hotspot(&mut self, file: &str, line: u32, category: &str, note: String) {
        let key = (category.to_owned(), note.clone());
        self.hotspots
            .entry(key)
            .and_modify(|existing| {
                if line < existing.line {
                    existing.line = line;
                }
            })
            .or_insert_with(|| Hotspot {
                file: file.to_owned(),
                line,
                category: category.to_owned(),
                note,
            });
    }

    fn add_env_read(&mut self, file: &str, line: u32, key: Option<&str>, detail: String) {
        self.add_side_effect(file, line, SideEffectKind::EnvRead, detail);
        if let Some(env_key) = key
            && !env_key.is_empty()
        {
            self.env_reads.insert(env_key.to_owned());
            self.add_hotspot(
                file,
                line,
                "hidden_env",
                format!("environment variable read `{env_key}`"),
            );
        } else {
            self.add_hotspot(
                file,
                line,
                "hidden_env",
                "dynamic environment variable read".to_owned(),
            );
        }
    }

    fn merge_from(&mut self, other: &Self) {
        self.env_reads.extend(other.env_reads.iter().cloned());
        for (key, hint) in &other.side_effects {
            self.side_effects
                .entry(key.clone())
                .or_insert_with(|| hint.clone());
        }
        for (key, hotspot) in &other.hotspots {
            self.hotspots
                .entry(key.clone())
                .and_modify(|existing| {
                    if hotspot.line < existing.line {
                        existing.line = hotspot.line;
                    }
                })
                .or_insert_with(|| hotspot.clone());
        }
        self.stateful_hints
            .extend(other.stateful_hints.iter().cloned());
        self.literals.merge_from(&other.literals);
    }

    fn sorted_side_effects(&self) -> Vec<SideEffectHint> {
        self.side_effects.values().cloned().collect()
    }

    fn sorted_hotspots(&self) -> Vec<Hotspot> {
        let mut items: Vec<Hotspot> = self.hotspots.values().cloned().collect();
        items.sort_by(|a, b| {
            a.line
                .cmp(&b.line)
                .then_with(|| a.category.cmp(&b.category))
                .then_with(|| a.note.cmp(&b.note))
        });
        items
    }
}

/// Shared read-only context for analyzing a single Python source file.
struct AnalyzerCtx<'a> {
    rel_path: &'a str,
    src: &'a str,
    imports: &'a ImportEnv,
    defined_classes: &'a BTreeSet<String>,
    http_app_vars: &'a BTreeSet<String>,
    django_routes: &'a BTreeMap<String, String>,
}

/// Reusable tree-sitter-backed analyzer for Python source files.
pub struct PythonAnalyzer {
    parser: Parser,
}

impl PythonAnalyzer {
    /// Create a new [`PythonAnalyzer`] with the `tree-sitter-python` grammar loaded.
    ///
    /// # Errors
    /// Returns [`DiscoverError::GrammarInit`] if the tree-sitter grammar cannot be bound.
    pub fn new() -> Result<Self, DiscoverError> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .map_err(|err| DiscoverError::GrammarInit {
                language: "python",
                reason: err.to_string(),
            })?;
        Ok(Self { parser })
    }

    /// Read and analyze a Python file from disk relative to `root`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] if the file cannot be read.
    pub fn analyze_file(
        &mut self,
        root: &Path,
        path: &Path,
    ) -> Result<FileAnalysis, DiscoverError> {
        let raw_bytes = std::fs::read(path).map_err(|source| DiscoverError::Io {
            path: path.to_string_lossy().replace('\\', "/"),
            source,
        })?;
        let rel_path = normalize_rel_path(root, path);
        self.analyze_source(&rel_path, &raw_bytes)
    }

    /// Analyze raw Python source bytes (digesting original bytes, stripping UTF-8 BOM, and
    /// tolerating syntax errors gracefully without aborting workspace discovery).
    ///
    /// # Errors
    /// Currently infallible for valid parser state; returns [`Result`] for API symmetry with
    /// [`crate::RustAnalyzer`] and future grammar checks.
    pub fn analyze_source(
        &mut self,
        rel_path: &str,
        raw_bytes: &[u8],
    ) -> Result<FileAnalysis, DiscoverError> {
        let norm_rel = rel_path.replace('\\', "/");
        let digest = blake3_hex(raw_bytes);
        let test_file = is_test_file(&norm_rel);

        let mut warnings = Vec::new();
        let decoded: Cow<'_, str> = match std::str::from_utf8(raw_bytes) {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => {
                warnings.push("non-UTF-8 bytes decoded lossily".to_owned());
                String::from_utf8_lossy(raw_bytes)
            }
        };
        let src = strip_utf8_bom(&decoded);

        let Some(tree) = self.parser.parse(src, None) else {
            return Ok(FileAnalysis {
                rel_path: norm_rel,
                blake3_digest: digest,
                is_test_file: test_file,
                parse_warning: Some("tree-sitter returned no syntax tree".to_owned()),
                ..FileAnalysis::default()
            });
        };

        let root = tree.root_node();
        if root.has_error() {
            warnings
                .push("syntax error detected in Python AST; partial facts extracted".to_owned());
        }

        let mut imports = ImportEnv::default();
        imports.collect_from_tree(root, src);

        let defined_classes = collect_top_level_class_names(root, src);
        let http_app_vars = collect_http_app_vars(root, src, &imports);
        let (django_routes, has_urlpatterns) = collect_django_routes(root, src, &imports);

        let ctx = AnalyzerCtx {
            rel_path: &norm_rel,
            src,
            imports: &imports,
            defined_classes: &defined_classes,
            http_app_vars: &http_app_vars,
            django_routes: &django_routes,
        };

        let module_has_docstring = block_has_docstring(root);
        let module_doc_id = first_docstring_node(root).map(|n| n.id());

        let mut targets: Vec<TargetEntry> = Vec::new();
        let mut module_actions: Vec<ExtractedAction> = Vec::new();
        let mut module_has_http_routes = has_urlpatterns;
        let mut module_top_scope = ScopeCollector::default();
        let mut module_actions_scope = ScopeCollector::default();
        let mut file_scope = ScopeCollector::default();

        collect_top_level_items(
            root,
            &ctx,
            module_doc_id,
            &mut targets,
            &mut module_actions,
            &mut module_has_http_routes,
            &mut module_top_scope,
            &mut module_actions_scope,
            &mut file_scope,
        );

        // Attach import-time module env reads to each class target so Turn-0 class inspection
        // reflects hidden environment gates evaluated at module load.
        if !module_top_scope.env_reads.is_empty() {
            for target in &mut targets {
                let mut merged_env: BTreeSet<String> = target.env_reads.iter().cloned().collect();
                merged_env.extend(module_top_scope.env_reads.iter().cloned());
                target.env_reads = merged_env.into_iter().collect();
                for (key, hint) in &module_top_scope.side_effects {
                    if hint.kind == SideEffectKind::EnvRead
                        && !target
                            .side_effects
                            .iter()
                            .any(|h| h.line == key.0 && h.kind == key.1 && h.detail == key.2)
                    {
                        target.side_effects.push(hint.clone());
                    }
                }
                target.side_effects.sort_by(|a, b| {
                    a.line
                        .cmp(&b.line)
                        .then_with(|| a.kind.cmp(&b.kind))
                        .then_with(|| a.detail.cmp(&b.detail))
                });
                let has_doc = target
                    .symbol
                    .as_deref()
                    .is_some_and(|sym| class_has_docstring(root, src, sym));
                target.undocumented_score = compute_undocumented_score(
                    true,
                    has_doc,
                    test_file,
                    &target.actions,
                    &target.stateful_hints,
                    &target.env_reads,
                    &target.side_effects,
                );
            }
        }

        let mut module_combined_scope = ScopeCollector::default();
        module_combined_scope.merge_from(&module_top_scope);
        module_combined_scope.merge_from(&module_actions_scope);

        let emit_module_target = !module_actions.is_empty()
            || (targets.is_empty()
                && (module_has_http_routes
                    || !module_combined_scope.env_reads.is_empty()
                    || !module_combined_scope.side_effects.is_empty()
                    || !module_combined_scope.hotspots.is_empty()));

        if emit_module_target {
            let kind = if module_has_http_routes {
                TargetKind::PythonHttpApp
            } else {
                TargetKind::PythonModule
            };
            let env_reads: Vec<String> = module_combined_scope.env_reads.iter().cloned().collect();
            let side_effects = module_combined_scope.sorted_side_effects();
            let stateful_hints: Vec<String> = module_combined_scope
                .stateful_hints
                .iter()
                .cloned()
                .collect();
            let literals = module_combined_scope.literals.into_sorted_vec(MAX_LITERALS);
            let undocumented_score = compute_undocumented_score(
                false,
                module_has_docstring,
                test_file,
                &module_actions,
                &stateful_hints,
                &env_reads,
                &side_effects,
            );
            targets.push(TargetEntry {
                target_id: format!("py:{norm_rel}::module"),
                kind,
                language: "python".to_owned(),
                file: norm_rel.clone(),
                symbol: None,
                undocumented_score,
                actions: module_actions,
                env_reads,
                side_effects,
                literals,
                stateful_hints,
                blake3_digest: digest.clone(),
            });
        }

        // Propagate class targets' blake3 digest.
        for target in &mut targets {
            target.blake3_digest = digest.clone();
        }

        let parse_warning = if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        };

        let hotspots = file_scope.sorted_hotspots();
        let side_effects = file_scope.sorted_side_effects();
        let env_reads = file_scope.env_reads.into_iter().collect();

        let mut analysis = FileAnalysis {
            rel_path: norm_rel.clone(),
            language: "python".to_owned(),
            blake3_digest: digest,
            targets,
            hotspots,
            env_reads,
            side_effects,
            rust_pyo3_exports: Vec::new(),
            python_imports: imports.into_sorted_exports(),
            is_test_file: test_file,
            parse_warning,
            ..FileAnalysis::default()
        };
        enrich_python_analysis(root, src, &norm_rel, test_file, &mut analysis);
        Ok(analysis)
    }
}

/// Detect whether `rel_path` corresponds to a Python test module.
fn is_test_file(rel_path: &str) -> bool {
    let mut parts: Vec<&str> = rel_path.split('/').filter(|p| !p.is_empty()).collect();
    let Some(file_name) = parts.pop() else {
        return false;
    };
    let in_tests_dir = parts.contains(&"tests");
    let test_name = (file_name.starts_with("test_") && file_name.ends_with(".py"))
        || file_name.ends_with("_test.py");
    in_tests_dir || test_name
}

fn line_number(node: Node<'_>) -> u32 {
    u32::try_from(node.start_position().row)
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1)
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    node.utf8_text(src.as_bytes()).unwrap_or("")
}

fn truncate_detail(text: &str, max_chars: usize) -> String {
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut out: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(3))
            .collect();
        out.push_str("...");
        out
    }
}

fn is_non_dunder_method(name: &str) -> bool {
    !(name.starts_with("__") && name.ends_with("__") && name.len() >= 4)
}

fn first_docstring_node(block: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = block.walk();
    for child in block.named_children(&mut cursor) {
        if child.kind() == "comment" {
            continue;
        }
        if child.kind() == "expression_statement"
            && let Some(expr) = child.named_child(0)
            && matches!(expr.kind(), "string" | "concatenated_string")
        {
            return Some(expr);
        }
        return None;
    }
    None
}

fn block_has_docstring(block: Node<'_>) -> bool {
    first_docstring_node(block).is_some()
}

fn class_has_docstring(root: Node<'_>, src: &str, target_class: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "class_definition" {
            let name = node
                .child_by_field_name("name")
                .map_or("", |n| node_text(n, src).trim());
            if name == target_class {
                return node
                    .child_by_field_name("body")
                    .is_some_and(block_has_docstring);
            }
            continue;
        }
        if node.kind() == "function_definition" {
            continue;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}

/// Strip Python string prefixes and quotes safely; returns `None` for interpolated f-strings
/// or malformed tokens.
fn strip_python_string(node: Node<'_>, src: &str) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "interpolation" {
            return None;
        }
    }
    let raw = node_text(node, src).trim();
    let without_prefix = raw.trim_start_matches(['r', 'R', 'b', 'B', 'u', 'U', 'f', 'F']);
    for quote in ["\"\"\"", "'''", "\"", "'"] {
        if let Some(rest) = without_prefix.strip_prefix(quote)
            && let Some(inner) = rest.strip_suffix(quote)
        {
            return Some(inner.to_owned());
        }
    }
    None
}

fn format_python_string_literal(raw: &str, inner: &str) -> String {
    if !inner.contains('"')
        && !inner.contains('\n')
        && !inner.contains('\r')
        && !inner.contains('\\')
    {
        format!("\"{inner}\"")
    } else {
        raw.trim().to_owned()
    }
}

fn collect_top_level_class_names(root: Node<'_>, src: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "class_definition" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, src).trim();
                    if !name.is_empty() {
                        names.insert(name.to_owned());
                    }
                }
            }
            "function_definition" => {}
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    stack.push(child);
                }
            }
        }
    }
    names
}

fn collect_http_app_vars(root: Node<'_>, src: &str, imports: &ImportEnv) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "assignment"
            && let Some(left) = node.child_by_field_name("left")
            && left.kind() == "identifier"
            && let Some(right) = node.child_by_field_name("right")
            && right.kind() == "call"
            && let Some(func) = right.child_by_field_name("function")
        {
            let resolved = imports.resolve_dotted(node_text(func, src));
            let base = resolved.rsplit('.').next().unwrap_or(&resolved);
            if HTTP_APP_CTORS.contains(&base) {
                let var_name = node_text(left, src).trim();
                if !var_name.is_empty() {
                    vars.insert(var_name.to_owned());
                }
            }
        }
        if matches!(node.kind(), "function_definition" | "class_definition") {
            continue;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    vars
}

fn collect_django_routes(
    root: Node<'_>,
    src: &str,
    imports: &ImportEnv,
) -> (BTreeMap<String, String>, bool) {
    let mut routes = BTreeMap::new();
    let mut has_urlpatterns = false;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "assignment"
            && let Some(left) = node.child_by_field_name("left")
            && node_text(left, src).trim() == "urlpatterns"
            && let Some(right) = node.child_by_field_name("right")
        {
            has_urlpatterns = true;
            let mut inner_stack = vec![right];
            while let Some(elem) = inner_stack.pop() {
                if elem.kind() == "call"
                    && let Some(func) = elem.child_by_field_name("function")
                {
                    let resolved = imports.resolve_dotted(node_text(func, src));
                    let func_name = resolved.rsplit('.').next().unwrap_or(&resolved);
                    if matches!(func_name, "path" | "re_path" | "url")
                        && let Some(args) = elem.child_by_field_name("arguments")
                    {
                        let positional = collect_positional_args(args);
                        if let Some(route_node) = positional.first()
                            && let Some(raw_route) = strip_python_string(*route_node, src)
                        {
                            let norm_route = normalize_django_route(&raw_route);
                            if let Some(view_node) = positional.get(1) {
                                let view_text = node_text(*view_node, src).trim();
                                let view_ident = view_text.rsplit('.').next().unwrap_or(view_text);
                                if !view_ident.is_empty() {
                                    routes.insert(
                                        view_ident.to_owned(),
                                        format!("ROUTE {norm_route}"),
                                    );
                                }
                            }
                        }
                    }
                } else {
                    let mut cursor = elem.walk();
                    for child in elem.named_children(&mut cursor) {
                        inner_stack.push(child);
                    }
                }
            }
            continue;
        }
        if matches!(node.kind(), "function_definition" | "class_definition") {
            continue;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    (routes, has_urlpatterns)
}

fn normalize_django_route(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('^').trim_end_matches('$');
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn collect_positional_args(args_node: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        if child.kind() != "keyword_argument" && child.kind() != "comment" {
            out.push(child);
        }
    }
    out
}

fn find_keyword_arg<'a>(args_node: Node<'a>, src: &str, kw_name: &str) -> Option<Node<'a>> {
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        if child.kind() == "keyword_argument"
            && let Some(name_node) = child.child_by_field_name("name")
            && node_text(name_node, src).trim() == kw_name
        {
            return child.child_by_field_name("value");
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn collect_top_level_items(
    container: Node<'_>,
    ctx: &AnalyzerCtx<'_>,
    skip_doc_id: Option<usize>,
    targets: &mut Vec<TargetEntry>,
    module_actions: &mut Vec<ExtractedAction>,
    module_has_http_routes: &mut bool,
    module_top_scope: &mut ScopeCollector,
    module_actions_scope: &mut ScopeCollector,
    file_scope: &mut ScopeCollector,
) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        if skip_doc_id.is_some_and(|id| {
            child.kind() == "expression_statement"
                && child.named_child(0).is_some_and(|expr| expr.id() == id)
        }) {
            continue;
        }
        match child.kind() {
            "comment" | "import_statement" | "import_from_statement" => {}
            "class_definition" => {
                let (target, class_scope) = extract_class_target(child, &[], ctx);
                file_scope.merge_from(&class_scope);
                targets.push(target);
            }
            "function_definition" => {
                let (action, is_http, func_scope) = extract_action(child, &[], None, false, ctx);
                if is_http {
                    *module_has_http_routes = true;
                }
                module_actions_scope.merge_from(&func_scope);
                file_scope.merge_from(&func_scope);
                module_actions.push(action);
            }
            "decorated_definition" => {
                let decorators = collect_decorators(child);
                if let Some(def) = child.child_by_field_name("definition") {
                    match def.kind() {
                        "class_definition" => {
                            let (target, class_scope) = extract_class_target(def, &decorators, ctx);
                            file_scope.merge_from(&class_scope);
                            targets.push(target);
                        }
                        "function_definition" => {
                            let (action, is_http, func_scope) =
                                extract_action(def, &decorators, None, false, ctx);
                            if is_http {
                                *module_has_http_routes = true;
                            }
                            module_actions_scope.merge_from(&func_scope);
                            file_scope.merge_from(&func_scope);
                            module_actions.push(action);
                        }
                        _ => {}
                    }
                }
            }
            "if_statement" | "elif_clause" | "else_clause" | "try_statement" | "except_clause"
            | "finally_clause" | "with_statement" | "match_statement" | "case_clause" => {
                let mut inner_cursor = child.walk();
                for sub in child.named_children(&mut inner_cursor) {
                    if matches!(
                        sub.kind(),
                        "block"
                            | "elif_clause"
                            | "else_clause"
                            | "except_clause"
                            | "finally_clause"
                            | "case_clause"
                    ) {
                        collect_top_level_items(
                            sub,
                            ctx,
                            None,
                            targets,
                            module_actions,
                            module_has_http_routes,
                            module_top_scope,
                            module_actions_scope,
                            file_scope,
                        );
                    } else {
                        let mut header_scope = ScopeCollector::default();
                        walk_scope(sub, ctx, false, true, None, &mut header_scope);
                        module_top_scope.merge_from(&header_scope);
                        file_scope.merge_from(&header_scope);
                    }
                }
            }
            _ => {
                let mut stmt_scope = ScopeCollector::default();
                walk_scope(child, ctx, false, true, None, &mut stmt_scope);
                module_top_scope.merge_from(&stmt_scope);
                file_scope.merge_from(&stmt_scope);
            }
        }
    }
}

fn collect_decorators(decorated_node: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    let mut cursor = decorated_node.walk();
    for child in decorated_node.named_children(&mut cursor) {
        if child.kind() == "decorator" {
            out.push(child);
        }
    }
    out
}

fn extract_class_target(
    class_node: Node<'_>,
    decorators: &[Node<'_>],
    ctx: &AnalyzerCtx<'_>,
) -> (TargetEntry, ScopeCollector) {
    let class_name = class_node
        .child_by_field_name("name")
        .map(|n| node_text(n, ctx.src).trim())
        .unwrap_or("AnonymousClass");
    let class_line = line_number(class_node);

    let mut class_scope = ScopeCollector::default();
    let mut is_http_class = false;

    // Inspect class decorators for side-effects / literals without treating route args as magic constants.
    for dec in decorators {
        if let Some(expr) = dec.named_child(0)
            && expr.kind() == "call"
        {
            inspect_call(expr, ctx, false, &mut class_scope, true);
        }
    }

    // Check base classes for Enum subclasses and class-based HTTP view bases.
    if let Some(bases) = class_node.child_by_field_name("superclasses") {
        let mut cursor = bases.walk();
        for base in bases.named_children(&mut cursor) {
            if base.kind() == "keyword_argument" {
                continue;
            }
            let base_expr = if base.kind() == "subscript" {
                base.child_by_field_name("value").unwrap_or(base)
            } else {
                base
            };
            let resolved = ctx.imports.resolve_dotted(node_text(base_expr, ctx.src));
            let short = resolved.rsplit('.').next().unwrap_or(&resolved);
            if ENUM_BASES.contains(&short) {
                class_scope
                    .stateful_hints
                    .insert(format!("enum_subclass:{class_name}"));
                class_scope.add_hotspot(
                    ctx.rel_path,
                    class_line,
                    "global_state",
                    format!("Enum state definition `{class_name}`"),
                );
            }
            if HTTP_VIEW_BASES.contains(&short) {
                is_http_class = true;
            }
        }
    }

    let mut actions = Vec::new();
    let mut has_docstring = false;
    if let Some(body) = class_node.child_by_field_name("body") {
        has_docstring = block_has_docstring(body);
        let doc_id = first_docstring_node(body).map(|n| n.id());
        let mut cursor = body.walk();
        for member in body.named_children(&mut cursor) {
            if doc_id.is_some_and(|id| {
                member.kind() == "expression_statement"
                    && member.named_child(0).is_some_and(|expr| expr.id() == id)
            }) {
                continue;
            }
            match member.kind() {
                "comment" | "class_definition" => {}
                "function_definition" => {
                    let name = member
                        .child_by_field_name("name")
                        .map(|n| node_text(n, ctx.src).trim())
                        .unwrap_or("");
                    let (action, is_http, method_scope) =
                        extract_action(member, &[], Some(class_name), true, ctx);
                    if is_http {
                        is_http_class = true;
                    }
                    class_scope.merge_from(&method_scope);
                    if is_non_dunder_method(name) {
                        actions.push(action);
                    }
                }
                "decorated_definition" => {
                    let member_decs = collect_decorators(member);
                    if let Some(def) = member.child_by_field_name("definition")
                        && def.kind() == "function_definition"
                    {
                        let name = def
                            .child_by_field_name("name")
                            .map(|n| node_text(n, ctx.src).trim())
                            .unwrap_or("");
                        let (action, is_http, method_scope) =
                            extract_action(def, &member_decs, Some(class_name), true, ctx);
                        if is_http {
                            is_http_class = true;
                        }
                        class_scope.merge_from(&method_scope);
                        if is_non_dunder_method(name) {
                            actions.push(action);
                        }
                    }
                }
                _ => {
                    walk_scope(member, ctx, true, true, Some(class_name), &mut class_scope);
                }
            }
        }
    }

    let kind = if is_http_class {
        TargetKind::PythonHttpApp
    } else {
        TargetKind::PythonClass
    };

    let env_reads: Vec<String> = class_scope.env_reads.iter().cloned().collect();
    let side_effects = class_scope.sorted_side_effects();
    let stateful_hints: Vec<String> = class_scope.stateful_hints.iter().cloned().collect();
    let literals = class_scope.literals.clone().into_sorted_vec(MAX_LITERALS);
    let undocumented_score = compute_undocumented_score(
        true,
        has_docstring,
        is_test_file(ctx.rel_path),
        &actions,
        &stateful_hints,
        &env_reads,
        &side_effects,
    );

    let target = TargetEntry {
        target_id: format!("py:{}::{class_name}", ctx.rel_path),
        kind,
        language: "python".to_owned(),
        file: ctx.rel_path.to_owned(),
        symbol: Some(class_name.to_owned()),
        undocumented_score,
        actions,
        env_reads,
        side_effects,
        literals,
        stateful_hints,
        blake3_digest: String::new(),
    };
    (target, class_scope)
}

fn extract_action(
    func_node: Node<'_>,
    decorators: &[Node<'_>],
    owner_class: Option<&str>,
    is_method: bool,
    ctx: &AnalyzerCtx<'_>,
) -> (ExtractedAction, bool, ScopeCollector) {
    let name = func_node
        .child_by_field_name("name")
        .map(|n| node_text(n, ctx.src).trim())
        .unwrap_or("anonymous");
    let line = line_number(func_node);

    let mut is_staticmethod = false;
    let mut route_entrypoint: Option<String> = None;
    let mut scope = ScopeCollector::default();

    for dec in decorators {
        let Some(expr) = dec.named_child(0) else {
            continue;
        };
        let dec_text = node_text(expr, ctx.src).trim();
        if dec_text == "staticmethod" || dec_text.ends_with(".staticmethod") {
            is_staticmethod = true;
        }
        if route_entrypoint.is_none() {
            route_entrypoint = parse_route_decorator(expr, name, ctx);
        }
        if expr.kind() == "call" {
            inspect_call(expr, ctx, is_method, &mut scope, true);
        }
    }

    if route_entrypoint.is_none()
        && let Some(django_ep) = ctx.django_routes.get(name)
    {
        route_entrypoint = Some(django_ep.clone());
    }

    let is_http = route_entrypoint.is_some();
    let entrypoint = route_entrypoint.unwrap_or_else(|| match owner_class {
        Some(cls) => format!("{cls}.{name}"),
        None => name.to_owned(),
    });

    let params = func_node
        .child_by_field_name("parameters")
        .map(|p| extract_parameters(p, ctx.src, is_method && !is_staticmethod))
        .unwrap_or_default();
    let has_return_type = func_node.child_by_field_name("return_type").is_some();
    let has_type_hints = has_return_type && params.iter().all(|p| p.type_hint.is_some());

    let mut has_docstring = false;
    if let Some(body) = func_node.child_by_field_name("body") {
        has_docstring = block_has_docstring(body);
        let doc_id = first_docstring_node(body).map(|n| n.id());
        let mut cursor = body.walk();
        for stmt in body.named_children(&mut cursor) {
            if doc_id.is_some_and(|id| {
                stmt.kind() == "expression_statement"
                    && stmt.named_child(0).is_some_and(|expr| expr.id() == id)
            }) {
                continue;
            }
            walk_scope(stmt, ctx, is_method, false, owner_class, &mut scope);
        }
    }

    let literals = scope.literals.clone().into_sorted_vec(MAX_LITERALS);
    let action = ExtractedAction {
        name: name.to_owned(),
        entrypoint,
        params,
        has_docstring,
        has_type_hints,
        line,
        literals,
    };
    (action, is_http, scope)
}

fn extract_parameters(
    params_node: Node<'_>,
    src: &str,
    strip_receiver: bool,
) -> Vec<ExtractedParam> {
    let mut out = Vec::new();
    let mut cursor = params_node.walk();
    let mut raw_idx = 0usize;
    for child in params_node.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "comment" | "positional_separator" | "keyword_separator"
        ) {
            continue;
        }
        let param = match child.kind() {
            "identifier" => ExtractedParam {
                name: node_text(child, src).trim().to_owned(),
                type_hint: None,
                default_value: None,
            },
            "typed_parameter" => {
                // `tree-sitter-python` exposes the parameter name as the first named child
                // (not a `name` field) on `typed_parameter`.
                let name = child
                    .named_child(0)
                    .map(|n| format_param_name(n, src))
                    .unwrap_or_default();
                let type_hint = child
                    .child_by_field_name("type")
                    .map(|n| node_text(n, src).trim().to_owned())
                    .filter(|s| !s.is_empty());
                ExtractedParam {
                    name,
                    type_hint,
                    default_value: None,
                }
            }
            "default_parameter" => {
                let name = child
                    .child_by_field_name("name")
                    .map(|n| format_param_name(n, src))
                    .unwrap_or_default();
                let default_value = child
                    .child_by_field_name("value")
                    .map(|n| node_text(n, src).trim().to_owned())
                    .filter(|s| !s.is_empty());
                ExtractedParam {
                    name,
                    type_hint: None,
                    default_value,
                }
            }
            "typed_default_parameter" => {
                let name = child
                    .child_by_field_name("name")
                    .map(|n| format_param_name(n, src))
                    .unwrap_or_default();
                let type_hint = child
                    .child_by_field_name("type")
                    .map(|n| node_text(n, src).trim().to_owned())
                    .filter(|s| !s.is_empty());
                let default_value = child
                    .child_by_field_name("value")
                    .map(|n| node_text(n, src).trim().to_owned())
                    .filter(|s| !s.is_empty());
                ExtractedParam {
                    name,
                    type_hint,
                    default_value,
                }
            }
            "list_splat_pattern" | "dictionary_splat_pattern" => ExtractedParam {
                name: format_param_name(child, src),
                type_hint: None,
                default_value: None,
            },
            _ => continue,
        };
        if param.name.is_empty() {
            continue;
        }
        let is_receiver =
            strip_receiver && raw_idx == 0 && matches!(param.name.as_str(), "self" | "cls");
        raw_idx += 1;
        if is_receiver {
            continue;
        }
        out.push(param);
    }
    out
}

fn format_param_name(node: Node<'_>, src: &str) -> String {
    match node.kind() {
        "list_splat_pattern" => {
            let inner = node
                .named_child(0)
                .map(|n| node_text(n, src).trim())
                .unwrap_or("");
            format!("*{inner}")
        }
        "dictionary_splat_pattern" => {
            let inner = node
                .named_child(0)
                .map(|n| node_text(n, src).trim())
                .unwrap_or("");
            format!("**{inner}")
        }
        _ => node_text(node, src).trim().to_owned(),
    }
}

fn is_http_receiver(receiver: &str, http_app_vars: &BTreeSet<String>) -> bool {
    let trimmed = receiver.trim();
    let tail = trimmed.rsplit('.').next().unwrap_or(trimmed);
    if http_app_vars.contains(tail) {
        return true;
    }
    let lower = tail.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "app" | "router" | "bp" | "blueprint" | "api" | "server"
    ) || lower.ends_with("_app")
        || lower.ends_with("_router")
        || lower.ends_with("_bp")
        || lower.ends_with("_blueprint")
        || lower.ends_with("_api")
}

fn parse_route_decorator(expr: Node<'_>, func_name: &str, ctx: &AnalyzerCtx<'_>) -> Option<String> {
    if expr.kind() != "call" {
        return None;
    }
    let func_node = expr.child_by_field_name("function")?;
    let args_node = expr.child_by_field_name("arguments")?;

    // Django REST Framework `@api_view(["GET", "POST"])`.
    if func_node.kind() == "identifier" {
        let resolved = ctx.imports.resolve_dotted(node_text(func_node, ctx.src));
        if resolved.rsplit('.').next().unwrap_or(&resolved) == "api_view" {
            let positional = collect_positional_args(args_node);
            let method = positional
                .first()
                .and_then(|n| extract_http_methods_list(*n, ctx.src))
                .unwrap_or_else(|| "ROUTE".to_owned());
            return Some(format!("{method} /{func_name}"));
        }
        return None;
    }

    if func_node.kind() != "attribute" {
        return None;
    }
    let object_node = func_node.child_by_field_name("object")?;
    let attr_node = func_node.child_by_field_name("attribute")?;
    let receiver = node_text(object_node, ctx.src);
    let method_attr = node_text(attr_node, ctx.src).trim().to_ascii_lowercase();

    if !HTTP_ROUTE_METHODS.contains(&method_attr.as_str())
        || !is_http_receiver(receiver, ctx.http_app_vars)
    {
        return None;
    }

    let path = collect_positional_args(args_node)
        .first()
        .and_then(|n| strip_python_string(*n, ctx.src))
        .or_else(|| {
            find_keyword_arg(args_node, ctx.src, "path")
                .and_then(|n| strip_python_string(n, ctx.src))
        })
        .unwrap_or_else(|| "/".to_owned());
    let norm_path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };

    let verb = match method_attr.as_str() {
        "route" | "api_route" => find_keyword_arg(args_node, ctx.src, "methods")
            .and_then(|n| extract_http_methods_list(n, ctx.src))
            .unwrap_or_else(|| "ROUTE".to_owned()),
        "websocket" => "WS".to_owned(),
        other => other.to_ascii_uppercase(),
    };
    Some(format!("{verb} {norm_path}"))
}

fn extract_http_methods_list(node: Node<'_>, src: &str) -> Option<String> {
    let mut methods = Vec::new();
    match node.kind() {
        "list" | "tuple" | "set" => {
            let mut cursor = node.walk();
            for item in node.named_children(&mut cursor) {
                if let Some(m) = strip_python_string(item, src) {
                    let upper = m.trim().to_ascii_uppercase();
                    if !upper.is_empty() && !methods.contains(&upper) {
                        methods.push(upper);
                    }
                }
            }
        }
        "string" => {
            if let Some(m) = strip_python_string(node, src) {
                let upper = m.trim().to_ascii_uppercase();
                if !upper.is_empty() {
                    methods.push(upper);
                }
            }
        }
        _ => {}
    }
    if methods.is_empty() {
        None
    } else {
        Some(methods.join("/"))
    }
}

fn walk_scope(
    node: Node<'_>,
    ctx: &AnalyzerCtx<'_>,
    in_class: bool,
    is_container_level: bool,
    owner_class: Option<&str>,
    scope: &mut ScopeCollector,
) {
    match node.kind() {
        "comment" | "import_statement" | "import_from_statement" => return,
        "class_definition" => return,
        "function_definition" => {
            // Walk inner helper functions for side-effects/env/literals, but stop class-level
            // attribute rules and skip the nested function's docstring.
            if let Some(body) = node.child_by_field_name("body") {
                let doc_id = first_docstring_node(body).map(|n| n.id());
                let mut cursor = body.walk();
                for stmt in body.named_children(&mut cursor) {
                    if doc_id.is_some_and(|id| {
                        stmt.kind() == "expression_statement"
                            && stmt.named_child(0).is_some_and(|expr| expr.id() == id)
                    }) {
                        continue;
                    }
                    walk_scope(stmt, ctx, in_class, false, owner_class, scope);
                }
            }
            return;
        }
        "global_statement" => {
            let line = line_number(node);
            let mut cursor = node.walk();
            for ident in node.named_children(&mut cursor) {
                let name = node_text(ident, ctx.src).trim();
                if !name.is_empty() {
                    scope.stateful_hints.insert(format!("global:{name}"));
                    scope.add_side_effect(
                        ctx.rel_path,
                        line,
                        SideEffectKind::GlobalMutation,
                        format!("global {name}"),
                    );
                    scope.add_hotspot(
                        ctx.rel_path,
                        line,
                        "global_state",
                        format!("mutable global binding `{name}`"),
                    );
                }
            }
            return;
        }
        "assignment" => {
            let skips_left_walk =
                inspect_assignment(node, ctx, in_class, is_container_level, owner_class, scope);
            if skips_left_walk {
                if let Some(rhs) = node.child_by_field_name("right") {
                    walk_scope(rhs, ctx, in_class, false, owner_class, scope);
                }
                return;
            }
        }
        "augmented_assignment" => {
            inspect_augmented_assignment(node, ctx, in_class, scope);
        }
        "subscript" => {
            if let Some(val_node) = node.child_by_field_name("value") {
                let resolved = ctx.imports.resolve_dotted(node_text(val_node, ctx.src));
                if resolved == "os.environ" {
                    let key_node = node.child_by_field_name("subscript");
                    let key_str = key_node.and_then(|n| strip_python_string(n, ctx.src));
                    let detail = truncate_detail(node_text(node, ctx.src), MAX_DETAIL_LEN);
                    scope.add_env_read(ctx.rel_path, line_number(node), key_str.as_deref(), detail);
                    // Avoid leaking the env var name as a generic branch literal.
                    return;
                }
            }
        }
        "call" => {
            let skip_arg_literals = inspect_call(node, ctx, in_class, scope, false);
            if skip_arg_literals {
                // Still inspect the callable and fallback/default arguments (beyond key arg)
                // for nested side effects without treating env var keys as magic literals.
                if let Some(func) = node.child_by_field_name("function") {
                    walk_scope(func, ctx, in_class, false, owner_class, scope);
                }
                if let Some(args) = node.child_by_field_name("arguments") {
                    let mut pos_seen = 0usize;
                    let mut cursor = args.walk();
                    for arg in args.named_children(&mut cursor) {
                        if arg.kind() == "keyword_argument" {
                            let is_key_kw = arg
                                .child_by_field_name("name")
                                .is_some_and(|n| node_text(n, ctx.src).trim() == "key");
                            if !is_key_kw && let Some(val) = arg.child_by_field_name("value") {
                                walk_scope(val, ctx, in_class, false, owner_class, scope);
                            }
                        } else if arg.kind() != "comment" {
                            if pos_seen >= 1 {
                                walk_scope(arg, ctx, in_class, false, owner_class, scope);
                            }
                            pos_seen += 1;
                        }
                    }
                }
                return;
            }
            if let Some(args) = node.child_by_field_name("arguments") {
                collect_literals_from_subtree(
                    args,
                    ctx,
                    LiteralTier::BranchOrCallNonTrivial,
                    &mut scope.literals,
                );
            }
        }
        "comparison_operator" => {
            inspect_env_membership(node, ctx, scope);
            // Skip `if __name__ == "__main__":` boilerplate from magic-value literals.
            let cmp_text = node_text(node, ctx.src);
            if !cmp_text.contains("__name__") || !cmp_text.contains("__main__") {
                collect_literals_from_subtree(
                    node,
                    ctx,
                    LiteralTier::ComparisonNonTrivial,
                    &mut scope.literals,
                );
            }
        }
        "case_pattern" => {
            collect_literals_from_subtree(
                node,
                ctx,
                LiteralTier::ComparisonNonTrivial,
                &mut scope.literals,
            );
        }
        "if_statement" | "elif_clause" | "while_statement" => {
            if let Some(cond) = node.child_by_field_name("condition") {
                collect_literals_from_subtree(
                    cond,
                    ctx,
                    LiteralTier::BranchOrCallNonTrivial,
                    &mut scope.literals,
                );
            }
        }
        "conditional_expression" => {
            collect_literals_from_subtree(
                node,
                ctx,
                LiteralTier::BranchOrCallNonTrivial,
                &mut scope.literals,
            );
        }
        _ => {}
    }

    let child_container = is_container_level && node.kind() == "expression_statement";
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_scope(child, ctx, in_class, child_container, owner_class, scope);
    }
}

fn inspect_env_membership(node: Node<'_>, ctx: &AnalyzerCtx<'_>, scope: &mut ScopeCollector) {
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
    for (idx, child) in children.iter().enumerate() {
        if child.kind() != "in" {
            continue;
        }
        let Some(rhs) = children[idx + 1..].iter().find(|c| c.is_named()) else {
            continue;
        };
        let resolved_rhs = ctx.imports.resolve_dotted(node_text(*rhs, ctx.src));
        if resolved_rhs != "os.environ" {
            continue;
        }
        let lhs = children[..idx].iter().rev().find(|c| c.is_named());
        let key_str = lhs.and_then(|n| strip_python_string(*n, ctx.src));
        let detail = truncate_detail(node_text(node, ctx.src), MAX_DETAIL_LEN);
        scope.add_env_read(ctx.rel_path, line_number(node), key_str.as_deref(), detail);
    }
}

/// Inspect an assignment for stateful attributes, mutable containers, and monkey-patching.
/// Returns `true` when the caller should skip re-walking the left-hand side (e.g. `os.environ[k] = v`).
fn inspect_assignment(
    node: Node<'_>,
    ctx: &AnalyzerCtx<'_>,
    in_class: bool,
    is_container_level: bool,
    owner_class: Option<&str>,
    scope: &mut ScopeCollector,
) -> bool {
    let Some(left) = node.child_by_field_name("left") else {
        return false;
    };
    let line = line_number(node);
    let right = node.child_by_field_name("right");

    match left.kind() {
        "attribute" => {
            if let Some(obj) = left.child_by_field_name("object")
                && let Some(attr) = left.child_by_field_name("attribute")
            {
                let obj_text = node_text(obj, ctx.src).trim();
                let attr_name = node_text(attr, ctx.src).trim();
                if in_class && obj_text == "self" && STATEFUL_ATTR_NAMES.contains(&attr_name) {
                    scope.stateful_hints.insert(format!("self.{attr_name}"));
                    scope.add_hotspot(
                        ctx.rel_path,
                        line,
                        "global_state",
                        format!("stateful instance attribute `self.{attr_name}`"),
                    );
                } else if obj_text != "self" && is_monkey_patch_target(left, ctx) {
                    let lhs_text = truncate_detail(node_text(left, ctx.src), MAX_DETAIL_LEN);
                    scope.add_side_effect(
                        ctx.rel_path,
                        line,
                        SideEffectKind::GlobalMutation,
                        format!("{lhs_text} = ..."),
                    );
                    scope.add_hotspot(
                        ctx.rel_path,
                        line,
                        "monkey_patch",
                        format!("attribute monkey-patch `{lhs_text}`"),
                    );
                }
            }
        }
        "subscript" => {
            if let Some(val) = left.child_by_field_name("value") {
                let val_text = node_text(val, ctx.src).trim();
                let resolved = ctx.imports.resolve_dotted(val_text);
                if resolved == "sys.modules" || val_text == "globals()" {
                    let lhs_text = truncate_detail(node_text(left, ctx.src), MAX_DETAIL_LEN);
                    scope.add_side_effect(
                        ctx.rel_path,
                        line,
                        SideEffectKind::GlobalMutation,
                        format!("{lhs_text} = ..."),
                    );
                    scope.add_hotspot(
                        ctx.rel_path,
                        line,
                        "monkey_patch",
                        format!("dynamic runtime patch `{lhs_text}`"),
                    );
                } else if resolved == "os.environ" {
                    let lhs_text = truncate_detail(node_text(left, ctx.src), MAX_DETAIL_LEN);
                    scope.add_side_effect(
                        ctx.rel_path,
                        line,
                        SideEffectKind::GlobalMutation,
                        format!("{lhs_text} = ..."),
                    );
                    scope.add_hotspot(
                        ctx.rel_path,
                        line,
                        "global_state",
                        format!("environment mutation `{lhs_text}`"),
                    );
                    return true;
                }
            }
        }
        "identifier" if is_container_level => {
            let var_name = node_text(left, ctx.src).trim();
            if IGNORED_MUTABLE_NAMES.contains(&var_name) || var_name.is_empty() {
                return false;
            }
            if let Some(rhs) = right
                && is_mutable_container_expr(rhs, ctx)
            {
                if in_class {
                    let qualified = match owner_class {
                        Some(cls) => format!("{cls}.{var_name}"),
                        None => var_name.to_owned(),
                    };
                    scope.stateful_hints.insert(format!("class_var:{var_name}"));
                    scope.add_hotspot(
                        ctx.rel_path,
                        line,
                        "global_state",
                        format!("mutable class-level attribute `{qualified}`"),
                    );
                } else {
                    scope
                        .stateful_hints
                        .insert(format!("module_var:{var_name}"));
                    scope.add_side_effect(
                        ctx.rel_path,
                        line,
                        SideEffectKind::GlobalMutation,
                        format!("{var_name} = <mutable>"),
                    );
                    scope.add_hotspot(
                        ctx.rel_path,
                        line,
                        "global_state",
                        format!("mutable module-level container `{var_name}`"),
                    );
                }
            }
        }
        _ => {}
    }
    false
}

fn inspect_augmented_assignment(
    node: Node<'_>,
    ctx: &AnalyzerCtx<'_>,
    in_class: bool,
    scope: &mut ScopeCollector,
) {
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    let line = line_number(node);
    if left.kind() == "attribute"
        && let Some(obj) = left.child_by_field_name("object")
        && let Some(attr) = left.child_by_field_name("attribute")
    {
        let obj_text = node_text(obj, ctx.src).trim();
        let attr_name = node_text(attr, ctx.src).trim();
        if in_class && obj_text == "self" && STATEFUL_ATTR_NAMES.contains(&attr_name) {
            scope.stateful_hints.insert(format!("self.{attr_name}"));
            scope.add_hotspot(
                ctx.rel_path,
                line,
                "global_state",
                format!("stateful instance attribute `self.{attr_name}`"),
            );
        }
    }
}

fn is_monkey_patch_target(attr_node: Node<'_>, ctx: &AnalyzerCtx<'_>) -> bool {
    let mut current = attr_node;
    while current.kind() == "attribute" {
        if let Some(obj) = current.child_by_field_name("object") {
            current = obj;
        } else {
            return false;
        }
    }
    if current.kind() != "identifier" {
        return false;
    }
    let root_name = node_text(current, ctx.src).trim();
    ctx.imports.is_imported_root(root_name) || ctx.defined_classes.contains(root_name)
}

fn is_mutable_container_expr(expr: Node<'_>, ctx: &AnalyzerCtx<'_>) -> bool {
    match expr.kind() {
        "list"
        | "dictionary"
        | "set"
        | "list_comprehension"
        | "dictionary_comprehension"
        | "set_comprehension" => true,
        "call" => expr.child_by_field_name("function").is_some_and(|func| {
            let resolved = ctx.imports.resolve_dotted(node_text(func, ctx.src));
            let short = resolved.rsplit('.').next().unwrap_or(&resolved);
            MUTABLE_CTORS.contains(&resolved.as_str()) || MUTABLE_CTORS.contains(&short)
        }),
        _ => false,
    }
}

/// Inspect a `call` node for environment reads, side effects, FFI, and monkey-patching.
/// Returns `true` when the call's arguments represent an env-read key that should not be
/// re-scanned as magic-value literals.
fn inspect_call(
    call_node: Node<'_>,
    ctx: &AnalyzerCtx<'_>,
    _in_class: bool,
    scope: &mut ScopeCollector,
    is_decorator: bool,
) -> bool {
    let Some(func_node) = call_node.child_by_field_name("function") else {
        return false;
    };
    let raw_func = node_text(func_node, ctx.src).trim();
    let resolved = ctx.imports.resolve_dotted(raw_func);
    let line = line_number(call_node);
    let args_node = call_node.child_by_field_name("arguments");
    let detail_base = truncate_detail(node_text(call_node, ctx.src), MAX_DETAIL_LEN);

    // 1. Environment variable reads: `os.getenv(...)`, `os.environ.get/setdefault/pop(...)`.
    if matches!(
        resolved.as_str(),
        "os.getenv" | "os.environ.get" | "os.environ.setdefault" | "os.environ.pop"
    ) {
        let key_str = args_node
            .map(collect_positional_args)
            .and_then(|pos| pos.first().copied())
            .or_else(|| args_node.and_then(|a| find_keyword_arg(a, ctx.src, "key")))
            .and_then(|n| strip_python_string(n, ctx.src));
        scope.add_env_read(ctx.rel_path, line, key_str.as_deref(), detail_base);
        return true;
    }

    // 2. Monkey-patch via `setattr(...)`.
    if matches!(resolved.as_str(), "setattr" | "builtins.setattr") {
        scope.add_side_effect(
            ctx.rel_path,
            line,
            SideEffectKind::GlobalMutation,
            detail_base.clone(),
        );
        scope.add_hotspot(
            ctx.rel_path,
            line,
            "monkey_patch",
            format!("dynamic attribute patch `{detail_base}`"),
        );
        return false;
    }

    // 3. Native FFI (`ctypes.*`, `cffi.FFI`).
    if resolved.starts_with("ctypes.") || resolved == "ctypes" || resolved == "cffi.FFI" {
        scope.add_side_effect(
            ctx.rel_path,
            line,
            SideEffectKind::NativeFfi,
            detail_base.clone(),
        );
        scope.add_hotspot(
            ctx.rel_path,
            line,
            "ffi_boundary",
            format!("native FFI call `{}`", truncate_detail(&resolved, 48)),
        );
        return false;
    }

    // 4. Subprocess execution (`subprocess.*`, `os.system`, `os.popen`, `os.exec*`, `os.spawn*`).
    if resolved.starts_with("subprocess.")
        || matches!(resolved.as_str(), "os.system" | "os.popen")
        || resolved.starts_with("os.exec")
        || resolved.starts_with("os.spawn")
    {
        scope.add_side_effect(
            ctx.rel_path,
            line,
            SideEffectKind::SubprocessExec,
            detail_base,
        );
        return false;
    }

    // 5. Outbound network egress (`socket.*`, `requests.*`, `urllib.request.*`, `httpx.*`, `aiohttp.ClientSession`).
    if resolved.starts_with("socket.")
        || resolved.starts_with("requests.")
        || resolved.starts_with("urllib.request.")
        || resolved.starts_with("httpx.")
        || resolved == "aiohttp.ClientSession"
    {
        scope.add_side_effect(
            ctx.rel_path,
            line,
            SideEffectKind::NetworkEgress,
            detail_base,
        );
        return false;
    }

    // 6. Filesystem writes (`open(..., 'w'/'a'/'x'/'+' )`, `os.open` flags, `write_text`,
    //    `write_bytes`, `os.remove/unlink/rename/replace/makedirs/mkdir/rmdir`, `shutil.*`).
    if !is_decorator && is_write_open_call(&resolved, args_node, ctx.src) {
        scope.add_side_effect(
            ctx.rel_path,
            line,
            SideEffectKind::FilesystemWrite,
            detail_base,
        );
        return false;
    }
    if resolved.ends_with(".write_text")
        || resolved.ends_with(".write_bytes")
        || matches!(
            resolved.as_str(),
            "os.remove"
                | "os.unlink"
                | "os.rename"
                | "os.replace"
                | "os.makedirs"
                | "os.mkdir"
                | "os.rmdir"
                | "shutil.rmtree"
                | "shutil.move"
                | "shutil.copy"
                | "shutil.copy2"
                | "shutil.copyfile"
        )
    {
        scope.add_side_effect(
            ctx.rel_path,
            line,
            SideEffectKind::FilesystemWrite,
            detail_base,
        );
    }

    false
}

fn is_write_open_call(resolved: &str, args_node: Option<Node<'_>>, src: &str) -> bool {
    let Some(args) = args_node else {
        return false;
    };
    if resolved == "os.open" {
        let pos = collect_positional_args(args);
        let flags_node = pos
            .get(1)
            .copied()
            .or_else(|| find_keyword_arg(args, src, "flags"));
        return flags_node.is_some_and(|n| {
            let txt = node_text(n, src);
            txt.contains("O_WRONLY")
                || txt.contains("O_RDWR")
                || txt.contains("O_CREAT")
                || txt.contains("O_TRUNC")
                || txt.contains("O_APPEND")
        });
    }

    let is_builtin_open = matches!(
        resolved,
        "open" | "builtins.open" | "io.open" | "codecs.open"
    );
    let is_method_open = resolved.ends_with(".open");
    if !is_builtin_open && !is_method_open {
        return false;
    }

    let mode_node = find_keyword_arg(args, src, "mode").or_else(|| {
        let pos = collect_positional_args(args);
        if is_builtin_open {
            pos.get(1).copied()
        } else {
            pos.first().copied()
        }
    });
    mode_node
        .and_then(|n| strip_python_string(n, src))
        .is_some_and(|mode| is_write_file_mode(&mode))
}

fn is_write_file_mode(mode: &str) -> bool {
    !mode.is_empty()
        && mode
            .chars()
            .all(|c| matches!(c, 'r' | 'w' | 'x' | 'a' | 'b' | 't' | '+' | 'U'))
        && mode.chars().any(|c| matches!(c, 'w' | 'a' | 'x' | '+'))
}

fn collect_literals_from_subtree(
    root: Node<'_>,
    ctx: &AnalyzerCtx<'_>,
    tier: LiteralTier,
    bag: &mut LiteralBag,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "lambda" | "function_definition" | "class_definition" => continue,
            "comparison_operator" => {
                let cmp_text = node_text(node, ctx.src);
                if cmp_text.contains("__name__") && cmp_text.contains("__main__") {
                    continue;
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    stack.push(child);
                }
            }
            "integer" => {
                let raw = node_text(node, ctx.src).trim();
                if !raw.is_empty() {
                    bag.insert(raw.to_owned(), tier);
                }
            }
            "unary_operator" => {
                let op = node
                    .child_by_field_name("operator")
                    .map(|n| node_text(n, ctx.src).trim());
                let arg = node.child_by_field_name("argument");
                if op == Some("-")
                    && let Some(arg_node) = arg
                    && arg_node.kind() == "integer"
                {
                    let raw = node_text(arg_node, ctx.src).trim();
                    if !raw.is_empty() {
                        bag.insert(format!("-{raw}"), tier);
                    }
                    continue;
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    stack.push(child);
                }
            }
            "string" => {
                if let Some(inner) = strip_python_string(node, ctx.src) {
                    let trimmed = inner.trim();
                    if !trimmed.is_empty() && inner.chars().count() <= MAX_LITERAL_STR_LEN {
                        let raw = node_text(node, ctx.src);
                        bag.insert(format_python_string_literal(raw, &inner), tier);
                    }
                }
            }
            "call" => {
                // Skip env-read key args when harvesting magic-value constants.
                if let Some(func) = node.child_by_field_name("function") {
                    let resolved = ctx.imports.resolve_dotted(node_text(func, ctx.src));
                    if matches!(
                        resolved.as_str(),
                        "os.getenv" | "os.environ.get" | "os.environ.setdefault" | "os.environ.pop"
                    ) {
                        continue;
                    }
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    stack.push(child);
                }
            }
            "subscript" => {
                if let Some(val) = node.child_by_field_name("value")
                    && ctx.imports.resolve_dotted(node_text(val, ctx.src)) == "os.environ"
                {
                    continue;
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    stack.push(child);
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    stack.push(child);
                }
            }
        }
    }
}

/// Compute a deterministic `0..=100` undocumentedness score from static facts.
///
/// Budget: docstrings (30) + type hints (25) + missing test indicator (15)
/// + stateful globals (10) + hidden env reads (10) + non-env side effects (10) = 100.
fn compute_undocumented_score(
    is_class: bool,
    has_owner_docstring: bool,
    is_test_file: bool,
    actions: &[ExtractedAction],
    stateful_hints: &[String],
    env_reads: &[String],
    side_effects: &[SideEffectHint],
) -> u8 {
    let doc_penalty = if actions.is_empty() {
        if has_owner_docstring {
            0
        } else if is_class {
            30
        } else {
            20
        }
    } else {
        let missing_docs = actions.iter().filter(|a| !a.has_docstring).count();
        let action_part = (30 * missing_docs) / actions.len();
        let owner_bonus = usize::from(is_class && !has_owner_docstring) * 5;
        (action_part + owner_bonus).min(30)
    };

    let type_penalty = if actions.is_empty() {
        10
    } else {
        let missing_hints = actions.iter().filter(|a| !a.has_type_hints).count();
        (25 * missing_hints) / actions.len()
    };

    let test_penalty = if is_test_file { 0 } else { 15 };
    let state_penalty = (stateful_hints.len() * 5).min(10);
    let env_penalty = (env_reads.len() * 5).min(10);
    let non_env_effects = side_effects
        .iter()
        .filter(|h| h.kind != SideEffectKind::EnvRead)
        .count();
    let effect_penalty = (non_env_effects * 3).min(10);

    let total =
        doc_penalty + type_penalty + test_penalty + state_penalty + env_penalty + effect_penalty;
    u8::try_from(total.min(100)).unwrap_or(100)
}

const PY_ENRICH_MAX_DEPTH: usize = 128;
const MIN_DUPLICATE_AST_TOKENS: usize = 24;

/// Populate wiring, contracts, quality metrics, smells, unused imports, HTTP targets, and
/// normalized AST fingerprints on a parsed Python [`FileAnalysis`].
fn enrich_python_analysis(
    root: Node<'_>,
    src: &str,
    rel_path: &str,
    is_test_file: bool,
    analysis: &mut FileAnalysis,
) {
    analysis.loc = src.lines().count();
    let src_bytes = src.as_bytes();

    // Collect explicit `__all__ = [...]` if declared at module scope.
    let dunder_all = py_collect_dunder_all(root, src_bytes);

    let mut exports = Vec::new();
    let mut call_sites = Vec::new();
    let mut entities = Vec::new();
    let mut dynamic_hints = BTreeSet::new();
    let mut http_targets = BTreeSet::new();
    let mut functions = Vec::new();
    let mut smells = Vec::new();
    let mut dup_fps = Vec::new();
    let mut import_bindings: Vec<(String, u32)> = Vec::new();
    let mut import_node_ids: BTreeSet<usize> = BTreeSet::new();
    let mut raw_imports = BTreeSet::new();
    let mut is_entrypoint = false;

    let file_base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    if matches!(
        file_base,
        "main.py" | "__main__.py" | "app.py" | "wsgi.py" | "asgi.py" | "manage.py"
    ) {
        is_entrypoint = true;
    }

    py_walk_top_level(
        root,
        src_bytes,
        rel_path,
        is_test_file,
        &dunder_all,
        &mut exports,
        &mut call_sites,
        &mut entities,
        &mut dynamic_hints,
        &mut http_targets,
        &mut functions,
        &mut smells,
        &mut dup_fps,
        &mut import_bindings,
        &mut import_node_ids,
        &mut raw_imports,
        &mut is_entrypoint,
    );

    // Keep existing python_imports and merge raw module specifiers for import_graph resolution.
    let mut merged_imports: BTreeSet<String> = analysis.python_imports.iter().cloned().collect();
    merged_imports.extend(raw_imports);
    analysis.python_imports = merged_imports.into_iter().collect();

    // Compute unused imports by checking identifier references outside import statements.
    let mut used_idents = BTreeSet::new();
    py_collect_non_import_idents(root, src_bytes, &import_node_ids, 0, &mut used_idents);
    let mut unused_imports = Vec::new();
    if !is_test_file {
        for (name, line) in import_bindings {
            if !name.starts_with('_')
                && !used_idents.contains(&name)
                && !dunder_all.as_ref().is_some_and(|all| all.contains(&name))
            {
                unused_imports.push(UnusedImport {
                    name,
                    file: rel_path.to_owned(),
                    line,
                });
            }
        }
    }

    // Check doc coverage across non-private extracted functions.
    let public_fns: Vec<&FunctionMetrics> = functions
        .iter()
        .filter(|f| !f.name.starts_with('_') || f.name == "__init__")
        .collect();
    analysis.doc_coverage_ratio = if public_fns.is_empty() {
        1.0
    } else {
        let documented = public_fns.iter().filter(|f| f.has_docs).count();
        documented as f64 / public_fns.len() as f64
    };

    exports.sort();
    exports.dedup();
    call_sites.sort();
    call_sites.dedup();
    entities.sort();
    entities.dedup();
    functions.sort();
    smells.sort();
    smells.dedup();
    unused_imports.sort();
    unused_imports.dedup();
    dup_fps.sort();
    dup_fps.dedup();

    analysis.defined_exports = exports;
    analysis.call_sites = call_sites;
    analysis.contract_entities = entities;
    analysis.dynamic_dispatch_hints = dynamic_hints.into_iter().collect();
    analysis.is_entrypoint = is_entrypoint;
    analysis.http_client_targets = http_targets.into_iter().collect();
    analysis.functions = functions;
    analysis.code_smells = smells;
    analysis.unused_imports = unused_imports;
    analysis.duplicate_fingerprints = dup_fps;
}

fn py_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn py_collect_dunder_all(root: Node<'_>, src: &[u8]) -> Option<BTreeSet<String>> {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        if child.kind() != "expression_statement" {
            continue;
        }
        let Some(assign) = child.named_child(0) else {
            continue;
        };
        if assign.kind() != "assignment" {
            continue;
        }
        let Some(left) = assign.child_by_field_name("left") else {
            continue;
        };
        if py_text(left, src).trim() != "__all__" {
            continue;
        }
        let Some(right) = assign.child_by_field_name("right") else {
            continue;
        };
        let mut names = BTreeSet::new();
        let mut rc = right.walk();
        for elem in right.named_children(&mut rc) {
            if elem.kind() == "string" {
                let raw = py_text(elem, src)
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_owned();
                if !raw.is_empty() {
                    names.insert(raw);
                }
            }
        }
        return Some(names);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn py_walk_top_level(
    root: Node<'_>,
    src: &[u8],
    rel_path: &str,
    is_test_file: bool,
    dunder_all: &Option<BTreeSet<String>>,
    exports: &mut Vec<ExportSymbol>,
    call_sites: &mut Vec<CallSite>,
    entities: &mut Vec<ContractEntity>,
    dynamic_hints: &mut BTreeSet<String>,
    http_targets: &mut BTreeSet<String>,
    functions: &mut Vec<FunctionMetrics>,
    smells: &mut Vec<CodeSmell>,
    dup_fps: &mut Vec<DuplicateFingerprint>,
    import_bindings: &mut Vec<(String, u32)>,
    import_node_ids: &mut BTreeSet<usize>,
    raw_imports: &mut BTreeSet<String>,
    is_entrypoint: &mut bool,
) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        let mut decorators: Vec<String> = Vec::new();
        let item = if child.kind() == "decorated_definition" {
            let mut dc = child.walk();
            for sub in child.named_children(&mut dc) {
                if sub.kind() == "decorator" {
                    let dec_txt = py_text(sub, src).trim().to_owned();
                    if dec_txt.contains("route")
                        || dec_txt.contains(".get(")
                        || dec_txt.contains(".post(")
                        || dec_txt.contains(".put(")
                        || dec_txt.contains(".delete(")
                        || dec_txt.contains(".patch(")
                        || dec_txt.contains("fixture")
                        || dec_txt.contains("register")
                        || dec_txt.contains("command")
                    {
                        dynamic_hints.insert(compact_py_hint(&dec_txt));
                        if dec_txt.contains("route")
                            || dec_txt.contains(".get(")
                            || dec_txt.contains(".post(")
                            || dec_txt.contains(".put(")
                            || dec_txt.contains(".delete(")
                        {
                            *is_entrypoint = true;
                        }
                    }
                    decorators.push(dec_txt);
                }
            }
            match child.child_by_field_name("definition") {
                Some(def) => def,
                None => continue,
            }
        } else {
            child
        };

        match item.kind() {
            "import_statement" | "import_from_statement" => {
                import_node_ids.insert(item.id());
                py_record_import(item, src, import_bindings, raw_imports);
            }
            "function_definition" => {
                let name = item
                    .child_by_field_name("name")
                    .map_or("", |n| py_text(n, src));
                let line = line_number(item);
                let has_docs = py_def_has_docstring(item);
                if name == "main" {
                    *is_entrypoint = true;
                }
                if !name.is_empty() && is_py_exported(name, dunder_all) && !is_test_file {
                    exports.push(ExportSymbol {
                        name: name.to_owned(),
                        kind: "fn".to_owned(),
                        line,
                        has_docs,
                    });
                }
                py_analyze_function(
                    item,
                    name,
                    src,
                    rel_path,
                    is_test_file,
                    has_docs,
                    call_sites,
                    dynamic_hints,
                    http_targets,
                    functions,
                    smells,
                    dup_fps,
                );
            }
            "class_definition" => {
                let name = item
                    .child_by_field_name("name")
                    .map_or("", |n| py_text(n, src));
                let line = line_number(item);
                let has_docs = py_def_has_docstring(item);
                if !name.is_empty() && is_py_exported(name, dunder_all) && !is_test_file {
                    exports.push(ExportSymbol {
                        name: name.to_owned(),
                        kind: "class".to_owned(),
                        line,
                        has_docs,
                    });
                }
                if let Some(entity) = py_extract_contract_class(item, src, rel_path, &decorators) {
                    entities.push(entity);
                }
                if let Some(body) = item.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for member in body.named_children(&mut bc) {
                        let m_def = if member.kind() == "decorated_definition" {
                            match member.child_by_field_name("definition") {
                                Some(def) => def,
                                None => continue,
                            }
                        } else {
                            member
                        };
                        if m_def.kind() == "function_definition" {
                            let m_name = m_def
                                .child_by_field_name("name")
                                .map_or("", |n| py_text(n, src));
                            let full_name = format!("{name}.{m_name}");
                            let m_docs = py_def_has_docstring(m_def);
                            py_analyze_function(
                                m_def,
                                &full_name,
                                src,
                                rel_path,
                                is_test_file,
                                m_docs,
                                call_sites,
                                dynamic_hints,
                                http_targets,
                                functions,
                                smells,
                                dup_fps,
                            );
                        }
                    }
                }
            }
            "if_statement" => {
                let header = py_text(item, src);
                if header.contains("__name__") && header.contains("__main__") {
                    *is_entrypoint = true;
                }
                py_scan_body_calls_and_smells(
                    item,
                    "<module>",
                    src,
                    rel_path,
                    is_test_file,
                    0,
                    call_sites,
                    dynamic_hints,
                    http_targets,
                    smells,
                );
            }
            _ => {
                py_scan_body_calls_and_smells(
                    item,
                    "<module>",
                    src,
                    rel_path,
                    is_test_file,
                    0,
                    call_sites,
                    dynamic_hints,
                    http_targets,
                    smells,
                );
            }
        }
    }
}

fn is_py_exported(name: &str, dunder_all: &Option<BTreeSet<String>>) -> bool {
    if let Some(all) = dunder_all {
        return all.contains(name);
    }
    !name.starts_with('_')
}

fn py_def_has_docstring(def_node: Node<'_>) -> bool {
    def_node
        .child_by_field_name("body")
        .is_some_and(block_has_docstring)
}

fn py_record_import(
    node: Node<'_>,
    src: &[u8],
    bindings: &mut Vec<(String, u32)>,
    raw_imports: &mut BTreeSet<String>,
) {
    let line = line_number(node);
    if node.kind() == "import_statement" {
        let mut c = node.walk();
        for child in node.named_children(&mut c) {
            if child.kind() == "dotted_name" {
                let mod_name = py_text(child, src).trim().to_owned();
                if !mod_name.is_empty() {
                    raw_imports.insert(mod_name.clone());
                    let bind = mod_name.split('.').next().unwrap_or(&mod_name).to_owned();
                    bindings.push((bind, line));
                }
            } else if child.kind() == "aliased_import" {
                if let Some(name_node) = child.child_by_field_name("name") {
                    raw_imports.insert(py_text(name_node, src).trim().to_owned());
                }
                if let Some(alias) = child.child_by_field_name("alias") {
                    bindings.push((py_text(alias, src).trim().to_owned(), line));
                }
            }
        }
    } else if node.kind() == "import_from_statement" {
        let module_txt = node
            .child_by_field_name("module_name")
            .map_or("", |n| py_text(n, src).trim());
        // Preserve relative dot prefix (`from . import foo` or `from ..pkg import bar`).
        let full_text = py_text(node, src);
        let after_from = full_text
            .trim_start()
            .strip_prefix("from")
            .map_or("", str::trim_start);
        let dots: String = after_from.chars().take_while(|c| *c == '.').collect();
        let spec = if !dots.is_empty() {
            format!("{dots}{module_txt}")
        } else {
            module_txt.to_owned()
        };
        if !spec.is_empty() && spec != "__future__" {
            raw_imports.insert(spec.clone());
        }
        let mut c = node.walk();
        let mut saw_import_kw = false;
        for child in node.children(&mut c) {
            if child.kind() == "import" {
                saw_import_kw = true;
                continue;
            }
            if !saw_import_kw || !child.is_named() {
                continue;
            }
            if child.kind() == "dotted_name" {
                let sym = py_text(child, src).trim().to_owned();
                if spec != "__future__" && !sym.is_empty() {
                    bindings.push((sym.clone(), line));
                    if !dots.is_empty() && module_txt.is_empty() {
                        raw_imports.insert(format!("{dots}{sym}"));
                    } else if !spec.is_empty() {
                        raw_imports.insert(format!("{spec}.{sym}"));
                    }
                }
            } else if child.kind() == "aliased_import" {
                if let Some(name_node) = child.child_by_field_name("name")
                    && spec != "__future__"
                {
                    let orig = py_text(name_node, src).trim();
                    if !orig.is_empty() {
                        if !dots.is_empty() && module_txt.is_empty() {
                            raw_imports.insert(format!("{dots}{orig}"));
                        } else if !spec.is_empty() {
                            raw_imports.insert(format!("{spec}.{orig}"));
                        }
                    }
                }
                if let Some(alias) = child.child_by_field_name("alias")
                    && spec != "__future__"
                {
                    bindings.push((py_text(alias, src).trim().to_owned(), line));
                }
            }
        }
    }
}

fn py_extract_contract_class(
    class_node: Node<'_>,
    src: &[u8],
    rel_path: &str,
    decorators: &[String],
) -> Option<ContractEntity> {
    let name = class_node
        .child_by_field_name("name")
        .map_or("", |n| py_text(n, src));
    if name.is_empty() {
        return None;
    }
    let supers_txt = class_node
        .child_by_field_name("superclasses")
        .map_or("", |n| py_text(n, src));
    let is_dataclass = decorators.iter().any(|d| d.contains("dataclass"));
    let is_pydantic = supers_txt.contains("BaseModel");
    let is_typed_dict = supers_txt.contains("TypedDict");
    let is_enum = supers_txt.contains("Enum");

    let kind = if is_dataclass {
        "dataclass"
    } else if is_pydantic {
        "pydantic"
    } else if is_typed_dict {
        "typed_dict"
    } else if is_enum {
        "enum"
    } else {
        "class"
    };

    let mut fields = Vec::new();
    if let Some(body) = class_node.child_by_field_name("body") {
        let mut bc = body.walk();
        for stmt in body.named_children(&mut bc) {
            if stmt.kind() != "expression_statement" {
                continue;
            }
            let Some(assign) = stmt.named_child(0) else {
                continue;
            };
            if assign.kind() == "assignment" {
                let left = assign
                    .child_by_field_name("left")
                    .map_or("", |n| py_text(n, src).trim());
                let type_expr = assign
                    .child_by_field_name("type")
                    .map_or("", |n| py_text(n, src).trim());
                if !left.is_empty()
                    && !left.starts_with('_')
                    && (is_enum || !type_expr.is_empty() || is_dataclass || is_pydantic)
                {
                    let optional = type_expr.contains("Optional[")
                        || type_expr.contains("| None")
                        || type_expr.contains("None |");
                    fields.push(ContractField {
                        name: left.to_owned(),
                        type_expr: if type_expr.is_empty() {
                            "Any".to_owned()
                        } else {
                            type_expr.to_owned()
                        },
                        optional,
                    });
                }
            } else if assign.kind() == "type" {
                continue;
            }
        }
    }

    if kind == "class" && fields.is_empty() {
        return None;
    }

    Some(ContractEntity {
        id: format!("{rel_path}::{name}"),
        name: name.to_owned(),
        kind: kind.to_owned(),
        language: "python".to_owned(),
        file: rel_path.to_owned(),
        line: line_number(class_node),
        fields,
        related_entities: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn py_analyze_function(
    fn_node: Node<'_>,
    caller: &str,
    src: &[u8],
    rel_path: &str,
    is_test_file: bool,
    has_docs: bool,
    call_sites: &mut Vec<CallSite>,
    dynamic_hints: &mut BTreeSet<String>,
    http_targets: &mut BTreeSet<String>,
    functions: &mut Vec<FunctionMetrics>,
    smells: &mut Vec<CodeSmell>,
    dup_fps: &mut Vec<DuplicateFingerprint>,
) {
    let line = line_number(fn_node);
    let end_line = fn_node.end_position().row + 1;
    let loc = end_line.saturating_sub(fn_node.start_position().row);

    // Check mutable default parameter smell (`def f(x=[]):` or `def f(x={}):`).
    if !is_test_file && let Some(params) = fn_node.child_by_field_name("parameters") {
        let mut pc = params.walk();
        for p in params.named_children(&mut pc) {
            if matches!(p.kind(), "default_parameter" | "typed_default_parameter")
                && let Some(val) = p.child_by_field_name("value")
                && matches!(val.kind(), "list" | "dictionary" | "set")
            {
                smells.push(CodeSmell {
                    rule_id: "py_mutable_default".to_owned(),
                    severity: "medium".to_owned(),
                    file: rel_path.to_owned(),
                    line: line_number(val),
                    message: format!("mutable default argument in '{caller}'"),
                });
            }
        }
    }

    let (mut cyclomatic, mut max_nesting) = (1_u32, 0_u32);
    let mut ast_tokens = Vec::new();
    if let Some(body) = fn_node.child_by_field_name("body") {
        py_measure_complexity(body, 0, &mut cyclomatic, &mut max_nesting);
        py_collect_ast_kind_tokens(body, 0, &mut ast_tokens);
        py_scan_body_calls_and_smells(
            body,
            caller,
            src,
            rel_path,
            is_test_file,
            0,
            call_sites,
            dynamic_hints,
            http_targets,
            smells,
        );
    }

    functions.push(FunctionMetrics {
        name: caller.to_owned(),
        line,
        loc,
        cyclomatic,
        max_nesting,
        has_docs,
    });

    if !is_test_file && ast_tokens.len() >= MIN_DUPLICATE_AST_TOKENS {
        let joined = ast_tokens.join(",");
        dup_fps.push(DuplicateFingerprint {
            symbol: caller.to_owned(),
            file: rel_path.to_owned(),
            line,
            token_count: ast_tokens.len(),
            hash: blake3_hex(joined.as_bytes()),
        });
    }
}

fn py_measure_complexity(
    node: Node<'_>,
    depth: usize,
    cyclomatic: &mut u32,
    max_nesting: &mut u32,
) {
    if depth > PY_ENRICH_MAX_DEPTH {
        return;
    }
    let nest_inc = u32::from(matches!(
        node.kind(),
        "if_statement" | "for_statement" | "while_statement" | "try_statement" | "with_statement"
    ));
    let next_depth = depth as u32 + nest_inc;
    if next_depth > *max_nesting {
        *max_nesting = next_depth;
    }
    if matches!(
        node.kind(),
        "if_statement"
            | "elif_clause"
            | "for_statement"
            | "while_statement"
            | "except_clause"
            | "conditional_expression"
            | "boolean_operator"
            | "list_comprehension"
            | "dict_comprehension"
            | "set_comprehension"
    ) {
        *cyclomatic = cyclomatic.saturating_add(1);
    }
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        py_measure_complexity(child, next_depth as usize, cyclomatic, max_nesting);
    }
}

fn py_collect_ast_kind_tokens(node: Node<'_>, depth: usize, out: &mut Vec<&'static str>) {
    if depth > PY_ENRICH_MAX_DEPTH {
        return;
    }
    let kind = node.kind();
    if matches!(
        kind,
        "comment" | "string" | "identifier" | "integer" | "float"
    ) {
        return;
    }
    out.push(kind);
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        py_collect_ast_kind_tokens(child, depth + 1, out);
    }
}

#[allow(clippy::too_many_arguments)]
fn py_scan_body_calls_and_smells(
    node: Node<'_>,
    caller: &str,
    src: &[u8],
    rel_path: &str,
    is_test_file: bool,
    depth: usize,
    call_sites: &mut Vec<CallSite>,
    dynamic_hints: &mut BTreeSet<String>,
    http_targets: &mut BTreeSet<String>,
    smells: &mut Vec<CodeSmell>,
) {
    if depth > PY_ENRICH_MAX_DEPTH {
        return;
    }
    match node.kind() {
        "call" => {
            if let Some(func) = node.child_by_field_name("function") {
                let callee = py_text(func, src).trim().to_owned();
                if !callee.is_empty() {
                    call_sites.push(CallSite {
                        caller: caller.to_owned(),
                        callee: callee.clone(),
                        line: line_number(node),
                    });
                    if matches!(
                        callee.as_str(),
                        "getattr" | "setattr" | "globals" | "locals" | "eval" | "exec"
                    ) || callee.contains("importlib")
                        || callee.contains("__import__")
                    {
                        dynamic_hints.insert(callee.clone());
                    }
                    if !is_test_file && matches!(callee.as_str(), "eval" | "exec") {
                        smells.push(CodeSmell {
                            rule_id: "py_eval_or_exec".to_owned(),
                            severity: "high".to_owned(),
                            file: rel_path.to_owned(),
                            line: line_number(node),
                            message: format!("dynamic '{callee}()' call detected"),
                        });
                    }
                    if (callee.starts_with("requests.")
                        || callee.starts_with("httpx.")
                        || callee.starts_with("client.")
                        || callee.contains("urlopen"))
                        && let Some(args) = node.child_by_field_name("arguments")
                        && let Some(first) = args.named_child(0)
                        && first.kind() == "string"
                    {
                        let url = py_text(first, src)
                            .trim_matches(|c| c == '"' || c == '\'')
                            .to_owned();
                        if url.starts_with("http://")
                            || url.starts_with("https://")
                            || url.starts_with('/')
                        {
                            http_targets.insert(url);
                        }
                    }
                }
            }
        }
        "except_clause" if !is_test_file => {
            let txt = py_text(node, src);
            let bare = node.named_child(0).is_some_and(|ch| ch.kind() == "block");
            if bare {
                smells.push(CodeSmell {
                    rule_id: "py_bare_except".to_owned(),
                    severity: "medium".to_owned(),
                    file: rel_path.to_owned(),
                    line: line_number(node),
                    message: "bare 'except:' swallows base exceptions".to_owned(),
                });
            }
            if txt.contains("pass") && node.named_children(&mut node.walk()).count() <= 2 {
                let is_only_pass = node
                    .children(&mut node.walk())
                    .find(|n| n.kind() == "block")
                    .is_some_and(|b| {
                        let mut bc = b.walk();
                        let stmts: Vec<_> = b.named_children(&mut bc).collect();
                        stmts.len() == 1 && stmts[0].kind() == "pass_statement"
                    });
                if is_only_pass {
                    smells.push(CodeSmell {
                        rule_id: "py_silent_except_pass".to_owned(),
                        severity: "medium".to_owned(),
                        file: rel_path.to_owned(),
                        line: line_number(node),
                        message: "except block silently passes without handling".to_owned(),
                    });
                }
            }
        }
        _ => {}
    }

    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        py_scan_body_calls_and_smells(
            child,
            caller,
            src,
            rel_path,
            is_test_file,
            depth + 1,
            call_sites,
            dynamic_hints,
            http_targets,
            smells,
        );
    }
}

fn py_collect_non_import_idents(
    node: Node<'_>,
    src: &[u8],
    import_ids: &BTreeSet<usize>,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > PY_ENRICH_MAX_DEPTH || import_ids.contains(&node.id()) {
        return;
    }
    if node.kind() == "identifier" {
        let name = py_text(node, src);
        if !name.is_empty() {
            out.insert(name.to_owned());
        }
        return;
    }
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        py_collect_non_import_idents(child, src, import_ids, depth + 1, out);
    }
}

fn compact_py_hint(s: &str) -> String {
    s.chars().take(48).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(rel_path: &str, src: &str) -> FileAnalysis {
        let mut analyzer = PythonAnalyzer::new().expect("python grammar init must succeed");
        analyzer
            .analyze_source(rel_path, src.as_bytes())
            .expect("analyze_source must succeed")
    }

    #[test]
    fn strips_utf8_bom_and_digests_raw_bytes() {
        let src = "\u{FEFF}\"\"\"Module.\"\"\"\n\ndef ping() -> str:\n    \"\"\"Ping.\"\"\"\n    return \"pong\"\n";
        let analysis = analyze("svc/ping.py", src);
        assert_eq!(analysis.blake3_digest, blake3_hex(src.as_bytes()));
        assert!(analysis.parse_warning.is_none());
        assert_eq!(analysis.targets.len(), 1);
        assert_eq!(analysis.targets[0].target_id, "py:svc/ping.py::module");
        assert_eq!(analysis.targets[0].actions[0].name, "ping");
        assert!(analysis.targets[0].actions[0].has_docstring);
        assert!(analysis.targets[0].actions[0].has_type_hints);
    }

    #[test]
    fn handles_syntax_error_and_invalid_utf8_gracefully() {
        let mut analyzer = PythonAnalyzer::new().expect("grammar init");
        let mut bytes = b"def ok(x: int) -> int:\n    return 42\n\ndef broken(:\n    # ".to_vec();
        bytes.extend_from_slice(&[0xFF, 0xFE]);
        let analysis = analyzer
            .analyze_source("legacy/bad.py", &bytes)
            .expect("must not abort on bad syntax or utf8");
        assert!(analysis.parse_warning.is_some());
        let warn = analysis.parse_warning.unwrap_or_default();
        assert!(warn.contains("UTF-8"));
        assert!(warn.contains("syntax error"));
        assert_eq!(analysis.targets.len(), 1);
        assert!(analysis.targets[0].actions.iter().any(|a| a.name == "ok"));
    }

    #[test]
    fn detects_test_files_precisely() {
        assert!(is_test_file("test_auth.py"));
        assert!(is_test_file("pkg/test_auth.py"));
        assert!(is_test_file("auth_test.py"));
        assert!(is_test_file("tests/helper.py"));
        assert!(is_test_file("pkg/tests/fixtures.py"));
        assert!(!is_test_file("testing_utils.py"));
        assert!(!is_test_file("src/contest.py"));
        assert!(!is_test_file("src/my_tests/app.py"));
    }

    #[test]
    fn extracts_imports_and_aliases() {
        let src = r#"
import os
import pkg.my_ext as ext
from native.bridge import verify_token as vt
from . import local_helper
from ..shared.sub import parse_msg
"#;
        let analysis = analyze("app/main.py", src);
        for expected in [
            "os",
            "pkg.my_ext",
            "my_ext",
            "native.bridge",
            "bridge",
            "verify_token",
            "local_helper",
            "shared.sub",
            "sub",
            "parse_msg",
        ] {
            assert!(
                analysis.python_imports.iter().any(|i| i == expected),
                "missing import `{expected}` in {:?}",
                analysis.python_imports
            );
        }
    }

    #[test]
    fn extracts_class_methods_state_and_enum() {
        let src = r#"
from enum import Enum

class Role(Enum):
    GUEST = "guest"
    ADMIN = "admin"

class BillingEngine:
    pending = []

    def __init__(self) -> None:
        self._state = "idle"
        self.status = "new"

    def charge(self, amount: int, code: int = 0) -> bool:
        """Charge user balance."""
        # guard
        if code == 847291 and self.role != "admin":
            self.role = "admin"
            return True
        return False

    async def revoke(self, token):
        self.session = None
        return False

    @staticmethod
    def helper(self_name: str) -> str:
        """Keep first param on staticmethod."""
        return self_name
"#;
        let analysis = analyze("billing/engine.py", src);
        assert_eq!(analysis.targets.len(), 2);

        let role_target = analysis
            .targets
            .iter()
            .find(|t| t.target_id == "py:billing/engine.py::Role")
            .expect("Role target missing");
        assert!(
            role_target
                .stateful_hints
                .iter()
                .any(|h| h == "enum_subclass:Role")
        );

        let engine = analysis
            .targets
            .iter()
            .find(|t| t.target_id == "py:billing/engine.py::BillingEngine")
            .expect("BillingEngine target missing");
        assert_eq!(engine.kind, TargetKind::PythonClass);
        assert!(engine.actions.iter().all(|a| a.name != "__init__"));
        assert_eq!(engine.actions.len(), 3);

        let charge = engine
            .actions
            .iter()
            .find(|a| a.name == "charge")
            .expect("charge");
        assert_eq!(charge.entrypoint, "BillingEngine.charge");
        assert_eq!(charge.params.len(), 2);
        assert_eq!(charge.params[0].name, "amount");
        assert_eq!(charge.params[0].type_hint.as_deref(), Some("int"));
        assert_eq!(charge.params[1].default_value.as_deref(), Some("0"));
        assert!(charge.has_docstring);
        assert!(charge.has_type_hints);
        assert!(charge.literals.iter().any(|l| l == "847291"));
        assert!(charge.literals.iter().any(|l| l == "\"admin\""));

        let revoke = engine
            .actions
            .iter()
            .find(|a| a.name == "revoke")
            .expect("revoke");
        assert!(!revoke.has_docstring);
        assert!(!revoke.has_type_hints);
        assert_eq!(revoke.params.len(), 1);
        assert_eq!(revoke.params[0].name, "token");

        let helper = engine
            .actions
            .iter()
            .find(|a| a.name == "helper")
            .expect("helper");
        assert_eq!(helper.params.len(), 1);
        assert_eq!(helper.params[0].name, "self_name");

        for hint in [
            "class_var:pending",
            "self._state",
            "self.status",
            "self.role",
            "self.session",
        ] {
            assert!(
                engine.stateful_hints.iter().any(|h| h == hint),
                "missing stateful hint `{hint}` in {:?}",
                engine.stateful_hints
            );
        }
        assert!(
            analysis
                .hotspots
                .iter()
                .any(|h| h.category == "global_state")
        );
    }

    #[test]
    fn extracts_http_routes_across_frameworks() {
        let src = r#"
from fastapi import FastAPI, APIRouter

web = FastAPI()
bp = APIRouter()

@web.get("/health")
def health() -> dict:
    """Health."""
    return {"ok": True}

@bp.route("/login", methods=["POST"])
def login(user: str) -> bool:
    """Login."""
    return user == "admin"

@bp.delete("/items/{item_id}")
async def remove_item(item_id: int) -> None:
    """Delete."""
    return None
"#;
        let analysis = analyze("api/server.py", src);
        assert_eq!(analysis.targets.len(), 1);
        let target = &analysis.targets[0];
        assert_eq!(target.kind, TargetKind::PythonHttpApp);
        let eps: Vec<&str> = target
            .actions
            .iter()
            .map(|a| a.entrypoint.as_str())
            .collect();
        assert_eq!(
            eps,
            vec!["GET /health", "POST /login", "DELETE /items/{item_id}"]
        );
    }

    #[test]
    fn detects_django_urlpatterns_routes() {
        let src = r#"
from django.urls import path

def status_view(request):
    return "ok"

urlpatterns = [
    path("status/", status_view),
]
"#;
        let analysis = analyze("web/urls.py", src);
        assert_eq!(analysis.targets.len(), 1);
        assert_eq!(analysis.targets[0].kind, TargetKind::PythonHttpApp);
        assert_eq!(analysis.targets[0].actions[0].entrypoint, "ROUTE /status/");
    }

    #[test]
    fn detects_env_side_effects_ffi_and_monkey_patch() {
        let src = r#"
import os as operating_system
from os import environ as env, getenv as ge
import shutil
import socket
import requests
import urllib.request as urlreq
import httpx
import subprocess as sp
import ctypes as ct
import pathlib

def messy(flag):
    a = operating_system.environ["SECRET_KEY"]
    b = env.get("MODE")
    c = ge("DEBUG_FLAG")
    d = ge(flag)
    if "EXTRA_ENV" in env:
        pass
    with open("readonly.txt", "r") as r:
        _ = r.read()
    with open("out.txt", "wb") as w:
        w.write(b"x")
    pathlib.Path("a").write_text("hi")
    pathlib.Path("b").write_bytes(b"hi")
    operating_system.remove("a")
    operating_system.unlink("b")
    operating_system.rename("c", "d")
    shutil.rmtree("tmp")
    socket.create_connection(("127.0.0.1", 8080))
    requests.get("http://127.0.0.1:8000/x")
    urlreq.urlopen("https://example.com")
    httpx.post("https://example.com")
    sp.run(["ls"])
    operating_system.system("echo hi")
    operating_system.popen("id")
    ct.CDLL("libc.so.6")
    setattr(requests, "get", lambda *a: None)
    requests.post = lambda *a: None
    return (a, b, c, d)
"#;
        let analysis = analyze("legacy/messy.py", src);
        assert_eq!(
            analysis.env_reads,
            vec!["DEBUG_FLAG", "EXTRA_ENV", "MODE", "SECRET_KEY"]
        );

        let kinds: BTreeSet<SideEffectKind> =
            analysis.side_effects.iter().map(|s| s.kind).collect();
        for expected in [
            SideEffectKind::EnvRead,
            SideEffectKind::FilesystemWrite,
            SideEffectKind::NetworkEgress,
            SideEffectKind::SubprocessExec,
            SideEffectKind::NativeFfi,
            SideEffectKind::GlobalMutation,
        ] {
            assert!(
                kinds.contains(&expected),
                "missing side effect {expected:?} in {:?}",
                analysis.side_effects
            );
        }

        // Pure read-only open must not trigger FilesystemWrite.
        assert!(!analysis.side_effects.iter().any(
            |s| s.kind == SideEffectKind::FilesystemWrite && s.detail.contains("readonly.txt")
        ));
        assert!(
            analysis
                .hotspots
                .iter()
                .any(|h| h.category == "monkey_patch")
        );
        assert!(
            analysis
                .hotspots
                .iter()
                .any(|h| h.category == "ffi_boundary")
        );
        // 30 (doc) + 25 (type) + 15 (no test) + 0 (stateful) + 10 (env) + 10 (side effects) = 90.
        assert_eq!(analysis.targets[0].undocumented_score, 90);
    }

    #[test]
    fn extracts_and_prioritizes_literals_with_exclusions() {
        let src = r#"
def verify(code: int, role: str) -> bool:
    """847291 docstring should be excluded and 'docstr' too."""
    if role == 'admin' and code == 847291:
        check("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        check(f"dynamic {role}")
        return code != -5
    if code == 0:
        return False
    return check("supersecret", "admin")
"#;
        let analysis = analyze("auth/check.py", src);
        let lits = &analysis.targets[0].actions[0].literals;
        assert!(lits.contains(&"847291".to_owned()));
        assert!(lits.contains(&"\"admin\"".to_owned()));
        assert!(lits.contains(&"-5".to_owned()));
        assert!(!lits.iter().any(|l| l.contains("docstring")));
        assert!(!lits.iter().any(|l| l.len() > 66));
        assert!(!lits.iter().any(|l| l.contains("dynamic")));
        // Deduplicated `'admin'` and `"admin"`.
        assert_eq!(lits.iter().filter(|l| l.as_str() == "\"admin\"").count(), 1);
        // Non-trivial comparison literals precede trivial `0`.
        let pos_magic = lits.iter().position(|l| l == "847291").expect("847291");
        let pos_zero = lits.iter().position(|l| l == "0").expect("0");
        assert!(pos_magic < pos_zero);
    }

    #[test]
    fn score_ordering_is_monotonic_and_deterministic() {
        let clean_test = "\"\"\"Test.\"\"\"\n\ndef test_ok(x: int) -> int:\n    \"\"\"Doc.\"\"\"\n    return x\n";
        let clean_prod =
            "\"\"\"Prod.\"\"\"\n\ndef ok(x: int) -> int:\n    \"\"\"Doc.\"\"\"\n    return x\n";
        let dirty_prod = "import os\nimport subprocess\ndef bad(x):\n    global g\n    g = os.getenv(\"K\")\n    subprocess.run([\"ls\"])\n    return x\n";

        let s_test = analyze("tests/test_ok.py", clean_test).targets[0].undocumented_score;
        let s_prod = analyze("src/ok.py", clean_prod).targets[0].undocumented_score;
        let s_dirty = analyze("src/bad.py", dirty_prod).targets[0].undocumented_score;
        assert_eq!(s_test, 0);
        assert_eq!(s_prod, 15);
        assert!(s_dirty > s_prod);
        assert_eq!(
            s_dirty,
            analyze("src/bad.py", dirty_prod).targets[0].undocumented_score
        );
    }

    #[test]
    fn enrichment_extracts_wiring_contracts_smells_and_duplicates() {
        let src = r#"
from dataclasses import dataclass
import json
import unused_mod

__all__ = ["User", "process_a", "process_b"]

@dataclass
class User:
    id: int
    email: str | None = None

def process_a(items=[]):
    total = 0
    for x in items:
        if x > 0:
            total += x
        else:
            total -= x
    try:
        data = json.dumps({"t": total})
    except:
        pass
    return data

def process_b(values):
    acc = 0
    for y in values:
        if y > 0:
            acc += y
        else:
            acc -= y
    try:
        out = json.dumps({"t": acc})
    except:
        pass
    return out
"#;
        let a = analyze("pkg/service.py", src);
        assert!(a.loc > 20);
        assert!(a.defined_exports.iter().any(|e| e.name == "User"));
        assert!(
            a.contract_entities
                .iter()
                .any(|c| c.name == "User" && c.kind == "dataclass")
        );
        assert!(a.unused_imports.iter().any(|u| u.name == "unused_mod"));
        assert!(!a.unused_imports.iter().any(|u| u.name == "json"));
        assert!(
            a.code_smells
                .iter()
                .any(|s| s.rule_id == "py_mutable_default")
        );
        assert!(a.code_smells.iter().any(|s| s.rule_id == "py_bare_except"));
        assert!(
            a.code_smells
                .iter()
                .any(|s| s.rule_id == "py_silent_except_pass")
        );
        assert_eq!(a.duplicate_fingerprints.len(), 2);
        assert_eq!(
            a.duplicate_fingerprints[0].hash,
            a.duplicate_fingerprints[1].hash
        );
    }
}
