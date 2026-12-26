//! Static Cargo manifest and tree-sitter Rust AST analyzer for Turn-0 workspace discovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use serde::Deserialize;
use tree_sitter::{Language, Node, Parser};

use crate::graph_ir::{
    CallSite, CodeSmell, ContractEntity, ContractField, DuplicateFingerprint, ExportSymbol,
    FunctionMetrics, UnusedImport,
};
use crate::manifest::{
    DiscoverError, ExtractedAction, ExtractedParam, FileAnalysis, Hotspot, RustPyO3Export,
    SideEffectHint, SideEffectKind, TargetEntry, TargetKind, blake3_hex, normalize_rel_path,
    strip_utf8_bom,
};

const MAX_LITERALS_PER_ACTION: usize = 16;
const MAX_LITERALS_PER_TARGET: usize = 32;
const MAX_AST_DEPTH: usize = 128;

const STATE_FIELD_KEYWORDS: &[&str] = &[
    "state",
    "status",
    "phase",
    "mode",
    "stage",
    "balance",
    "count",
    "session",
    "token",
    "auth",
    "user",
    "lock",
    "flag",
    "queue",
    "buffer",
    "cache",
    "pending",
    "active",
    "closed",
    "ready",
    "version",
    "step",
    "cursor",
    "index",
    "pos",
    "retries",
    "attempts",
    "logged_in",
    "role",
    "owner",
    "tx",
    "conn",
    "store",
    "map",
    "history",
    "log",
];

const HTTP_ROUTE_ATTRS: &[&str] = &["get", "post", "put", "delete", "patch", "head", "options"];

/// Binary target entry parsed from `[[bin]]` in a `Cargo.toml` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoBinaryInfo {
    /// Declared binary name.
    pub name: String,
    /// Relative path to the binary entrypoint source file.
    pub path: String,
}

/// Structured subset of a crate or workspace `Cargo.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CargoManifestInfo {
    /// `[package].name`, or empty string for virtual workspace manifests.
    pub package_name: String,
    /// Effective `[lib].name` when a `[lib]` table is present.
    pub lib_name: Option<String>,
    /// Declared `[lib].crate-type` entries (e.g. `["cdylib", "rlib"]`).
    pub lib_crate_types: Vec<String>,
    /// Declared `[[bin]]` targets.
    pub binaries: Vec<CargoBinaryInfo>,
    /// `[workspace].members` entries when this manifest defines a workspace.
    pub workspace_members: Vec<String>,
}

impl CargoManifestInfo {
    /// Return `true` when the crate produces a C-compatible dynamic library (`cdylib`).
    #[must_use]
    pub fn is_cdylib(&self) -> bool {
        self.lib_crate_types.iter().any(|kind| kind == "cdylib")
    }
}

#[derive(Debug, Default, Deserialize)]
struct RawCargoToml {
    package: Option<RawPackage>,
    lib: Option<RawLib>,
    bin: Option<Vec<RawBin>>,
    workspace: Option<RawWorkspace>,
}

#[derive(Debug, Default, Deserialize)]
struct RawPackage {
    name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawLib {
    name: Option<String>,
    #[serde(rename = "crate-type")]
    crate_type: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
struct RawBin {
    name: Option<String>,
    path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawWorkspace {
    members: Option<Vec<String>>,
}

/// Stateful `tree-sitter-rust` analyzer producing [`FileAnalysis`] records.
pub struct RustAnalyzer {
    parser: Parser,
}

impl RustAnalyzer {
    /// Create a new Rust AST analyzer backed by `tree-sitter-rust`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::GrammarInit`] if the Rust grammar cannot be loaded.
    pub fn new() -> Result<Self, DiscoverError> {
        let mut parser = Parser::new();
        let language: Language = tree_sitter_rust::LANGUAGE.into();
        parser
            .set_language(&language)
            .map_err(|err| DiscoverError::GrammarInit {
                language: "rust",
                reason: err.to_string(),
            })?;
        Ok(Self { parser })
    }

    /// Parse a `Cargo.toml` file into [`CargoManifestInfo`].
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] if reading the file fails or if TOML syntax is invalid.
    pub fn parse_cargo_toml(path: &Path) -> Result<CargoManifestInfo, DiscoverError> {
        let display = path.to_string_lossy().replace('\\', "/");
        let raw = fs::read_to_string(path).map_err(|source| DiscoverError::Io {
            path: display.clone(),
            source,
        })?;
        let clean = strip_utf8_bom(&raw);
        let parsed: RawCargoToml = toml::from_str(clean).map_err(|err| DiscoverError::Io {
            path: display,
            source: io::Error::new(io::ErrorKind::InvalidData, err.to_string()),
        })?;

        let package_name = parsed.package.and_then(|pkg| pkg.name).unwrap_or_default();

        let (lib_name, lib_crate_types) = if let Some(lib) = parsed.lib {
            let crate_types = lib.crate_type.unwrap_or_default();
            let effective_name = lib.name.or_else(|| {
                if package_name.is_empty() {
                    None
                } else {
                    Some(package_name.replace('-', "_"))
                }
            });
            (effective_name, crate_types)
        } else {
            (None, Vec::new())
        };

        let mut binaries = Vec::new();
        if let Some(raw_bins) = parsed.bin {
            for bin in raw_bins {
                if let Some(name) = bin.name {
                    let bin_path = bin.path.unwrap_or_else(|| format!("src/bin/{name}.rs"));
                    binaries.push(CargoBinaryInfo {
                        name,
                        path: bin_path.replace('\\', "/"),
                    });
                }
            }
        }

        let workspace_members = parsed
            .workspace
            .and_then(|ws| ws.members)
            .unwrap_or_default();

        Ok(CargoManifestInfo {
            package_name,
            lib_name,
            lib_crate_types,
            binaries,
            workspace_members,
        })
    }

    /// Read a Rust source file from disk and extract static discovery facts.
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] if reading `path` fails.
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

    /// Analyze raw Rust source bytes associated with workspace-relative `rel_path`.
    ///
    /// Never aborts on syntax errors or invalid UTF-8; issues are recorded in
    /// [`FileAnalysis::parse_warning`] while best-effort extraction continues.
    ///
    /// # Errors
    /// Reserved for fatal analyzer errors; currently always returns `Ok`.
    pub fn analyze_source(
        &mut self,
        rel_path: &str,
        raw_bytes: &[u8],
    ) -> Result<FileAnalysis, DiscoverError> {
        let norm_path = rel_path.replace('\\', "/");
        let digest = blake3_hex(raw_bytes);
        let is_test_file = is_rust_test_path(&norm_path);

        let mut parse_warning: Option<String> = None;
        let decoded = match std::str::from_utf8(raw_bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => {
                parse_warning = Some("invalid UTF-8 bytes decoded lossily".to_owned());
                String::from_utf8_lossy(raw_bytes).into_owned()
            }
        };
        let clean_src = strip_utf8_bom(&decoded);
        let src_bytes = clean_src.as_bytes();

        let Some(tree) = self.parser.parse(clean_src, None) else {
            return Ok(FileAnalysis {
                rel_path: norm_path,
                blake3_digest: digest,
                is_test_file,
                parse_warning: Some("tree-sitter failed to produce syntax tree".to_owned()),
                ..FileAnalysis::default()
            });
        };

        let root = tree.root_node();
        if root.has_error() && parse_warning.is_none() {
            parse_warning = Some("syntax error detected in Rust source".to_owned());
        }

        if is_test_file {
            let mut analysis = FileAnalysis {
                rel_path: norm_path.clone(),
                language: "rust".to_owned(),
                blake3_digest: digest,
                is_test_file: true,
                parse_warning,
                ..FileAnalysis::default()
            };
            enrich_rust_analysis(root, src_bytes, &norm_path, true, &mut analysis);
            return Ok(analysis);
        }

        let mut ctx = AnalysisCtx::new(norm_path.clone(), digest);
        ctx.collect_container(root, src_bytes, false);
        ctx.mark_state_field_types();
        let mut analysis = ctx.into_analysis(parse_warning);
        enrich_rust_analysis(root, src_bytes, &norm_path, false, &mut analysis);
        Ok(analysis)
    }
}

#[derive(Debug, Clone)]
struct MethodRecord {
    action: ExtractedAction,
    is_pub: bool,
    is_http_route: bool,
    is_py_export: bool,
    env_reads: BTreeSet<String>,
    side_effects: Vec<SideEffectHint>,
}

#[derive(Debug, Clone)]
struct EnumRecord {
    has_doc: bool,
    variants: BTreeSet<String>,
    has_match_transitions: bool,
}

#[derive(Debug, Clone)]
struct StructRecord {
    is_pub: bool,
    has_doc: bool,
    is_pyclass: bool,
    field_names: Vec<String>,
    field_types: Vec<String>,
    state_fields: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct ImplRecord {
    target_type: String,
    has_doc: bool,
    is_http_trait: bool,
    methods: Vec<MethodRecord>,
}

#[derive(Debug, Clone)]
struct RouteCallRecord {
    verb: String,
    path: String,
    handler_name: Option<String>,
    line: u32,
}

struct AnalysisCtx {
    rel_path: String,
    digest: String,
    file_has_inner_doc: bool,
    has_tonic_import: bool,
    imported_env_var: bool,
    imported_network_client: bool,
    enums: BTreeMap<String, EnumRecord>,
    structs: BTreeMap<String, StructRecord>,
    impls: Vec<ImplRecord>,
    free_fns: Vec<MethodRecord>,
    free_fn_by_name: BTreeMap<String, MethodRecord>,
    route_calls: Vec<RouteCallRecord>,
    matched_enums: BTreeSet<String>,
    env_reads: BTreeSet<String>,
    side_effects: Vec<SideEffectHint>,
    hotspots: Vec<Hotspot>,
    pyo3_exports: Vec<RustPyO3Export>,
    seen_pyo3: BTreeSet<(String, String)>,
}

impl AnalysisCtx {
    fn new(rel_path: String, digest: String) -> Self {
        Self {
            rel_path,
            digest,
            file_has_inner_doc: false,
            has_tonic_import: false,
            imported_env_var: false,
            imported_network_client: false,
            enums: BTreeMap::new(),
            structs: BTreeMap::new(),
            impls: Vec::new(),
            free_fns: Vec::new(),
            free_fn_by_name: BTreeMap::new(),
            route_calls: Vec::new(),
            matched_enums: BTreeSet::new(),
            env_reads: BTreeSet::new(),
            side_effects: Vec::new(),
            hotspots: Vec::new(),
            pyo3_exports: Vec::new(),
            seen_pyo3: BTreeSet::new(),
        }
    }

    fn collect_container(&mut self, container: Node<'_>, src: &[u8], in_mod: bool) {
        let mut pending_attrs: Vec<String> = Vec::new();
        let mut pending_has_doc = false;

        let mut cursor = container.walk();
        for child in container.children(&mut cursor) {
            match child.kind() {
                "attribute_item" => {
                    pending_attrs.push(node_text(child, src).trim().to_owned());
                }
                "line_comment" | "block_comment" => {
                    let txt = node_text(child, src).trim_start();
                    if is_inner_doc_comment(txt) {
                        if !in_mod {
                            self.file_has_inner_doc = true;
                        }
                    } else if is_outer_doc_comment(txt) {
                        pending_has_doc = true;
                    }
                }
                "inner_attribute_item" => {
                    // Inner attributes (#![...]) apply to the enclosing container, not the next item.
                }
                "use_declaration" => {
                    pending_attrs.clear();
                    pending_has_doc = false;
                    self.inspect_use_declaration(child, src);
                }
                "mod_item" => {
                    let attrs = std::mem::take(&mut pending_attrs);
                    pending_has_doc = false;
                    if is_cfg_test(&attrs) {
                        continue;
                    }
                    if let Some(body) = child.child_by_field_name("body") {
                        self.collect_container(body, src, true);
                    }
                }
                "enum_item" => {
                    let attrs = std::mem::take(&mut pending_attrs);
                    let has_doc = pending_has_doc;
                    pending_has_doc = false;
                    if !is_cfg_test(&attrs) {
                        self.visit_enum(child, src, &attrs, has_doc);
                    }
                }
                "struct_item" => {
                    let attrs = std::mem::take(&mut pending_attrs);
                    let has_doc = pending_has_doc;
                    pending_has_doc = false;
                    if !is_cfg_test(&attrs) {
                        self.visit_struct(child, src, &attrs, has_doc);
                    }
                }
                "impl_item" => {
                    let attrs = std::mem::take(&mut pending_attrs);
                    let has_doc = pending_has_doc;
                    pending_has_doc = false;
                    if !is_cfg_test(&attrs) {
                        self.visit_impl(child, src, &attrs, has_doc);
                    }
                }
                "function_item" => {
                    let attrs = std::mem::take(&mut pending_attrs);
                    let has_doc = pending_has_doc;
                    pending_has_doc = false;
                    if !is_cfg_test(&attrs) && !is_test_fn(&attrs) {
                        let method = self.visit_function(child, src, &attrs, has_doc, None);
                        self.free_fn_by_name
                            .entry(method.action.name.clone())
                            .or_insert_with(|| method.clone());
                        self.free_fns.push(method);
                    }
                }
                "foreign_mod_item" => {
                    let attrs = std::mem::take(&mut pending_attrs);
                    pending_has_doc = false;
                    if !is_cfg_test(&attrs) {
                        let line = node_line(child);
                        self.push_side_effect(
                            SideEffectKind::NativeFfi,
                            line,
                            "extern block".to_owned(),
                        );
                        self.push_hotspot(
                            line,
                            "ffi_boundary",
                            "foreign extern ABI block crosses native boundary".to_owned(),
                        );
                    }
                }
                "static_item" => {
                    let attrs = std::mem::take(&mut pending_attrs);
                    pending_has_doc = false;
                    if !is_cfg_test(&attrs) {
                        self.inspect_static_item(child, src);
                    }
                }
                "const_item" => {
                    let attrs = std::mem::take(&mut pending_attrs);
                    pending_has_doc = false;
                    if !is_cfg_test(&attrs) {
                        let mut dummy_env = BTreeSet::new();
                        let mut dummy_fx = Vec::new();
                        let mut dummy_hot = Vec::new();
                        let mut dummy_lit = BTreeSet::new();
                        let mut dummy_enum_match = BTreeSet::new();
                        self.walk_expr(
                            child,
                            src,
                            0,
                            &mut BodyScan {
                                env_reads: &mut dummy_env,
                                side_effects: &mut dummy_fx,
                                hotspots: &mut dummy_hot,
                                literals: &mut dummy_lit,
                                matched_enums: &mut dummy_enum_match,
                            },
                        );
                        self.merge_body_findings(dummy_env, dummy_fx, dummy_hot);
                    }
                }
                other if child.is_named() && other != "ERROR" => {
                    pending_attrs.clear();
                    pending_has_doc = false;
                }
                _ => {}
            }
        }
    }

    fn inspect_use_declaration(&mut self, node: Node<'_>, src: &[u8]) {
        let text = node_text(node, src);
        let line = node_line(node);
        let segments = collect_ident_segments(text);
        if segments
            .iter()
            .any(|seg| matches!(seg.as_str(), "reqwest" | "hyper" | "ureq" | "surf"))
        {
            self.imported_network_client = true;
            self.push_side_effect(
                SideEffectKind::NetworkEgress,
                line,
                compact_detail(text, 80),
            );
        }
        if segments.iter().any(|seg| seg == "tonic") {
            self.has_tonic_import = true;
        }
        if segments.iter().any(|seg| seg == "env")
            && segments.iter().any(|seg| seg == "var" || seg == "var_os")
        {
            self.imported_env_var = true;
        }
    }

    fn inspect_static_item(&mut self, node: Node<'_>, src: &[u8]) {
        let has_mut = {
            let mut cursor = node.walk();
            node.children(&mut cursor)
                .any(|c| c.kind() == "mutable_specifier" || node_text(c, src) == "mut")
        };
        if has_mut {
            let line = node_line(node);
            let name = node
                .child_by_field_name("name")
                .map_or("static", |n| strip_raw_ident(node_text(n, src)));
            self.push_side_effect(
                SideEffectKind::GlobalMutation,
                line,
                format!("static mut {name}"),
            );
            self.push_hotspot(
                line,
                "global_state",
                format!("mutable global static '{name}' creates shared cross-test state"),
            );
        }
    }

    fn visit_enum(&mut self, node: Node<'_>, src: &[u8], attrs: &[String], has_doc: bool) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let enum_name = strip_raw_ident(node_text(name_node, src)).to_owned();
        if enum_name.is_empty() {
            return;
        }

        let mut variants = BTreeSet::new();
        if let Some(body) = node.child_by_field_name("body") {
            let mut cursor = body.walk();
            for child in body.children(&mut cursor) {
                if child.kind() == "enum_variant"
                    && let Some(v_name) = child.child_by_field_name("name")
                {
                    let cleaned = strip_raw_ident(node_text(v_name, src));
                    if !cleaned.is_empty() {
                        variants.insert(cleaned.to_owned());
                    }
                }
            }
        }

        if has_attr_name(attrs, "pyclass") {
            let py_name = extract_pyo3_name(attrs).unwrap_or_else(|| enum_name.clone());
            self.record_pyo3_export(enum_name.clone(), py_name, node_line(node), "pyclass");
        }

        self.enums.insert(
            enum_name,
            EnumRecord {
                has_doc,
                variants,
                has_match_transitions: false,
            },
        );
    }

    fn visit_struct(&mut self, node: Node<'_>, src: &[u8], attrs: &[String], has_doc: bool) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let struct_name = strip_raw_ident(node_text(name_node, src)).to_owned();
        if struct_name.is_empty() {
            return;
        }

        let is_pub = is_pub_item(node, src);
        let is_pyclass = has_attr_name(attrs, "pyclass");
        if is_pyclass {
            let py_name = extract_pyo3_name(attrs).unwrap_or_else(|| struct_name.clone());
            self.record_pyo3_export(struct_name.clone(), py_name, node_line(node), "pyclass");
        }

        let mut field_names = Vec::new();
        let mut field_types = Vec::new();
        let mut state_fields = BTreeSet::new();

        if let Some(body) = node.child_by_field_name("body")
            && body.kind() == "field_declaration_list"
        {
            let mut cursor = body.walk();
            for child in body.children(&mut cursor) {
                if child.kind() == "field_declaration" {
                    let f_name = child
                        .child_by_field_name("name")
                        .map(|n| strip_raw_ident(node_text(n, src)).to_owned())
                        .unwrap_or_default();
                    let f_type = child
                        .child_by_field_name("type")
                        .map(|n| node_text(n, src).trim().to_owned())
                        .unwrap_or_default();
                    if is_stateful_field(&f_name, &f_type) {
                        state_fields.insert(f_name.clone());
                    }
                    field_names.push(f_name);
                    field_types.push(f_type);
                }
            }
        }

        self.structs.insert(
            struct_name,
            StructRecord {
                is_pub,
                has_doc,
                is_pyclass,
                field_names,
                field_types,
                state_fields,
            },
        );
    }

    fn visit_impl(&mut self, node: Node<'_>, src: &[u8], attrs: &[String], has_doc: bool) {
        let Some(type_node) = node.child_by_field_name("type") else {
            return;
        };
        let Some(target_type) = extract_base_type_name(type_node, src) else {
            return;
        };

        let is_pymethods = has_attr_name(attrs, "pymethods");
        let is_http_trait = self.has_tonic_import && node.child_by_field_name("trait").is_some();

        let mut methods = Vec::new();
        if let Some(body) = node.child_by_field_name("body") {
            let mut pending_attrs: Vec<String> = Vec::new();
            let mut pending_has_doc = false;
            let mut cursor = body.walk();
            for child in body.children(&mut cursor) {
                match child.kind() {
                    "attribute_item" => {
                        pending_attrs.push(node_text(child, src).trim().to_owned());
                    }
                    "line_comment" | "block_comment" => {
                        let txt = node_text(child, src).trim_start();
                        if is_outer_doc_comment(txt) {
                            pending_has_doc = true;
                        }
                    }
                    "function_item" => {
                        let fn_attrs = std::mem::take(&mut pending_attrs);
                        let fn_doc = pending_has_doc;
                        pending_has_doc = false;
                        if is_cfg_test(&fn_attrs) || is_test_fn(&fn_attrs) {
                            continue;
                        }
                        let owner = if is_pymethods {
                            Some(target_type.as_str())
                        } else {
                            None
                        };
                        let mut method = self.visit_function(child, src, &fn_attrs, fn_doc, owner);
                        if !method.is_http_route {
                            method.action.entrypoint =
                                format!("{target_type}.{}", method.action.name);
                        }
                        methods.push(method);
                    }
                    other if child.is_named() && other != "ERROR" => {
                        pending_attrs.clear();
                        pending_has_doc = false;
                    }
                    _ => {}
                }
            }
        }

        self.impls.push(ImplRecord {
            target_type,
            has_doc,
            is_http_trait,
            methods,
        });
    }

    fn visit_function(
        &mut self,
        node: Node<'_>,
        src: &[u8],
        attrs: &[String],
        has_doc: bool,
        pymethods_owner: Option<&str>,
    ) -> MethodRecord {
        let name = node.child_by_field_name("name").map_or_else(
            || "anonymous".to_owned(),
            |n| strip_raw_ident(node_text(n, src)).to_owned(),
        );
        let line = node_line(node);
        let is_pub = is_pub_item(node, src);
        let params = extract_parameters(node, src);

        let route = extract_http_route_attr(attrs);
        let is_http_route = route.is_some();
        let entrypoint = match route {
            Some((verb, path)) => format!("{verb} {path}"),
            None => name.clone(),
        };

        let mut env_reads = BTreeSet::new();
        let mut side_effects = Vec::new();
        let mut hotspots = Vec::new();
        let mut literals = BTreeSet::new();
        let mut matched_enums = BTreeSet::new();

        if has_unsafe_modifier(node, src) {
            side_effects.push(SideEffectHint {
                kind: SideEffectKind::NativeFfi,
                file: self.rel_path.clone(),
                line,
                detail: format!("unsafe fn {name}"),
            });
            hotspots.push(Hotspot {
                file: self.rel_path.clone(),
                line,
                category: "ffi_boundary".to_owned(),
                note: format!("unsafe function '{name}' bypasses Rust memory safety"),
            });
        }

        let mut is_py_export = false;
        if let Some(owner) = pymethods_owner {
            is_py_export = true;
            let rust_symbol = format!("{owner}::{name}");
            let py_name = extract_pyo3_name(attrs).unwrap_or_else(|| name.clone());
            self.record_pyo3_export(rust_symbol, py_name, line, "pymethods");
        } else if has_attr_name(attrs, "pyfunction") {
            is_py_export = true;
            let py_name = extract_pyo3_name(attrs).unwrap_or_else(|| name.clone());
            self.record_pyo3_export(name.clone(), py_name, line, "pyfunction");
        } else if has_attr_name(attrs, "pymodule") {
            is_py_export = true;
            let py_name = extract_pyo3_name(attrs).unwrap_or_else(|| name.clone());
            self.record_pyo3_export(name.clone(), py_name, line, "pymodule");
        }

        if let Some(body) = node.child_by_field_name("body") {
            let mut scan = BodyScan {
                env_reads: &mut env_reads,
                side_effects: &mut side_effects,
                hotspots: &mut hotspots,
                literals: &mut literals,
                matched_enums: &mut matched_enums,
            };
            self.walk_expr(body, src, 0, &mut scan);
        }

        self.matched_enums.extend(matched_enums);

        self.merge_body_findings(env_reads.clone(), side_effects.clone(), hotspots.clone());

        let action_literals: Vec<String> =
            literals.into_iter().take(MAX_LITERALS_PER_ACTION).collect();

        MethodRecord {
            action: ExtractedAction {
                name,
                entrypoint,
                params,
                has_docstring: has_doc,
                has_type_hints: true,
                line,
                literals: action_literals,
            },
            is_pub,
            is_http_route,
            is_py_export,
            env_reads,
            side_effects,
        }
    }

    fn walk_expr(&mut self, node: Node<'_>, src: &[u8], depth: usize, scan: &mut BodyScan<'_>) {
        if depth > MAX_AST_DEPTH {
            return;
        }
        let line = node_line(node);

        match node.kind() {
            "unsafe_block" => {
                scan.side_effects.push(SideEffectHint {
                    kind: SideEffectKind::NativeFfi,
                    file: self.rel_path.clone(),
                    line,
                    detail: "unsafe block".to_owned(),
                });
                scan.hotspots.push(Hotspot {
                    file: self.rel_path.clone(),
                    line,
                    category: "ffi_boundary".to_owned(),
                    note: "unsafe block bypasses Rust safety guarantees".to_owned(),
                });
            }
            "macro_invocation" => {
                if let Some(mac) = node.child_by_field_name("macro") {
                    let mac_name = node_text(mac, src).trim();
                    if matches!(mac_name, "env" | "option_env")
                        && let Some(tokens) = find_child_by_kind(node, "token_tree")
                        && let Some(key) = find_first_string_literal(tokens, src)
                    {
                        scan.env_reads.insert(key.clone());
                        scan.side_effects.push(SideEffectHint {
                            kind: SideEffectKind::EnvRead,
                            file: self.rel_path.clone(),
                            line,
                            detail: format!("{mac_name}!(\"{key}\")"),
                        });
                        scan.hotspots.push(Hotspot {
                            file: self.rel_path.clone(),
                            line,
                            category: "hidden_env".to_owned(),
                            note: format!("reads environment variable '{key}'"),
                        });
                    }
                }
            }
            "call_expression" => {
                self.inspect_call_expression(node, src, scan);
            }
            "match_expression" => {
                self.inspect_match_expression(node, src, scan);
            }
            "unary_expression" => {
                let text = node_text(node, src).trim();
                if let Some(rest) = text.strip_prefix('-')
                    && find_child_by_kind(node, "integer_literal").is_some()
                    && let Some(norm) = normalize_int_literal(rest.trim())
                {
                    let neg = format!("-{norm}");
                    if norm != "0" {
                        scan.literals.insert(neg);
                    }
                    return;
                }
            }
            "integer_literal" => {
                if let Some(norm) = normalize_int_literal(node_text(node, src).trim())
                    && norm != "0"
                    && norm != "1"
                {
                    scan.literals.insert(norm);
                }
                return;
            }
            "string_literal" | "raw_string_literal" => {
                if let Some(unquoted) = unquote_rust_string(node_text(node, src).trim())
                    && !unquoted.is_empty()
                    && unquoted.len() <= 64
                {
                    scan.literals.insert(format!("\"{unquoted}\""));
                }
                return;
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.walk_expr(child, src, depth + 1, scan);
        }
    }

    fn inspect_call_expression(&mut self, node: Node<'_>, src: &[u8], scan: &mut BodyScan<'_>) {
        let Some(func_node) = node.child_by_field_name("function") else {
            return;
        };
        let callee = node_text(func_node, src).trim().replace(' ', "");
        let line = node_line(node);
        let args = node.child_by_field_name("arguments");

        let is_env_call = matches!(
            callee.as_str(),
            "std::env::var" | "std::env::var_os" | "env::var" | "env::var_os"
        ) || (self.imported_env_var
            && matches!(callee.as_str(), "var" | "var_os"));
        if is_env_call {
            let key = args.and_then(|a| find_first_string_literal(a, src));
            let detail = match &key {
                Some(k) => {
                    scan.env_reads.insert(k.clone());
                    scan.hotspots.push(Hotspot {
                        file: self.rel_path.clone(),
                        line,
                        category: "hidden_env".to_owned(),
                        note: format!("reads environment variable '{k}'"),
                    });
                    format!("{callee}(\"{k}\")")
                }
                None => callee.clone(),
            };
            scan.side_effects.push(SideEffectHint {
                kind: SideEffectKind::EnvRead,
                file: self.rel_path.clone(),
                line,
                detail,
            });
        }

        if ends_with_any(
            &callee,
            &[
                "fs::write",
                "fs::remove_file",
                "fs::remove_dir",
                "fs::remove_dir_all",
                "fs::create_dir",
                "fs::create_dir_all",
                "fs::rename",
                "fs::copy",
                "File::create",
                "File::create_new",
            ],
        ) {
            scan.side_effects.push(SideEffectHint {
                kind: SideEffectKind::FilesystemWrite,
                file: self.rel_path.clone(),
                line,
                detail: callee.clone(),
            });
        }

        if ends_with_any(
            &callee,
            &[
                "TcpStream::connect",
                "TcpStream::connect_timeout",
                "UdpSocket::bind",
                "reqwest::get",
            ],
        ) || callee.contains("reqwest::")
            || callee.contains("hyper::")
            || (self.imported_network_client && ends_with_any(&callee, &["Client::new"]))
        {
            scan.side_effects.push(SideEffectHint {
                kind: SideEffectKind::NetworkEgress,
                file: self.rel_path.clone(),
                line,
                detail: callee.clone(),
            });
        }

        if ends_with_any(&callee, &["Command::new"]) {
            scan.side_effects.push(SideEffectHint {
                kind: SideEffectKind::SubprocessExec,
                file: self.rel_path.clone(),
                line,
                detail: callee.clone(),
            });
        }

        if func_node.kind() == "field_expression"
            && let Some(field) = func_node.child_by_field_name("field")
            && strip_raw_ident(node_text(field, src)) == "route"
            && let Some(arg_list) = args
        {
            self.extract_axum_routes(arg_list, src, line);
        }
    }

    fn extract_axum_routes(&mut self, args: Node<'_>, src: &[u8], line: u32) {
        let mut cursor = args.walk();
        let named: Vec<Node<'_>> = args.named_children(&mut cursor).collect();
        if named.len() < 2 {
            return;
        }
        let Some(route_path) = unquote_rust_string(node_text(named[0], src).trim()) else {
            return;
        };
        if !route_path.starts_with('/') {
            return;
        }
        let mut found = Vec::new();
        collect_route_handlers(named[1], src, &mut found);
        if found.is_empty() {
            self.route_calls.push(RouteCallRecord {
                verb: "ANY".to_owned(),
                path: route_path,
                handler_name: None,
                line,
            });
        } else {
            for (verb, handler_name) in found {
                self.route_calls.push(RouteCallRecord {
                    verb,
                    path: route_path.clone(),
                    handler_name,
                    line,
                });
            }
        }
    }

    fn inspect_match_expression(&self, node: Node<'_>, src: &[u8], scan: &mut BodyScan<'_>) {
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        let mut cursor = body.walk();
        for arm in body.children(&mut cursor) {
            if arm.kind() != "match_arm" {
                continue;
            }
            let pat_text = arm
                .child_by_field_name("pattern")
                .map_or("", |p| node_text(p, src));
            let head = pat_text.split(['(', '{']).next().unwrap_or(pat_text).trim();
            if let Some((prefix, _)) = head.rsplit_once("::") {
                let candidate = strip_raw_ident(prefix.rsplit("::").next().unwrap_or(prefix));
                if !candidate.is_empty() && candidate != "Self" {
                    scan.matched_enums.insert(candidate.to_owned());
                }
            }
        }
    }

    fn mark_state_field_types(&mut self) {
        for enum_name in &self.matched_enums {
            if let Some(record) = self.enums.get_mut(enum_name) {
                record.has_match_transitions = true;
            }
        }
        let enum_names: BTreeSet<String> = self.enums.keys().cloned().collect();
        for record in self.structs.values_mut() {
            for (f_name, f_type) in record.field_names.iter().zip(record.field_types.iter()) {
                if enum_names.iter().any(|en| contains_word(f_type, en)) {
                    record.state_fields.insert(f_name.clone());
                }
            }
        }
    }

    fn record_pyo3_export(
        &mut self,
        rust_symbol: String,
        python_name: String,
        line: u32,
        kind: &str,
    ) {
        let key = (python_name.clone(), rust_symbol.clone());
        if !self.seen_pyo3.insert(key) {
            return;
        }
        self.push_side_effect(
            SideEffectKind::NativeFfi,
            line,
            format!("#[{kind}] {rust_symbol}"),
        );
        self.push_hotspot(
            line,
            "ffi_boundary",
            format!(
                "PyO3 export '{python_name}' ({rust_symbol}) carries panic-across-FFI risk (Trap #15)"
            ),
        );
        self.pyo3_exports.push(RustPyO3Export {
            rust_symbol,
            python_name,
            file: self.rel_path.clone(),
            line,
            kind: kind.to_owned(),
        });
    }

    fn merge_body_findings(
        &mut self,
        env_reads: BTreeSet<String>,
        side_effects: Vec<SideEffectHint>,
        hotspots: Vec<Hotspot>,
    ) {
        self.env_reads.extend(env_reads);
        for fx in side_effects {
            self.push_side_effect(fx.kind, fx.line, fx.detail);
        }
        for hs in hotspots {
            self.push_hotspot(hs.line, &hs.category, hs.note);
        }
    }

    fn push_side_effect(&mut self, kind: SideEffectKind, line: u32, detail: String) {
        let exists = self
            .side_effects
            .iter()
            .any(|s| s.kind == kind && s.line == line && s.detail == detail);
        if !exists {
            self.side_effects.push(SideEffectHint {
                kind,
                file: self.rel_path.clone(),
                line,
                detail,
            });
        }
    }

    fn push_hotspot(&mut self, line: u32, category: &str, note: String) {
        let exists = self
            .hotspots
            .iter()
            .any(|h| h.line == line && h.category == category && h.note == note);
        if !exists {
            self.hotspots.push(Hotspot {
                file: self.rel_path.clone(),
                line,
                category: category.to_owned(),
                note,
            });
        }
    }

    fn into_analysis(mut self, parse_warning: Option<String>) -> FileAnalysis {
        let mut impls_by_type: BTreeMap<String, Vec<ImplRecord>> = BTreeMap::new();
        for imp in self.impls {
            impls_by_type
                .entry(imp.target_type.clone())
                .or_default()
                .push(imp);
        }

        let mut targets = Vec::new();
        let mut consumed_impls: BTreeSet<String> = BTreeSet::new();

        // 1. Emit enum state-machine targets.
        for (enum_name, enum_rec) in &self.enums {
            let mut methods = Vec::new();
            let mut has_http_impl = false;
            if let Some(imps) = impls_by_type.get(enum_name) {
                consumed_impls.insert(enum_name.clone());
                for imp in imps {
                    has_http_impl |= imp.is_http_trait;
                    methods.extend(imp.methods.iter().cloned());
                }
            }
            let has_http_action = has_http_impl || methods.iter().any(|m| m.is_http_route);
            let kind = if has_http_action {
                TargetKind::RustHttpService
            } else {
                TargetKind::RustStateMachine
            };
            let mut hints: BTreeSet<String> = enum_rec.variants.clone();
            if enum_rec.has_match_transitions && hints.is_empty() {
                hints.insert("match_transition".to_owned());
            }
            let target_id = format!("rs:{}::{enum_name}", self.rel_path);
            targets.push(build_target_entry(
                target_id,
                kind,
                &self.rel_path,
                Some(enum_name.clone()),
                enum_rec.has_doc,
                &methods,
                hints,
                &self.digest,
            ));
        }

        // 2. Emit struct targets when public, stateful, pyclass, or HTTP service.
        for (struct_name, struct_rec) in &self.structs {
            let Some(imps) = impls_by_type.get(struct_name) else {
                if struct_rec.is_pyclass || !struct_rec.state_fields.is_empty() {
                    let target_id = format!("rs:{}::{struct_name}", self.rel_path);
                    targets.push(build_target_entry(
                        target_id,
                        TargetKind::RustStateMachine,
                        &self.rel_path,
                        Some(struct_name.clone()),
                        struct_rec.has_doc,
                        &[],
                        struct_rec.state_fields.clone(),
                        &self.digest,
                    ));
                }
                continue;
            };
            consumed_impls.insert(struct_name.clone());

            let mut methods = Vec::new();
            let mut has_http_impl = false;
            let mut has_impl_doc = struct_rec.has_doc;
            for imp in imps {
                has_http_impl |= imp.is_http_trait;
                has_impl_doc |= imp.has_doc;
                methods.extend(imp.methods.iter().cloned());
            }
            let is_http = has_http_impl || methods.iter().any(|m| m.is_http_route);
            let should_emit = struct_rec.is_pub
                || !struct_rec.state_fields.is_empty()
                || struct_rec.is_pyclass
                || is_http;
            if !should_emit || (methods.is_empty() && !struct_rec.is_pyclass) {
                continue;
            }
            let kind = if is_http {
                TargetKind::RustHttpService
            } else {
                TargetKind::RustStateMachine
            };
            let target_id = format!("rs:{}::{struct_name}", self.rel_path);
            targets.push(build_target_entry(
                target_id,
                kind,
                &self.rel_path,
                Some(struct_name.clone()),
                has_impl_doc,
                &methods,
                struct_rec.state_fields.clone(),
                &self.digest,
            ));
        }

        // 3. Emit targets for impl blocks referencing types declared in other files.
        for (type_name, imps) in &impls_by_type {
            if consumed_impls.contains(type_name) {
                continue;
            }
            let mut methods = Vec::new();
            let mut has_http_impl = false;
            let mut has_doc = false;
            for imp in imps {
                has_http_impl |= imp.is_http_trait;
                has_doc |= imp.has_doc;
                methods.extend(imp.methods.iter().cloned());
            }
            let is_http = has_http_impl || methods.iter().any(|m| m.is_http_route);
            if !is_http && !methods.iter().any(|m| m.is_pub || m.is_py_export) {
                continue;
            }
            let kind = if is_http {
                TargetKind::RustHttpService
            } else {
                TargetKind::RustStateMachine
            };
            let target_id = format!("rs:{}::{type_name}", self.rel_path);
            targets.push(build_target_entry(
                target_id,
                kind,
                &self.rel_path,
                Some(type_name.clone()),
                has_doc,
                &methods,
                BTreeSet::new(),
                &self.digest,
            ));
        }

        // 4. Synthesize route-call actions from Axum `.route("/...", get(handler))` builders.
        let mut synthesized_routes: Vec<MethodRecord> = Vec::new();
        let mut routed_handler_names: BTreeSet<String> = BTreeSet::new();
        for route in &self.route_calls {
            let name = route
                .handler_name
                .clone()
                .unwrap_or_else(|| sanitize_route_name(&route.verb, &route.path));
            let entrypoint = format!("{} {}", route.verb, route.path);
            if let Some(existing) = route
                .handler_name
                .as_ref()
                .and_then(|h| self.free_fn_by_name.get(h))
            {
                routed_handler_names.insert(existing.action.name.clone());
                let mut cloned = existing.clone();
                cloned.is_http_route = true;
                cloned.action.entrypoint = entrypoint;
                synthesized_routes.push(cloned);
            } else {
                synthesized_routes.push(MethodRecord {
                    action: ExtractedAction {
                        name,
                        entrypoint,
                        params: Vec::new(),
                        has_docstring: false,
                        has_type_hints: true,
                        line: route.line,
                        literals: Vec::new(),
                    },
                    is_pub: true,
                    is_http_route: true,
                    is_py_export: false,
                    env_reads: BTreeSet::new(),
                    side_effects: Vec::new(),
                });
            }
        }

        let has_main = self.free_fns.iter().any(|f| f.action.name == "main");
        let bin_stem = binary_stem_for_path(&self.rel_path, has_main);
        let file_has_http = self.has_tonic_import
            || !synthesized_routes.is_empty()
            || self.free_fns.iter().any(|f| f.is_http_route);

        if let Some(stem) = bin_stem {
            let mut bin_methods: Vec<MethodRecord> = self
                .free_fns
                .iter()
                .filter(|f| {
                    (f.is_pub || f.is_http_route || f.is_py_export || f.action.name == "main")
                        && !routed_handler_names.contains(&f.action.name)
                })
                .cloned()
                .collect();
            bin_methods.extend(synthesized_routes);
            let kind = if file_has_http {
                TargetKind::RustHttpService
            } else {
                TargetKind::RustBinary
            };
            targets.push(build_target_entry(
                format!("rs:bin/{stem}"),
                kind,
                &self.rel_path,
                Some(stem),
                self.file_has_inner_doc,
                &bin_methods,
                BTreeSet::new(),
                &self.digest,
            ));
        } else {
            let mut module_methods: Vec<MethodRecord> = self
                .free_fns
                .iter()
                .filter(|f| {
                    (f.is_pub || f.is_http_route || f.is_py_export)
                        && !routed_handler_names.contains(&f.action.name)
                })
                .cloned()
                .collect();
            module_methods.extend(synthesized_routes);
            if !module_methods.is_empty() {
                let stem = file_stem_or_default(&self.rel_path, "module");
                let kind = if file_has_http {
                    TargetKind::RustHttpService
                } else {
                    TargetKind::RustStateMachine
                };
                targets.push(build_target_entry(
                    format!("rs:{}::{stem}", self.rel_path),
                    kind,
                    &self.rel_path,
                    Some(stem),
                    self.file_has_inner_doc,
                    &module_methods,
                    BTreeSet::new(),
                    &self.digest,
                ));
            }
        }

        targets.sort_by(|a, b| a.target_id.cmp(&b.target_id));
        self.side_effects.sort_by(|a, b| {
            a.line
                .cmp(&b.line)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.detail.cmp(&b.detail))
        });
        self.hotspots.sort_by(|a, b| {
            a.line
                .cmp(&b.line)
                .then_with(|| a.category.cmp(&b.category))
                .then_with(|| a.note.cmp(&b.note))
        });
        self.pyo3_exports.sort_by(|a, b| {
            a.python_name
                .cmp(&b.python_name)
                .then_with(|| a.rust_symbol.cmp(&b.rust_symbol))
                .then_with(|| a.line.cmp(&b.line))
        });

        FileAnalysis {
            rel_path: self.rel_path,
            language: "rust".to_owned(),
            blake3_digest: self.digest,
            targets,
            hotspots: self.hotspots,
            env_reads: self.env_reads.into_iter().collect(),
            side_effects: self.side_effects,
            rust_pyo3_exports: self.pyo3_exports,
            python_imports: Vec::new(),
            is_test_file: false,
            parse_warning,
            ..FileAnalysis::default()
        }
    }
}

struct BodyScan<'a> {
    env_reads: &'a mut BTreeSet<String>,
    side_effects: &'a mut Vec<SideEffectHint>,
    hotspots: &'a mut Vec<Hotspot>,
    literals: &'a mut BTreeSet<String>,
    matched_enums: &'a mut BTreeSet<String>,
}

#[allow(clippy::too_many_arguments)]
fn build_target_entry(
    target_id: String,
    kind: TargetKind,
    rel_path: &str,
    symbol: Option<String>,
    has_type_doc: bool,
    methods: &[MethodRecord],
    stateful_hints: BTreeSet<String>,
    digest: &str,
) -> TargetEntry {
    let mut actions = Vec::with_capacity(methods.len());
    let mut env_reads = BTreeSet::new();
    let mut literals = BTreeSet::new();
    let mut fx_keys = BTreeSet::new();
    let mut side_effects = Vec::new();
    let mut undoc_actions = 0usize;

    for method in methods {
        if !method.action.has_docstring {
            undoc_actions += 1;
        }
        actions.push(method.action.clone());
        env_reads.extend(method.env_reads.iter().cloned());
        literals.extend(method.action.literals.iter().cloned());
        for fx in &method.side_effects {
            let key = (fx.kind, fx.line, fx.detail.clone());
            if fx_keys.insert(key) {
                side_effects.push(fx.clone());
            }
        }
    }

    actions.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.entrypoint.cmp(&b.entrypoint))
    });
    actions.dedup_by(|a, b| a.name == b.name && a.entrypoint == b.entrypoint && a.line == b.line);

    let has_native_or_global = side_effects.iter().any(|s| {
        matches!(
            s.kind,
            SideEffectKind::NativeFfi | SideEffectKind::GlobalMutation
        )
    });
    let undocumented_score = compute_rust_undocumented_score(
        has_type_doc,
        undoc_actions,
        actions.len(),
        !env_reads.is_empty(),
        has_native_or_global,
    );

    TargetEntry {
        target_id,
        kind,
        language: "rust".to_owned(),
        file: rel_path.to_owned(),
        symbol,
        undocumented_score,
        actions,
        env_reads: env_reads.into_iter().collect(),
        side_effects,
        literals: literals.into_iter().take(MAX_LITERALS_PER_TARGET).collect(),
        stateful_hints: stateful_hints.into_iter().collect(),
        blake3_digest: digest.to_owned(),
    }
}

fn compute_rust_undocumented_score(
    has_type_doc: bool,
    undoc_actions: usize,
    total_actions: usize,
    has_env_reads: bool,
    has_native_or_global: bool,
) -> u8 {
    // Rust is statically typed, so base risk starts at 20 instead of untyped Python levels.
    let mut score: u32 = 20;
    if !has_type_doc {
        score += 25;
    }
    if total_actions == 0 && !has_type_doc {
        score += 25;
    } else if total_actions > 0 {
        score += ((undoc_actions as u32) * 35) / (total_actions as u32);
    }
    if has_env_reads {
        score += 10;
    }
    if has_native_or_global {
        score += 10;
    }
    score.min(100) as u8
}

fn is_rust_test_path(norm_path: &str) -> bool {
    norm_path == "tests.rs"
        || norm_path.starts_with("tests/")
        || norm_path.contains("/tests/")
        || norm_path.ends_with("_test.rs")
}

fn binary_stem_for_path(norm_path: &str, has_main: bool) -> Option<String> {
    if norm_path == "src/main.rs" {
        return Some("main".to_owned());
    }
    if let Some(prefix) = norm_path.strip_suffix("/src/main.rs") {
        let stem = prefix.rsplit('/').next().unwrap_or("main");
        return Some(if stem.is_empty() {
            "main".to_owned()
        } else {
            stem.to_owned()
        });
    }
    let bin_tail = norm_path
        .strip_prefix("src/bin/")
        .or_else(|| norm_path.split_once("/src/bin/").map(|(_, rest)| rest));
    if let Some(tail) = bin_tail {
        if let Some(dir) = tail.strip_suffix("/main.rs") {
            let stem = dir.rsplit('/').next().unwrap_or("bin");
            return Some(stem.to_owned());
        }
        if let Some(stem) = tail.strip_suffix(".rs") {
            return Some(stem.to_owned());
        }
    }
    if has_main {
        return Some(file_stem_or_default(norm_path, "main"));
    }
    None
}

fn file_stem_or_default(norm_path: &str, default: &str) -> String {
    let file_name = norm_path.rsplit('/').next().unwrap_or(norm_path);
    let stem = file_name.strip_suffix(".rs").unwrap_or(file_name);
    if stem.is_empty() {
        default.to_owned()
    } else {
        stem.to_owned()
    }
}

fn node_text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn node_line(node: Node<'_>) -> u32 {
    u32::try_from(node.start_position().row.saturating_add(1)).unwrap_or(u32::MAX)
}

fn strip_raw_ident(ident: &str) -> &str {
    let trimmed = ident.trim();
    trimmed.strip_prefix("r#").unwrap_or(trimmed)
}

fn is_outer_doc_comment(trimmed: &str) -> bool {
    (trimmed.starts_with("///") && !trimmed.starts_with("////"))
        || (trimmed.starts_with("/**") && !trimmed.starts_with("/***"))
}

fn is_inner_doc_comment(trimmed: &str) -> bool {
    trimmed.starts_with("//!") || trimmed.starts_with("/*!")
}

fn is_pub_item(node: Node<'_>, src: &[u8]) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|c| c.kind() == "visibility_modifier" && node_text(c, src).trim().starts_with("pub"))
}

fn has_unsafe_modifier(node: Node<'_>, src: &[u8]) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "function_modifiers" && node_text(child, src).contains("unsafe") {
            return true;
        }
        if child.kind() == "unsafe" {
            return true;
        }
    }
    false
}

fn is_stateful_field(name: &str, field_type: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if STATE_FIELD_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
        return true;
    }
    let ty = field_type.replace(' ', "");
    ty == "bool"
        || ty.contains("Atomic")
        || ty.contains("Mutex<")
        || ty.contains("RwLock<")
        || ty.contains("HashMap<")
        || ty.contains("BTreeMap<")
        || ty.contains("Vec<")
        || ty.contains("VecDeque<")
}

fn extract_base_type_name(node: Node<'_>, src: &[u8]) -> Option<String> {
    match node.kind() {
        "type_identifier" | "identifier" => {
            let cleaned = strip_raw_ident(node_text(node, src));
            if cleaned.is_empty() {
                None
            } else {
                Some(cleaned.to_owned())
            }
        }
        "generic_type" | "reference_type" => node
            .child_by_field_name("type")
            .and_then(|inner| extract_base_type_name(inner, src)),
        "scoped_type_identifier" => node
            .child_by_field_name("name")
            .and_then(|inner| extract_base_type_name(inner, src)),
        _ => None,
    }
}

fn extract_parameters(fn_node: Node<'_>, src: &[u8]) -> Vec<ExtractedParam> {
    let Some(params_node) = fn_node.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = params_node.walk();
    for child in params_node.children(&mut cursor) {
        if child.kind() != "parameter" {
            continue;
        }
        let raw_pat = child
            .child_by_field_name("pattern")
            .map_or("arg", |p| node_text(p, src).trim());
        let cleaned_pat = raw_pat.strip_prefix("mut ").unwrap_or(raw_pat).trim();
        let name = strip_raw_ident(cleaned_pat).to_owned();
        let type_hint = child
            .child_by_field_name("type")
            .map(|t| node_text(t, src).trim().to_owned())
            .filter(|t| !t.is_empty());
        out.push(ExtractedParam {
            name,
            type_hint,
            default_value: None,
        });
    }
    out
}

fn split_attr_path_and_args(raw_attr: &str) -> Option<(&str, Option<&str>)> {
    let trimmed = raw_attr.trim();
    let inner = trimmed
        .strip_prefix("#[")
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)?;
    if let Some(open_idx) = inner.find('(')
        && let Some(close_idx) = inner.rfind(')')
        && close_idx > open_idx
    {
        let path = inner[..open_idx].trim();
        let args = inner[open_idx + 1..close_idx].trim();
        Some((path, Some(args)))
    } else {
        Some((inner, None))
    }
}

fn is_cfg_test(attrs: &[String]) -> bool {
    attrs.iter().any(|raw| {
        let Some((path, Some(args))) = split_attr_path_and_args(raw) else {
            return false;
        };
        if path != "cfg" && !path.ends_with("::cfg") {
            return false;
        }
        let compact: String = args.chars().filter(|c| !c.is_whitespace()).collect();
        compact == "test"
            || compact.starts_with("all(test,")
            || compact.contains(",test)")
            || compact.contains(",test,")
            || compact.starts_with("any(test,")
    })
}

fn is_test_fn(attrs: &[String]) -> bool {
    attrs.iter().any(|raw| {
        let Some((path, _)) = split_attr_path_and_args(raw) else {
            return false;
        };
        path == "test" || path.ends_with("::test")
    })
}

fn has_attr_name(attrs: &[String], target: &str) -> bool {
    let suffix = format!("::{target}");
    attrs.iter().any(|raw| {
        split_attr_path_and_args(raw)
            .is_some_and(|(path, _)| path == target || path.ends_with(&suffix))
    })
}

fn extract_pyo3_name(attrs: &[String]) -> Option<String> {
    for raw in attrs {
        let Some((path, Some(args))) = split_attr_path_and_args(raw) else {
            continue;
        };
        let is_pyo3_carrier = matches!(
            path,
            "pyo3" | "pyfunction" | "pyclass" | "pymodule" | "classmethod" | "staticmethod"
        ) || path.ends_with("::pyo3")
            || path.ends_with("::pyfunction")
            || path.ends_with("::pyclass")
            || path.ends_with("::pymodule");
        if is_pyo3_carrier && let Some(val) = extract_named_string_arg(args, "name") {
            return Some(val);
        }
    }
    None
}

fn extract_named_string_arg(args: &str, key: &str) -> Option<String> {
    let bytes = args.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut paren_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_str = true;
                i += 1;
            }
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            _ if paren_depth == 0 && (b.is_ascii_alphabetic() || b == b'_') => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &args[start..i];
                if ident == key {
                    let mut j = i;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'=' {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if let Some(val) = parse_leading_rust_string(&args[j..]) {
                            return Some(val);
                        }
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn extract_http_route_attr(attrs: &[String]) -> Option<(String, String)> {
    for raw in attrs {
        let Some((path, Some(args))) = split_attr_path_and_args(raw) else {
            continue;
        };
        let last_seg = path.rsplit("::").next().unwrap_or(path);
        if HTTP_ROUTE_ATTRS.contains(&last_seg)
            && let Some(route_path) = parse_leading_rust_string(args)
            && route_path.starts_with('/')
        {
            return Some((last_seg.to_ascii_uppercase(), route_path));
        }
        if last_seg == "route"
            && let Some(route_path) = parse_leading_rust_string(args)
            && route_path.starts_with('/')
        {
            let verb = extract_named_string_arg(args, "method")
                .map_or_else(|| "ANY".to_owned(), |v| v.to_ascii_uppercase());
            return Some((verb, route_path));
        }
    }
    None
}

fn collect_route_handlers(node: Node<'_>, src: &[u8], out: &mut Vec<(String, Option<String>)>) {
    if node.kind() == "call_expression"
        && let Some(func) = node.child_by_field_name("function")
    {
        let raw_callee = match func.kind() {
            "field_expression" => func
                .child_by_field_name("field")
                .map_or("", |f| strip_raw_ident(node_text(f, src))),
            "scoped_identifier" => func
                .child_by_field_name("name")
                .map_or("", |n| strip_raw_ident(node_text(n, src))),
            _ => strip_raw_ident(node_text(func, src)),
        };
        let lower = raw_callee.to_ascii_lowercase();
        if HTTP_ROUTE_ATTRS.contains(&lower.as_str()) || lower == "any" {
            let handler = node.child_by_field_name("arguments").and_then(|args| {
                let mut c = args.walk();
                let first = args.named_children(&mut c).next()?;
                match first.kind() {
                    "identifier" => Some(strip_raw_ident(node_text(first, src)).to_owned()),
                    "scoped_identifier" => first
                        .child_by_field_name("name")
                        .map(|n| strip_raw_ident(node_text(n, src)).to_owned()),
                    _ => None,
                }
            });
            out.push((lower.to_ascii_uppercase(), handler));
        }
        // Recurse into receiver expression for chained `.get(a).post(b)`.
        if func.kind() == "field_expression"
            && let Some(recv) = func.child_by_field_name("value")
        {
            collect_route_handlers(recv, src, out);
        }
    }
}

fn sanitize_route_name(verb: &str, path: &str) -> String {
    let mut out = verb.to_ascii_lowercase();
    for ch in path.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "route_handler".to_owned()
    } else {
        out
    }
}

fn find_child_by_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|c| c.kind() == kind)
}

fn find_first_string_literal(node: Node<'_>, src: &[u8]) -> Option<String> {
    if matches!(node.kind(), "string_literal" | "raw_string_literal") {
        return unquote_rust_string(node_text(node, src).trim());
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(found) = find_first_string_literal(child, src) {
            return Some(found);
        }
    }
    None
}

fn parse_leading_rust_string(input: &str) -> Option<String> {
    let trimmed = input.trim_start();
    if let Some(rest) = trimmed
        .strip_prefix("br")
        .or_else(|| trimmed.strip_prefix('r'))
    {
        let hash_count = rest.bytes().take_while(|b| *b == b'#').count();
        let after_hashes = &rest[hash_count..];
        let body = after_hashes.strip_prefix('"')?;
        let closing = format!("\"{}", "#".repeat(hash_count));
        let end = body.find(&closing)?;
        return Some(body[..end].to_owned());
    }
    let body = trimmed
        .strip_prefix("b\"")
        .or_else(|| trimmed.strip_prefix('"'))?;
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => out.push(other),
                None => return None,
            },
            other => out.push(other),
        }
    }
    None
}

fn unquote_rust_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("br")
        .or_else(|| trimmed.strip_prefix('r'))
    {
        let hash_count = rest.bytes().take_while(|b| *b == b'#').count();
        let after_open = rest[hash_count..].strip_prefix('"')?;
        let closing = format!("\"{}", "#".repeat(hash_count));
        let inner = after_open.strip_suffix(&closing)?;
        return Some(inner.to_owned());
    }
    let inner = trimmed
        .strip_prefix("b\"")
        .or_else(|| trimmed.strip_prefix('"'))?
        .strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => out.push(other),
                None => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn normalize_int_literal(raw: &str) -> Option<String> {
    const SUFFIXES: &[&str] = &[
        "usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
    ];
    let mut s = raw.trim();
    for suffix in SUFFIXES {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped;
            break;
        }
    }
    let cleaned: String = s.chars().filter(|c| *c != '_').collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn ends_with_any(haystack: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| {
        haystack == *suffix
            || haystack
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with("::") || prefix.ends_with('.'))
    })
}

fn collect_ident_segments(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn contains_word(haystack: &str, word: &str) -> bool {
    collect_ident_segments(haystack)
        .iter()
        .any(|seg| seg == word)
}

fn compact_detail(text: &str, max_len: usize) -> String {
    let single_line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.chars().count() <= max_len {
        single_line
    } else {
        single_line.chars().take(max_len).collect()
    }
}

const RS_MIN_DUPLICATE_TOKENS: usize = 24;

/// Populate wiring, exports, call sites, contracts, quality metrics, smells, unused imports,
/// and normalized AST fingerprints on a parsed Rust [`FileAnalysis`].
fn enrich_rust_analysis(
    root: Node<'_>,
    src: &[u8],
    rel_path: &str,
    is_test_file: bool,
    analysis: &mut FileAnalysis,
) {
    let src_str = std::str::from_utf8(src).unwrap_or("");
    analysis.loc = src_str.lines().count();

    let mut uses = BTreeSet::new();
    let mut mod_decls = BTreeSet::new();
    let mut exports = Vec::new();
    let mut call_sites = Vec::new();
    let mut entities = Vec::new();
    let mut dynamic_hints = BTreeSet::new();
    let mut http_targets = BTreeSet::new();
    let mut functions = Vec::new();
    let mut smells = Vec::new();
    let mut dup_fps = Vec::new();
    let mut use_bindings: Vec<(String, u32)> = Vec::new();
    let mut use_node_ids = BTreeSet::new();
    let mut unsafe_count = 0_usize;
    let mut unwrap_count = 0_usize;

    let mut is_entrypoint = rel_path.ends_with("src/main.rs")
        || rel_path.ends_with("src/lib.rs")
        || (rel_path.contains("/bin/") && rel_path.ends_with(".rs"))
        || rel_path.starts_with("bin/");

    rs_walk_items(
        root,
        src,
        rel_path,
        is_test_file,
        false,
        0,
        "",
        &mut uses,
        &mut mod_decls,
        &mut exports,
        &mut call_sites,
        &mut entities,
        &mut dynamic_hints,
        &mut http_targets,
        &mut functions,
        &mut smells,
        &mut dup_fps,
        &mut use_bindings,
        &mut use_node_ids,
        &mut unsafe_count,
        &mut unwrap_count,
        &mut is_entrypoint,
    );

    // Unused `use` check (single-file identifier scan, skipping prelude/test files/re-exports).
    let mut used_idents = BTreeSet::new();
    rs_collect_non_use_idents(root, src, &use_node_ids, 0, &mut used_idents);
    let mut unused_imports = Vec::new();
    if !is_test_file {
        for (name, line) in use_bindings {
            if !name.starts_with('_')
                && name != "*"
                && name != "self"
                && !used_idents.contains(&name)
            {
                unused_imports.push(UnusedImport {
                    name,
                    file: rel_path.to_owned(),
                    line,
                });
            }
        }
    }

    let pub_fns: Vec<&FunctionMetrics> = functions.iter().collect();
    analysis.doc_coverage_ratio = if pub_fns.is_empty() {
        1.0
    } else {
        pub_fns.iter().filter(|f| f.has_docs).count() as f64 / pub_fns.len() as f64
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

    analysis.rust_uses = uses.into_iter().collect();
    analysis.rust_mod_decls = mod_decls.into_iter().collect();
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
    analysis.unsafe_count = unsafe_count;
    analysis.unwrap_count = unwrap_count;
}

fn rs_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn rs_line(node: Node<'_>) -> u32 {
    u32::try_from(node.start_position().row)
        .unwrap_or(0)
        .saturating_add(1)
}

fn rs_is_pub(node: Node<'_>, src: &[u8]) -> bool {
    let mut c = node.walk();
    node.children(&mut c)
        .any(|ch| ch.kind() == "visibility_modifier" && rs_text(ch, src).starts_with("pub"))
}

fn rs_has_doc_comment(node: Node<'_>, src: &[u8]) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        match sib.kind() {
            "line_comment" => {
                let txt = rs_text(sib, src).trim_start();
                if txt.starts_with("///") || txt.starts_with("//!") {
                    return true;
                }
            }
            "attribute_item" => {}
            _ => break,
        }
        prev = sib.prev_sibling();
    }
    false
}

fn rs_node_has_cfg_test(node: Node<'_>, src: &[u8]) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let txt = rs_text(sib, src);
            if txt.contains("cfg(test)") {
                return true;
            }
            prev = sib.prev_sibling();
        } else if matches!(sib.kind(), "line_comment" | "block_comment") {
            prev = sib.prev_sibling();
        } else {
            break;
        }
    }
    false
}

fn rs_expand_use_tree(
    prefix: &str,
    node: Node<'_>,
    src: &[u8],
    out: &mut BTreeSet<String>,
    bindings: &mut Vec<(String, u32)>,
    line: u32,
) {
    match node.kind() {
        "scoped_identifier" | "identifier" => {
            let full = if prefix.is_empty() {
                rs_text(node, src).trim().to_owned()
            } else {
                format!("{prefix}::{}", rs_text(node, src).trim())
            };
            if let Some(last) = full.rsplit("::").next() {
                bindings.push((last.trim_start_matches("r#").to_owned(), line));
            }
            out.insert(full);
        }
        "use_as_clause" => {
            if let Some(path) = node.child_by_field_name("path") {
                let full = if prefix.is_empty() {
                    rs_text(path, src).trim().to_owned()
                } else {
                    format!("{prefix}::{}", rs_text(path, src).trim())
                };
                out.insert(full);
            }
            if let Some(alias) = node.child_by_field_name("alias") {
                bindings.push((
                    rs_text(alias, src).trim_start_matches("r#").to_owned(),
                    line,
                ));
            }
        }
        "scoped_use_list" => {
            let next_prefix = match node.child_by_field_name("path") {
                Some(p) if prefix.is_empty() => rs_text(p, src).trim().to_owned(),
                Some(p) => format!("{prefix}::{}", rs_text(p, src).trim()),
                None => prefix.to_owned(),
            };
            if let Some(list) = node.child_by_field_name("list") {
                let mut c = list.walk();
                for item in list.named_children(&mut c) {
                    rs_expand_use_tree(&next_prefix, item, src, out, bindings, line);
                }
            }
        }
        "use_wildcard" => {
            let full = if prefix.is_empty() {
                rs_text(node, src).trim().to_owned()
            } else {
                format!("{prefix}::*")
            };
            out.insert(full);
        }
        "use_list" => {
            let mut c = node.walk();
            for item in node.named_children(&mut c) {
                rs_expand_use_tree(prefix, item, src, out, bindings, line);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn rs_walk_items(
    node: Node<'_>,
    src: &[u8],
    rel_path: &str,
    is_test_file: bool,
    in_cfg_test: bool,
    depth: usize,
    impl_type: &str,
    uses: &mut BTreeSet<String>,
    mod_decls: &mut BTreeSet<String>,
    exports: &mut Vec<ExportSymbol>,
    call_sites: &mut Vec<CallSite>,
    entities: &mut Vec<ContractEntity>,
    dynamic_hints: &mut BTreeSet<String>,
    http_targets: &mut BTreeSet<String>,
    functions: &mut Vec<FunctionMetrics>,
    smells: &mut Vec<CodeSmell>,
    dup_fps: &mut Vec<DuplicateFingerprint>,
    use_bindings: &mut Vec<(String, u32)>,
    use_node_ids: &mut BTreeSet<usize>,
    unsafe_count: &mut usize,
    unwrap_count: &mut usize,
    is_entrypoint: &mut bool,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        let local_test = in_cfg_test || is_test_file || rs_node_has_cfg_test(child, src);
        match child.kind() {
            "use_declaration" => {
                let is_pub_use = rs_is_pub(child, src);
                if !is_pub_use {
                    use_node_ids.insert(child.id());
                }
                if let Some(arg) = child.child_by_field_name("argument") {
                    let mut tmp_bindings = Vec::new();
                    rs_expand_use_tree("", arg, src, uses, &mut tmp_bindings, rs_line(child));
                    if !is_pub_use && !local_test {
                        use_bindings.extend(tmp_bindings);
                    }
                }
            }
            "mod_item" => {
                let name = child
                    .child_by_field_name("name")
                    .map_or("", |n| rs_text(n, src));
                if let Some(body) = child.child_by_field_name("body") {
                    rs_walk_items(
                        body,
                        src,
                        rel_path,
                        is_test_file,
                        local_test,
                        depth + 1,
                        "",
                        uses,
                        mod_decls,
                        exports,
                        call_sites,
                        entities,
                        dynamic_hints,
                        http_targets,
                        functions,
                        smells,
                        dup_fps,
                        use_bindings,
                        use_node_ids,
                        unsafe_count,
                        unwrap_count,
                        is_entrypoint,
                    );
                } else if !name.is_empty() && !local_test {
                    mod_decls.insert(name.to_owned());
                }
            }
            "struct_item" | "enum_item" | "trait_item" => {
                let name = child
                    .child_by_field_name("name")
                    .map_or("", |n| rs_text(n, src).trim_start_matches("r#"));
                let is_pub = rs_is_pub(child, src);
                let has_docs = rs_has_doc_comment(child, src);
                if !local_test && is_pub && !name.is_empty() {
                    let kind = match child.kind() {
                        "struct_item" => "struct",
                        "enum_item" => "enum",
                        _ => "trait",
                    };
                    exports.push(ExportSymbol {
                        name: name.to_owned(),
                        kind: kind.to_owned(),
                        line: rs_line(child),
                        has_docs,
                    });
                }
                if !local_test
                    && matches!(child.kind(), "struct_item" | "enum_item")
                    && !name.is_empty()
                {
                    let fields = rs_extract_contract_fields(child, src);
                    entities.push(ContractEntity {
                        id: format!("{rel_path}::{name}"),
                        name: name.to_owned(),
                        kind: if child.kind() == "struct_item" {
                            "struct".to_owned()
                        } else {
                            "enum".to_owned()
                        },
                        language: "rust".to_owned(),
                        file: rel_path.to_owned(),
                        line: rs_line(child),
                        fields,
                        related_entities: Vec::new(),
                    });
                }
            }
            "impl_item" => {
                let ty = child.child_by_field_name("type").map_or("", |n| {
                    rs_text(n, src).split('<').next().unwrap_or("").trim()
                });
                if let Some(body) = child.child_by_field_name("body") {
                    rs_walk_items(
                        body,
                        src,
                        rel_path,
                        is_test_file,
                        local_test,
                        depth + 1,
                        ty,
                        uses,
                        mod_decls,
                        exports,
                        call_sites,
                        entities,
                        dynamic_hints,
                        http_targets,
                        functions,
                        smells,
                        dup_fps,
                        use_bindings,
                        use_node_ids,
                        unsafe_count,
                        unwrap_count,
                        is_entrypoint,
                    );
                }
            }
            "function_item" => {
                let name = child
                    .child_by_field_name("name")
                    .map_or("", |n| rs_text(n, src).trim_start_matches("r#"));
                if name == "main" && !local_test {
                    *is_entrypoint = true;
                }
                let is_pub = rs_is_pub(child, src);
                let has_docs = rs_has_doc_comment(child, src);
                let full_name = if impl_type.is_empty() {
                    name.to_owned()
                } else {
                    format!("{impl_type}.{name}")
                };
                if !local_test
                    && (is_pub || rs_attr_contains(child, src, "pyfunction"))
                    && !name.is_empty()
                {
                    let kind = if rs_attr_contains(child, src, "pyfunction") {
                        dynamic_hints.insert("#[pyfunction]".to_owned());
                        "pyfunction"
                    } else {
                        "fn"
                    };
                    exports.push(ExportSymbol {
                        name: name.to_owned(),
                        kind: kind.to_owned(),
                        line: rs_line(child),
                        has_docs,
                    });
                }
                if rs_attr_contains(child, src, "pymodule")
                    || rs_attr_contains(child, src, "tokio::main")
                    || rs_attr_contains(child, src, "get(")
                    || rs_attr_contains(child, src, "post(")
                {
                    dynamic_hints.insert(full_name.clone());
                }
                if rs_text(child, src).contains("dyn ") {
                    dynamic_hints.insert("dyn_trait".to_owned());
                }
                if !local_test {
                    rs_analyze_fn_body(
                        child,
                        &full_name,
                        src,
                        rel_path,
                        has_docs,
                        call_sites,
                        http_targets,
                        functions,
                        smells,
                        dup_fps,
                        unsafe_count,
                        unwrap_count,
                    );
                }
            }
            _ => {}
        }
    }
}

fn rs_attr_contains(node: Node<'_>, src: &[u8], needle: &str) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            if rs_text(sib, src).contains(needle) {
                return true;
            }
            prev = sib.prev_sibling();
        } else if matches!(sib.kind(), "line_comment" | "block_comment") {
            prev = sib.prev_sibling();
        } else {
            break;
        }
    }
    false
}

fn rs_extract_contract_fields(item: Node<'_>, src: &[u8]) -> Vec<ContractField> {
    let mut fields = Vec::new();
    let Some(body) = item.child_by_field_name("body") else {
        return fields;
    };
    let mut c = body.walk();
    for member in body.named_children(&mut c) {
        if member.kind() == "field_declaration" {
            let fname = member
                .child_by_field_name("name")
                .map_or("", |n| rs_text(n, src).trim_start_matches("r#"));
            let fty = member
                .child_by_field_name("type")
                .map_or("", |n| rs_text(n, src).trim());
            if !fname.is_empty() {
                fields.push(ContractField {
                    name: fname.to_owned(),
                    type_expr: fty.to_owned(),
                    optional: fty.starts_with("Option<"),
                });
            }
        } else if member.kind() == "enum_variant" {
            let vname = member
                .child_by_field_name("name")
                .map_or("", |n| rs_text(n, src).trim_start_matches("r#"));
            if !vname.is_empty() {
                fields.push(ContractField {
                    name: vname.to_owned(),
                    type_expr: "variant".to_owned(),
                    optional: false,
                });
            }
        }
    }
    fields
}

#[allow(clippy::too_many_arguments)]
fn rs_analyze_fn_body(
    fn_node: Node<'_>,
    caller: &str,
    src: &[u8],
    rel_path: &str,
    has_docs: bool,
    call_sites: &mut Vec<CallSite>,
    http_targets: &mut BTreeSet<String>,
    functions: &mut Vec<FunctionMetrics>,
    smells: &mut Vec<CodeSmell>,
    dup_fps: &mut Vec<DuplicateFingerprint>,
    unsafe_count: &mut usize,
    unwrap_count: &mut usize,
) {
    let line = rs_line(fn_node);
    let end_line = fn_node.end_position().row + 1;
    let loc = end_line.saturating_sub(fn_node.start_position().row);
    let mut cyclomatic = 1_u32;
    let mut max_nesting = 0_u32;
    let mut ast_tokens = Vec::new();

    if let Some(body) = fn_node.child_by_field_name("body") {
        rs_measure_complexity(body, 0, &mut cyclomatic, &mut max_nesting);
        rs_collect_ast_tokens(body, 0, &mut ast_tokens);
        rs_scan_exprs(
            body,
            caller,
            src,
            rel_path,
            0,
            call_sites,
            http_targets,
            smells,
            unsafe_count,
            unwrap_count,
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

    if ast_tokens.len() >= RS_MIN_DUPLICATE_TOKENS {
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

fn rs_measure_complexity(
    node: Node<'_>,
    depth: usize,
    cyclomatic: &mut u32,
    max_nesting: &mut u32,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let nest_inc = u32::from(matches!(
        node.kind(),
        "if_expression"
            | "for_expression"
            | "while_expression"
            | "loop_expression"
            | "match_expression"
    ));
    let next_depth = depth as u32 + nest_inc;
    if next_depth > *max_nesting {
        *max_nesting = next_depth;
    }
    if matches!(
        node.kind(),
        "if_expression"
            | "for_expression"
            | "while_expression"
            | "loop_expression"
            | "match_arm"
            | "binary_expression"
    ) {
        if node.kind() != "binary_expression" {
            *cyclomatic = cyclomatic.saturating_add(1);
        } else if let Some(op) = node.child_by_field_name("operator")
            && matches!(op.kind(), "&&" | "||")
        {
            *cyclomatic = cyclomatic.saturating_add(1);
        }
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        rs_measure_complexity(ch, next_depth as usize, cyclomatic, max_nesting);
    }
}

fn rs_collect_ast_tokens(node: Node<'_>, depth: usize, out: &mut Vec<&'static str>) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let kind = node.kind();
    if matches!(
        kind,
        "line_comment"
            | "block_comment"
            | "identifier"
            | "string_literal"
            | "integer_literal"
            | "float_literal"
    ) {
        return;
    }
    out.push(kind);
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        rs_collect_ast_tokens(ch, depth + 1, out);
    }
}

#[allow(clippy::too_many_arguments)]
fn rs_scan_exprs(
    node: Node<'_>,
    caller: &str,
    src: &[u8],
    rel_path: &str,
    depth: usize,
    call_sites: &mut Vec<CallSite>,
    http_targets: &mut BTreeSet<String>,
    smells: &mut Vec<CodeSmell>,
    unsafe_count: &mut usize,
    unwrap_count: &mut usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "unsafe_block" => {
            *unsafe_count = unsafe_count.saturating_add(1);
            smells.push(CodeSmell {
                rule_id: "rs_unsafe_block".to_owned(),
                severity: "medium".to_owned(),
                file: rel_path.to_owned(),
                line: rs_line(node),
                message: "unsafe block requires invariant audit".to_owned(),
            });
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let callee = rs_text(func, src).trim().to_owned();
                if !callee.is_empty() {
                    call_sites.push(CallSite {
                        caller: caller.to_owned(),
                        callee: callee.clone(),
                        line: rs_line(node),
                    });
                    if callee.ends_with(".unwrap") || callee.ends_with(".expect") {
                        *unwrap_count = unwrap_count.saturating_add(1);
                        smells.push(CodeSmell {
                            rule_id: "rs_unwrap_or_expect".to_owned(),
                            severity: "low".to_owned(),
                            file: rel_path.to_owned(),
                            line: rs_line(node),
                            message: format!("non-test '{callee}()' may panic"),
                        });
                    }
                    if (callee.ends_with(".get")
                        || callee.ends_with(".post")
                        || callee.ends_with(".put")
                        || callee.contains("reqwest"))
                        && let Some(args) = node.child_by_field_name("arguments")
                        && let Some(first) = args.named_child(0)
                        && first.kind() == "string_literal"
                    {
                        let url = rs_text(first, src).trim_matches('"').to_owned();
                        if url.starts_with("http://") || url.starts_with("https://") {
                            http_targets.insert(url);
                        }
                    }
                }
            }
        }
        "macro_invocation" => {
            if let Some(mac) = node.child_by_field_name("macro") {
                let m = rs_text(mac, src);
                if m == "panic" {
                    smells.push(CodeSmell {
                        rule_id: "rs_panic_macro".to_owned(),
                        severity: "low".to_owned(),
                        file: rel_path.to_owned(),
                        line: rs_line(node),
                        message: "explicit panic! in production code".to_owned(),
                    });
                }
            }
        }
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        rs_scan_exprs(
            ch,
            caller,
            src,
            rel_path,
            depth + 1,
            call_sites,
            http_targets,
            smells,
            unsafe_count,
            unwrap_count,
        );
    }
}

fn rs_collect_non_use_idents(
    node: Node<'_>,
    src: &[u8],
    use_ids: &BTreeSet<usize>,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_AST_DEPTH || use_ids.contains(&node.id()) {
        return;
    }
    if matches!(
        node.kind(),
        "identifier" | "type_identifier" | "field_identifier"
    ) {
        let name = rs_text(node, src).trim_start_matches("r#");
        if !name.is_empty() {
            out.insert(name.to_owned());
        }
        return;
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        rs_collect_non_use_idents(ch, src, use_ids, depth + 1, out);
    }
}

#[cfg(test)]
mod enrichment_tests {
    use super::*;

    #[test]
    fn enrichment_extracts_nested_uses_contracts_smells_and_duplicates() {
        let src = r#"
mod auth;
use crate::core::{alpha, beta};
use std::collections::HashMap;

/// Order contract entity.
pub struct Order {
    pub id: u64,
    pub note: Option<String>,
}

pub fn handle_a(items: &[i32]) -> i32 {
    let mut sum = 0;
    for x in items {
        if *x > 0 {
            sum += *x;
        } else {
            sum -= *x;
        }
    }
    let _v = alpha(sum).unwrap();
    unsafe { sum }
}

pub fn handle_b(vals: &[i32]) -> i32 {
    let mut acc = 0;
    for y in vals {
        if *y > 0 {
            acc += *y;
        } else {
            acc -= *y;
        }
    }
    let _v = alpha(acc).unwrap();
    unsafe { acc }
}
"#;
        let mut analyzer = RustAnalyzer::new().expect("rust grammar init");
        let a = analyzer
            .analyze_source("src/orders.rs", src.as_bytes())
            .expect("analyze rust");
        assert!(a.rust_mod_decls.contains(&"auth".to_owned()));
        assert!(a.rust_uses.contains(&"crate::core::alpha".to_owned()));
        assert!(a.rust_uses.contains(&"crate::core::beta".to_owned()));
        assert!(a.defined_exports.iter().any(|e| e.name == "Order"));
        assert!(a.contract_entities.iter().any(|c| c.name == "Order"));
        assert!(a.unused_imports.iter().any(|u| u.name == "HashMap"));
        assert!(!a.unused_imports.iter().any(|u| u.name == "alpha"));
        assert_eq!(a.unsafe_count, 2);
        assert_eq!(a.unwrap_count, 2);
        assert_eq!(a.duplicate_fingerprints.len(), 2);
        assert_eq!(
            a.duplicate_fingerprints[0].hash,
            a.duplicate_fingerprints[1].hash
        );
    }
}
