//! Canonical data contracts for Turn-0 workspace discovery manifests and static facts.

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use undocy_automata::{ActionSpec, ParamClass};

use crate::graph_ir::{
    CallSite, CodeSmell, ContractEntity, DuplicateFingerprint, ExportSymbol, FunctionMetrics,
    JsImport, UnusedImport,
};

/// Errors produced by static workspace discovery, parsing, or watching.
#[derive(Debug, Error)]
pub enum DiscoverError {
    /// Provided workspace root does not exist or is not a directory.
    #[error("invalid workspace root '{path}': {reason}")]
    InvalidRoot {
        /// Normalized root string.
        path: String,
        /// Concrete failure description.
        reason: String,
    },

    /// Filesystem I/O failure while reading workspace files.
    #[error("io error reading '{path}': {source}")]
    Io {
        /// File or directory path.
        path: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Tree-sitter language initialization failed.
    #[error("failed to initialize tree-sitter grammar for {language}: {reason}")]
    GrammarInit {
        /// Language label (`python` or `rust`).
        language: &'static str,
        /// Error detail.
        reason: String,
    },

    /// Requested `target_id` was not found in the manifest.
    #[error("unknown target_id: '{target_id}'")]
    UnknownTarget {
        /// Missing identifier.
        target_id: String,
    },

    /// Watcher subsystem failed to start.
    #[error("workspace watcher error: {reason}")]
    Watcher {
        /// Failure detail.
        reason: String,
    },
}

/// Source used to determine the active workspace root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootSource {
    /// Bound automatically via MCP `roots/list`.
    RootsList,
    /// Fallback to the MCP server process `current_dir()` when client omitted roots.
    CwdFallback,
    /// Explicit root passed directly to [`crate::WorkspaceScanner`].
    Explicit,
}

/// Language / target surface kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// Python stateful class or module.
    PythonClass,
    /// Python module-level callable surface / script.
    PythonModule,
    /// Python WSGI/ASGI HTTP application (Flask/FastAPI/Starlette/Django).
    PythonHttpApp,
    /// Rust executable binary crate target.
    RustBinary,
    /// Rust library/state-machine enum or struct.
    RustStateMachine,
    /// Rust HTTP handler / service (Axum/Actix/Tonic).
    RustHttpService,
    /// Cross-language PyO3 / Maturin boundary linking Python and Rust.
    PyO3Bridge,
}

/// Side-effect category statically spotted in target source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffectKind {
    /// Filesystem mutation (`open(..., 'w')`, `os.remove`, `fs::write`, etc.).
    FilesystemWrite,
    /// Outbound network socket or HTTP client usage.
    NetworkEgress,
    /// Subprocess spawn or shell invocation.
    SubprocessExec,
    /// Environment variable read (`os.environ`, `std::env::var`).
    EnvRead,
    /// Native extension or dynamic FFI (`ctypes`, `#[pyfunction]`, `unsafe extern`).
    NativeFfi,
    /// Mutable global/module state or monkey-patching.
    GlobalMutation,
}

/// Static hint locating a potential side effect or risk hotspot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideEffectHint {
    /// Effect class.
    pub kind: SideEffectKind,
    /// Workspace-relative forward-slash path.
    pub file: String,
    /// 1-based line number.
    pub line: u32,
    /// Short observed token/call (e.g. `os.remove`, `std::env::var("FLAG")`).
    pub detail: String,
}

/// Extracted callable parameter signature used during alphabet synthesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedParam {
    /// Parameter name.
    pub name: String,
    /// Optional type annotation text (`int`, `str`, `i64`, `&str`, etc.).
    pub type_hint: Option<String>,
    /// Optional default literal value.
    pub default_value: Option<String>,
}

/// Extracted method, function, route handler, or state transition entrypoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedAction {
    /// Method/function/route identifier.
    pub name: String,
    /// Callable path or HTTP route path (e.g. `POST /login` or `BillingEngine.charge`).
    pub entrypoint: String,
    /// Parameter descriptors extracted from AST.
    pub params: Vec<ExtractedParam>,
    /// True when the action carries a docstring or Rust `///` doc-comment.
    pub has_docstring: bool,
    /// True when all non-`self` parameters and return type are annotated (always true for Rust).
    pub has_type_hints: bool,
    /// 1-based source line number.
    pub line: u32,
    /// Literal constants (ints/strings) discovered inside the action or owning type body.
    pub literals: Vec<String>,
}

/// Cross-language Python <-> Rust PyO3 bridge pair discovered during scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PyO3Link {
    /// Rust export name exposed to Python (`#[pyfunction]` / `#[pyclass]`).
    pub rust_symbol: String,
    /// Python-facing exported symbol name (respecting `#[pyo3(name = "...")]`).
    pub python_name: String,
    /// Workspace-relative path to Rust source file.
    pub rust_file: String,
    /// 1-based line in Rust file.
    pub rust_line: u32,
    /// Workspace-relative Python file(s) importing or calling this bridge.
    pub python_callers: Vec<String>,
    /// True when panic-across-FFI risk applies (Trap #15).
    pub ffi_panic_risk: bool,
}

/// Risk hotspot surfaced in Turn-0 workspace manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hotspot {
    /// Workspace-relative forward-slash file path.
    pub file: String,
    /// 1-based source line number.
    pub line: u32,
    /// Hotspot category (e.g. `global_state`, `monkey_patch`, `hidden_env`, `ffi_boundary`).
    pub category: String,
    /// Concise factual note.
    pub note: String,
}

/// Candidate testable target registered in [`ArchaeologyManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetEntry {
    /// Stable canonical target identifier (`py:rel/path.py::Class`, `rs:bin/name`, etc.).
    pub target_id: String,
    /// Target classification.
    pub kind: TargetKind,
    /// Language tag (`"python"`, `"rust"`, or `"pyo3"`).
    pub language: String,
    /// Workspace-relative forward-slash path to primary source file.
    pub file: String,
    /// Optional class/enum/binary symbol name.
    pub symbol: Option<String>,
    /// Heuristic undocumented score in `0..=100` (higher = fewer docs/types/tests).
    pub undocumented_score: u8,
    /// Actions/methods/routes discovered on this target.
    pub actions: Vec<ExtractedAction>,
    /// Environment variable keys statically referenced.
    pub env_reads: Vec<String>,
    /// Side-effect hints statically detected.
    pub side_effects: Vec<SideEffectHint>,
    /// Literal constants discovered in the target (magic-value dictionary for Trap #4).
    pub literals: Vec<String>,
    /// Hint if stateful attributes/enums were detected.
    pub stateful_hints: Vec<String>,
    /// Content-addressed BLAKE3 hex digest of the target file (and direct deps when known).
    pub blake3_digest: String,
}

/// Recommended reset hook strategy derived from static inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetStrategy {
    /// Invoke an explicit in-class/module reset hook method.
    ExplicitMethod { method_name: String },
    /// Re-instantiate target class/factory on every reset.
    Reinstantiate { constructor: String },
    /// Call HTTP reset endpoint on loopback target.
    HttpEndpoint { path: String },
    /// Send stdio reset protocol command.
    StdioCommand { command: String },
    /// Invoke exported C-ABI `reset_fn` on a `cdylib`.
    FfiResetFn { symbol: String },
    /// Use Unix pre-warmed `fork()` Copy-on-Write reset.
    ForkCow,
    /// Use Windows pre-warmed isolated worker pool with dirty-state recycle.
    WorkerPoolReinit,
    /// Respawn target process from clean state.
    ProcessRespawn,
}

/// Recommended quarantine policy derived from static inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecommendation {
    /// Suggested mode (`"strict"` or `"allow_loopback"`).
    pub mode: String,
    /// Whether native C-extension / ctypes / unsafe FFI warning should be raised.
    pub native_extension_risk: bool,
    /// Concise rationale bullets grounded in static side-effect hints.
    pub reasons: Vec<String>,
}

/// Candidate normalizer rule suggested for output canonicalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizerRuleHint {
    /// Rule identifier (`uuid`, `iso_timestamp`, `hex_addr`, `sort_json_keys`, etc.).
    pub id: String,
    /// Short purpose description.
    pub description: String,
}

/// Output produced by `undocy_propose_alphabet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposedAlphabet {
    /// Target identifier.
    pub target_id: String,
    /// Synthesized candidate input alphabet `Σ`.
    pub alphabet: Vec<ActionSpec>,
    /// Selected reset hook strategy.
    pub reset_strategy: ResetStrategy,
    /// Quarantine recommendation.
    pub quarantine_policy: QuarantineRecommendation,
    /// Suggested output normalizer rules.
    pub normalizer_rules: Vec<NormalizerRuleHint>,
    /// Warning emitted if candidate actions were pruned to stay within `max_actions`.
    pub pruned_count: usize,
}

/// Compact Turn-0 workspace manifest served at `undocy://workspace/manifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchaeologyManifest {
    /// Normalized workspace root string.
    pub workspace_root: String,
    /// Collision-safe hub slug for this project.
    #[serde(default)]
    pub project_slug: String,
    /// Absolute centralized workspace hub directory for this project.
    #[serde(default)]
    pub hub_dir: String,
    /// True if `$HOME` / `%USERPROFILE%` was unwritable and temp-dir fallback was used.
    #[serde(default)]
    pub hub_fallback: bool,
    /// How the workspace root was bound (`roots_list`, `cwd_fallback`, or `explicit`).
    pub root_source: RootSource,
    /// Detected languages (`"python"`, `"rust"`, `"pyo3"`, `"javascript"`, `"typescript"`).
    pub languages: Vec<String>,
    /// Compact language -> file count summary.
    #[serde(default)]
    pub languages_summary: Vec<String>,
    /// Total source files parsed during the last scan.
    pub files_scanned: usize,
    /// Files skipped due to syntax errors (reported instead of aborting scan).
    pub parse_warnings: Vec<String>,
    /// Candidate testable targets ordered by descending `undocumented_score` then `target_id`.
    pub targets: Vec<TargetEntry>,
    /// Overall workspace undocumented score (`0..=100`).
    pub undocumented_score: u8,
    /// Overall composite health score (`0..=100`).
    #[serde(default)]
    pub health_score: u8,
    /// High-risk legacy code hotspots.
    pub hotspots: Vec<Hotspot>,
    /// Discovered cross-language PyO3 bridges.
    pub pyo3_links: Vec<PyO3Link>,
    /// Count of config drift items (`missing_in_env_example`, unused deps, etc.).
    #[serde(default)]
    pub config_drift_count: usize,
    /// Count of masked potential secret findings (never raw values).
    #[serde(default)]
    pub secret_finding_count: usize,
    /// Count of circular dependency cycles.
    #[serde(default)]
    pub cycle_count: usize,
    /// Count of orphaned internal files.
    #[serde(default)]
    pub orphan_count: usize,
    /// Combined BLAKE3 digest across all scanned source files.
    pub workspace_digest: String,
    /// Suggested next MCP tool call for Turn-0 onboarding.
    pub suggested_next_tool: String,
    /// Milliseconds spent performing the last scan or incremental update.
    pub scan_duration_ms: u64,
}

/// Intermediate per-file analysis record produced by language analyzers.
#[derive(Debug, Clone, Default)]
pub struct FileAnalysis {
    /// Workspace-relative forward-slash path.
    pub rel_path: String,
    /// Normalized language tag (`"python"`, `"rust"`, `"javascript"`, `"typescript"`).
    pub language: String,
    /// Total source lines of code.
    pub loc: usize,
    /// BLAKE3 digest of raw UTF-8 source bytes.
    pub blake3_digest: String,
    /// Extracted targets originating in this file.
    pub targets: Vec<TargetEntry>,
    /// Discovered hotspots.
    pub hotspots: Vec<Hotspot>,
    /// Discovered environment reads across the file.
    pub env_reads: Vec<String>,
    /// Discovered side-effect hints across the file.
    pub side_effects: Vec<SideEffectHint>,
    /// Rust PyO3 exports (populated by `rust_analyzer`).
    pub rust_pyo3_exports: Vec<RustPyO3Export>,
    /// Python imported/referenced symbol names (populated by `python_analyzer`).
    pub python_imports: Vec<String>,
    /// Rust `use ...;` paths (populated by `rust_analyzer`).
    pub rust_uses: Vec<String>,
    /// Rust `mod foo;` declarations (populated by `rust_analyzer`).
    pub rust_mod_decls: Vec<String>,
    /// JS/TS ESM or CommonJS imports (populated by `js_ts_analyzer`).
    pub js_imports: Vec<JsImport>,
    /// Public symbols exported by this file.
    pub defined_exports: Vec<ExportSymbol>,
    /// Static function/method call sites inside this file.
    pub call_sites: Vec<CallSite>,
    /// Extracted data contract entities (`struct`, `@dataclass`, `interface`, etc.).
    pub contract_entities: Vec<ContractEntity>,
    /// Dynamic-dispatch / reflection / decorator markers (`PossibleDynamic` guard).
    pub dynamic_dispatch_hints: Vec<String>,
    /// True if file looks like an executable/library/route entrypoint.
    pub is_entrypoint: bool,
    /// True if file appears to be a test file.
    pub is_test_file: bool,
    /// Extracted per-function complexity/doc metrics.
    pub functions: Vec<FunctionMetrics>,
    /// Static code smell hints.
    pub code_smells: Vec<CodeSmell>,
    /// Potentially unused single-file imports.
    pub unused_imports: Vec<UnusedImport>,
    /// Normalized AST token-sequence fingerprints (`>= 24` tokens).
    pub duplicate_fingerprints: Vec<DuplicateFingerprint>,
    /// Outbound HTTP URLs/paths spotted in `fetch`/`axios`/`requests`/`httpx`/`reqwest`.
    pub http_client_targets: Vec<String>,
    /// Fraction of public functions/types carrying docs (`0.0..=1.0`).
    pub doc_coverage_ratio: f64,
    /// Count of `unsafe` blocks/items in Rust files.
    pub unsafe_count: usize,
    /// Count of `.unwrap()`/`.expect()` calls outside test code.
    pub unwrap_count: usize,
    /// Optional non-fatal parse warning.
    pub parse_warning: Option<String>,
}

/// Metadata extracted from `#[pyfunction]` / `#[pyclass]` / `#[pymodule]` in Rust files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustPyO3Export {
    /// Rust item name.
    pub rust_symbol: String,
    /// Exposed Python name (`#[pyo3(name = "...")]` or Rust item name).
    pub python_name: String,
    /// Workspace-relative Rust file path.
    pub file: String,
    /// 1-based line number.
    pub line: u32,
    /// Whether this item is inside a `#[pymodule]`, `#[pymethods]`, or standalone `#[pyfunction]`.
    pub kind: String,
}

/// Normalize a workspace-relative path to canonical forward-slash POSIX notation (Suite 21 parity).
#[must_use]
pub fn normalize_rel_path(root: &Path, full_path: &Path) -> String {
    let rel = full_path.strip_prefix(root).unwrap_or(full_path);
    rel.to_string_lossy().replace('\\', "/")
}

/// Strip a leading UTF-8 BOM (`\u{FEFF}`) if present (`BUG-PY-006`).
#[must_use]
pub fn strip_utf8_bom(src: &str) -> &str {
    src.strip_prefix('\u{FEFF}').unwrap_or(src)
}

/// Compute BLAKE3 hex digest for raw file contents.
#[must_use]
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Helper converting an extracted parameter list into a default coarse/standard/fine [`ParamClass`]
/// placeholder list when callers inspect raw types.
#[must_use]
pub fn default_param_classes_for_hint(
    param_name: &str,
    type_hint: Option<&str>,
    literals: &[String],
) -> Vec<ParamClass> {
    let hint = type_hint.unwrap_or("").to_ascii_lowercase();
    let mut classes = Vec::new();
    if hint.contains("int")
        || hint.contains("i32")
        || hint.contains("i64")
        || hint.contains("u32")
        || hint.contains("u64")
        || hint.contains("usize")
        || hint.contains("isize")
    {
        for (lbl, val) in [
            ("negative", "-1"),
            ("zero", "0"),
            ("positive_small", "1"),
            ("boundary_max", "2147483647"),
        ] {
            classes.push(ParamClass {
                name: param_name.to_owned(),
                class_label: lbl.to_owned(),
                sample_value: val.to_owned(),
            });
        }
    } else if hint.contains("bool") {
        for (lbl, val) in [("false", "false"), ("true", "true")] {
            classes.push(ParamClass {
                name: param_name.to_owned(),
                class_label: lbl.to_owned(),
                sample_value: val.to_owned(),
            });
        }
    } else {
        for (lbl, val) in [
            ("empty", "\"\""),
            ("valid_token", "\"token_alpha\""),
            ("malformed", "\"!@#$%\""),
        ] {
            classes.push(ParamClass {
                name: param_name.to_owned(),
                class_label: lbl.to_owned(),
                sample_value: val.to_owned(),
            });
        }
    }
    for lit in literals.iter().take(4) {
        let safe_label: String = lit
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(16)
            .collect();
        if !safe_label.is_empty() {
            classes.push(ParamClass {
                name: param_name.to_owned(),
                class_label: format!("lit_{safe_label}"),
                sample_value: lit.clone(),
            });
        }
    }
    classes
}

/// Convert a [`Path`] into a forward-slash UTF-8 display string.
#[must_use]
pub fn display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
