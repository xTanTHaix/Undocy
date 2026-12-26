//! Canonical versioned intermediate representation (`ProjectGraphIR`, schema `0.1.0b`)
//! for Full-Project Polyglot Analysis, wiring graphs, quality/drift/secret findings,
//! architectural delta diffs, and future plugin consumers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::manifest::SideEffectHint;

/// Schema version tag emitted in every `project_graph_ir.json` artifact.
pub const GRAPH_IR_SCHEMA_VERSION: &str = "0.1.0b";

/// Node kind in the unified polyglot project graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    /// Cargo crate root.
    Crate,
    /// Python or JS/TS package root.
    Package,
    /// Logical module/directory cluster.
    Module,
    /// Individual source file.
    File,
    /// Python or JS/TS class.
    Class,
    /// Rust struct.
    Struct,
    /// Rust/Python/TS enum.
    Enum,
    /// TypeScript interface.
    Interface,
    /// TypeScript type alias / Python `TypedDict`.
    TypeAlias,
    /// Function or method.
    Function,
    /// React/UI component.
    Component,
    /// HTTP/RPC route handler.
    Route,
    /// MCP tool endpoint.
    McpTool,
    /// Cross-language PyO3 boundary symbol.
    PyO3Bridge,
    /// External infrastructure or service (C4 context node).
    ExternalSystem,
}

/// Directed edge relation kind in the unified project graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// Module/file import edge (`import`, `from ... import`, ES `import`, `require`).
    Import,
    /// Rust `mod foo;` declaration edge.
    ModDecl,
    /// Function/method call edge.
    Call,
    /// `Cargo.toml` crate dependency edge.
    CargoDep,
    /// `package.json` / `pyproject.toml` package dependency edge.
    PkgDep,
    /// Python <-> Rust PyO3 bridge edge.
    PyO3Link,
    /// Heuristic frontend `fetch`/`axios` <-> backend route edge.
    HttpBridge,
    /// Framework HTTP route registration edge.
    HttpRoute,
    /// Dependency on an external C4 system (DB, cache, queue, API).
    ExternalUse,
    /// Runtime-learned Mealy automaton state transition edge.
    StateTransition,
    /// Structural containment edge (package/file -> symbol).
    Contains,
}

/// Wiring reachability classification for an internal module, file, or export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WiringStatus {
    /// Reachable from at least one production entrypoint.
    Wired,
    /// Not reachable from any entrypoint and no dynamic-dispatch markers detected.
    OrphanFile,
    /// Public export symbol with zero static internal/entrypoint callers.
    DeadExport,
    /// Reachable exclusively from test files or `#[cfg(test)]` modules.
    TestOnly,
    /// Unreachable statically, but carries dynamic dispatch / decorator / reflection hints.
    PossibleDynamic,
}

/// Graph node capturing static topology, complexity, and fused runtime coverage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    /// Stable canonical identifier (e.g. `file:src/app.py`, `ext:postgres`).
    pub id: String,
    /// Short human-readable label for diagrams.
    pub label: String,
    /// Structural node category.
    pub kind: NodeKind,
    /// Language tag (`"python"`, `"rust"`, `"javascript"`, `"typescript"`, `"pyo3"`, `"external"`).
    pub language: String,
    /// Workspace-relative POSIX path, if tied to a file.
    pub file: String,
    /// 1-based line number (`0` for file/external nodes).
    pub line: u32,
    /// Lines of code (for file/function nodes).
    pub loc: usize,
    /// Reachability status determined by `wiring_audit`.
    pub wiring_status: WiringStatus,
    /// True if exported across module/crate/package boundaries.
    pub exported: bool,
    /// True if carrying docstring / doc comment / JSDoc.
    pub has_docs: bool,
    /// True if paired with a static test file or `#[cfg(test)]`.
    pub has_tests: bool,
    /// Cyclomatic complexity estimate.
    pub complexity: u32,
    /// Maximum control-flow nesting depth.
    pub max_nesting: u32,
    /// Incoming internal edge count.
    pub fan_in: usize,
    /// Outgoing internal edge count.
    pub fan_out: usize,
    /// True if exercised by at least one live runtime Undocy session.
    pub runtime_verified: bool,
    /// Session IDs whose runtime coverage hit this node.
    #[serde(default)]
    pub covered_by_sessions: Vec<String>,
}

/// Directed graph edge capturing dependency/call links, cycle membership, and runtime proof.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GraphEdge {
    /// Source node ID.
    pub from: String,
    /// Target node ID.
    pub to: String,
    /// Relation category.
    pub kind: EdgeKind,
    /// Source file where the edge originates.
    pub file: String,
    /// 1-based source line number (`0` if inferred at manifest level).
    pub line: u32,
    /// True if both endpoints belong to the same non-trivial Tarjan SCC cycle.
    pub in_cycle: bool,
    /// True if edge violates default architectural layering rules.
    pub layer_violation: bool,
    /// True if backed by live runtime execution coverage.
    pub runtime_verified: bool,
}

/// Exported symbol discovered in a file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExportSymbol {
    /// Exported symbol name.
    pub name: String,
    /// Kind (`"fn"`, `"struct"`, `"enum"`, `"trait"`, `"class"`, `"const"`, `"pyfunction"`, `"default"`).
    pub kind: String,
    /// 1-based declaration line.
    pub line: u32,
    /// True if documented with docstring / `///` / JSDoc.
    pub has_docs: bool,
}

/// Static function/method call site extracted from AST.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CallSite {
    /// Enclosing caller function/method name (`"<module>"` if top-level).
    pub caller: String,
    /// Raw callee identifier or dotted/scoped path (e.g. `db.query`, `auth::verify`).
    pub callee: String,
    /// 1-based line number.
    pub line: u32,
}

/// JS/TS import statement metadata (ESM or CommonJS).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct JsImport {
    /// Module specifier string (e.g. `./auth`, `@/lib/api`, `react`).
    pub specifier: String,
    /// Imported binding names (empty for side-effect or `import *`).
    pub names: Vec<String>,
    /// True if `export ... from` re-export.
    pub is_reexport: bool,
    /// True if dynamic `import(...)`.
    pub is_dynamic: bool,
    /// 1-based source line.
    pub line: u32,
}

/// Field inside a data contract entity (`struct`, `@dataclass`, `BaseModel`, `interface`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ContractField {
    /// Field or variant name.
    pub name: String,
    /// Type annotation or variant payload text.
    pub type_expr: String,
    /// True if optional (`Option<T>`, `Optional[T]`, `foo?: T`).
    pub optional: bool,
}

/// Data contract entity aggregated across Python, Rust, and TypeScript.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ContractEntity {
    /// Canonical entity identifier (`file::Name`).
    pub id: String,
    /// Short type name.
    pub name: String,
    /// Entity kind (`"struct"`, `"enum"`, `"dataclass"`, `"pydantic"`, `"typed_dict"`, `"interface"`, `"type_alias"`, `"class"`).
    pub kind: String,
    /// Language tag.
    pub language: String,
    /// Workspace-relative file path.
    pub file: String,
    /// 1-based line number.
    pub line: u32,
    /// Extracted fields or enum variants.
    pub fields: Vec<ContractField>,
    /// Other contract entity names referenced after unwrapping generic containers.
    #[serde(default)]
    pub related_entities: Vec<String>,
}

/// HTTP, RPC, or MCP route contract.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RouteContract {
    /// HTTP verb or protocol (`GET`, `POST`, `MCP`, `PYO3`, etc.).
    pub method: String,
    /// Route path or action name.
    pub path: String,
    /// Handler symbol name.
    pub handler: String,
    /// Language tag.
    pub language: String,
    /// Workspace-relative path.
    pub file: String,
    /// 1-based line number.
    pub line: u32,
}

/// Environment/configuration key cross-checked against `.env.example` templates.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConfigKeyContract {
    /// Environment variable key name (never its secret value).
    pub key: String,
    /// Source files reading this key.
    pub read_in_files: Vec<String>,
    /// True if declared in `.env.example`/`.env.sample`/`.env.template`.
    pub in_env_template: bool,
    /// True if declared in `Dockerfile` / `docker-compose.yml` `ENV`.
    pub in_docker: bool,
}

/// Per-function complexity and documentation metrics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FunctionMetrics {
    /// Function/method name.
    pub name: String,
    /// 1-based start line.
    pub line: u32,
    /// Function line count.
    pub loc: usize,
    /// Cyclomatic complexity (base 1 + branches).
    pub cyclomatic: u32,
    /// Maximum nesting depth of control blocks.
    pub max_nesting: u32,
    /// True if documented with docstring / `///` / JSDoc.
    pub has_docs: bool,
}

/// Code quality smell finding (non-blocking static hygiene signal).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CodeSmell {
    /// Stable rule ID (e.g. `py_bare_except`, `py_mutable_default`, `rs_unwrap`, `ts_explicit_any`).
    pub rule_id: String,
    /// Severity (`"low"`, `"medium"`, `"high"`).
    pub severity: String,
    /// Workspace-relative path.
    pub file: String,
    /// 1-based source line.
    pub line: u32,
    /// Concise factual description.
    pub message: String,
}

/// Import binding that appears unused within the same file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UnusedImport {
    /// Unused identifier name.
    pub name: String,
    /// Workspace-relative path.
    pub file: String,
    /// 1-based source line.
    pub line: u32,
}

/// Normalized AST token-sequence fingerprint for cross-file duplicate logic detection.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DuplicateFingerprint {
    /// Function or block name.
    pub symbol: String,
    /// Workspace-relative path.
    pub file: String,
    /// 1-based start line.
    pub line: u32,
    /// Normalized AST token count (guaranteed `>= 24`).
    pub token_count: usize,
    /// BLAKE3 hex hash of normalized AST node-kind sequence.
    pub hash: String,
}

/// Group of functions/blocks sharing the exact same normalized AST fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DuplicateGroup {
    /// Shared BLAKE3 AST fingerprint hash.
    pub hash: String,
    /// Normalized AST token count.
    pub token_count: usize,
    /// Occurrences across one or more files.
    pub occurrences: Vec<DuplicateOccurrence>,
}

/// One occurrence inside a [`DuplicateGroup`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DuplicateOccurrence {
    /// Workspace-relative path.
    pub file: String,
    /// Symbol name.
    pub symbol: String,
    /// 1-based line number.
    pub line: u32,
}

/// Strictly redacted potential credential finding — intentionally carries NO raw value field.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecretFinding {
    /// Rule identifier (e.g. `hardcoded_password_literal`, `private_key_header`).
    pub rule_id: String,
    /// Workspace-relative path.
    pub file: String,
    /// 1-based line number.
    pub line: u32,
    /// Variable/key name if assignable, otherwise rule target label.
    pub variable_name: String,
    /// Character length of the redacted literal (for triage without exposing contents).
    pub length: usize,
    /// Always `"[REDACTED]"`.
    pub masked_hint: String,
}

/// Layer-violation finding reported by `import_graph`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LayerViolation {
    /// Source file (e.g. core/domain/math module).
    pub from: String,
    /// Disallowed target file (e.g. mcp/ui/server/cli layer).
    pub to: String,
    /// Concise violated rule description.
    pub rule: String,
}

/// High fan-in or high-complexity module lacking paired static tests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UntestedHotspot {
    /// Workspace-relative file path.
    pub file: String,
    /// Incoming dependency count.
    pub fan_in: usize,
    /// Maximum function cyclomatic complexity.
    pub max_complexity: u32,
    /// Ranking metric `fan_in * max(max_complexity, 1)`.
    pub risk_score: u64,
}

/// File flagged as overly large, coupled, and complex.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GodFileFinding {
    /// Workspace-relative path.
    pub file: String,
    /// Lines of code.
    pub loc: usize,
    /// Outgoing internal dependencies.
    pub fan_out: usize,
    /// Maximum function complexity inside file.
    pub max_complexity: u32,
}

/// High-level external infrastructure dependency shown in the C4 context diagram.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExternalSystem {
    /// Canonical ID (`ext:postgres`, `ext:redis`, etc.).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Category (`"database"`, `"cache"`, `"queue"`, `"storage"`, `"http_api"`, `"runtime"`, `"proxy"`).
    pub category: String,
    /// Evidence sources (`docker-compose.yml`, `pyproject.toml`, `src/db.py`, etc.).
    pub detected_in: Vec<String>,
}

/// Summary of parsed configuration manifests and drift findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDriftSummary {
    /// Parsed `pyproject.toml` files.
    pub pyproject_files: Vec<String>,
    /// Parsed `requirements*.txt` files.
    pub requirements_files: Vec<String>,
    /// Parsed `package.json` files.
    pub package_json_files: Vec<String>,
    /// Parsed `tsconfig.json` files.
    pub tsconfig_files: Vec<String>,
    /// Parsed `.env.example`/`.sample`/`.template` files (real `.env` strictly excluded).
    pub env_template_files: Vec<String>,
    /// Parsed `Dockerfile` / `docker-compose.yml` files.
    pub docker_files: Vec<String>,
    /// Env keys read in code that are absent from `.env.example` templates.
    pub missing_in_env_example: Vec<String>,
    /// Env keys listed in `.env.example` templates that no code file references.
    pub unused_in_env_example: Vec<String>,
    /// Declared dependencies with zero matching imports in code.
    pub declared_unused_deps: Vec<String>,
    /// Exposed Docker ports discovered.
    pub exposed_ports: Vec<String>,
}

/// Deterministic project health score breakdown (`0..=100` each).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthBreakdown {
    /// Weighted composite score (`0..=100`).
    pub overall_score: u8,
    /// Documentation coverage score.
    pub doc_score: u8,
    /// Wiring cleanliness score (penalizes cycles, orphans, dead exports, layer violations).
    pub wiring_score: u8,
    /// Coupling & modularity score (penalizes excessive fan-in/fan-out & God files).
    pub coupling_score: u8,
    /// Static quality score (penalizes smells, unused imports, duplicate blocks).
    pub quality_score: u8,
    /// Safety & hygiene score (penalizes masked secret risks, unsafe/unwrap, config drift).
    pub safety_score: u8,
    /// Test pairing & runtime coverage score.
    pub test_coverage_score: u8,
}

impl Default for HealthBreakdown {
    fn default() -> Self {
        Self {
            overall_score: 100,
            doc_score: 100,
            wiring_score: 100,
            coupling_score: 100,
            quality_score: 100,
            safety_score: 100,
            test_coverage_score: 100,
        }
    }
}

/// Architectural delta between the previous snapshot (`last_ir.json`) and the current scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDelta {
    /// True if no previous snapshot existed (first baseline run).
    pub baseline_only: bool,
    /// Timestamp of previous baseline if available.
    pub previous_analyzed_at: Option<String>,
    /// Newly added internal files.
    pub added_files: Vec<String>,
    /// Removed internal files.
    pub removed_files: Vec<String>,
    /// Newly introduced dependency cycles.
    pub new_cycles: Vec<Vec<String>>,
    /// Cycles resolved since the previous snapshot.
    pub resolved_cycles: Vec<Vec<String>>,
    /// Newly introduced orphan files.
    pub new_orphans: Vec<String>,
    /// Orphan files fixed or removed since the previous snapshot.
    pub resolved_orphans: Vec<String>,
    /// Newly introduced dead exports.
    pub new_dead_exports: Vec<String>,
    /// Signed change in `health.overall_score`.
    pub health_delta: i16,
    /// Newly added contract entities.
    pub added_contracts: Vec<String>,
    /// Removed contract entities.
    pub removed_contracts: Vec<String>,
    /// Newly read environment variable keys.
    pub new_env_keys: Vec<String>,
    /// Newly detected masked secret findings (count + `file:line` labels only).
    pub new_secrets: Vec<String>,
}

/// Lightweight summary of a runtime TTT state model linked to this project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateModelSummary {
    /// Session identifier.
    pub session_id: String,
    /// Target identifier learned in the session.
    pub target_id: String,
    /// Learned state count.
    pub state_count: usize,
    /// Learned transition count.
    pub transition_count: usize,
    /// Discovered behavioral anomaly count.
    pub anomaly_count: usize,
    /// Compact Mermaid `stateDiagram-v2` definition.
    pub mermaid: String,
}

/// Result returned by `call_graph::compute_impact_radius`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactReport {
    /// Queried target identifier or path.
    pub target: String,
    /// Resolved graph node IDs matching `target`.
    pub matched_nodes: Vec<String>,
    /// Direction queried (`"upstream"`, `"downstream"`, or `"both"`).
    pub direction: String,
    /// Maximum hop depth traversed.
    pub max_depth: usize,
    /// Upstream callers that may break if `target` changes.
    pub upstream_callers: Vec<String>,
    /// Downstream dependencies called by `target`.
    pub downstream_callees: Vec<String>,
    /// Cross-language boundaries traversed (`PyO3Link` or `HttpBridge`).
    pub cross_language_hops: Vec<String>,
    /// Test files statically covering `target` or its impacted callers.
    pub impacted_tests: Vec<String>,
}

/// Root canonical plugin-ready JSON IR emitted as `project_graph_ir.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectGraphIR {
    /// IR schema tag (`"0.1.0b"`).
    pub schema_version: String,
    /// Collision-safe hub slug for this project.
    pub project_slug: String,
    /// Normalized absolute project root path.
    pub project_root: String,
    /// Live RFC 3339 UTC timestamp.
    pub analyzed_at: String,
    /// BLAKE3 digest across all scanned files.
    pub workspace_digest: String,
    /// Detected languages present in the repository.
    pub languages: Vec<String>,
    /// Absolute centralized hub workspace directory for this project.
    pub hub_dir: String,
    /// True if `$HOME` was unwritable and temp-dir fallback was used.
    pub hub_fallback: bool,
    /// All unified graph nodes sorted deterministically by `id`.
    pub nodes: Vec<GraphNode>,
    /// All directed edges sorted deterministically.
    pub edges: Vec<GraphEdge>,
    /// Circular dependency cycles (each starting at its lexicographically smallest node).
    pub cycles: Vec<Vec<String>>,
    /// Unreachable internal file paths.
    pub orphans: Vec<String>,
    /// Exported symbols with zero static internal references.
    pub dead_exports: Vec<String>,
    /// Files reachable exclusively from tests.
    pub test_only: Vec<String>,
    /// Files spared from hard-orphan flags due to dynamic dispatch markers.
    pub possible_dynamic: Vec<String>,
    /// Architectural layer violations.
    pub layer_violations: Vec<LayerViolation>,
    /// Top risk/fan-in hotspots.
    pub hotspots: Vec<String>,
    /// High-risk modules lacking paired tests.
    pub untested_hotspots: Vec<UntestedHotspot>,
    /// Oversized coupled complex files.
    pub god_files: Vec<GodFileFinding>,
    /// Static code smells across analyzed files.
    pub code_smells: Vec<CodeSmell>,
    /// Potentially unused imports.
    pub unused_imports: Vec<UnusedImport>,
    /// Cross-file normalized AST duplicate logic groups.
    pub duplicate_blocks: Vec<DuplicateGroup>,
    /// Redacted potential credential findings (never raw strings).
    pub secret_findings: Vec<SecretFinding>,
    /// Config drift summary across manifests and `.env.example` templates.
    pub config_drift: ConfigDriftSummary,
    /// Deduplicated environment variable keys referenced in code.
    pub env_reads: Vec<String>,
    /// Static side-effect hints across analyzed files.
    pub side_effects: Vec<SideEffectHint>,
    /// Extracted data contract entities.
    pub entities: Vec<ContractEntity>,
    /// Extracted HTTP/RPC/MCP/PyO3 route contracts.
    pub routes: Vec<RouteContract>,
    /// Cross-checked config key contracts.
    pub config_keys: Vec<ConfigKeyContract>,
    /// External infrastructure nodes for C4-style context diagram.
    pub external_systems: Vec<ExternalSystem>,
    /// Deterministic health breakdown (`0..=100`).
    pub health: HealthBreakdown,
    /// Snapshot delta versus previous run (if any).
    pub delta: Option<ProjectDelta>,
    /// Linked runtime TTT state models (empty on static-only runs).
    #[serde(default)]
    pub state_models: Vec<StateModelSummary>,
}

impl ProjectGraphIR {
    /// Construct an empty, deterministically initialized [`ProjectGraphIR`].
    #[must_use]
    pub fn empty(project_slug: String, project_root: String, analyzed_at: String) -> Self {
        Self {
            schema_version: GRAPH_IR_SCHEMA_VERSION.to_owned(),
            project_slug,
            project_root,
            analyzed_at,
            workspace_digest: String::new(),
            languages: Vec::new(),
            hub_dir: String::new(),
            hub_fallback: false,
            nodes: Vec::new(),
            edges: Vec::new(),
            cycles: Vec::new(),
            orphans: Vec::new(),
            dead_exports: Vec::new(),
            test_only: Vec::new(),
            possible_dynamic: Vec::new(),
            layer_violations: Vec::new(),
            hotspots: Vec::new(),
            untested_hotspots: Vec::new(),
            god_files: Vec::new(),
            code_smells: Vec::new(),
            unused_imports: Vec::new(),
            duplicate_blocks: Vec::new(),
            secret_findings: Vec::new(),
            config_drift: ConfigDriftSummary::default(),
            env_reads: Vec::new(),
            side_effects: Vec::new(),
            entities: Vec::new(),
            routes: Vec::new(),
            config_keys: Vec::new(),
            external_systems: Vec::new(),
            health: HealthBreakdown::default(),
            delta: None,
            state_models: Vec::new(),
        }
    }

    /// Return a map from node ID to node index for fast lookups.
    #[must_use]
    pub fn node_index_map(&self) -> BTreeMap<&str, usize> {
        self.nodes
            .iter()
            .enumerate()
            .map(|(idx, n)| (n.id.as_str(), idx))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_ir_round_trips_serde_json() {
        let mut ir = ProjectGraphIR::empty(
            "demo-app".to_owned(),
            "L:/work/demo-app".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.languages.push("rust".to_owned());
        ir.nodes.push(GraphNode {
            id: "file:src/main.rs".to_owned(),
            label: "src/main.rs".to_owned(),
            kind: NodeKind::File,
            language: "rust".to_owned(),
            file: "src/main.rs".to_owned(),
            line: 0,
            loc: 42,
            wiring_status: WiringStatus::Wired,
            exported: false,
            has_docs: true,
            has_tests: true,
            complexity: 4,
            max_nesting: 2,
            fan_in: 0,
            fan_out: 1,
            runtime_verified: true,
            covered_by_sessions: vec!["s1".to_owned()],
        });
        ir.secret_findings.push(SecretFinding {
            rule_id: "hardcoded_password_literal".to_owned(),
            file: "src/cfg.rs".to_owned(),
            line: 9,
            variable_name: "db_pass".to_owned(),
            length: 12,
            masked_hint: "[REDACTED]".to_owned(),
        });

        let raw = serde_json::to_string_pretty(&ir).expect("serialize ProjectGraphIR");
        let back: ProjectGraphIR = serde_json::from_str(&raw).expect("deserialize ProjectGraphIR");
        assert_eq!(back, ir);
        assert_eq!(back.schema_version, GRAPH_IR_SCHEMA_VERSION);
    }
}
