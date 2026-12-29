//! Strict JSON Schemas (`additionalProperties: false`, explicit ranges & enums)
//! for all 13 orthogonal Undocy MCP tools.

use std::collections::BTreeMap;

use schemars::{JsonSchema, Schema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Parameter equivalence class DTO (strict schema version of `undocy_automata::ParamClass`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ParamClassDto {
    pub name: String,
    pub class_label: String,
    pub sample_value: String,
}

/// Semantic tag enum for strict action schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionTagDto {
    Auth,
    Privileged,
    Idempotent,
    Mutating,
    RevokeAuth,
    ReadOnly,
}

/// Action specification DTO (`alphabet_override` in `undocy_learn_automaton`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActionSpecDto {
    pub name: String,
    pub entrypoint: String,
    #[serde(default)]
    pub params: Vec<ParamClassDto>,
    #[serde(default)]
    pub tags: Vec<ActionTagDto>,
    #[serde(default)]
    pub refined_from: Option<String>,
}

/// Predicate split specification DTO for CEGAR refinement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PredicateSpecDto {
    pub param_name: String,
    pub class_label: String,
    pub expression: String,
    pub sample_value: String,
}

/// Severity DTO for invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SeverityDto {
    Low,
    Medium,
    High,
    Critical,
}

/// Invariant specification DTO for `undocy_hunt_anomalies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InvariantSpecDto {
    pub name: String,
    pub forbidden_output_contains: String,
    pub required_prior_action: String,
    #[serde(default = "default_critical_severity")]
    pub severity: SeverityDto,
}

const fn default_critical_severity() -> SeverityDto {
    SeverityDto::Critical
}

/// Focus filter for `undocy_workspace_manifest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ManifestFocus {
    #[default]
    All,
    Python,
    Rust,
    Pyo3,
}

/// Focus filter for `undocy_analyze_wiring`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WiringFocusDto {
    #[default]
    All,
    Python,
    Rust,
    JsTs,
    Pyo3,
}

/// Diagram scope for wiring graphs and report exports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiagramScopeDto {
    #[default]
    Macro,
    Meso,
    Micro,
}

/// Traversal direction for `undocy_impact_analysis`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImpactDirectionDto {
    Upstream,
    Downstream,
    #[default]
    Both,
}

/// Export format enum for `undocy_export_report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormatDto {
    Markdown,
    Txt,
    Html,
    JsonIr,
}

/// Tool 11 input: `undocy_analyze_wiring`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalyzeWiringInput {
    #[serde(default)]
    pub focus: WiringFocusDto,
    #[serde(default)]
    pub scope: DiagramScopeDto,
    #[serde(default)]
    pub focus_path: Option<String>,
    #[serde(default = "default_true")]
    pub include_tests: bool,
    #[serde(default = "default_true")]
    pub fuse_runtime_sessions: bool,
}

/// Tool 12 input: `undocy_impact_analysis`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImpactAnalysisInput {
    pub target: String,
    #[serde(default)]
    pub direction: ImpactDirectionDto,
    #[serde(default = "default_impact_depth")]
    #[schemars(range(min = 1, max = 10))]
    pub max_depth: usize,
}

const fn default_impact_depth() -> usize {
    5
}

/// Tool 13 input: `undocy_export_report`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportReportInput {
    #[serde(default)]
    pub formats: Option<Vec<ReportFormatDto>>,
    #[serde(default)]
    pub scope: DiagramScopeDto,
    #[serde(default)]
    pub focus_path: Option<String>,
    #[serde(default)]
    pub archive_history: bool,
    #[serde(default = "default_true")]
    pub fuse_runtime_sessions: bool,
}

/// Tool 1 input: `undocy_workspace_manifest`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceManifestInput {
    #[serde(default)]
    pub force_rescan: bool,
    #[serde(default)]
    pub focus: ManifestFocus,
}

/// Abstraction granularity for `undocy_propose_alphabet`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AbstractionDto {
    Coarse,
    #[default]
    Standard,
    Fine,
}

/// Tool 2 input: `undocy_propose_alphabet`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposeAlphabetInput {
    pub target_id: String,
    #[serde(default = "default_max_actions")]
    #[schemars(range(min = 1, max = 64))]
    pub max_actions: usize,
    #[serde(default)]
    pub abstraction: AbstractionDto,
}

const fn default_max_actions() -> usize {
    16
}

/// Equivalence oracle selector for `undocy_learn_automaton`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OracleDto {
    Wp,
    #[default]
    CoverageWp,
    Random,
}

/// Quarantine mode selector for `undocy_learn_automaton`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineModeDto {
    #[default]
    Strict,
    AllowLoopback,
}

/// Tool 3 input: `undocy_learn_automaton` (reconciles Gap G6: includes BOTH `alphabet_override`
/// and `quarantine_mode`!).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LearnAutomatonInput {
    pub target_id: String,
    #[serde(default)]
    pub alphabet_override: Option<Vec<ActionSpecDto>>,
    #[serde(default = "default_query_budget")]
    #[schemars(range(min = 100, max = 100_000))]
    pub query_budget: u64,
    #[serde(default)]
    pub oracle: OracleDto,
    #[serde(default = "default_timeout_ms")]
    #[schemars(range(min = 500, max = 120_000))]
    pub timeout_ms: u64,
    #[serde(default)]
    pub quarantine_mode: QuarantineModeDto,
}

const fn default_query_budget() -> u64 {
    5_000
}

const fn default_timeout_ms() -> u64 {
    15_000
}

/// Query mode for `undocy_query_model`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueryModeDto {
    ShortestPath,
    Simulate,
    ReachableFrom,
    StateInfo,
}

/// Tool 4 input: `undocy_query_model`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryModelInput {
    pub session_id: String,
    pub mode: QueryModeDto,
    #[serde(default)]
    pub from_state: Option<u32>,
    #[serde(default)]
    pub to_output: Option<String>,
    #[serde(default)]
    pub inputs: Option<Vec<String>>,
}

/// Tool 5 input: `undocy_hunt_anomalies`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HuntAnomaliesInput {
    pub session_id: String,
    #[serde(default)]
    pub invariants: Vec<InvariantSpecDto>,
    #[serde(default = "default_true")]
    pub verify_live: bool,
}

const fn default_true() -> bool {
    true
}

/// Tool 6 input: `undocy_diff_behavior`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiffBehaviorInput {
    pub session_a: String,
    pub session_b: String,
    #[serde(default = "default_max_witnesses")]
    #[schemars(range(min = 1, max = 20))]
    pub max_witnesses: usize,
}

const fn default_max_witnesses() -> usize {
    5
}

/// Tool 7 input: `undocy_probe_trace`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeTraceInput {
    pub target_id: String,
    pub sequence: Vec<String>,
    #[serde(default = "default_true")]
    pub capture_coverage: bool,
    #[serde(default = "default_repeat")]
    #[schemars(range(min = 1, max = 10))]
    pub repeat_flakiness_check: usize,
    #[serde(default)]
    pub quarantine_mode: QuarantineModeDto,
}

const fn default_repeat() -> usize {
    1
}

/// Tool 8 input: `undocy_refine_abstraction`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RefineAbstractionInput {
    pub session_id: String,
    pub action: String,
    pub split_predicates: Vec<PredicateSpecDto>,
    #[serde(default = "default_resume_budget")]
    #[schemars(range(min = 100, max = 100_000))]
    pub resume_budget: u64,
}

const fn default_resume_budget() -> u64 {
    2_500
}

/// Output format enum for `undocy_synthesize_artifacts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactFormatDto {
    Mermaid,
    MarkdownSpec,
    Pytest,
    RustTest,
    OpenapiDraft,
}

/// Tool 9 input: `undocy_synthesize_artifacts`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SynthesizeArtifactsInput {
    pub session_id: String,
    pub formats: Vec<ArtifactFormatDto>,
    #[serde(default = "default_true")]
    pub include_anomaly_tests: bool,
}

/// Tool 10 input: `undocy_quarantine_audit`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QuarantineAuditInput {
    pub session_id: String,
}

/// Recursively enforce `"additionalProperties": false` on every object schema emitted by `schemars`.
fn ensure_strict_object_schemas(val: &mut Value) {
    if let Value::Object(map) = val {
        let is_obj = map.get("type").and_then(Value::as_str) == Some("object")
            || map.contains_key("properties");
        if is_obj && !map.contains_key("additionalProperties") {
            map.insert("additionalProperties".to_owned(), Value::Bool(false));
        }
        for child in map.values_mut() {
            ensure_strict_object_schemas(child);
        }
    } else if let Value::Array(arr) = val {
        for item in arr {
            ensure_strict_object_schemas(item);
        }
    }
}

fn to_strict_json(schema: Schema) -> Value {
    let mut val = serde_json::to_value(schema)
        .unwrap_or_else(|_| json!({ "type": "object", "additionalProperties": false }));
    ensure_strict_object_schemas(&mut val);
    val
}

/// Return the exact catalog of all 13 orthogonal Undocy MCP tools with strict JSON Schemas.
#[must_use]
pub fn tool_catalog_json() -> Vec<Value> {
    vec![
        json!({
            "name": "undocy_workspace_manifest",
            "description": "Scan and return the Turn-0 full-project manifest (targets, health score, hotspots, cycles, orphans, config drift, redacted secret count, PyO3 links, hub slug). Prefer reading undocy://workspace/manifest when resources are supported.",
            "inputSchema": to_strict_json(schema_for!(WorkspaceManifestInput)),
        }),
        json!({
            "name": "undocy_propose_alphabet",
            "description": "Synthesize a bounded candidate input alphabet (Σ), parameter equivalence classes with AST literals, reset strategy, and quarantine policy for a discovered target_id.",
            "inputSchema": to_strict_json(schema_for!(ProposeAlphabetInput)),
        }),
        json!({
            "name": "undocy_learn_automaton",
            "description": "Actively probe a Rust or Python target inside Undocy's hermetic quarantine using TTT active automata learning and optional PEP 669 / SanCov coverage-guided conformance. Returns a minimal canonical Mealy state machine summary, branch coverage, and resource URI.",
            "inputSchema": to_strict_json(schema_for!(LearnAutomatonInput)),
        }),
        json!({
            "name": "undocy_query_model",
            "description": "Query shortest paths, simulate action sequences, inspect reachability, or examine state info directly on a learned automaton at zero live execution cost.",
            "inputSchema": to_strict_json(schema_for!(QueryModelInput)),
        }),
        json!({
            "name": "undocy_hunt_anomalies",
            "description": "Scan a learned session automaton for Auth Bypass, Trap/Sink States, Broken Idempotency, Partial-Mutation Errors, and Nondeterministic Transitions, with optional live quarantine replay verification.",
            "inputSchema": to_strict_json(schema_for!(HuntAnomaliesInput)),
        }),
        json!({
            "name": "undocy_diff_behavior",
            "description": "Compare two learned sessions (e.g., Python vs Rust implementation) via synchronous product automaton BFS to prove equivalence or emit shortest distinguishing witnesses.",
            "inputSchema": to_strict_json(schema_for!(DiffBehaviorInput)),
        }),
        json!({
            "name": "undocy_probe_trace",
            "description": "Execute one targeted action sequence inside hermetic quarantine with optional grey-box coverage lines and repeated flakiness check.",
            "inputSchema": to_strict_json(schema_for!(ProbeTraceInput)),
        }),
        json!({
            "name": "undocy_refine_abstraction",
            "description": "Perform CEGAR-style parameter class refinement on a session action exhibiting hidden guards or apparent nondeterminism, invalidating only the refined symbol and resuming TTT.",
            "inputSchema": to_strict_json(schema_for!(RefineAbstractionInput)),
        }),
        json!({
            "name": "undocy_synthesize_artifacts",
            "description": "Synthesize Mermaid stateDiagram-v2, Markdown behavioral specs, executable pytest / cargo test regression suites, or OpenAPI draft skeletons from a learned session.",
            "inputSchema": to_strict_json(schema_for!(SynthesizeArtifactsInput)),
        }),
        json!({
            "name": "undocy_quarantine_audit",
            "description": "Inspect all filesystem writes, outbound network egress attempts, secret env reads, subprocess spawns, and native extension warnings captured during a session.",
            "inputSchema": to_strict_json(schema_for!(QuarantineAuditInput)),
        }),
        json!({
            "name": "undocy_analyze_wiring",
            "description": "Run full-project wiring, dependency cycle (Tarjan SCC), orphan/dead-export/possible_dynamic, layer-violation, quality/smell/duplicate, config-drift, masked-secret, untested-hotspot, and health audit, returning a Mermaid summary and hub pointers.",
            "inputSchema": to_strict_json(schema_for!(AnalyzeWiringInput)),
        }),
        json!({
            "name": "undocy_impact_analysis",
            "description": "Compute upstream callers, downstream callees, cross-language PyO3/HTTP hops, and impacted test files before modifying a file or symbol.",
            "inputSchema": to_strict_json(schema_for!(ImpactAnalysisInput)),
        }),
        json!({
            "name": "undocy_export_report",
            "description": "Export Markdown Mermaid reports (incl. C4 context, AI_CONTEXT.md, PROJECT_DIFF.md), plain-text summary, standalone offline inline-SVG index.html viewer, and plugin-ready project_graph_ir.json strictly into the centralized workspace hub (zero target-repo clutter).",
            "inputSchema": to_strict_json(schema_for!(ExportReportInput)),
        }),
    ]
}

/// Validate numeric bounds manually after serde parsing (defense in depth alongside schema validation).
///
/// # Errors
/// Returns a concise validation message string when any field is out of range.
pub fn validate_propose_alphabet(inp: &ProposeAlphabetInput) -> Result<(), String> {
    if inp.target_id.trim().is_empty() {
        return Err("target_id cannot be empty".to_owned());
    }
    if !(1..=64).contains(&inp.max_actions) {
        return Err("max_actions must be within 1..=64".to_owned());
    }
    Ok(())
}

/// Validate [`LearnAutomatonInput`] bounds.
///
/// # Errors
/// Returns a concise validation error string when invalid.
pub fn validate_learn_automaton(inp: &LearnAutomatonInput) -> Result<(), String> {
    if inp.target_id.trim().is_empty() {
        return Err("target_id cannot be empty".to_owned());
    }
    if !(100..=100_000).contains(&inp.query_budget) {
        return Err("query_budget must be within 100..=100000".to_owned());
    }
    if !(500..=120_000).contains(&inp.timeout_ms) {
        return Err("timeout_ms must be within 500..=120000".to_owned());
    }
    if let Some(ov) = &inp.alphabet_override
        && ov.is_empty()
    {
        return Err("alphabet_override cannot be empty when provided".to_owned());
    }
    Ok(())
}

/// Validate [`DiffBehaviorInput`] bounds.
///
/// # Errors
/// Returns a concise validation error string when invalid.
pub fn validate_diff_behavior(inp: &DiffBehaviorInput) -> Result<(), String> {
    if inp.session_a.trim().is_empty() || inp.session_b.trim().is_empty() {
        return Err("session_a and session_b cannot be empty".to_owned());
    }
    if !(1..=20).contains(&inp.max_witnesses) {
        return Err("max_witnesses must be within 1..=20".to_owned());
    }
    Ok(())
}

/// Validate [`ProbeTraceInput`] bounds.
///
/// # Errors
/// Returns a concise validation error string when invalid.
pub fn validate_probe_trace(inp: &ProbeTraceInput) -> Result<(), String> {
    if inp.target_id.trim().is_empty() {
        return Err("target_id cannot be empty".to_owned());
    }
    if inp.sequence.is_empty() {
        return Err("sequence cannot be empty".to_owned());
    }
    if !(1..=10).contains(&inp.repeat_flakiness_check) {
        return Err("repeat_flakiness_check must be within 1..=10".to_owned());
    }
    Ok(())
}

/// Validate [`RefineAbstractionInput`] bounds.
///
/// # Errors
/// Returns a concise validation error string when invalid.
pub fn validate_refine_abstraction(inp: &RefineAbstractionInput) -> Result<(), String> {
    if inp.session_id.trim().is_empty() || inp.action.trim().is_empty() {
        return Err("session_id and action cannot be empty".to_owned());
    }
    if inp.split_predicates.is_empty() {
        return Err("split_predicates cannot be empty".to_owned());
    }
    if !(100..=100_000).contains(&inp.resume_budget) {
        return Err("resume_budget must be within 100..=100000".to_owned());
    }
    Ok(())
}

/// UI entrypoint input: `undocy_open_hub`. All fields optional (`{}` works).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenHubInput {
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub view: Option<String>,
}

/// App-only input: `undocy_app_hub_status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppHubStatusInput {
    /// Optional project slug to force a fresh full static scan before returning hub status.
    #[serde(default)]
    pub rescan_slug: Option<String>,
}

/// Section selector for `undocy_app_project_data`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AppSectionDto {
    #[default]
    Overview,
    Graph,
    Audit,
    Contracts,
    Reports,
}

/// App-only input: `undocy_app_project_data`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppProjectDataInput {
    pub slug: String,
    #[serde(default)]
    pub section: AppSectionDto,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default = "default_page")]
    #[schemars(range(min = 1, max = 10_000))]
    pub page: usize,
    #[serde(default = "default_page_size")]
    #[schemars(range(min = 1, max = 600))]
    pub page_size: usize,
}

const fn default_page() -> usize {
    1
}

const fn default_page_size() -> usize {
    25
}

/// App-only input: `undocy_app_read_report`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppReadReportInput {
    pub slug: String,
    pub name: String,
}

/// App-only input: `undocy_app_read_logs`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppReadLogsInput {
    pub slug: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default = "default_page")]
    #[schemars(range(min = 1, max = 10_000))]
    pub page: usize,
    #[serde(default = "default_log_page_size")]
    #[schemars(range(min = 1, max = 200))]
    pub page_size: usize,
}

const fn default_log_page_size() -> usize {
    50
}

/// App-only input: `undocy_app_add_project`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppAddProjectInput {
    pub path: String,
    #[serde(default = "default_true")]
    pub run_scan: bool,
}

/// App-only input: `undocy_app_pick_folder`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppPickFolderInput {}

/// App-only input: `undocy_app_delete_project`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppDeleteProjectInput {
    pub slug: String,
    pub confirm: bool,
}

/// Persisted UI language override for `undocy_app_save_prefs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppLangDto {
    En,
    Th,
}

/// Persisted UI theme override for `undocy_app_save_prefs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppThemeDto {
    Dark,
    Light,
}

/// Persisted navigation dock layout for `undocy_app_save_prefs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppNavModeDto {
    Expanded,
    Compact,
}

/// Persisted hero counter display style for `undocy_app_save_prefs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppCounterStyleDto {
    Calendar,
    Wheel,
    Odometer,
}

/// Static last-action UI snapshot persisted inside `<hub>/ui_prefs.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppLastStateDto {
    #[serde(default)]
    pub last_view: Option<String>,
    #[serde(default)]
    pub active_tool_id: Option<String>,
    #[serde(default)]
    pub last_slug: Option<String>,
    #[serde(default)]
    pub last_report_subtab: Option<String>,
    #[serde(default)]
    pub home_search: Option<String>,
    #[serde(default)]
    pub audit_cat: Option<String>,
    #[serde(default)]
    pub audit_query: Option<String>,
    #[serde(default)]
    pub contract_cat: Option<String>,
    #[serde(default)]
    pub contract_query: Option<String>,
    #[serde(default)]
    pub logs_query: Option<String>,
    #[serde(default)]
    pub selected_report: Option<String>,
    #[serde(default)]
    pub review_mode: Option<String>,
    #[serde(default)]
    pub review_view_mode: Option<String>,
    #[serde(default)]
    pub review_severity: Option<String>,
    #[serde(default)]
    pub review_query: Option<String>,
    #[serde(default)]
    pub wiring_mode: Option<String>,
    #[serde(default)]
    pub conduit_colorway: Option<String>,
    #[serde(default)]
    pub wiring_node_id: Option<String>,
    #[serde(default)]
    pub wiring_lang: Option<String>,
    #[serde(default)]
    pub wiring_status: Option<String>,
    #[serde(default)]
    pub audit_page: Option<u32>,
    #[serde(default)]
    pub contract_page: Option<u32>,
    #[serde(default)]
    pub logs_page: Option<u32>,
    #[serde(default)]
    pub review_page: Option<u32>,
    #[serde(default)]
    pub review_selected_rule_id: Option<String>,
    #[serde(default)]
    pub expanded_detail_slugs: Option<Vec<String>>,
    #[serde(default)]
    pub music_volume: Option<u8>,
    #[serde(default)]
    pub studio_slug: Option<String>,
    #[serde(default)]
    pub studio_tab: Option<String>,
    #[serde(default)]
    pub studio_heatmap_range: Option<String>,
    #[serde(default)]
    pub studio_file_path: Option<String>,
    #[serde(default)]
    pub studio_file_mode: Option<String>,
    #[serde(default)]
    pub studio_runner_open: Option<bool>,
}

/// App-only input: `undocy_app_save_prefs` (all fields optional; omitted fields keep saved values).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppSavePrefsInput {
    #[serde(default)]
    pub lang: Option<AppLangDto>,
    #[serde(default)]
    pub theme: Option<AppThemeDto>,
    #[serde(default)]
    pub nav_mode: Option<AppNavModeDto>,
    #[serde(default)]
    pub counter_style: Option<AppCounterStyleDto>,
    #[serde(default)]
    pub sfx_enabled: Option<bool>,
    #[serde(default)]
    pub pinned_slugs: Option<Vec<String>>,
    #[serde(default)]
    pub repo_icons: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub repo_banners: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub sort_mode: Option<String>,
    #[serde(default)]
    pub icon_group_order: Option<Vec<String>>,
    #[serde(default)]
    pub show_group_headers: Option<bool>,
    #[serde(default)]
    pub dossier_hover_enabled: Option<bool>,
    #[serde(default)]
    pub studio_theme: Option<String>,
    #[serde(default)]
    pub studio_heatmap: Option<String>,
    #[serde(default)]
    pub studio_motion: Option<String>,
    #[serde(default)]
    pub studio_auto_review: Option<bool>,
    #[serde(default)]
    pub last_state: Option<AppLastStateDto>,
}

/// Review scan mode for `undocy_app_run_review`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppReviewModeDto {
    #[default]
    Deep,
    Pr,
}

/// App-only input: `undocy_app_run_review`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppRunReviewInput {
    pub slug: String,
    #[serde(default)]
    pub mode: AppReviewModeDto,
}

/// Section selector for `undocy_app_review_data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppReviewSectionDto {
    Summary,
    Threads,
    Grouped,
    Hotspots,
    Graph,
}

/// Visual layout variant for `undocy_app_generate_badge`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppBadgeStyleDto {
    #[default]
    Seal,
    Flat,
    Pill,
}

/// Score source driving `undocy_app_generate_badge`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppBadgeScoreSourceDto {
    #[default]
    Review,
    Combined,
}

/// App-only input: `undocy_app_generate_badge`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppGenerateBadgeInput {
    pub slug: String,
    #[serde(default)]
    pub style: AppBadgeStyleDto,
    #[serde(default)]
    pub score_source: AppBadgeScoreSourceDto,
    #[serde(default = "default_true")]
    pub include_paw: bool,
    #[serde(default = "default_true")]
    pub show_digest: bool,
    #[serde(default = "default_true")]
    pub include_html: bool,
    #[serde(default)]
    pub output_dir: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

/// App-only input: `undocy_app_review_data`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppReviewDataInput {
    pub slug: String,
    pub section: AppReviewSectionDto,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default = "default_page")]
    #[schemars(range(min = 1, max = 10_000))]
    pub page: usize,
    #[serde(default = "default_page_size")]
    #[schemars(range(min = 1, max = 200))]
    pub page_size: usize,
}

/// App-only input: `undocy_app_studio_overview` / `undocy_app_studio_pr_list`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioSlugInput {
    pub slug: String,
}

/// App-only input: `undocy_app_studio_commits`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioCommitsInput {
    pub slug: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default = "default_studio_commit_limit")]
    #[schemars(range(min = 1, max = 200))]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
}

const fn default_studio_commit_limit() -> usize {
    50
}

/// Diff source mode for `undocy_app_studio_diff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppStudioDiffModeDto {
    Unstaged,
    Staged,
    Commit,
}

/// App-only input: `undocy_app_studio_diff`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioDiffInput {
    pub slug: String,
    pub mode: AppStudioDiffModeDto,
    #[serde(default)]
    pub sha_a: Option<String>,
    #[serde(default)]
    pub sha_b: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
}

/// App-only input: `undocy_app_studio_pr_create`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioPrCreateInput {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub base_branch: String,
    pub head_branch: String,
}

/// PR state enum DTO for `undocy_app_studio_pr_transition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppStudioPrStateDto {
    Draft,
    Open,
    Reviewing,
    Approved,
    Merged,
    Closed,
}

/// App-only input: `undocy_app_studio_pr_transition`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioPrTransitionInput {
    pub slug: String,
    pub pr_id: String,
    pub next_state: AppStudioPrStateDto,
}

/// App-only input: `undocy_app_studio_pr_comment`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioPrCommentInput {
    pub slug: String,
    pub pr_id: String,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub line: Option<u32>,
    pub body: String,
    #[serde(default)]
    pub author: Option<String>,
}

/// App-only input: `undocy_app_studio_pr_resolve_comment`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioPrResolveCommentInput {
    pub slug: String,
    pub pr_id: String,
    pub comment_id: String,
    pub resolved: bool,
}

/// App-only input: `undocy_app_studio_pr_attach_review`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioPrIdInput {
    pub slug: String,
    pub pr_id: String,
}

/// App-only input: `undocy_app_studio_standup`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioStandupInput {
    pub slug: String,
    #[serde(default)]
    pub date: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub manual_note: Option<String>,
}

/// App-only input: `undocy_app_studio_secret_scan`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioSecretScanInput {
    pub slug: String,
    #[serde(default)]
    pub max_bytes: usize,
}

/// Safe preset selector for `undocy_app_studio_run_cmd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AppStudioCmdPresetDto {
    GitStatus,
    GitDiffStat,
    GitLogOneline,
    CargoCheck,
    CargoTest,
    CargoClippy,
    Pytest,
    RuffCheck,
}

/// App-only input: `undocy_app_studio_run_cmd`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioRunCmdInput {
    pub slug: String,
    pub preset: AppStudioCmdPresetDto,
}

/// App-only input: `undocy_app_studio_run_history`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioRunHistoryInput {
    pub slug: String,
    #[serde(default = "default_page_size")]
    #[schemars(range(min = 1, max = 200))]
    pub limit: usize,
}

/// App-only input: `undocy_app_studio_venv_setup` / `undocy_app_studio_venv_delete`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioVenvConfirmInput {
    pub slug: String,
    pub confirm: bool,
}

/// App-only input: `undocy_app_studio_day_commits`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioDayCommitsInput {
    pub slug: String,
    pub date: String,
    #[serde(default = "default_page_size")]
    #[schemars(range(min = 1, max = 200))]
    pub limit: usize,
}

/// App-only input: `undocy_app_studio_git_init`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioGitInitInput {
    pub slug: String,
    #[serde(default)]
    pub branch: Option<String>,
    pub confirm: bool,
}

/// App-only input: `undocy_app_studio_git_stage`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioGitStageInput {
    pub slug: String,
    #[serde(default)]
    #[schemars(length(max = 512))]
    pub paths: Vec<String>,
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub unstage: bool,
}

/// App-only input: `undocy_app_studio_git_commit`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioGitCommitInput {
    pub slug: String,
    pub message: String,
    pub confirm: bool,
    #[serde(default)]
    pub allow_secrets: bool,
    #[serde(default)]
    pub auto_review: Option<bool>,
}

/// App-only input: `undocy_app_studio_git_branch_create`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioGitBranchCreateInput {
    pub slug: String,
    pub name: String,
    #[serde(default = "default_true_flag")]
    pub checkout: bool,
}

/// App-only input: `undocy_app_studio_git_branch_switch`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioGitBranchSwitchInput {
    pub slug: String,
    pub name: String,
    pub confirm: bool,
}

const fn default_true_flag() -> bool {
    true
}

/// App-only input: `undocy_app_studio_cache_clear`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioCacheClearInput {
    pub slug: String,
    #[serde(default = "default_true_flag")]
    pub clear_heatmap: bool,
    #[serde(default = "default_true_flag")]
    pub clear_secrets: bool,
    #[serde(default)]
    pub clear_runs: bool,
    #[serde(default = "default_true_flag")]
    pub clear_mem_cache: bool,
    #[serde(default)]
    pub sweep_hub_lru: bool,
    pub confirm: bool,
}

/// App-only input: `undocy_app_studio_fs_tree`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioFsTreeInput {
    pub slug: String,
    #[serde(default)]
    pub rel_dir: String,
    #[serde(default)]
    pub show_ignored: bool,
    #[serde(default = "default_fs_max_entries")]
    #[schemars(range(min = 1, max = 1000))]
    pub max_entries: usize,
}

const fn default_fs_max_entries() -> usize {
    400
}

/// App-only input: `undocy_app_studio_fs_read`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioFsReadInput {
    pub slug: String,
    pub rel_path: String,
}

/// App-only input: `undocy_app_studio_fs_write`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppStudioFsWriteInput {
    pub slug: String,
    pub rel_path: String,
    pub content: String,
    pub confirm: bool,
    #[serde(default)]
    pub expected_hash: Option<String>,
}

/// Return the MCP Apps (SEP-1865) UI opener + app-only backend tools.
#[must_use]
pub fn mcp_app_tool_catalog_json() -> Vec<Value> {
    vec![
        json!({
            "name": "undocy_open_hub",
            "title": "Undocy Hub",
            "description": "Open the interactive Undocy Hub MCP App UI in the Antigravity side pane or global view to inspect tracked workspace projects, glowing directional wiring graphs, redacted secret findings, data contracts, and reports.",
            "inputSchema": to_strict_json(schema_for!(OpenHubInput)),
            "_meta": {
                "ui": {
                    "resourceUri": crate::mcp_app::HUB_APP_URI,
                },
                "com.google.antigravity/ui": {
                    "entrypoints": [
                        {
                            "type": "aux_pane",
                            "title": "Undocy Hub",
                            "hideFloatingComposer": true,
                        },
                        {
                            "type": "global",
                            "title": "Undocy Hub",
                        }
                    ]
                }
            }
        }),
        json!({
            "name": "undocy_app_hub_status",
            "description": "App-only: list tracked workspace hub projects and metadata; optionally pass rescan_slug to force a fresh static scan of that project first.",
            "inputSchema": to_strict_json(schema_for!(AppHubStatusInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_project_data",
            "description": "App-only: fetch bounded, secret-redacted IR section data for one project.",
            "inputSchema": to_strict_json(schema_for!(AppProjectDataInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_read_report",
            "description": "App-only: read one bounded .md/.txt report inside the project hub.",
            "inputSchema": to_strict_json(schema_for!(AppReadReportInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_read_logs",
            "description": "App-only: read paginated, newest-first per-project analysis logs from workspaces/<slug>/logs/analysis.jsonl.",
            "inputSchema": to_strict_json(schema_for!(AppReadLogsInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_add_project",
            "description": "App-only: register a local repository directory into the centralized Hub workspace folder and optionally run an initial full static scan so all Hub tabs populate immediately.",
            "inputSchema": to_strict_json(schema_for!(AppAddProjectInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_pick_folder",
            "description": "App-only: open a native Windows folder selection dialog and return the chosen local repository path (or cancelled: true).",
            "inputSchema": to_strict_json(schema_for!(AppPickFolderInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_delete_project",
            "description": "App-only: safely delete one analyzed project folder under workspaces/<slug>/ (including its logs) and remove its registry entry without touching the original source repo.",
            "inputSchema": to_strict_json(schema_for!(AppDeleteProjectInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_save_prefs",
            "description": "App-only: persist MCP App UI profile preferences (lang, theme, nav mode, counter style, SFX toggle, pinned slugs) atomically to workspaces/ui_prefs.json.",
            "inputSchema": to_strict_json(schema_for!(AppSavePrefsInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_run_review",
            "description": "App-only: run the offline pure-Rust undocy-review CLI against a tracked project's original_path and write artifacts into workspaces/<slug>/review/ without touching the target repo.",
            "inputSchema": to_strict_json(schema_for!(AppRunReviewInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_review_data",
            "description": "App-only: read bounded, redacted undocy-review artifacts (summary, threads, grouped, hotspots, graph) from workspaces/<slug>/review/.",
            "inputSchema": to_strict_json(schema_for!(AppReviewDataInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_generate_badge",
            "description": "App-only: generate (or preview via dry_run) a tamper-evident static SVG badge and redacted report bundle (badge.svg, REPORT.md, review_verdict.json, optional review.html, manifest.json) for README linking.",
            "inputSchema": to_strict_json(schema_for!(AppGenerateBadgeInput)),
            "_meta": {
                "ui": {
                    "visibility": ["app"],
                }
            }
        }),
        json!({
            "name": "undocy_app_studio_overview",
            "description": "App-only: inspect local git status, branches, 365-day commit heatmap, and local PR count for one Hub project.",
            "inputSchema": to_strict_json(schema_for!(AppStudioSlugInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_commits",
            "description": "App-only: read paginated local git commits with DAG lanes.",
            "inputSchema": to_strict_json(schema_for!(AppStudioCommitsInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_diff",
            "description": "App-only: read bounded secret-redacted local git diff (unstaged, staged, or commit).",
            "inputSchema": to_strict_json(schema_for!(AppStudioDiffInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_pr_list",
            "description": "App-only: list offline local PRs stored in workspaces/<slug>/studio/prs.json.",
            "inputSchema": to_strict_json(schema_for!(AppStudioSlugInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_pr_create",
            "description": "App-only: create an offline local PR draft with optional bounded diff snapshot.",
            "inputSchema": to_strict_json(schema_for!(AppStudioPrCreateInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_pr_transition",
            "description": "App-only: transition an offline local PR across valid lifecycle states.",
            "inputSchema": to_strict_json(schema_for!(AppStudioPrTransitionInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_pr_comment",
            "description": "App-only: append an inline or general review comment to a local PR.",
            "inputSchema": to_strict_json(schema_for!(AppStudioPrCommentInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_pr_resolve_comment",
            "description": "App-only: resolve or reopen a local PR review comment.",
            "inputSchema": to_strict_json(schema_for!(AppStudioPrResolveCommentInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_pr_attach_review",
            "description": "App-only: run undocy-review PR gate and attach verdict badge to a local PR.",
            "inputSchema": to_strict_json(schema_for!(AppStudioPrIdInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_standup",
            "description": "App-only: generate daily factual standup markdown while preserving manual notes.",
            "inputSchema": to_strict_json(schema_for!(AppStudioStandupInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_secret_scan",
            "description": "App-only: run bounded 64 KiB streaming git-history secret scan returning redacted previews only.",
            "inputSchema": to_strict_json(schema_for!(AppStudioSecretScanInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_run_cmd",
            "description": "App-only: run one allowlisted read-only/test command preset inside the tracked repo.",
            "inputSchema": to_strict_json(schema_for!(AppStudioRunCmdInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_run_history",
            "description": "App-only: read newest-first safe command runner history from workspaces/<slug>/studio/command_runs.jsonl.",
            "inputSchema": to_strict_json(schema_for!(AppStudioRunHistoryInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_venv_status",
            "description": "App-only: inspect system Python and isolated Studio/repo .venv readiness for pytest.",
            "inputSchema": to_strict_json(schema_for!(AppStudioSlugInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_venv_setup",
            "description": "App-only: create isolated workspaces/<slug>/studio/venv/ and install strictly pytest (requires confirm: true).",
            "inputSchema": to_strict_json(schema_for!(AppStudioVenvConfirmInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_venv_delete",
            "description": "App-only: remove isolated workspaces/<slug>/studio/venv/ without touching the user repository (requires confirm: true).",
            "inputSchema": to_strict_json(schema_for!(AppStudioVenvConfirmInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_day_commits",
            "description": "App-only: list full commits authored on a single YYYY-MM-DD heatmap day.",
            "inputSchema": to_strict_json(schema_for!(AppStudioDayCommitsInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_git_init",
            "description": "App-only: initialize a local Git repository (git init -b <branch>) inside the tracked project folder (requires confirm: true).",
            "inputSchema": to_strict_json(schema_for!(AppStudioGitInitInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_git_stage",
            "description": "App-only: stage or unstage validated repo-relative paths inside the tracked Git repository.",
            "inputSchema": to_strict_json(schema_for!(AppStudioGitStageInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_git_commit",
            "description": "App-only: create a local Git commit from staged files (secret-checked, confirm-gated) and optionally run undocy-review attached to matching PRs.",
            "inputSchema": to_strict_json(schema_for!(AppStudioGitCommitInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_git_branch_create",
            "description": "App-only: create a new local Git branch (optionally checking it out).",
            "inputSchema": to_strict_json(schema_for!(AppStudioGitBranchCreateInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_git_branch_switch",
            "description": "App-only: safely switch to an existing local Git branch without forcing or discarding changes (requires confirm: true).",
            "inputSchema": to_strict_json(schema_for!(AppStudioGitBranchSwitchInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_cache_info",
            "description": "App-only: inspect exact paths and byte sizes of Studio caches under workspaces/<slug>/studio/.",
            "inputSchema": to_strict_json(schema_for!(AppStudioSlugInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_cache_clear",
            "description": "App-only: remove selected regenerable Studio cache files (requires confirm: true; preserves PRs and notes).",
            "inputSchema": to_strict_json(schema_for!(AppStudioCacheClearInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_fs_tree",
            "description": "App-only: list direct children inside a tracked repository directory (symlink-safe, Windows Explorer order).",
            "inputSchema": to_strict_json(schema_for!(AppStudioFsTreeInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_fs_read",
            "description": "App-only: read up to 256 KiB of a regular file inside a tracked repository (binary detection, symlink-safe).",
            "inputSchema": to_strict_json(schema_for!(AppStudioFsReadInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_fs_write",
            "description": "App-only: atomically save UTF-8 text into a file inside a tracked repository (requires confirm: true; stores bounded pre-save undo snapshot inside Hub studio/edit_history/).",
            "inputSchema": to_strict_json(schema_for!(AppStudioFsWriteInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
        json!({
            "name": "undocy_app_studio_fs_history",
            "description": "App-only: list up to 10 recent pre-save edit snapshots for a file stored inside Hub studio/edit_history/.",
            "inputSchema": to_strict_json(schema_for!(AppStudioFsReadInput)),
            "_meta": { "ui": { "visibility": ["app"] } }
        }),
    ]
}

/// Validate [`ImpactAnalysisInput`] bounds.
///
/// # Errors
/// Returns a concise validation error string when invalid.
pub fn validate_impact_analysis(inp: &ImpactAnalysisInput) -> Result<(), String> {
    if inp.target.trim().is_empty() {
        return Err("target cannot be empty".to_owned());
    }
    if !(1..=10).contains(&inp.max_depth) {
        return Err("max_depth must be within 1..=10".to_owned());
    }
    Ok(())
}

/// Validate `focus_path` against path traversal before passing to wiring/report renderers.
///
/// # Errors
/// Returns a concise validation error string on traversal or drive syntax.
pub fn validate_focus_path(focus_path: Option<&str>) -> Result<(), String> {
    if let Some(fp) = focus_path {
        let trimmed = fp.trim();
        if !trimmed.is_empty() {
            undocy_discover::validate_safe_rel_path(trimmed).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Validate [`OpenHubInput`] optional `slug` and `view` against strict allowlists.
///
/// # Errors
/// Returns a concise validation error string when a non-empty `slug` or `view` is invalid.
pub fn validate_open_hub(inp: &OpenHubInput) -> Result<(), String> {
    if let Some(raw_slug) = inp.slug.as_deref() {
        let trimmed = raw_slug.trim();
        if !trimmed.is_empty() && !crate::mcp_app::is_safe_app_slug(trimmed) {
            return Err("slug must be a valid hub project identifier".to_owned());
        }
    }
    if let Some(raw_view) = inp.view.as_deref() {
        let trimmed = raw_view.trim();
        if !trimmed.is_empty() && !crate::mcp_app::is_allowed_hub_view(trimmed) {
            return Err(format!(
                "view must be one of: {}",
                crate::mcp_app::ALLOWED_HUB_VIEWS.join(", ")
            ));
        }
    }
    Ok(())
}

fn validate_range(name: &str, value: usize, min: usize, max: usize) -> Result<(), String> {
    if !(min..=max).contains(&value) {
        return Err(format!("{name} must be within {min}..={max}"));
    }
    Ok(())
}

/// Validate [`AppProjectDataInput`] numeric bounds matching its JSON schema.
///
/// # Errors
/// Returns a concise validation error string when `page` or `page_size` is out of range.
pub fn validate_app_project_data(inp: &AppProjectDataInput) -> Result<(), String> {
    validate_range("page", inp.page, 1, 10_000)?;
    validate_range("page_size", inp.page_size, 1, 600)
}

/// Validate [`AppReadLogsInput`] numeric bounds matching its JSON schema.
///
/// # Errors
/// Returns a concise validation error string when `page` or `page_size` is out of range.
pub fn validate_app_read_logs(inp: &AppReadLogsInput) -> Result<(), String> {
    validate_range("page", inp.page, 1, 10_000)?;
    validate_range("page_size", inp.page_size, 1, 200)
}

/// Validate [`AppReviewDataInput`] numeric bounds matching its JSON schema.
///
/// # Errors
/// Returns a concise validation error string when `page` or `page_size` is out of range.
pub fn validate_app_review_data(inp: &AppReviewDataInput) -> Result<(), String> {
    validate_range("page", inp.page, 1, 10_000)?;
    validate_range("page_size", inp.page_size, 1, 200)
}

/// Validate [`AppStudioCommitsInput`] numeric bounds matching its JSON schema.
///
/// # Errors
/// Returns a concise validation error string when `limit` is out of range.
pub fn validate_app_studio_commits(inp: &AppStudioCommitsInput) -> Result<(), String> {
    validate_range("limit", inp.limit, 1, 200)
}

/// Validate [`AppStudioRunHistoryInput`] numeric bounds matching its JSON schema.
///
/// # Errors
/// Returns a concise validation error string when `limit` is out of range.
pub fn validate_app_studio_run_history(inp: &AppStudioRunHistoryInput) -> Result<(), String> {
    validate_range("limit", inp.limit, 1, 200)
}

/// Validate [`AppStudioDayCommitsInput`] numeric bounds matching its JSON schema.
///
/// # Errors
/// Returns a concise validation error string when `limit` is out of range.
pub fn validate_app_studio_day_commits(inp: &AppStudioDayCommitsInput) -> Result<(), String> {
    validate_range("limit", inp.limit, 1, 200)
}

/// Validate [`AppStudioFsTreeInput`] numeric bounds matching its JSON schema.
///
/// # Errors
/// Returns a concise validation error string when `max_entries` is out of range.
pub fn validate_app_studio_fs_tree(inp: &AppStudioFsTreeInput) -> Result<(), String> {
    validate_range("max_entries", inp.max_entries, 1, 1_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_13_tool_schemas_enforce_additional_properties_false() {
        let catalog = tool_catalog_json();
        assert_eq!(catalog.len(), 13);
        for tool in catalog {
            let name = tool["name"].as_str().expect("tool name");
            let schema = &tool["inputSchema"];
            assert_eq!(
                schema.get("additionalProperties").and_then(Value::as_bool),
                Some(false),
                "tool '{name}' missing additionalProperties: false"
            );
        }
    }
}
