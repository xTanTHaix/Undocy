//! MCP tool definitions, runtime schema validation, and read-only handlers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ur_clones::filter_clone_clusters;
use ur_core::{
    JsonValue, Pillar, RedactionConfig, ScoringConfig, Severity, glob_match, normalize_rel_path,
    to_json_string,
};
use ur_dossier::get_dossier;
use ur_poc::synthesize_poc;
use ur_redact::{redact_finding, redact_poc, redact_text};
use ur_verdict::{ProveContext, prove_fix, what_if_fix};

use crate::codec::{
    clone_cluster_to_json, cycle_to_json, dossier_to_json, finding_to_json, hotspot_to_json, obj,
    opt_str, pillar_score_to_json, poc_to_json, prove_report_to_json, u32_to_json, usize_to_json,
    what_if_to_json,
};
use crate::workspace::{
    FILE_GRAPH, FILE_THREADS, FILE_VERDICT, WorkspaceError, load_findings, load_graph,
    load_hotspots_optional, load_optional_meta, load_verdict, resolve_review_dir,
};

/// Default and clamped limits for `ur_query_findings` and `ur_clone_clusters`.
const DEFAULT_FINDINGS_LIMIT: usize = 20;
const DEFAULT_CLONES_LIMIT: usize = 15;
const MIN_LIMIT: usize = 1;
const MAX_LIMIT: usize = 200;
const DEFAULT_MIN_SIMILARITY: f64 = 0.85;
const TOP_HOTSPOTS_COUNT: usize = 10;

/// Canonical list of all 9 read-only MCP tools in deterministic order.
pub const TOOL_NAMES: [&str; 9] = [
    "ur_health_summary",
    "ur_query_findings",
    "ur_trace_taint",
    "ur_explain_cycle",
    "ur_what_if_fix",
    "ur_prove_fix",
    "ur_clone_clusters",
    "ur_get_dossier",
    "ur_synthesize_poc",
];

/// Outcome of dispatching a single `tools/call` request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CallOutcome {
    /// Successful or domain-error MCP tool response wrapped in `content` + `isError`.
    Content {
        redacted_json: String,
        is_error: bool,
    },
    /// Protocol-level invalid tool name or parameter validation failure (`-32602`).
    InvalidParams(String),
}

/// Returns the JSON array describing all 9 tools for `tools/list`.
pub(crate) fn list_tools_json() -> JsonValue {
    JsonValue::Array(vec![
        tool_def(
            "ur_health_summary",
            "Return the review verdict summary, 5 pillar scores, raw/final scores, critical cap metadata, counts, degraded notes, and top 10 churn-complexity hotspots.",
            obj([(
                "workspace",
                prop_str(
                    "Optional path to a directory containing review_verdict.json or a Hub project root containing review/review_verdict.json. Defaults to UNDOCY_WORKSPACE_HOME.",
                ),
            )]),
            &[],
        ),
        tool_def(
            "ur_query_findings",
            "Query findings from review_threads.jsonl filtered by optional pillar, severity, and file_glob, sorted by severity descending then location, and redacted before returning.",
            obj([
                (
                    "workspace",
                    prop_str(
                        "Optional path to a review directory or Hub project root. Defaults to UNDOCY_WORKSPACE_HOME.",
                    ),
                ),
                (
                    "pillar",
                    prop_str(
                        "Optional pillar filter: security, correctness, architecture, complexity, or hygiene.",
                    ),
                ),
                (
                    "severity",
                    prop_str("Optional severity filter: critical, high, medium, low, or info."),
                ),
                (
                    "file_glob",
                    prop_str(
                        "Optional glob pattern matched against normalized relative file paths.",
                    ),
                ),
                (
                    "limit",
                    prop_int(
                        "Maximum number of findings to return (default 20, clamped to 1..=200).",
                        MIN_LIMIT as i64,
                        MAX_LIMIT as i64,
                    ),
                ),
            ]),
            &[],
        ),
        tool_def(
            "ur_trace_taint",
            "Return the full taint propagation trace for a finding fingerprint in review_threads.jsonl, or a clean note if the finding is absent or has no taint trace.",
            obj([
                (
                    "workspace",
                    prop_str(
                        "Optional path to a review directory or Hub project root. Defaults to UNDOCY_WORKSPACE_HOME.",
                    ),
                ),
                (
                    "fingerprint",
                    prop_str("Exact finding fingerprint from review_threads.jsonl."),
                ),
            ]),
            &["fingerprint"],
        ),
        tool_def(
            "ur_explain_cycle",
            "Explain a dependency cycle (case-insensitive scc_id) from review_graph.json including nodes, edges, recommended cut edge, and related layer violations.",
            obj([
                (
                    "workspace",
                    prop_str(
                        "Optional path to a review directory or Hub project root. Defaults to UNDOCY_WORKSPACE_HOME.",
                    ),
                ),
                (
                    "scc_id",
                    prop_str("Cycle identifier such as C1 (matched case-insensitively)."),
                ),
            ]),
            &["scc_id"],
        ),
        tool_def(
            "ur_what_if_fix",
            "Simulate the projected score, delta points, verdict change, and critical-cap unlock after resolving the specified finding fingerprints.",
            obj([
                (
                    "workspace",
                    prop_str(
                        "Optional path to a review directory or Hub project root. Defaults to UNDOCY_WORKSPACE_HOME.",
                    ),
                ),
                (
                    "fingerprints",
                    prop_str_array("Finding fingerprints assumed to be resolved."),
                ),
            ]),
            &["fingerprints"],
        ),
        tool_def(
            "ur_prove_fix",
            "Verify whether target finding fingerprints were genuinely fixed between before_dir and after_dir snapshots using anti-cheat checks.",
            obj([
                (
                    "before_dir",
                    prop_str(
                        "Path to the baseline review directory or Hub project root containing review_threads.jsonl.",
                    ),
                ),
                (
                    "after_dir",
                    prop_str(
                        "Path to the post-fix review directory or Hub project root containing review_threads.jsonl.",
                    ),
                ),
                (
                    "fingerprints",
                    prop_str_array("Target finding fingerprints to verify."),
                ),
            ]),
            &["before_dir", "after_dir", "fingerprints"],
        ),
        tool_def(
            "ur_clone_clusters",
            "Return structural code-clone clusters from review_graph.json filtered by min_similarity (default 0.85) and capped at limit (default 15, clamped to 1..=200).",
            obj([
                (
                    "workspace",
                    prop_str(
                        "Optional path to a review directory or Hub project root. Defaults to UNDOCY_WORKSPACE_HOME.",
                    ),
                ),
                (
                    "min_similarity",
                    prop_num(
                        "Minimum Jaccard similarity threshold in 0.0..=1.0 (default 0.85).",
                        0.0,
                        1.0,
                    ),
                ),
                (
                    "limit",
                    prop_int(
                        "Maximum number of clone clusters to return (default 15, clamped to 1..=200).",
                        MIN_LIMIT as i64,
                        MAX_LIMIT as i64,
                    ),
                ),
            ]),
            &[],
        ),
        tool_def(
            "ur_get_dossier",
            "Return the full pedagogical dossier entry (root cause, blast radius, real-world casualties, safe fix pattern, and references) for a rule_id.",
            obj([(
                "rule_id",
                prop_str("Rule identifier such as SEC-SQLI-001 or PAT-PY-EVAL."),
            )]),
            &["rule_id"],
        ),
        tool_def(
            "ur_synthesize_poc",
            "Synthesize a deterministic, read-only, redacted PoC witness template for (file_path, rule_id, line). Never executes generated code.",
            obj([
                (
                    "file_path",
                    prop_str(
                        "Target workspace-relative source file path (no '..', absolute paths, drive letters, or null bytes).",
                    ),
                ),
                (
                    "rule_id",
                    prop_str("Rule identifier to synthesize a witness for."),
                ),
                (
                    "line",
                    prop_int_min(
                        "1-indexed source line number (0 permitted for synthetic anchors).",
                        0,
                    ),
                ),
            ]),
            &["file_path", "rule_id", "line"],
        ),
    ])
}

/// Validates and executes one named MCP tool, redacting every emitted byte.
pub(crate) fn call_tool(
    name: &str,
    args: &BTreeMap<String, JsonValue>,
    default_home: Option<&Path>,
    redaction_cfg: &RedactionConfig,
) -> CallOutcome {
    let result = match name {
        "ur_health_summary" => handle_health_summary(args, default_home),
        "ur_query_findings" => handle_query_findings(args, default_home, redaction_cfg),
        "ur_trace_taint" => handle_trace_taint(args, default_home, redaction_cfg),
        "ur_explain_cycle" => handle_explain_cycle(args, default_home),
        "ur_what_if_fix" => handle_what_if_fix(args, default_home),
        "ur_prove_fix" => handle_prove_fix(args),
        "ur_clone_clusters" => handle_clone_clusters(args, default_home),
        "ur_get_dossier" => handle_get_dossier(args),
        "ur_synthesize_poc" => handle_synthesize_poc(args, redaction_cfg),
        _ => return CallOutcome::InvalidParams(format!("unknown tool '{name}'")),
    };

    match result {
        Ok(value) => finalize_content(value, false, redaction_cfg),
        Err(ToolExecError::InvalidParams(msg)) => CallOutcome::InvalidParams(msg),
        Err(ToolExecError::Workspace(WorkspaceError::NotFound(msg))) => {
            let payload = obj([
                ("code", JsonValue::Int(-32001)),
                ("error", JsonValue::Str(msg)),
                (
                    "hint",
                    JsonValue::Str(
                        "Run `undocy-review scan` to generate review artifacts.".to_owned(),
                    ),
                ),
            ]);
            finalize_content(payload, true, redaction_cfg)
        }
        Err(ToolExecError::Workspace(WorkspaceError::Invalid(msg))) => {
            let payload = obj([("error", JsonValue::Str(msg))]);
            finalize_content(payload, true, redaction_cfg)
        }
        Err(ToolExecError::ToolError(payload)) => finalize_content(payload, true, redaction_cfg),
    }
}

enum ToolExecError {
    InvalidParams(String),
    Workspace(WorkspaceError),
    ToolError(JsonValue),
}

impl From<WorkspaceError> for ToolExecError {
    fn from(err: WorkspaceError) -> Self {
        Self::Workspace(err)
    }
}

fn finalize_content(
    mut value: JsonValue,
    is_error: bool,
    redaction_cfg: &RedactionConfig,
) -> CallOutcome {
    // Redact raw string values before JSON escaping so quotes/backslashes inside secrets
    // cannot split tokens across JSON escape boundaries, then re-run redact_text over the
    // final serialized payload as a fail-closed airlock.
    redact_json_strings_in_place(&mut value, redaction_cfg);
    let serialized = to_json_string(&value);
    let redacted = redact_text(&serialized, redaction_cfg).text;
    CallOutcome::Content {
        redacted_json: redacted,
        is_error,
    }
}

fn redact_json_strings_in_place(value: &mut JsonValue, cfg: &RedactionConfig) {
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        match current {
            JsonValue::Str(s) => {
                let res = redact_text(s, cfg);
                if res.redaction_count > 0 {
                    *s = res.text;
                }
            }
            JsonValue::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            JsonValue::Object(map) => {
                for v in map.values_mut() {
                    stack.push(v);
                }
            }
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Float(_) => {}
        }
    }
}

fn handle_health_summary(
    args: &BTreeMap<String, JsonValue>,
    default_home: Option<&Path>,
) -> Result<JsonValue, ToolExecError> {
    validate_allowed_keys(args, &["workspace"])?;
    let ws = optional_string(args, "workspace")?;
    let review_dir = resolve_review_dir(ws.as_deref(), default_home, FILE_VERDICT)?;

    let verdict = load_verdict(&review_dir)?;
    let mut hotspots = load_hotspots_optional(&review_dir)?;
    let total_recorded = hotspots.len();
    hotspots.sort_by(|a, b| {
        b.hotspot_index
            .cmp(&a.hotspot_index)
            .then_with(|| a.file.cmp(&b.file))
    });
    let top_hotspots: Vec<JsonValue> = hotspots
        .iter()
        .take(TOP_HOTSPOTS_COUNT)
        .map(hotspot_to_json)
        .collect();

    let pillars = verdict.pillars.iter().map(pillar_score_to_json).collect();
    let by_severity = verdict
        .by_severity
        .iter()
        .map(|(k, &v)| (k.clone(), usize_to_json(v)))
        .collect::<BTreeMap<_, _>>();
    let degraded_notes = verdict
        .degraded_notes
        .iter()
        .cloned()
        .map(JsonValue::Str)
        .collect();

    let counts = obj([
        ("findings", usize_to_json(verdict.findings_count)),
        ("critical", usize_to_json(verdict.critical_count)),
        ("hotspots", usize_to_json(verdict.hotspots_count)),
        ("cycles", usize_to_json(verdict.cycles_count)),
        ("clones", usize_to_json(verdict.clones_count)),
        (
            "layer_violations",
            usize_to_json(verdict.layer_violations_count),
        ),
    ]);
    let hotspots_summary = obj([
        ("returned", usize_to_json(top_hotspots.len())),
        ("total_recorded", usize_to_json(total_recorded)),
    ]);

    Ok(obj([
        (
            "workspace",
            JsonValue::Str(review_dir.display().to_string()),
        ),
        ("schema_version", JsonValue::Str(verdict.schema_version)),
        ("tool_version", JsonValue::Str(verdict.tool_version)),
        ("repo_name", JsonValue::Str(verdict.repo_name)),
        (
            "timestamp_rfc3339",
            JsonValue::Str(verdict.timestamp_rfc3339),
        ),
        ("sloc", usize_to_json(verdict.sloc)),
        ("files_scanned", usize_to_json(verdict.files_scanned)),
        ("pillars", JsonValue::Array(pillars)),
        ("raw_score", JsonValue::Float(verdict.raw_score)),
        ("final_score", u32_to_json(verdict.final_score)),
        ("cap_applied", u32_to_json(verdict.cap_applied)),
        ("critical_count", usize_to_json(verdict.critical_count)),
        ("cap_reason", opt_str(verdict.cap_reason.as_deref())),
        ("verdict", JsonValue::Str(verdict.verdict)),
        ("by_severity", JsonValue::Object(by_severity)),
        ("counts", counts),
        ("hotspots", JsonValue::Array(top_hotspots)),
        ("hotspots_summary", hotspots_summary),
        ("degraded_notes", JsonValue::Array(degraded_notes)),
    ]))
}

fn handle_query_findings(
    args: &BTreeMap<String, JsonValue>,
    default_home: Option<&Path>,
    redaction_cfg: &RedactionConfig,
) -> Result<JsonValue, ToolExecError> {
    validate_allowed_keys(
        args,
        &["workspace", "pillar", "severity", "file_glob", "limit"],
    )?;
    let ws = optional_string(args, "workspace")?;
    let pillar_filter = match optional_string(args, "pillar")? {
        Some(raw) => Some(Pillar::from_str_loose(&raw).ok_or_else(|| {
            ToolExecError::InvalidParams(format!(
                "invalid pillar '{raw}'; expected security, correctness, architecture, complexity, or hygiene"
            ))
        })?),
        None => None,
    };
    let severity_filter = match optional_string(args, "severity")? {
        Some(raw) => Some(Severity::from_str_loose(&raw).ok_or_else(|| {
            ToolExecError::InvalidParams(format!(
                "invalid severity '{raw}'; expected critical, high, medium, low, or info"
            ))
        })?),
        None => None,
    };
    let file_glob = optional_string(args, "file_glob")?;
    let limit = optional_clamped_limit(args, "limit", DEFAULT_FINDINGS_LIMIT)?;

    let review_dir = resolve_review_dir(ws.as_deref(), default_home, FILE_THREADS)?;
    let findings = load_findings(&review_dir)?;

    let mut matched: Vec<_> = findings
        .into_iter()
        .filter(|f| pillar_filter.is_none_or(|p| f.pillar == p))
        .filter(|f| severity_filter.is_none_or(|s| f.severity == s))
        .filter(|f| {
            file_glob
                .as_deref()
                .is_none_or(|pat| glob_match(pat, &normalize_rel_path(&f.span.file)))
        })
        .collect();

    matched.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.span.file.cmp(&b.span.file))
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    let total_matched = matched.len();
    let mut selected: Vec<_> = matched.into_iter().take(limit).collect();
    for finding in &mut selected {
        let _ = redact_finding(finding, redaction_cfg);
    }
    let items: Vec<JsonValue> = selected.iter().map(finding_to_json).collect();

    Ok(obj([
        ("total_matched", usize_to_json(total_matched)),
        ("returned", usize_to_json(items.len())),
        ("limit", usize_to_json(limit)),
        ("findings", JsonValue::Array(items)),
    ]))
}

fn handle_trace_taint(
    args: &BTreeMap<String, JsonValue>,
    default_home: Option<&Path>,
    redaction_cfg: &RedactionConfig,
) -> Result<JsonValue, ToolExecError> {
    validate_allowed_keys(args, &["workspace", "fingerprint"])?;
    let ws = optional_string(args, "workspace")?;
    let fp = required_nonempty_string(args, "fingerprint")?;
    let target = fp.trim();

    let review_dir = resolve_review_dir(ws.as_deref(), default_home, FILE_THREADS)?;
    let findings = load_findings(&review_dir)?;

    let Some(mut finding) = findings.into_iter().find(|f| f.fingerprint == target) else {
        return Ok(obj([
            ("found", JsonValue::Bool(false)),
            ("fingerprint", JsonValue::Str(target.to_owned())),
            ("has_taint_trace", JsonValue::Bool(false)),
            ("taint_trace", JsonValue::Null),
            (
                "note",
                JsonValue::Str("No finding matched the requested fingerprint.".to_owned()),
            ),
        ]));
    };

    let _ = redact_finding(&mut finding, redaction_cfg);
    match &finding.taint_trace {
        Some(trace) => Ok(obj([
            ("found", JsonValue::Bool(true)),
            ("fingerprint", JsonValue::Str(finding.fingerprint)),
            ("rule_id", JsonValue::Str(finding.rule_id)),
            ("pillar", JsonValue::Str(finding.pillar.as_str().to_owned())),
            (
                "severity",
                JsonValue::Str(finding.severity.as_str().to_owned()),
            ),
            ("title", JsonValue::Str(finding.title)),
            ("message", JsonValue::Str(finding.message)),
            ("span", crate::codec::span_to_json(&finding.span)),
            ("has_taint_trace", JsonValue::Bool(true)),
            ("taint_trace", crate::codec::taint_trace_to_json(trace)),
            ("note", JsonValue::Null),
        ])),
        None => Ok(obj([
            ("found", JsonValue::Bool(true)),
            ("fingerprint", JsonValue::Str(finding.fingerprint)),
            ("rule_id", JsonValue::Str(finding.rule_id)),
            ("pillar", JsonValue::Str(finding.pillar.as_str().to_owned())),
            (
                "severity",
                JsonValue::Str(finding.severity.as_str().to_owned()),
            ),
            ("title", JsonValue::Str(finding.title)),
            ("message", JsonValue::Str(finding.message)),
            ("span", crate::codec::span_to_json(&finding.span)),
            ("has_taint_trace", JsonValue::Bool(false)),
            ("taint_trace", JsonValue::Null),
            (
                "note",
                JsonValue::Str("Finding has no taint trace.".to_owned()),
            ),
        ])),
    }
}

fn handle_explain_cycle(
    args: &BTreeMap<String, JsonValue>,
    default_home: Option<&Path>,
) -> Result<JsonValue, ToolExecError> {
    validate_allowed_keys(args, &["workspace", "scc_id"])?;
    let ws = optional_string(args, "workspace")?;
    let scc_id = required_nonempty_string(args, "scc_id")?;
    let target = scc_id.trim();

    let review_dir = resolve_review_dir(ws.as_deref(), default_home, FILE_GRAPH)?;
    let graph = load_graph(&review_dir)?;

    let Some(cycle) = graph
        .cycles
        .iter()
        .find(|c| c.scc_id.eq_ignore_ascii_case(target))
    else {
        let mut available: Vec<String> = graph.cycles.iter().map(|c| c.scc_id.clone()).collect();
        available.sort();
        return Err(ToolExecError::ToolError(obj([
            (
                "error",
                JsonValue::Str(format!(
                    "Cycle '{target}' was not found in review_graph.json."
                )),
            ),
            (
                "available_scc_ids",
                JsonValue::Array(available.into_iter().map(JsonValue::Str).collect()),
            ),
        ])));
    };

    let node_set: BTreeSet<String> = cycle.nodes.iter().map(|n| normalize_rel_path(n)).collect();
    let mut related: Vec<_> = graph
        .layer_violations
        .iter()
        .filter(|v| {
            node_set.contains(&normalize_rel_path(&v.from_file))
                || node_set.contains(&normalize_rel_path(&v.to_file))
        })
        .cloned()
        .collect();
    related.sort_by(|a, b| {
        a.from_file
            .cmp(&b.from_file)
            .then_with(|| a.to_file.cmp(&b.to_file))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
    });

    Ok(cycle_to_json(cycle, &related))
}

fn handle_what_if_fix(
    args: &BTreeMap<String, JsonValue>,
    default_home: Option<&Path>,
) -> Result<JsonValue, ToolExecError> {
    validate_allowed_keys(args, &["workspace", "fingerprints"])?;
    let ws = optional_string(args, "workspace")?;
    let fingerprints = required_string_array(args, "fingerprints")?;

    let review_dir = resolve_review_dir(ws.as_deref(), default_home, FILE_VERDICT)?;
    let verdict = load_verdict(&review_dir)?;
    let findings = load_findings(&review_dir)?;

    let result = what_if_fix(
        &findings,
        verdict.sloc,
        &fingerprints,
        &ScoringConfig::default(),
    );
    Ok(what_if_to_json(&result))
}

fn handle_prove_fix(args: &BTreeMap<String, JsonValue>) -> Result<JsonValue, ToolExecError> {
    validate_allowed_keys(args, &["before_dir", "after_dir", "fingerprints"])?;
    let before_arg = required_nonempty_string(args, "before_dir")?;
    let after_arg = required_nonempty_string(args, "after_dir")?;
    let fingerprints = required_string_array(args, "fingerprints")?;

    let before_dir = resolve_review_dir(Some(&before_arg), None, FILE_THREADS)?;
    let after_dir = resolve_review_dir(Some(&after_arg), None, FILE_THREADS)?;

    let before_findings = load_findings(&before_dir)?;
    let after_findings = load_findings(&after_dir)?;
    let before_meta = load_optional_meta(&before_dir)?;
    let after_meta = load_optional_meta(&after_dir)?;

    let before_test_count = before_meta.test_count.unwrap_or(0);
    let after_test_count = after_meta.test_count.unwrap_or(0);
    let before_assert_count = before_meta.assert_count.unwrap_or(0);
    let after_assert_count = after_meta.assert_count.unwrap_or(0);

    let ctx = ProveContext {
        before_findings,
        after_findings,
        before_suppressions: before_meta.suppressions.unwrap_or_default(),
        after_suppressions: after_meta.suppressions.unwrap_or_default(),
        before_test_count,
        after_test_count,
        before_assert_count,
        after_assert_count,
    };

    let report = prove_fix(&ctx, &fingerprints);
    Ok(prove_report_to_json(
        &report,
        before_test_count,
        after_test_count,
        before_assert_count,
        after_assert_count,
    ))
}

fn handle_clone_clusters(
    args: &BTreeMap<String, JsonValue>,
    default_home: Option<&Path>,
) -> Result<JsonValue, ToolExecError> {
    validate_allowed_keys(args, &["workspace", "min_similarity", "limit"])?;
    let ws = optional_string(args, "workspace")?;
    let min_similarity = match args.get("min_similarity") {
        None => DEFAULT_MIN_SIMILARITY,
        Some(v) => {
            let sim = v.as_f64().ok_or_else(|| {
                ToolExecError::InvalidParams(
                    "parameter 'min_similarity' must be a number in 0.0..=1.0".to_owned(),
                )
            })?;
            if !sim.is_finite() || !(0.0..=1.0).contains(&sim) {
                return Err(ToolExecError::InvalidParams(
                    "parameter 'min_similarity' must be a finite number in 0.0..=1.0".to_owned(),
                ));
            }
            sim
        }
    };
    let limit = optional_clamped_limit(args, "limit", DEFAULT_CLONES_LIMIT)?;

    let review_dir = resolve_review_dir(ws.as_deref(), default_home, FILE_GRAPH)?;
    let graph = load_graph(&review_dir)?;
    let total_clusters = graph.clones.len();
    let filtered = filter_clone_clusters(&graph.clones, min_similarity, limit);
    let items: Vec<JsonValue> = filtered.iter().map(clone_cluster_to_json).collect();

    Ok(obj([
        ("total_clusters", usize_to_json(total_clusters)),
        ("returned", usize_to_json(items.len())),
        ("min_similarity", JsonValue::Float(min_similarity)),
        ("limit", usize_to_json(limit)),
        ("clusters", JsonValue::Array(items)),
    ]))
}

fn handle_get_dossier(args: &BTreeMap<String, JsonValue>) -> Result<JsonValue, ToolExecError> {
    validate_allowed_keys(args, &["rule_id"])?;
    let rule_id = required_nonempty_string(args, "rule_id")?;
    match get_dossier(&rule_id) {
        Some(entry) => Ok(dossier_to_json(&entry)),
        None => Err(ToolExecError::ToolError(obj([(
            "error",
            JsonValue::Str(format!("Unknown rule_id '{rule_id}'.")),
        )]))),
    }
}

fn handle_synthesize_poc(
    args: &BTreeMap<String, JsonValue>,
    redaction_cfg: &RedactionConfig,
) -> Result<JsonValue, ToolExecError> {
    validate_allowed_keys(args, &["file_path", "rule_id", "line"])?;
    let file_path = validate_safe_rel_file_path(&required_nonempty_string(args, "file_path")?)?;
    let rule_id = required_nonempty_string(args, "rule_id")?;
    let line = required_u32(args, "line")?;

    let mut witness = synthesize_poc(&file_path, &rule_id, line);
    let _ = redact_poc(&mut witness, redaction_cfg);
    Ok(poc_to_json(&witness))
}

/// Validates that `raw` is a safe workspace-relative path without traversal (`..`),
/// absolute prefixes, Windows drive letters / colons (ADS), or control/null bytes.
fn validate_safe_rel_file_path(raw: &str) -> Result<String, ToolExecError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ToolExecError::InvalidParams(
            "parameter 'file_path' must not be empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(ToolExecError::InvalidParams(
            "parameter 'file_path' must not contain null or control characters".to_owned(),
        ));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(ToolExecError::InvalidParams(
            "parameter 'file_path' must be relative, not absolute".to_owned(),
        ));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ToolExecError::InvalidParams(
            "parameter 'file_path' must not include a drive letter".to_owned(),
        ));
    }
    if trimmed.contains(':') {
        return Err(ToolExecError::InvalidParams(
            "parameter 'file_path' must not contain ':'".to_owned(),
        ));
    }
    let normalized = trimmed.replace('\\', "/");
    for seg in normalized.split('/') {
        if seg == ".." {
            return Err(ToolExecError::InvalidParams(
                "parameter 'file_path' must not contain path traversal ('..')".to_owned(),
            ));
        }
    }
    Ok(normalized)
}

fn validate_allowed_keys(
    args: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
) -> Result<(), ToolExecError> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ToolExecError::InvalidParams(format!(
                "unexpected parameter '{key}' (additionalProperties is false)"
            )));
        }
    }
    Ok(())
}

fn optional_string(
    args: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<String>, ToolExecError> {
    match args.get(key) {
        None => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ToolExecError::InvalidParams(format!(
            "parameter '{key}' must be a string"
        ))),
    }
}

fn required_nonempty_string(
    args: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<String, ToolExecError> {
    match args.get(key) {
        Some(JsonValue::Str(s)) if !s.trim().is_empty() => Ok(s.clone()),
        Some(JsonValue::Str(_)) => Err(ToolExecError::InvalidParams(format!(
            "parameter '{key}' must not be empty"
        ))),
        Some(_) => Err(ToolExecError::InvalidParams(format!(
            "parameter '{key}' must be a string"
        ))),
        None => Err(ToolExecError::InvalidParams(format!(
            "missing required parameter '{key}'"
        ))),
    }
}

fn required_string_array(
    args: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<String>, ToolExecError> {
    let Some(val) = args.get(key) else {
        return Err(ToolExecError::InvalidParams(format!(
            "missing required parameter '{key}'"
        )));
    };
    let Some(items) = val.as_array() else {
        return Err(ToolExecError::InvalidParams(format!(
            "parameter '{key}' must be an array of strings"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(ToolExecError::InvalidParams(format!(
                "parameter '{key}[{idx}]' must be a string"
            )));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn optional_clamped_limit(
    args: &BTreeMap<String, JsonValue>,
    key: &str,
    default: usize,
) -> Result<usize, ToolExecError> {
    match args.get(key) {
        None => Ok(default),
        Some(JsonValue::Int(n)) => {
            if *n <= 0 {
                Ok(MIN_LIMIT)
            } else {
                let raw = usize::try_from(*n).unwrap_or(MAX_LIMIT);
                Ok(raw.clamp(MIN_LIMIT, MAX_LIMIT))
            }
        }
        Some(_) => Err(ToolExecError::InvalidParams(format!(
            "parameter '{key}' must be an integer"
        ))),
    }
}

fn required_u32(args: &BTreeMap<String, JsonValue>, key: &str) -> Result<u32, ToolExecError> {
    match args.get(key) {
        Some(JsonValue::Int(n)) => u32::try_from(*n).map_err(|_| {
            ToolExecError::InvalidParams(format!(
                "parameter '{key}' must be an integer in 0..={}",
                u32::MAX
            ))
        }),
        Some(_) => Err(ToolExecError::InvalidParams(format!(
            "parameter '{key}' must be an integer"
        ))),
        None => Err(ToolExecError::InvalidParams(format!(
            "missing required parameter '{key}'"
        ))),
    }
}

fn tool_def(
    name: &'static str,
    description: &'static str,
    properties: JsonValue,
    required: &[&'static str],
) -> JsonValue {
    let required_arr = required
        .iter()
        .map(|s| JsonValue::Str((*s).to_owned()))
        .collect();
    let schema = obj([
        ("type", JsonValue::Str("object".to_owned())),
        ("properties", properties),
        ("required", JsonValue::Array(required_arr)),
        ("additionalProperties", JsonValue::Bool(false)),
    ]);
    let annotations = obj([
        ("readOnlyHint", JsonValue::Bool(true)),
        ("destructiveHint", JsonValue::Bool(false)),
        ("idempotentHint", JsonValue::Bool(true)),
    ]);
    obj([
        ("name", JsonValue::Str(name.to_owned())),
        ("description", JsonValue::Str(description.to_owned())),
        ("inputSchema", schema),
        ("annotations", annotations),
    ])
}

fn prop_str(description: &'static str) -> JsonValue {
    obj([
        ("type", JsonValue::Str("string".to_owned())),
        ("description", JsonValue::Str(description.to_owned())),
    ])
}

fn prop_str_array(description: &'static str) -> JsonValue {
    obj([
        ("type", JsonValue::Str("array".to_owned())),
        (
            "items",
            obj([("type", JsonValue::Str("string".to_owned()))]),
        ),
        ("description", JsonValue::Str(description.to_owned())),
    ])
}

fn prop_int(description: &'static str, minimum: i64, maximum: i64) -> JsonValue {
    obj([
        ("type", JsonValue::Str("integer".to_owned())),
        ("minimum", JsonValue::Int(minimum)),
        ("maximum", JsonValue::Int(maximum)),
        ("description", JsonValue::Str(description.to_owned())),
    ])
}

fn prop_int_min(description: &'static str, minimum: i64) -> JsonValue {
    obj([
        ("type", JsonValue::Str("integer".to_owned())),
        ("minimum", JsonValue::Int(minimum)),
        ("description", JsonValue::Str(description.to_owned())),
    ])
}

fn prop_num(description: &'static str, minimum: f64, maximum: f64) -> JsonValue {
    obj([
        ("type", JsonValue::Str("number".to_owned())),
        ("minimum", JsonValue::Float(minimum)),
        ("maximum", JsonValue::Float(maximum)),
        ("description", JsonValue::Str(description.to_owned())),
    ])
}
