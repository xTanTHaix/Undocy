//! Deterministic JSON and JSONL artifact renderers for `ur-export`.

use std::collections::BTreeMap;

use ur_core::json::{JsonValue, to_json_pretty, to_json_string};

use crate::redact_view::{
    RedactedCloneCluster, RedactedFinding, RedactedGraph, RedactedHotspot, RedactedSpan,
    RedactedTaintTrace, RedactedVerdict,
};

/// Builds a JSON string value.
#[inline]
pub(crate) fn js_str(s: &str) -> JsonValue {
    JsonValue::Str(s.to_owned())
}

/// Builds a nullable JSON string value.
#[inline]
pub(crate) fn js_opt_str(s: Option<&str>) -> JsonValue {
    match s {
        Some(v) => JsonValue::Str(v.to_owned()),
        None => JsonValue::Null,
    }
}

/// Safely converts `usize` into [`JsonValue::Int`], saturating at `i64::MAX`.
#[inline]
pub(crate) fn js_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

/// Safely converts `u64` into [`JsonValue::Int`], saturating at `i64::MAX`.
#[inline]
pub(crate) fn js_u64(n: u64) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

/// Converts `u32` losslessly into [`JsonValue::Int`].
#[inline]
pub(crate) fn js_u32(n: u32) -> JsonValue {
    JsonValue::Int(i64::from(n))
}

/// Converts `f64` into [`JsonValue::Float`], mapping non-finite values to `null`.
#[inline]
pub(crate) fn js_f64(v: f64) -> JsonValue {
    if v.is_finite() {
        JsonValue::Float(v)
    } else {
        JsonValue::Null
    }
}

/// Converts a redacted [`RedactedSpan`] into a deterministic JSON object.
pub(crate) fn span_to_json(span: &RedactedSpan) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("end_byte".to_owned(), js_usize(span.end_byte));
    map.insert("end_col".to_owned(), js_u32(span.end_col));
    map.insert("end_line".to_owned(), js_u32(span.end_line));
    map.insert("file".to_owned(), js_str(&span.file));
    map.insert("start_byte".to_owned(), js_usize(span.start_byte));
    map.insert("start_col".to_owned(), js_u32(span.start_col));
    map.insert("start_line".to_owned(), js_u32(span.start_line));
    JsonValue::Object(map)
}

/// Converts a redacted [`RedactedTaintTrace`] into a deterministic JSON object.
pub(crate) fn taint_trace_to_json(trace: &RedactedTaintTrace) -> JsonValue {
    let steps = trace
        .steps
        .iter()
        .map(|step| {
            let mut m = BTreeMap::new();
            m.insert("kind".to_owned(), js_str(&step.kind));
            m.insert("level".to_owned(), js_str(step.level.as_str()));
            m.insert(
                "mask".to_owned(),
                JsonValue::Array(step.mask.names().into_iter().map(js_str).collect()),
            );
            m.insert("note".to_owned(), js_str(&step.note));
            m.insert("span".to_owned(), span_to_json(&step.span));
            m.insert("symbol".to_owned(), js_str(&step.symbol));
            JsonValue::Object(m)
        })
        .collect();

    let mut map = BTreeMap::new();
    map.insert(
        "missing_sanitizer".to_owned(),
        JsonValue::Array(
            trace
                .missing_sanitizer
                .names()
                .into_iter()
                .map(js_str)
                .collect(),
        ),
    );
    map.insert(
        "required_sanitizer".to_owned(),
        JsonValue::Array(
            trace
                .required_sanitizer
                .names()
                .into_iter()
                .map(js_str)
                .collect(),
        ),
    );
    map.insert("sink".to_owned(), js_str(&trace.sink));
    map.insert("source".to_owned(), js_str(&trace.source));
    map.insert("steps".to_owned(), JsonValue::Array(steps));
    JsonValue::Object(map)
}

/// Converts a redacted [`RedactedFinding`] into a deterministic JSON object.
pub(crate) fn finding_to_json(f: &RedactedFinding) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("fingerprint".to_owned(), js_str(&f.fingerprint));
    map.insert("message".to_owned(), js_str(&f.message));
    map.insert("pillar".to_owned(), js_str(f.pillar.as_str()));
    map.insert(
        "remediation".to_owned(),
        js_opt_str(f.remediation.as_deref()),
    );
    map.insert("rule_id".to_owned(), js_str(&f.rule_id));
    map.insert("severity".to_owned(), js_str(f.severity.as_str()));
    map.insert("snippet".to_owned(), js_str(&f.snippet));
    map.insert("span".to_owned(), span_to_json(&f.span));
    map.insert("symbol".to_owned(), js_opt_str(f.symbol.as_deref()));
    map.insert(
        "tags".to_owned(),
        JsonValue::Array(f.tags.iter().map(|t| js_str(t)).collect()),
    );
    map.insert(
        "taint_trace".to_owned(),
        match &f.taint_trace {
            Some(trace) => taint_trace_to_json(trace),
            None => JsonValue::Null,
        },
    );
    map.insert("title".to_owned(), js_str(&f.title));
    JsonValue::Object(map)
}

/// Converts a redacted [`RedactedVerdict`] into its JSON object representation.
pub(crate) fn verdict_to_json(v: &RedactedVerdict) -> JsonValue {
    let pillars = v
        .pillars
        .iter()
        .map(|p| {
            let mut m = BTreeMap::new();
            m.insert("density".to_owned(), js_f64(p.density));
            m.insert("finding_count".to_owned(), js_usize(p.finding_count));
            m.insert("lambda".to_owned(), js_f64(p.lambda));
            m.insert("pillar".to_owned(), js_str(p.pillar.as_str()));
            m.insert("raw_penalty".to_owned(), js_f64(p.raw_penalty));
            m.insert("score".to_owned(), js_f64(p.score));
            m.insert("weight".to_owned(), js_f64(p.weight));
            JsonValue::Object(m)
        })
        .collect();

    let by_severity = v
        .by_severity
        .iter()
        .map(|(k, count)| (k.clone(), js_usize(*count)))
        .collect();

    let mut map = BTreeMap::new();
    map.insert("by_severity".to_owned(), JsonValue::Object(by_severity));
    map.insert("cap_applied".to_owned(), js_u32(v.cap_applied));
    map.insert("cap_reason".to_owned(), js_opt_str(v.cap_reason.as_deref()));
    map.insert("clones_count".to_owned(), js_usize(v.clones_count));
    map.insert("critical_count".to_owned(), js_usize(v.critical_count));
    map.insert("cycles_count".to_owned(), js_usize(v.cycles_count));
    map.insert(
        "degraded_notes".to_owned(),
        JsonValue::Array(v.degraded_notes.iter().map(|n| js_str(n)).collect()),
    );
    map.insert("files_scanned".to_owned(), js_usize(v.files_scanned));
    map.insert("final_score".to_owned(), js_u32(v.final_score));
    map.insert("findings_count".to_owned(), js_usize(v.findings_count));
    map.insert("hotspots_count".to_owned(), js_usize(v.hotspots_count));
    map.insert(
        "layer_violations_count".to_owned(),
        js_usize(v.layer_violations_count),
    );
    map.insert("pillars".to_owned(), JsonValue::Array(pillars));
    map.insert("raw_score".to_owned(), js_f64(v.raw_score));
    map.insert("repo_name".to_owned(), js_str(&v.repo_name));
    map.insert("schema_version".to_owned(), js_str(&v.schema_version));
    map.insert("sloc".to_owned(), js_usize(v.sloc));
    map.insert("timestamp_rfc3339".to_owned(), js_str(&v.timestamp_rfc3339));
    map.insert("tool_version".to_owned(), js_str(&v.tool_version));
    map.insert("verdict".to_owned(), js_str(v.verdict.as_str()));
    JsonValue::Object(map)
}

/// Converts a redacted [`RedactedHotspot`] into a JSON object.
pub(crate) fn hotspot_to_json(h: &RedactedHotspot) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("churn_lines".to_owned(), js_u64(h.churn_lines));
    map.insert(
        "cognitive_complexity".to_owned(),
        js_u32(h.cognitive_complexity),
    );
    map.insert("commit_frequency".to_owned(), js_u64(h.commit_frequency));
    map.insert("file".to_owned(), js_str(&h.file));
    map.insert("hotspot_index".to_owned(), js_u64(h.hotspot_index));
    map.insert("sloc".to_owned(), js_usize(h.sloc));
    JsonValue::Object(map)
}

/// Converts a directed edge pair into `{"from": ..., "to": ...}`.
pub(crate) fn edge_to_json(from: &str, to: &str) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("from".to_owned(), js_str(from));
    map.insert("to".to_owned(), js_str(to));
    JsonValue::Object(map)
}

/// Converts a redacted [`RedactedCloneCluster`] into a JSON object.
pub(crate) fn clone_to_json(c: &RedactedCloneCluster) -> JsonValue {
    let members = c
        .members
        .iter()
        .map(|m| {
            let mut mm = BTreeMap::new();
            mm.insert("file".to_owned(), js_str(&m.file));
            mm.insert("function".to_owned(), js_str(&m.function));
            mm.insert("span".to_owned(), span_to_json(&m.span));
            mm.insert("token_count".to_owned(), js_usize(m.token_count));
            JsonValue::Object(mm)
        })
        .collect();

    let mut map = BTreeMap::new();
    map.insert("cluster_id".to_owned(), js_str(&c.cluster_id));
    map.insert("members".to_owned(), JsonValue::Array(members));
    map.insert("similarity".to_owned(), js_f64(c.similarity));
    JsonValue::Object(map)
}

/// Converts redacted graph summary + clone clusters into `review_graph.json` value.
pub(crate) fn graph_and_clones_to_json(
    graph: &RedactedGraph,
    clones: &[RedactedCloneCluster],
) -> JsonValue {
    let edges = graph
        .edges
        .iter()
        .map(|(a, b)| edge_to_json(a, b))
        .collect();

    let cycles = graph
        .cycles
        .iter()
        .map(|c| {
            let mut cm = BTreeMap::new();
            cm.insert(
                "edges".to_owned(),
                JsonValue::Array(c.edges.iter().map(|(a, b)| edge_to_json(a, b)).collect()),
            );
            cm.insert(
                "nodes".to_owned(),
                JsonValue::Array(c.nodes.iter().map(|n| js_str(n)).collect()),
            );
            cm.insert(
                "recommended_cut".to_owned(),
                match &c.recommended_cut {
                    Some(cut) => {
                        let mut cut_map = BTreeMap::new();
                        cut_map.insert("cut_impact".to_owned(), js_f64(cut.cut_impact));
                        cut_map.insert("fan_in_to".to_owned(), js_usize(cut.fan_in_to));
                        cut_map.insert("fan_out_from".to_owned(), js_usize(cut.fan_out_from));
                        cut_map.insert("from".to_owned(), js_str(&cut.from));
                        cut_map.insert("shared_cycles".to_owned(), js_usize(cut.shared_cycles));
                        cut_map.insert("to".to_owned(), js_str(&cut.to));
                        JsonValue::Object(cut_map)
                    }
                    None => JsonValue::Null,
                },
            );
            cm.insert("scc_id".to_owned(), js_str(&c.scc_id));
            JsonValue::Object(cm)
        })
        .collect();

    let layer_violations = graph
        .layer_violations
        .iter()
        .map(|lv| {
            let mut lm = BTreeMap::new();
            lm.insert("from_file".to_owned(), js_str(&lv.from_file));
            lm.insert("from_layer".to_owned(), js_str(&lv.from_layer));
            lm.insert("rule".to_owned(), js_str(&lv.rule));
            lm.insert("span".to_owned(), span_to_json(&lv.span));
            lm.insert("to_file".to_owned(), js_str(&lv.to_file));
            lm.insert("to_layer".to_owned(), js_str(&lv.to_layer));
            JsonValue::Object(lm)
        })
        .collect();

    let mut map = BTreeMap::new();
    map.insert(
        "clones".to_owned(),
        JsonValue::Array(clones.iter().map(clone_to_json).collect()),
    );
    map.insert("cycles".to_owned(), JsonValue::Array(cycles));
    map.insert("edge_count".to_owned(), js_usize(graph.edge_count));
    map.insert("edges".to_owned(), JsonValue::Array(edges));
    map.insert(
        "layer_violations".to_owned(),
        JsonValue::Array(layer_violations),
    );
    map.insert("node_count".to_owned(), js_usize(graph.node_count));
    map.insert(
        "nodes".to_owned(),
        JsonValue::Array(graph.nodes.iter().map(|n| js_str(n)).collect()),
    );
    JsonValue::Object(map)
}

pub(crate) fn render_verdict_from_redacted(verdict: &RedactedVerdict) -> String {
    let mut out = to_json_pretty(&verdict_to_json(verdict));
    out.push('\n');
    out
}

pub(crate) fn render_threads_from_redacted(findings: &[RedactedFinding]) -> String {
    let mut out = String::new();
    for finding in findings {
        out.push_str(&to_json_string(&finding_to_json(finding)));
        out.push('\n');
    }
    out
}

pub(crate) fn render_graph_from_redacted(
    graph: &RedactedGraph,
    clones: &[RedactedCloneCluster],
) -> String {
    let mut out = to_json_pretty(&graph_and_clones_to_json(graph, clones));
    out.push('\n');
    out
}

pub(crate) fn render_hotspots_from_redacted(
    hotspots: &[RedactedHotspot],
    degraded_notes: &[String],
) -> String {
    let mut map = BTreeMap::new();
    map.insert(
        "degraded_notes".to_owned(),
        JsonValue::Array(degraded_notes.iter().map(|n| js_str(n)).collect()),
    );
    map.insert(
        "hotspots".to_owned(),
        JsonValue::Array(hotspots.iter().map(hotspot_to_json).collect()),
    );
    let mut out = to_json_pretty(&JsonValue::Object(map));
    out.push('\n');
    out
}
