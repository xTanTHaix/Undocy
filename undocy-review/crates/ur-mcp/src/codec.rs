//! Strict JSON codecs converting between `undocy-review` artifacts and [`JsonValue`].

use std::collections::BTreeMap;

use ur_core::{
    CloneCluster, CloneMember, CutEdge, DossierEntry, Finding, GraphCycle, HotspotEntry, JsonValue,
    LayerViolation, Pillar, PillarScore, PocWitness, ProveReport, SanitizerMask, Severity, Span,
    SuppressionNote, TaintLevel, TaintStep, TaintTrace, VerdictLabel, WhatIfResult,
    normalize_rel_path,
};

/// Parsed snapshot of `review_verdict.json`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct VerdictDoc {
    pub(crate) schema_version: String,
    pub(crate) tool_version: String,
    pub(crate) repo_name: String,
    pub(crate) timestamp_rfc3339: String,
    pub(crate) sloc: usize,
    pub(crate) files_scanned: usize,
    pub(crate) raw_score: f64,
    pub(crate) final_score: u32,
    pub(crate) cap_applied: u32,
    pub(crate) critical_count: usize,
    pub(crate) cap_reason: Option<String>,
    pub(crate) verdict: String,
    pub(crate) pillars: Vec<PillarScore>,
    pub(crate) findings_count: usize,
    pub(crate) by_severity: BTreeMap<String, usize>,
    pub(crate) hotspots_count: usize,
    pub(crate) cycles_count: usize,
    pub(crate) clones_count: usize,
    pub(crate) layer_violations_count: usize,
    pub(crate) degraded_notes: Vec<String>,
}

/// Optional test/suppression metadata attached to `review_verdict.json` or `review_meta.json`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SnapshotMeta {
    pub(crate) test_count: Option<usize>,
    pub(crate) assert_count: Option<usize>,
    pub(crate) suppressions: Option<Vec<SuppressionNote>>,
}

/// Parsed snapshot of `review_graph.json`.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct GraphDoc {
    pub(crate) cycles: Vec<GraphCycle>,
    pub(crate) layer_violations: Vec<LayerViolation>,
    pub(crate) clones: Vec<CloneCluster>,
}

/// Constructs a [`JsonValue::Object`] from ordered key-value pairs.
pub(crate) fn obj<I>(pairs: I) -> JsonValue
where
    I: IntoIterator<Item = (&'static str, JsonValue)>,
{
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_owned(), v);
    }
    JsonValue::Object(map)
}

pub(crate) fn opt_str(value: Option<&str>) -> JsonValue {
    match value {
        Some(s) => JsonValue::Str(s.to_owned()),
        None => JsonValue::Null,
    }
}

pub(crate) fn usize_to_json(n: usize) -> JsonValue {
    match i64::try_from(n) {
        Ok(v) => JsonValue::Int(v),
        Err(_) => JsonValue::Float(n as f64),
    }
}

pub(crate) fn u64_to_json(n: u64) -> JsonValue {
    match i64::try_from(n) {
        Ok(v) => JsonValue::Int(v),
        Err(_) => JsonValue::Float(n as f64),
    }
}

pub(crate) fn u32_to_json(n: u32) -> JsonValue {
    JsonValue::Int(i64::from(n))
}

/// Parses `review_verdict.json` into [`VerdictDoc`].
pub(crate) fn parse_verdict_doc(val: &JsonValue) -> Result<VerdictDoc, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "review_verdict.json must be a JSON object".to_owned())?;

    let pillars = match map.get("pillars") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                parse_pillar_score(item)
                    .map_err(|e| format!("review_verdict.json pillars[{i}]: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err("review_verdict.json 'pillars' must be an array".to_owned()),
        None => Vec::new(),
    };

    let mut by_severity = BTreeMap::new();
    if let Some(sev_val) = map.get("by_severity") {
        let sev_obj = sev_val
            .as_object()
            .ok_or_else(|| "review_verdict.json 'by_severity' must be an object".to_owned())?;
        for (k, v) in sev_obj {
            let count = parse_usize(v)
                .ok_or_else(|| format!("review_verdict.json by_severity.{k} must be an integer"))?;
            by_severity.insert(k.to_ascii_lowercase(), count);
        }
    }

    let degraded_notes = match map.get("degraded_notes") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(_) => return Err("review_verdict.json 'degraded_notes' must be an array".to_owned()),
        None => Vec::new(),
    };

    let raw_score = get_opt_f64(map, "raw_score").unwrap_or(0.0);
    let final_score = get_opt_u32(map, "final_score").unwrap_or(0);
    let cap_applied = get_opt_u32(map, "cap_applied").unwrap_or(100);
    let critical_count = get_opt_usize(map, "critical_count")
        .or_else(|| by_severity.get("critical").copied())
        .unwrap_or(0);
    let verdict = match map.get("verdict").and_then(JsonValue::as_str) {
        Some(s) => s.to_owned(),
        None => return Err("review_verdict.json missing string field 'verdict'".to_owned()),
    };
    let cap_reason = match map.get("cap_reason") {
        Some(JsonValue::Str(s)) => Some(s.clone()),
        Some(JsonValue::Null) | None => None,
        Some(_) => {
            return Err("review_verdict.json 'cap_reason' must be a string or null".to_owned());
        }
    };

    Ok(VerdictDoc {
        schema_version: get_opt_str(map, "schema_version").unwrap_or_else(|| "1".to_owned()),
        tool_version: get_opt_str(map, "tool_version").unwrap_or_default(),
        repo_name: get_opt_str(map, "repo_name").unwrap_or_default(),
        timestamp_rfc3339: get_opt_str(map, "timestamp_rfc3339").unwrap_or_default(),
        sloc: get_opt_usize(map, "sloc").unwrap_or(0),
        files_scanned: get_opt_usize(map, "files_scanned").unwrap_or(0),
        raw_score,
        final_score,
        cap_applied,
        critical_count,
        cap_reason,
        verdict,
        pillars,
        findings_count: get_opt_usize(map, "findings_count").unwrap_or(0),
        by_severity,
        hotspots_count: get_opt_usize(map, "hotspots_count").unwrap_or(0),
        cycles_count: get_opt_usize(map, "cycles_count").unwrap_or(0),
        clones_count: get_opt_usize(map, "clones_count").unwrap_or(0),
        layer_violations_count: get_opt_usize(map, "layer_violations_count").unwrap_or(0),
        degraded_notes,
    })
}

/// Parses optional test/assertion counts and suppressions from a JSON object.
pub(crate) fn parse_snapshot_meta(val: &JsonValue) -> SnapshotMeta {
    let Some(map) = val.as_object() else {
        return SnapshotMeta::default();
    };

    let mut test_count = get_opt_usize(map, "test_count").or_else(|| get_opt_usize(map, "tests"));
    let mut assert_count =
        get_opt_usize(map, "assert_count").or_else(|| get_opt_usize(map, "assertions"));

    if let Some(JsonValue::Object(tc)) = map.get("test_counts") {
        if test_count.is_none() {
            test_count = get_opt_usize(tc, "tests").or_else(|| get_opt_usize(tc, "test_count"));
        }
        if assert_count.is_none() {
            assert_count =
                get_opt_usize(tc, "assertions").or_else(|| get_opt_usize(tc, "assert_count"));
        }
    }

    let suppressions = match map.get("suppressions") {
        Some(JsonValue::Array(items)) => {
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                if let Ok(note) = parse_suppression(item) {
                    parsed.push(note);
                }
            }
            Some(parsed)
        }
        _ => None,
    };

    SnapshotMeta {
        test_count,
        assert_count,
        suppressions,
    }
}

/// Parses `review_hotspots.json` (either a top-level array or `{ "hotspots": [...] }`).
pub(crate) fn parse_hotspots(val: &JsonValue) -> Result<Vec<HotspotEntry>, String> {
    let items = match val {
        JsonValue::Array(arr) => arr.as_slice(),
        JsonValue::Object(map) => match map.get("hotspots") {
            Some(JsonValue::Array(arr)) => arr.as_slice(),
            Some(_) => return Err("review_hotspots.json 'hotspots' must be an array".to_owned()),
            None => return Err("review_hotspots.json object must contain 'hotspots'".to_owned()),
        },
        _ => return Err("review_hotspots.json must be a JSON array or object".to_owned()),
    };

    items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            parse_hotspot_entry(item).map_err(|e| format!("review_hotspots.json[{i}]: {e}"))
        })
        .collect()
}

/// Parses a single [`Finding`] JSON record from `review_threads.jsonl`.
pub(crate) fn parse_finding(val: &JsonValue) -> Result<Finding, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "finding must be a JSON object".to_owned())?;

    let fingerprint = require_str(map, "fingerprint")?;
    let rule_id = require_str(map, "rule_id")?;
    let pillar_str = require_str(map, "pillar")?;
    let pillar = Pillar::from_str_loose(&pillar_str)
        .ok_or_else(|| format!("unknown pillar '{pillar_str}'"))?;
    let severity_str = require_str(map, "severity")?;
    let severity = Severity::from_str_loose(&severity_str)
        .ok_or_else(|| format!("unknown severity '{severity_str}'"))?;

    let title = get_opt_str(map, "title").unwrap_or_default();
    let message = get_opt_str(map, "message").unwrap_or_default();
    let span = match map.get("span") {
        Some(span_val) => parse_span(span_val)?,
        None => {
            let file = require_str(map, "file")?;
            let line = get_opt_u32(map, "line")
                .or_else(|| get_opt_u32(map, "start_line"))
                .unwrap_or(0);
            Span::synthetic(normalize_rel_path(&file), line)
        }
    };

    let symbol = match map.get("symbol") {
        Some(JsonValue::Str(s)) if !s.is_empty() => Some(s.clone()),
        Some(JsonValue::Str(_)) | Some(JsonValue::Null) | None => None,
        Some(_) => return Err("finding 'symbol' must be a string or null".to_owned()),
    };
    let snippet = get_opt_str(map, "snippet").unwrap_or_default();

    let taint_trace = match map.get("taint_trace") {
        Some(JsonValue::Null) | None => None,
        Some(trace_val) => Some(parse_taint_trace(trace_val)?),
    };

    let tags = match map.get("tags") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(JsonValue::Null) | None => Vec::new(),
        Some(_) => return Err("finding 'tags' must be an array".to_owned()),
    };

    let remediation = match map.get("remediation") {
        Some(JsonValue::Str(s)) => Some(s.clone()),
        Some(JsonValue::Null) | None => None,
        Some(_) => return Err("finding 'remediation' must be a string or null".to_owned()),
    };

    Ok(Finding {
        fingerprint,
        rule_id,
        pillar,
        severity,
        title,
        message,
        span,
        symbol,
        snippet,
        taint_trace,
        tags,
        remediation,
    })
}

/// Parses `review_graph.json` into [`GraphDoc`].
pub(crate) fn parse_graph_doc(val: &JsonValue) -> Result<GraphDoc, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "review_graph.json must be a JSON object".to_owned())?;

    let cycles = match map.get("cycles") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                parse_graph_cycle(item).map_err(|e| format!("review_graph.json cycles[{i}]: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(JsonValue::Null) | None => Vec::new(),
        Some(_) => return Err("review_graph.json 'cycles' must be an array".to_owned()),
    };

    let layer_violations = match map.get("layer_violations") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                parse_layer_violation(item)
                    .map_err(|e| format!("review_graph.json layer_violations[{i}]: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(JsonValue::Null) | None => Vec::new(),
        Some(_) => return Err("review_graph.json 'layer_violations' must be an array".to_owned()),
    };

    let clones = match map.get("clones") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                parse_clone_cluster(item).map_err(|e| format!("review_graph.json clones[{i}]: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(JsonValue::Null) | None => Vec::new(),
        Some(_) => return Err("review_graph.json 'clones' must be an array".to_owned()),
    };

    Ok(GraphDoc {
        cycles,
        layer_violations,
        clones,
    })
}

fn parse_pillar_score(val: &JsonValue) -> Result<PillarScore, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "pillar entry must be an object".to_owned())?;
    let pillar_str = require_str(map, "pillar")?;
    let pillar = Pillar::from_str_loose(&pillar_str)
        .ok_or_else(|| format!("unknown pillar '{pillar_str}'"))?;
    Ok(PillarScore {
        pillar,
        weight: get_opt_f64(map, "weight").unwrap_or(0.0),
        lambda: get_opt_f64(map, "lambda").unwrap_or(0.0),
        raw_penalty: get_opt_f64(map, "raw_penalty").unwrap_or(0.0),
        density: get_opt_f64(map, "density").unwrap_or(0.0),
        score: get_opt_f64(map, "score").unwrap_or(0.0),
        finding_count: get_opt_usize(map, "finding_count").unwrap_or(0),
    })
}

fn parse_hotspot_entry(val: &JsonValue) -> Result<HotspotEntry, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "hotspot entry must be an object".to_owned())?;
    Ok(HotspotEntry {
        file: normalize_rel_path(&require_str(map, "file")?),
        commit_frequency: get_opt_u64(map, "commit_frequency").unwrap_or(0),
        cognitive_complexity: get_opt_u32(map, "cognitive_complexity").unwrap_or(0),
        hotspot_index: get_opt_u64(map, "hotspot_index").unwrap_or(0),
        sloc: get_opt_usize(map, "sloc").unwrap_or(0),
        churn_lines: get_opt_u64(map, "churn_lines").unwrap_or(0),
    })
}

fn parse_span(val: &JsonValue) -> Result<Span, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "span must be a JSON object".to_owned())?;
    let file = normalize_rel_path(&require_str(map, "file")?);
    let start_line = get_opt_u32(map, "start_line")
        .or_else(|| get_opt_u32(map, "line"))
        .unwrap_or(0);
    let end_line = get_opt_u32(map, "end_line").unwrap_or(start_line);
    Ok(Span {
        file,
        start_byte: get_opt_usize(map, "start_byte").unwrap_or(0),
        end_byte: get_opt_usize(map, "end_byte").unwrap_or(0),
        start_line,
        start_col: get_opt_u32(map, "start_col").unwrap_or(1),
        end_line,
        end_col: get_opt_u32(map, "end_col").unwrap_or(1),
    })
}

fn parse_suppression(val: &JsonValue) -> Result<SuppressionNote, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "suppression must be a JSON object".to_owned())?;
    let kind = require_str(map, "kind")?;
    let rules = match map.get("rules") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(JsonValue::Null) | None => Vec::new(),
        Some(_) => return Err("suppression 'rules' must be an array".to_owned()),
    };
    let reason = map
        .get("reason")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let span = match map.get("span") {
        Some(span_val) => parse_span(span_val)?,
        None => Span::synthetic(
            get_opt_str(map, "file")
                .map(|f| normalize_rel_path(&f))
                .unwrap_or_default(),
            get_opt_u32(map, "line").unwrap_or(0),
        ),
    };
    Ok(SuppressionNote {
        kind,
        rules,
        reason,
        span,
    })
}

fn parse_taint_trace(val: &JsonValue) -> Result<TaintTrace, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "taint_trace must be a JSON object".to_owned())?;
    let steps = match map.get("steps") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, item)| parse_taint_step(item).map_err(|e| format!("taint step[{i}]: {e}")))
            .collect::<Result<Vec<_>, _>>()?,
        Some(JsonValue::Null) | None => Vec::new(),
        Some(_) => return Err("taint_trace 'steps' must be an array".to_owned()),
    };
    Ok(TaintTrace {
        source: get_opt_str(map, "source").unwrap_or_default(),
        sink: get_opt_str(map, "sink").unwrap_or_default(),
        required_sanitizer: parse_sanitizer_mask(map.get("required_sanitizer")),
        missing_sanitizer: parse_sanitizer_mask(map.get("missing_sanitizer")),
        steps,
    })
}

fn parse_taint_step(val: &JsonValue) -> Result<TaintStep, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "taint step must be a JSON object".to_owned())?;
    let span = match map.get("span") {
        Some(s) => parse_span(s)?,
        None => Span::synthetic(
            get_opt_str(map, "file")
                .map(|f| normalize_rel_path(&f))
                .unwrap_or_default(),
            get_opt_u32(map, "line").unwrap_or(0),
        ),
    };
    Ok(TaintStep {
        kind: get_opt_str(map, "kind").unwrap_or_default(),
        symbol: get_opt_str(map, "symbol").unwrap_or_default(),
        span,
        level: parse_taint_level(map.get("level")),
        mask: parse_sanitizer_mask(map.get("mask")),
        note: get_opt_str(map, "note").unwrap_or_default(),
    })
}

fn parse_taint_level(val: Option<&JsonValue>) -> TaintLevel {
    match val {
        Some(JsonValue::Str(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "validated" => TaintLevel::Validated,
            "ambiguous" => TaintLevel::Ambiguous,
            "tainted" => TaintLevel::Tainted,
            _ => TaintLevel::Clean,
        },
        Some(JsonValue::Int(n)) => match *n {
            1 => TaintLevel::Validated,
            2 => TaintLevel::Ambiguous,
            3 => TaintLevel::Tainted,
            _ => TaintLevel::Clean,
        },
        _ => TaintLevel::Clean,
    }
}

fn parse_sanitizer_mask(val: Option<&JsonValue>) -> SanitizerMask {
    match val {
        Some(JsonValue::Int(n)) if *n >= 0 => SanitizerMask((*n as u64).min(u8::MAX as u64) as u8),
        Some(JsonValue::Str(s)) => sanitizer_bit_from_name(s),
        Some(JsonValue::Array(items)) => {
            let mut mask = SanitizerMask::NONE;
            for item in items {
                if let Some(name) = item.as_str() {
                    mask = mask.union(sanitizer_bit_from_name(name));
                }
            }
            mask
        }
        _ => SanitizerMask::NONE,
    }
}

fn sanitizer_bit_from_name(name: &str) -> SanitizerMask {
    match name.trim().to_ascii_uppercase().as_str() {
        "SQL_PARAM" => SanitizerMask::SQL_PARAM,
        "SHELL_ESC" => SanitizerMask::SHELL_ESC,
        "PATH_CANON" => SanitizerMask::PATH_CANON,
        "HTML_ESC" => SanitizerMask::HTML_ESC,
        "DESER_SAFE" => SanitizerMask::DESER_SAFE,
        _ => SanitizerMask::NONE,
    }
}

fn parse_graph_cycle(val: &JsonValue) -> Result<GraphCycle, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "cycle must be a JSON object".to_owned())?;
    let scc_id = require_str(map, "scc_id")?;
    let nodes = match map.get("nodes") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(JsonValue::Null) | None => Vec::new(),
        Some(_) => return Err("cycle 'nodes' must be an array".to_owned()),
    };

    let mut edges = Vec::new();
    if let Some(edges_val) = map.get("edges") {
        let arr = edges_val
            .as_array()
            .ok_or_else(|| "cycle 'edges' must be an array".to_owned())?;
        for edge in arr {
            match edge {
                JsonValue::Array(pair) if pair.len() == 2 => {
                    if let (Some(from), Some(to)) = (pair[0].as_str(), pair[1].as_str()) {
                        edges.push((from.to_owned(), to.to_owned()));
                    } else {
                        return Err("cycle edge tuple must contain two strings".to_owned());
                    }
                }
                JsonValue::Object(edge_obj) => {
                    let from = require_str(edge_obj, "from")?;
                    let to = require_str(edge_obj, "to")?;
                    edges.push((from, to));
                }
                _ => return Err("cycle edge must be [from, to] or {from, to}".to_owned()),
            }
        }
    }

    let recommended_cut = match map.get("recommended_cut") {
        Some(JsonValue::Null) | None => None,
        Some(cut_val) => Some(parse_cut_edge(cut_val)?),
    };

    Ok(GraphCycle {
        scc_id,
        nodes,
        edges,
        recommended_cut,
    })
}

fn parse_cut_edge(val: &JsonValue) -> Result<CutEdge, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "recommended_cut must be an object".to_owned())?;
    Ok(CutEdge {
        from: require_str(map, "from")?,
        to: require_str(map, "to")?,
        shared_cycles: get_opt_usize(map, "shared_cycles").unwrap_or(0),
        fan_out_from: get_opt_usize(map, "fan_out_from").unwrap_or(0),
        fan_in_to: get_opt_usize(map, "fan_in_to").unwrap_or(0),
        cut_impact: get_opt_f64(map, "cut_impact").unwrap_or(0.0),
    })
}

fn parse_layer_violation(val: &JsonValue) -> Result<LayerViolation, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "layer_violation must be an object".to_owned())?;
    let from_file = normalize_rel_path(&require_str(map, "from_file")?);
    let to_file = normalize_rel_path(&require_str(map, "to_file")?);
    let span = match map.get("span") {
        Some(s) => parse_span(s)?,
        None => Span::synthetic(from_file.clone(), get_opt_u32(map, "line").unwrap_or(0)),
    };
    Ok(LayerViolation {
        from_file,
        to_file,
        from_layer: get_opt_str(map, "from_layer").unwrap_or_default(),
        to_layer: get_opt_str(map, "to_layer").unwrap_or_default(),
        rule: get_opt_str(map, "rule").unwrap_or_default(),
        span,
    })
}

fn parse_clone_cluster(val: &JsonValue) -> Result<CloneCluster, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "clone cluster must be an object".to_owned())?;
    let cluster_id = require_str(map, "cluster_id")?;
    let similarity = get_opt_f64(map, "similarity")
        .ok_or_else(|| "clone cluster missing numeric 'similarity'".to_owned())?;
    let members = match map.get("members") {
        Some(JsonValue::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                parse_clone_member(item).map_err(|e| format!("clone member[{i}]: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(JsonValue::Null) | None => Vec::new(),
        Some(_) => return Err("clone cluster 'members' must be an array".to_owned()),
    };

    Ok(CloneCluster {
        cluster_id,
        similarity,
        members,
    })
}

fn parse_clone_member(val: &JsonValue) -> Result<CloneMember, String> {
    let map = val
        .as_object()
        .ok_or_else(|| "clone member must be an object".to_owned())?;
    let file = normalize_rel_path(&require_str(map, "file")?);
    let function = require_str(map, "function")?;
    let span = match map.get("span") {
        Some(s) => parse_span(s)?,
        None => Span::synthetic(file.clone(), get_opt_u32(map, "line").unwrap_or(0)),
    };
    Ok(CloneMember {
        file,
        function,
        span,
        token_count: get_opt_usize(map, "token_count").unwrap_or(0),
    })
}

pub(crate) fn pillar_score_to_json(ps: &PillarScore) -> JsonValue {
    obj([
        ("pillar", JsonValue::Str(ps.pillar.as_str().to_owned())),
        ("weight", JsonValue::Float(ps.weight)),
        ("lambda", JsonValue::Float(ps.lambda)),
        ("raw_penalty", JsonValue::Float(ps.raw_penalty)),
        ("density", JsonValue::Float(ps.density)),
        ("score", JsonValue::Float(ps.score)),
        ("finding_count", usize_to_json(ps.finding_count)),
    ])
}

pub(crate) fn hotspot_to_json(h: &HotspotEntry) -> JsonValue {
    obj([
        ("file", JsonValue::Str(h.file.clone())),
        ("commit_frequency", u64_to_json(h.commit_frequency)),
        ("cognitive_complexity", u32_to_json(h.cognitive_complexity)),
        ("hotspot_index", u64_to_json(h.hotspot_index)),
        ("sloc", usize_to_json(h.sloc)),
        ("churn_lines", u64_to_json(h.churn_lines)),
    ])
}

pub(crate) fn span_to_json(span: &Span) -> JsonValue {
    obj([
        ("file", JsonValue::Str(span.file.clone())),
        ("start_byte", usize_to_json(span.start_byte)),
        ("end_byte", usize_to_json(span.end_byte)),
        ("start_line", u32_to_json(span.start_line)),
        ("start_col", u32_to_json(span.start_col)),
        ("end_line", u32_to_json(span.end_line)),
        ("end_col", u32_to_json(span.end_col)),
    ])
}

pub(crate) fn taint_trace_to_json(trace: &TaintTrace) -> JsonValue {
    let req_names = trace
        .required_sanitizer
        .names()
        .into_iter()
        .map(|s| JsonValue::Str(s.to_owned()))
        .collect();
    let miss_names = trace
        .missing_sanitizer
        .names()
        .into_iter()
        .map(|s| JsonValue::Str(s.to_owned()))
        .collect();
    let steps = trace
        .steps
        .iter()
        .map(|step| {
            let mask_names = step
                .mask
                .names()
                .into_iter()
                .map(|s| JsonValue::Str(s.to_owned()))
                .collect();
            obj([
                ("kind", JsonValue::Str(step.kind.clone())),
                ("symbol", JsonValue::Str(step.symbol.clone())),
                ("span", span_to_json(&step.span)),
                ("level", JsonValue::Str(step.level.as_str().to_owned())),
                ("mask", JsonValue::Array(mask_names)),
                ("note", JsonValue::Str(step.note.clone())),
            ])
        })
        .collect();

    obj([
        ("source", JsonValue::Str(trace.source.clone())),
        ("sink", JsonValue::Str(trace.sink.clone())),
        ("required_sanitizer", JsonValue::Array(req_names)),
        ("missing_sanitizer", JsonValue::Array(miss_names)),
        ("steps", JsonValue::Array(steps)),
    ])
}

pub(crate) fn finding_to_json(f: &Finding) -> JsonValue {
    let tags = f.tags.iter().cloned().map(JsonValue::Str).collect();
    obj([
        ("fingerprint", JsonValue::Str(f.fingerprint.clone())),
        ("rule_id", JsonValue::Str(f.rule_id.clone())),
        ("pillar", JsonValue::Str(f.pillar.as_str().to_owned())),
        ("severity", JsonValue::Str(f.severity.as_str().to_owned())),
        ("title", JsonValue::Str(f.title.clone())),
        ("message", JsonValue::Str(f.message.clone())),
        ("span", span_to_json(&f.span)),
        ("symbol", opt_str(f.symbol.as_deref())),
        ("snippet", JsonValue::Str(f.snippet.clone())),
        (
            "taint_trace",
            match &f.taint_trace {
                Some(t) => taint_trace_to_json(t),
                None => JsonValue::Null,
            },
        ),
        ("tags", JsonValue::Array(tags)),
        ("remediation", opt_str(f.remediation.as_deref())),
    ])
}

pub(crate) fn cut_edge_to_json(cut: &CutEdge) -> JsonValue {
    obj([
        ("from", JsonValue::Str(cut.from.clone())),
        ("to", JsonValue::Str(cut.to.clone())),
        ("shared_cycles", usize_to_json(cut.shared_cycles)),
        ("fan_out_from", usize_to_json(cut.fan_out_from)),
        ("fan_in_to", usize_to_json(cut.fan_in_to)),
        ("cut_impact", JsonValue::Float(cut.cut_impact)),
    ])
}

pub(crate) fn layer_violation_to_json(v: &LayerViolation) -> JsonValue {
    obj([
        ("from_file", JsonValue::Str(v.from_file.clone())),
        ("to_file", JsonValue::Str(v.to_file.clone())),
        ("from_layer", JsonValue::Str(v.from_layer.clone())),
        ("to_layer", JsonValue::Str(v.to_layer.clone())),
        ("rule", JsonValue::Str(v.rule.clone())),
        ("span", span_to_json(&v.span)),
    ])
}

pub(crate) fn cycle_to_json(
    cycle: &GraphCycle,
    related_violations: &[LayerViolation],
) -> JsonValue {
    let nodes = cycle.nodes.iter().cloned().map(JsonValue::Str).collect();
    let edges = cycle
        .edges
        .iter()
        .map(|(from, to)| {
            JsonValue::Array(vec![
                JsonValue::Str(from.clone()),
                JsonValue::Str(to.clone()),
            ])
        })
        .collect();
    let violations = related_violations
        .iter()
        .map(layer_violation_to_json)
        .collect();

    obj([
        ("scc_id", JsonValue::Str(cycle.scc_id.clone())),
        ("nodes", JsonValue::Array(nodes)),
        ("edges", JsonValue::Array(edges)),
        (
            "recommended_cut",
            match &cycle.recommended_cut {
                Some(cut) => cut_edge_to_json(cut),
                None => JsonValue::Null,
            },
        ),
        ("layer_violations", JsonValue::Array(violations)),
    ])
}

pub(crate) fn clone_cluster_to_json(cluster: &CloneCluster) -> JsonValue {
    let members = cluster
        .members
        .iter()
        .map(|m| {
            obj([
                ("file", JsonValue::Str(m.file.clone())),
                ("function", JsonValue::Str(m.function.clone())),
                ("span", span_to_json(&m.span)),
                ("token_count", usize_to_json(m.token_count)),
            ])
        })
        .collect();
    obj([
        ("cluster_id", JsonValue::Str(cluster.cluster_id.clone())),
        ("similarity", JsonValue::Float(cluster.similarity)),
        ("members", JsonValue::Array(members)),
    ])
}

pub(crate) fn dossier_to_json(entry: &DossierEntry) -> JsonValue {
    let refs = entry
        .references
        .iter()
        .cloned()
        .map(JsonValue::Str)
        .collect();
    obj([
        ("rule_id", JsonValue::Str(entry.rule_id.clone())),
        ("title", JsonValue::Str(entry.title.clone())),
        ("cwe", opt_str(entry.cwe.as_deref())),
        ("pillar", JsonValue::Str(entry.pillar.as_str().to_owned())),
        ("root_cause", JsonValue::Str(entry.root_cause.clone())),
        ("blast_radius", JsonValue::Str(entry.blast_radius.clone())),
        (
            "real_world_casualties",
            JsonValue::Str(entry.real_world_casualties.clone()),
        ),
        (
            "safe_fix_pattern",
            JsonValue::Str(entry.safe_fix_pattern.clone()),
        ),
        ("references", JsonValue::Array(refs)),
    ])
}

pub(crate) fn poc_to_json(poc: &PocWitness) -> JsonValue {
    obj([
        ("rule_id", JsonValue::Str(poc.rule_id.clone())),
        ("language", JsonValue::Str(poc.language.as_str().to_owned())),
        ("file_path", JsonValue::Str(poc.file_path.clone())),
        ("line", u32_to_json(poc.line)),
        ("title", JsonValue::Str(poc.title.clone())),
        ("safe_to_execute", JsonValue::Bool(poc.safe_to_execute)),
        ("rationale", JsonValue::Str(poc.rationale.clone())),
        ("script", JsonValue::Str(poc.script.clone())),
        (
            "expected_signal",
            JsonValue::Str(poc.expected_signal.clone()),
        ),
    ])
}

pub(crate) fn what_if_to_json(res: &WhatIfResult) -> JsonValue {
    obj([
        ("original_score", u32_to_json(res.original_score)),
        ("projected_score", u32_to_json(res.projected_score)),
        (
            "original_raw_score",
            JsonValue::Float(res.original_raw_score),
        ),
        (
            "projected_raw_score",
            JsonValue::Float(res.projected_raw_score),
        ),
        ("original_cap", u32_to_json(res.original_cap)),
        ("projected_cap", u32_to_json(res.projected_cap)),
        ("delta_points", JsonValue::Int(i64::from(res.delta_points))),
        (
            "original_verdict",
            verdict_label_to_json(res.original_verdict),
        ),
        (
            "projected_verdict",
            verdict_label_to_json(res.projected_verdict),
        ),
        ("resolved_count", usize_to_json(res.resolved_count)),
        ("cap_unlocked", JsonValue::Bool(res.cap_unlocked)),
    ])
}

pub(crate) fn prove_report_to_json(
    report: &ProveReport,
    before_test_count: usize,
    after_test_count: usize,
    before_assert_count: usize,
    after_assert_count: usize,
) -> JsonValue {
    let items = report
        .items
        .iter()
        .map(|item| {
            obj([
                ("fingerprint", JsonValue::Str(item.fingerprint.clone())),
                ("status", JsonValue::Str(item.status.as_str().to_owned())),
                ("reason", JsonValue::Str(item.reason.clone())),
            ])
        })
        .collect();
    obj([
        ("all_verified", JsonValue::Bool(report.all_verified)),
        ("items", JsonValue::Array(items)),
        ("before_test_count", usize_to_json(before_test_count)),
        ("after_test_count", usize_to_json(after_test_count)),
        ("before_assert_count", usize_to_json(before_assert_count)),
        ("after_assert_count", usize_to_json(after_assert_count)),
    ])
}

fn verdict_label_to_json(label: VerdictLabel) -> JsonValue {
    JsonValue::Str(label.as_str().to_owned())
}

fn require_str(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<String, String> {
    match map.get(key) {
        Some(JsonValue::Str(s)) => Ok(s.clone()),
        Some(_) => Err(format!("field '{key}' must be a string")),
        None => Err(format!("missing required string field '{key}'")),
    }
}

fn get_opt_str(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<String> {
    map.get(key).and_then(JsonValue::as_str).map(str::to_owned)
}

fn get_opt_f64(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<f64> {
    map.get(key)
        .and_then(JsonValue::as_f64)
        .filter(|v| v.is_finite())
}

fn get_opt_u64(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<u64> {
    map.get(key).and_then(JsonValue::as_u64)
}

fn get_opt_u32(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<u32> {
    map.get(key)
        .and_then(JsonValue::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

fn get_opt_usize(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<usize> {
    map.get(key).and_then(parse_usize)
}

fn parse_usize(val: &JsonValue) -> Option<usize> {
    val.as_u64().and_then(|v| usize::try_from(v).ok())
}
