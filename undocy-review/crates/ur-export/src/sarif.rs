//! Strict SARIF 2.1.0 exporter built from redacted findings and dossier entries.

use std::collections::BTreeMap;

use ur_core::Severity;
use ur_core::json::{JsonValue, to_json_pretty};

use crate::json_artifacts::{js_str, js_u32, js_usize};
use crate::redact_view::{RedactedDossier, RedactedFinding, RedactedSpan, RedactedVerdict};

/// Official JSON Schema URI for SARIF 2.1.0.
const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const TOOL_NAME: &str = "undocy-review";

struct RuleAccum<'a> {
    dossier: Option<&'a RedactedDossier>,
    fallback_title: &'a str,
    fallback_message: &'a str,
    fallback_remediation: Option<&'a str>,
    pillar_label: &'static str,
    max_severity: Severity,
}

/// Maps an internal [`Severity`] to a SARIF 2.1.0 result level string.
pub(crate) const fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// Renders a strict SARIF 2.1.0 document from already-redacted verdict and findings.
pub(crate) fn render_sarif_from_redacted(
    verdict: &RedactedVerdict,
    findings: &[RedactedFinding],
) -> String {
    let mut rule_accums: BTreeMap<&str, RuleAccum<'_>> = BTreeMap::new();
    for f in findings {
        rule_accums
            .entry(f.rule_id.as_str())
            .and_modify(|acc| {
                if f.severity.rank() > acc.max_severity.rank() {
                    acc.max_severity = f.severity;
                }
                if acc.dossier.is_none() && f.dossier.is_some() {
                    acc.dossier = f.dossier.as_ref();
                }
                if acc.fallback_remediation.is_none() && f.remediation.is_some() {
                    acc.fallback_remediation = f.remediation.as_deref();
                }
            })
            .or_insert_with(|| RuleAccum {
                dossier: f.dossier.as_ref(),
                fallback_title: f.title.as_str(),
                fallback_message: f.message.as_str(),
                fallback_remediation: f.remediation.as_deref(),
                pillar_label: f.pillar.as_str(),
                max_severity: f.severity,
            });
    }

    let mut rule_index_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rules_json = Vec::with_capacity(rule_accums.len());
    for (idx, (rule_id, acc)) in rule_accums.iter().enumerate() {
        rule_index_by_id.insert(*rule_id, idx);
        rules_json.push(build_rule_descriptor(rule_id, acc));
    }

    let results_json: Vec<JsonValue> = findings
        .iter()
        .map(|f| build_result(f, rule_index_by_id.get(f.rule_id.as_str()).copied()))
        .collect();

    let tool_version = if verdict.tool_version.trim().is_empty() {
        "0.1.0"
    } else {
        verdict.tool_version.as_str()
    };

    let mut driver = BTreeMap::new();
    driver.insert("name".to_owned(), js_str(TOOL_NAME));
    driver.insert("rules".to_owned(), JsonValue::Array(rules_json));
    driver.insert("version".to_owned(), js_str(tool_version));

    let mut tool = BTreeMap::new();
    tool.insert("driver".to_owned(), JsonValue::Object(driver));

    let mut run = BTreeMap::new();
    run.insert("results".to_owned(), JsonValue::Array(results_json));
    run.insert("tool".to_owned(), JsonValue::Object(tool));

    let mut root = BTreeMap::new();
    root.insert("$schema".to_owned(), js_str(SARIF_SCHEMA_URI));
    root.insert(
        "runs".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(run)]),
    );
    root.insert("version".to_owned(), js_str(SARIF_VERSION));

    let mut out = to_json_pretty(&JsonValue::Object(root));
    out.push('\n');
    out
}

fn build_rule_descriptor(rule_id: &str, acc: &RuleAccum<'_>) -> JsonValue {
    let short_text = acc
        .dossier
        .map(|d| d.title.as_str())
        .unwrap_or(acc.fallback_title);

    let mut short_desc = BTreeMap::new();
    short_desc.insert("text".to_owned(), js_str(short_text));

    let mut default_cfg = BTreeMap::new();
    default_cfg.insert("level".to_owned(), js_str(sarif_level(acc.max_severity)));

    let mut help = BTreeMap::new();
    help.insert("text".to_owned(), js_str(&format_rule_help(acc)));

    let mut props = BTreeMap::new();
    props.insert("pillar".to_owned(), js_str(acc.pillar_label));
    if let Some(cwe) = acc.dossier.and_then(|d| d.cwe.as_deref()) {
        props.insert("cwe".to_owned(), js_str(cwe));
    }

    let mut rule = BTreeMap::new();
    rule.insert(
        "defaultConfiguration".to_owned(),
        JsonValue::Object(default_cfg),
    );
    if let Some(d) = acc.dossier {
        let mut full_desc = BTreeMap::new();
        full_desc.insert("text".to_owned(), js_str(&d.root_cause));
        rule.insert("fullDescription".to_owned(), JsonValue::Object(full_desc));
    } else if !acc.fallback_message.is_empty() {
        let mut full_desc = BTreeMap::new();
        full_desc.insert("text".to_owned(), js_str(acc.fallback_message));
        rule.insert("fullDescription".to_owned(), JsonValue::Object(full_desc));
    }
    rule.insert("help".to_owned(), JsonValue::Object(help));
    rule.insert("id".to_owned(), js_str(rule_id));
    rule.insert("name".to_owned(), js_str(short_text));
    rule.insert("properties".to_owned(), JsonValue::Object(props));
    rule.insert("shortDescription".to_owned(), JsonValue::Object(short_desc));
    JsonValue::Object(rule)
}

fn format_rule_help(acc: &RuleAccum<'_>) -> String {
    if let Some(d) = acc.dossier {
        let mut parts = Vec::new();
        if let Some(cwe) = &d.cwe {
            parts.push(format!("{} ({cwe})", d.title));
        } else {
            parts.push(d.title.clone());
        }
        parts.push(format!("Root cause: {}", d.root_cause));
        parts.push(format!("Blast radius: {}", d.blast_radius));
        parts.push(format!("Safe fix: {}", d.safe_fix_pattern));
        if !d.references.is_empty() {
            parts.push(format!("References: {}", d.references.join(", ")));
        }
        return parts.join("\n\n");
    }

    if let Some(remediation) = acc.fallback_remediation {
        format!("{}\n\nRemediation: {remediation}", acc.fallback_title)
    } else {
        acc.fallback_title.to_owned()
    }
}

fn build_result(f: &RedactedFinding, rule_index: Option<usize>) -> JsonValue {
    let mut msg = BTreeMap::new();
    let msg_text = if f.message.trim().is_empty() {
        f.title.as_str()
    } else {
        f.message.as_str()
    };
    msg.insert("text".to_owned(), js_str(msg_text));

    let location = build_location(&f.span);

    let line_hash = if !f.fingerprint.trim().is_empty() {
        f.fingerprint.clone()
    } else {
        let material = format!("{}|{}|{}", f.span.file, f.span.start_line.max(1), f.snippet);
        ur_sha256::sha256_prefix(material.as_bytes(), 16)
    };
    let mut fingerprints = BTreeMap::new();
    fingerprints.insert("primaryLocationLineHash".to_owned(), js_str(&line_hash));

    let mut props = BTreeMap::new();
    props.insert("pillar".to_owned(), js_str(f.pillar.as_str()));
    props.insert("severity".to_owned(), js_str(f.severity.as_str()));
    if let Some(symbol) = &f.symbol {
        props.insert("symbol".to_owned(), js_str(symbol));
    }
    if !f.tags.is_empty() {
        props.insert(
            "tags".to_owned(),
            JsonValue::Array(f.tags.iter().map(|t| js_str(t)).collect()),
        );
    }

    let mut result = BTreeMap::new();
    if let Some(trace) = &f.taint_trace {
        let flow_locs: Vec<JsonValue> = trace
            .steps
            .iter()
            .map(|step| {
                let mut inner_loc = build_location(&step.span);
                if let JsonValue::Object(ref mut m) = inner_loc {
                    let mut step_msg = BTreeMap::new();
                    step_msg.insert(
                        "text".to_owned(),
                        js_str(&format!(
                            "[{}] {} ({}): {}",
                            step.kind,
                            step.symbol,
                            step.level.as_str(),
                            step.note
                        )),
                    );
                    m.insert("message".to_owned(), JsonValue::Object(step_msg));
                }
                let mut tfl = BTreeMap::new();
                tfl.insert("location".to_owned(), inner_loc);
                JsonValue::Object(tfl)
            })
            .collect();

        if !flow_locs.is_empty() {
            let mut tf = BTreeMap::new();
            tf.insert("locations".to_owned(), JsonValue::Array(flow_locs));
            let mut cf = BTreeMap::new();
            cf.insert(
                "threadFlows".to_owned(),
                JsonValue::Array(vec![JsonValue::Object(tf)]),
            );
            result.insert(
                "codeFlows".to_owned(),
                JsonValue::Array(vec![JsonValue::Object(cf)]),
            );
        }
    }

    result.insert("level".to_owned(), js_str(sarif_level(f.severity)));
    result.insert("locations".to_owned(), JsonValue::Array(vec![location]));
    result.insert("message".to_owned(), JsonValue::Object(msg));
    result.insert(
        "partialFingerprints".to_owned(),
        JsonValue::Object(fingerprints),
    );
    result.insert("properties".to_owned(), JsonValue::Object(props));
    result.insert("ruleId".to_owned(), js_str(&f.rule_id));
    if let Some(idx) = rule_index {
        result.insert("ruleIndex".to_owned(), js_usize(idx));
    }
    JsonValue::Object(result)
}

fn build_location(span: &RedactedSpan) -> JsonValue {
    let uri = span.file.replace('\\', "/");
    let start_line = span.start_line.max(1);
    let start_col = span.start_col.max(1);
    let end_line = span.end_line.max(start_line);
    let end_col = if end_line == start_line {
        span.end_col.max(start_col)
    } else {
        span.end_col.max(1)
    };

    let mut artifact_loc = BTreeMap::new();
    artifact_loc.insert("uri".to_owned(), js_str(&uri));

    let mut region = BTreeMap::new();
    region.insert("endColumn".to_owned(), js_u32(end_col));
    region.insert("endLine".to_owned(), js_u32(end_line));
    region.insert("startColumn".to_owned(), js_u32(start_col));
    region.insert("startLine".to_owned(), js_u32(start_line));

    let mut physical = BTreeMap::new();
    physical.insert(
        "artifactLocation".to_owned(),
        JsonValue::Object(artifact_loc),
    );
    physical.insert("region".to_owned(), JsonValue::Object(region));

    let mut location = BTreeMap::new();
    location.insert("physicalLocation".to_owned(), JsonValue::Object(physical));
    JsonValue::Object(location)
}
