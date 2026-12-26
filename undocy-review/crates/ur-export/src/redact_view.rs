//! Fail-closed redaction airlock converting raw export inputs into redacted views.
//!
//! Every arbitrary or untrusted text field passes through
//! [`ur_redact::redact_text`] before any exporter renders JSON, JSONL, SARIF,
//! Markdown, or HTML.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use ur_core::{
    CloneCluster, CloneMember, CutEdge, DossierEntry, Finding, GraphCycle, GraphSummary,
    HotspotEntry, LayerViolation, Pillar, PillarScore, RedactionConfig, SanitizerMask, Severity,
    Span, TaintLevel, TaintTrace, Verdict, VerdictLabel,
};

use crate::ExportBundle;

/// Redacted representation of a [`Span`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RedactedSpan {
    pub(crate) file: String,
    pub(crate) start_byte: usize,
    pub(crate) end_byte: usize,
    pub(crate) start_line: u32,
    pub(crate) start_col: u32,
    pub(crate) end_line: u32,
    pub(crate) end_col: u32,
}

impl RedactedSpan {
    pub(crate) fn from_raw(span: &Span, cfg: &RedactionConfig) -> Self {
        Self {
            file: ur_redact::redact_path(&span.file, cfg),
            start_byte: span.start_byte,
            end_byte: span.end_byte,
            start_line: span.start_line,
            start_col: span.start_col,
            end_line: span.end_line,
            end_col: span.end_col,
        }
    }
}

/// Redacted representation of a [`TaintStep`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RedactedTaintStep {
    pub(crate) kind: String,
    pub(crate) symbol: String,
    pub(crate) span: RedactedSpan,
    pub(crate) level: TaintLevel,
    pub(crate) mask: SanitizerMask,
    pub(crate) note: String,
}

/// Redacted representation of a [`TaintTrace`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RedactedTaintTrace {
    pub(crate) source: String,
    pub(crate) sink: String,
    pub(crate) required_sanitizer: SanitizerMask,
    pub(crate) missing_sanitizer: SanitizerMask,
    pub(crate) steps: Vec<RedactedTaintStep>,
}

impl RedactedTaintTrace {
    fn from_raw(trace: &TaintTrace, cfg: &RedactionConfig) -> Self {
        let steps = trace
            .steps
            .iter()
            .map(|step| RedactedTaintStep {
                kind: redact_str(&step.kind, cfg),
                symbol: redact_str(&step.symbol, cfg),
                span: RedactedSpan::from_raw(&step.span, cfg),
                level: step.level,
                mask: step.mask,
                note: redact_str(&step.note, cfg),
            })
            .collect();

        Self {
            source: redact_str(&trace.source, cfg),
            sink: redact_str(&trace.sink, cfg),
            required_sanitizer: trace.required_sanitizer,
            missing_sanitizer: trace.missing_sanitizer,
            steps,
        }
    }
}

/// Redacted representation of a [`DossierEntry`] attached to a finding rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RedactedDossier {
    pub(crate) rule_id: String,
    pub(crate) title: String,
    pub(crate) cwe: Option<String>,
    pub(crate) pillar: Pillar,
    pub(crate) root_cause: String,
    pub(crate) blast_radius: String,
    pub(crate) real_world_casualties: String,
    pub(crate) safe_fix_pattern: String,
    pub(crate) references: Vec<String>,
}

impl RedactedDossier {
    pub(crate) fn lookup_redacted(raw_rule_id: &str, cfg: &RedactionConfig) -> Option<Self> {
        let entry: DossierEntry = ur_dossier::get_dossier(raw_rule_id)?;
        Some(Self {
            rule_id: redact_str(&entry.rule_id, cfg),
            title: redact_str(&entry.title, cfg),
            cwe: entry.cwe.as_deref().map(|s| redact_str(s, cfg)),
            pillar: entry.pillar,
            root_cause: redact_str(&entry.root_cause, cfg),
            blast_radius: redact_str(&entry.blast_radius, cfg),
            real_world_casualties: redact_str(&entry.real_world_casualties, cfg),
            safe_fix_pattern: redact_str(&entry.safe_fix_pattern, cfg),
            references: entry
                .references
                .iter()
                .map(|r| redact_str(r, cfg))
                .collect(),
        })
    }
}

/// Redacted representation of a [`Finding`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RedactedFinding {
    pub(crate) fingerprint: String,
    pub(crate) rule_id: String,
    pub(crate) pillar: Pillar,
    pub(crate) severity: Severity,
    pub(crate) title: String,
    pub(crate) message: String,
    pub(crate) span: RedactedSpan,
    pub(crate) symbol: Option<String>,
    pub(crate) snippet: String,
    pub(crate) taint_trace: Option<RedactedTaintTrace>,
    pub(crate) tags: Vec<String>,
    pub(crate) remediation: Option<String>,
    pub(crate) dossier: Option<RedactedDossier>,
}

impl RedactedFinding {
    pub(crate) fn from_raw(f: &Finding, cfg: &RedactionConfig) -> Self {
        let dossier = RedactedDossier::lookup_redacted(&f.rule_id, cfg);
        Self {
            fingerprint: redact_str(&f.fingerprint, cfg),
            rule_id: redact_str(&f.rule_id, cfg),
            pillar: f.pillar,
            severity: f.severity,
            title: redact_str(&f.title, cfg),
            message: redact_str(&f.message, cfg),
            span: RedactedSpan::from_raw(&f.span, cfg),
            symbol: f.symbol.as_deref().map(|s| redact_str(s, cfg)),
            snippet: redact_str(&f.snippet, cfg),
            taint_trace: f
                .taint_trace
                .as_ref()
                .map(|t| RedactedTaintTrace::from_raw(t, cfg)),
            tags: f.tags.iter().map(|t| redact_str(t, cfg)).collect(),
            remediation: f.remediation.as_deref().map(|s| redact_str(s, cfg)),
            dossier,
        }
    }
}

/// Redacts and deterministically sorts findings (highest severity first).
pub(crate) fn redact_and_sort_findings(
    findings: &[Finding],
    cfg: &RedactionConfig,
) -> Vec<RedactedFinding> {
    let mut out: Vec<RedactedFinding> = findings
        .iter()
        .map(|f| RedactedFinding::from_raw(f, cfg))
        .collect();
    out.sort_by(|a, b| {
        Reverse(a.severity.rank())
            .cmp(&Reverse(b.severity.rank()))
            .then_with(|| a.span.file.cmp(&b.span.file))
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.span.start_col.cmp(&b.span.start_col))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    out
}

/// Redacted representation of a [`Verdict`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RedactedVerdict {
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
    pub(crate) verdict: VerdictLabel,
    pub(crate) pillars: Vec<PillarScore>,
    pub(crate) findings_count: usize,
    pub(crate) by_severity: BTreeMap<String, usize>,
    pub(crate) hotspots_count: usize,
    pub(crate) cycles_count: usize,
    pub(crate) clones_count: usize,
    pub(crate) layer_violations_count: usize,
    pub(crate) degraded_notes: Vec<String>,
}

impl RedactedVerdict {
    pub(crate) fn from_raw(v: &Verdict, cfg: &RedactionConfig) -> Self {
        let mut by_severity = BTreeMap::new();
        for (sev_key, count) in &v.by_severity {
            let safe_key = redact_str(sev_key, cfg);
            *by_severity.entry(safe_key).or_insert(0) += *count;
        }

        let mut pillars = v.pillars.clone();
        pillars.sort_by_key(|p| p.pillar);

        Self {
            schema_version: redact_str(&v.schema_version, cfg),
            tool_version: redact_str(&v.tool_version, cfg),
            repo_name: redact_str(&v.repo_name, cfg),
            timestamp_rfc3339: redact_str(&v.timestamp_rfc3339, cfg),
            sloc: v.sloc,
            files_scanned: v.files_scanned,
            raw_score: v.raw_score,
            final_score: v.final_score,
            cap_applied: v.cap_applied,
            critical_count: v.critical_count,
            cap_reason: v.cap_reason.as_deref().map(|s| redact_str(s, cfg)),
            verdict: v.verdict,
            pillars,
            findings_count: v.findings_count,
            by_severity,
            hotspots_count: v.hotspots_count,
            cycles_count: v.cycles_count,
            clones_count: v.clones_count,
            layer_violations_count: v.layer_violations_count,
            degraded_notes: v
                .degraded_notes
                .iter()
                .map(|n| redact_str(n, cfg))
                .collect(),
        }
    }
}

/// Redacted representation of a [`HotspotEntry`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RedactedHotspot {
    pub(crate) file: String,
    pub(crate) commit_frequency: u64,
    pub(crate) cognitive_complexity: u32,
    pub(crate) hotspot_index: u64,
    pub(crate) sloc: usize,
    pub(crate) churn_lines: u64,
}

pub(crate) fn redact_and_sort_hotspots(
    hotspots: &[HotspotEntry],
    cfg: &RedactionConfig,
) -> Vec<RedactedHotspot> {
    let mut out: Vec<RedactedHotspot> = hotspots
        .iter()
        .map(|h| RedactedHotspot {
            file: ur_redact::redact_path(&h.file, cfg),
            commit_frequency: h.commit_frequency,
            cognitive_complexity: h.cognitive_complexity,
            hotspot_index: h.hotspot_index,
            sloc: h.sloc,
            churn_lines: h.churn_lines,
        })
        .collect();
    out.sort_by(|a, b| {
        Reverse(a.hotspot_index)
            .cmp(&Reverse(b.hotspot_index))
            .then_with(|| a.file.cmp(&b.file))
    });
    out
}

/// Redacted representation of a [`CutEdge`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RedactedCutEdge {
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) shared_cycles: usize,
    pub(crate) fan_out_from: usize,
    pub(crate) fan_in_to: usize,
    pub(crate) cut_impact: f64,
}

impl RedactedCutEdge {
    fn from_raw(cut: &CutEdge, cfg: &RedactionConfig) -> Self {
        Self {
            from: ur_redact::redact_path(&cut.from, cfg),
            to: ur_redact::redact_path(&cut.to, cfg),
            shared_cycles: cut.shared_cycles,
            fan_out_from: cut.fan_out_from,
            fan_in_to: cut.fan_in_to,
            cut_impact: cut.cut_impact,
        }
    }
}

/// Redacted representation of a [`GraphCycle`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RedactedCycle {
    pub(crate) scc_id: String,
    pub(crate) nodes: Vec<String>,
    pub(crate) edges: Vec<(String, String)>,
    pub(crate) recommended_cut: Option<RedactedCutEdge>,
}

impl RedactedCycle {
    fn from_raw(cycle: &GraphCycle, cfg: &RedactionConfig) -> Self {
        let mut nodes: Vec<String> = cycle
            .nodes
            .iter()
            .map(|n| ur_redact::redact_path(n, cfg))
            .collect();
        nodes.sort();
        let mut edges: Vec<(String, String)> = cycle
            .edges
            .iter()
            .map(|(a, b)| {
                (
                    ur_redact::redact_path(a, cfg),
                    ur_redact::redact_path(b, cfg),
                )
            })
            .collect();
        edges.sort();
        Self {
            scc_id: redact_str(&cycle.scc_id, cfg),
            nodes,
            edges,
            recommended_cut: cycle
                .recommended_cut
                .as_ref()
                .map(|c| RedactedCutEdge::from_raw(c, cfg)),
        }
    }
}

/// Redacted representation of a [`LayerViolation`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RedactedLayerViolation {
    pub(crate) from_file: String,
    pub(crate) to_file: String,
    pub(crate) from_layer: String,
    pub(crate) to_layer: String,
    pub(crate) rule: String,
    pub(crate) span: RedactedSpan,
}

impl RedactedLayerViolation {
    fn from_raw(lv: &LayerViolation, cfg: &RedactionConfig) -> Self {
        Self {
            from_file: ur_redact::redact_path(&lv.from_file, cfg),
            to_file: ur_redact::redact_path(&lv.to_file, cfg),
            from_layer: redact_str(&lv.from_layer, cfg),
            to_layer: redact_str(&lv.to_layer, cfg),
            rule: redact_str(&lv.rule, cfg),
            span: RedactedSpan::from_raw(&lv.span, cfg),
        }
    }
}

/// Redacted representation of a [`GraphSummary`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RedactedGraph {
    pub(crate) node_count: usize,
    pub(crate) edge_count: usize,
    pub(crate) nodes: Vec<String>,
    pub(crate) edges: Vec<(String, String)>,
    pub(crate) cycles: Vec<RedactedCycle>,
    pub(crate) layer_violations: Vec<RedactedLayerViolation>,
}

impl RedactedGraph {
    pub(crate) fn from_raw(g: &GraphSummary, cfg: &RedactionConfig) -> Self {
        let mut nodes: Vec<String> = g
            .nodes
            .iter()
            .map(|n| ur_redact::redact_path(n, cfg))
            .collect();
        nodes.sort();
        let mut edges: Vec<(String, String)> = g
            .edges
            .iter()
            .map(|(a, b)| {
                (
                    ur_redact::redact_path(a, cfg),
                    ur_redact::redact_path(b, cfg),
                )
            })
            .collect();
        edges.sort();
        let mut cycles: Vec<RedactedCycle> = g
            .cycles
            .iter()
            .map(|c| RedactedCycle::from_raw(c, cfg))
            .collect();
        cycles.sort_by(|a, b| a.scc_id.cmp(&b.scc_id));
        let mut layer_violations: Vec<RedactedLayerViolation> = g
            .layer_violations
            .iter()
            .map(|lv| RedactedLayerViolation::from_raw(lv, cfg))
            .collect();
        layer_violations.sort_by(|a, b| {
            a.from_file
                .cmp(&b.from_file)
                .then_with(|| a.to_file.cmp(&b.to_file))
                .then_with(|| a.rule.cmp(&b.rule))
                .then_with(|| a.span.start_line.cmp(&b.span.start_line))
        });

        Self {
            node_count: g.node_count,
            edge_count: g.edge_count,
            nodes,
            edges,
            cycles,
            layer_violations,
        }
    }
}

/// Redacted representation of a [`CloneMember`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RedactedCloneMember {
    pub(crate) file: String,
    pub(crate) function: String,
    pub(crate) span: RedactedSpan,
    pub(crate) token_count: usize,
}

impl RedactedCloneMember {
    fn from_raw(m: &CloneMember, cfg: &RedactionConfig) -> Self {
        Self {
            file: ur_redact::redact_path(&m.file, cfg),
            function: redact_str(&m.function, cfg),
            span: RedactedSpan::from_raw(&m.span, cfg),
            token_count: m.token_count,
        }
    }
}

/// Redacted representation of a [`CloneCluster`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RedactedCloneCluster {
    pub(crate) cluster_id: String,
    pub(crate) similarity: f64,
    pub(crate) members: Vec<RedactedCloneMember>,
}

pub(crate) fn redact_and_sort_clones(
    clones: &[CloneCluster],
    cfg: &RedactionConfig,
) -> Vec<RedactedCloneCluster> {
    let mut out: Vec<RedactedCloneCluster> = clones
        .iter()
        .map(|c| {
            let mut members: Vec<RedactedCloneMember> = c
                .members
                .iter()
                .map(|m| RedactedCloneMember::from_raw(m, cfg))
                .collect();
            members.sort_by(|a, b| {
                a.file
                    .cmp(&b.file)
                    .then_with(|| a.span.start_line.cmp(&b.span.start_line))
                    .then_with(|| a.function.cmp(&b.function))
            });
            RedactedCloneCluster {
                cluster_id: redact_str(&c.cluster_id, cfg),
                similarity: c.similarity,
                members,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.similarity
            .total_cmp(&a.similarity)
            .then_with(|| a.cluster_id.cmp(&b.cluster_id))
    });
    out
}

/// Redacts all components of an [`ExportBundle`] once for multi-artifact export.
#[derive(Clone, Debug)]
pub(crate) struct RedactedBundle {
    pub(crate) verdict: RedactedVerdict,
    pub(crate) findings: Vec<RedactedFinding>,
    pub(crate) graph: RedactedGraph,
    pub(crate) hotspots: Vec<RedactedHotspot>,
    pub(crate) clones: Vec<RedactedCloneCluster>,
    pub(crate) max_html_bytes: usize,
}

impl RedactedBundle {
    pub(crate) fn from_bundle(bundle: &ExportBundle<'_>) -> Self {
        Self {
            verdict: RedactedVerdict::from_raw(bundle.verdict, bundle.redact_cfg),
            findings: redact_and_sort_findings(bundle.findings, bundle.redact_cfg),
            graph: RedactedGraph::from_raw(bundle.graph, bundle.redact_cfg),
            hotspots: redact_and_sort_hotspots(bundle.hotspots, bundle.redact_cfg),
            clones: redact_and_sort_clones(bundle.clones, bundle.redact_cfg),
            max_html_bytes: bundle.max_html_bytes,
        }
    }
}

/// Passes a single string through the fail-closed redaction airlock.
///
/// Runs [`ur_redact::redact_text`] first, then performs a targeted suffix check
/// after `-` boundaries for configured non-dash-leading prefixes (for example
/// `repo-AKIA...` or `SCC-ghp_...`) because `ur-redact` intentionally keeps
/// `-` unsplit inside tokens like `sk-...` and `xoxb-...`.
#[inline]
pub(crate) fn redact_str(input: &str, cfg: &RedactionConfig) -> String {
    let first_pass = ur_redact::redact_text(input, cfg).text;
    redact_hyphen_prefixed_secrets(&first_pass, cfg)
}

fn redact_hyphen_prefixed_secrets(input: &str, cfg: &RedactionConfig) -> String {
    if !input.contains('-') || cfg.prefixes.is_empty() {
        return input.to_owned();
    }

    let prefixes: Vec<&str> = cfg
        .prefixes
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty() && !p.starts_with('-'))
        .collect();
    if prefixes.is_empty() {
        return input.to_owned();
    }

    // Fast bail-out if none of the configured prefixes appear after a '-'.
    if !prefixes.iter().any(|p| input.contains(p)) {
        return input.to_owned();
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let bytes = input.as_bytes();

    while cursor < bytes.len() {
        let Some(rel_dash) = input[cursor..].find('-') else {
            out.push_str(&input[cursor..]);
            break;
        };
        let dash_pos = cursor + rel_dash;
        let suffix_start = dash_pos + 1;
        out.push_str(&input[cursor..suffix_start]);
        cursor = suffix_start;

        if suffix_start >= bytes.len() {
            break;
        }
        let tail = &input[suffix_start..];
        if !prefixes.iter().any(|p| tail.starts_with(p)) {
            continue;
        }

        // Bound the candidate segment to the next whitespace or hard delimiter.
        let tok_len = tail
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\''
                            | '`'
                            | ','
                            | ';'
                            | '='
                            | '('
                            | ')'
                            | '['
                            | ']'
                            | '{'
                            | '}'
                            | '<'
                            | '>'
                            | ':'
                            | '@'
                            | '\\'
                            | '?'
                            | '&'
                            | '|'
                            | '/'
                    )
            })
            .unwrap_or(tail.len());
        let candidate = &tail[..tok_len];
        let res = ur_redact::redact_text(candidate, cfg);
        if res.redaction_count > 0 {
            out.push_str(&res.text);
            cursor = suffix_start + tok_len;
        }
    }

    out
}

/// Redacts a slice of strings element-wise.
pub(crate) fn redact_str_slice(inputs: &[String], cfg: &RedactionConfig) -> Vec<String> {
    inputs.iter().map(|s| redact_str(s, cfg)).collect()
}
