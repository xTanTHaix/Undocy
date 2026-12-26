//! Deterministic exponential-decay scoring, critical circuit breaker,
//! counterfactual what-if simulation, and CI gate policy.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::{
    Finding, Pillar, PillarScore, ScoringConfig, Severity, Verdict, VerdictLabel, WhatIfResult,
};

use crate::CRATE_VERSION;

/// Schema version stamped onto generated [`Verdict`] records.
pub const VERDICT_SCHEMA_VERSION: &str = "1";

/// Canonical severity ordering used for fixed-order accumulation and reporting.
const ALL_SEVERITIES: [Severity; 5] = [
    Severity::Info,
    Severity::Low,
    Severity::Medium,
    Severity::High,
    Severity::Critical,
];

/// Repository metadata and aggregate telemetry bundled into a [`Verdict`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VerdictContext {
    pub repo_name: String,
    pub timestamp_rfc3339: String,
    pub sloc: usize,
    pub files_scanned: usize,
    pub hotspots_count: usize,
    pub cycles_count: usize,
    pub clones_count: usize,
    pub layer_violations_count: usize,
    pub degraded_notes: Vec<String>,
}

/// Internal deterministic scoring result shared between [`compute_verdict`] and [`what_if_fix`].
struct ScoreBreakdown {
    raw_score: f64,
    final_score: u32,
    cap_applied: u32,
    critical_count: usize,
    cap_reason: Option<String>,
    verdict: VerdictLabel,
    pillars: Vec<PillarScore>,
    by_severity: BTreeMap<String, usize>,
}

/// Computes the deterministic review [`Verdict`] for `findings` normalized by `ctx.sloc`.
///
/// Penalty points are accumulated via exact integer counts per `(pillar, severity)` and
/// summed in a fixed canonical order, guaranteeing bit-for-bit permutation invariance
/// regardless of input ordering or duplicate fingerprints.
pub fn compute_verdict(findings: &[Finding], ctx: &VerdictContext, cfg: &ScoringConfig) -> Verdict {
    let breakdown = evaluate_scores(findings.iter(), ctx.sloc, cfg);

    Verdict {
        schema_version: VERDICT_SCHEMA_VERSION.to_owned(),
        tool_version: CRATE_VERSION.to_owned(),
        repo_name: ctx.repo_name.clone(),
        timestamp_rfc3339: ctx.timestamp_rfc3339.clone(),
        sloc: ctx.sloc,
        files_scanned: ctx.files_scanned,
        raw_score: breakdown.raw_score,
        final_score: breakdown.final_score,
        cap_applied: breakdown.cap_applied,
        critical_count: breakdown.critical_count,
        cap_reason: breakdown.cap_reason,
        verdict: breakdown.verdict,
        pillars: breakdown.pillars,
        findings_count: findings.len(),
        by_severity: breakdown.by_severity,
        hotspots_count: ctx.hotspots_count,
        cycles_count: ctx.cycles_count,
        clones_count: ctx.clones_count,
        layer_violations_count: ctx.layer_violations_count,
        degraded_notes: ctx.degraded_notes.clone(),
    }
}

/// Simulates the score and verdict change after resolving `resolved_fingerprints`.
///
/// Only fingerprints present in `findings` contribute to `resolved_count`.
/// `cap_unlocked` is `true` whenever removing those findings raises the applied
/// critical-severity score ceiling (`projected_cap > original_cap`).
pub fn what_if_fix(
    findings: &[Finding],
    sloc: usize,
    resolved_fingerprints: &[String],
    cfg: &ScoringConfig,
) -> WhatIfResult {
    let resolved: BTreeSet<&str> = resolved_fingerprints.iter().map(String::as_str).collect();
    let original = evaluate_scores(findings.iter(), sloc, cfg);

    let remaining: Vec<&Finding> = findings
        .iter()
        .filter(|finding| !resolved.contains(finding.fingerprint.as_str()))
        .collect();
    let resolved_count = findings.len().saturating_sub(remaining.len());
    let projected = evaluate_scores(remaining, sloc, cfg);

    let delta_points = (projected.final_score as i32) - (original.final_score as i32);
    let cap_unlocked = projected.cap_applied > original.cap_applied;

    WhatIfResult {
        original_score: original.final_score,
        projected_score: projected.final_score,
        original_raw_score: original.raw_score,
        projected_raw_score: projected.raw_score,
        original_cap: original.cap_applied,
        projected_cap: projected.cap_applied,
        delta_points,
        original_verdict: original.verdict,
        projected_verdict: projected.verdict,
        resolved_count,
        cap_unlocked,
    }
}

/// Evaluates the CI exit code policy against a computed [`Verdict`].
///
/// Returns:
/// - `2` when `verdict.critical_count > max_critical`
/// - `1` when `verdict.final_score < min_score`
/// - `0` otherwise
#[must_use]
pub fn check_ci_gate(verdict: &Verdict, max_critical: usize, min_score: u32) -> i32 {
    if verdict.critical_count > max_critical {
        return 2;
    }
    if verdict.final_score < min_score {
        return 1;
    }
    0
}

/// Reduced scoring weight applied to findings originating inside test files or `#[cfg(test)]` blocks.
///
/// Test findings remain transparently reported in `findings_count` and `by_severity`,
/// while avoiding production-blocking critical caps for synthetic fixtures.
const TEST_FINDING_WEIGHT: f64 = 0.25;

fn is_test_finding(finding: &Finding) -> bool {
    ur_core::is_test_path(&finding.span.file) || finding.tags.iter().any(|t| t == "in-test")
}

fn evaluate_scores<'a, I>(findings: I, sloc: usize, cfg: &ScoringConfig) -> ScoreBreakdown
where
    I: IntoIterator<Item = &'a Finding>,
{
    let mut prod_matrix = [[0u64; 5]; 5];
    let mut test_matrix = [[0u64; 5]; 5];
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for sev in ALL_SEVERITIES {
        by_severity.insert(sev.as_str().to_owned(), 0usize);
    }

    let mut critical_rules: BTreeMap<&'a str, usize> = BTreeMap::new();
    let mut critical_count = 0usize;

    for finding in findings {
        let p_idx = pillar_index(finding.pillar);
        let s_idx = severity_index(finding.severity);
        let in_test = is_test_finding(finding);
        if in_test {
            test_matrix[p_idx][s_idx] = test_matrix[p_idx][s_idx].saturating_add(1);
        } else {
            prod_matrix[p_idx][s_idx] = prod_matrix[p_idx][s_idx].saturating_add(1);
        }

        if let Some(slot) = by_severity.get_mut(finding.severity.as_str()) {
            *slot = slot.saturating_add(1);
        }

        if !in_test && finding.severity == Severity::Critical {
            critical_count = critical_count.saturating_add(1);
            let entry = critical_rules.entry(finding.rule_id.as_str()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    let denom = compute_sloc_denominator(sloc, cfg);
    let mut pillars = Vec::with_capacity(Pillar::ALL.len());
    let mut weighted_sum = 0.0_f64;

    for pillar in Pillar::ALL {
        let p_idx = pillar_index(pillar);
        let mut raw_penalty = 0.0_f64;
        let mut finding_count = 0usize;

        for sev in ALL_SEVERITIES {
            let s_idx = severity_index(sev);
            let prod_count = prod_matrix[p_idx][s_idx];
            let test_count = test_matrix[p_idx][s_idx];
            if prod_count > 0 || test_count > 0 {
                // Accumulating per-severity integer counts in fixed order avoids float-order drift.
                let weighted_count =
                    (prod_count as f64) + (test_count as f64) * TEST_FINDING_WEIGHT;
                raw_penalty += weighted_count * sev.penalty_points();
                finding_count =
                    finding_count.saturating_add(prod_count.saturating_add(test_count) as usize);
            }
        }

        let density = raw_penalty / denom;
        let lambda = sanitize_non_negative(cfg.lambdas.for_pillar(pillar));
        let weight = sanitize_non_negative(cfg.weights.for_pillar(pillar));

        // Short-circuit zero penalty or zero decay so 0.0 * inf cannot introduce NaN.
        let score = if raw_penalty == 0.0 || lambda == 0.0 {
            100.0
        } else {
            clamp_score_f64(100.0 * (-lambda * density).exp())
        };

        weighted_sum += weight * score;
        pillars.push(PillarScore {
            pillar,
            weight,
            lambda,
            raw_penalty,
            density,
            score,
            finding_count,
        });
    }

    let raw_score = clamp_score_f64(weighted_sum);
    let cap_applied = cfg.critical_caps.cap_for_count(critical_count).min(100);
    let rounded_raw = raw_score.round().clamp(0.0, 100.0) as u32;
    let final_score = rounded_raw.min(cap_applied);

    let cap_reason = format_cap_reason(critical_count, cap_applied, &critical_rules);
    let verdict = classify_verdict(critical_count, final_score, cfg);

    ScoreBreakdown {
        raw_score,
        final_score,
        cap_applied,
        critical_count,
        cap_reason,
        verdict,
        pillars,
        by_severity,
    }
}

fn compute_sloc_denominator(sloc: usize, cfg: &ScoringConfig) -> f64 {
    let min_k_loc = if cfg.min_k_loc.is_finite() && cfg.min_k_loc > 0.0 {
        cfg.min_k_loc
    } else {
        1.0
    };
    let exponent = if cfg.sloc_exponent.is_finite() && cfg.sloc_exponent > 0.0 {
        cfg.sloc_exponent
    } else {
        0.85
    };
    let k_loc = (sloc as f64 / 1000.0).max(min_k_loc);
    let denom = k_loc.powf(exponent);
    if denom.is_finite() && denom > 0.0 {
        denom
    } else {
        1.0
    }
}

fn sanitize_non_negative(value: f64) -> f64 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        0.0
    }
}

fn clamp_score_f64(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 100.0)
    } else if value.is_infinite() && value.is_sign_positive() {
        100.0
    } else {
        0.0
    }
}

fn classify_verdict(critical_count: usize, final_score: u32, cfg: &ScoringConfig) -> VerdictLabel {
    if critical_count > 0 {
        VerdictLabel::Block
    } else if final_score >= cfg.approve_min_score {
        VerdictLabel::Approve
    } else if final_score >= cfg.approve_with_notes_min_score {
        VerdictLabel::ApproveWithNotes
    } else if final_score >= cfg.request_changes_min_score {
        VerdictLabel::RequestChanges
    } else {
        VerdictLabel::Block
    }
}

fn format_cap_reason(
    critical_count: usize,
    cap_applied: u32,
    critical_rules: &BTreeMap<&str, usize>,
) -> Option<String> {
    if critical_count == 0 {
        return None;
    }

    let mut rule_parts = Vec::with_capacity(critical_rules.len());
    for (rule_id, count) in critical_rules {
        if *count > 1 {
            rule_parts.push(format!("{rule_id} (x{count})"));
        } else {
            rule_parts.push((*rule_id).to_owned());
        }
    }

    let noun = if critical_count == 1 {
        "finding"
    } else {
        "findings"
    };
    Some(format!(
        "{critical_count} critical {noun} cap (<= {cap_applied}): {}",
        rule_parts.join(", ")
    ))
}

const fn pillar_index(pillar: Pillar) -> usize {
    match pillar {
        Pillar::Security => 0,
        Pillar::Correctness => 1,
        Pillar::Architecture => 2,
        Pillar::Complexity => 3,
        Pillar::Hygiene => 4,
    }
}

const fn severity_index(severity: Severity) -> usize {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}
