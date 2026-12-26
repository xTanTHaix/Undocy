//! Deterministic static analysis rule engine and declarative Mini-Semgrep
//! structural token-pattern matcher for `undocy-review`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod checks;
mod pattern;

pub use pattern::{match_pattern_tokens, run_pattern_rules};

use std::collections::BTreeSet;

use ur_core::{CloneCluster, EffectSummary, Finding, GraphSummary, ReviewConfig, Span};
use ur_core::{Pillar, Severity, WorkspaceIr};
use ur_sha256::sha256_prefix;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Executes all per-module built-in rules (`BUG-*`, `SEC-TIMING-001`,
/// intra-module `STATE-001`, `BRIDGE-001`, `SLOP-*`) and declarative pattern
/// rules for a single [`UirModule`], returning deterministically deduplicated
/// and sorted findings.
///
/// This entry point is side-effect free and safe to call from parallel workers
/// so callers can inspect and then drop `module.tokens` before workspace-wide
/// passes run.
///
/// Output ordering is strictly `(span.file, span.start_line, rule_id, fingerprint)`.
pub fn run_module_rules(module: &ur_core::UirModule, cfg: &ReviewConfig) -> Vec<Finding> {
    let mut findings = Vec::new();

    checks::check_module_bugs(module, &mut findings);
    checks::check_module_timing_compare(module, &mut findings);
    checks::check_module_state_anomalies(module, &mut findings);
    checks::check_module_bridge_points(module, &mut findings);
    checks::check_module_slop(module, &mut findings);

    // Track lines covered by `SLOP-UNWRAP-001` so `PAT-RS-UNWRAP` does not double-report them.
    let unwrap_lines: BTreeSet<(String, u32)> = findings
        .iter()
        .filter(|f| f.rule_id == "SLOP-UNWRAP-001")
        .map(|f| (f.span.file.clone(), f.span.start_line))
        .collect();

    for pat_finding in pattern::run_module_pattern_rules(module, &cfg.patterns) {
        if pat_finding.rule_id == "PAT-RS-UNWRAP"
            && unwrap_lines.contains(&(pat_finding.span.file.clone(), pat_finding.span.start_line))
        {
            continue;
        }
        findings.push(pat_finding);
    }

    dedup_and_sort_findings(&mut findings);
    findings
}

/// Executes workspace-summary rules (`EFF-ASYNC-BLOCK-001`, `ARCH-CYCLE-001`,
/// `LAYER-001`, `CLONE-001`) that operate solely on cross-module analysis
/// summaries, returning deterministically deduplicated and sorted findings.
///
/// Output ordering is strictly `(span.file, span.start_line, rule_id, fingerprint)`.
pub fn run_workspace_summary_rules(
    effects: &EffectSummary,
    graph: &GraphSummary,
    clones: &[CloneCluster],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    checks::check_async_blocking(effects, &mut findings);
    checks::check_graph_cycles(graph, &mut findings);
    checks::check_layer_violations(graph, &mut findings);
    checks::check_clone_clusters(clones, &mut findings);

    dedup_and_sort_findings(&mut findings);
    findings
}

/// Executes every built-in rule family together with declarative pattern rules
/// configured in `cfg.patterns`, returning deterministically deduplicated and
/// sorted findings.
///
/// Equivalent to combining [`run_module_rules`] for every module in `ir` with
/// [`run_workspace_summary_rules`], then deduplicating and sorting.
///
/// Output ordering is strictly `(span.file, span.start_line, rule_id, fingerprint)`.
pub fn run_rules(
    ir: &WorkspaceIr,
    effects: &EffectSummary,
    graph: &GraphSummary,
    clones: &[CloneCluster],
    cfg: &ReviewConfig,
) -> Vec<Finding> {
    let mut findings = run_workspace_summary_rules(effects, graph, clones);

    for module in ir.modules.values() {
        findings.extend(run_module_rules(module, cfg));
    }

    dedup_and_sort_findings(&mut findings);
    findings
}

/// Computes a stable `sha256:` 16-hex-character fingerprint for a finding.
pub(crate) fn compute_fingerprint(
    rule_id: &str,
    file: &str,
    start_line: u32,
    start_col: u32,
    discriminator: &str,
) -> String {
    let mut material = String::with_capacity(rule_id.len() + file.len() + discriminator.len() + 32);
    material.push_str(rule_id);
    material.push('\0');
    material.push_str(file);
    material.push('\0');
    material.push_str(&start_line.to_string());
    material.push('\0');
    material.push_str(&start_col.to_string());
    material.push('\0');
    material.push_str(discriminator);
    format!("sha256:{}", sha256_prefix(material.as_bytes(), 16))
}

/// Parameters for constructing a normalized [`Finding`].
pub(crate) struct FindingSpec<'a> {
    pub(crate) rule_id: &'a str,
    pub(crate) pillar: Pillar,
    pub(crate) severity: Severity,
    pub(crate) title: String,
    pub(crate) message: String,
    pub(crate) span: Span,
    pub(crate) symbol: Option<String>,
    pub(crate) snippet: String,
    pub(crate) tags: Vec<String>,
    pub(crate) remediation: Option<String>,
    pub(crate) discriminator: &'a str,
}

/// Constructs a [`Finding`] with a deterministic `sha256:` fingerprint.
pub(crate) fn make_finding(spec: FindingSpec<'_>) -> Finding {
    let fingerprint = compute_fingerprint(
        spec.rule_id,
        &spec.span.file,
        spec.span.start_line,
        spec.span.start_col,
        spec.discriminator,
    );
    Finding {
        fingerprint,
        rule_id: spec.rule_id.to_string(),
        pillar: spec.pillar,
        severity: spec.severity,
        title: spec.title,
        message: spec.message,
        span: spec.span,
        symbol: spec.symbol,
        snippet: spec.snippet,
        taint_trace: None,
        tags: spec.tags,
        remediation: spec.remediation,
    }
}

/// Sorts findings deterministically by `(file, start_line, rule_id, fingerprint)`
/// and removes exact duplicates.
pub(crate) fn dedup_and_sort_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        a.span
            .file
            .cmp(&b.span.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    findings.dedup_by(|a, b| {
        a.span.file == b.span.file
            && a.span.start_line == b.span.start_line
            && a.rule_id == b.rule_id
            && a.fingerprint == b.fingerprint
    });
}

/// Returns sorted, merged inclusive 1-indexed `(start_line, end_line)` ranges
/// covered by `#[cfg(test)]` modules inside a Rust token stream.
///
/// Exposed so callers (such as `ur-cli`) can tag findings emitted inside
/// `#[cfg(test)]` blocks as `"in-test"` before dropping `module.tokens`.
#[must_use]
pub fn cfg_test_line_ranges(tokens: &[ur_core::NormalizedToken]) -> Vec<(u32, u32)> {
    let mask = compute_cfg_test_token_mask(tokens);
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let mut active: Option<(u32, u32)> = None;

    for (tok, &in_test) in tokens.iter().zip(mask.iter()) {
        if in_test {
            let s = tok.span.start_line;
            let e = tok.span.end_line.max(s);
            match active {
                Some((start, end)) if s <= end.saturating_add(1) => {
                    active = Some((start, end.max(e)));
                }
                Some(prev) => {
                    ranges.push(prev);
                    active = Some((s, e));
                }
                None => {
                    active = Some((s, e));
                }
            }
        } else if let Some(prev) = active.take() {
            ranges.push(prev);
        }
    }
    if let Some(prev) = active {
        ranges.push(prev);
    }
    ranges
}

/// Computes balanced `#[cfg(test)]` line spans inside a Rust token stream.
///
/// Both `SLOP-UNWRAP-001` and `PAT-RS-UNWRAP` reuse this helper so test modules
/// are skipped even when a caller omits `UirFunction::is_test`.
pub(crate) fn compute_cfg_test_token_mask(tokens: &[ur_core::NormalizedToken]) -> Vec<bool> {
    let mut mask = vec![false; tokens.len()];
    let mut i = 0usize;

    while i < tokens.len() {
        if let Some(attr_end) = match_cfg_test_attr(tokens, i) {
            let mut j = attr_end;
            // Skip optional visibility qualifiers (`pub`, `pub(crate)`, etc.) or extra attributes.
            while j < tokens.len() {
                if tokens[j].token == "#" {
                    if let Some(next_end) = skip_bracket_group(tokens, j + 1, "[", "]") {
                        j = next_end;
                        continue;
                    }
                }
                if tokens[j].token == "pub" {
                    j += 1;
                    if tokens.get(j).is_some_and(|t| t.token == "(") {
                        if let Some(after_vis) = skip_bracket_group(tokens, j, "(", ")") {
                            j = after_vis;
                        }
                    }
                    continue;
                }
                break;
            }

            if tokens.get(j).is_some_and(|t| t.token == "mod") {
                let mut k = j + 1;
                if tokens.get(k).is_some_and(|t| is_ident_like(&t.token)) {
                    k += 1;
                }
                if tokens.get(k).is_some_and(|t| t.token == "{") {
                    if let Some(block_end) = skip_bracket_group(tokens, k, "{", "}") {
                        for slot in &mut mask[i..block_end] {
                            *slot = true;
                        }
                        i = block_end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    mask
}

/// Checks whether `tokens[start..]` starts with `#[cfg(test)]` (or `cfg(all(..., test, ...))`).
fn match_cfg_test_attr(tokens: &[ur_core::NormalizedToken], start: usize) -> Option<usize> {
    if tokens.get(start)?.token != "#" {
        return None;
    }
    if tokens.get(start + 1)?.token != "[" {
        return None;
    }
    let attr_end = skip_bracket_group(tokens, start + 1, "[", "]")?;
    if tokens.get(start + 2)?.token != "cfg" {
        return None;
    }
    if tokens.get(start + 3)?.token != "(" {
        return None;
    }
    let cfg_end = skip_bracket_group(tokens, start + 3, "(", ")")?;
    let inner = &tokens[start + 4..cfg_end.saturating_sub(1)];
    if inner.iter().any(|t| t.token == "test") && !inner.iter().any(|t| t.token == "not") {
        return Some(attr_end);
    }
    None
}

fn skip_bracket_group(
    tokens: &[ur_core::NormalizedToken],
    open_idx: usize,
    open: &str,
    close: &str,
) -> Option<usize> {
    if tokens.get(open_idx)?.token != open {
        return None;
    }
    let mut depth = 0usize;
    for (offset, tok) in tokens[open_idx..].iter().enumerate() {
        if tok.token == open {
            depth += 1;
        } else if tok.token == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(open_idx + offset + 1);
            }
        }
    }
    None
}

fn is_ident_like(tok: &str) -> bool {
    let mut chars = tok.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests;
