//! Human-readable deterministic Markdown report renderer for `ur-export`.

use std::fmt::Write as _;

use ur_core::Severity;

use crate::redact_view::{RedactedBundle, RedactedFinding};

const MAX_MD_HOTSPOTS: usize = 20;
const SEVERITY_ORDER: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

/// Renders the complete structured Markdown review report from a redacted bundle.
pub(crate) fn render_markdown_from_redacted(bundle: &RedactedBundle) -> String {
    let v = &bundle.verdict;
    let mut out = String::with_capacity(4096);

    let _ = writeln!(out, "# Undocy Review Report — {}", inline_md(&v.repo_name));
    out.push('\n');

    // Summary table
    out.push_str("## Summary\n\n");
    out.push_str("| Metric | Value |\n");
    out.push_str("| --- | --- |\n");
    let _ = writeln!(out, "| Verdict | **{}** |", v.verdict.as_str());
    let _ = writeln!(out, "| Final Score | {} / 100 |", v.final_score);
    let _ = writeln!(out, "| Raw Score | {:.2} |", v.raw_score);
    let _ = writeln!(out, "| Critical Cap Applied | {} |", v.cap_applied);
    let _ = writeln!(out, "| Critical Findings | {} |", v.critical_count);
    let _ = writeln!(out, "| Total Findings | {} |", bundle.findings.len());
    let _ = writeln!(out, "| Files Scanned | {} |", v.files_scanned);
    let _ = writeln!(out, "| SLOC | {} |", v.sloc);
    let _ = writeln!(out, "| Hotspots | {} |", bundle.hotspots.len());
    let _ = writeln!(out, "| Cycles | {} |", bundle.graph.cycles.len());
    let _ = writeln!(
        out,
        "| Layer Violations | {} |",
        bundle.graph.layer_violations.len()
    );
    let _ = writeln!(out, "| Clone Clusters | {} |", bundle.clones.len());
    let _ = writeln!(out, "| Timestamp | {} |", table_cell(&v.timestamp_rfc3339));
    let _ = writeln!(
        out,
        "| Schema Version | {} |",
        table_cell(&v.schema_version)
    );
    let _ = writeln!(out, "| Tool Version | {} |", table_cell(&v.tool_version));
    out.push('\n');

    if let Some(reason) = &v.cap_reason {
        out.push_str("## Critical Cap Reason\n\n");
        let _ = writeln!(out, "> {}", inline_md(reason));
        out.push('\n');
    }

    // Pillar scores
    out.push_str("## Pillar Scores\n\n");
    if v.pillars.is_empty() {
        out.push_str("_No pillar score breakdown recorded._\n\n");
    } else {
        out.push_str("| Pillar | Score | Weight | Lambda | Raw Penalty | Density | Findings |\n");
        out.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        for p in &v.pillars {
            let _ = writeln!(
                out,
                "| {} | {:.2} | {:.2} | {:.3} | {:.2} | {:.4} | {} |",
                p.pillar.as_str(),
                p.score,
                p.weight,
                p.lambda,
                p.raw_penalty,
                p.density,
                p.finding_count
            );
        }
        out.push('\n');
    }

    // Severity distribution
    if !v.by_severity.is_empty() {
        out.push_str("### Findings by Severity\n\n");
        out.push_str("| Severity | Count |\n");
        out.push_str("| --- | ---: |\n");
        for (sev, count) in &v.by_severity {
            let _ = writeln!(out, "| {} | {} |", table_cell(sev), count);
        }
        out.push('\n');
    }

    // Top hotspots
    out.push_str("## Top Hotspots\n\n");
    if bundle.hotspots.is_empty() {
        out.push_str("_No churn hotspots reported._\n\n");
    } else {
        out.push_str("| File | Hotspot Index | Commits | Complexity | SLOC | Churn Lines |\n");
        out.push_str("| --- | ---: | ---: | ---: | ---: | ---: |\n");
        let shown = bundle.hotspots.len().min(MAX_MD_HOTSPOTS);
        for h in &bundle.hotspots[..shown] {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} |",
                table_code(&h.file),
                h.hotspot_index,
                h.commit_frequency,
                h.cognitive_complexity,
                h.sloc,
                h.churn_lines
            );
        }
        if bundle.hotspots.len() > shown {
            let _ = writeln!(
                out,
                "\n_Showing top {shown} of {} hotspots._",
                bundle.hotspots.len()
            );
        }
        out.push('\n');
    }

    // Architecture: cycles & layer violations
    out.push_str("## Architecture\n\n");
    let _ = writeln!(
        out,
        "Graph size: **{}** nodes, **{}** edges.\n",
        bundle.graph.node_count, bundle.graph.edge_count
    );

    out.push_str("### Dependency Cycles\n\n");
    if bundle.graph.cycles.is_empty() {
        out.push_str("_No dependency cycles detected._\n\n");
    } else {
        for c in &bundle.graph.cycles {
            let _ = writeln!(
                out,
                "- **{}** ({} nodes, {} edges): {}",
                inline_md(&c.scc_id),
                c.nodes.len(),
                c.edges.len(),
                c.nodes
                    .iter()
                    .map(|n| format!("`{}`", table_code(n)))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if let Some(cut) = &c.recommended_cut {
                let _ = writeln!(
                    out,
                    "  - Recommended cut: `{}` -> `{}` (impact {:.2}, shared cycles {}, fan-out {}, fan-in {})",
                    table_code(&cut.from),
                    table_code(&cut.to),
                    cut.cut_impact,
                    cut.shared_cycles,
                    cut.fan_out_from,
                    cut.fan_in_to
                );
            }
        }
        out.push('\n');
    }

    out.push_str("### Layer Violations\n\n");
    if bundle.graph.layer_violations.is_empty() {
        out.push_str("_No layer violations detected._\n\n");
    } else {
        out.push_str("| From | Layer | To | Layer | Rule | Line |\n");
        out.push_str("| --- | --- | --- | --- | --- | ---: |\n");
        for lv in &bundle.graph.layer_violations {
            let _ = writeln!(
                out,
                "| `{}` | {} | `{}` | {} | {} | {} |",
                table_code(&lv.from_file),
                table_cell(&lv.from_layer),
                table_code(&lv.to_file),
                table_cell(&lv.to_layer),
                table_cell(&lv.rule),
                lv.span.start_line
            );
        }
        out.push('\n');
    }

    // Clone clusters
    out.push_str("## Clone Clusters\n\n");
    if bundle.clones.is_empty() {
        out.push_str("_No clone clusters detected._\n\n");
    } else {
        for cluster in &bundle.clones {
            let _ = writeln!(
                out,
                "- **{}** (similarity {:.2}%):",
                inline_md(&cluster.cluster_id),
                cluster.similarity * 100.0
            );
            for member in &cluster.members {
                let _ = writeln!(
                    out,
                    "  - `{}:{}` `{}` ({} tokens)",
                    table_code(&member.file),
                    member.span.start_line,
                    table_code(&member.function),
                    member.token_count
                );
            }
        }
        out.push('\n');
    }

    // Findings grouped by severity
    out.push_str("## Findings\n\n");
    if bundle.findings.is_empty() {
        out.push_str("_No findings reported._\n\n");
    } else {
        for sev in SEVERITY_ORDER {
            let group: Vec<&RedactedFinding> = bundle
                .findings
                .iter()
                .filter(|f| f.severity == sev)
                .collect();
            if group.is_empty() {
                continue;
            }
            let _ = writeln!(
                out,
                "### {} ({})\n",
                sev.as_str().to_ascii_uppercase(),
                group.len()
            );
            for f in group {
                write_finding_md(&mut out, f);
            }
        }
    }

    // Degraded notes
    if !v.degraded_notes.is_empty() {
        out.push_str("## Degraded Notes\n\n");
        for note in &v.degraded_notes {
            let _ = writeln!(out, "- {}", inline_md(note));
        }
        out.push('\n');
    }

    out
}

fn write_finding_md(out: &mut String, f: &RedactedFinding) {
    let _ = writeln!(
        out,
        "#### [{}] {}",
        inline_md(&f.rule_id),
        inline_md(&f.title)
    );
    out.push('\n');
    let _ = writeln!(
        out,
        "- **Severity**: {} | **Pillar**: {} | **Fingerprint**: `{}`",
        f.severity.as_str(),
        f.pillar.as_str(),
        table_code(&f.fingerprint)
    );
    let _ = writeln!(
        out,
        "- **Location**: `{}:{}:{}`",
        table_code(&f.span.file),
        f.span.start_line,
        f.span.start_col
    );
    if let Some(sym) = &f.symbol {
        let _ = writeln!(out, "- **Symbol**: `{}`", table_code(sym));
    }
    if !f.tags.is_empty() {
        let tags = f
            .tags
            .iter()
            .map(|t| format!("`{}`", table_code(t)))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "- **Tags**: {tags}");
    }
    out.push('\n');

    if !f.message.trim().is_empty() {
        let _ = writeln!(out, "{}\n", f.message.trim());
    }

    if let Some(trace) = &f.taint_trace {
        let _ = writeln!(
            out,
            "**Taint trace**: `{}` -> `{}` (missing sanitizers: {})",
            table_code(&trace.source),
            table_code(&trace.sink),
            if trace.missing_sanitizer.is_empty() {
                "none".to_owned()
            } else {
                trace.missing_sanitizer.names().join(", ")
            }
        );
        for step in &trace.steps {
            let _ = writeln!(
                out,
                "- [{}] `{}` at `{}:{}` ({}): {}",
                inline_md(&step.kind),
                table_code(&step.symbol),
                table_code(&step.span.file),
                step.span.start_line,
                step.level.as_str(),
                inline_md(&step.note)
            );
        }
        out.push('\n');
    }

    if !f.snippet.trim().is_empty() {
        let fence = safe_backtick_fence(&f.snippet);
        let _ = writeln!(out, "{fence}\n{}\n{fence}\n", f.snippet.trim_end());
    }

    if let Some(rem) = &f.remediation {
        let _ = writeln!(out, "**Remediation**: {}\n", rem.trim());
    }

    if let Some(d) = &f.dossier {
        let cwe_label = d.cwe.as_deref().unwrap_or("n/a");
        let _ = writeln!(
            out,
            "**Dossier (`{}` / {})**: {}",
            table_code(&d.rule_id),
            inline_md(cwe_label),
            inline_md(&d.title)
        );
        let _ = writeln!(out, "- Safe fix: {}", inline_md(&d.safe_fix_pattern));
        if !d.references.is_empty() {
            let _ = writeln!(out, "- References: {}", d.references.join(", "));
        }
        out.push('\n');
    }
}

/// Computes a backtick fence strictly longer than any contiguous backtick run in `content`.
fn safe_backtick_fence(content: &str) -> String {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for b in content.bytes() {
        if b == b'`' {
            cur += 1;
            if cur > max_run {
                max_run = cur;
            }
        } else {
            cur = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

fn table_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn table_code(s: &str) -> String {
    table_cell(s).replace('`', "'")
}

fn inline_md(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}
