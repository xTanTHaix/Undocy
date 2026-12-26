//! Pure string synthesis of Mermaid diagrams, Markdown behavioral specs, pytest/cargo
//! regression suites, and OpenAPI draft skeletons (zero filesystem I/O).

use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::anomaly_hunter::Anomaly;
use crate::mealy::{MealyMachine, TransitionEntry};
use crate::product_diff::DistinguishingWitness;

/// Output artifact formats supported by `undocy_synthesize_artifacts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactFormat {
    /// Mermaid `stateDiagram-v2`.
    Mermaid,
    /// Human-readable Markdown state transition & environment report.
    MarkdownSpec,
    /// Executable Python `pytest` regression suite.
    Pytest,
    /// Executable Rust `cargo test` regression suite.
    RustTest,
    /// Draft OpenAPI 3.1 YAML skeleton derived from learned transitions.
    OpenapiDraft,
}

/// Optional contextual metadata embedded into generated specs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SynthesisContext {
    /// Target identifier (`py:...`, `rs:...`, `pyo3:...`).
    pub target_id: String,
    /// Whether active learning converged cleanly.
    pub converged: bool,
    /// Observed branch coverage percentage, if grey-box instrumentation ran.
    pub branch_coverage_pct: Option<f64>,
    /// Environment variable keys observed during quarantine audit.
    pub env_reads: Vec<String>,
    /// Intercepted filesystem/network/subprocess side effects.
    pub side_effects: Vec<String>,
    /// Detected behavioral anomalies.
    pub anomalies: Vec<Anomaly>,
    /// Optional differential witnesses (legacy vs rewrite).
    pub witnesses: Vec<DistinguishingWitness>,
}

/// Synthesized text artifact ready to persist or return via MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedArtifact {
    /// Artifact format identifier.
    pub format: ArtifactFormat,
    /// Suggested workspace-relative output path.
    pub suggested_path: String,
    /// Generated artifact text.
    pub content: String,
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert_str(0, "t_");
    }
    out
}

fn escape_mermaid(raw: &str) -> String {
    raw.replace('"', "'")
        .replace(':', " - ")
        .replace(['\n', '\r'], " ")
}

fn escape_py_str(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn escape_rs_str(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Synthesize requested artifact formats purely in memory from `machine` and `ctx`.
#[must_use]
pub fn synthesize_artifacts(
    machine: &MealyMachine,
    ctx: &SynthesisContext,
    formats: &[ArtifactFormat],
    include_anomaly_tests: bool,
) -> Vec<SynthesizedArtifact> {
    let slug = sanitize_ident(&ctx.target_id);
    formats
        .iter()
        .map(|&format| match format {
            ArtifactFormat::Mermaid => SynthesizedArtifact {
                format,
                suggested_path: format!("docs/undocy_{slug}.mmd"),
                content: render_mermaid(machine),
            },
            ArtifactFormat::MarkdownSpec => SynthesizedArtifact {
                format,
                suggested_path: format!("docs/undocy_{slug}_spec.md"),
                content: render_markdown_spec(machine, ctx),
            },
            ArtifactFormat::Pytest => SynthesizedArtifact {
                format,
                suggested_path: format!("tests/test_undocy_{slug}.py"),
                content: render_pytest(machine, ctx, include_anomaly_tests),
            },
            ArtifactFormat::RustTest => SynthesizedArtifact {
                format,
                suggested_path: format!("tests/undocy_{slug}_regression.rs"),
                content: render_rust_test(machine, ctx, include_anomaly_tests),
            },
            ArtifactFormat::OpenapiDraft => SynthesizedArtifact {
                format,
                suggested_path: format!("docs/undocy_{slug}_openapi.yaml"),
                content: render_openapi_draft(machine, ctx),
            },
        })
        .collect()
}

/// Render a Mermaid `stateDiagram-v2` string for `machine`.
#[must_use]
pub fn render_mermaid(machine: &MealyMachine) -> String {
    let mut out = String::from("stateDiagram-v2\n");
    let _ = writeln!(out, "    [*] --> S{}", machine.initial_state);
    for s in 0..machine.state_count as u32 {
        for sym in machine.alphabet.symbol_ids() {
            let action = escape_mermaid(machine.alphabet.name(sym).unwrap_or("?"));
            match machine.transition(s, sym) {
                TransitionEntry::Known { next_state, output } => {
                    let label = escape_mermaid(machine.outputs.label(*output).unwrap_or("?"));
                    let _ = writeln!(out, "    S{s} --> S{next_state} : {action} / {label}");
                }
                TransitionEntry::Nondeterministic { outputs } => {
                    let labels: Vec<String> = outputs
                        .iter()
                        .filter_map(|&id| machine.outputs.label(id).map(escape_mermaid))
                        .collect();
                    let _ = writeln!(
                        out,
                        "    S{s} --> S{s} : {action} / NONDET({})",
                        labels.join("|")
                    );
                }
                TransitionEntry::Unknown => {}
            }
        }
    }
    out
}

fn render_markdown_spec(machine: &MealyMachine, ctx: &SynthesisContext) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Behavioral Specification: `{}`\n", ctx.target_id);
    let _ = writeln!(
        out,
        "- **Converged:** `{}`",
        if ctx.converged {
            "true"
        } else {
            "false (budget-bounded model — untested branches may remain)"
        }
    );
    let _ = writeln!(out, "- **States:** `{}`", machine.state_count);
    let _ = writeln!(
        out,
        "- **Alphabet Size (`|Σ|`):** `{}`",
        machine.alphabet.len()
    );
    if let Some(cov) = ctx.branch_coverage_pct {
        let _ = writeln!(out, "- **Observed Branch Coverage:** `{cov:.2}%`");
    }
    out.push_str("\n## State Transition Table\n\n| State | Action | Next State | Output |\n| --- | --- | --- | --- |\n");
    for s in 0..machine.state_count as u32 {
        for sym in machine.alphabet.symbol_ids() {
            let action = machine.alphabet.name(sym).unwrap_or("?");
            match machine.transition(s, sym) {
                TransitionEntry::Known { next_state, output } => {
                    let label = machine.outputs.label(*output).unwrap_or("?");
                    let _ = writeln!(out, "| `S{s}` | `{action}` | `S{next_state}` | `{label}` |");
                }
                TransitionEntry::Nondeterministic { outputs } => {
                    let labels: Vec<&str> = outputs
                        .iter()
                        .filter_map(|&id| machine.outputs.label(id))
                        .collect();
                    let _ = writeln!(
                        out,
                        "| `S{s}` | `{action}` | `NONDET` | `{}` |",
                        labels.join(" \\| ")
                    );
                }
                TransitionEntry::Unknown => {
                    let _ = writeln!(out, "| `S{s}` | `{action}` | `UNKNOWN` | `-` |");
                }
            }
        }
    }
    if !ctx.env_reads.is_empty() {
        out.push_str("\n## Observed Environment Reads\n");
        for key in &ctx.env_reads {
            let _ = writeln!(out, "- `{key}`");
        }
    }
    if !ctx.side_effects.is_empty() {
        out.push_str("\n## Intercepted Side Effects\n");
        for se in &ctx.side_effects {
            let _ = writeln!(out, "- {se}");
        }
    }
    if !ctx.anomalies.is_empty() {
        out.push_str("\n## Detected Anomalies\n");
        for anomaly in &ctx.anomalies {
            let _ = writeln!(
                out,
                "- **{:?} ({:?})**: {} — repro: `{:?}`",
                anomaly.kind, anomaly.severity, anomaly.description, anomaly.minimal_repro_sequence
            );
        }
    }
    if !ctx.witnesses.is_empty() {
        out.push_str("\n## Differential Witnesses\n");
        for w in &ctx.witnesses {
            let _ = writeln!(
                out,
                "- `{:?}` -> A=`{}` vs B=`{}`",
                w.sequence, w.out_a, w.out_b
            );
        }
    }
    out
}

fn render_pytest(
    machine: &MealyMachine,
    ctx: &SynthesisContext,
    include_anomaly_tests: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\"\"\"Auto-synthesized Undocy behavioral regression suite for {}.",
        escape_py_str(&ctx.target_id)
    );
    if !ctx.converged {
        out.push_str("NOTE: Model did not reach full convergence; treat as partial oracle.\n");
    }
    out.push_str("\"\"\"\n\nfrom __future__ import annotations\n\n");
    out.push_str("import pytest\n\n\n");
    out.push_str("def _run_sequence(target_runner, sequence: list[str]) -> list[str]:\n");
    out.push_str("    \"\"\"Reset target via caller-provided fixture and execute actions.\"\"\"\n");
    out.push_str("    target_runner.reset()\n");
    out.push_str("    return [target_runner.step(action) for action in sequence]\n\n\n");

    let access_seqs = machine.access_sequences();
    out.push_str("TRANSITION_CASES = [\n");
    for s in 0..machine.state_count as u32 {
        let Some(acc) = &access_seqs[s as usize] else {
            continue;
        };
        for sym in machine.alphabet.symbol_ids() {
            if let TransitionEntry::Known { output, .. } = machine.transition(s, sym) {
                let mut seq = acc.clone();
                seq.push(sym);
                let (outs, _, complete) = machine.run(&seq);
                if !complete {
                    continue;
                }
                let seq_lits: Vec<String> = seq
                    .iter()
                    .filter_map(|&id| {
                        machine
                            .alphabet
                            .name(id)
                            .map(|n| format!("\"{}\"", escape_py_str(n)))
                    })
                    .collect();
                let last_label = machine.outputs.label(*output).unwrap_or("");
                let _ = writeln!(
                    out,
                    "    ([{}], \"{}\"),  # state S{s}, len={}",
                    seq_lits.join(", "),
                    escape_py_str(last_label),
                    outs.len()
                );
            }
        }
    }
    out.push_str("]\n\n\n");
    out.push_str("@pytest.mark.parametrize(\"sequence,expected_last\", TRANSITION_CASES)\n");
    out.push_str("def test_transition_cover(target_runner, sequence: list[str], expected_last: str) -> None:\n");
    out.push_str("    \"\"\"Verify observed final output matches the learned Mealy model.\"\"\"\n");
    out.push_str("    outputs = _run_sequence(target_runner, sequence)\n");
    out.push_str("    assert outputs[-1] == expected_last\n");

    if include_anomaly_tests && (!ctx.anomalies.is_empty() || !ctx.witnesses.is_empty()) {
        for (idx, anomaly) in ctx.anomalies.iter().enumerate() {
            let seq_lits: Vec<String> = anomaly
                .minimal_repro_sequence
                .iter()
                .map(|s| format!("\"{}\"", escape_py_str(s)))
                .collect();
            let _ = write!(
                out,
                "\n\ndef test_anomaly_repro_{idx}(target_runner) -> None:\n    \"\"\"Repro {:?}: {}.\"\"\"\n    outputs = _run_sequence(target_runner, [{}])\n    assert len(outputs) == {}\n",
                anomaly.kind,
                escape_py_str(&anomaly.description),
                seq_lits.join(", "),
                anomaly.minimal_repro_sequence.len()
            );
            if let Some(obs) = &anomaly.observed_output {
                let _ = writeln!(out, "    assert outputs[-1] == \"{}\"", escape_py_str(obs));
            }
        }
        for (idx, w) in ctx.witnesses.iter().enumerate() {
            let seq_lits: Vec<String> = w
                .sequence
                .iter()
                .map(|s| format!("\"{}\"", escape_py_str(s)))
                .collect();
            let _ = write!(
                out,
                "\n\ndef test_diff_witness_{idx}(target_runner) -> None:\n    \"\"\"Differential witness: expected legacy '{}' vs rewrite '{}'.\"\"\"\n    outputs = _run_sequence(target_runner, [{}])\n    assert outputs[-1] == \"{}\"\n",
                escape_py_str(&w.out_a),
                escape_py_str(&w.out_b),
                seq_lits.join(", "),
                escape_py_str(&w.out_a)
            );
        }
    }
    out
}

fn render_rust_test(
    machine: &MealyMachine,
    ctx: &SynthesisContext,
    include_anomaly_tests: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "//! Auto-synthesized Undocy behavioral regression tests for `{}`.",
        ctx.target_id
    );
    if !ctx.converged {
        out.push_str("//! NOTE: Model did not converge completely within query budget.\n");
    }
    out.push_str("\n/// Transition expectation `(sequence, expected_last_output)`.\n");
    out.push_str("pub const TRANSITION_CASES: &[(&[&str], &str)] = &[\n");

    let access_seqs = machine.access_sequences();
    for s in 0..machine.state_count as u32 {
        let Some(acc) = &access_seqs[s as usize] else {
            continue;
        };
        for sym in machine.alphabet.symbol_ids() {
            if let TransitionEntry::Known { output, .. } = machine.transition(s, sym) {
                let mut seq = acc.clone();
                seq.push(sym);
                let seq_lits: Vec<String> = seq
                    .iter()
                    .filter_map(|&id| {
                        machine
                            .alphabet
                            .name(id)
                            .map(|n| format!("\"{}\"", escape_rs_str(n)))
                    })
                    .collect();
                let last_label = machine.outputs.label(*output).unwrap_or("");
                let _ = writeln!(
                    out,
                    "    (&[{}], \"{}\"),",
                    seq_lits.join(", "),
                    escape_rs_str(last_label)
                );
            }
        }
    }
    out.push_str("];\n\n");

    out.push_str("/// Execute all learned transition checks against a harness callback.\n");
    out.push_str("pub fn verify_transition_cover<F>(mut run_seq: F)\nwhere\n    F: FnMut(&[&str]) -> Vec<String>,\n{\n");
    out.push_str("    for (sequence, expected_last) in TRANSITION_CASES {\n");
    out.push_str("        let outputs = run_seq(sequence);\n");
    out.push_str("        assert_eq!(outputs.last().map(String::as_str), Some(*expected_last), \"mismatch on {sequence:?}\");\n");
    out.push_str("    }\n}\n");

    if include_anomaly_tests && !ctx.witnesses.is_empty() {
        out.push_str("\n/// Differential mismatch witness `(sequence, expected_a, expected_b)`.\n");
        out.push_str("pub const DIFF_WITNESSES: &[(&[&str], &str, &str)] = &[\n");
        for w in &ctx.witnesses {
            let seq_lits: Vec<String> = w
                .sequence
                .iter()
                .map(|s| format!("\"{}\"", escape_rs_str(s)))
                .collect();
            let _ = writeln!(
                out,
                "    (&[{}], \"{}\", \"{}\"),",
                seq_lits.join(", "),
                escape_rs_str(&w.out_a),
                escape_rs_str(&w.out_b)
            );
        }
        out.push_str("];\n");
    }

    if include_anomaly_tests && !ctx.anomalies.is_empty() {
        out.push_str("\n/// Anomaly repro sequences `(kind, sequence)`.\n");
        out.push_str("pub const ANOMALY_WITNESSES: &[(&str, &[&str])] = &[\n");
        for a in &ctx.anomalies {
            let seq_lits: Vec<String> = a
                .minimal_repro_sequence
                .iter()
                .map(|s| format!("\"{}\"", escape_rs_str(s)))
                .collect();
            let _ = writeln!(out, "    (\"{:?}\", &[{}]),", a.kind, seq_lits.join(", "));
        }
        out.push_str("];\n");
    }
    out
}

fn render_openapi_draft(machine: &MealyMachine, ctx: &SynthesisContext) -> String {
    let mut out = String::new();
    out.push_str("openapi: 3.1.0\ninfo:\n");
    let _ = writeln!(
        out,
        "  title: \"Undocy Draft — {}\"",
        escape_py_str(&ctx.target_id)
    );
    out.push_str("  version: 0.1.0\npaths:\n");
    for action in machine.alphabet.actions() {
        let path_slug = sanitize_ident(&action.name);
        let _ = writeln!(out, "  /action/{path_slug}:\n    post:");
        let _ = writeln!(
            out,
            "      operationId: {}\n      summary: \"Observed action '{}'\"",
            sanitize_ident(&action.name),
            escape_py_str(&action.name)
        );
        out.push_str(
            "      responses:\n        '200':\n          description: Observed abstract response\n",
        );
    }
    out
}
