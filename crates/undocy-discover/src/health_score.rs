//! Deterministic, size-normalized composite project health scoring (`0..=100` across 6 dimensions).

use crate::graph_ir::{HealthBreakdown, NodeKind, ProjectGraphIR};
use crate::manifest::FileAnalysis;

/// Compute a deterministic, monotonic, size-normalized [`HealthBreakdown`] for `ir`.
///
/// Uses `scale = sqrt((prod_file_count / 5.0).max(1.0))` so small repositories (`<= 5` production
/// files) keep strict per-defect penalties while larger real-world repositories (`100–1,000+`
/// files) stay differentiated instead of saturating sub-scores straight to `0`.
#[must_use]
pub fn compute_health_breakdown(ir: &ProjectGraphIR, files: &[FileAnalysis]) -> HealthBreakdown {
    let prod_files: Vec<&FileAnalysis> = files.iter().filter(|f| !f.is_test_file).collect();
    if prod_files.is_empty() {
        return HealthBreakdown::default();
    }

    let scale = ((prod_files.len() as f64) / 5.0).max(1.0).sqrt();

    // 1. Documentation score (average doc coverage ratio across production files).
    let doc_sum: f64 = prod_files
        .iter()
        .map(|f| f.doc_coverage_ratio.clamp(0.0, 1.0))
        .sum();
    let doc_score = clamp_u8(((doc_sum / prod_files.len() as f64) * 100.0).round() as i64);

    // 2. Wiring score (penalize cycles, orphans, dead exports, and layer violations).
    let wiring_raw = (ir.cycles.len() as f64 * 12.0)
        + (ir.orphans.len() as f64 * 6.0)
        + (ir.dead_exports.len() as f64 * 2.0)
        + (ir.layer_violations.len() as f64 * 8.0);
    let wiring_score = penalty_to_score(wiring_raw / scale);

    // 3. Coupling score (penalize God files and high fan-out).
    let file_nodes: Vec<_> = ir
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::File)
        .collect();
    let high_fan_out = file_nodes.iter().filter(|n| n.fan_out >= 10).count() as f64;
    let coupling_raw = (ir.god_files.len() as f64 * 8.0) + (high_fan_out * 3.0);
    let coupling_score = penalty_to_score(coupling_raw / scale);

    // 4. Quality score (penalize code smells, unused imports, duplicate logic blocks).
    let high_smells = ir
        .code_smells
        .iter()
        .filter(|s| s.severity == "high")
        .count() as f64;
    let other_smells = ir.code_smells.len() as f64 - high_smells;
    let quality_raw = (high_smells * 6.0)
        + (other_smells * 1.0)
        + (ir.unused_imports.len() as f64 * 0.8)
        + (ir.duplicate_blocks.len() as f64 * 3.0);
    let quality_score = penalty_to_score(quality_raw / scale);

    // 5. Safety score (penalize masked secrets, unsafe blocks, config drift).
    let unsafe_total: usize = prod_files.iter().map(|f| f.unsafe_count).sum();
    let drift_total = ir.config_drift.missing_in_env_example.len() as f64
        + ir.config_drift.declared_unused_deps.len() as f64;
    let safety_raw = (ir.secret_findings.len() as f64 * 10.0)
        + (unsafe_total.min(10) as f64 * 3.0)
        + (drift_total * 2.0);
    let safety_score = penalty_to_score(safety_raw / scale);

    // 6. Test coverage pairing & live runtime verification score.
    let tested_count = file_nodes
        .iter()
        .filter(|n| n.has_tests || n.runtime_verified)
        .count();
    let test_coverage_score = if file_nodes.is_empty() {
        100
    } else {
        clamp_u8(((tested_count as f64 / file_nodes.len() as f64) * 100.0).round() as i64)
    };

    // Weighted overall score (sum of weights = 100).
    let weighted = (i64::from(wiring_score) * 25
        + i64::from(quality_score) * 20
        + i64::from(safety_score) * 20
        + i64::from(coupling_score) * 15
        + i64::from(test_coverage_score) * 10
        + i64::from(doc_score) * 10)
        / 100;

    HealthBreakdown {
        overall_score: clamp_u8(weighted),
        doc_score,
        wiring_score,
        coupling_score,
        quality_score,
        safety_score,
        test_coverage_score,
    }
}

fn penalty_to_score(penalty: f64) -> u8 {
    clamp_u8((100.0 - penalty).round() as i64)
}

fn clamp_u8(v: i64) -> u8 {
    v.clamp(0, 100) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::{CodeSmell, GodFileFinding, GraphNode, SecretFinding, WiringStatus};

    fn dummy_file(rel: &str) -> FileAnalysis {
        FileAnalysis {
            rel_path: rel.to_owned(),
            doc_coverage_ratio: 0.85,
            ..FileAnalysis::default()
        }
    }

    fn dummy_node(rel: &str) -> GraphNode {
        GraphNode {
            id: format!("file:{rel}"),
            label: rel.to_owned(),
            kind: NodeKind::File,
            language: "python".to_owned(),
            file: rel.to_owned(),
            line: 0,
            loc: 20,
            wiring_status: WiringStatus::Wired,
            exported: true,
            has_docs: true,
            has_tests: true,
            complexity: 2,
            max_nesting: 1,
            fan_in: 0,
            fan_out: 0,
            runtime_verified: false,
            covered_by_sessions: Vec::new(),
        }
    }

    #[test]
    fn health_decreases_monotonically_as_faults_accumulate() {
        let mut f = dummy_file("src/app.py");
        f.doc_coverage_ratio = 1.0;
        let mut ir = ProjectGraphIR::empty(
            "demo".to_owned(),
            "L:/demo".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.nodes.push(dummy_node("src/app.py"));
        let clean = compute_health_breakdown(&ir, std::slice::from_ref(&f));
        assert_eq!(clean.overall_score, 100);

        ir.cycles
            .push(vec!["file:a.py".to_owned(), "file:b.py".to_owned()]);
        ir.orphans.push("c.py".to_owned());
        ir.secret_findings.push(SecretFinding {
            rule_id: "hardcoded_secret_literal".to_owned(),
            file: "src/app.py".to_owned(),
            line: 3,
            variable_name: "tok".to_owned(),
            length: 12,
            masked_hint: "[REDACTED]".to_owned(),
        });
        let faulted = compute_health_breakdown(&ir, &[f]);
        assert!(faulted.wiring_score < clean.wiring_score);
        assert!(faulted.safety_score < clean.safety_score);
        assert!(faulted.overall_score < clean.overall_score);
    }

    #[test]
    fn large_repo_stays_differentiated_instead_of_clamping_all_to_zero() {
        let files: Vec<FileAnalysis> = (0..150)
            .map(|i| dummy_file(&format!("pkg/mod_{i}.py")))
            .collect();
        let mut ir = ProjectGraphIR::empty(
            "big".to_owned(),
            "L:/big".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.nodes = (0..150)
            .map(|i| dummy_node(&format!("pkg/mod_{i}.py")))
            .collect();
        for i in 0..6 {
            ir.cycles.push(vec![format!("a{i}"), format!("b{i}")]);
        }
        for i in 0..7 {
            ir.orphans.push(format!("orphan_{i}.py"));
        }
        for i in 0..20 {
            ir.god_files.push(GodFileFinding {
                file: format!("pkg/mod_{i}.py"),
                loc: 500,
                fan_out: 12,
                max_complexity: 25,
            });
        }
        for i in 0..100 {
            ir.code_smells.push(CodeSmell {
                rule_id: "py_bare_except".to_owned(),
                severity: "medium".to_owned(),
                file: format!("pkg/mod_{i}.py"),
                line: 10,
                message: "smell".to_owned(),
            });
        }
        for i in 0..10 {
            ir.secret_findings.push(SecretFinding {
                rule_id: "hardcoded_secret_literal".to_owned(),
                file: format!("pkg/mod_{i}.py"),
                line: 2,
                variable_name: "tok".to_owned(),
                length: 12,
                masked_hint: "[REDACTED]".to_owned(),
            });
        }

        let h = compute_health_breakdown(&ir, &files);
        assert!(h.wiring_score > 0 && h.wiring_score < 100);
        assert!(h.coupling_score > 0 && h.coupling_score < 100);
        assert!(h.quality_score > 0 && h.quality_score < 100);
        assert!(h.safety_score > 0 && h.safety_score < 100);
    }
}
