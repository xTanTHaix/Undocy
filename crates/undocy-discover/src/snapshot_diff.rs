//! Snapshot delta engine comparing previous and current [`ProjectGraphIR`] instances.

use std::collections::BTreeSet;

use crate::graph_ir::{NodeKind, ProjectDelta, ProjectGraphIR};

/// Compute a deterministic [`ProjectDelta`] between `previous` and `current`.
#[must_use]
pub fn compute_project_delta(
    previous: Option<&ProjectGraphIR>,
    current: &ProjectGraphIR,
) -> ProjectDelta {
    let Some(prev) = previous else {
        return ProjectDelta {
            baseline_only: true,
            ..ProjectDelta::default()
        };
    };

    let prev_files: BTreeSet<&str> = prev
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::File)
        .map(|n| n.file.as_str())
        .collect();
    let curr_files: BTreeSet<&str> = current
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::File)
        .map(|n| n.file.as_str())
        .collect();

    let added_files = diff_set(&curr_files, &prev_files);
    let removed_files = diff_set(&prev_files, &curr_files);

    let prev_cycles: BTreeSet<Vec<String>> = prev.cycles.iter().cloned().collect();
    let curr_cycles: BTreeSet<Vec<String>> = current.cycles.iter().cloned().collect();
    let new_cycles: Vec<Vec<String>> = curr_cycles.difference(&prev_cycles).cloned().collect();
    let resolved_cycles: Vec<Vec<String>> = prev_cycles.difference(&curr_cycles).cloned().collect();

    let prev_orphans: BTreeSet<&str> = prev.orphans.iter().map(String::as_str).collect();
    let curr_orphans: BTreeSet<&str> = current.orphans.iter().map(String::as_str).collect();
    let new_orphans = diff_set(&curr_orphans, &prev_orphans);
    let resolved_orphans = diff_set(&prev_orphans, &curr_orphans);

    let prev_dead: BTreeSet<&str> = prev.dead_exports.iter().map(String::as_str).collect();
    let curr_dead: BTreeSet<&str> = current.dead_exports.iter().map(String::as_str).collect();
    let new_dead_exports = diff_set(&curr_dead, &prev_dead);

    let prev_contracts: BTreeSet<&str> = prev.entities.iter().map(|e| e.id.as_str()).collect();
    let curr_contracts: BTreeSet<&str> = current.entities.iter().map(|e| e.id.as_str()).collect();
    let added_contracts = diff_set(&curr_contracts, &prev_contracts);
    let removed_contracts = diff_set(&prev_contracts, &curr_contracts);

    let prev_env: BTreeSet<&str> = prev.env_reads.iter().map(String::as_str).collect();
    let curr_env: BTreeSet<&str> = current.env_reads.iter().map(String::as_str).collect();
    let new_env_keys = diff_set(&curr_env, &prev_env);

    // Track ONLY redacted `file:line (rule_id)` labels for secret delta — never raw values.
    let prev_secrets: BTreeSet<String> = prev
        .secret_findings
        .iter()
        .map(|s| format!("{}:{} ({})", s.file, s.line, s.rule_id))
        .collect();
    let curr_secrets: BTreeSet<String> = current
        .secret_findings
        .iter()
        .map(|s| format!("{}:{} ({})", s.file, s.line, s.rule_id))
        .collect();
    let new_secrets: Vec<String> = curr_secrets.difference(&prev_secrets).cloned().collect();

    let health_delta =
        i16::from(current.health.overall_score) - i16::from(prev.health.overall_score);

    ProjectDelta {
        baseline_only: false,
        previous_analyzed_at: Some(prev.analyzed_at.clone()),
        added_files,
        removed_files,
        new_cycles,
        resolved_cycles,
        new_orphans,
        resolved_orphans,
        new_dead_exports,
        health_delta,
        added_contracts,
        removed_contracts,
        new_env_keys,
        new_secrets,
    }
}

fn diff_set(a: &BTreeSet<&str>, b: &BTreeSet<&str>) -> Vec<String> {
    a.difference(b).map(|s| (*s).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::{GraphNode, WiringStatus};

    #[test]
    fn computes_baseline_and_incremental_deltas() {
        let mut base = ProjectGraphIR::empty(
            "demo".to_owned(),
            "L:/demo".to_owned(),
            "2026-12-19T10:00:00Z".to_owned(),
        );
        base.health.overall_score = 90;
        base.nodes.push(GraphNode {
            id: "file:a.py".to_owned(),
            label: "a.py".to_owned(),
            kind: NodeKind::File,
            language: "python".to_owned(),
            file: "a.py".to_owned(),
            line: 0,
            loc: 10,
            wiring_status: WiringStatus::Wired,
            exported: true,
            has_docs: true,
            has_tests: true,
            complexity: 1,
            max_nesting: 1,
            fan_in: 0,
            fan_out: 0,
            runtime_verified: false,
            covered_by_sessions: Vec::new(),
        });

        let d0 = compute_project_delta(None, &base);
        assert!(d0.baseline_only);

        let mut next = base.clone();
        next.analyzed_at = "2026-12-19T11:00:00Z".to_owned();
        next.health.overall_score = 78;
        next.orphans.push("b.py".to_owned());
        next.nodes.push(GraphNode {
            id: "file:b.py".to_owned(),
            label: "b.py".to_owned(),
            kind: NodeKind::File,
            language: "python".to_owned(),
            file: "b.py".to_owned(),
            line: 0,
            loc: 20,
            wiring_status: WiringStatus::OrphanFile,
            exported: false,
            has_docs: false,
            has_tests: false,
            complexity: 2,
            max_nesting: 1,
            fan_in: 0,
            fan_out: 0,
            runtime_verified: false,
            covered_by_sessions: Vec::new(),
        });

        let d1 = compute_project_delta(Some(&base), &next);
        assert!(!d1.baseline_only);
        assert_eq!(d1.added_files, vec!["b.py"]);
        assert_eq!(d1.new_orphans, vec!["b.py"]);
        assert_eq!(d1.health_delta, -12);
    }
}
