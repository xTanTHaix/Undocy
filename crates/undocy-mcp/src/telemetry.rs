//! Token-budget estimator, query/sec counters, and Mermaid inline cutoff guard (Trap #13).

use serde::{Deserialize, Serialize};
use undocy_automata::{MealyMachine, render_mermaid};

/// Maximum state count for embedding Mermaid directly inside MCP tool responses.
pub const MAX_INLINE_MERMAID_STATES: usize = 30;

/// Per-session execution telemetry reported in tool responses and resource snapshots.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionMetrics {
    /// Live target step executions dispatched.
    pub target_steps: u64,
    /// Live target resets dispatched.
    pub target_resets: u64,
    /// Query-cache hits served without touching the target.
    pub cache_hits: u64,
    /// Total elapsed wall-clock milliseconds.
    pub elapsed_ms: u64,
    /// Queries per second (`0.0` when `elapsed_ms == 0`).
    pub queries_per_sec: f64,
    /// Observed grey-box branch/edge coverage percentage (`0.0..=100.0`).
    pub branch_coverage_pct: f64,
    /// Approximate token count of the compact structured summary (4 chars/token heuristic).
    pub estimated_response_tokens: usize,
}

impl SessionMetrics {
    /// Compute derived metrics safely with zero-division guards.
    #[must_use]
    pub fn compute(
        target_steps: u64,
        target_resets: u64,
        cache_hits: u64,
        elapsed_ms: u64,
        branch_coverage_pct: f64,
    ) -> Self {
        let queries_per_sec = if elapsed_ms == 0 {
            0.0
        } else {
            (target_steps as f64) / ((elapsed_ms as f64) / 1000.0)
        };
        Self {
            target_steps,
            target_resets,
            cache_hits,
            elapsed_ms,
            queries_per_sec,
            branch_coverage_pct,
            estimated_response_tokens: 0,
        }
    }
}

/// Estimate approximate LLM tokens from serialized UTF-8 byte length (`ceil(len / 4)`).
#[must_use]
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// Render inline Mermaid strictly when `state_count <= MAX_INLINE_MERMAID_STATES` (Trap #13).
#[must_use]
pub fn inline_mermaid_if_compact(machine: &MealyMachine) -> Option<String> {
    if machine.state_count <= MAX_INLINE_MERMAID_STATES {
        Some(render_mermaid(machine))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use undocy_automata::{Alphabet, OutputTable};

    #[test]
    fn mermaid_inline_cutoff_enforced_at_30_states() {
        let alpha = Alphabet::from_names(["a"]).expect("alpha");
        let outs = OutputTable::new();
        let m30 = MealyMachine::new(alpha.clone(), outs.clone(), 30, 0).expect("m30");
        let m31 = MealyMachine::new(alpha, outs, 31, 0).expect("m31");
        assert!(inline_mermaid_if_compact(&m30).is_some());
        assert!(inline_mermaid_if_compact(&m31).is_none());
        let metrics = SessionMetrics::compute(100, 10, 50, 0, 12.5);
        assert_eq!(metrics.queries_per_sec, 0.0);
    }
}
