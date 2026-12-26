//! Structural & behavioral anomaly hunter across learned Mealy state machines.
//!
//! Detects all 5 Undocy anomaly families:
//! 1. Privilege / Auth Bypass (including custom [`InvariantSpec`] rules)
//! 2. Trap / Sink States
//! 3. Broken Idempotency
//! 4. Hidden Error Recovery / Partial Mutation
//! 5. Nondeterministic / Race Transitions

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::alphabet::{ActionTag, SymbolId};
use crate::error::{AutomataError, NondeterminismContext};
use crate::mealy::{MealyMachine, TransitionEntry};

/// Severity classification for detected behavioral anomalies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational structural quirk.
    Low,
    /// Unexpected state behavior worth review.
    Medium,
    /// Likely correctness bug or broken contract.
    High,
    /// Security/authorization bypass or silent data-corruption hazard.
    Critical,
}

/// Exact taxonomy of anomalies emitted by [`hunt_anomalies`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Reached a privileged/forbidden output without traversing a required auth action.
    AuthBypass,
    /// Entered a reachable state with no transition returning toward the initial state.
    TrapState,
    /// Repeating an idempotent action twice changed state or emitted an error/crash.
    BrokenIdempotency,
    /// An action emitted an error output yet silently mutated the internal state.
    PartialMutationError,
    /// Repeating the same prefix and action produced conflicting outputs.
    NondeterministicTransition,
}

/// Optional user- or agent-supplied temporal invariant evaluated over the learned automaton.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantSpec {
    /// Human-readable invariant identifier.
    pub name: String,
    /// Output substring that must never be observed unless `required_prior_action` ran first.
    pub forbidden_output_contains: String,
    /// Action name that must appear strictly earlier in the sequence to authorize the output.
    pub required_prior_action: String,
    /// Severity reported if violated.
    #[serde(default = "default_critical")]
    pub severity: Severity,
}

const fn default_critical() -> Severity {
    Severity::Critical
}

/// Concrete anomaly witness report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anomaly {
    /// Anomaly class.
    pub kind: AnomalyKind,
    /// Severity rating.
    pub severity: Severity,
    /// Concise root-cause description.
    pub description: String,
    /// Shortest reproducing action sequence from the initial state.
    pub minimal_repro_sequence: Vec<String>,
    /// Observed output associated with the anomaly, if applicable.
    pub observed_output: Option<String>,
    /// Whether this finding was re-verified live against the target driver.
    pub live_verified: bool,
}

fn is_privileged_output(label: &str) -> bool {
    let l = label.to_ascii_lowercase();
    l.contains("admin")
        || l.contains("secret")
        || l.contains("200_admin")
        || l.contains("priv")
        || l.contains("root_ok")
        || l.contains("granted")
}

fn is_auth_action(name: &str, tags: &[ActionTag]) -> bool {
    if tags.contains(&ActionTag::Auth) {
        return true;
    }
    let l = name.to_ascii_lowercase();
    l.contains("login") || l.contains("auth") || l.contains("signin") || l.contains("authenticate")
}

fn is_idempotent_action(name: &str, tags: &[ActionTag]) -> bool {
    if tags.contains(&ActionTag::Idempotent) {
        return true;
    }
    let l = name.to_ascii_lowercase();
    l.contains("logout")
        || l.contains("cancel")
        || l.contains("reset")
        || l.contains("delete")
        || l.contains("close")
        || l.contains("revoke")
}

fn is_error_output(label: &str) -> bool {
    let l = label.to_ascii_lowercase();
    let bytes = l.as_bytes();
    let is_http_err = bytes.len() >= 3
        && (bytes[0] == b'4' || bytes[0] == b'5')
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit()
        && (bytes.len() == 3 || !bytes[3].is_ascii_alphanumeric());
    is_http_err
        || l.contains("err")
        || l.contains("fail")
        || l.contains("denied")
        || l.contains("invalid")
        || l.contains("panic")
        || l.contains("exception")
}

fn decode_seq(machine: &MealyMachine, seq: &[SymbolId]) -> Vec<String> {
    seq.iter()
        .filter_map(|&s| machine.alphabet.name(s).map(str::to_owned))
        .collect()
}

/// Inspect a learned [`MealyMachine`] and any recorded nondeterminism contexts for all
/// 5 anomaly families.
///
/// # Errors
/// Returns [`AutomataError::InvalidInvariant`] if an invariant specifies an empty pattern
/// or an unknown required action.
pub fn hunt_anomalies(
    machine: &MealyMachine,
    nondet_events: &[NondeterminismContext],
    invariants: &[InvariantSpec],
) -> Result<Vec<Anomaly>, AutomataError> {
    for inv in invariants {
        if inv.forbidden_output_contains.trim().is_empty() {
            return Err(AutomataError::InvalidInvariant {
                reason: format!(
                    "invariant '{}' has empty forbidden_output_contains",
                    inv.name
                ),
            });
        }
        if machine.alphabet.id_of(&inv.required_prior_action).is_none() {
            return Err(AutomataError::InvalidInvariant {
                reason: format!(
                    "invariant '{}' references unknown action '{}'",
                    inv.name, inv.required_prior_action
                ),
            });
        }
    }

    let mut anomalies = Vec::new();
    let access_seqs = machine.access_sequences();
    let reachable = machine.reachable_states();

    // 1. Auth / Privilege Bypass (built-in heuristic + explicit invariants).
    detect_auth_bypass(machine, invariants, &mut anomalies);

    // 2. Trap / Sink States (reachable state that cannot reach `initial_state` anymore).
    detect_trap_states(machine, &reachable, &access_seqs, &mut anomalies);

    // 3. Broken Idempotency (`a` followed by `a` jumps state or yields error/panic).
    detect_broken_idempotency(machine, &reachable, &access_seqs, &mut anomalies);

    // 4. Partial-Mutation Error (error output silently mutates state `s -> next != s`).
    detect_partial_mutation_errors(machine, &reachable, &access_seqs, &mut anomalies);

    // 5. Nondeterministic / Race Transitions.
    for (state, sym, outs) in machine.nondeterministic_transitions() {
        let Some(mut seq) = access_seqs[state as usize].clone() else {
            continue;
        };
        seq.push(sym);
        let action_name = machine.alphabet.name(sym).unwrap_or("<unknown>");
        let out_labels: Vec<&str> = outs
            .iter()
            .filter_map(|&id| machine.outputs.label(id))
            .collect();
        anomalies.push(Anomaly {
            kind: AnomalyKind::NondeterministicTransition,
            severity: Severity::Medium,
            description: format!(
                "State {state} action '{action_name}' returned conflicting outputs: {out_labels:?}"
            ),
            minimal_repro_sequence: decode_seq(machine, &seq),
            observed_output: Some(out_labels.join(" | ")),
            live_verified: false,
        });
    }
    for ctx in nondet_events {
        let mut seq = ctx.prefix.clone();
        seq.push(ctx.action.clone());
        let already = anomalies.iter().any(|a| {
            a.kind == AnomalyKind::NondeterministicTransition && a.minimal_repro_sequence == seq
        });
        if !already {
            anomalies.push(Anomaly {
                kind: AnomalyKind::NondeterministicTransition,
                severity: Severity::Medium,
                description: format!(
                    "Action '{}' diverged: '{}' vs '{}'",
                    ctx.action, ctx.expected_output, ctx.observed_output
                ),
                minimal_repro_sequence: seq,
                observed_output: Some(format!("{} | {}", ctx.expected_output, ctx.observed_output)),
                live_verified: true,
            });
        }
    }

    Ok(anomalies)
}

fn detect_auth_bypass(
    machine: &MealyMachine,
    invariants: &[InvariantSpec],
    out: &mut Vec<Anomaly>,
) {
    let auth_syms: Vec<SymbolId> = machine
        .alphabet
        .actions()
        .iter()
        .enumerate()
        .filter(|(_, a)| is_auth_action(&a.name, &a.tags))
        .map(|(i, _)| SymbolId(i as u32))
        .collect();

    // Built-in rule: privileged output reachable without executing any auth action.
    if !auth_syms.is_empty() {
        let mut visited = vec![false; machine.state_count];
        let mut queue: VecDeque<(u32, Vec<SymbolId>)> = VecDeque::new();
        visited[machine.initial_state as usize] = true;
        queue.push_back((machine.initial_state, Vec::new()));

        'bfs: while let Some((s, prefix)) = queue.pop_front() {
            for sym in machine.alphabet.symbol_ids() {
                if auth_syms.contains(&sym) {
                    continue;
                }
                match machine.transition(s, sym) {
                    TransitionEntry::Known { next_state, output } => {
                        let label = machine.outputs.label(*output).unwrap_or("");
                        if is_privileged_output(label) {
                            let mut repro = prefix.clone();
                            repro.push(sym);
                            out.push(Anomaly {
                                kind: AnomalyKind::AuthBypass,
                                severity: Severity::Critical,
                                description: format!(
                                    "Reached privileged output '{label}' without executing any auth action"
                                ),
                                minimal_repro_sequence: decode_seq(machine, &repro),
                                observed_output: Some(label.to_owned()),
                                live_verified: false,
                            });
                            break 'bfs;
                        }
                        if !visited[*next_state as usize] {
                            visited[*next_state as usize] = true;
                            let mut next_prefix = prefix.clone();
                            next_prefix.push(sym);
                            queue.push_back((*next_state, next_prefix));
                        }
                    }
                    TransitionEntry::Nondeterministic { outputs } => {
                        if let Some(label) = outputs
                            .iter()
                            .filter_map(|&id| machine.outputs.label(id))
                            .find(|lbl| is_privileged_output(lbl))
                        {
                            let mut repro = prefix.clone();
                            repro.push(sym);
                            out.push(Anomaly {
                                kind: AnomalyKind::AuthBypass,
                                severity: Severity::Critical,
                                description: format!(
                                    "Nondeterministic transition can emit privileged output '{label}' without executing any auth action"
                                ),
                                minimal_repro_sequence: decode_seq(machine, &repro),
                                observed_output: Some(label.to_owned()),
                                live_verified: false,
                            });
                            break 'bfs;
                        }
                    }
                    TransitionEntry::Unknown => {}
                }
            }
        }
    }

    // Explicit temporal invariants: `forbidden_output_contains` without `required_prior_action`.
    for inv in invariants {
        let Some(req_sym) = machine.alphabet.id_of(&inv.required_prior_action) else {
            continue;
        };
        let needle = inv.forbidden_output_contains.to_ascii_lowercase();
        let mut visited = vec![false; machine.state_count];
        let mut queue: VecDeque<(u32, Vec<SymbolId>)> = VecDeque::new();
        visited[machine.initial_state as usize] = true;
        queue.push_back((machine.initial_state, Vec::new()));

        'inv_bfs: while let Some((s, prefix)) = queue.pop_front() {
            for sym in machine.alphabet.symbol_ids() {
                if sym == req_sym {
                    continue;
                }
                match machine.transition(s, sym) {
                    TransitionEntry::Known { next_state, output } => {
                        let label = machine.outputs.label(*output).unwrap_or("");
                        if label.to_ascii_lowercase().contains(&needle) {
                            let mut repro = prefix.clone();
                            repro.push(sym);
                            out.push(Anomaly {
                                kind: AnomalyKind::AuthBypass,
                                severity: inv.severity,
                                description: format!(
                                    "Invariant '{}' violated: observed '{label}' before '{}'",
                                    inv.name, inv.required_prior_action
                                ),
                                minimal_repro_sequence: decode_seq(machine, &repro),
                                observed_output: Some(label.to_owned()),
                                live_verified: false,
                            });
                            break 'inv_bfs;
                        }
                        if !visited[*next_state as usize] {
                            visited[*next_state as usize] = true;
                            let mut next_prefix = prefix.clone();
                            next_prefix.push(sym);
                            queue.push_back((*next_state, next_prefix));
                        }
                    }
                    TransitionEntry::Nondeterministic { outputs } => {
                        if let Some(label) = outputs
                            .iter()
                            .filter_map(|&id| machine.outputs.label(id))
                            .find(|lbl| lbl.to_ascii_lowercase().contains(&needle))
                        {
                            let mut repro = prefix.clone();
                            repro.push(sym);
                            out.push(Anomaly {
                                kind: AnomalyKind::AuthBypass,
                                severity: inv.severity,
                                description: format!(
                                    "Invariant '{}' violated (nondeterministic): observed '{label}' before '{}'",
                                    inv.name, inv.required_prior_action
                                ),
                                minimal_repro_sequence: decode_seq(machine, &repro),
                                observed_output: Some(label.to_owned()),
                                live_verified: false,
                            });
                            break 'inv_bfs;
                        }
                    }
                    TransitionEntry::Unknown => {}
                }
            }
        }
    }
}

fn detect_trap_states(
    machine: &MealyMachine,
    reachable: &[u32],
    access_seqs: &[Option<Vec<SymbolId>>],
    out: &mut Vec<Anomaly>,
) {
    if reachable.len() <= 1 {
        return;
    }
    // Build reverse adjacency over deterministic transitions and find states that can return to initial.
    let mut rev: Vec<Vec<u32>> = vec![Vec::new(); machine.state_count];
    for &s in reachable {
        for sym in machine.alphabet.symbol_ids() {
            if let Some((next, _)) = machine.step(s, sym) {
                rev[next as usize].push(s);
            }
        }
    }
    let mut can_return = vec![false; machine.state_count];
    let mut queue = VecDeque::new();
    can_return[machine.initial_state as usize] = true;
    queue.push_back(machine.initial_state);
    while let Some(cur) = queue.pop_front() {
        for &prev in &rev[cur as usize] {
            if !can_return[prev as usize] {
                can_return[prev as usize] = true;
                queue.push_back(prev);
            }
        }
    }
    for &s in reachable {
        if s == machine.initial_state || can_return[s as usize] {
            continue;
        }
        let repro = access_seqs[s as usize].clone().unwrap_or_default();
        out.push(Anomaly {
            kind: AnomalyKind::TrapState,
            severity: Severity::High,
            description: format!(
                "State {s} is a sink/trap: no action sequence returns to initial state without hard reset"
            ),
            minimal_repro_sequence: decode_seq(machine, &repro),
            observed_output: None,
            live_verified: false,
        });
    }
}

fn detect_broken_idempotency(
    machine: &MealyMachine,
    reachable: &[u32],
    access_seqs: &[Option<Vec<SymbolId>>],
    out: &mut Vec<Anomaly>,
) {
    let mut reported_actions: Vec<SymbolId> = Vec::new();
    for &s in reachable {
        for sym in machine.alphabet.symbol_ids() {
            if reported_actions.contains(&sym) {
                continue;
            }
            let Some(spec) = machine.alphabet.spec(sym) else {
                continue;
            };
            if !is_idempotent_action(&spec.name, &spec.tags) {
                continue;
            }
            if let Some((s1, _o1)) = machine.step(s, sym)
                && let Some((s2, o2)) = machine.step(s1, sym)
            {
                let label2 = machine.outputs.label(o2).unwrap_or("");
                let l_low = label2.to_ascii_lowercase();
                let is_err_or_crash = is_error_output(label2) || l_low.contains("crash");
                if s2 != s1 || is_err_or_crash {
                    let mut repro = access_seqs[s as usize].clone().unwrap_or_default();
                    repro.push(sym);
                    repro.push(sym);
                    out.push(Anomaly {
                        kind: AnomalyKind::BrokenIdempotency,
                        severity: if is_err_or_crash {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        description: format!(
                            "Action '{}' is not idempotent at state {s}: second call moved {s1} -> {s2} with output '{label2}'",
                            spec.name
                        ),
                        minimal_repro_sequence: decode_seq(machine, &repro),
                        observed_output: Some(label2.to_owned()),
                        live_verified: false,
                    });
                    reported_actions.push(sym);
                }
            }
        }
    }
}

fn detect_partial_mutation_errors(
    machine: &MealyMachine,
    reachable: &[u32],
    access_seqs: &[Option<Vec<SymbolId>>],
    out: &mut Vec<Anomaly>,
) {
    let mut seen_pairs: Vec<(u32, SymbolId)> = Vec::new();
    for &s in reachable {
        for sym in machine.alphabet.symbol_ids() {
            if seen_pairs.contains(&(s, sym)) {
                continue;
            }
            if let Some((next, output)) = machine.step(s, sym) {
                let label = machine.outputs.label(output).unwrap_or("");
                if is_error_output(label) && next != s {
                    let action_name = machine.alphabet.name(sym).unwrap_or("<unknown>");
                    let mut repro = access_seqs[s as usize].clone().unwrap_or_default();
                    repro.push(sym);
                    out.push(Anomaly {
                        kind: AnomalyKind::PartialMutationError,
                        severity: Severity::High,
                        description: format!(
                            "Action '{action_name}' returned error '{label}' at state {s} yet silently transitioned to state {next}"
                        ),
                        minimal_repro_sequence: decode_seq(machine, &repro),
                        observed_output: Some(label.to_owned()),
                        live_verified: false,
                    });
                    seen_pairs.push((s, sym));
                }
            }
        }
    }
}
