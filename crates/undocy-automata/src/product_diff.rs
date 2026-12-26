//! Synchronous product automaton BFS for cross-language behavioral equivalence
//! checking and shortest distinguishing witness generation.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::alphabet::SymbolId;
use crate::error::AutomataError;
use crate::mealy::{MealyMachine, TransitionEntry};

/// Minimal distinguishing witness proving two Mealy machines behave differently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistinguishingWitness {
    /// Action name sequence from initial state (shortest path guaranteed for first witness).
    pub sequence: Vec<String>,
    /// Output emitted by machine A on the final action.
    pub out_a: String,
    /// Output emitted by machine B on the final action.
    pub out_b: String,
    /// Step index (`sequence.len() - 1`) where divergence occurred.
    pub diverge_index: usize,
}

/// Result of diffing two Mealy machines over their Cartesian product `Q_A × Q_B`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductDiffResult {
    /// True when no reachable state pair diverged on any shared symbol.
    pub equivalent: bool,
    /// Total reachable `(q_a, q_b)` state pairs explored.
    pub explored_pairs: usize,
    /// Distinct shortest distinguishing witnesses (up to `max_witnesses`).
    pub distinguishing_witnesses: Vec<DistinguishingWitness>,
}

/// Compute behavioral equivalence via BFS over the synchronous product `Q_A × Q_B`.
///
/// Matches actions by **canonical name** rather than numeric `SymbolId`, so machines built
/// with differently ordered alphabets still compare accurately.
///
/// # Errors
/// Returns [`AutomataError::IncompatibleAlphabets`] if action name sets differ.
pub fn diff_mealy(
    machine_a: &MealyMachine,
    machine_b: &MealyMachine,
    max_witnesses: usize,
) -> Result<ProductDiffResult, AutomataError> {
    machine_a
        .alphabet
        .ensure_compatible_names(&machine_b.alphabet)?;

    let cap = max_witnesses;
    let mut symbol_pairs: Vec<(SymbolId, SymbolId, String)> =
        Vec::with_capacity(machine_a.alphabet.len());
    for sym_a in machine_a.alphabet.symbol_ids() {
        let name = machine_a
            .alphabet
            .name(sym_a)
            .ok_or(AutomataError::InvalidSymbolId {
                symbol_id: sym_a.0,
                alphabet_size: machine_a.alphabet.len(),
            })?
            .to_owned();
        let sym_b = machine_b
            .alphabet
            .id_of(&name)
            .ok_or_else(|| AutomataError::UnknownAction { name: name.clone() })?;
        symbol_pairs.push((sym_a, sym_b, name));
    }

    let mut visited: BTreeMap<(u32, u32), Vec<String>> = BTreeMap::new();
    let mut queue: VecDeque<(u32, u32)> = VecDeque::new();
    let mut witnesses: Vec<DistinguishingWitness> = Vec::new();
    let mut seen_witnesses: BTreeMap<Vec<String>, ()> = BTreeMap::new();

    let start = (machine_a.initial_state, machine_b.initial_state);
    visited.insert(start, Vec::new());
    queue.push_back(start);

    while let Some((qa, qb)) = queue.pop_front() {
        let prefix = visited.get(&(qa, qb)).cloned().unwrap_or_default();

        for (sym_a, sym_b, action_name) in &symbol_pairs {
            let ta = machine_a.transition(qa, *sym_a);
            let tb = machine_b.transition(qb, *sym_b);

            match (ta, tb) {
                (
                    TransitionEntry::Known {
                        next_state: na,
                        output: oa,
                    },
                    TransitionEntry::Known {
                        next_state: nb,
                        output: ob,
                    },
                ) => {
                    let la = machine_a.outputs.label(*oa).unwrap_or("<missing>");
                    let lb = machine_b.outputs.label(*ob).unwrap_or("<missing>");
                    if la != lb {
                        if cap == 0 {
                            return Ok(ProductDiffResult {
                                equivalent: false,
                                explored_pairs: visited.len(),
                                distinguishing_witnesses: Vec::new(),
                            });
                        }
                        let mut seq = prefix.clone();
                        seq.push(action_name.clone());
                        if seen_witnesses.insert(seq.clone(), ()).is_none() {
                            witnesses.push(DistinguishingWitness {
                                diverge_index: seq.len() - 1,
                                sequence: seq,
                                out_a: la.to_owned(),
                                out_b: lb.to_owned(),
                            });
                            if witnesses.len() >= cap {
                                return Ok(ProductDiffResult {
                                    equivalent: false,
                                    explored_pairs: visited.len(),
                                    distinguishing_witnesses: witnesses,
                                });
                            }
                        }
                    } else if let std::collections::btree_map::Entry::Vacant(entry) =
                        visited.entry((*na, *nb))
                    {
                        let mut seq = prefix.clone();
                        seq.push(action_name.clone());
                        entry.insert(seq);
                        queue.push_back((*na, *nb));
                    }
                }
                (TransitionEntry::Unknown, TransitionEntry::Unknown) => {}
                (other_a, other_b) => {
                    let label_entry = |m: &MealyMachine, e: &TransitionEntry| -> String {
                        match e {
                            TransitionEntry::Known { output, .. } => {
                                m.outputs.label(*output).unwrap_or("<missing>").to_owned()
                            }
                            TransitionEntry::Unknown => "<UNKNOWN>".to_owned(),
                            TransitionEntry::Nondeterministic { outputs } => {
                                let mut names: Vec<&str> = outputs
                                    .iter()
                                    .filter_map(|id| m.outputs.label(*id))
                                    .collect();
                                names.sort_unstable();
                                format!("<NONDET:{}>", names.join("|"))
                            }
                        }
                    };
                    let la = label_entry(machine_a, other_a);
                    let lb = label_entry(machine_b, other_b);
                    if la != lb {
                        if cap == 0 {
                            return Ok(ProductDiffResult {
                                equivalent: false,
                                explored_pairs: visited.len(),
                                distinguishing_witnesses: Vec::new(),
                            });
                        }
                        let mut seq = prefix.clone();
                        seq.push(action_name.clone());
                        if seen_witnesses.insert(seq.clone(), ()).is_none() {
                            witnesses.push(DistinguishingWitness {
                                diverge_index: seq.len() - 1,
                                sequence: seq,
                                out_a: la,
                                out_b: lb,
                            });
                            if witnesses.len() >= cap {
                                return Ok(ProductDiffResult {
                                    equivalent: false,
                                    explored_pairs: visited.len(),
                                    distinguishing_witnesses: witnesses,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(ProductDiffResult {
        equivalent: witnesses.is_empty(),
        explored_pairs: visited.len(),
        distinguishing_witnesses: witnesses,
    })
}
