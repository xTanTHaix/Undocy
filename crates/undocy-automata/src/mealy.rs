//! Compact Mealy machine representation and canonical Myhill-Nerode minimization.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::alphabet::{Alphabet, OutputId, OutputTable, SymbolId};
use crate::error::AutomataError;

/// Transition cell inside a [`MealyMachine`], explicitly modeling partial and flaky edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitionEntry {
    /// Deterministic transition to `next_state` emitting `output`.
    Known {
        /// Destination state index.
        next_state: u32,
        /// Emitted abstract output symbol.
        output: OutputId,
    },
    /// Transition has not been observed or specified.
    Unknown,
    /// Transition produced conflicting outputs for the same input prefix.
    Nondeterministic {
        /// Distinct outputs observed on this edge.
        outputs: Vec<OutputId>,
    },
}

/// Compact row-major (CSR-equivalent fixed-stride) deterministic/partial Mealy machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MealyMachine {
    /// Input alphabet `Σ`.
    pub alphabet: Alphabet,
    /// Interned output label table.
    pub outputs: OutputTable,
    /// Number of states `|Q|`.
    pub state_count: usize,
    /// Initial state index (always `< state_count`).
    pub initial_state: u32,
    /// Flat transition table of length `state_count * alphabet.len()`.
    transitions: Vec<TransitionEntry>,
}

impl MealyMachine {
    /// Allocate a new Mealy machine with all transitions initialized to [`TransitionEntry::Unknown`].
    ///
    /// # Errors
    /// Returns [`AutomataError::InvalidStateId`] if `state_count == 0` or `initial_state >= state_count`.
    pub fn new(
        alphabet: Alphabet,
        outputs: OutputTable,
        state_count: usize,
        initial_state: u32,
    ) -> Result<Self, AutomataError> {
        if state_count == 0 || (initial_state as usize) >= state_count {
            return Err(AutomataError::InvalidStateId {
                state_id: initial_state,
                state_count,
            });
        }
        let table_len =
            state_count
                .checked_mul(alphabet.len())
                .ok_or(AutomataError::IdOverflow {
                    table: "mealy_transitions",
                })?;
        Ok(Self {
            alphabet,
            outputs,
            state_count,
            initial_state,
            transitions: vec![TransitionEntry::Unknown; table_len],
        })
    }

    fn cell_index(&self, state: u32, symbol: SymbolId) -> Result<usize, AutomataError> {
        if (state as usize) >= self.state_count {
            return Err(AutomataError::InvalidStateId {
                state_id: state,
                state_count: self.state_count,
            });
        }
        self.alphabet.validate_symbol(symbol)?;
        Ok((state as usize) * self.alphabet.len() + (symbol.0 as usize))
    }

    /// Set a deterministic transition `(state, symbol) -> (next_state, output)`.
    ///
    /// # Errors
    /// Returns [`AutomataError`] if any ID is out of range.
    pub fn set_transition(
        &mut self,
        state: u32,
        symbol: SymbolId,
        next_state: u32,
        output: OutputId,
    ) -> Result<(), AutomataError> {
        if (next_state as usize) >= self.state_count {
            return Err(AutomataError::InvalidStateId {
                state_id: next_state,
                state_count: self.state_count,
            });
        }
        if (output.0 as usize) >= self.outputs.len() {
            return Err(AutomataError::InvalidOutputId {
                output_id: output.0,
                output_count: self.outputs.len(),
            });
        }
        let idx = self.cell_index(state, symbol)?;
        self.transitions[idx] = TransitionEntry::Known { next_state, output };
        Ok(())
    }

    /// Mark `(state, symbol)` as nondeterministic with all observed outputs.
    ///
    /// # Errors
    /// Returns [`AutomataError`] if IDs are out of range.
    pub fn set_nondeterministic(
        &mut self,
        state: u32,
        symbol: SymbolId,
        mut observed_outputs: Vec<OutputId>,
    ) -> Result<(), AutomataError> {
        for &out_id in &observed_outputs {
            if (out_id.0 as usize) >= self.outputs.len() {
                return Err(AutomataError::InvalidOutputId {
                    output_id: out_id.0,
                    output_count: self.outputs.len(),
                });
            }
        }
        observed_outputs.sort_unstable();
        observed_outputs.dedup();
        let idx = self.cell_index(state, symbol)?;
        self.transitions[idx] = TransitionEntry::Nondeterministic {
            outputs: observed_outputs,
        };
        Ok(())
    }

    /// Read a transition entry without panicking.
    #[must_use]
    pub fn transition(&self, state: u32, symbol: SymbolId) -> &TransitionEntry {
        let idx = (state as usize)
            .saturating_mul(self.alphabet.len())
            .saturating_add(symbol.0 as usize);
        self.transitions
            .get(idx)
            .unwrap_or(&TransitionEntry::Unknown)
    }

    /// Execute one step from `state` on `symbol`, returning `(next_state, output)` when deterministic.
    #[must_use]
    pub fn step(&self, state: u32, symbol: SymbolId) -> Option<(u32, OutputId)> {
        match self.transition(state, symbol) {
            TransitionEntry::Known { next_state, output } => Some((*next_state, *output)),
            TransitionEntry::Unknown | TransitionEntry::Nondeterministic { .. } => None,
        }
    }

    /// Run a symbol sequence starting at `from_state`, returning outputs and final state.
    ///
    /// Stops gracefully at the first unknown or nondeterministic transition; the boolean
    /// indicates whether the entire sequence completed deterministically.
    #[must_use]
    pub fn run_from(&self, from_state: u32, seq: &[SymbolId]) -> (Vec<OutputId>, u32, bool) {
        let mut cur = from_state;
        let mut outs = Vec::with_capacity(seq.len());
        for &sym in seq {
            match self.step(cur, sym) {
                Some((next, out)) => {
                    outs.push(out);
                    cur = next;
                }
                None => return (outs, cur, false),
            }
        }
        (outs, cur, true)
    }

    /// Run a sequence from [`Self::initial_state`].
    #[must_use]
    pub fn run(&self, seq: &[SymbolId]) -> (Vec<OutputId>, u32, bool) {
        self.run_from(self.initial_state, seq)
    }

    /// Compute the deterministic BFS state-cover: shortest access sequence per reachable state.
    #[must_use]
    pub fn access_sequences(&self) -> Vec<Option<Vec<SymbolId>>> {
        let mut access: Vec<Option<Vec<SymbolId>>> = vec![None; self.state_count];
        let mut queue = VecDeque::new();
        access[self.initial_state as usize] = Some(Vec::new());
        queue.push_back(self.initial_state);

        while let Some(state) = queue.pop_front() {
            let prefix = access[state as usize].clone().unwrap_or_default();
            for sym in self.alphabet.symbol_ids() {
                if let Some((next, _)) = self.step(state, sym)
                    && access[next as usize].is_none()
                {
                    let mut next_seq = prefix.clone();
                    next_seq.push(sym);
                    access[next as usize] = Some(next_seq);
                    queue.push_back(next);
                }
            }
        }
        access
    }

    /// Return all reachable state indices in canonical BFS order.
    #[must_use]
    pub fn reachable_states(&self) -> Vec<u32> {
        let mut visited = vec![false; self.state_count];
        let mut order = Vec::with_capacity(self.state_count);
        let mut queue = VecDeque::new();
        visited[self.initial_state as usize] = true;
        queue.push_back(self.initial_state);
        while let Some(state) = queue.pop_front() {
            order.push(state);
            for sym in self.alphabet.symbol_ids() {
                if let Some((next, _)) = self.step(state, sym)
                    && !visited[next as usize]
                {
                    visited[next as usize] = true;
                    queue.push_back(next);
                }
            }
        }
        order
    }

    /// Return the total number of deterministic transitions stored in this machine.
    #[must_use]
    pub fn known_transition_count(&self) -> usize {
        self.transitions
            .iter()
            .filter(|e| matches!(e, TransitionEntry::Known { .. }))
            .count()
    }

    /// Return `(state, symbol, outputs)` for every transition flagged nondeterministic.
    #[must_use]
    pub fn nondeterministic_transitions(&self) -> Vec<(u32, SymbolId, Vec<OutputId>)> {
        let mut out = Vec::new();
        let alpha_len = self.alphabet.len();
        for s in 0..self.state_count {
            for a in 0..alpha_len {
                if let TransitionEntry::Nondeterministic { outputs } =
                    &self.transitions[s * alpha_len + a]
                {
                    out.push((s as u32, SymbolId(a as u32), outputs.clone()));
                }
            }
        }
        out
    }

    /// Return true when every `(state, symbol)` pair has a deterministic [`TransitionEntry::Known`].
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.transitions
            .iter()
            .all(|e| matches!(e, TransitionEntry::Known { .. }))
    }

    /// Compute a distinguishing suffix between two states, if one exists.
    #[must_use]
    pub fn distinguishing_suffix(&self, s1: u32, s2: u32) -> Option<Vec<SymbolId>> {
        if s1 == s2 || (s1 as usize) >= self.state_count || (s2 as usize) >= self.state_count {
            return None;
        }
        let mut visited = vec![false; self.state_count * self.state_count];
        let mut queue: VecDeque<(u32, u32)> = VecDeque::new();
        type PairParent = Option<((u32, u32), SymbolId)>;
        let mut parent: BTreeMap<(u32, u32), PairParent> = BTreeMap::new();

        let start = (s1, s2);
        visited[(s1 as usize) * self.state_count + (s2 as usize)] = true;
        queue.push_back(start);
        parent.insert(start, None);

        while let Some((a, b)) = queue.pop_front() {
            for sym in self.alphabet.symbol_ids() {
                match (self.transition(a, sym), self.transition(b, sym)) {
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
                        if oa != ob {
                            let mut suffix = vec![sym];
                            let mut cur = (a, b);
                            while let Some(Some((prev, prev_sym))) = parent.get(&cur) {
                                suffix.push(*prev_sym);
                                cur = *prev;
                            }
                            suffix.reverse();
                            return Some(suffix);
                        }
                        let key = (*na as usize) * self.state_count + (*nb as usize);
                        if !visited[key] {
                            visited[key] = true;
                            parent.insert((*na, *nb), Some(((a, b), sym)));
                            queue.push_back((*na, *nb));
                        }
                    }
                    _ => {
                        if self.transition(a, sym) != self.transition(b, sym) {
                            let mut suffix = vec![sym];
                            let mut cur = (a, b);
                            while let Some(Some((prev, prev_sym))) = parent.get(&cur) {
                                suffix.push(*prev_sym);
                                cur = *prev;
                            }
                            suffix.reverse();
                            return Some(suffix);
                        }
                    }
                }
            }
        }
        None
    }

    /// Minimize the Mealy machine via reachability pruning, Moore partition refinement
    /// (Myhill-Nerode congruence), and canonical BFS state renumbering.
    ///
    /// # Errors
    /// Returns [`AutomataError`] if internal transition construction fails.
    pub fn minimize(&self) -> Result<Self, AutomataError> {
        let reachable = self.reachable_states();
        let mut old_to_reach = vec![None; self.state_count];
        for (idx, &old_s) in reachable.iter().enumerate() {
            old_to_reach[old_s as usize] = Some(idx);
        }
        let n = reachable.len();
        let alpha_len = self.alphabet.len();

        // Build per-state output signature used for initial 0-equivalence partition.
        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        enum OutSig {
            Known(OutputId),
            Unknown,
            Nondet(Vec<OutputId>),
        }

        let sig_of = |old_s: u32| -> Vec<OutSig> {
            let mut sig = Vec::with_capacity(alpha_len);
            for a in 0..alpha_len {
                let entry = self.transition(old_s, SymbolId(a as u32));
                sig.push(match entry {
                    TransitionEntry::Known { output, .. } => OutSig::Known(*output),
                    TransitionEntry::Unknown => OutSig::Unknown,
                    TransitionEntry::Nondeterministic { outputs } => {
                        OutSig::Nondet(outputs.clone())
                    }
                });
            }
            sig
        };

        let mut class_of = vec![0usize; n];
        let mut sig_map: BTreeMap<Vec<OutSig>, usize> = BTreeMap::new();
        for (i, &old_s) in reachable.iter().enumerate() {
            let sig = sig_of(old_s);
            let next_id = sig_map.len();
            let cid = *sig_map.entry(sig).or_insert(next_id);
            class_of[i] = cid;
        }
        let mut num_classes = sig_map.len();

        // Refine until every state in a block transitions to identical target blocks per symbol.
        loop {
            let mut refine_map: BTreeMap<(usize, Vec<Option<usize>>), usize> = BTreeMap::new();
            let mut next_class_of = vec![0usize; n];
            for (i, &old_s) in reachable.iter().enumerate() {
                let mut dest_sig = Vec::with_capacity(alpha_len);
                for a in 0..alpha_len {
                    let target = match self.transition(old_s, SymbolId(a as u32)) {
                        TransitionEntry::Known { next_state, .. } => {
                            old_to_reach[*next_state as usize].map(|ri| class_of[ri])
                        }
                        TransitionEntry::Unknown | TransitionEntry::Nondeterministic { .. } => None,
                    };
                    dest_sig.push(target);
                }
                let key = (class_of[i], dest_sig);
                let next_id = refine_map.len();
                let cid = *refine_map.entry(key).or_insert(next_id);
                next_class_of[i] = cid;
            }
            let new_count = refine_map.len();
            class_of = next_class_of;
            if new_count == num_classes {
                break;
            }
            num_classes = new_count;
        }

        // Canonical BFS numbering starting from the initial state's equivalence class so
        // isomorphic machines with permuted state indices serialize identically.
        let mut class_rep = vec![0usize; num_classes];
        let mut assigned = vec![false; num_classes];
        for (i, &c) in class_of.iter().enumerate() {
            if !assigned[c] {
                class_rep[c] = i;
                assigned[c] = true;
            }
        }
        let init_class = class_of[0];
        let mut canon_map = vec![None; num_classes];
        let mut order_classes = Vec::with_capacity(num_classes);
        let mut queue = VecDeque::new();
        canon_map[init_class] = Some(0u32);
        order_classes.push(init_class);
        queue.push_back(init_class);

        while let Some(c) = queue.pop_front() {
            let old_s = reachable[class_rep[c]];
            for a in 0..alpha_len {
                if let TransitionEntry::Known { next_state, .. } =
                    self.transition(old_s, SymbolId(a as u32))
                    && let Some(ri) = old_to_reach[*next_state as usize]
                {
                    let nc = class_of[ri];
                    if canon_map[nc].is_none() {
                        let cid = order_classes.len() as u32;
                        canon_map[nc] = Some(cid);
                        order_classes.push(nc);
                        queue.push_back(nc);
                    }
                }
            }
        }

        let mut minimized = Self::new(
            self.alphabet.clone(),
            self.outputs.clone(),
            order_classes.len(),
            0,
        )?;
        for (new_s, &c) in order_classes.iter().enumerate() {
            let old_s = reachable[class_rep[c]];
            for a in 0..alpha_len {
                let sym = SymbolId(a as u32);
                match self.transition(old_s, sym) {
                    TransitionEntry::Known { next_state, output } => {
                        if let Some(ri) = old_to_reach[*next_state as usize]
                            && let Some(dest) = canon_map[class_of[ri]]
                        {
                            minimized.set_transition(new_s as u32, sym, dest, *output)?;
                        }
                    }
                    TransitionEntry::Nondeterministic { outputs } => {
                        minimized.set_nondeterministic(new_s as u32, sym, outputs.clone())?;
                    }
                    TransitionEntry::Unknown => {}
                }
            }
        }
        Ok(minimized)
    }

    /// Check exact structural isomorphism against another already-minimized machine
    /// assuming identical alphabet ordering and compatible output labels.
    #[must_use]
    pub fn is_isomorphic_to(&self, other: &Self) -> bool {
        if self.alphabet.len() != other.alphabet.len() {
            return false;
        }
        let Some(lhs) = self.minimize().ok() else {
            return false;
        };
        let Some(rhs) = other.minimize().ok() else {
            return false;
        };
        if lhs.state_count != rhs.state_count {
            return false;
        }
        for s in 0..lhs.state_count as u32 {
            for sym in lhs.alphabet.symbol_ids() {
                match (lhs.transition(s, sym), rhs.transition(s, sym)) {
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
                        if na != nb || lhs.outputs.label(*oa) != rhs.outputs.label(*ob) {
                            return false;
                        }
                    }
                    (TransitionEntry::Unknown, TransitionEntry::Unknown) => {}
                    (
                        TransitionEntry::Nondeterministic { outputs: a },
                        TransitionEntry::Nondeterministic { outputs: b },
                    ) => {
                        let mut la: Vec<_> =
                            a.iter().filter_map(|id| lhs.outputs.label(*id)).collect();
                        let mut lb: Vec<_> =
                            b.iter().filter_map(|id| rhs.outputs.label(*id)).collect();
                        la.sort_unstable();
                        lb.sort_unstable();
                        if la != lb {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimize_collapses_equivalent_and_unreachable_states() {
        let alpha = Alphabet::from_names(["a", "b"]).expect("alphabet");
        let mut outs = OutputTable::new();
        let o0 = outs.intern("0").expect("o0");
        let o1 = outs.intern("1").expect("o1");

        // States 0 and 2 behave identically; state 3 is unreachable.
        let mut m = MealyMachine::new(alpha, outs, 4, 0).expect("machine");
        m.set_transition(0, SymbolId(0), 1, o0).expect("t");
        m.set_transition(0, SymbolId(1), 2, o1).expect("t");
        m.set_transition(1, SymbolId(0), 0, o1).expect("t");
        m.set_transition(1, SymbolId(1), 1, o0).expect("t");
        m.set_transition(2, SymbolId(0), 1, o0).expect("t");
        m.set_transition(2, SymbolId(1), 0, o1).expect("t");
        m.set_transition(3, SymbolId(0), 3, o0).expect("t");
        m.set_transition(3, SymbolId(1), 3, o0).expect("t");

        let min = m.minimize().expect("minimize");
        assert_eq!(min.state_count, 2);
        assert!(min.is_complete());
        assert!(m.is_isomorphic_to(&min));
    }
}
