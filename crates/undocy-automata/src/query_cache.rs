//! Compact arena-allocated prefix-tree observation cache and nondeterminism detector.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::alphabet::{Alphabet, INVALID_U32_ID, OutputId, OutputTable, SymbolId};
use crate::error::{AutomataError, NondeterminismContext};

/// Trait implemented by concrete target drivers or in-memory test automata.
///
/// Kept free of I/O types so `undocy-automata` remains strictly pure.
pub trait OracleTarget {
    /// Reset the target back to its initial state.
    ///
    /// # Errors
    /// Returns [`AutomataError::TargetError`] on reset failure.
    fn reset(&mut self) -> Result<(), AutomataError>;

    /// Execute one abstract input action and return its canonical abstract output label.
    ///
    /// # Errors
    /// Returns [`AutomataError::TargetError`] on step failure.
    fn step(&mut self, symbol: SymbolId) -> Result<String, AutomataError>;

    /// Optional hard remaining step limit exposed by the target wrapper.
    fn remaining_budget(&self) -> Option<u64> {
        None
    }
}

/// Recorded nondeterminism conflict on a prefix + action transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictRecord {
    /// Interned input prefix sequence.
    pub prefix: Vec<SymbolId>,
    /// Input action where outputs diverged.
    pub symbol: SymbolId,
    /// Distinct outputs observed for this transition (in first-seen order).
    pub observed_outputs: Vec<OutputId>,
    /// Total number of times this transition was re-probed and disagreed.
    pub conflict_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CacheNode {
    /// Outgoing edge per `(SymbolId)` -> `(OutputId, child node index or INVALID_U32_ID)`.
    edges: BTreeMap<SymbolId, CacheEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CacheEdge {
    output: OutputId,
    child: u32,
    nondeterministic: bool,
    alt_outputs: Vec<OutputId>,
}

/// Compact arena trie (`Vec<CacheNode>`, `u32` node links) eliminating duplicate target queries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryCache {
    alphabet: Alphabet,
    outputs: OutputTable,
    nodes: Vec<CacheNode>,
    conflicts: Vec<ConflictRecord>,
    conflict_index: BTreeMap<(Vec<SymbolId>, SymbolId), usize>,
    budget_limit: u64,
    target_steps: u64,
    target_resets: u64,
    cache_hits: u64,
}

impl QueryCache {
    /// Create a fresh arena trie cache bounded by `budget_limit` target steps.
    #[must_use]
    pub fn new(alphabet: Alphabet, budget_limit: u64) -> Self {
        Self {
            alphabet,
            outputs: OutputTable::new(),
            nodes: vec![CacheNode {
                edges: BTreeMap::new(),
            }],
            conflicts: Vec::new(),
            conflict_index: BTreeMap::new(),
            budget_limit,
            target_steps: 0,
            target_resets: 0,
            cache_hits: 0,
        }
    }

    /// Borrow the input alphabet.
    #[must_use]
    pub fn alphabet(&self) -> &Alphabet {
        &self.alphabet
    }

    /// Borrow the interned output table.
    #[must_use]
    pub fn outputs(&self) -> &OutputTable {
        &self.outputs
    }

    /// Mutable reference to the interned output table.
    pub fn outputs_mut(&mut self) -> &mut OutputTable {
        &mut self.outputs
    }

    /// Total number of live steps actually dispatched to the underlying target.
    #[must_use]
    pub fn target_steps(&self) -> u64 {
        self.target_steps
    }

    /// Total number of target resets dispatched.
    #[must_use]
    pub fn target_resets(&self) -> u64 {
        self.target_resets
    }

    /// Total number of cached transitions served without touching the target.
    #[must_use]
    pub fn cache_hits(&self) -> u64 {
        self.cache_hits
    }

    /// Hard step budget cap.
    #[must_use]
    pub fn budget_limit(&self) -> u64 {
        self.budget_limit
    }

    /// Remaining step budget before [`AutomataError::BudgetExhausted`] is raised.
    #[must_use]
    pub fn remaining_budget(&self) -> u64 {
        self.budget_limit.saturating_sub(self.target_steps)
    }

    /// Extend the step budget (used when resuming learning after CEGAR refinement).
    pub fn add_budget(&mut self, extra_steps: u64) {
        self.budget_limit = self.budget_limit.saturating_add(extra_steps);
    }

    /// Replace the alphabet (e.g. after CEGAR refinement) and prune only cache edges
    /// referencing removed or invalidated symbol IDs.
    pub fn invalidate_symbols_and_swap_alphabet(
        &mut self,
        new_alphabet: Alphabet,
        invalidated_symbols: &[SymbolId],
    ) {
        let mut invalidated_set = vec![false; self.alphabet.len()];
        for &sym in invalidated_symbols {
            if let Some(slot) = invalidated_set.get_mut(sym.0 as usize) {
                *slot = true;
            }
        }
        // Remove invalidated edges across the arena; descendant nodes stay inert (cheap O(E)).
        for node in &mut self.nodes {
            node.edges
                .retain(|sym, _| !invalidated_set.get(sym.0 as usize).copied().unwrap_or(true));
        }
        self.conflicts.retain(|c| {
            !invalidated_set
                .get(c.symbol.0 as usize)
                .copied()
                .unwrap_or(true)
                && c.prefix
                    .iter()
                    .all(|s| !invalidated_set.get(s.0 as usize).copied().unwrap_or(true))
        });
        self.conflict_index.clear();
        for (idx, rec) in self.conflicts.iter().enumerate() {
            self.conflict_index
                .insert((rec.prefix.clone(), rec.symbol), idx);
        }
        self.alphabet = new_alphabet;
    }

    /// Return all recorded nondeterminism conflicts in discovery order.
    #[must_use]
    pub fn conflicts(&self) -> &[ConflictRecord] {
        &self.conflicts
    }

    /// Return true if `(prefix, symbol)` has been flagged nondeterministic.
    #[must_use]
    pub fn is_nondeterministic(&self, prefix: &[SymbolId], symbol: SymbolId) -> bool {
        self.conflict_index.contains_key(&(prefix.to_vec(), symbol))
    }

    /// Look up the full cached output sequence for `seq` without querying the target.
    #[must_use]
    pub fn lookup(&self, seq: &[SymbolId]) -> Option<Vec<OutputId>> {
        let mut cur = 0u32;
        let mut out = Vec::with_capacity(seq.len());
        for &sym in seq {
            let edge = self.nodes.get(cur as usize)?.edges.get(&sym)?;
            out.push(edge.output);
            if edge.child == INVALID_U32_ID {
                if out.len() < seq.len() {
                    return None;
                }
            } else {
                cur = edge.child;
            }
        }
        Some(out)
    }

    /// Execute or serve from cache the entire output sequence for `seq`.
    ///
    /// Executes only the uncached suffix against `target` after replaying the prefix
    /// (Wait: target is black-box without snapshot branching, so on any cache miss we reset
    /// once and execute the full sequence while verifying cached prefix outputs to catch
    /// nondeterminism immediately!).
    ///
    /// # Errors
    /// Returns [`AutomataError::BudgetExhausted`], [`AutomataError::InvalidSymbolId`],
    /// or [`AutomataError::TargetError`].
    pub fn query_word(
        &mut self,
        target: &mut dyn OracleTarget,
        seq: &[SymbolId],
    ) -> Result<Vec<OutputId>, AutomataError> {
        for &sym in seq {
            self.alphabet.validate_symbol(sym)?;
        }
        if seq.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(cached) = self.lookup(seq) {
            self.cache_hits = self.cache_hits.saturating_add(seq.len() as u64);
            return Ok(cached);
        }
        self.execute_live(target, seq, true)
    }

    /// Force a live execution bypassing cache lookup to verify determinism or inspect flakiness.
    ///
    /// Records any mismatch against previously cached outputs in [`Self::conflicts`].
    ///
    /// # Errors
    /// Returns [`AutomataError`] on budget exhaustion, invalid symbol, or target error.
    pub fn query_live_uncached(
        &mut self,
        target: &mut dyn OracleTarget,
        seq: &[SymbolId],
    ) -> Result<Vec<OutputId>, AutomataError> {
        for &sym in seq {
            self.alphabet.validate_symbol(sym)?;
        }
        if seq.is_empty() {
            return Ok(Vec::new());
        }
        self.execute_live(target, seq, true)
    }

    /// Query `prefix . suffix` and return only the outputs corresponding to `suffix`.
    ///
    /// # Errors
    /// Returns [`AutomataError`] on budget exhaustion, invalid symbol, or target error.
    pub fn query_suffix(
        &mut self,
        target: &mut dyn OracleTarget,
        prefix: &[SymbolId],
        suffix: &[SymbolId],
    ) -> Result<Vec<OutputId>, AutomataError> {
        if suffix.is_empty() {
            return Ok(Vec::new());
        }
        let mut word = Vec::with_capacity(prefix.len() + suffix.len());
        word.extend_from_slice(prefix);
        word.extend_from_slice(suffix);
        let full = self.query_word(target, &word)?;
        Ok(full[prefix.len()..].to_vec())
    }

    /// Query the single last output of `prefix . [symbol]`.
    ///
    /// # Errors
    /// Returns [`AutomataError`] on budget exhaustion, invalid symbol, or target error.
    pub fn query_last(
        &mut self,
        target: &mut dyn OracleTarget,
        prefix: &[SymbolId],
        symbol: SymbolId,
    ) -> Result<OutputId, AutomataError> {
        let outs = self.query_suffix(target, prefix, &[symbol])?;
        outs.into_iter().next().ok_or(AutomataError::EmptySequence {
            context: "query_last",
        })
    }

    /// Return the total number of arena nodes allocated inside the cache trie.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Build a [`NondeterminismContext`] for a recorded conflict index, if present.
    #[must_use]
    pub fn conflict_context(&self, rec: &ConflictRecord) -> NondeterminismContext {
        let prefix = rec
            .prefix
            .iter()
            .filter_map(|&s| self.alphabet.name(s).map(str::to_owned))
            .collect();
        let action = self
            .alphabet
            .name(rec.symbol)
            .unwrap_or("<unknown>")
            .to_owned();
        let expected_output = rec
            .observed_outputs
            .first()
            .and_then(|&id| self.outputs.label(id))
            .unwrap_or("<unknown>")
            .to_owned();
        let observed_output = rec
            .observed_outputs
            .last()
            .and_then(|&id| self.outputs.label(id))
            .unwrap_or("<unknown>")
            .to_owned();
        NondeterminismContext {
            prefix,
            action,
            expected_output,
            observed_output,
        }
    }

    fn execute_live(
        &mut self,
        target: &mut dyn OracleTarget,
        seq: &[SymbolId],
        record_conflicts: bool,
    ) -> Result<Vec<OutputId>, AutomataError> {
        let needed = seq.len() as u64;
        if self.target_steps.saturating_add(needed) > self.budget_limit {
            return Err(AutomataError::BudgetExhausted {
                used: self.target_steps,
                limit: self.budget_limit,
            });
        }
        target.reset()?;
        self.target_resets = self.target_resets.saturating_add(1);

        let mut cur_node = 0u32;
        let mut results = Vec::with_capacity(seq.len());
        let mut diverged = false;

        for (step_idx, &sym) in seq.iter().enumerate() {
            let label = target.step(sym)?;
            self.target_steps = self.target_steps.saturating_add(1);
            let out_id = self.outputs.intern(label)?;
            results.push(out_id);

            if diverged {
                // Once an earlier prefix step diverged, do not pollute the deterministic trie
                // branch with downstream outputs from an unknown runtime state.
                continue;
            }

            let existing = self.nodes[cur_node as usize].edges.get(&sym).cloned();
            match existing {
                Some(mut edge) => {
                    if edge.output != out_id {
                        if record_conflicts {
                            if !edge.alt_outputs.contains(&out_id) {
                                edge.alt_outputs.push(out_id);
                            }
                            edge.nondeterministic = true;
                            self.nodes[cur_node as usize]
                                .edges
                                .insert(sym, edge.clone());
                            self.record_conflict(&seq[..step_idx], sym, edge.output, out_id);
                        }
                        diverged = true;
                    } else if edge.child == INVALID_U32_ID && step_idx + 1 < seq.len() {
                        let next_idx = self.alloc_node()?;
                        edge.child = next_idx;
                        self.nodes[cur_node as usize].edges.insert(sym, edge);
                        cur_node = next_idx;
                    } else {
                        cur_node = edge.child;
                    }
                }
                None => {
                    let child = if step_idx + 1 < seq.len() {
                        self.alloc_node()?
                    } else {
                        INVALID_U32_ID
                    };
                    self.nodes[cur_node as usize].edges.insert(
                        sym,
                        CacheEdge {
                            output: out_id,
                            child,
                            nondeterministic: false,
                            alt_outputs: Vec::new(),
                        },
                    );
                    cur_node = child;
                }
            }
        }
        Ok(results)
    }

    fn alloc_node(&mut self) -> Result<u32, AutomataError> {
        if self.nodes.len() >= (INVALID_U32_ID as usize) {
            return Err(AutomataError::IdOverflow {
                table: "query_cache_nodes",
            });
        }
        let id = self.nodes.len() as u32;
        self.nodes.push(CacheNode {
            edges: BTreeMap::new(),
        });
        Ok(id)
    }

    fn record_conflict(
        &mut self,
        prefix: &[SymbolId],
        symbol: SymbolId,
        expected: OutputId,
        observed: OutputId,
    ) {
        let key = (prefix.to_vec(), symbol);
        if let Some(&idx) = self.conflict_index.get(&key) {
            let rec = &mut self.conflicts[idx];
            rec.conflict_count = rec.conflict_count.saturating_add(1);
            if !rec.observed_outputs.contains(&observed) {
                rec.observed_outputs.push(observed);
            }
        } else {
            let idx = self.conflicts.len();
            self.conflicts.push(ConflictRecord {
                prefix: key.0.clone(),
                symbol,
                observed_outputs: vec![expected, observed],
                conflict_count: 1,
            });
            self.conflict_index.insert(key, idx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FlakyTarget {
        flip: bool,
        calls: u64,
    }

    impl OracleTarget for FlakyTarget {
        fn reset(&mut self) -> Result<(), AutomataError> {
            Ok(())
        }

        fn step(&mut self, symbol: SymbolId) -> Result<String, AutomataError> {
            self.calls += 1;
            if symbol == SymbolId(1) {
                self.flip = !self.flip;
                return Ok(if self.flip { "A" } else { "B" }.to_owned());
            }
            Ok("OK".to_owned())
        }
    }

    #[test]
    fn cache_deduplicates_and_detects_nondeterminism() {
        let alpha = Alphabet::from_names(["ping", "flaky"]).expect("alpha");
        let mut cache = QueryCache::new(alpha, 100);
        let mut target = FlakyTarget {
            flip: false,
            calls: 0,
        };

        let first = cache.query_word(&mut target, &[SymbolId(0)]).expect("q1");
        let calls_after_first = target.calls;
        let second = cache.query_word(&mut target, &[SymbolId(0)]).expect("q2");
        assert_eq!(first, second);
        assert_eq!(target.calls, calls_after_first);
        assert_eq!(cache.cache_hits(), 1);

        let _ = cache
            .query_live_uncached(&mut target, &[SymbolId(1)])
            .expect("flaky 1");
        let _ = cache
            .query_live_uncached(&mut target, &[SymbolId(1)])
            .expect("flaky 2");
        assert_eq!(cache.conflicts().len(), 1);
        assert!(cache.is_nondeterministic(&[], SymbolId(1)));
    }
}
