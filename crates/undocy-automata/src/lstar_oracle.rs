//! Reference Angluin L* Mealy Machine learner used as formal equivalence oracle
//! and query/memory scaling baseline against TTT (Suites 1 & 2).

use std::collections::BTreeMap;

use crate::alphabet::{Alphabet, OutputId, SymbolId};
use crate::error::AutomataError;
use crate::mealy::MealyMachine;
use crate::query_cache::{OracleTarget, QueryCache};

/// Result returned by the reference L* observation-table learner.
#[derive(Debug, Clone)]
pub struct LStarResult {
    /// Learned hypothesis Mealy machine.
    pub hypothesis: MealyMachine,
    /// True when learning converged with zero remaining counterexample.
    pub converged: bool,
    /// Number of counterexamples processed.
    pub refinements: usize,
    /// Live target steps dispatched.
    pub target_steps: u64,
    /// Total observation table cells `(|S| + |S·Σ|) * |E|` at termination.
    pub peak_table_cells: usize,
}

/// Classic Angluin L* observation table learner adapted for Mealy machines.
#[derive(Debug, Clone)]
pub struct LStarLearner {
    alphabet: Alphabet,
    cache: QueryCache,
    /// Access prefixes `S` (closed under distinct row signatures).
    prefixes: Vec<Vec<SymbolId>>,
    /// One-step extensions `S · Σ` not already in `S`.
    boundary: Vec<Vec<SymbolId>>,
    /// Distinguishing suffixes `E` (seeded with single symbols for Mealy output rows).
    suffixes: Vec<Vec<SymbolId>>,
    peak_table_cells: usize,
    max_table_cells: usize,
}

impl LStarLearner {
    /// Initialize L* with budget cap and optional maximum observation-table cell cap.
    #[must_use]
    pub fn new(alphabet: Alphabet, query_budget: u64, max_table_cells: usize) -> Self {
        let suffixes: Vec<Vec<SymbolId>> = alphabet.symbol_ids().map(|s| vec![s]).collect();
        let boundary: Vec<Vec<SymbolId>> = alphabet.symbol_ids().map(|s| vec![s]).collect();
        Self {
            cache: QueryCache::new(alphabet.clone(), query_budget),
            alphabet,
            prefixes: vec![Vec::new()],
            boundary,
            suffixes,
            peak_table_cells: 0,
            max_table_cells,
        }
    }

    /// Borrow the observation query cache.
    #[must_use]
    pub fn cache(&self) -> &QueryCache {
        &self.cache
    }

    /// Run L* alternating observation-table closure/consistency and an equivalence oracle.
    ///
    /// # Errors
    /// Returns [`AutomataError::BudgetExhausted`] if `max_table_cells` or budget is exceeded,
    /// or [`AutomataError::TargetError`] on target failure.
    pub fn learn_with_oracle<F>(
        &mut self,
        target: &mut dyn OracleTarget,
        mut find_ce: F,
    ) -> Result<LStarResult, AutomataError>
    where
        F: FnMut(
            &MealyMachine,
            &mut QueryCache,
            &mut dyn OracleTarget,
        ) -> Result<Option<Vec<SymbolId>>, AutomataError>,
    {
        let mut refinements = 0usize;
        let mut last_hyp: Option<MealyMachine> = None;

        loop {
            match self.make_closed_and_consistent(target) {
                Ok(()) => {}
                Err(AutomataError::BudgetExhausted { .. }) => {
                    return Ok(LStarResult {
                        hypothesis: last_hyp.unwrap_or(MealyMachine::new(
                            self.alphabet.clone(),
                            self.cache.outputs().clone(),
                            1,
                            0,
                        )?),
                        converged: false,
                        refinements,
                        target_steps: self.cache.target_steps(),
                        peak_table_cells: self.peak_table_cells,
                    });
                }
                Err(e) => return Err(e),
            }

            let hyp = match self.build_hypothesis(target) {
                Ok(h) => h,
                Err(AutomataError::BudgetExhausted { .. }) => {
                    return Ok(LStarResult {
                        hypothesis: last_hyp.unwrap_or(MealyMachine::new(
                            self.alphabet.clone(),
                            self.cache.outputs().clone(),
                            1,
                            0,
                        )?),
                        converged: false,
                        refinements,
                        target_steps: self.cache.target_steps(),
                        peak_table_cells: self.peak_table_cells,
                    });
                }
                Err(e) => return Err(e),
            };
            last_hyp = Some(hyp.clone());

            let ce_opt = match find_ce(&hyp, &mut self.cache, target) {
                Ok(c) => c,
                Err(AutomataError::BudgetExhausted { .. }) => {
                    return Ok(LStarResult {
                        hypothesis: hyp,
                        converged: false,
                        refinements,
                        target_steps: self.cache.target_steps(),
                        peak_table_cells: self.peak_table_cells,
                    });
                }
                Err(e) => return Err(e),
            };

            let Some(ce) = ce_opt else {
                return Ok(LStarResult {
                    hypothesis: hyp,
                    converged: true,
                    refinements,
                    target_steps: self.cache.target_steps(),
                    peak_table_cells: self.peak_table_cells,
                });
            };

            // Add all non-empty suffixes of the counterexample to E (classic L* / Maler-Pnueli).
            for start in 0..ce.len() {
                let suf = ce[start..].to_vec();
                if !self.suffixes.contains(&suf) {
                    self.suffixes.push(suf);
                }
            }
            refinements += 1;
        }
    }

    fn row_of(
        &mut self,
        prefix: &[SymbolId],
        target: &mut dyn OracleTarget,
    ) -> Result<Vec<Vec<OutputId>>, AutomataError> {
        let cells = (self.prefixes.len() + self.boundary.len()) * self.suffixes.len();
        if cells > self.peak_table_cells {
            self.peak_table_cells = cells;
        }
        if cells > self.max_table_cells {
            return Err(AutomataError::BudgetExhausted {
                used: cells as u64,
                limit: self.max_table_cells as u64,
            });
        }
        let mut row = Vec::with_capacity(self.suffixes.len());
        let suffixes = self.suffixes.clone();
        for suf in &suffixes {
            let outs = self.cache.query_suffix(target, prefix, suf)?;
            row.push(outs);
        }
        Ok(row)
    }

    fn make_closed_and_consistent(
        &mut self,
        target: &mut dyn OracleTarget,
    ) -> Result<(), AutomataError> {
        loop {
            let mut s_rows = Vec::with_capacity(self.prefixes.len());
            let mut known_rows: BTreeMap<Vec<Vec<OutputId>>, usize> = BTreeMap::new();
            let prefixes = self.prefixes.clone();
            for (idx, p) in prefixes.iter().enumerate() {
                let r = self.row_of(p, target)?;
                known_rows.entry(r.clone()).or_insert(idx);
                s_rows.push(r);
            }

            // Closedness check: every boundary row `s · a` must match some row in `S`.
            let mut promoted: Option<Vec<SymbolId>> = None;
            let boundary = self.boundary.clone();
            for b in &boundary {
                let r = self.row_of(b, target)?;
                if !known_rows.contains_key(&r) {
                    promoted = Some(b.clone());
                    break;
                }
            }
            if let Some(new_s) = promoted {
                self.boundary.retain(|x| x != &new_s);
                for sym in self.alphabet.symbol_ids() {
                    let mut ext = new_s.clone();
                    ext.push(sym);
                    if !self.prefixes.contains(&ext) && !self.boundary.contains(&ext) {
                        self.boundary.push(ext);
                    }
                }
                self.prefixes.push(new_s);
                continue;
            }

            // Consistency check: equal rows in S must transition to equal rows on every `a ∈ Σ`.
            let mut new_suffix: Option<Vec<SymbolId>> = None;
            'outer: for i in 0..self.prefixes.len() {
                for j in (i + 1)..self.prefixes.len() {
                    if s_rows[i] != s_rows[j] {
                        continue;
                    }
                    for sym in self.alphabet.symbol_ids() {
                        let mut pi = self.prefixes[i].clone();
                        pi.push(sym);
                        let mut pj = self.prefixes[j].clone();
                        pj.push(sym);
                        let ri = self.row_of(&pi, target)?;
                        let rj = self.row_of(&pj, target)?;
                        if ri != rj {
                            for (e_idx, (ci, cj)) in ri.iter().zip(rj.iter()).enumerate() {
                                if ci != cj {
                                    let mut suf = vec![sym];
                                    suf.extend_from_slice(&self.suffixes[e_idx]);
                                    if !self.suffixes.contains(&suf) {
                                        new_suffix = Some(suf);
                                        break 'outer;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(suf) = new_suffix {
                self.suffixes.push(suf);
                continue;
            }
            break;
        }
        Ok(())
    }

    fn build_hypothesis(
        &mut self,
        target: &mut dyn OracleTarget,
    ) -> Result<MealyMachine, AutomataError> {
        let mut row_to_state: BTreeMap<Vec<Vec<OutputId>>, u32> = BTreeMap::new();
        let mut state_reps: Vec<Vec<SymbolId>> = Vec::new();
        let prefixes = self.prefixes.clone();
        for p in &prefixes {
            let r = self.row_of(p, target)?;
            if let std::collections::btree_map::Entry::Vacant(entry) = row_to_state.entry(r) {
                let sid = state_reps.len() as u32;
                entry.insert(sid);
                state_reps.push(p.clone());
            }
        }
        let mut transitions = Vec::with_capacity(state_reps.len() * self.alphabet.len());
        for (sid, rep) in state_reps.iter().enumerate() {
            for sym in self.alphabet.symbol_ids() {
                let mut ext = rep.clone();
                ext.push(sym);
                let out = self.cache.query_last(target, rep, sym)?;
                let dest_row = self.row_of(&ext, target)?;
                let dest = *row_to_state.get(&dest_row).ok_or_else(|| {
                    AutomataError::LearnerNotConverged {
                        reason: "L* table not closed when building hypothesis".to_owned(),
                    }
                })?;
                transitions.push((sid as u32, sym, dest, out));
            }
        }
        let mut hyp = MealyMachine::new(
            self.alphabet.clone(),
            self.cache.outputs().clone(),
            state_reps.len(),
            0,
        )?;
        for (s, sym, d, o) in transitions {
            hyp.set_transition(s, sym, d, o)?;
        }
        Ok(hyp)
    }
}
