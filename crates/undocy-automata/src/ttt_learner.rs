//! Active TTT Mealy Machine learner with multi-way discrimination tree and
//! nondeterminism quarantine.

use serde::{Deserialize, Serialize};

use crate::alphabet::{Alphabet, OutputId, SymbolId};
use crate::counterexample::{decompose_rivest_schapire, minimize_suffix};
use crate::disc_tree::DiscriminationTree;
use crate::error::{AutomataError, NondeterminismContext};
use crate::mealy::MealyMachine;
use crate::query_cache::{OracleTarget, QueryCache};

/// Configuration knobs bounding TTT learning work and nondeterminism checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnConfig {
    /// Hard upper bound on live target step executions.
    pub query_budget: u64,
    /// Hard upper bound on counterexample refinement rounds preventing non-termination.
    pub max_refinements: usize,
    /// Number of extra live repetitions performed when verifying a suspected nondeterministic edge.
    pub nondet_repeat_checks: usize,
    /// Whether to shrink counterexample distinguishing suffixes to shortest separating prefixes.
    pub minimize_discriminators: bool,
}

impl Default for LearnConfig {
    fn default() -> Self {
        Self {
            query_budget: 5_000,
            max_refinements: 512,
            nondet_repeat_checks: 2,
            minimize_discriminators: true,
        }
    }
}

/// Summary artifact produced after a TTT learning run (converged or budget-bounded).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TttLearnResult {
    /// Latest minimal hypothesis machine.
    pub hypothesis: MealyMachine,
    /// True when no counterexample was found within oracle and budget constraints.
    pub converged: bool,
    /// Number of counterexample refinements applied.
    pub refinements: usize,
    /// Live target steps dispatched (excluding cache hits).
    pub target_steps: u64,
    /// Live target resets dispatched.
    pub target_resets: u64,
    /// Transition lookups served directly from the arena prefix cache.
    pub cache_hits: u64,
    /// Nondeterministic edges quarantined during learning.
    pub nondeterministic_edges: Vec<NondeterminismContext>,
    /// Optional reason why learning stopped early when `converged == false`.
    pub stop_reason: Option<String>,
}

/// Stateful multi-way TTT learner supporting incremental refinement and resumable caches.
#[derive(Debug, Clone)]
pub struct TttLearner {
    alphabet: Alphabet,
    config: LearnConfig,
    disc_tree: DiscriminationTree,
    cache: QueryCache,
    hypothesis: Option<MealyMachine>,
    refinements: usize,
    nondet_events: Vec<NondeterminismContext>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefineOutcome {
    Split,
    QuarantinedNondet,
    NoMismatch,
}

impl TttLearner {
    /// Create a fresh TTT learner for `alphabet` and `config`.
    #[must_use]
    pub fn new(alphabet: Alphabet, config: LearnConfig) -> Self {
        let cache = QueryCache::new(alphabet.clone(), config.query_budget);
        Self {
            alphabet,
            config,
            disc_tree: DiscriminationTree::new(),
            cache,
            hypothesis: None,
            refinements: 0,
            nondet_events: Vec::new(),
        }
    }

    /// Borrow the underlying prefix-tree query cache.
    #[must_use]
    pub fn cache(&self) -> &QueryCache {
        &self.cache
    }

    /// Mutably borrow the underlying query cache (for equivalence oracle probing).
    pub fn cache_mut(&mut self) -> &mut QueryCache {
        &mut self.cache
    }

    /// Borrow the latest hypothesis machine, if built.
    #[must_use]
    pub fn hypothesis(&self) -> Option<&MealyMachine> {
        self.hypothesis.as_ref()
    }

    /// Borrow the discrimination tree.
    #[must_use]
    pub fn discrimination_tree(&self) -> &DiscriminationTree {
        &self.disc_tree
    }

    /// Borrow recorded nondeterminism contexts.
    #[must_use]
    pub fn nondeterministic_edges(&self) -> &[NondeterminismContext] {
        &self.nondet_events
    }

    /// Replace the alphabet (e.g., after CEGAR refinement), selectively invalidating cache
    /// entries for modified actions while preserving valid observations and extending budget.
    pub fn apply_refinement(
        &mut self,
        new_alphabet: Alphabet,
        invalidated_symbols: &[SymbolId],
        extra_budget: u64,
    ) {
        self.cache
            .invalidate_symbols_and_swap_alphabet(new_alphabet.clone(), invalidated_symbols);
        self.cache.add_budget(extra_budget);
        self.alphabet = new_alphabet;
        self.disc_tree = DiscriminationTree::new();
        self.hypothesis = None;
        self.nondet_events.clear();
    }

    /// Build or close the current hypothesis machine by sifting every `(s, a)` transition
    /// through the discrimination tree until closed.
    ///
    /// # Errors
    /// Returns [`AutomataError::BudgetExhausted`] or [`AutomataError::TargetError`].
    pub fn build_hypothesis(
        &mut self,
        target: &mut dyn OracleTarget,
    ) -> Result<MealyMachine, AutomataError> {
        loop {
            let state_count = self.disc_tree.state_count();
            let access_seqs = self.disc_tree.all_access_seqs();
            let mut restarted = false;

            let mut transitions: Vec<(u32, SymbolId, u32, OutputId)> =
                Vec::with_capacity(state_count * self.alphabet.len());

            for (s_idx, acc) in access_seqs.iter().enumerate() {
                for sym in self.alphabet.symbol_ids() {
                    let out = self.cache.query_last(target, acc, sym)?;
                    let mut extended = acc.clone();
                    extended.push(sym);

                    match self.disc_tree.sift(&extended, &mut self.cache, target)? {
                        Ok(dest_state) => {
                            transitions.push((s_idx as u32, sym, dest_state, out));
                        }
                        Err((parent_node, edge_outputs)) => {
                            // Unseen branch in the discrimination tree discovers a new state
                            // immediately without waiting for an equivalence query.
                            self.disc_tree
                                .attach_new_leaf(parent_node, edge_outputs, extended)?;
                            restarted = true;
                            break;
                        }
                    }
                }
                if restarted {
                    break;
                }
            }

            if restarted {
                continue;
            }

            let mut hyp = MealyMachine::new(
                self.alphabet.clone(),
                self.cache.outputs().clone(),
                state_count,
                0,
            )?;
            for (s, sym, dest, out) in transitions {
                hyp.set_transition(s, sym, dest, out)?;
            }
            // Annotate any transition whose exact prefix+symbol triggered a live conflict.
            for rec in self.cache.conflicts() {
                if let Some(acc_state) = access_seqs.iter().position(|a| a == &rec.prefix) {
                    hyp.set_nondeterministic(
                        acc_state as u32,
                        rec.symbol,
                        rec.observed_outputs.clone(),
                    )?;
                }
            }
            self.hypothesis = Some(hyp.clone());
            return Ok(hyp);
        }
    }

    /// Process a counterexample sequence `ce` against the current hypothesis.
    ///
    /// Returns `Ok(true)` if the learner split a state (hypothesis is invalidated and must be
    /// rebuilt), or `Ok(false)` if no mismatch existed or the edge was quarantined as
    /// nondeterministic.
    ///
    /// # Errors
    /// Returns [`AutomataError::BudgetExhausted`] or [`AutomataError::LearnerNotConverged`].
    pub fn refine_with_counterexample(
        &mut self,
        ce: &[SymbolId],
        target: &mut dyn OracleTarget,
    ) -> Result<bool, AutomataError> {
        Ok(self.refine_counterexample_inner(ce, target)? == RefineOutcome::Split)
    }

    fn refine_counterexample_inner(
        &mut self,
        ce: &[SymbolId],
        target: &mut dyn OracleTarget,
    ) -> Result<RefineOutcome, AutomataError> {
        if self.refinements >= self.config.max_refinements {
            return Err(AutomataError::LearnerNotConverged {
                reason: format!("exceeded max_refinements ({})", self.config.max_refinements),
            });
        }
        let hyp = match &self.hypothesis {
            Some(h) => h.clone(),
            None => self.build_hypothesis(target)?,
        };
        let access_seqs = self.disc_tree.all_access_seqs();

        let decomposed =
            match decompose_rivest_schapire(&hyp, &access_seqs, ce, &mut self.cache, target) {
                Ok(d) => d,
                Err(AutomataError::InvalidCounterexample { .. }) => {
                    return Ok(RefineOutcome::NoMismatch);
                }
                Err(AutomataError::NondeterminismDetected { context }) => {
                    self.push_unique_nondet(*context);
                    return Ok(RefineOutcome::QuarantinedNondet);
                }
                Err(err) => return Err(err),
            };

        // Optional repeated live check prevents probabilistic targets from splitting forever.
        if self.config.nondet_repeat_checks > 0 {
            let mut full_new = decomposed.new_access_seq.clone();
            full_new.extend_from_slice(&decomposed.suffix);
            let mut full_high = access_seqs[decomposed.state_high as usize].clone();
            full_high.extend_from_slice(&decomposed.suffix);
            for _ in 0..self.config.nondet_repeat_checks {
                if self.cache.remaining_budget() < (full_new.len() + full_high.len()) as u64 {
                    break;
                }
                let live_new = self.cache.query_live_uncached(target, &full_new)?;
                let live_high = self.cache.query_live_uncached(target, &full_high)?;
                let new_tail = &live_new[decomposed.new_access_seq.len()..];
                let high_tail = &live_high[access_seqs[decomposed.state_high as usize].len()..];
                if new_tail != decomposed.new_outputs.as_slice()
                    || high_tail != decomposed.high_outputs.as_slice()
                {
                    let ctx = NondeterminismContext {
                        prefix: self
                            .alphabet
                            .decode(&access_seqs[decomposed.state_low as usize])?,
                        action: self
                            .alphabet
                            .name(decomposed.transition_symbol)
                            .unwrap_or("<unknown>")
                            .to_owned(),
                        expected_output: format!("{:?}", decomposed.new_outputs),
                        observed_output: format!("{new_tail:?}"),
                    };
                    self.push_unique_nondet(ctx);
                    return Ok(RefineOutcome::QuarantinedNondet);
                }
            }
        }

        // Verify which leaf the witness sequence currently sifts into.
        let (disc_suffix, old_outs, new_outs) = if self.config.minimize_discriminators {
            minimize_suffix(
                &access_seqs[decomposed.state_high as usize],
                &decomposed.new_access_seq,
                &decomposed.suffix,
                &mut self.cache,
                target,
            )?
        } else {
            (
                decomposed.suffix.clone(),
                decomposed.high_outputs.clone(),
                decomposed.new_outputs.clone(),
            )
        };

        let sift_res = self
            .disc_tree
            .sift(&decomposed.new_access_seq, &mut self.cache, target)?;
        match sift_res {
            Err((parent_node, edge_outputs)) => {
                self.disc_tree.attach_new_leaf(
                    parent_node,
                    edge_outputs,
                    decomposed.new_access_seq,
                )?;
            }
            Ok(leaf_state) => {
                let leaf_id = self.disc_tree.leaf_of_state(leaf_state).ok_or(
                    AutomataError::InvalidStateId {
                        state_id: leaf_state,
                        state_count: self.disc_tree.state_count(),
                    },
                )?;
                let leaf_acc = access_seqs[leaf_state as usize].clone();
                let leaf_outs = self.cache.query_suffix(target, &leaf_acc, &disc_suffix)?;
                if leaf_outs == new_outs {
                    if leaf_state != decomposed.state_high {
                        // Hypothesis transition disagreed with discrimination tree due to a
                        // previous non-finalized discriminator; split `state_high` instead.
                        let high_leaf = self.disc_tree.leaf_of_state(decomposed.state_high).ok_or(
                            AutomataError::InvalidStateId {
                                state_id: decomposed.state_high,
                                state_count: self.disc_tree.state_count(),
                            },
                        )?;
                        if old_outs != new_outs {
                            self.disc_tree.split_leaf(
                                high_leaf,
                                disc_suffix,
                                old_outs,
                                decomposed.new_access_seq,
                                new_outs,
                            )?;
                        } else {
                            return Ok(RefineOutcome::NoMismatch);
                        }
                    } else {
                        return Ok(RefineOutcome::NoMismatch);
                    }
                } else {
                    self.disc_tree.split_leaf(
                        leaf_id,
                        disc_suffix,
                        leaf_outs,
                        decomposed.new_access_seq,
                        new_outs,
                    )?;
                }
            }
        }

        // Invalidate cached hypothesis immediately so consecutive refine calls cannot act on stale
        // state indices or corrupt discrimination-tree invariants.
        self.hypothesis = None;
        self.refinements += 1;
        Ok(RefineOutcome::Split)
    }

    /// Run the complete active learning loop alternating hypothesis construction and an
    /// equivalence oracle closure `find_ce(hypothesis, cache, target)`.
    ///
    /// # Errors
    /// Returns [`AutomataError::TargetError`] on unrecoverable driver errors. Budget exhaustion
    /// and refinement caps return gracefully with `converged: false`.
    pub fn learn_with_oracle<F>(
        &mut self,
        target: &mut dyn OracleTarget,
        mut find_ce: F,
    ) -> Result<TttLearnResult, AutomataError>
    where
        F: FnMut(
            &MealyMachine,
            &mut QueryCache,
            &mut dyn OracleTarget,
        ) -> Result<Option<Vec<SymbolId>>, AutomataError>,
    {
        let mut converged = false;
        let mut stop_reason = None;

        loop {
            let hyp = match self.build_hypothesis(target) {
                Ok(h) => h,
                Err(AutomataError::BudgetExhausted { used, limit }) => {
                    stop_reason = Some(format!(
                        "budget exhausted during hypothesis ({used}/{limit})"
                    ));
                    break;
                }
                Err(e) => return Err(e),
            };

            let ce_opt = match find_ce(&hyp, &mut self.cache, target) {
                Ok(c) => c,
                Err(AutomataError::BudgetExhausted { used, limit }) => {
                    stop_reason = Some(format!(
                        "budget exhausted during conformance ({used}/{limit})"
                    ));
                    break;
                }
                Err(e) => return Err(e),
            };

            let Some(ce) = ce_opt else {
                converged = true;
                break;
            };

            let mut applied_split = false;
            let mut quarantined_nondet = false;
            loop {
                match self.refine_counterexample_inner(&ce, target) {
                    Ok(RefineOutcome::Split) => {
                        applied_split = true;
                        // Rebuild hypothesis immediately and re-verify whether `ce` still fails
                        // so multi-state counterexamples are fully exploited without extra EQ calls.
                        let rebuilt = match self.build_hypothesis(target) {
                            Ok(h) => h,
                            Err(AutomataError::BudgetExhausted { used, limit }) => {
                                stop_reason = Some(format!(
                                    "budget exhausted during rebuild ({used}/{limit})"
                                ));
                                break;
                            }
                            Err(e) => return Err(e),
                        };
                        let tgt_outs = match self.cache.query_word(target, &ce) {
                            Ok(o) => o,
                            Err(AutomataError::BudgetExhausted { used, limit }) => {
                                stop_reason = Some(format!(
                                    "budget exhausted rechecking CE ({used}/{limit})"
                                ));
                                break;
                            }
                            Err(e) => return Err(e),
                        };
                        let (hyp_outs, _, complete) = rebuilt.run(&ce);
                        if complete && hyp_outs == tgt_outs {
                            break;
                        }
                    }
                    Ok(RefineOutcome::QuarantinedNondet) => {
                        quarantined_nondet = true;
                        break;
                    }
                    Ok(RefineOutcome::NoMismatch) => break,
                    Err(AutomataError::BudgetExhausted { used, limit }) => {
                        stop_reason = Some(format!(
                            "budget exhausted during CE refinement ({used}/{limit})"
                        ));
                        break;
                    }
                    Err(AutomataError::LearnerNotConverged { reason }) => {
                        stop_reason = Some(reason);
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }

            if stop_reason.is_some() {
                break;
            }
            if !applied_split {
                converged = true;
                stop_reason = if quarantined_nondet {
                    Some("converged with quarantined nondeterministic transitions".to_owned())
                } else {
                    Some("oracle returned counterexample matching current hypothesis".to_owned())
                };
                break;
            }
        }

        // Sync any conflicts detected in QueryCache during oracle execution.
        let cached_conflicts: Vec<NondeterminismContext> = self
            .cache
            .conflicts()
            .iter()
            .map(|rec| self.cache.conflict_context(rec))
            .collect();
        for ctx in cached_conflicts {
            self.push_unique_nondet(ctx);
        }

        let hypothesis = match &self.hypothesis {
            Some(h) => h.clone(),
            None => MealyMachine::new(self.alphabet.clone(), self.cache.outputs().clone(), 1, 0)?,
        };

        Ok(TttLearnResult {
            hypothesis,
            converged,
            refinements: self.refinements,
            target_steps: self.cache.target_steps(),
            target_resets: self.cache.target_resets(),
            cache_hits: self.cache.cache_hits(),
            nondeterministic_edges: self.nondet_events.clone(),
            stop_reason,
        })
    }

    fn push_unique_nondet(&mut self, ctx: NondeterminismContext) {
        if !self.nondet_events.contains(&ctx) {
            self.nondet_events.push(ctx);
        }
    }
}
