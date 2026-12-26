//! Rivest-Schapire `O(log m)` binary-search counterexample decomposition and suffix minimization.

use crate::alphabet::{OutputId, SymbolId};
use crate::error::AutomataError;
use crate::mealy::MealyMachine;
use crate::query_cache::{OracleTarget, QueryCache};

/// Result of decomposing a counterexample `w` where `H(w) != Target(w)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecomposedCounterexample {
    /// Hypothesis state index `s_low` whose transition on `transition_symbol` must split.
    pub state_low: u32,
    /// Hypothesis state index `s_high` previously reached by `delta_H(state_low, transition_symbol)`.
    pub state_high: u32,
    /// Transition symbol `w[low]` separating `u_low . [w[low]]` from `u_high`.
    pub transition_symbol: SymbolId,
    /// New witness access sequence `u_low . [transition_symbol]`.
    pub new_access_seq: Vec<SymbolId>,
    /// Non-empty distinguishing suffix `v` separating `new_access_seq` from `u_high`.
    pub suffix: Vec<SymbolId>,
    /// Target output vector on `u_high . v`.
    pub high_outputs: Vec<OutputId>,
    /// Target output vector on `new_access_seq . v`.
    pub new_outputs: Vec<OutputId>,
    /// Exact number of binary-search predicate evaluations performed (`<= ceil(log2 m) + 1`).
    pub search_probes: usize,
    /// Index of the breakpoint inside the truncated counterexample.
    pub breakpoint: usize,
}

/// Find the shortest prefix of `word` where the hypothesis output disagrees with `target_outputs`
/// (comparing canonical output **label strings** across `hypothesis.outputs` and `target_table`).
#[must_use]
pub fn truncate_to_first_mismatch(
    hypothesis: &MealyMachine,
    word: &[SymbolId],
    target_outputs: &[OutputId],
    target_table: &crate::alphabet::OutputTable,
) -> Option<usize> {
    let mut state = hypothesis.initial_state;
    for (idx, (&sym, &tgt_out)) in word.iter().zip(target_outputs.iter()).enumerate() {
        match hypothesis.step(state, sym) {
            Some((next, hyp_out)) => {
                if hypothesis.outputs.label(hyp_out) != target_table.label(tgt_out) {
                    return Some(idx + 1);
                }
                state = next;
            }
            None => return Some(idx + 1),
        }
    }
    None
}

/// Decompose a counterexample `word` using Rivest-Schapire binary search in `<= ceil(log2 m) + 1`
/// search probes.
///
/// # Errors
/// Returns [`AutomataError::EmptySequence`], [`AutomataError::InvalidCounterexample`],
/// [`AutomataError::BudgetExhausted`], or [`AutomataError::NondeterminismDetected`].
pub fn decompose_rivest_schapire(
    hypothesis: &MealyMachine,
    access_seqs: &[Vec<SymbolId>],
    word: &[SymbolId],
    cache: &mut QueryCache,
    target: &mut dyn OracleTarget,
) -> Result<DecomposedCounterexample, AutomataError> {
    if word.is_empty() {
        return Err(AutomataError::EmptySequence {
            context: "decompose_rivest_schapire",
        });
    }

    let full_target = cache.query_word(target, word)?;
    let Some(trunc_len) =
        truncate_to_first_mismatch(hypothesis, word, &full_target, cache.outputs())
    else {
        return Err(AutomataError::InvalidCounterexample { length: word.len() });
    };
    let w = &word[..trunc_len];

    // Precompute the hypothesis state trace `s_0, s_1, ..., s_{trunc_len}` along `w`.
    let mut hyp_states = Vec::with_capacity(trunc_len + 1);
    hyp_states.push(hypothesis.initial_state);
    let mut cur = hypothesis.initial_state;
    let mut h_last_out = None;
    for (idx, &sym) in w.iter().enumerate() {
        match hypothesis.step(cur, sym) {
            Some((next, out)) => {
                if idx + 1 == trunc_len {
                    h_last_out = Some(out);
                }
                cur = next;
                hyp_states.push(cur);
            }
            None => {
                return Err(AutomataError::LearnerNotConverged {
                    reason: format!("hypothesis missing transition at step {idx}"),
                });
            }
        }
    }
    let Some(expected_last) = h_last_out else {
        return Err(AutomataError::InvalidCounterexample { length: word.len() });
    };
    let expected_last_label = hypothesis
        .outputs
        .label(expected_last)
        .unwrap_or("<missing>")
        .to_owned();

    // Compare output labels rather than raw OutputIds so independent OutputTables never alias.
    let mut low = 0usize;
    let mut high = trunc_len - 1;
    let mut search_probes = 0usize;

    let eval_alpha = |idx: usize,
                      cache: &mut QueryCache,
                      target: &mut dyn OracleTarget|
     -> Result<(bool, Vec<OutputId>), AutomataError> {
        let state_id = hyp_states[idx];
        let acc = access_seqs
            .get(state_id as usize)
            .ok_or(AutomataError::InvalidStateId {
                state_id,
                state_count: access_seqs.len(),
            })?;
        let outs = cache.query_suffix(target, acc, &w[idx..])?;
        let last_label = outs
            .last()
            .copied()
            .and_then(|id| cache.outputs().label(id));
        Ok((last_label == Some(expected_last_label.as_str()), outs))
    };

    let (alpha_high, mut high_outs) = eval_alpha(high, cache, target)?;
    search_probes += 1;

    if !alpha_high {
        // The last symbol directly from `u_{s_{high}}` disagreed with `H`, which indicates a
        // nondeterministic transition or a stale hypothesis edge.
        let s_low = hyp_states[high];
        let sym = w[high];
        let acc = access_seqs[s_low as usize].clone();
        let observed = high_outs
            .last()
            .copied()
            .and_then(|id| cache.outputs().label(id).map(str::to_owned))
            .unwrap_or_else(|| "<missing>".to_owned());
        let prefix = cache.alphabet().decode(&acc)?;
        let action = cache.alphabet().name(sym).unwrap_or("<unknown>").to_owned();
        return Err(AutomataError::NondeterminismDetected {
            context: Box::new(crate::error::NondeterminismContext {
                prefix,
                action,
                expected_output: expected_last_label,
                observed_output: observed,
            }),
        });
    }

    // Binary search maintains invariants: alpha(low) == false, alpha(high) == true.
    let mut low_outs = if access_seqs
        .get(hyp_states[0] as usize)
        .is_some_and(Vec::is_empty)
    {
        full_target[..trunc_len].to_vec()
    } else {
        cache.query_suffix(target, &access_seqs[hyp_states[0] as usize], w)?
    };
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        let (is_true, outs) = eval_alpha(mid, cache, target)?;
        search_probes += 1;
        if is_true {
            high = mid;
            high_outs = outs;
        } else {
            low = mid;
            low_outs = outs;
        }
    }

    let state_low = hyp_states[low];
    let state_high = hyp_states[high];
    let transition_symbol = w[low];
    let mut new_access_seq = access_seqs[state_low as usize].clone();
    new_access_seq.push(transition_symbol);
    let suffix = w[high..].to_vec();

    // `low_outs` covers `[transition_symbol] . suffix`, so slice off the leading transition output.
    let new_outputs = if low_outs.len() == suffix.len() + 1 {
        low_outs[1..].to_vec()
    } else {
        cache.query_suffix(target, &new_access_seq, &suffix)?
    };
    if high_outs.len() != suffix.len() {
        high_outs = cache.query_suffix(target, &access_seqs[state_high as usize], &suffix)?;
    }

    // Guard against nondeterminism masked across cached vs live suffix evaluations.
    if new_outputs == high_outs {
        let prefix = cache.alphabet().decode(&access_seqs[state_low as usize])?;
        let action = cache
            .alphabet()
            .name(transition_symbol)
            .unwrap_or("<unknown>")
            .to_owned();
        return Err(AutomataError::NondeterminismDetected {
            context: Box::new(crate::error::NondeterminismContext {
                prefix,
                action,
                expected_output: format!("{high_outs:?}"),
                observed_output: format!("{new_outputs:?}"),
            }),
        });
    }

    Ok(DecomposedCounterexample {
        state_low,
        state_high,
        transition_symbol,
        new_access_seq,
        suffix,
        high_outputs: high_outs,
        new_outputs,
        search_probes,
        breakpoint: low,
    })
}

/// Result returned by [`minimize_suffix`]: `(short_suffix, outputs_a, outputs_b)`.
pub type MinimizedSuffix = (Vec<SymbolId>, Vec<OutputId>, Vec<OutputId>);

/// Optionally shrink a distinguishing suffix to its shortest separating prefix that still
/// distinguishes `access_a` from `access_b` on the live/cached target.
///
/// # Errors
/// Returns [`AutomataError`] on budget exhaustion or target failure.
pub fn minimize_suffix(
    access_a: &[SymbolId],
    access_b: &[SymbolId],
    suffix: &[SymbolId],
    cache: &mut QueryCache,
    target: &mut dyn OracleTarget,
) -> Result<MinimizedSuffix, AutomataError> {
    if suffix.is_empty() {
        return Err(AutomataError::EmptySequence {
            context: "minimize_suffix",
        });
    }
    let out_a = cache.query_suffix(target, access_a, suffix)?;
    let out_b = cache.query_suffix(target, access_b, suffix)?;
    if let Some(pos) = out_a.iter().zip(out_b.iter()).position(|(a, b)| a != b) {
        let end = pos + 1;
        return Ok((
            suffix[..end].to_vec(),
            out_a[..end].to_vec(),
            out_b[..end].to_vec(),
        ));
    }
    Ok((suffix.to_vec(), out_a, out_b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alphabet::{Alphabet, OutputTable};

    struct FnTarget {
        m: MealyMachine,
        state: u32,
    }

    impl OracleTarget for FnTarget {
        fn reset(&mut self) -> Result<(), AutomataError> {
            self.state = self.m.initial_state;
            Ok(())
        }
        fn step(&mut self, sym: SymbolId) -> Result<String, AutomataError> {
            let (next, out) = self.m.step(self.state, sym).expect("step");
            self.state = next;
            Ok(self.m.outputs.label(out).expect("label").to_owned())
        }
    }

    #[test]
    fn rs_finds_exact_breakpoint_within_log_bound() {
        let alpha = Alphabet::from_names(["a", "b"]).expect("alpha");
        let mut outs = OutputTable::new();
        let o0 = outs.intern("0").expect("o0");
        let o1 = outs.intern("1").expect("o1");

        // Target is a 3-state counter mod 3 emitting "1" only on transition 2 -> 0 via "a".
        let mut tgt = MealyMachine::new(alpha.clone(), outs.clone(), 3, 0).expect("tgt");
        tgt.set_transition(0, SymbolId(0), 1, o0).expect("t");
        tgt.set_transition(0, SymbolId(1), 0, o0).expect("t");
        tgt.set_transition(1, SymbolId(0), 2, o0).expect("t");
        tgt.set_transition(1, SymbolId(1), 1, o0).expect("t");
        tgt.set_transition(2, SymbolId(0), 0, o1).expect("t");
        tgt.set_transition(2, SymbolId(1), 2, o0).expect("t");

        // Hypothesis only knows 1 state returning "0".
        let mut hyp = MealyMachine::new(alpha.clone(), outs, 1, 0).expect("hyp");
        hyp.set_transition(0, SymbolId(0), 0, o0).expect("h");
        hyp.set_transition(0, SymbolId(1), 0, o0).expect("h");

        let mut cache = QueryCache::new(alpha, 10_000);
        let mut driver = FnTarget { m: tgt, state: 0 };
        let ce = vec![
            SymbolId(1),
            SymbolId(1),
            SymbolId(0),
            SymbolId(0),
            SymbolId(0),
        ];
        let res = decompose_rivest_schapire(&hyp, &[vec![]], &ce, &mut cache, &mut driver)
            .expect("decompose");
        let bound = (ce.len() as f64).log2().ceil() as usize + 1;
        assert!(res.search_probes <= bound);
        assert_ne!(res.high_outputs, res.new_outputs);
    }
}
