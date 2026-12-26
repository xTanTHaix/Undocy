//! Equivalence & Conformance Oracles: W-Method, Wp-Method, Random Walk, and
//! Grey-Box Coverage-Guided Equivalence Oracle.

use std::collections::BTreeSet;

use crate::alphabet::SymbolId;
use crate::error::AutomataError;
use crate::mealy::MealyMachine;
use crate::query_cache::{OracleTarget, QueryCache};

/// Pure interface exposing edge-coverage bitmap feedback without pulling OS/SHM I/O
/// into `undocy-automata`.
pub trait EdgeBitmapView {
    /// Return the number of previously unseen coverage edges hit by the last execution,
    /// marking them as seen.
    fn consume_new_edges(&mut self) -> usize;

    /// Optional percentage (`0.0..=100.0`) of observed bitmap buckets currently non-zero.
    fn coverage_pct(&self) -> f64 {
        0.0
    }
}

/// Null coverage view used for pure black-box conformance testing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCoverage;

impl EdgeBitmapView for NoopCoverage {
    fn consume_new_edges(&mut self) -> usize {
        0
    }
}

/// Deterministic SplitMix64 PRNG avoiding nondeterministic std randomness.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Seed a deterministic PRNG instance.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Emit the next pseudorandom `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Return a pseudorandom index in `0..upper` (requires `upper > 0`).
    pub fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }
}

/// Compute a minimal-ish characterization set `W` distinguishing every reachable pair of states.
#[must_use]
pub fn characterization_set(machine: &MealyMachine) -> Vec<Vec<SymbolId>> {
    let mut w: Vec<Vec<SymbolId>> = Vec::new();
    let reachable = machine.reachable_states();
    for i in 0..reachable.len() {
        for j in (i + 1)..reachable.len() {
            let s1 = reachable[i];
            let s2 = reachable[j];
            let already_split = w.iter().any(|suf| {
                let (o1, _, c1) = machine.run_from(s1, suf);
                let (o2, _, c2) = machine.run_from(s2, suf);
                c1 != c2 || o1 != o2
            });
            if !already_split
                && let Some(suf) = machine.distinguishing_suffix(s1, s2)
                && !w.contains(&suf)
            {
                w.push(suf);
            }
        }
    }
    w
}

/// Compute per-state identification sets `W_i ⊆ W` (used by Wp-Method to reduce test count).
#[must_use]
pub fn state_identification_sets(
    machine: &MealyMachine,
    w_set: &[Vec<SymbolId>],
) -> Vec<Vec<Vec<SymbolId>>> {
    let mut result = vec![Vec::new(); machine.state_count];
    let reachable = machine.reachable_states();
    for &s in &reachable {
        let mut wi = Vec::new();
        for &other in &reachable {
            if s == other {
                continue;
            }
            let already = wi.iter().any(|suf: &Vec<SymbolId>| {
                let (o1, _, c1) = machine.run_from(s, suf);
                let (o2, _, c2) = machine.run_from(other, suf);
                c1 != c2 || o1 != o2
            });
            if !already {
                if let Some(found) = w_set.iter().find(|suf| {
                    let (o1, _, c1) = machine.run_from(s, suf);
                    let (o2, _, c2) = machine.run_from(other, suf);
                    c1 != c2 || o1 != o2
                }) {
                    wi.push(found.clone());
                } else if let Some(found) = machine.distinguishing_suffix(s, other) {
                    wi.push(found);
                }
            }
        }
        result[s as usize] = wi;
    }
    result
}

/// Streaming counterexample check comparing `hypothesis(word)` against `target(word)`.
fn check_word(
    hypothesis: &MealyMachine,
    cache: &mut QueryCache,
    target: &mut dyn OracleTarget,
    word: &[SymbolId],
) -> Result<bool, AutomataError> {
    if word.is_empty() {
        return Ok(true);
    }
    let tgt_outs = cache.query_word(target, word)?;
    let (hyp_outs, _, complete) = hypothesis.run(word);
    if !complete {
        return Ok(false);
    }
    let hyp_labels: Vec<Option<&str>> = hyp_outs
        .iter()
        .map(|&id| hypothesis.outputs.label(id))
        .collect();
    let tgt_labels: Vec<Option<&str>> = tgt_outs
        .iter()
        .map(|&id| cache.outputs().label(id))
        .collect();
    Ok(hyp_labels == tgt_labels)
}

/// W-Method conformance oracle streaming `P · Σ^{<= max_extra_depth} · W` lazily without
/// materializing exponential sequence lists in RAM.
///
/// # Errors
/// Returns [`AutomataError::BudgetExhausted`] or [`AutomataError::TargetError`].
pub fn find_ce_w_method(
    hypothesis: &MealyMachine,
    cache: &mut QueryCache,
    target: &mut dyn OracleTarget,
    max_extra_depth: usize,
) -> Result<Option<Vec<SymbolId>>, AutomataError> {
    let access_seqs = hypothesis.access_sequences();
    let w_set = characterization_set(hypothesis);
    let suffixes: Vec<Vec<SymbolId>> = if w_set.is_empty() {
        vec![Vec::new()]
    } else {
        w_set
    };
    let alpha_len = hypothesis.alphabet.len();

    // Standard Chow W-Method tests `P · Σ^{0..=max_extra_depth + 1} · W` so transitions outside P
    // are always checked even when `max_extra_depth == 0`.
    for depth in 0..=(max_extra_depth + 1) {
        for acc in access_seqs.iter().flatten() {
            let mut middle = Vec::with_capacity(depth);
            if let Some(ce) = recurse_middle(
                hypothesis,
                cache,
                target,
                acc,
                &mut middle,
                depth,
                alpha_len,
                &suffixes,
                false,
                &[],
            )? {
                return Ok(Some(ce));
            }
        }
    }
    Ok(None)
}

/// Wp-Method (Partial W-Method) conformance oracle testing:
/// - Phase 1 (state identification): `P · Σ^{<= extra_depth} · W`
/// - Phase 2 (transition confirmation): `(P · Σ^{extra_depth+1} \ P) · W_{dest}`
///
/// # Errors
/// Returns [`AutomataError::BudgetExhausted`] or [`AutomataError::TargetError`].
pub fn find_ce_wp_method(
    hypothesis: &MealyMachine,
    cache: &mut QueryCache,
    target: &mut dyn OracleTarget,
    max_extra_depth: usize,
) -> Result<Option<Vec<SymbolId>>, AutomataError> {
    let access_seqs = hypothesis.access_sequences();
    let p_set: BTreeSet<Vec<SymbolId>> = access_seqs.iter().flatten().cloned().collect();
    let w_set = characterization_set(hypothesis);
    let w_per_state = state_identification_sets(hypothesis, &w_set);
    let alpha_len = hypothesis.alphabet.len();

    let phase1_suffixes: Vec<Vec<SymbolId>> = if w_set.is_empty() {
        vec![Vec::new()]
    } else {
        w_set
    };

    // Phase 1: confirm all states and short middle extensions.
    for depth in 0..=max_extra_depth {
        for acc in &p_set {
            let mut middle = Vec::with_capacity(depth);
            if let Some(ce) = recurse_middle(
                hypothesis,
                cache,
                target,
                acc,
                &mut middle,
                depth,
                alpha_len,
                &phase1_suffixes,
                false,
                &[],
            )? {
                return Ok(Some(ce));
            }
        }
    }

    // Phase 2: confirm transitions using per-state identification set `W_{dest}`.
    let phase2_depth = max_extra_depth + 1;
    for acc in &p_set {
        let mut middle = Vec::with_capacity(phase2_depth);
        if let Some(ce) = recurse_middle_wp(
            hypothesis,
            cache,
            target,
            acc,
            &mut middle,
            phase2_depth,
            alpha_len,
            &p_set,
            &w_per_state,
        )? {
            return Ok(Some(ce));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn recurse_middle(
    hypothesis: &MealyMachine,
    cache: &mut QueryCache,
    target: &mut dyn OracleTarget,
    acc: &[SymbolId],
    middle: &mut Vec<SymbolId>,
    remaining: usize,
    alpha_len: usize,
    suffixes: &[Vec<SymbolId>],
    use_per_state: bool,
    w_per_state: &[Vec<Vec<SymbolId>>],
) -> Result<Option<Vec<SymbolId>>, AutomataError> {
    if remaining == 0 {
        let mut prefix = Vec::with_capacity(acc.len() + middle.len());
        prefix.extend_from_slice(acc);
        prefix.extend_from_slice(middle);

        let chosen: &[Vec<SymbolId>] = if use_per_state {
            let (_, dest, _) = hypothesis.run(&prefix);
            let ws = &w_per_state[dest as usize];
            if ws.is_empty() { suffixes } else { ws }
        } else {
            suffixes
        };

        for suf in chosen {
            let mut word = Vec::with_capacity(prefix.len() + suf.len());
            word.extend_from_slice(&prefix);
            word.extend_from_slice(suf);
            if !check_word(hypothesis, cache, target, &word)? {
                return Ok(Some(word));
            }
        }
        return Ok(None);
    }
    for a in 0..alpha_len {
        middle.push(SymbolId(a as u32));
        if let Some(ce) = recurse_middle(
            hypothesis,
            cache,
            target,
            acc,
            middle,
            remaining - 1,
            alpha_len,
            suffixes,
            use_per_state,
            w_per_state,
        )? {
            return Ok(Some(ce));
        }
        middle.pop();
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn recurse_middle_wp(
    hypothesis: &MealyMachine,
    cache: &mut QueryCache,
    target: &mut dyn OracleTarget,
    acc: &[SymbolId],
    middle: &mut Vec<SymbolId>,
    remaining: usize,
    alpha_len: usize,
    p_set: &BTreeSet<Vec<SymbolId>>,
    w_per_state: &[Vec<Vec<SymbolId>>],
) -> Result<Option<Vec<SymbolId>>, AutomataError> {
    if remaining == 0 {
        let mut prefix = Vec::with_capacity(acc.len() + middle.len());
        prefix.extend_from_slice(acc);
        prefix.extend_from_slice(middle);
        if p_set.contains(&prefix) {
            return Ok(None);
        }
        let (_, dest, _) = hypothesis.run(&prefix);
        let ws = &w_per_state[dest as usize];
        if ws.is_empty() {
            if !check_word(hypothesis, cache, target, &prefix)? {
                return Ok(Some(prefix));
            }
        } else {
            for suf in ws {
                let mut word = Vec::with_capacity(prefix.len() + suf.len());
                word.extend_from_slice(&prefix);
                word.extend_from_slice(suf);
                if !check_word(hypothesis, cache, target, &word)? {
                    return Ok(Some(word));
                }
            }
        }
        return Ok(None);
    }
    for a in 0..alpha_len {
        middle.push(SymbolId(a as u32));
        if let Some(ce) = recurse_middle_wp(
            hypothesis,
            cache,
            target,
            acc,
            middle,
            remaining - 1,
            alpha_len,
            p_set,
            w_per_state,
        )? {
            return Ok(Some(ce));
        }
        middle.pop();
    }
    Ok(None)
}

/// Deterministic random-walk equivalence oracle with configurable walk count and depth.
///
/// # Errors
/// Returns [`AutomataError::BudgetExhausted`] or [`AutomataError::TargetError`].
pub fn find_ce_random_walk(
    hypothesis: &MealyMachine,
    cache: &mut QueryCache,
    target: &mut dyn OracleTarget,
    seed: u64,
    num_walks: usize,
    max_steps_per_walk: usize,
) -> Result<Option<Vec<SymbolId>>, AutomataError> {
    let mut rng = SplitMix64::new(seed);
    let access_seqs: Vec<Vec<SymbolId>> = hypothesis
        .access_sequences()
        .into_iter()
        .flatten()
        .collect();
    let alpha_len = hypothesis.alphabet.len();

    for _ in 0..num_walks {
        let mut word = if !access_seqs.is_empty() && rng.gen_range(2) == 0 {
            access_seqs[rng.gen_range(access_seqs.len())].clone()
        } else {
            Vec::new()
        };
        let extra = 1 + rng.gen_range(max_steps_per_walk.max(1));
        for _ in 0..extra {
            word.push(SymbolId(rng.gen_range(alpha_len) as u32));
        }
        if !check_word(hypothesis, cache, target, &word)? {
            return Ok(Some(word));
        }
    }
    Ok(None)
}

/// Grey-box hybrid equivalence oracle combining:
/// 1. Stage A: Wp-Method conformance (`max_extra_depth`).
/// 2. Stage B: Coverage-guided mutational exploration prioritizing prefixes that trigger
///    unseen edges reported by [`EdgeBitmapView`].
/// 3. Stage C: Anomaly-directed walks biased toward rare/error/privileged actions.
///
/// # Errors
/// Returns [`AutomataError::BudgetExhausted`] or [`AutomataError::TargetError`].
#[allow(clippy::too_many_arguments)]
pub fn find_ce_coverage_wp(
    hypothesis: &MealyMachine,
    cache: &mut QueryCache,
    target: &mut dyn OracleTarget,
    coverage: &mut dyn EdgeBitmapView,
    wp_depth: usize,
    seed: u64,
    fuzz_rounds: usize,
    max_mutation_len: usize,
) -> Result<Option<Vec<SymbolId>>, AutomataError> {
    // Stage A: Wp-Method conformance.
    if let Some(ce) = find_ce_wp_method(hypothesis, cache, target, wp_depth)? {
        let _ = coverage.consume_new_edges();
        return Ok(Some(ce));
    }
    let _ = coverage.consume_new_edges();

    // Stage B & C: Seed corpus prioritized by new coverage edges + anomaly-biased symbols.
    let mut rng = SplitMix64::new(seed);
    let mut corpus: Vec<Vec<SymbolId>> = hypothesis
        .access_sequences()
        .into_iter()
        .flatten()
        .collect();
    if corpus.is_empty() {
        corpus.push(Vec::new());
    }
    let alpha_len = hypothesis.alphabet.len();
    let privileged_syms: Vec<SymbolId> = hypothesis
        .alphabet
        .actions()
        .iter()
        .enumerate()
        .filter(|(_, a)| {
            a.has_tag(crate::alphabet::ActionTag::Privileged)
                || a.has_tag(crate::alphabet::ActionTag::Mutating)
        })
        .map(|(i, _)| SymbolId(i as u32))
        .collect();

    for round in 0..fuzz_rounds {
        if cache.remaining_budget() < 2 {
            break;
        }
        let base_idx = if round % 3 == 0 {
            // Bias toward recently added high-coverage seeds.
            corpus.len() - 1
        } else {
            rng.gen_range(corpus.len())
        };
        let mut word = corpus[base_idx].clone();
        let append_len = 1 + rng.gen_range(max_mutation_len.max(1));
        for _ in 0..append_len {
            if !privileged_syms.is_empty() && rng.gen_range(4) == 0 {
                word.push(privileged_syms[rng.gen_range(privileged_syms.len())]);
            } else {
                word.push(SymbolId(rng.gen_range(alpha_len) as u32));
            }
            if word.len() > 64 {
                break;
            }
        }
        let max_affordable = cache.remaining_budget() as usize;
        if word.len() > max_affordable {
            word.truncate(max_affordable);
        }
        if !check_word(hypothesis, cache, target, &word)? {
            return Ok(Some(word));
        }
        if coverage.consume_new_edges() > 0 && corpus.len() < 256 {
            // Promote edge-discovering traces so subsequent mutations dig deeper behind guards.
            corpus.push(word);
        }
    }
    Ok(None)
}
