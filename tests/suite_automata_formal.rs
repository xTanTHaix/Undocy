//! Formal adversarial verification suites (Suites 1-6) for `undocy-automata`.
//!
//! Covers:
//! 1. TTT vs L* behavioral equivalence & isomorphism over 1,000 random minimized Mealy machines.
//! 2. Query and internal-structure scaling on 200- and 500-state machines.
//! 3. Rivest-Schapire `O(log m)` probe optimality across 500 counterexamples (len 100..=4096).
//! 4. Wp-method conformance completeness on depth 1, 2, and 3 combination locks.
//! 5. Product-diff equivalence and exact shortest-witness verification across 500 pairs.
//! 6. Anomaly hunter precision/recall across 200 seeded defect instances, nondeterminism, and invariants.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, VecDeque};
use std::time::Instant;

use undocy_automata::{
    ActionSpec, ActionTag, Alphabet, AnomalyKind, AutomataError, InvariantSpec, LStarLearner,
    LearnConfig, MealyMachine, NondeterminismContext, OracleTarget, OutputId, OutputTable,
    QueryCache, Severity, SplitMix64, SymbolId, TransitionEntry, TttLearner,
    decompose_rivest_schapire, diff_mealy, find_ce_wp_method, hunt_anomalies,
};

struct MealyTarget {
    machine: MealyMachine,
    state: u32,
}

impl MealyTarget {
    fn new(machine: MealyMachine) -> Self {
        let state = machine.initial_state;
        Self { machine, state }
    }
}

impl OracleTarget for MealyTarget {
    fn reset(&mut self) -> Result<(), AutomataError> {
        self.state = self.machine.initial_state;
        Ok(())
    }

    fn step(&mut self, symbol: SymbolId) -> Result<String, AutomataError> {
        let (next, out) =
            self.machine
                .step(self.state, symbol)
                .ok_or_else(|| AutomataError::TargetError {
                    reason: format!(
                        "missing deterministic transition from state {} on symbol {}",
                        self.state, symbol.0
                    ),
                })?;
        self.state = next;
        self.machine
            .outputs
            .label(out)
            .map(str::to_owned)
            .ok_or(AutomataError::InvalidOutputId {
                output_id: out.0,
                output_count: self.machine.outputs.len(),
            })
    }
}

fn build_alpha(prefix: &str, size: usize) -> Alphabet {
    let names: Vec<String> = (0..size).map(|i| format!("{prefix}{i}")).collect();
    Alphabet::from_names(names).expect("valid alphabet")
}

fn build_outputs(prefix: &str, size: usize) -> (OutputTable, Vec<OutputId>) {
    let mut table = OutputTable::new();
    let mut ids = Vec::with_capacity(size);
    for i in 0..size {
        ids.push(table.intern(format!("{prefix}{i}")).expect("intern output"));
    }
    (table, ids)
}

fn seed_cache_outputs(cache: &mut QueryCache, outputs: &OutputTable) {
    let table = cache.outputs_mut();
    for label in outputs.labels() {
        table.intern(label.clone()).expect("seed output label");
    }
}

fn ceil_log2(n: usize) -> usize {
    if n <= 1 {
        0
    } else {
        (usize::BITS - (n - 1).leading_zeros()) as usize
    }
}

/// Generate a connected, complete, random deterministic Mealy machine and minimize it.
fn random_connected_minimized(
    rng: &mut SplitMix64,
    requested_states: usize,
    alpha_size: usize,
    out_size: usize,
) -> MealyMachine {
    let alpha = build_alpha("a", alpha_size);
    let (outputs, out_ids) = build_outputs("o", out_size);
    let mut machine = MealyMachine::new(alpha, outputs, requested_states, 0).expect("new mealy");
    let mut occupied = vec![false; requested_states * alpha_size];

    // Connect every state 1..requested_states from an earlier state so all states are reachable.
    for dest in 1..requested_states {
        let mut parent = rng.gen_range(dest);
        let mut sym_idx = rng.gen_range(alpha_size);
        if occupied[parent * alpha_size + sym_idx] {
            let mut found = None;
            'scan: for p in 0..dest {
                for a in 0..alpha_size {
                    if !occupied[p * alpha_size + a] {
                        found = Some((p, a));
                        break 'scan;
                    }
                }
            }
            let (p, a) = found.expect("spanning tree edge slot must exist for |Σ| >= 2");
            parent = p;
            sym_idx = a;
        }
        let out = out_ids[rng.gen_range(out_size)];
        machine
            .set_transition(parent as u32, SymbolId(sym_idx as u32), dest as u32, out)
            .expect("set tree edge");
        occupied[parent * alpha_size + sym_idx] = true;
    }

    for (cell, is_used) in occupied.into_iter().enumerate() {
        if !is_used {
            let state = (cell / alpha_size) as u32;
            let sym = SymbolId((cell % alpha_size) as u32);
            let next = rng.gen_range(requested_states) as u32;
            let out = out_ids[rng.gen_range(out_size)];
            machine
                .set_transition(state, sym, next, out)
                .expect("set random edge");
        }
    }

    machine.minimize().expect("minimize random mealy")
}

/// Generate a connected minimized machine with exact target state count.
fn random_exact_minimized(
    rng: &mut SplitMix64,
    exact_states: usize,
    alpha_size: usize,
    out_size: usize,
) -> MealyMachine {
    for _ in 0..64 {
        let m = random_connected_minimized(rng, exact_states, alpha_size, out_size);
        if m.state_count == exact_states {
            return m;
        }
    }
    // Deterministic backbone fallback guarantees every state has a unique output modulo phase.
    let alpha = build_alpha("a", alpha_size);
    let (outputs, out_ids) = build_outputs("o", out_size);
    let mut m = MealyMachine::new(alpha, outputs, exact_states, 0).expect("new exact mealy");
    let marker = out_ids[1];
    let normal = out_ids[0];
    for s in 0..exact_states {
        let next0 = ((s + 1) % exact_states) as u32;
        let out0 = if s + 1 == exact_states {
            marker
        } else {
            normal
        };
        m.set_transition(s as u32, SymbolId(0), next0, out0)
            .expect("backbone edge");
        for a in 1..alpha_size {
            let next = rng.gen_range(exact_states) as u32;
            let out = out_ids[rng.gen_range(out_size)];
            m.set_transition(s as u32, SymbolId(a as u32), next, out)
                .expect("random edge");
        }
    }
    let min = m.minimize().expect("minimize backbone");
    assert_eq!(
        min.state_count, exact_states,
        "backbone fallback must preserve exact state count"
    );
    min
}

fn oracle_from_truth(
    truth: &MealyMachine,
) -> impl FnMut(
    &MealyMachine,
    &mut QueryCache,
    &mut dyn OracleTarget,
) -> Result<Option<Vec<SymbolId>>, AutomataError>
+ '_ {
    move |hyp, _cache, _target| {
        let diff = diff_mealy(hyp, truth, 1)?;
        if diff.equivalent {
            return Ok(None);
        }
        let witness = &diff.distinguishing_witnesses[0];
        let encoded = hyp.alphabet.encode(&witness.sequence)?;
        Ok(Some(encoded))
    }
}

fn permute_machine(
    src: &MealyMachine,
    rng: &mut SplitMix64,
    shuffle_alpha: bool,
    reverse_outputs: bool,
) -> MealyMachine {
    let n = src.state_count;
    let mut perm: Vec<u32> = (0..n as u32).collect();
    for i in (1..n).rev() {
        let j = rng.gen_range(i + 1);
        perm.swap(i, j);
    }

    let mut action_order: Vec<usize> = (0..src.alphabet.len()).collect();
    if shuffle_alpha {
        for i in (1..action_order.len()).rev() {
            let j = rng.gen_range(i + 1);
            action_order.swap(i, j);
        }
    }
    let actions: Vec<ActionSpec> = action_order
        .iter()
        .map(|&idx| src.alphabet.actions()[idx].clone())
        .collect();
    let new_alpha = Alphabet::new(actions).expect("permuted alphabet");

    let mut new_outputs = OutputTable::new();
    let mut old_labels: Vec<String> = src.outputs.labels().to_vec();
    if reverse_outputs {
        old_labels.reverse();
    }
    for label in old_labels {
        new_outputs.intern(label).expect("intern permuted output");
    }

    let mut dst = MealyMachine::new(
        new_alpha.clone(),
        new_outputs.clone(),
        n,
        perm[src.initial_state as usize],
    )
    .expect("permuted machine");

    for s in 0..n as u32 {
        for sym in src.alphabet.symbol_ids() {
            let name = src.alphabet.name(sym).expect("src action name");
            let dst_sym = new_alpha.id_of(name).expect("dst sym");
            match src.transition(s, sym) {
                TransitionEntry::Known { next_state, output } => {
                    let out_label = src.outputs.label(*output).expect("src out label");
                    let dst_out = new_outputs.get_id(out_label).expect("dst out id");
                    dst.set_transition(
                        perm[s as usize],
                        dst_sym,
                        perm[*next_state as usize],
                        dst_out,
                    )
                    .expect("set permuted transition");
                }
                TransitionEntry::Nondeterministic { outputs } => {
                    let mapped: Vec<OutputId> = outputs
                        .iter()
                        .map(|&id| {
                            let label = src.outputs.label(id).expect("nondet label");
                            new_outputs.get_id(label).expect("dst nondet id")
                        })
                        .collect();
                    dst.set_nondeterministic(perm[s as usize], dst_sym, mapped)
                        .expect("set permuted nondet");
                }
                TransitionEntry::Unknown => {}
            }
        }
    }
    dst
}

fn independent_shortest_diff_len(a: &MealyMachine, b: &MealyMachine) -> Option<usize> {
    let mut sym_pairs = Vec::with_capacity(a.alphabet.len());
    for sym_a in a.alphabet.symbol_ids() {
        let name = a.alphabet.name(sym_a)?;
        let sym_b = b.alphabet.id_of(name)?;
        sym_pairs.push((sym_a, sym_b));
    }
    let mut seen: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut queue: VecDeque<(u32, u32, usize)> = VecDeque::new();
    let start = (a.initial_state, b.initial_state);
    seen.insert(start);
    queue.push_back((start.0, start.1, 0));

    while let Some((qa, qb, dist)) = queue.pop_front() {
        for &(sa, sb) in &sym_pairs {
            match (a.transition(qa, sa), b.transition(qb, sb)) {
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
                    if a.outputs.label(*oa) != b.outputs.label(*ob) {
                        return Some(dist + 1);
                    }
                    if seen.insert((*na, *nb)) {
                        queue.push_back((*na, *nb, dist + 1));
                    }
                }
                (TransitionEntry::Unknown, TransitionEntry::Unknown) => {}
                (
                    TransitionEntry::Nondeterministic { outputs: oa },
                    TransitionEntry::Nondeterministic { outputs: ob },
                ) => {
                    let la: BTreeSet<_> = oa.iter().filter_map(|&id| a.outputs.label(id)).collect();
                    let lb: BTreeSet<_> = ob.iter().filter_map(|&id| b.outputs.label(id)).collect();
                    if la != lb {
                        return Some(dist + 1);
                    }
                }
                _ => return Some(dist + 1),
            }
        }
    }
    None
}

fn replay_labels(machine: &MealyMachine, names: &[String]) -> (Vec<String>, u32, bool) {
    let mut cur = machine.initial_state;
    let mut labels = Vec::with_capacity(names.len());
    for name in names {
        let Some(sym) = machine.alphabet.id_of(name) else {
            return (labels, cur, false);
        };
        let Some((next, out)) = machine.step(cur, sym) else {
            return (labels, cur, false);
        };
        let Some(label) = machine.outputs.label(out) else {
            return (labels, cur, false);
        };
        labels.push(label.to_owned());
        cur = next;
    }
    (labels, cur, true)
}

fn can_reach_initial(machine: &MealyMachine, start: u32) -> bool {
    let mut visited = vec![false; machine.state_count];
    let mut queue = VecDeque::new();
    visited[start as usize] = true;
    queue.push_back(start);
    while let Some(s) = queue.pop_front() {
        if s == machine.initial_state {
            return true;
        }
        for sym in machine.alphabet.symbol_ids() {
            if let Some((next, _)) = machine.step(s, sym)
                && !visited[next as usize]
            {
                visited[next as usize] = true;
                queue.push_back(next);
            }
        }
    }
    false
}

fn bfs_depths(machine: &MealyMachine) -> Vec<Option<usize>> {
    let mut depths = vec![None; machine.state_count];
    let mut queue = VecDeque::new();
    depths[machine.initial_state as usize] = Some(0);
    queue.push_back(machine.initial_state);
    while let Some(s) = queue.pop_front() {
        let d = depths[s as usize].expect("visited depth");
        for sym in machine.alphabet.symbol_ids() {
            if let Some((next, _)) = machine.step(s, sym)
                && depths[next as usize].is_none()
            {
                depths[next as usize] = Some(d + 1);
                queue.push_back(next);
            }
        }
    }
    depths
}

fn is_privileged_label(label: &str) -> bool {
    let l = label.to_ascii_lowercase();
    l.contains("admin")
        || l.contains("secret")
        || l.contains("200_admin")
        || l.contains("priv")
        || l.contains("root_ok")
        || l.contains("granted")
}

fn is_crash_or_5xx(label: &str) -> bool {
    let l = label.to_ascii_lowercase();
    l.starts_with('5') || l.contains("panic") || l.contains("crash") || l.contains("exception")
}

fn is_err_label(label: &str) -> bool {
    let l = label.to_ascii_lowercase();
    l.starts_with('4')
        || l.starts_with('5')
        || l.contains("err")
        || l.contains("fail")
        || l.contains("denied")
        || l.contains("invalid")
        || l.contains("panic")
        || l.contains("exception")
}

fn build_strongly_connected_clean(
    rng: &mut SplitMix64,
    states: usize,
    actions: Vec<ActionSpec>,
    out_labels: &[&str],
) -> (MealyMachine, Vec<OutputId>) {
    let alpha = Alphabet::new(actions).expect("clean alphabet");
    let alpha_len = alpha.len();
    let mut outputs = OutputTable::new();
    let out_ids: Vec<OutputId> = out_labels
        .iter()
        .map(|&l| outputs.intern(l).expect("intern clean out"))
        .collect();
    let mut m = MealyMachine::new(alpha, outputs, states, 0).expect("clean machine");
    for s in 0..states {
        let ring_next = ((s + 1) % states) as u32;
        m.set_transition(
            s as u32,
            SymbolId(0),
            ring_next,
            out_ids[rng.gen_range(out_ids.len())],
        )
        .expect("ring edge");
        for a in 1..alpha_len {
            let next = rng.gen_range(states) as u32;
            let out = out_ids[rng.gen_range(out_ids.len())];
            m.set_transition(s as u32, SymbolId(a as u32), next, out)
                .expect("clean edge");
        }
    }
    (m, out_ids)
}

#[test]
fn suite_1_ttt_vs_lstar_equivalence() {
    const MASTER_SEED: u64 = 0x5EED_0001_CAFE_BABE;
    const TOTAL_CASES: usize = 1_000;

    let mut master_rng = SplitMix64::new(MASTER_SEED);
    let mut small_cases = 0usize;
    let mut large_cases = 0usize;
    let start = Instant::now();

    for case_idx in 0..TOTAL_CASES {
        let case_seed = master_rng.next_u64();
        let mut rng = SplitMix64::new(case_seed);
        let req_states = if case_idx < 300 {
            5 + rng.gen_range(16) // 5..=20
        } else {
            21 + rng.gen_range(60) // 21..=80
        };
        let alpha_size = 2 + rng.gen_range(11); // 2..=12
        let out_size = 2 + rng.gen_range(5); // 2..=6

        let truth = random_exact_minimized(&mut rng, req_states, alpha_size, out_size);
        let cfg = LearnConfig {
            query_budget: 5_000_000,
            max_refinements: 512,
            nondet_repeat_checks: 0,
            minimize_discriminators: true,
        };
        let mut ttt = TttLearner::new(truth.alphabet.clone(), cfg);
        let mut ttt_target = MealyTarget::new(truth.clone());
        let ttt_res = ttt
            .learn_with_oracle(&mut ttt_target, oracle_from_truth(&truth))
            .expect("TTT learn_with_oracle");

        assert!(
            ttt_res.converged,
            "Suite 1 case={case_idx} seed={case_seed:#x} n={} |Σ|={alpha_size} |O|={out_size}: TTT failed to converge: {:?}",
            truth.state_count, ttt_res.stop_reason
        );
        let ttt_diff = diff_mealy(&ttt_res.hypothesis, &truth, 1).expect("diff TTT vs truth");
        assert!(
            ttt_diff.equivalent,
            "Suite 1 case={case_idx} seed={case_seed:#x}: TTT diverged from truth: {:?}",
            ttt_diff.distinguishing_witnesses
        );
        assert_eq!(
            ttt_res.hypothesis.state_count, truth.state_count,
            "Suite 1 case={case_idx} seed={case_seed:#x}: TTT state count mismatch"
        );
        assert!(
            ttt_res.hypothesis.is_isomorphic_to(&truth),
            "Suite 1 case={case_idx} seed={case_seed:#x}: TTT not isomorphic to truth"
        );

        if truth.state_count <= 20 {
            small_cases += 1;
            let mut lstar = LStarLearner::new(truth.alphabet.clone(), 5_000_000, 200_000);
            let mut lstar_target = MealyTarget::new(truth.clone());
            let lstar_res = lstar
                .learn_with_oracle(&mut lstar_target, oracle_from_truth(&truth))
                .expect("L* learn_with_oracle");

            assert!(
                lstar_res.converged,
                "Suite 1 case={case_idx} seed={case_seed:#x} n={} |Σ|={alpha_size}: L* failed to converge (peak_cells={})",
                truth.state_count, lstar_res.peak_table_cells
            );
            let lstar_diff =
                diff_mealy(&lstar_res.hypothesis, &truth, 1).expect("diff L* vs truth");
            assert!(
                lstar_diff.equivalent,
                "Suite 1 case={case_idx} seed={case_seed:#x}: L* diverged from truth: {:?}",
                lstar_diff.distinguishing_witnesses
            );
            let cross_diff =
                diff_mealy(&ttt_res.hypothesis, &lstar_res.hypothesis, 1).expect("diff TTT vs L*");
            assert!(
                cross_diff.equivalent,
                "Suite 1 case={case_idx} seed={case_seed:#x}: TTT diverged from L*: {:?}",
                cross_diff.distinguishing_witnesses
            );
            assert_eq!(
                lstar_res.hypothesis.state_count, truth.state_count,
                "Suite 1 case={case_idx} seed={case_seed:#x}: L* state count mismatch"
            );
            assert!(
                lstar_res.hypothesis.is_isomorphic_to(&truth),
                "Suite 1 case={case_idx} seed={case_seed:#x}: L* not isomorphic to truth"
            );
            assert!(
                ttt_res.hypothesis.is_isomorphic_to(&lstar_res.hypothesis),
                "Suite 1 case={case_idx} seed={case_seed:#x}: TTT not isomorphic to L*"
            );
        } else {
            large_cases += 1;
        }
    }

    assert_eq!(small_cases + large_cases, TOTAL_CASES);
    assert!(small_cases > 0 && large_cases > 0);
    println!(
        "[Suite 1] PASSED: {TOTAL_CASES} machines ({small_cases} TTT+L*, {large_cases} TTT-only), elapsed_ms={}",
        start.elapsed().as_millis()
    );
}

#[test]
fn suite_2_ttt_query_and_memory_scaling() {
    const MASTER_SEED: u64 = 0x5EED_0002_1337_C0DE;
    const ALPHA_SIZE: usize = 4;
    const OUT_SIZE: usize = 4;
    const SIZES: [usize; 2] = [200, 500];

    let mut master_rng = SplitMix64::new(MASTER_SEED);
    for &states in &SIZES {
        let case_seed = master_rng.next_u64();
        let mut rng = SplitMix64::new(case_seed);
        let truth = random_exact_minimized(&mut rng, states, ALPHA_SIZE, OUT_SIZE);

        let ttt_start = Instant::now();
        let cfg = LearnConfig {
            query_budget: 50_000_000,
            max_refinements: states * 4,
            nondet_repeat_checks: 0,
            minimize_discriminators: true,
        };
        let mut ttt = TttLearner::new(truth.alphabet.clone(), cfg);
        let mut ttt_target = MealyTarget::new(truth.clone());
        let ttt_res = ttt
            .learn_with_oracle(&mut ttt_target, oracle_from_truth(&truth))
            .expect("TTT scaling run");
        let ttt_ms = ttt_start.elapsed().as_millis();
        let ttt_nodes = ttt.discrimination_tree().node_count();

        assert!(
            ttt_res.converged,
            "Suite 2 n={states} seed={case_seed:#x}: TTT failed to converge: {:?}",
            ttt_res.stop_reason
        );
        let diff = diff_mealy(&ttt_res.hypothesis, &truth, 1).expect("diff TTT scaling");
        assert!(
            diff.equivalent,
            "Suite 2 n={states} seed={case_seed:#x}: TTT hypothesis not equivalent"
        );
        assert_eq!(ttt_res.hypothesis.state_count, states);
        assert!(
            ttt_nodes < 2 * states,
            "Suite 2 n={states} seed={case_seed:#x}: arena node bound violated ({ttt_nodes} > {})",
            2 * states - 1
        );

        let lstar_cap = if states <= 200 { 60_000 } else { 50_000 };
        let lstar_start = Instant::now();
        let mut lstar = LStarLearner::new(truth.alphabet.clone(), 50_000_000, lstar_cap);
        let mut lstar_target = MealyTarget::new(truth.clone());
        let lstar_res = lstar
            .learn_with_oracle(&mut lstar_target, oracle_from_truth(&truth))
            .expect("L* scaling run");
        let lstar_ms = lstar_start.elapsed().as_millis();

        if lstar_res.converged {
            let lstar_diff = diff_mealy(&lstar_res.hypothesis, &truth, 1).expect("diff L* scaling");
            assert!(
                lstar_diff.equivalent,
                "Suite 2 n={states} seed={case_seed:#x}: L* converged to wrong hypothesis"
            );
        }

        println!(
            "[Suite 2] n={states} seed={case_seed:#x} | TTT: converged={} steps={} node_count={} refs={} elapsed_ms={} | L*: converged={} steps={} peak_table_cells={} (cap={lstar_cap}) refs={} elapsed_ms={}",
            ttt_res.converged,
            ttt_res.target_steps,
            ttt_nodes,
            ttt_res.refinements,
            ttt_ms,
            lstar_res.converged,
            lstar_res.target_steps,
            lstar_res.peak_table_cells,
            lstar_res.refinements,
            lstar_ms
        );

        assert!(
            ttt_nodes < lstar_res.peak_table_cells,
            "Suite 2 n={states} seed={case_seed:#x}: expected disc_tree.node_count ({ttt_nodes}) < lstar.peak_table_cells ({})",
            lstar_res.peak_table_cells
        );
    }
}

#[test]
fn suite_3_rivest_schapire_optimality() {
    const MASTER_SEED: u64 = 0x5EED_0003_B16B_00B5;
    const TOTAL_CASES: usize = 500;

    let mut master_rng = SplitMix64::new(MASTER_SEED);
    let mut max_probes_seen = 0usize;
    let mut max_len_seen = 0usize;

    for case_idx in 0..TOTAL_CASES {
        let case_seed = master_rng.next_u64();
        let mut rng = SplitMix64::new(case_seed);

        if case_idx < 250 {
            // Mix 1: Multi-round target with exact mismatch near length 100..=4096.
            let p = 2 + rng.gen_range(11); // 2..=12 hypothesis states
            let alpha_size = 2 + rng.gen_range(5); // 2..=6
            let out_size = 2 + rng.gen_range(4); // 2..=5
            let target_len = 100 + rng.gen_range(3_997); // 100..=4096
            let tail_len = if target_len < 4_030 {
                rng.gen_range(4_097 - target_len).min(64)
            } else {
                0
            };

            let alpha = build_alpha("a", alpha_size);
            let (outputs, out_ids) = build_outputs("o", out_size);
            let mut hyp = MealyMachine::new(alpha.clone(), outputs.clone(), p, 0).expect("hyp");
            for s in 0..p {
                let next0 = ((s + 1) % p) as u32;
                let out0 = out_ids[rng.gen_range(out_size)];
                hyp.set_transition(s as u32, SymbolId(0), next0, out0)
                    .expect("hyp cycle edge");
                for a in 1..alpha_size {
                    let next = rng.gen_range(p) as u32;
                    let out = out_ids[rng.gen_range(out_size)];
                    hyp.set_transition(s as u32, SymbolId(a as u32), next, out)
                        .expect("hyp edge");
                }
            }
            // Canonical access sequences staying strictly inside round 0 of target.
            let access_seqs: Vec<Vec<SymbolId>> = (0..p).map(|s| vec![SymbolId(0); s]).collect();

            let pad = rng.gen_range(p);
            let mut word = Vec::with_capacity(target_len + tail_len);
            let mut cur_s = 0usize;
            for _ in 0..pad {
                let sym = SymbolId((1 + rng.gen_range(alpha_size - 1)) as u32);
                let (next, _) = hyp.step(cur_s as u32, sym).expect("hyp step");
                cur_s = next as usize;
                word.push(sym);
            }
            let zeros = (target_len - 1) - pad;
            let first_wrap = p - cur_s;
            let rem = zeros - first_wrap;
            let r = 1 + rem / p;
            let s_target = rem % p;
            word.extend(std::iter::repeat_n(SymbolId(0), zeros));
            let trigger_sym = SymbolId(rng.gen_range(alpha_size) as u32);
            word.push(trigger_sym);
            for _ in 0..tail_len {
                word.push(SymbolId(rng.gen_range(alpha_size) as u32));
            }

            let total_states = (r + 1) * p;
            let mut truth =
                MealyMachine::new(alpha.clone(), outputs.clone(), total_states, 0).expect("truth");
            for round in 0..=r {
                for s in 0..p {
                    let src_state = (round * p + s) as u32;
                    for a in 0..alpha_size {
                        let sym = SymbolId(a as u32);
                        let (h_next, h_out) = hyp.step(s as u32, sym).expect("hyp step");
                        let (dst_round, out) = if round < r && s + 1 == p && a == 0 {
                            (round + 1, h_out)
                        } else if round == r && s == s_target && sym == trigger_sym {
                            let alt = out_ids[((h_out.0 as usize) + 1) % out_size];
                            (round, alt)
                        } else {
                            (round, h_out)
                        };
                        let dst_state = (dst_round * p + h_next as usize) as u32;
                        truth
                            .set_transition(src_state, sym, dst_state, out)
                            .expect("truth edge");
                    }
                }
            }

            let mut cache = QueryCache::new(alpha, 1_000_000);
            seed_cache_outputs(&mut cache, &hyp.outputs);
            let mut target = MealyTarget::new(truth.clone());
            let res = decompose_rivest_schapire(&hyp, &access_seqs, &word, &mut cache, &mut target)
                .unwrap_or_else(|e| {
                    panic!(
                        "Suite 3 Mix1 case={case_idx} seed={case_seed:#x} p={p} r={r} len={}: {e}",
                        word.len()
                    )
                });

            let probe_bound = ceil_log2(target_len) + 1;
            let word_bound = ceil_log2(word.len()) + 1;
            assert!(
                res.search_probes <= probe_bound && res.search_probes <= word_bound,
                "Suite 3 Mix1 case={case_idx} seed={case_seed:#x}: probes={} > bound={probe_bound} (trunc_len={target_len}, word_len={})",
                res.search_probes,
                word.len()
            );
            assert_ne!(
                res.high_outputs, res.new_outputs,
                "Suite 3 Mix1 case={case_idx} seed={case_seed:#x}: high_outputs == new_outputs"
            );
            assert!(!res.suffix.is_empty());

            let mut expected_new_acc = access_seqs[res.state_low as usize].clone();
            expected_new_acc.push(res.transition_symbol);
            assert_eq!(res.new_access_seq, expected_new_acc);

            let mut full_new = res.new_access_seq.clone();
            full_new.extend_from_slice(&res.suffix);
            let (raw_new, _, ok_new) = truth.run(&full_new);
            assert!(ok_new);
            assert_eq!(
                &raw_new[res.new_access_seq.len()..],
                res.new_outputs.as_slice()
            );

            let high_acc = &access_seqs[res.state_high as usize];
            let mut full_high = high_acc.clone();
            full_high.extend_from_slice(&res.suffix);
            let (raw_high, _, ok_high) = truth.run(&full_high);
            assert!(ok_high);
            assert_eq!(&raw_high[high_acc.len()..], res.high_outputs.as_slice());

            max_probes_seen = max_probes_seen.max(res.search_probes);
            max_len_seen = max_len_seen.max(word.len());
        } else {
            // Mix 2: Random multi-state targets with incomplete TTT hypotheses and padded CEs.
            let n = 10 + rng.gen_range(31); // 10..=40
            let alpha_size = 2 + rng.gen_range(5); // 2..=6
            let out_size = 2 + rng.gen_range(4); // 2..=5
            let truth = random_exact_minimized(&mut rng, n, alpha_size, out_size);
            let desired_len = 100 + rng.gen_range(3_997); // 100..=4096

            let cfg = LearnConfig {
                query_budget: 2_000_000,
                max_refinements: 64,
                nondet_repeat_checks: 0,
                minimize_discriminators: true,
            };
            let mut learner = TttLearner::new(truth.alphabet.clone(), cfg);
            let mut build_target = MealyTarget::new(truth.clone());
            let mut hyp = learner
                .build_hypothesis(&mut build_target)
                .expect("initial TTT hyp");
            let refine_steps = rng.gen_range(5);
            for _ in 0..refine_steps {
                let diff = diff_mealy(&hyp, &truth, 1).expect("diff incomplete hyp");
                if diff.equivalent {
                    break;
                }
                let ce = hyp
                    .alphabet
                    .encode(&diff.distinguishing_witnesses[0].sequence)
                    .expect("encode ce");
                let changed = learner
                    .refine_with_counterexample(&ce, &mut build_target)
                    .expect("refine incomplete hyp");
                if !changed {
                    break;
                }
                hyp = learner
                    .build_hypothesis(&mut build_target)
                    .expect("rebuild hyp");
            }
            let diff = diff_mealy(&hyp, &truth, 1).expect("diff for RS ce");
            if diff.equivalent {
                // Restart from fresh 1-state hypothesis if refinement converged early.
                let mut fresh = TttLearner::new(
                    truth.alphabet.clone(),
                    LearnConfig {
                        query_budget: 2_000_000,
                        max_refinements: 16,
                        nondet_repeat_checks: 0,
                        minimize_discriminators: true,
                    },
                );
                hyp = fresh
                    .build_hypothesis(&mut build_target)
                    .expect("fresh 1-state hyp");
                let d2 = diff_mealy(&hyp, &truth, 1).expect("diff 1-state hyp");
                assert!(
                    !d2.equivalent,
                    "Suite 3 Mix2 case={case_idx} seed={case_seed:#x}: minimized multi-state target matched 1-state hyp"
                );
                let mut word = hyp
                    .alphabet
                    .encode(&d2.distinguishing_witnesses[0].sequence)
                    .expect("encode d2 ce");
                while word.len() < desired_len {
                    word.push(SymbolId(rng.gen_range(alpha_size) as u32));
                }
                let access_seqs = fresh.discrimination_tree().all_access_seqs();
                let mut cache = QueryCache::new(truth.alphabet.clone(), 1_000_000);
                seed_cache_outputs(&mut cache, &hyp.outputs);
                let mut rs_target = MealyTarget::new(truth.clone());
                let res = decompose_rivest_schapire(
                    &hyp,
                    &access_seqs,
                    &word,
                    &mut cache,
                    &mut rs_target,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "Suite 3 Mix2 (fresh) case={case_idx} seed={case_seed:#x} len={}: {e}",
                        word.len()
                    )
                });
                let bound = ceil_log2(word.len()) + 1;
                assert!(
                    res.search_probes <= bound,
                    "Suite 3 Mix2 case={case_idx} seed={case_seed:#x}: probes={} > {bound}",
                    res.search_probes
                );
                assert_ne!(res.high_outputs, res.new_outputs);
                max_probes_seen = max_probes_seen.max(res.search_probes);
                max_len_seen = max_len_seen.max(word.len());
                continue;
            }

            let mut word = hyp
                .alphabet
                .encode(&diff.distinguishing_witnesses[0].sequence)
                .expect("encode ce");
            while word.len() < desired_len {
                word.push(SymbolId(rng.gen_range(alpha_size) as u32));
            }
            let access_seqs = learner.discrimination_tree().all_access_seqs();
            let mut cache = QueryCache::new(truth.alphabet.clone(), 1_000_000);
            seed_cache_outputs(&mut cache, &hyp.outputs);
            let mut rs_target = MealyTarget::new(truth.clone());
            let res = decompose_rivest_schapire(
                &hyp,
                &access_seqs,
                &word,
                &mut cache,
                &mut rs_target,
            )
            .unwrap_or_else(|e| {
                panic!(
                    "Suite 3 Mix2 case={case_idx} seed={case_seed:#x} n={n} hyp_n={} len={}: {e}",
                    hyp.state_count,
                    word.len()
                )
            });

            let bound = ceil_log2(word.len()) + 1;
            assert!(
                res.search_probes <= bound,
                "Suite 3 Mix2 case={case_idx} seed={case_seed:#x}: probes={} > bound={bound} (word_len={})",
                res.search_probes,
                word.len()
            );
            assert_ne!(res.high_outputs, res.new_outputs);
            assert!(!res.suffix.is_empty());

            // Verify separating suffix outputs by independent replay on ground truth.
            let mut full_new = res.new_access_seq.clone();
            full_new.extend_from_slice(&res.suffix);
            let (raw_new, _, ok_new) = truth.run(&full_new);
            assert!(ok_new);
            let new_labels: Vec<_> = raw_new[res.new_access_seq.len()..]
                .iter()
                .map(|&id| truth.outputs.label(id))
                .collect();
            let reported_new_labels: Vec<_> = res
                .new_outputs
                .iter()
                .map(|&id| cache.outputs().label(id))
                .collect();
            assert_eq!(new_labels, reported_new_labels);

            let high_acc = &access_seqs[res.state_high as usize];
            let mut full_high = high_acc.clone();
            full_high.extend_from_slice(&res.suffix);
            let (raw_high, _, ok_high) = truth.run(&full_high);
            assert!(ok_high);
            let high_labels: Vec<_> = raw_high[high_acc.len()..]
                .iter()
                .map(|&id| truth.outputs.label(id))
                .collect();
            let reported_high_labels: Vec<_> = res
                .high_outputs
                .iter()
                .map(|&id| cache.outputs().label(id))
                .collect();
            assert_eq!(high_labels, reported_high_labels);

            max_probes_seen = max_probes_seen.max(res.search_probes);
            max_len_seen = max_len_seen.max(word.len());
        }
    }

    println!(
        "[Suite 3] PASSED: {TOTAL_CASES} cases, max_len={max_len_seen}, max_probes={max_probes_seen}"
    );
}

#[test]
fn suite_4_wp_method_conformance_completeness() {
    const MASTER_SEED: u64 = 0x5EED_0004_10CC_D00D;
    let mut rng = SplitMix64::new(MASTER_SEED);

    // Variant A: pure combination locks hiding `depth` extra states behind a 1-state hypothesis.
    for depth in [1usize, 2, 3] {
        for alpha_size in [2usize, 3, 4] {
            let case_seed = rng.next_u64();
            let mut case_rng = SplitMix64::new(case_seed);
            let alpha = build_alpha("k", alpha_size);
            let mut outputs = OutputTable::new();
            let locked = outputs.intern("LOCKED").expect("locked");
            let unlocked = outputs.intern("UNLOCKED").expect("unlocked");

            let key: Vec<SymbolId> = (0..depth)
                .map(|_| SymbolId(case_rng.gen_range(alpha_size) as u32))
                .collect();
            let reveal_sym = SymbolId(case_rng.gen_range(alpha_size) as u32);
            let num_states = depth + 1;

            let mut truth =
                MealyMachine::new(alpha.clone(), outputs.clone(), num_states, 0).expect("lock");
            for (s, &key_sym) in key.iter().enumerate() {
                for a in 0..alpha_size {
                    let sym = SymbolId(a as u32);
                    if sym == key_sym {
                        truth
                            .set_transition(s as u32, sym, (s + 1) as u32, locked)
                            .expect("lock advance");
                    } else {
                        truth
                            .set_transition(s as u32, sym, 0, locked)
                            .expect("lock reset");
                    }
                }
            }
            for a in 0..alpha_size {
                let sym = SymbolId(a as u32);
                let out = if sym == reveal_sym { unlocked } else { locked };
                truth
                    .set_transition(depth as u32, sym, 0, out)
                    .expect("lock reveal");
            }
            let truth = truth.minimize().expect("minimize lock");
            assert_eq!(truth.state_count, num_states);

            let mut initial_hyp =
                MealyMachine::new(alpha.clone(), outputs.clone(), 1, 0).expect("initial hyp");
            for a in 0..alpha_size {
                initial_hyp
                    .set_transition(0, SymbolId(a as u32), 0, locked)
                    .expect("hyp locked");
            }
            let mut probe_cache = QueryCache::new(alpha.clone(), 500_000);
            let mut probe_target = MealyTarget::new(truth.clone());
            let ce = find_ce_wp_method(&initial_hyp, &mut probe_cache, &mut probe_target, depth)
                .expect("wp probe")
                .unwrap_or_else(|| {
                    panic!(
                        "Suite 4A depth={depth} |Σ|={alpha_size} seed={case_seed:#x}: Wp-method missed lock"
                    )
                });
            let (h_out, _, h_ok) = initial_hyp.run(&ce);
            let (t_out, _, t_ok) = truth.run(&ce);
            assert!(h_ok && t_ok);
            assert_ne!(
                h_out
                    .iter()
                    .map(|&id| initial_hyp.outputs.label(id))
                    .collect::<Vec<_>>(),
                t_out
                    .iter()
                    .map(|&id| truth.outputs.label(id))
                    .collect::<Vec<_>>(),
                "Suite 4A depth={depth} |Σ|={alpha_size} seed={case_seed:#x}: returned CE did not disagree"
            );

            let cfg = LearnConfig {
                query_budget: 2_000_000,
                max_refinements: 64,
                nondet_repeat_checks: 0,
                minimize_discriminators: true,
            };
            let mut learner = TttLearner::new(alpha, cfg);
            let mut target = MealyTarget::new(truth.clone());
            let res = learner
                .learn_with_oracle(&mut target, |hyp, cache, tgt| {
                    find_ce_wp_method(hyp, cache, tgt, depth)
                })
                .expect("TTT+Wp lock");
            assert!(
                res.converged,
                "Suite 4A depth={depth} |Σ|={alpha_size} seed={case_seed:#x}: TTT+Wp failed: {:?}",
                res.stop_reason
            );
            assert_eq!(res.hypothesis.state_count, truth.state_count);
            assert!(
                diff_mealy(&res.hypothesis, &truth, 1)
                    .expect("diff lock")
                    .equivalent
            );
            assert!(res.hypothesis.is_isomorphic_to(&truth));
        }
    }

    // Variant B: combination locks hidden behind a distinguishable 2-state base machine.
    for depth in [1usize, 2, 3] {
        let case_seed = rng.next_u64();
        let mut case_rng = SplitMix64::new(case_seed);
        let alpha_size = 3usize;
        let alpha = build_alpha("m", alpha_size);
        let mut outputs = OutputTable::new();
        let out_a = outputs.intern("BASE_A").expect("out_a");
        let out_b = outputs.intern("BASE_B").expect("out_b");
        let treasure = outputs.intern("TREASURE").expect("treasure");

        let key: Vec<SymbolId> = (0..depth)
            .map(|_| SymbolId(case_rng.gen_range(alpha_size) as u32))
            .collect();
        let reveal_sym = SymbolId(case_rng.gen_range(alpha_size) as u32);
        let num_states = 2 + depth;

        let mut truth = MealyMachine::new(alpha.clone(), outputs.clone(), num_states, 0)
            .expect("branched lock");
        // State 0 <-> State 1 are distinguishable via symbol 0 output.
        truth.set_transition(0, SymbolId(0), 1, out_a).expect("t00");
        truth.set_transition(0, SymbolId(1), 0, out_a).expect("t01");
        truth.set_transition(0, SymbolId(2), 0, out_a).expect("t02");
        for (i, &key_sym) in key.iter().enumerate().take(depth) {
            let cur = 1 + i;
            let next_ok = 2 + i;
            for a in 0..alpha_size {
                let sym = SymbolId(a as u32);
                if sym == key_sym {
                    truth
                        .set_transition(cur as u32, sym, next_ok as u32, out_b)
                        .expect("branch key");
                } else {
                    truth
                        .set_transition(cur as u32, sym, 0, out_b)
                        .expect("branch reset");
                }
            }
        }
        let deep = (1 + depth) as u32;
        for a in 0..alpha_size {
            let sym = SymbolId(a as u32);
            let out = if sym == reveal_sym { treasure } else { out_b };
            truth
                .set_transition(deep, sym, 0, out)
                .expect("deep reveal");
        }
        let truth = truth.minimize().expect("min branched");
        assert_eq!(truth.state_count, num_states);

        let mut base_hyp =
            MealyMachine::new(alpha.clone(), outputs.clone(), 2, 0).expect("base hyp");
        base_hyp
            .set_transition(0, SymbolId(0), 1, out_a)
            .expect("h00");
        base_hyp
            .set_transition(0, SymbolId(1), 0, out_a)
            .expect("h01");
        base_hyp
            .set_transition(0, SymbolId(2), 0, out_a)
            .expect("h02");
        base_hyp
            .set_transition(1, SymbolId(0), 0, out_b)
            .expect("h10");
        base_hyp
            .set_transition(1, SymbolId(1), 0, out_b)
            .expect("h11");
        base_hyp
            .set_transition(1, SymbolId(2), 0, out_b)
            .expect("h12");

        let mut probe_cache = QueryCache::new(alpha.clone(), 500_000);
        let mut probe_target = MealyTarget::new(truth.clone());
        let ce = find_ce_wp_method(&base_hyp, &mut probe_cache, &mut probe_target, depth)
            .expect("wp branch probe")
            .unwrap_or_else(|| {
                panic!("Suite 4B depth={depth} seed={case_seed:#x}: Wp-method missed branched lock")
            });
        assert!(!ce.is_empty());

        let cfg = LearnConfig {
            query_budget: 2_000_000,
            max_refinements: 64,
            nondet_repeat_checks: 0,
            minimize_discriminators: true,
        };
        let mut learner = TttLearner::new(alpha, cfg);
        let mut target = MealyTarget::new(truth.clone());
        let res = learner
            .learn_with_oracle(&mut target, |hyp, cache, tgt| {
                find_ce_wp_method(hyp, cache, tgt, depth)
            })
            .expect("TTT+Wp branched lock");
        assert!(
            res.converged,
            "Suite 4B depth={depth} seed={case_seed:#x}: TTT+Wp failed: {:?}",
            res.stop_reason
        );
        assert_eq!(res.hypothesis.state_count, truth.state_count);
        assert!(
            diff_mealy(&res.hypothesis, &truth, 1)
                .expect("diff branched")
                .equivalent
        );
    }

    println!("[Suite 4] PASSED: all depth 1, 2, 3 combination locks caught and recovered 100%");
}

#[test]
fn suite_5_product_diff_and_shortest_witness() {
    const MASTER_SEED: u64 = 0x5EED_0005_D1FF_5000;
    const ISO_PAIRS: usize = 250;
    const DIFF_PAIRS: usize = 250;

    let mut master_rng = SplitMix64::new(MASTER_SEED);
    let mut max_witness_depth = 0usize;

    // 250 isomorphic pairs with random state permutations (half also shuffle alphabet & output IDs).
    for case_idx in 0..ISO_PAIRS {
        let case_seed = master_rng.next_u64();
        let mut rng = SplitMix64::new(case_seed);
        let n = 5 + rng.gen_range(36); // 5..=40
        let alpha_size = 2 + rng.gen_range(7); // 2..=8
        let out_size = 2 + rng.gen_range(4); // 2..=5
        let shuffle_alpha = case_idx % 2 == 1;
        let reverse_outputs = case_idx % 2 == 1;

        let a = random_connected_minimized(&mut rng, n, alpha_size, out_size);
        let b = permute_machine(&a, &mut rng, shuffle_alpha, reverse_outputs);
        let res = diff_mealy(&a, &b, 3).expect("diff isomorphic");
        assert!(
            res.equivalent && res.distinguishing_witnesses.is_empty(),
            "Suite 5 iso case={case_idx} seed={case_seed:#x} shuffle={shuffle_alpha}: false divergence {:?}",
            res.distinguishing_witnesses
        );
        if !shuffle_alpha {
            assert!(
                a.is_isomorphic_to(&b),
                "Suite 5 iso case={case_idx} seed={case_seed:#x}: is_isomorphic_to returned false"
            );
        }
    }

    // 250 non-equivalent pairs differing by exactly one transition at depth 0..=10.
    for case_idx in 0..DIFF_PAIRS {
        let case_seed = master_rng.next_u64();
        let mut rng = SplitMix64::new(case_seed);
        let target_depth = case_idx % 11; // 0..=10 uniformly covered
        let min_states = (target_depth + 1).max(6);
        let n = min_states + rng.gen_range(25);
        let alpha_size = 2 + rng.gen_range(7); // 2..=8
        let out_size = 2 + rng.gen_range(4); // 2..=5

        let alpha = build_alpha("x", alpha_size);
        let (outputs, out_ids) = build_outputs("y", out_size);
        let mut a = MealyMachine::new(alpha, outputs, n, 0).expect("base machine");
        // Guarantee a reachable state at exact BFS depth `target_depth` via a strict chain on sym 0.
        for s in 0..n {
            let next0 = if s + 1 < n { s + 1 } else { 0 } as u32;
            let out0 = out_ids[rng.gen_range(out_size)];
            a.set_transition(s as u32, SymbolId(0), next0, out0)
                .expect("chain edge");
            for sym_i in 1..alpha_size {
                // Keep non-chain edges within depth <= s + 1 (and avoid shortcuts past target_depth).
                let max_next = if s < target_depth {
                    (s + 1).min(n - 1)
                } else {
                    n - 1
                };
                let next = rng.gen_range(max_next + 1) as u32;
                let out = out_ids[rng.gen_range(out_size)];
                a.set_transition(s as u32, SymbolId(sym_i as u32), next, out)
                    .expect("non-shortcut edge");
            }
        }

        let depths = bfs_depths(&a);
        let candidates: Vec<u32> = depths
            .iter()
            .enumerate()
            .filter_map(|(s, &d)| {
                if d == Some(target_depth) {
                    Some(s as u32)
                } else {
                    None
                }
            })
            .collect();
        assert!(
            !candidates.is_empty(),
            "Suite 5 diff case={case_idx} seed={case_seed:#x}: no state at depth {target_depth}"
        );
        let mutate_state = candidates[rng.gen_range(candidates.len())];
        let mutate_sym = SymbolId(rng.gen_range(alpha_size) as u32);
        let (orig_next, orig_out) = a.step(mutate_state, mutate_sym).expect("orig transition");
        let new_out = out_ids[((orig_out.0 as usize) + 1) % out_size];

        let mut b_raw = a.clone();
        b_raw
            .set_transition(mutate_state, mutate_sym, orig_next, new_out)
            .expect("mutate single transition");
        let b = permute_machine(&b_raw, &mut rng, case_idx % 3 == 0, case_idx % 3 == 0);

        let expected_len = independent_shortest_diff_len(&a, &b).unwrap_or_else(|| {
            panic!(
                "Suite 5 diff case={case_idx} seed={case_seed:#x}: independent BFS found no diff"
            )
        });
        assert!(
            expected_len <= target_depth + 1,
            "Suite 5 diff case={case_idx} seed={case_seed:#x}: expected_len={expected_len} > {}",
            target_depth + 1
        );

        let res = diff_mealy(&a, &b, 3).expect("diff mutated");
        assert!(
            !res.equivalent,
            "Suite 5 diff case={case_idx} seed={case_seed:#x}: missed single-edge mutation at depth {target_depth}"
        );
        let w = &res.distinguishing_witnesses[0];
        assert_eq!(
            w.sequence.len(),
            expected_len,
            "Suite 5 diff case={case_idx} seed={case_seed:#x}: witness len {} != shortest BFS {expected_len}",
            w.sequence.len()
        );
        assert_eq!(w.diverge_index + 1, w.sequence.len());

        let (outs_a, _, ok_a) = replay_labels(&a, &w.sequence);
        let (outs_b, _, ok_b) = replay_labels(&b, &w.sequence);
        assert!(ok_a && ok_b);
        assert_eq!(&outs_a[..w.diverge_index], &outs_b[..w.diverge_index]);
        assert_eq!(outs_a[w.diverge_index], w.out_a);
        assert_eq!(outs_b[w.diverge_index], w.out_b);
        assert_ne!(w.out_a, w.out_b);

        max_witness_depth = max_witness_depth.max(w.diverge_index);
    }

    assert!(
        max_witness_depth >= 10,
        "expected witness divergence up to depth 10, max seen was {max_witness_depth}"
    );
    println!(
        "[Suite 5] PASSED: {ISO_PAIRS} iso + {DIFF_PAIRS} single-edge diff pairs, max_diverge_index={max_witness_depth}"
    );
}

#[test]
fn suite_6_anomaly_hunter_precision_and_recall() {
    const MASTER_SEED: u64 = 0x5EED_0006_A40A_11E5;
    const PER_FAMILY: usize = 50;

    let mut master_rng = SplitMix64::new(MASTER_SEED);

    // (a) 50 Auth-Bypass instances.
    let priv_labels = [
        "200_admin",
        "secret_dump",
        "priv_console",
        "root_ok",
        "access_granted",
    ];
    for case_idx in 0..PER_FAMILY {
        let case_seed = master_rng.next_u64();
        let mut rng = SplitMix64::new(case_seed);
        let states = 4 + rng.gen_range(9); // 4..=12

        let auth_action = match case_idx % 4 {
            0 => {
                let mut a = ActionSpec::simple("enter_token");
                a.tags.push(ActionTag::Auth);
                a
            }
            1 => ActionSpec::simple("login"),
            2 => ActionSpec::simple("signin"),
            _ => ActionSpec::simple("authenticate"),
        };
        let auth_name = auth_action.name.clone();
        let actions = vec![
            ActionSpec::simple("view"),
            ActionSpec::simple("next_page"),
            ActionSpec::simple("fetch"),
            auth_action,
        ];
        let (clean, _) =
            build_strongly_connected_clean(&mut rng, states, actions, &["200_ok", "401_unauth"]);
        let clean_anoms = hunt_anomalies(&clean, &[], &[]).expect("hunt clean auth");
        assert!(
            clean_anoms
                .iter()
                .all(|a| a.kind != AnomalyKind::AuthBypass),
            "Suite 6a case={case_idx} seed={case_seed:#x}: false positive AuthBypass on clean machine"
        );

        let mut planted = clean;
        let priv_label = priv_labels[rng.gen_range(priv_labels.len())];
        let priv_id = planted.outputs.intern(priv_label).expect("intern priv");
        let target_state = rng.gen_range(states) as u32;
        let bypass_sym = SymbolId(rng.gen_range(3) as u32); // non-auth symbol
        let (orig_next, _) = planted.step(target_state, bypass_sym).expect("step");
        planted
            .set_transition(target_state, bypass_sym, orig_next, priv_id)
            .expect("plant bypass");

        let anoms = hunt_anomalies(&planted, &[], &[]).expect("hunt planted auth");
        let bypass = anoms
            .iter()
            .find(|a| a.kind == AnomalyKind::AuthBypass)
            .unwrap_or_else(|| {
                panic!("Suite 6a case={case_idx} seed={case_seed:#x}: missed AuthBypass")
            });
        assert_eq!(bypass.severity, Severity::Critical);
        assert!(
            !bypass.minimal_repro_sequence.contains(&auth_name),
            "Suite 6a case={case_idx} seed={case_seed:#x}: repro used auth action {:?}",
            bypass.minimal_repro_sequence
        );
        let (outs, _, ok) = replay_labels(&planted, &bypass.minimal_repro_sequence);
        assert!(ok && !outs.is_empty());
        let last = outs.last().expect("last out");
        assert!(is_privileged_label(last));
        assert_eq!(bypass.observed_output.as_deref(), Some(last.as_str()));
    }

    // (b) 50 Trap/Sink State instances.
    for case_idx in 0..PER_FAMILY {
        let case_seed = master_rng.next_u64();
        let mut rng = SplitMix64::new(case_seed);
        let base_states = 4 + rng.gen_range(9); // 4..=12
        let two_state_sink = case_idx % 2 == 1;
        let total_states = base_states + if two_state_sink { 2 } else { 1 };
        let actions = vec![
            ActionSpec::simple("op0"),
            ActionSpec::simple("op1"),
            ActionSpec::simple("op2"),
        ];
        let (clean, _) =
            build_strongly_connected_clean(&mut rng, base_states, actions, &["ok", "busy"]);
        let clean_anoms = hunt_anomalies(&clean, &[], &[]).expect("hunt clean trap");
        assert!(
            clean_anoms.iter().all(|a| a.kind != AnomalyKind::TrapState),
            "Suite 6b case={case_idx} seed={case_seed:#x}: false positive TrapState on clean machine"
        );

        let mut planted = MealyMachine::new(
            clean.alphabet.clone(),
            clean.outputs.clone(),
            total_states,
            0,
        )
        .expect("trap machine");
        for s in 0..base_states as u32 {
            for sym in clean.alphabet.symbol_ids() {
                let (next, out) = clean.step(s, sym).expect("copy edge");
                planted.set_transition(s, sym, next, out).expect("set copy");
            }
        }
        let ok_out = planted.outputs.get_id("ok").expect("ok id");
        let entry_state = rng.gen_range(base_states) as u32;
        let entry_sym = SymbolId((1 + rng.gen_range(2)) as u32); // preserve ring edge on sym 0
        let trap0 = base_states as u32;
        planted
            .set_transition(entry_state, entry_sym, trap0, ok_out)
            .expect("route to trap");
        if two_state_sink {
            let trap1 = trap0 + 1;
            for sym in planted.alphabet.symbol_ids() {
                let dest = if sym.0 % 2 == 0 { trap1 } else { trap0 };
                planted
                    .set_transition(trap0, sym, dest, ok_out)
                    .expect("t0");
                planted
                    .set_transition(trap1, sym, trap0, ok_out)
                    .expect("t1");
            }
        } else {
            for sym in planted.alphabet.symbol_ids() {
                planted
                    .set_transition(trap0, sym, trap0, ok_out)
                    .expect("sink loop");
            }
        }

        let anoms = hunt_anomalies(&planted, &[], &[]).expect("hunt planted trap");
        let traps: Vec<_> = anoms
            .iter()
            .filter(|a| a.kind == AnomalyKind::TrapState)
            .collect();
        assert!(
            !traps.is_empty(),
            "Suite 6b case={case_idx} seed={case_seed:#x}: missed TrapState"
        );
        for trap in traps {
            let (_, final_state, ok) = replay_labels(&planted, &trap.minimal_repro_sequence);
            assert!(ok);
            assert!(
                !can_reach_initial(&planted, final_state),
                "Suite 6b case={case_idx} seed={case_seed:#x}: state {final_state} can still return to initial"
            );
        }
    }

    // (c) 50 Broken Idempotency instances (25 state-change, 25 crash/5xx).
    let crash_labels = [
        "500_internal_error",
        "503_unavailable",
        "panic_double_free",
        "crash_sigsegv",
        "exception_null",
    ];
    for case_idx in 0..PER_FAMILY {
        let case_seed = master_rng.next_u64();
        let mut rng = SplitMix64::new(case_seed);
        let states = 4 + rng.gen_range(7); // 4..=10

        let idem_action = match case_idx % 7 {
            0 => {
                let mut a = ActionSpec::simple("sync_state");
                a.tags.push(ActionTag::Idempotent);
                a
            }
            1 => ActionSpec::simple("logout"),
            2 => ActionSpec::simple("cancel"),
            3 => ActionSpec::simple("reset"),
            4 => ActionSpec::simple("delete"),
            5 => ActionSpec::simple("close"),
            _ => ActionSpec::simple("revoke"),
        };
        let idem_name = idem_action.name.clone();
        let actions = vec![
            ActionSpec::simple("step"),
            ActionSpec::simple("move"),
            idem_action,
        ];
        let idem_sym = SymbolId(2);
        let (mut clean, out_ids) =
            build_strongly_connected_clean(&mut rng, states, actions, &["200_ok"]);
        // Enforce idempotency on clean machine: every `idem_sym` transition lands in a fixed point.
        for s in 0..states as u32 {
            clean
                .set_transition(s, idem_sym, s, out_ids[0])
                .expect("clean idem");
        }
        let clean_anoms = hunt_anomalies(&clean, &[], &[]).expect("hunt clean idem");
        assert!(
            clean_anoms
                .iter()
                .all(|a| a.kind != AnomalyKind::BrokenIdempotency),
            "Suite 6c case={case_idx} seed={case_seed:#x}: false positive BrokenIdempotency"
        );

        let mut planted = clean;
        let s0 = rng.gen_range(states) as u32;
        if case_idx < 25 {
            // State-change violation: s0 -> s1 -> s2 (with s2 != s1).
            let s1 = (s0 + 1) % (states as u32);
            let s2 = (s1 + 1) % (states as u32);
            planted
                .set_transition(s0, idem_sym, s1, out_ids[0])
                .expect("idem step 1");
            planted
                .set_transition(s1, idem_sym, s2, out_ids[0])
                .expect("idem step 2");
        } else {
            // Crash/5xx violation on second invocation.
            let s1 = (s0 + 1) % (states as u32);
            let crash_label = crash_labels[rng.gen_range(crash_labels.len())];
            let crash_out = planted.outputs.intern(crash_label).expect("intern crash");
            planted
                .set_transition(s0, idem_sym, s1, out_ids[0])
                .expect("idem step 1");
            planted
                .set_transition(s1, idem_sym, s1, crash_out)
                .expect("idem crash 2");
        }

        let anoms = hunt_anomalies(&planted, &[], &[]).expect("hunt planted idem");
        let broken = anoms
            .iter()
            .find(|a| a.kind == AnomalyKind::BrokenIdempotency)
            .unwrap_or_else(|| {
                panic!("Suite 6c case={case_idx} seed={case_seed:#x}: missed BrokenIdempotency")
            });
        let repro = &broken.minimal_repro_sequence;
        assert!(repro.len() >= 2);
        assert_eq!(repro[repro.len() - 1], idem_name);
        assert_eq!(repro[repro.len() - 2], idem_name);

        let (_, after_first, ok1) = replay_labels(&planted, &repro[..repro.len() - 1]);
        let (outs2, after_second, ok2) = replay_labels(&planted, repro);
        assert!(ok1 && ok2);
        let last = outs2.last().expect("last idem output");
        assert_eq!(broken.observed_output.as_deref(), Some(last.as_str()));
        assert!(
            after_second != after_first || is_crash_or_5xx(last),
            "Suite 6c case={case_idx} seed={case_seed:#x}: repro did not break idempotency ({after_first} -> {after_second}, out={last})"
        );
    }

    // (d) 50 Partial-Mutation Error instances.
    let err_labels = [
        "400_bad_req",
        "500_err",
        "auth_denied",
        "tx_failed",
        "invalid_state",
        "panic_oom",
        "exception_io",
    ];
    for case_idx in 0..PER_FAMILY {
        let case_seed = master_rng.next_u64();
        let mut rng = SplitMix64::new(case_seed);
        let states = 4 + rng.gen_range(9); // 4..=12
        let actions = vec![
            ActionSpec::simple("op0"),
            ActionSpec::simple("op1"),
            ActionSpec::simple("op2"),
        ];
        let (clean, _) =
            build_strongly_connected_clean(&mut rng, states, actions, &["200_ok", "201_created"]);
        let clean_anoms = hunt_anomalies(&clean, &[], &[]).expect("hunt clean partial");
        assert!(
            clean_anoms
                .iter()
                .all(|a| a.kind != AnomalyKind::PartialMutationError),
            "Suite 6d case={case_idx} seed={case_seed:#x}: false positive PartialMutationError"
        );

        let mut planted = clean;
        let s = rng.gen_range(states) as u32;
        let sym = SymbolId(rng.gen_range(3) as u32);
        let next = (s + 1 + (rng.gen_range(states - 1) as u32)) % (states as u32);
        assert_ne!(next, s);
        let err_label = err_labels[rng.gen_range(err_labels.len())];
        let err_out = planted.outputs.intern(err_label).expect("intern err");
        planted
            .set_transition(s, sym, next, err_out)
            .expect("plant partial mutation");

        let anoms = hunt_anomalies(&planted, &[], &[]).expect("hunt planted partial");
        let partial = anoms
            .iter()
            .find(|a| a.kind == AnomalyKind::PartialMutationError)
            .unwrap_or_else(|| {
                panic!("Suite 6d case={case_idx} seed={case_seed:#x}: missed PartialMutationError")
            });
        let repro = &partial.minimal_repro_sequence;
        assert!(!repro.is_empty());
        let (_, before_state, ok1) = replay_labels(&planted, &repro[..repro.len() - 1]);
        let (outs, after_state, ok2) = replay_labels(&planted, repro);
        assert!(ok1 && ok2);
        assert_ne!(before_state, after_state);
        let last = outs.last().expect("last err out");
        assert!(is_err_label(last));
        assert_eq!(partial.observed_output.as_deref(), Some(last.as_str()));
    }

    // (e) NondeterministicTransition reporting (embedded transition + external event + dedup).
    {
        let alpha = Alphabet::from_names(["step", "commit"]).expect("nondet alpha");
        let mut outputs = OutputTable::new();
        let ok = outputs.intern("200_ok").expect("ok");
        let race = outputs.intern("409_conflict").expect("race");
        let mut m = MealyMachine::new(alpha, outputs, 2, 0).expect("nondet machine");
        m.set_transition(0, SymbolId(0), 1, ok).expect("0->1");
        m.set_transition(0, SymbolId(1), 0, ok).expect("0->0");
        m.set_transition(1, SymbolId(0), 0, ok).expect("1->0");
        m.set_nondeterministic(1, SymbolId(1), vec![ok, race])
            .expect("set nondet");

        let dup_event = NondeterminismContext {
            prefix: vec!["step".to_owned()],
            action: "commit".to_owned(),
            expected_output: "200_ok".to_owned(),
            observed_output: "409_conflict".to_owned(),
        };
        let extra_event = NondeterminismContext {
            prefix: vec!["step".to_owned(), "step".to_owned()],
            action: "commit".to_owned(),
            expected_output: "200_ok".to_owned(),
            observed_output: "500_race".to_owned(),
        };
        let anoms = hunt_anomalies(&m, &[dup_event, extra_event], &[]).expect("hunt nondet");
        let nondets: Vec<_> = anoms
            .iter()
            .filter(|a| a.kind == AnomalyKind::NondeterministicTransition)
            .collect();
        assert_eq!(
            nondets.len(),
            2,
            "expected deduplicated embedded transition + 1 distinct live event, got {nondets:?}"
        );
        assert_eq!(
            nondets[0].minimal_repro_sequence,
            vec!["step".to_owned(), "commit".to_owned()]
        );
        let (_, landed, ok_prefix) = replay_labels(&m, &["step".to_owned()]);
        assert!(ok_prefix);
        assert!(matches!(
            m.transition(landed, SymbolId(1)),
            TransitionEntry::Nondeterministic { .. }
        ));
        assert_eq!(
            nondets[1].minimal_repro_sequence,
            vec!["step".to_owned(), "step".to_owned(), "commit".to_owned()]
        );
        assert!(nondets[1].live_verified);
    }

    // (f) Custom InvariantSpec (violation, compliant control, and invalid invariant errors).
    {
        let alpha =
            Alphabet::from_names(["step", "verify_mfa", "wire_transfer"]).expect("inv alpha");
        let mut outputs = OutputTable::new();
        let ok = outputs.intern("ok").expect("ok");
        let mfa_ok = outputs.intern("mfa_ok").expect("mfa_ok");
        let done = outputs.intern("transfer_done").expect("done");

        let inv = InvariantSpec {
            name: "require_mfa_before_transfer".to_owned(),
            forbidden_output_contains: "transfer_done".to_owned(),
            required_prior_action: "verify_mfa".to_owned(),
            severity: Severity::Critical,
        };

        // Vulnerable machine: step -> wire_transfer yields transfer_done without verify_mfa.
        let mut vuln = MealyMachine::new(alpha.clone(), outputs.clone(), 2, 0).expect("vuln");
        vuln.set_transition(0, SymbolId(0), 1, ok).expect("v00");
        vuln.set_transition(0, SymbolId(1), 1, mfa_ok).expect("v01");
        vuln.set_transition(0, SymbolId(2), 0, ok).expect("v02");
        vuln.set_transition(1, SymbolId(0), 0, ok).expect("v10");
        vuln.set_transition(1, SymbolId(1), 1, mfa_ok).expect("v11");
        vuln.set_transition(1, SymbolId(2), 0, done).expect("v12");

        let vuln_anoms =
            hunt_anomalies(&vuln, &[], std::slice::from_ref(&inv)).expect("hunt inv vuln");
        let finding = vuln_anoms
            .iter()
            .find(|a| a.kind == AnomalyKind::AuthBypass)
            .expect("invariant violation must be detected");
        assert_eq!(finding.severity, Severity::Critical);
        assert!(
            !finding
                .minimal_repro_sequence
                .contains(&"verify_mfa".to_owned())
        );
        let (outs, _, ok_run) = replay_labels(&vuln, &finding.minimal_repro_sequence);
        assert!(ok_run);
        assert_eq!(outs.last().map(String::as_str), Some("transfer_done"));

        // Compliant machine: transfer_done is reachable ONLY after verify_mfa.
        let mut safe = MealyMachine::new(alpha.clone(), outputs, 2, 0).expect("safe");
        safe.set_transition(0, SymbolId(0), 0, ok).expect("s00");
        safe.set_transition(0, SymbolId(1), 1, mfa_ok).expect("s01");
        safe.set_transition(0, SymbolId(2), 0, ok).expect("s02");
        safe.set_transition(1, SymbolId(0), 0, ok).expect("s10");
        safe.set_transition(1, SymbolId(1), 1, mfa_ok).expect("s11");
        safe.set_transition(1, SymbolId(2), 0, done).expect("s12");

        let safe_anoms =
            hunt_anomalies(&safe, &[], std::slice::from_ref(&inv)).expect("hunt inv safe");
        assert!(
            safe_anoms.iter().all(|a| a.kind != AnomalyKind::AuthBypass),
            "false positive on compliant invariant machine: {safe_anoms:?}"
        );

        let empty_inv = InvariantSpec {
            name: "empty".to_owned(),
            forbidden_output_contains: "   ".to_owned(),
            required_prior_action: "verify_mfa".to_owned(),
            severity: Severity::High,
        };
        assert!(matches!(
            hunt_anomalies(&safe, &[], &[empty_inv]),
            Err(AutomataError::InvalidInvariant { .. })
        ));

        let unknown_inv = InvariantSpec {
            name: "unknown_action".to_owned(),
            forbidden_output_contains: "transfer_done".to_owned(),
            required_prior_action: "nonexistent".to_owned(),
            severity: Severity::High,
        };
        assert!(matches!(
            hunt_anomalies(&safe, &[], &[unknown_inv]),
            Err(AutomataError::InvalidInvariant { .. })
        ));
    }

    println!(
        "[Suite 6] PASSED: 200/200 seeded defects detected (0 false negatives, 0 clean false positives) + nondet + custom invariants"
    );
}
