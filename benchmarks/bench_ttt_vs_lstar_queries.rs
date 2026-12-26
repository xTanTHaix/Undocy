//! Benchmark comparing active TTT learning vs classic Angluin L* observation tables
//! across state counts 50, 100, 200, 500, and 1,000 (`|Σ| = 4`, `|O| = 4`).
//!
//! Uses a shortest-witness `diff_mealy` oracle against minimized ground truth so
//! measurements isolate learner query and structural scaling cleanly.

#![forbid(unsafe_code)]

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use undocy_automata::{
    Alphabet, AutomataError, LStarLearner, LearnConfig, MealyMachine, OracleTarget, OutputTable,
    SplitMix64, SymbolId, TttLearner, diff_mealy,
};

struct GroundTruthTarget {
    machine: MealyMachine,
    state: u32,
}

impl GroundTruthTarget {
    fn new(machine: MealyMachine) -> Self {
        let initial = machine.initial_state;
        Self {
            machine,
            state: initial,
        }
    }
}

impl OracleTarget for GroundTruthTarget {
    fn reset(&mut self) -> Result<(), AutomataError> {
        self.state = self.machine.initial_state;
        Ok(())
    }

    fn step(&mut self, symbol: SymbolId) -> Result<String, AutomataError> {
        let (next, out_id) =
            self.machine
                .step(self.state, symbol)
                .ok_or(AutomataError::InvalidSymbolId {
                    symbol_id: symbol.0,
                    alphabet_size: self.machine.alphabet.len(),
                })?;
        self.state = next;
        Ok(self
            .machine
            .outputs
            .label(out_id)
            .unwrap_or("<missing>")
            .to_owned())
    }
}

fn build_connected_machine(
    rng: &mut SplitMix64,
    num_states: usize,
    alpha_size: usize,
    output_count: usize,
) -> MealyMachine {
    let names: Vec<String> = (0..alpha_size).map(|i| format!("a{i}")).collect();
    let alphabet = Alphabet::from_names(names).expect("valid alphabet");
    let mut outputs = OutputTable::new();
    let out_ids: Vec<_> = (0..output_count)
        .map(|i| outputs.intern(format!("o{i}")).expect("intern output"))
        .collect();

    let mut m = MealyMachine::new(alphabet, outputs, num_states, 0).expect("machine");
    // Guarantee reachability via a backbone ring before randomizing remaining edges.
    for s in 0..num_states {
        let next = ((s + 1) % num_states) as u32;
        let out = out_ids[rng.gen_range(output_count)];
        m.set_transition(s as u32, SymbolId(0), next, out)
            .expect("backbone edge");
        for a in 1..alpha_size {
            let dest = rng.gen_range(num_states) as u32;
            let o = out_ids[rng.gen_range(output_count)];
            m.set_transition(s as u32, SymbolId(a as u32), dest, o)
                .expect("random edge");
        }
    }
    m.minimize().expect("minimize random machine")
}

fn shortest_ce(
    hypothesis: &MealyMachine,
    truth: &MealyMachine,
) -> Result<Option<Vec<SymbolId>>, AutomataError> {
    let diff = diff_mealy(hypothesis, truth, 1)?;
    if diff.equivalent {
        return Ok(None);
    }
    let Some(w) = diff.distinguishing_witnesses.first() else {
        return Ok(None);
    };
    let encoded = hypothesis.alphabet.encode(&w.sequence)?;
    Ok(Some(encoded))
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn main() {
    const ALPHA_SIZE: usize = 4;
    const OUTPUT_COUNT: usize = 4;
    const LSTAR_CELL_CAP: usize = 60_000;
    const TTT_BUDGET: u64 = 100_000_000;
    const LSTAR_BUDGET: u64 = 100_000_000;
    const BASE_SEED: u64 = 0xB34C_1000_5010_0001;
    const STATE_COUNTS: &[usize] = &[50, 100, 200, 500, 1_000];

    println!("=== Undocy Benchmark: TTT vs Angluin L* ===");
    println!(
        "unix_ts={} os={} arch={} alpha={} outputs={} lstar_cell_cap={}",
        unix_secs_now(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        ALPHA_SIZE,
        OUTPUT_COUNT,
        LSTAR_CELL_CAP
    );
    println!(
        "{:>6} | {:>10} {:>10} {:>9} {:>9} | {:>10} {:>10} {:>9} {:>9}",
        "states",
        "ttt_steps",
        "ttt_nodes",
        "ttt_ms",
        "ttt_ok",
        "lst_steps",
        "lst_cells",
        "lst_ms",
        "lst_stat"
    );

    for &target_n in STATE_COUNTS {
        let seed = BASE_SEED ^ (target_n as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut rng = SplitMix64::new(seed);
        let truth = build_connected_machine(&mut rng, target_n, ALPHA_SIZE, OUTPUT_COUNT);
        let actual_n = truth.state_count;

        let ttt_start = Instant::now();
        let mut ttt = TttLearner::new(
            truth.alphabet.clone(),
            LearnConfig {
                query_budget: TTT_BUDGET,
                max_refinements: actual_n.saturating_mul(4).max(128),
                nondet_repeat_checks: 0,
                minimize_discriminators: true,
            },
        );
        let mut ttt_target = GroundTruthTarget::new(truth.clone());
        let ttt_res = ttt
            .learn_with_oracle(&mut ttt_target, |hyp, _cache, _tgt| {
                shortest_ce(hyp, &truth)
            })
            .expect("TTT benchmark run");
        let ttt_ms = ttt_start.elapsed().as_millis();
        let ttt_nodes = ttt.discrimination_tree().node_count();

        let lstar_start = Instant::now();
        let mut lstar = LStarLearner::new(truth.alphabet.clone(), LSTAR_BUDGET, LSTAR_CELL_CAP);
        let mut lstar_target = GroundTruthTarget::new(truth.clone());
        let lstar_res = lstar
            .learn_with_oracle(&mut lstar_target, |hyp, _cache, _tgt| {
                shortest_ce(hyp, &truth)
            })
            .expect("L* benchmark run");
        let lstar_ms = lstar_start.elapsed().as_millis();
        let lstar_status = if lstar_res.converged { "OK" } else { "CAPPED" };

        println!(
            "{:>6} | {:>10} {:>10} {:>9} {:>9} | {:>10} {:>10} {:>9} {:>9}",
            actual_n,
            ttt_res.target_steps,
            ttt_nodes,
            ttt_ms,
            ttt_res.converged,
            lstar_res.target_steps,
            lstar_res.peak_table_cells,
            lstar_ms,
            lstar_status
        );
    }
}
