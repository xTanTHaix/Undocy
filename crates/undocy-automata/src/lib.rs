//! Pure mathematical active automata learning engine for Undocy.
//!
//! Contains zero filesystem, network, subprocess, or MCP dependencies.

#![forbid(unsafe_code)]

pub mod alphabet;
pub mod anomaly_hunter;
pub mod conformance;
pub mod counterexample;
pub mod disc_tree;
pub mod efsm;
pub mod error;
pub mod lstar_oracle;
pub mod mealy;
pub mod product_diff;
pub mod query_cache;
pub mod synthesizer;
pub mod ttt_learner;

pub use alphabet::{
    ActionSpec, ActionTag, Alphabet, OutputId, OutputTable, ParamClass, PredicateSpec, SymbolId,
};
pub use anomaly_hunter::{Anomaly, AnomalyKind, InvariantSpec, Severity, hunt_anomalies};
pub use conformance::{
    EdgeBitmapView, NoopCoverage, SplitMix64, characterization_set, find_ce_coverage_wp,
    find_ce_random_walk, find_ce_w_method, find_ce_wp_method, state_identification_sets,
};
pub use counterexample::{DecomposedCounterexample, decompose_rivest_schapire, minimize_suffix};
pub use disc_tree::{DiscriminationTree, DtNode, NodeId};
pub use efsm::{Efsm, GuardPredicate, RefinementPlan};
pub use error::{AutomataError, NondeterminismContext};
pub use lstar_oracle::{LStarLearner, LStarResult};
pub use mealy::{MealyMachine, TransitionEntry};
pub use product_diff::{DistinguishingWitness, ProductDiffResult, diff_mealy};
pub use query_cache::{ConflictRecord, OracleTarget, QueryCache};
pub use synthesizer::{
    ArtifactFormat, SynthesisContext, SynthesizedArtifact, render_mermaid, synthesize_artifacts,
};
pub use ttt_learner::{LearnConfig, TttLearnResult, TttLearner};
