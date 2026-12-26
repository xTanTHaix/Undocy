//! Typed error definitions for the pure mathematical automata engine.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identifies a concrete nondeterminism observation recorded during probing or learning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NondeterminismContext {
    /// Input symbol sequence leading to the diverging transition.
    pub prefix: Vec<String>,
    /// Action symbol that produced conflicting outputs.
    pub action: String,
    /// Previously cached output label.
    pub expected_output: String,
    /// Conflicting output label observed on repeat execution.
    pub observed_output: String,
}

impl fmt::Display for NondeterminismContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "action '{}' after {:?}: expected '{}' but observed '{}'",
            self.action, self.prefix, self.expected_output, self.observed_output
        )
    }
}

/// Errors produced by alphabet construction, automata operations, learners, and oracles.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AutomataError {
    /// Attempted to construct an alphabet or run learning with zero actions.
    #[error("alphabet must contain at least one action")]
    EmptyAlphabet,

    /// Attempted to register the same action name more than once in an alphabet.
    #[error("duplicate action name in alphabet: '{name}'")]
    DuplicateAction {
        /// Conflicting action identifier.
        name: String,
    },

    /// Symbol or output table exceeded `u32::MAX - 2` usable interned identifiers.
    #[error("interned table capacity exhausted for {table}")]
    IdOverflow {
        /// Name of the exhausted interned table.
        table: &'static str,
    },

    /// Referenced an action name that does not exist in the alphabet.
    #[error("unknown action name: '{name}'")]
    UnknownAction {
        /// Missing action identifier.
        name: String,
    },

    /// Referenced a state identifier outside `0..state_count`.
    #[error("invalid state id {state_id} (state count is {state_count})")]
    InvalidStateId {
        /// Supplied state index.
        state_id: u32,
        /// Total valid states.
        state_count: usize,
    },

    /// Referenced a symbol identifier outside `0..alphabet.len()`.
    #[error("invalid symbol id {symbol_id} (alphabet size is {alphabet_size})")]
    InvalidSymbolId {
        /// Supplied symbol index.
        symbol_id: u32,
        /// Total valid symbols.
        alphabet_size: usize,
    },

    /// Referenced an output identifier outside the output table.
    #[error("invalid output id {output_id} (output count is {output_count})")]
    InvalidOutputId {
        /// Supplied output index.
        output_id: u32,
        /// Total valid outputs.
        output_count: usize,
    },

    /// Encountered an empty sequence where at least one symbol was required.
    #[error("{context} requires a non-empty symbol sequence")]
    EmptySequence {
        /// Operation requiring a non-empty sequence.
        context: &'static str,
    },

    /// Two automata cannot be diffed because their action alphabets do not match.
    #[error("incompatible alphabets: missing in A={missing_in_a:?}, missing in B={missing_in_b:?}")]
    IncompatibleAlphabets {
        /// Actions present in B but missing from A.
        missing_in_a: Vec<String>,
        /// Actions present in A but missing from B.
        missing_in_b: Vec<String>,
    },

    /// A target transition returned conflicting outputs for the same prefix and symbol.
    #[error("nondeterminism detected: {context}")]
    NondeterminismDetected {
        /// Details about the diverging transition.
        context: Box<NondeterminismContext>,
    },

    /// A hard execution step budget was reached before the operation could complete.
    #[error("query budget exhausted ({used}/{limit} steps used)")]
    BudgetExhausted {
        /// Steps already consumed.
        used: u64,
        /// Hard configured cap.
        limit: u64,
    },

    /// Supplied counterexample does not separate the hypothesis from the target.
    #[error("invalid counterexample: hypothesis and target agree on sequence of length {length}")]
    InvalidCounterexample {
        /// Length of the non-distinguishing sequence.
        length: usize,
    },

    /// An internal learner invariant or refinement cap prevented convergence.
    #[error("learner failed to converge: {reason}")]
    LearnerNotConverged {
        /// Concrete diagnostic explaining why learning stopped.
        reason: String,
    },

    /// A parameter guard or predicate definition is invalid or overlapping.
    #[error("invalid predicate specification: {reason}")]
    InvalidPredicate {
        /// Validation failure description.
        reason: String,
    },

    /// A user-supplied anomaly invariant referenced an invalid constraint or symbol.
    #[error("invalid invariant specification: {reason}")]
    InvalidInvariant {
        /// Validation failure description.
        reason: String,
    },

    /// A target driver returned an error during probing.
    #[error("target execution error: {reason}")]
    TargetError {
        /// Failure detail forwarded from the driver implementation.
        reason: String,
    },
}
