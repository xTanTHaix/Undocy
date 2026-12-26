//! Extended Finite State Machine (EFSM) abstraction and CEGAR parameter refinement.

use serde::{Deserialize, Serialize};

use crate::alphabet::{ActionSpec, Alphabet, ParamClass, PredicateSpec, SymbolId};
use crate::error::AutomataError;
use crate::mealy::MealyMachine;

/// Guard predicate bound to a refined EFSM transition symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardPredicate {
    /// Parameter name constrained by the guard.
    pub param_name: String,
    /// Human-readable predicate expression (for example `> 1000`).
    pub expression: String,
    /// Assigned abstract class label.
    pub class_label: String,
}

/// Extended FSM pairing a learned [`MealyMachine`] with parameter guard partitions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Efsm {
    /// Underlying minimal Mealy machine over abstract symbols.
    pub machine: MealyMachine,
    /// Inferred or user-supplied parameter guards keyed by action name.
    pub guards: Vec<(String, Vec<GuardPredicate>)>,
}

/// Result of a CEGAR refinement split on a single action symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefinementPlan {
    /// Updated alphabet replacing the split action with predicate-specialized actions.
    pub refined_alphabet: Alphabet,
    /// Symbol IDs from the previous alphabet that must be invalidated in `QueryCache`.
    pub invalidated_symbols: Vec<SymbolId>,
    /// Newly created action names derived from the split predicates.
    pub created_actions: Vec<String>,
}

impl Efsm {
    /// Wrap a learned [`MealyMachine`] and extract initial guards from its alphabet params.
    #[must_use]
    pub fn from_mealy(machine: MealyMachine) -> Self {
        let guards = machine
            .alphabet
            .actions()
            .iter()
            .filter(|a| !a.params.is_empty())
            .map(|a| {
                let gs = a
                    .params
                    .iter()
                    .map(|p| GuardPredicate {
                        param_name: p.name.clone(),
                        expression: format!("in_class({})", p.class_label),
                        class_label: p.class_label.clone(),
                    })
                    .collect();
                (a.name.clone(), gs)
            })
            .collect();
        Self { machine, guards }
    }

    /// Infer refined action specs by splitting `action_name` according to `predicates`
    /// (Counterexample-Guided Abstraction Refinement).
    ///
    /// # Errors
    /// Returns [`AutomataError::UnknownAction`] or [`AutomataError::InvalidPredicate`]
    /// if `predicates` is empty, contains duplicate labels, or references an unknown action.
    pub fn plan_refinement(
        alphabet: &Alphabet,
        action_name: &str,
        predicates: &[PredicateSpec],
    ) -> Result<RefinementPlan, AutomataError> {
        if predicates.is_empty() {
            return Err(AutomataError::InvalidPredicate {
                reason: "split_predicates must contain at least one predicate".to_owned(),
            });
        }
        let target_sym =
            alphabet
                .id_of(action_name)
                .ok_or_else(|| AutomataError::UnknownAction {
                    name: action_name.to_owned(),
                })?;
        let base_action =
            alphabet
                .spec(target_sym)
                .ok_or_else(|| AutomataError::UnknownAction {
                    name: action_name.to_owned(),
                })?;

        let mut seen_labels = Vec::with_capacity(predicates.len());
        let mut seen_exprs = Vec::with_capacity(predicates.len());
        for pred in predicates {
            if pred.param_name.trim().is_empty() || pred.class_label.trim().is_empty() {
                return Err(AutomataError::InvalidPredicate {
                    reason: "param_name and class_label cannot be empty".to_owned(),
                });
            }
            if seen_labels.contains(&pred.class_label) {
                return Err(AutomataError::InvalidPredicate {
                    reason: format!(
                        "duplicate class_label '{}' in split_predicates",
                        pred.class_label
                    ),
                });
            }
            if seen_exprs.contains(&(pred.param_name.as_str(), pred.expression.as_str())) {
                return Err(AutomataError::InvalidPredicate {
                    reason: format!(
                        "overlapping duplicate predicate '{} {}'",
                        pred.param_name, pred.expression
                    ),
                });
            }
            seen_labels.push(pred.class_label.clone());
            seen_exprs.push((pred.param_name.as_str(), pred.expression.as_str()));
        }

        let mut new_actions = Vec::with_capacity(alphabet.len() + predicates.len());
        let mut created_actions = Vec::with_capacity(predicates.len());

        for existing in alphabet.actions() {
            if existing.name != action_name {
                new_actions.push(existing.clone());
                continue;
            }
            for pred in predicates {
                let mut params = existing.params.clone();
                if let Some(slot) = params.iter_mut().find(|p| p.name == pred.param_name) {
                    slot.class_label = pred.class_label.clone();
                    slot.sample_value = pred.sample_value.clone();
                } else {
                    params.push(ParamClass {
                        name: pred.param_name.clone(),
                        class_label: pred.class_label.clone(),
                        sample_value: pred.sample_value.clone(),
                    });
                }
                let derived_name = format!("{}__{}", base_action.name, pred.class_label);
                created_actions.push(derived_name.clone());
                new_actions.push(ActionSpec {
                    name: derived_name,
                    entrypoint: base_action.entrypoint.clone(),
                    params,
                    tags: base_action.tags.clone(),
                    refined_from: Some(base_action.name.clone()),
                });
            }
        }

        let refined_alphabet = Alphabet::new(new_actions)?;
        Ok(RefinementPlan {
            refined_alphabet,
            invalidated_symbols: vec![target_sym],
            created_actions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cegar_splits_threshold_action_and_invalidates_only_target_symbol() {
        let alpha = Alphabet::from_names(["login", "withdraw", "logout"]).expect("alpha");
        let preds = vec![
            PredicateSpec {
                param_name: "amount".to_owned(),
                class_label: "small".to_owned(),
                expression: "<= 1000".to_owned(),
                sample_value: "100".to_owned(),
            },
            PredicateSpec {
                param_name: "amount".to_owned(),
                class_label: "large".to_owned(),
                expression: "> 1000".to_owned(),
                sample_value: "2500".to_owned(),
            },
        ];
        let plan = Efsm::plan_refinement(&alpha, "withdraw", &preds).expect("plan");
        assert_eq!(plan.invalidated_symbols, vec![SymbolId(1)]);
        assert_eq!(
            plan.created_actions,
            vec!["withdraw__small", "withdraw__large"]
        );
        assert_eq!(plan.refined_alphabet.len(), 4);
    }
}
