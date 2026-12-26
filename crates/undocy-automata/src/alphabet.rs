//! Interned input/output alphabets, action metadata, and parameter abstraction types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::AutomataError;

/// Compact interned identifier for an input symbol in an [`Alphabet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SymbolId(pub u32);

/// Compact interned identifier for an abstract output label in an [`OutputTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OutputId(pub u32);

/// Reserved sentinel indicating an uninitialized or absent symbol/output identifier.
pub const INVALID_U32_ID: u32 = u32::MAX;

/// Semantic tags attached to actions to guide anomaly hunting and synthesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionTag {
    /// Action performs authentication or grants authorization credentials.
    Auth,
    /// Action requires elevated privileges or exposes sensitive state.
    Privileged,
    /// Action is expected to be idempotent when invoked twice consecutively.
    Idempotent,
    /// Action mutates internal state or persistent resources.
    Mutating,
    /// Action logs out or drops session privileges.
    RevokeAuth,
    /// Action is expected to behave purely read-only.
    ReadOnly,
}

/// Abstract equivalence class for a single action parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamClass {
    /// Parameter name matching the target handler or signature.
    pub name: String,
    /// Abstract class label (for example `zero`, `positive_small`, `admin_role`).
    pub class_label: String,
    /// Serialized representative value (JSON literal string) sent when probing this class.
    pub sample_value: String,
}

/// Guard predicate specification used during CEGAR parameter abstraction refinement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PredicateSpec {
    /// Target parameter name being partitioned.
    pub param_name: String,
    /// New abstract class label assigned when the predicate matches.
    pub class_label: String,
    /// Predicate expression (for example `> 1000`, `<= 1000`, `== "admin"`, `!= "admin"`).
    pub expression: String,
    /// Representative JSON literal value satisfying this predicate for live probing.
    pub sample_value: String,
}

/// Concrete specification for a single abstract input action in `Σ`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionSpec {
    /// Unique canonical action name within the alphabet.
    pub name: String,
    /// Target function, method, route, or command identifier invoked by a driver.
    pub entrypoint: String,
    /// Parameter equivalence classes bound to this abstract symbol.
    #[serde(default)]
    pub params: Vec<ParamClass>,
    /// Semantic tags used by anomaly detection heuristics.
    #[serde(default)]
    pub tags: Vec<ActionTag>,
    /// Optional parent action name when created via CEGAR refinement splitting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refined_from: Option<String>,
}

impl ActionSpec {
    /// Create a minimal parameterless action spec with identical name and entrypoint.
    #[must_use]
    pub fn simple(name: impl Into<String>) -> Self {
        let s = name.into();
        Self {
            entrypoint: s.clone(),
            name: s,
            params: Vec::new(),
            tags: Vec::new(),
            refined_from: None,
        }
    }

    /// Return whether this action carries the specified semantic tag.
    #[must_use]
    pub fn has_tag(&self, tag: ActionTag) -> bool {
        self.tags.contains(&tag)
    }
}

/// Ordered, deterministically indexed input alphabet `Σ`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alphabet {
    actions: Vec<ActionSpec>,
    #[serde(skip)]
    name_to_id: BTreeMap<String, SymbolId>,
}

impl Alphabet {
    /// Build a validated alphabet preserving caller insertion order.
    ///
    /// # Errors
    /// Returns [`AutomataError::EmptyAlphabet`], [`AutomataError::DuplicateAction`],
    /// or [`AutomataError::IdOverflow`].
    pub fn new(actions: Vec<ActionSpec>) -> Result<Self, AutomataError> {
        if actions.is_empty() {
            return Err(AutomataError::EmptyAlphabet);
        }
        if actions.len() >= (INVALID_U32_ID as usize) {
            return Err(AutomataError::IdOverflow { table: "alphabet" });
        }
        let mut name_to_id = BTreeMap::new();
        for (idx, action) in actions.iter().enumerate() {
            if action.name.trim().is_empty() {
                return Err(AutomataError::InvalidPredicate {
                    reason: "action name cannot be empty".to_owned(),
                });
            }
            let sym = SymbolId(idx as u32);
            if name_to_id.insert(action.name.clone(), sym).is_some() {
                return Err(AutomataError::DuplicateAction {
                    name: action.name.clone(),
                });
            }
        }
        Ok(Self {
            actions,
            name_to_id,
        })
    }

    /// Rebuild lookup index after deserialization from JSON/cache.
    ///
    /// # Errors
    /// Returns [`AutomataError`] if the deserialized action list is invalid.
    pub fn rebuild_index(&mut self) -> Result<(), AutomataError> {
        let rebuilt = Self::new(std::mem::take(&mut self.actions))?;
        *self = rebuilt;
        Ok(())
    }

    /// Convenience builder from string action names.
    ///
    /// # Errors
    /// Returns [`AutomataError`] if names are empty or duplicated.
    pub fn from_names<I, S>(names: I) -> Result<Self, AutomataError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let actions = names.into_iter().map(ActionSpec::simple).collect();
        Self::new(actions)
    }

    /// Number of symbols in `Σ`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.actions.len()
    }

    /// Return true when the alphabet contains no symbols.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// Iterate over all [`SymbolId`] values in canonical order.
    pub fn symbol_ids(&self) -> impl Iterator<Item = SymbolId> + use<> {
        (0..self.actions.len() as u32).map(SymbolId)
    }

    /// Return the slice of all action specs in canonical order.
    #[must_use]
    pub fn actions(&self) -> &[ActionSpec] {
        &self.actions
    }

    /// Look up the [`SymbolId`] for an action name.
    #[must_use]
    pub fn id_of(&self, name: &str) -> Option<SymbolId> {
        if self.name_to_id.is_empty() && !self.actions.is_empty() {
            return self
                .actions
                .iter()
                .position(|a| a.name == name)
                .map(|idx| SymbolId(idx as u32));
        }
        self.name_to_id.get(name).copied()
    }

    /// Return the [`ActionSpec`] for a [`SymbolId`], if valid.
    #[must_use]
    pub fn spec(&self, id: SymbolId) -> Option<&ActionSpec> {
        self.actions.get(id.0 as usize)
    }

    /// Return the canonical name for a [`SymbolId`], if valid.
    #[must_use]
    pub fn name(&self, id: SymbolId) -> Option<&str> {
        self.spec(id).map(|s| s.name.as_str())
    }

    /// Validate that a [`SymbolId`] lies in range.
    ///
    /// # Errors
    /// Returns [`AutomataError::InvalidSymbolId`] if out of bounds.
    pub fn validate_symbol(&self, id: SymbolId) -> Result<(), AutomataError> {
        if (id.0 as usize) >= self.actions.len() {
            return Err(AutomataError::InvalidSymbolId {
                symbol_id: id.0,
                alphabet_size: self.actions.len(),
            });
        }
        Ok(())
    }

    /// Convert action names into interned symbol IDs.
    ///
    /// # Errors
    /// Returns [`AutomataError::UnknownAction`] for the first unrecognized name.
    pub fn encode(&self, names: &[String]) -> Result<Vec<SymbolId>, AutomataError> {
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let id = self
                .id_of(name)
                .ok_or_else(|| AutomataError::UnknownAction { name: name.clone() })?;
            out.push(id);
        }
        Ok(out)
    }

    /// Convert interned symbol IDs into canonical action names.
    ///
    /// # Errors
    /// Returns [`AutomataError::InvalidSymbolId`] if any ID is out of range.
    pub fn decode(&self, ids: &[SymbolId]) -> Result<Vec<String>, AutomataError> {
        let mut out = Vec::with_capacity(ids.len());
        for &id in ids {
            let name = self.name(id).ok_or(AutomataError::InvalidSymbolId {
                symbol_id: id.0,
                alphabet_size: self.actions.len(),
            })?;
            out.push(name.to_owned());
        }
        Ok(out)
    }

    /// Verify that two alphabets contain the exact same action names (order-independent check).
    ///
    /// # Errors
    /// Returns [`AutomataError::IncompatibleAlphabets`] if action sets differ.
    pub fn ensure_compatible_names(&self, other: &Self) -> Result<(), AutomataError> {
        let missing_in_a: Vec<String> = other
            .actions
            .iter()
            .filter(|a| self.id_of(&a.name).is_none())
            .map(|a| a.name.clone())
            .collect();
        let missing_in_b: Vec<String> = self
            .actions
            .iter()
            .filter(|a| other.id_of(&a.name).is_none())
            .map(|a| a.name.clone())
            .collect();
        if missing_in_a.is_empty() && missing_in_b.is_empty() {
            Ok(())
        } else {
            Err(AutomataError::IncompatibleAlphabets {
                missing_in_a,
                missing_in_b,
            })
        }
    }
}

/// Deterministic string-to-[`OutputId`] interning table shared across learner structures.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputTable {
    labels: Vec<String>,
    #[serde(skip)]
    label_to_id: BTreeMap<String, OutputId>,
}

impl OutputTable {
    /// Construct an empty output table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Intern an output label, returning its existing or newly allocated [`OutputId`].
    ///
    /// # Errors
    /// Returns [`AutomataError::IdOverflow`] when table capacity reaches `u32::MAX - 1`.
    pub fn intern(&mut self, label: impl Into<String>) -> Result<OutputId, AutomataError> {
        let s = label.into();
        if self.label_to_id.is_empty() && !self.labels.is_empty() {
            self.rebuild_index();
        }
        if let Some(&id) = self.label_to_id.get(&s) {
            return Ok(id);
        }
        if self.labels.len() >= (INVALID_U32_ID as usize) {
            return Err(AutomataError::IdOverflow {
                table: "output_table",
            });
        }
        let id = OutputId(self.labels.len() as u32);
        self.label_to_id.insert(s.clone(), id);
        self.labels.push(s);
        Ok(id)
    }

    /// Rebuild lookup map after deserialization.
    pub fn rebuild_index(&mut self) {
        self.label_to_id.clear();
        for (idx, label) in self.labels.iter().enumerate() {
            self.label_to_id.insert(label.clone(), OutputId(idx as u32));
        }
    }

    /// Look up an existing output label without allocating.
    #[must_use]
    pub fn get_id(&self, label: &str) -> Option<OutputId> {
        if self.label_to_id.is_empty() && !self.labels.is_empty() {
            return self
                .labels
                .iter()
                .position(|l| l == label)
                .map(|idx| OutputId(idx as u32));
        }
        self.label_to_id.get(label).copied()
    }

    /// Resolve an [`OutputId`] back to its canonical string label.
    #[must_use]
    pub fn label(&self, id: OutputId) -> Option<&str> {
        self.labels.get(id.0 as usize).map(String::as_str)
    }

    /// Total number of distinct interned outputs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.labels.len()
    }

    /// Return true when no outputs have been interned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.labels.is_empty()
    }

    /// Return all interned output labels in allocation order.
    #[must_use]
    pub fn labels(&self) -> &[String] {
        &self.labels
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alphabet_interning_and_validation() {
        let alpha = Alphabet::from_names(["login", "fetch", "logout"]).expect("valid alphabet");
        assert_eq!(alpha.len(), 3);
        assert_eq!(alpha.id_of("fetch"), Some(SymbolId(1)));
        assert_eq!(alpha.name(SymbolId(2)), Some("logout"));
        let enc = alpha
            .encode(&["login".to_owned(), "logout".to_owned()])
            .expect("encode");
        assert_eq!(enc, vec![SymbolId(0), SymbolId(2)]);
        assert_eq!(
            alpha.decode(&enc).expect("decode"),
            vec!["login".to_owned(), "logout".to_owned()]
        );
        assert!(matches!(
            Alphabet::new(vec![]),
            Err(AutomataError::EmptyAlphabet)
        ));
        assert!(matches!(
            Alphabet::from_names(["dup", "dup"]),
            Err(AutomataError::DuplicateAction { .. })
        ));
    }

    #[test]
    fn output_table_deduplicates_deterministically() {
        let mut table = OutputTable::new();
        let a = table.intern("200_OK").expect("intern a");
        let b = table.intern("401_DENY").expect("intern b");
        let a2 = table.intern("200_OK").expect("intern a2");
        assert_eq!(a, a2);
        assert_ne!(a, b);
        assert_eq!(table.label(b), Some("401_DENY"));
        assert_eq!(table.len(), 2);
    }
}
