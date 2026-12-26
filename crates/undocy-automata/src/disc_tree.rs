//! Arena-allocated multi-way TTT Discrimination Tree for Mealy machines.
//!
//! Unlike binary DFA decision trees, Mealy machines emit arbitrary output sequences
//! over distinguishing suffixes (`v ∈ Σ+`), so each internal node branches on the
//! full output vector `Vec<OutputId>`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::alphabet::{INVALID_U32_ID, OutputId, SymbolId};
use crate::error::AutomataError;
use crate::query_cache::{OracleTarget, QueryCache};

/// Arena index referencing a node inside [`DiscriminationTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NodeId(pub u32);

/// Node payload inside the multi-way discrimination tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DtNode {
    /// Internal discriminator node labeled by a non-empty suffix `v ∈ Σ+`.
    Internal {
        /// Parent node index, or `INVALID_U32_ID` for the root.
        parent: u32,
        /// Incoming output-vector label connecting `parent -> self` (empty for root).
        parent_edge: Vec<OutputId>,
        /// Distinguishing suffix queried from any candidate access sequence.
        discriminator: Vec<SymbolId>,
        /// Deterministically ordered outgoing branches keyed by observed output sequence.
        children: BTreeMap<Vec<OutputId>, NodeId>,
    },
    /// Leaf storing a canonical state access sequence `u ∈ Σ*`.
    Leaf {
        /// Parent node index, or `INVALID_U32_ID` when the tree contains only one state.
        parent: u32,
        /// Incoming output-vector label connecting `parent -> self`.
        parent_edge: Vec<OutputId>,
        /// Access sequence reaching this state from the initial state.
        access_seq: Vec<SymbolId>,
        /// Hypothesis state identifier associated with this leaf.
        state_id: u32,
    },
}

/// Multi-way arena discrimination tree supporting `sift`, `split_leaf`, and `lca`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscriminationTree {
    root: NodeId,
    nodes: Vec<DtNode>,
    state_leaves: Vec<NodeId>,
}

impl DiscriminationTree {
    /// Construct a single-leaf tree representing the initial state (empty access sequence `ε`).
    #[must_use]
    pub fn new() -> Self {
        let root_node = DtNode::Leaf {
            parent: INVALID_U32_ID,
            parent_edge: Vec::new(),
            access_seq: Vec::new(),
            state_id: 0,
        };
        Self {
            root: NodeId(0),
            nodes: vec![root_node],
            state_leaves: vec![NodeId(0)],
        }
    }

    /// Return the root node index.
    #[must_use]
    pub fn root(&self) -> NodeId {
        self.root
    }

    /// Total number of hypothesis state leaves currently stored.
    #[must_use]
    pub fn state_count(&self) -> usize {
        self.state_leaves.len()
    }

    /// Total allocated nodes (internal + leaves).
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Return the leaf [`NodeId`] for a hypothesis state index.
    #[must_use]
    pub fn leaf_of_state(&self, state_id: u32) -> Option<NodeId> {
        self.state_leaves.get(state_id as usize).copied()
    }

    /// Borrow a node by ID.
    #[must_use]
    pub fn node(&self, id: NodeId) -> Option<&DtNode> {
        self.nodes.get(id.0 as usize)
    }

    /// Return the canonical access sequence for `state_id`.
    #[must_use]
    pub fn access_seq(&self, state_id: u32) -> Option<&[SymbolId]> {
        let leaf = self.leaf_of_state(state_id)?;
        match self.node(leaf)? {
            DtNode::Leaf { access_seq, .. } => Some(access_seq.as_slice()),
            DtNode::Internal { .. } => None,
        }
    }

    /// Return all state access sequences indexed by `state_id`.
    #[must_use]
    pub fn all_access_seqs(&self) -> Vec<Vec<SymbolId>> {
        self.state_leaves
            .iter()
            .filter_map(|&leaf_id| match self.node(leaf_id) {
                Some(DtNode::Leaf { access_seq, .. }) => Some(access_seq.clone()),
                _ => None,
            })
            .collect()
    }

    /// Sift an access sequence `u` down the discrimination tree using `cache` and `target`.
    ///
    /// If `u` triggers an unseen output branch at an internal node, `Ok(Err((parent_node, edge_outputs)))`
    /// is returned so the TTT learner can immediately register `u` as a brand-new hypothesis state!
    ///
    /// # Errors
    /// Returns [`AutomataError`] on budget exhaustion or target failure.
    pub fn sift(
        &self,
        access_seq: &[SymbolId],
        cache: &mut QueryCache,
        target: &mut dyn OracleTarget,
    ) -> Result<Result<u32, (NodeId, Vec<OutputId>)>, AutomataError> {
        let mut cur = self.root;
        loop {
            match &self.nodes[cur.0 as usize] {
                DtNode::Leaf { state_id, .. } => return Ok(Ok(*state_id)),
                DtNode::Internal {
                    discriminator,
                    children,
                    ..
                } => {
                    let outs = cache.query_suffix(target, access_seq, discriminator)?;
                    match children.get(&outs) {
                        Some(&next_id) => cur = next_id,
                        None => return Ok(Err((cur, outs))),
                    }
                }
            }
        }
    }

    /// Attach a brand-new state leaf to an existing internal node under an unseen output edge.
    ///
    /// # Errors
    /// Returns [`AutomataError`] if `parent_id` is not internal or ID space is exhausted.
    pub fn attach_new_leaf(
        &mut self,
        parent_id: NodeId,
        edge_outputs: Vec<OutputId>,
        access_seq: Vec<SymbolId>,
    ) -> Result<u32, AutomataError> {
        if self.nodes.len() >= (INVALID_U32_ID as usize) {
            return Err(AutomataError::IdOverflow {
                table: "discrimination_tree_nodes",
            });
        }
        let state_id = self.state_leaves.len() as u32;
        let leaf_id = NodeId(self.nodes.len() as u32);
        self.nodes.push(DtNode::Leaf {
            parent: parent_id.0,
            parent_edge: edge_outputs.clone(),
            access_seq,
            state_id,
        });
        match self.nodes.get_mut(parent_id.0 as usize) {
            Some(DtNode::Internal { children, .. }) => {
                children.insert(edge_outputs, leaf_id);
            }
            _ => {
                return Err(AutomataError::LearnerNotConverged {
                    reason: format!("node {} is not an internal discriminator", parent_id.0),
                });
            }
        }
        self.state_leaves.push(leaf_id);
        Ok(state_id)
    }

    /// Split an existing leaf into an internal node labeled by `discriminator`, keeping the
    /// old state leaf under `old_outputs` and creating a new state leaf under `new_outputs`.
    ///
    /// # Errors
    /// Returns [`AutomataError`] if `discriminator` is empty, `old_outputs == new_outputs`,
    /// or `leaf_id` does not refer to a leaf.
    pub fn split_leaf(
        &mut self,
        leaf_id: NodeId,
        discriminator: Vec<SymbolId>,
        old_outputs: Vec<OutputId>,
        new_access_seq: Vec<SymbolId>,
        new_outputs: Vec<OutputId>,
    ) -> Result<u32, AutomataError> {
        if discriminator.is_empty() {
            return Err(AutomataError::EmptySequence {
                context: "discrimination_tree::split_leaf",
            });
        }
        if old_outputs == new_outputs {
            return Err(AutomataError::LearnerNotConverged {
                reason: "split_leaf outputs must differ".to_owned(),
            });
        }
        let (parent, parent_edge, old_access_seq, old_state_id) =
            match self.nodes.get(leaf_id.0 as usize).cloned() {
                Some(DtNode::Leaf {
                    parent,
                    parent_edge,
                    access_seq,
                    state_id,
                }) => (parent, parent_edge, access_seq, state_id),
                _ => {
                    return Err(AutomataError::LearnerNotConverged {
                        reason: format!("node {} is not a leaf", leaf_id.0),
                    });
                }
            };

        if self.nodes.len() + 2 >= (INVALID_U32_ID as usize) {
            return Err(AutomataError::IdOverflow {
                table: "discrimination_tree_nodes",
            });
        }

        let old_child_id = NodeId(self.nodes.len() as u32);
        let new_child_id = NodeId(old_child_id.0 + 1);
        let new_state_id = self.state_leaves.len() as u32;

        self.nodes.push(DtNode::Leaf {
            parent: leaf_id.0,
            parent_edge: old_outputs.clone(),
            access_seq: old_access_seq,
            state_id: old_state_id,
        });
        self.nodes.push(DtNode::Leaf {
            parent: leaf_id.0,
            parent_edge: new_outputs.clone(),
            access_seq: new_access_seq,
            state_id: new_state_id,
        });

        let mut children = BTreeMap::new();
        children.insert(old_outputs, old_child_id);
        children.insert(new_outputs, new_child_id);

        self.nodes[leaf_id.0 as usize] = DtNode::Internal {
            parent,
            parent_edge,
            discriminator,
            children,
        };
        self.state_leaves[old_state_id as usize] = old_child_id;
        self.state_leaves.push(new_child_id);

        Ok(new_state_id)
    }

    /// Compute the Lowest Common Ancestor (LCA) internal node of two state leaves.
    #[must_use]
    pub fn lca(&self, s1: u32, s2: u32) -> Option<NodeId> {
        let mut a = self.leaf_of_state(s1)?;
        let mut b = self.leaf_of_state(s2)?;
        if a == b {
            return None;
        }
        let mut ancestors_a = Vec::new();
        loop {
            ancestors_a.push(a);
            let p = self.parent_of(a)?;
            if p == INVALID_U32_ID {
                break;
            }
            a = NodeId(p);
        }
        loop {
            if ancestors_a.contains(&b) {
                return Some(b);
            }
            let p = self.parent_of(b)?;
            if p == INVALID_U32_ID {
                return None;
            }
            b = NodeId(p);
        }
    }

    /// Return the distinguishing suffix stored at the LCA of two distinct states.
    #[must_use]
    pub fn distinguishing_suffix(&self, s1: u32, s2: u32) -> Option<&[SymbolId]> {
        let ancestor = self.lca(s1, s2)?;
        match self.node(ancestor)? {
            DtNode::Internal { discriminator, .. } => Some(discriminator.as_slice()),
            DtNode::Leaf { .. } => None,
        }
    }

    fn parent_of(&self, id: NodeId) -> Option<u32> {
        match self.node(id)? {
            DtNode::Internal { parent, .. } | DtNode::Leaf { parent, .. } => Some(*parent),
        }
    }
}

impl Default for DiscriminationTree {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiway_split_and_lca_work() {
        let mut dt = DiscriminationTree::new();
        let s1 = dt
            .split_leaf(
                dt.root(),
                vec![SymbolId(0)],
                vec![OutputId(0)],
                vec![SymbolId(1)],
                vec![OutputId(1)],
            )
            .expect("split 1");
        assert_eq!(s1, 1);
        let s2 = dt
            .attach_new_leaf(dt.root(), vec![OutputId(2)], vec![SymbolId(2)])
            .expect("attach 2");
        assert_eq!(s2, 2);
        assert_eq!(dt.state_count(), 3);
        assert_eq!(dt.lca(0, 2), Some(dt.root()));
        assert_eq!(dt.distinguishing_suffix(1, 2), Some(&[SymbolId(0)][..]));
    }
}
