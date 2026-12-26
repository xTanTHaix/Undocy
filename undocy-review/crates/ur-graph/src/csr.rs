//! Contiguous Compressed Sparse Row (CSR) directed graph storage.
//!
//! Nodes and edges are sorted and deduplicated deterministically via `BTreeSet`
//! so every downstream traversal (Tarjan SCC, cut-edge ranking, cycle ordering)
//! produces byte-identical output across platforms and runs.

use std::collections::BTreeSet;

/// Immutable, deterministic directed graph stored in CSR layout.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CsrGraph {
    /// Lexicographically sorted unique node identifiers.
    pub node_names: Vec<String>,
    /// CSR row offsets of length `node_names.len() + 1`.
    pub offsets: Vec<u32>,
    /// Packed outgoing target node indices, sorted ascending per source node.
    pub targets: Vec<u32>,
    /// Deduplicated incoming edge count per node index.
    pub fan_in: Vec<usize>,
    /// Deduplicated outgoing edge count per node index.
    pub fan_out: Vec<usize>,
}

impl CsrGraph {
    /// Builds a deterministic CSR graph from node labels and directed `(from, to)` edges.
    ///
    /// Both `nodes` and any endpoints referenced only in `edges` are included in the
    /// vertex set, then sorted and deduplicated. Duplicate directed edges are collapsed.
    ///
    /// # Panics
    ///
    /// Panics if the deduplicated vertex count or edge count exceeds `u32::MAX`.
    pub fn from_edges(nodes: &[String], edges: &[(String, String)]) -> Self {
        let mut node_set: BTreeSet<&str> = BTreeSet::new();
        for name in nodes {
            node_set.insert(name.as_str());
        }
        for (from, to) in edges {
            node_set.insert(from.as_str());
            node_set.insert(to.as_str());
        }

        assert!(
            node_set.len() <= u32::MAX as usize,
            "CSR graph node count exceeds u32::MAX"
        );

        let node_names: Vec<String> = node_set.into_iter().map(str::to_owned).collect();
        let node_count = node_names.len();

        let mut edge_set: BTreeSet<(u32, u32)> = BTreeSet::new();
        for (from, to) in edges {
            if let (Ok(u), Ok(v)) = (
                node_names.binary_search_by(|n| n.as_str().cmp(from.as_str())),
                node_names.binary_search_by(|n| n.as_str().cmp(to.as_str())),
            ) {
                let u32_u = u32::try_from(u).expect("node index verified <= u32::MAX");
                let u32_v = u32::try_from(v).expect("node index verified <= u32::MAX");
                edge_set.insert((u32_u, u32_v));
            }
        }

        assert!(
            edge_set.len() <= u32::MAX as usize,
            "CSR graph edge count exceeds u32::MAX"
        );

        let mut fan_in = vec![0usize; node_count];
        let mut fan_out = vec![0usize; node_count];
        let mut offsets = Vec::with_capacity(node_count + 1);
        let mut targets = Vec::with_capacity(edge_set.len());

        // BTreeSet yields pairs ordered by (u, v), so we populate CSR rows in one linear pass.
        let mut current_row = 0usize;
        offsets.push(0u32);
        for (u, v) in edge_set {
            let u_idx = u as usize;
            while current_row < u_idx {
                let off = u32::try_from(targets.len()).expect("edge count verified <= u32::MAX");
                offsets.push(off);
                current_row += 1;
            }
            targets.push(v);
            fan_out[u_idx] += 1;
            fan_in[v as usize] += 1;
        }
        while current_row < node_count {
            let off = u32::try_from(targets.len()).expect("edge count verified <= u32::MAX");
            offsets.push(off);
            current_row += 1;
        }

        Self {
            node_names,
            offsets,
            targets,
            fan_in,
            fan_out,
        }
    }

    /// Returns the number of unique nodes in the graph.
    pub fn node_count(&self) -> usize {
        self.node_names.len()
    }

    /// Returns the number of unique directed edges in the graph.
    pub fn edge_count(&self) -> usize {
        self.targets.len()
    }

    /// Returns the sorted slice of outgoing neighbor indices for node `u`.
    ///
    /// Returns an empty slice when `u` is out of bounds.
    pub fn neighbors(&self, u: usize) -> &[u32] {
        if u >= self.node_names.len() {
            return &[];
        }
        let start = self.offsets[u] as usize;
        let end = self.offsets[u + 1] as usize;
        if start <= end && end <= self.targets.len() {
            &self.targets[start..end]
        } else {
            &[]
        }
    }

    /// Looks up a node's dense index via binary search over `node_names`.
    pub fn node_index(&self, name: &str) -> Option<usize> {
        self.node_names
            .binary_search_by(|n| n.as_str().cmp(name))
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_edges_sorts_and_deduplicates_deterministically() {
        let nodes = vec!["c".to_string(), "a".to_string(), "a".to_string()];
        let edges = vec![
            ("c".to_string(), "a".to_string()),
            ("b".to_string(), "a".to_string()),
            ("c".to_string(), "a".to_string()),
            ("a".to_string(), "c".to_string()),
        ];

        let graph = CsrGraph::from_edges(&nodes, &edges);

        assert_eq!(graph.node_names, vec!["a", "b", "c"]);
        assert_eq!(graph.node_count(), 3);
        assert_eq!(graph.edge_count(), 3);
        assert_eq!(graph.node_index("a"), Some(0));
        assert_eq!(graph.node_index("b"), Some(1));
        assert_eq!(graph.node_index("c"), Some(2));
        assert_eq!(graph.node_index("missing"), None);

        assert_eq!(graph.neighbors(0), &[2]);
        assert_eq!(graph.neighbors(1), &[0]);
        assert_eq!(graph.neighbors(2), &[0]);
        assert_eq!(graph.neighbors(99), &[]);

        assert_eq!(graph.fan_out, vec![1, 1, 1]);
        assert_eq!(graph.fan_in, vec![2, 0, 1]);
    }

    #[test]
    fn empty_graph_has_single_zero_offset() {
        let graph = CsrGraph::from_edges(&[], &[]);
        assert_eq!(graph.node_count(), 0);
        assert_eq!(graph.edge_count(), 0);
        assert_eq!(graph.offsets, vec![0]);
        assert_eq!(graph.neighbors(0), &[]);
    }

    #[test]
    fn self_loop_counts_once_for_fan_in_and_fan_out() {
        let edges = vec![
            ("x".to_string(), "x".to_string()),
            ("x".to_string(), "x".to_string()),
        ];
        let graph = CsrGraph::from_edges(&[], &edges);
        assert_eq!(graph.node_count(), 1);
        assert_eq!(graph.edge_count(), 1);
        assert_eq!(graph.neighbors(0), &[0]);
        assert_eq!(graph.fan_in, vec![1]);
        assert_eq!(graph.fan_out, vec![1]);
    }
}
