//! Strictly iterative Tarjan Strongly Connected Components (SCC) algorithm.
//!
//! Uses an explicit heap-allocated frame stack (`Vec<TarjanFrame>`) so chains
//! and cycles of 10,000+ nodes execute in O(V + E) time and O(V) heap space
//! with constant call-stack depth (zero recursion).

use crate::csr::CsrGraph;

/// Explicit call frame mirroring one activation of recursive Tarjan SCC.
#[derive(Copy, Clone, Debug)]
struct TarjanFrame {
    node: u32,
    next_edge: usize,
}

/// Computes all strongly connected components of `graph` iteratively in O(V + E) time.
///
/// Each SCC's node indices are sorted ascending, and the outer list is sorted
/// lexicographically by its node indices (matching sorted `graph.node_names`).
pub fn tarjan_scc(graph: &CsrGraph) -> Vec<Vec<u32>> {
    let n = graph.node_count();
    if n == 0 {
        return Vec::new();
    }

    let mut index_counter: u32 = 0;
    let mut indices: Vec<Option<u32>> = vec![None; n];
    let mut lowlink: Vec<u32> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<u32> = Vec::with_capacity(n);
    let mut call_stack: Vec<TarjanFrame> = Vec::new();
    let mut sccs: Vec<Vec<u32>> = Vec::new();

    for start in 0..n {
        if indices[start].is_some() {
            continue;
        }

        let start_u32 = u32::try_from(start).expect("CSR node count fits in u32");
        indices[start] = Some(index_counter);
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start_u32);
        on_stack[start] = true;
        call_stack.push(TarjanFrame {
            node: start_u32,
            next_edge: 0,
        });

        while let Some(frame) = call_stack.last_mut() {
            let u = frame.node as usize;
            let nbrs = graph.neighbors(u);

            if frame.next_edge < nbrs.len() {
                let v_u32 = nbrs[frame.next_edge];
                let v = v_u32 as usize;
                frame.next_edge += 1;

                match indices[v] {
                    None => {
                        indices[v] = Some(index_counter);
                        lowlink[v] = index_counter;
                        index_counter += 1;
                        tarjan_stack.push(v_u32);
                        on_stack[v] = true;
                        call_stack.push(TarjanFrame {
                            node: v_u32,
                            next_edge: 0,
                        });
                    }
                    Some(v_idx) => {
                        if on_stack[v] && v_idx < lowlink[u] {
                            lowlink[u] = v_idx;
                        }
                    }
                }
            } else {
                let done_u = u;
                call_stack.pop();

                if Some(lowlink[done_u]) == indices[done_u] {
                    let mut scc = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w as usize] = false;
                        scc.push(w);
                        if w as usize == done_u {
                            break;
                        }
                    }
                    scc.sort_unstable();
                    sccs.push(scc);
                }

                // Propagate the completed child's lowlink value back to its tree parent.
                if let Some(parent) = call_stack.last() {
                    let p = parent.node as usize;
                    if lowlink[done_u] < lowlink[p] {
                        lowlink[p] = lowlink[done_u];
                    }
                }
            }
        }
    }

    sccs.sort();
    sccs
}

/// Returns all cyclic SCCs in deterministic sorted order.
///
/// Trivial single-node SCCs are skipped unless the node has a self-loop edge `(u, u)`.
pub fn find_cycles(graph: &CsrGraph) -> Vec<Vec<u32>> {
    tarjan_scc(graph)
        .into_iter()
        .filter(|scc| {
            if scc.len() > 1 {
                return true;
            }
            if let Some(&u) = scc.first() {
                graph.neighbors(u as usize).binary_search(&u).is_ok()
            } else {
                false
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dag_has_zero_cycles() {
        let edges = vec![
            ("a".to_string(), "b".to_string()),
            ("a".to_string(), "c".to_string()),
            ("b".to_string(), "d".to_string()),
            ("c".to_string(), "d".to_string()),
        ];
        let graph = CsrGraph::from_edges(&[], &edges);
        assert_eq!(tarjan_scc(&graph).len(), 4);
        assert!(find_cycles(&graph).is_empty());
    }

    #[test]
    fn self_loop_is_detected_as_cycle() {
        let edges = vec![
            ("solo".to_string(), "solo".to_string()),
            ("solo".to_string(), "leaf".to_string()),
        ];
        let graph = CsrGraph::from_edges(&[], &edges);
        let cycles = find_cycles(&graph);
        assert_eq!(cycles.len(), 1);
        let solo_idx = graph.node_index("solo").expect("solo node exists") as u32;
        assert_eq!(cycles[0], vec![solo_idx]);
    }

    #[test]
    fn disjoint_cycles_are_sorted_by_first_node() {
        let edges = vec![
            ("z1".to_string(), "z2".to_string()),
            ("z2".to_string(), "z1".to_string()),
            ("a1".to_string(), "a2".to_string()),
            ("a2".to_string(), "a1".to_string()),
            ("a2".to_string(), "z1".to_string()),
        ];
        let graph = CsrGraph::from_edges(&[], &edges);
        let cycles = find_cycles(&graph);
        assert_eq!(cycles.len(), 2);
        let names: Vec<Vec<&str>> = cycles
            .iter()
            .map(|c| {
                c.iter()
                    .map(|&i| graph.node_names[i as usize].as_str())
                    .collect()
            })
            .collect();
        assert_eq!(names, vec![vec!["a1", "a2"], vec!["z1", "z2"]]);
    }

    #[test]
    fn ten_thousand_node_chain_does_not_overflow_stack() {
        let count = 10_000usize;
        let nodes: Vec<String> = (0..count).map(|i| format!("n{i:05}")).collect();
        let edges: Vec<(String, String)> = (0..count - 1)
            .map(|i| (nodes[i].clone(), nodes[i + 1].clone()))
            .collect();
        let graph = CsrGraph::from_edges(&nodes, &edges);

        let sccs = tarjan_scc(&graph);
        assert_eq!(sccs.len(), count);
        assert!(find_cycles(&graph).is_empty());
    }

    #[test]
    fn five_thousand_node_cycle_does_not_overflow_stack() {
        let count = 5_000usize;
        let nodes: Vec<String> = (0..count).map(|i| format!("c{i:05}")).collect();
        let edges: Vec<(String, String)> = (0..count)
            .map(|i| (nodes[i].clone(), nodes[(i + 1) % count].clone()))
            .collect();
        let graph = CsrGraph::from_edges(&nodes, &edges);

        let cycles = find_cycles(&graph);
        assert_eq!(cycles.len(), 1);
        assert_eq!(cycles[0].len(), count);
        let cut = crate::cut::rank_cut_edge(&graph, &cycles[0])
            .expect("giant cycle yields a cut edge without overflow");
        assert_eq!(cut.shared_cycles, 1);
    }
}
