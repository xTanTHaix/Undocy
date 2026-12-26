//! Minimum cut-edge ranking for strongly connected dependency cycles.
//!
//! Computes `cut_impact = shared_cycles / max(1, fan_in(v) + fan_out(u))` for each
//! internal SCC edge `(u, v)` and selects the edge with lowest `cut_impact`
//! (tie-breaking deterministically by `(from, to)`). All traversals are iterative
//! and bounded so large or dense SCCs remain fast and stack-safe.

use std::collections::{BTreeMap, VecDeque};

use ur_core::types::CutEdge;

use crate::csr::CsrGraph;

/// Maximum elementary cycles enumerated per SCC before falling back to BFS witnesses.
const MAX_CYCLES: usize = 64;
/// Maximum DFS transition steps allowed during elementary cycle enumeration.
const MAX_DFS_STEPS: usize = 8_192;
/// Vertex threshold above which elementary cycle enumeration is skipped in favor of fallback.
const MAX_ENUM_VERTICES: usize = 256;
/// Edge threshold above which elementary cycle enumeration is skipped in favor of fallback.
const MAX_ENUM_EDGES: usize = 512;
/// Work budget (`E * (V + E)`) for running exact BFS shortest-return-path counting per edge.
const FALLBACK_WORK_LIMIT: usize = 2_000_000;

/// Explicit frame for iterative elementary-cycle DFS.
#[derive(Copy, Clone, Debug)]
struct CycleFrame {
    node: usize,
    next_idx: usize,
}

/// Selects the lowest-impact internal edge to break a strongly connected component.
///
/// Returns `None` if `scc_nodes` contains no internal directed edges.
pub fn rank_cut_edge(graph: &CsrGraph, scc_nodes: &[u32]) -> Option<CutEdge> {
    if scc_nodes.is_empty() {
        return None;
    }

    let k = scc_nodes.len();
    let mut global_to_local: BTreeMap<u32, usize> = BTreeMap::new();
    for (local, &global) in scc_nodes.iter().enumerate() {
        global_to_local.insert(global, local);
    }

    let mut local_edges: Vec<(usize, usize)> = Vec::new();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); k];
    let mut adj_edge: Vec<Vec<(usize, usize)>> = vec![Vec::new(); k];
    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); k];
    let mut in_deg = vec![0usize; k];
    let mut out_deg = vec![0usize; k];
    let mut has_self_loop = false;

    for (lu, &u) in scc_nodes.iter().enumerate() {
        for &v in graph.neighbors(u as usize) {
            if let Some(&lv) = global_to_local.get(&v) {
                let e_idx = local_edges.len();
                local_edges.push((lu, lv));
                in_deg[lv] += 1;
                out_deg[lu] += 1;
                if lu == lv {
                    has_self_loop = true;
                } else {
                    adj[lu].push(lv);
                    adj_edge[lu].push((lv, e_idx));
                    rev_adj[lv].push(lu);
                }
            }
        }
    }

    if local_edges.is_empty() {
        return None;
    }

    let edge_counts = compute_shared_cycle_counts(
        k,
        &local_edges,
        &adj,
        &adj_edge,
        &rev_adj,
        &in_deg,
        &out_deg,
        has_self_loop,
    );

    let mut best: Option<CutEdge> = None;
    for (e_idx, &(lu, lv)) in local_edges.iter().enumerate() {
        let u = scc_nodes[lu] as usize;
        let v = scc_nodes[lv] as usize;
        let shared_cycles = edge_counts[e_idx].max(1);
        let fan_out_from = graph.fan_out[u];
        let fan_in_to = graph.fan_in[v];
        let denom = fan_in_to.saturating_add(fan_out_from).max(1) as f64;
        let cut_impact = shared_cycles as f64 / denom;

        let candidate = CutEdge {
            from: graph.node_names[u].clone(),
            to: graph.node_names[v].clone(),
            shared_cycles,
            fan_out_from,
            fan_in_to,
            cut_impact,
        };

        let replace = match &best {
            None => true,
            Some(current) => {
                let ord = candidate.cut_impact.total_cmp(&current.cut_impact);
                ord.is_lt()
                    || (ord.is_eq()
                        && (candidate.from.as_str(), candidate.to.as_str())
                            < (current.from.as_str(), current.to.as_str()))
            }
        };
        if replace {
            best = Some(candidate);
        }
    }

    best
}

#[allow(clippy::too_many_arguments)]
fn compute_shared_cycle_counts(
    k: usize,
    local_edges: &[(usize, usize)],
    adj: &[Vec<usize>],
    adj_edge: &[Vec<(usize, usize)>],
    rev_adj: &[Vec<usize>],
    in_deg: &[usize],
    out_deg: &[usize],
    has_self_loop: bool,
) -> Vec<usize> {
    let m = local_edges.len();

    // Fast path: a single self-loop or an SCC with m == k (every vertex has
    // in-degree 1 and out-degree 1) forms exactly one elementary cycle.
    if m == k && (k == 1 || !has_self_loop) {
        return vec![1usize; m];
    }

    if k <= MAX_ENUM_VERTICES && m <= MAX_ENUM_EDGES {
        let mut counts = vec![0usize; m];
        let mut cycles_found = 0usize;
        for (e_idx, &(lu, lv)) in local_edges.iter().enumerate() {
            if lu == lv {
                counts[e_idx] = 1;
                cycles_found += 1;
            }
        }

        let completed =
            enumerate_elementary_cycles(k, adj_edge, rev_adj, &mut counts, &mut cycles_found);
        if completed && counts.iter().all(|&c| c > 0) {
            return counts;
        }
    }

    // Symmetric fallback so hitting the cycle/step cap never biases early edges.
    if m.saturating_mul(k.saturating_add(m)) <= FALLBACK_WORK_LIMIT {
        local_edges
            .iter()
            .map(|&(lu, lv)| {
                if lu == lv {
                    1
                } else {
                    count_shortest_return_paths(adj, lv, lu, MAX_CYCLES)
                }
            })
            .collect()
    } else {
        local_edges
            .iter()
            .map(|&(lu, lv)| {
                if lu == lv {
                    1
                } else {
                    in_deg[lu].min(out_deg[lv]).clamp(1, MAX_CYCLES)
                }
            })
            .collect()
    }
}

/// Counts elementary cycles containing each edge via canonical minimum-vertex DFS.
///
/// Restricting each search starting at `s` to vertices `>= s` guarantees every
/// elementary cycle is discovered exactly once, anchored at its lowest index.
fn enumerate_elementary_cycles(
    k: usize,
    adj_edge: &[Vec<(usize, usize)>],
    rev_adj: &[Vec<usize>],
    edge_counts: &mut [usize],
    cycles_found: &mut usize,
) -> bool {
    let mut can_reach_start = vec![false; k];
    let mut bfs_queue: VecDeque<usize> = VecDeque::new();
    let mut in_path = vec![false; k];
    let mut path_edges: Vec<usize> = Vec::new();
    let mut stack: Vec<CycleFrame> = Vec::new();
    let mut steps = 0usize;

    for s in 0..k {
        if *cycles_found >= MAX_CYCLES || steps >= MAX_DFS_STEPS {
            return false;
        }

        // Reverse BFS prunes vertices in `{v : v > s}` that cannot return to `s`.
        can_reach_start.fill(false);
        bfs_queue.clear();
        can_reach_start[s] = true;
        bfs_queue.push_back(s);
        while let Some(cur) = bfs_queue.pop_front() {
            for &prev in &rev_adj[cur] {
                if prev > s && !can_reach_start[prev] {
                    can_reach_start[prev] = true;
                    bfs_queue.push_back(prev);
                }
            }
        }

        in_path[s] = true;
        path_edges.clear();
        stack.clear();
        stack.push(CycleFrame {
            node: s,
            next_idx: 0,
        });

        let mut truncated = false;
        while let Some(frame) = stack.last_mut() {
            steps += 1;
            if steps >= MAX_DFS_STEPS {
                truncated = true;
                break;
            }

            let u = frame.node;
            if frame.next_idx < adj_edge[u].len() {
                let (v, e_idx) = adj_edge[u][frame.next_idx];
                frame.next_idx += 1;

                if v == s {
                    for &pe in &path_edges {
                        edge_counts[pe] += 1;
                    }
                    edge_counts[e_idx] += 1;
                    *cycles_found += 1;
                    if *cycles_found >= MAX_CYCLES {
                        truncated = true;
                        break;
                    }
                } else if v > s && can_reach_start[v] && !in_path[v] {
                    in_path[v] = true;
                    path_edges.push(e_idx);
                    stack.push(CycleFrame {
                        node: v,
                        next_idx: 0,
                    });
                }
            } else {
                let popped = u;
                stack.pop();
                in_path[popped] = false;
                if popped != s {
                    path_edges.pop();
                }
            }
        }

        for frame in stack.drain(..) {
            in_path[frame.node] = false;
        }
        in_path[s] = false;
        path_edges.clear();

        if truncated {
            return false;
        }
    }

    true
}

/// Counts distinct shortest directed paths from `start` to `target`, capped at `cap`.
fn count_shortest_return_paths(
    adj: &[Vec<usize>],
    start: usize,
    target: usize,
    cap: usize,
) -> usize {
    let k = adj.len();
    let mut dist: Vec<Option<usize>> = vec![None; k];
    let mut ways: Vec<usize> = vec![0; k];
    let mut queue: VecDeque<usize> = VecDeque::new();

    dist[start] = Some(0);
    ways[start] = 1;
    queue.push_back(start);
    let mut target_dist: Option<usize> = None;

    while let Some(u) = queue.pop_front() {
        let Some(d) = dist[u] else {
            continue;
        };
        if target_dist.is_some_and(|td| d >= td) {
            continue;
        }

        for &v in &adj[u] {
            match dist[v] {
                None => {
                    dist[v] = Some(d + 1);
                    ways[v] = ways[u].min(cap);
                    if v == target {
                        target_dist = Some(d + 1);
                    } else {
                        queue.push_back(v);
                    }
                }
                Some(dv) if dv == d + 1 => {
                    ways[v] = ways[v].saturating_add(ways[u]).min(cap);
                }
                _ => {}
            }
        }
    }

    ways[target].max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tarjan::find_cycles;

    #[test]
    fn four_node_cycle_selects_deterministic_cut_edge() {
        let edges = vec![
            ("A".to_string(), "B".to_string()),
            ("B".to_string(), "C".to_string()),
            ("C".to_string(), "D".to_string()),
            ("D".to_string(), "A".to_string()),
        ];
        let graph = CsrGraph::from_edges(&[], &edges);
        let cycles = find_cycles(&graph);
        assert_eq!(cycles.len(), 1);

        let cut = rank_cut_edge(&graph, &cycles[0]).expect("cycle has cut edge");
        assert_eq!(cut.from, "A");
        assert_eq!(cut.to, "B");
        assert_eq!(cut.shared_cycles, 1);
        assert_eq!(cut.fan_out_from, 1);
        assert_eq!(cut.fan_in_to, 1);
        assert!((cut.cut_impact - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn high_fan_in_hub_lowers_cut_impact() {
        let edges = vec![
            ("A".to_string(), "B".to_string()),
            ("B".to_string(), "C".to_string()),
            ("C".to_string(), "D".to_string()),
            ("D".to_string(), "A".to_string()),
            ("X".to_string(), "C".to_string()),
            ("Y".to_string(), "C".to_string()),
        ];
        let graph = CsrGraph::from_edges(&[], &edges);
        let cycles = find_cycles(&graph);
        let cut = rank_cut_edge(&graph, &cycles[0]).expect("cycle has cut edge");
        assert_eq!(cut.from, "B");
        assert_eq!(cut.to, "C");
        assert_eq!(cut.fan_in_to, 3);
        assert_eq!(cut.fan_out_from, 1);
        assert!((cut.cut_impact - 0.25).abs() < f64::EPSILON);
    }

    #[test]
    fn overlapping_cycles_count_exact_elementary_membership() {
        // Cycles: A->B->C->A and A->B->D->C->A.
        // Edges A->B and C->A participate in 2 cycles; B->C, B->D, D->C in 1.
        let edges = vec![
            ("A".to_string(), "B".to_string()),
            ("B".to_string(), "C".to_string()),
            ("C".to_string(), "A".to_string()),
            ("B".to_string(), "D".to_string()),
            ("D".to_string(), "C".to_string()),
        ];
        let graph = CsrGraph::from_edges(&[], &edges);
        let cycles = find_cycles(&graph);
        assert_eq!(cycles.len(), 1);

        let cut = rank_cut_edge(&graph, &cycles[0]).expect("scc has cut edge");
        assert_eq!(cut.from, "B");
        assert_eq!(cut.to, "C");
        assert_eq!(cut.shared_cycles, 1);
        assert_eq!(cut.fan_out_from, 2);
        assert_eq!(cut.fan_in_to, 2);
        assert!((cut.cut_impact - 0.25).abs() < f64::EPSILON);
    }

    #[test]
    fn self_loop_cut_edge_is_itself() {
        let edges = vec![("M".to_string(), "M".to_string())];
        let graph = CsrGraph::from_edges(&[], &edges);
        let cycles = find_cycles(&graph);
        let cut = rank_cut_edge(&graph, &cycles[0]).expect("self-loop has cut edge");
        assert_eq!(cut.from, "M");
        assert_eq!(cut.to, "M");
        assert_eq!(cut.shared_cycles, 1);
        assert!((cut.cut_impact - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn dense_scc_exceeding_cycle_cap_uses_bounded_fallback() {
        // Complete directed graph on 10 nodes has far more than 64 elementary cycles.
        let nodes: Vec<String> = (0..10).map(|i| format!("k{i}")).collect();
        let mut edges = Vec::new();
        for i in 0..10 {
            for j in 0..10 {
                if i != j {
                    edges.push((nodes[i].clone(), nodes[j].clone()));
                }
            }
        }
        let graph = CsrGraph::from_edges(&nodes, &edges);
        let cycles = find_cycles(&graph);
        assert_eq!(cycles.len(), 1);

        let cut = rank_cut_edge(&graph, &cycles[0]).expect("dense SCC has cut edge");
        assert_eq!(cut.from, "k0");
        assert_eq!(cut.to, "k1");
        assert!(cut.shared_cycles >= 1);
        assert!(cut.cut_impact.is_finite() && cut.cut_impact > 0.0);
    }
}
