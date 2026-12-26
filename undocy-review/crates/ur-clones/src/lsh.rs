//! Deterministic MinHash-LSH banding and iterative Disjoint-Set Union clustering.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use ur_core::{CloneConfig, Xoshiro256PlusPlus};

use crate::FunctionCloneCandidate;
use crate::winnow::jaccard_similarity_sorted;

/// Mersenne prime `M = 2^61 - 1` used as the universal hash modulus.
const MERSENNE_61: u64 = (1u64 << 61) - 1;

/// Fixed seed (`"UNDOCYCL"`) guaranteeing reproducible MinHash permutations.
const MINHASH_SEED: u64 = 0x554E_444F_4359_434C;

/// Minimum bucket size before checking whether an entire band run collided earlier.
const FULL_BUCKET_PRECHECK_THRESHOLD: usize = 16;

/// Affine permutation `(a * x + b) mod (2^61 - 1)` for MinHash signature computation.
#[derive(Copy, Clone, Debug)]
struct AffinePerm {
    a: u64,
    b: u64,
}

impl AffinePerm {
    #[inline]
    fn apply_reduced(self, x: u64) -> u64 {
        let mixed = u128::from(self.a) * u128::from(x) + u128::from(self.b);
        mod_m61(mixed)
    }
}

/// Fast exact reduction modulo `2^61 - 1`.
///
/// Valid for all `v < 2^122`; `(M - 1) * (M - 1) + (M - 1) < 2^122` holds strictly.
#[inline]
fn mod_m61(v: u128) -> u64 {
    let mask = u128::from(MERSENNE_61);
    let mut r = (v & mask) + (v >> 61);
    r = (r & mask) + (r >> 61);
    let r64 = r as u64;
    if r64 >= MERSENNE_61 {
        r64 - MERSENNE_61
    } else {
        r64
    }
}

/// Iterative Disjoint-Set Union with union-by-size and smallest-index root tracking.
struct UnionFind {
    parent: Vec<usize>,
    size: Vec<usize>,
    min_root: Vec<usize>,
}

impl UnionFind {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
            size: vec![1; len],
            min_root: (0..len).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        let mut root = x;
        while self.parent[root] != root {
            root = self.parent[root];
        }
        // Two-pass iterative path compression avoids recursion depth risks.
        while self.parent[x] != root {
            let next = self.parent[x];
            self.parent[x] = root;
            x = next;
        }
        root
    }

    fn union(&mut self, a: usize, b: usize) {
        let mut ra = self.find(a);
        let mut rb = self.find(b);
        if ra == rb {
            return;
        }
        if self.size[ra] < self.size[rb] {
            std::mem::swap(&mut ra, &mut rb);
        }
        self.parent[rb] = ra;
        self.size[ra] = self.size[ra].saturating_add(self.size[rb]);
        self.min_root[ra] = self.min_root[ra].min(self.min_root[rb]);
    }

    fn canonical_root(&mut self, x: usize) -> usize {
        let root = self.find(x);
        self.min_root[root]
    }
}

/// Grouped clone cluster returned by [`cluster_shingles`].
#[derive(Clone, Debug)]
pub(crate) struct RawCluster {
    pub members: Vec<usize>,
    pub similarity: f64,
}

/// Equivalence class of functions sharing identical winnowed shingle slices.
struct ExactGroup {
    rep: usize,
    count: u64,
}

/// Verified clone edge between canonical representatives `(a, b)` with `a <= b`.
#[derive(Copy, Clone, Debug)]
struct WeightedEdge {
    a: usize,
    b: usize,
    sim: f64,
    weight: u64,
}

/// Generates `count` deterministic affine hash permutations.
fn build_permutations(count: usize) -> Vec<AffinePerm> {
    let mut rng = Xoshiro256PlusPlus::new(MINHASH_SEED);
    let mut perms = Vec::with_capacity(count);
    for _ in 0..count {
        // Choose `a` in `[1, M - 1]` so every permutation is bijective mod M.
        let a = rng.gen_range(MERSENNE_61 - 1) + 1;
        let b = rng.gen_range(MERSENNE_61);
        perms.push(AffinePerm { a, b });
    }
    perms
}

/// Computes the MinHash signature for a non-empty shingle slice into `sig`.
fn compute_signature_into(shingles: &[u64], perms: &[AffinePerm], sig: &mut [u64]) {
    for &shingle in shingles {
        // Reduce `shingle` modulo M once instead of repeating per permutation.
        let x = mod_m61(u128::from(shingle));
        for (slot, perm) in sig.iter_mut().zip(perms.iter()) {
            let candidate = perm.apply_reduced(x);
            if candidate < *slot {
                *slot = candidate;
            }
        }
    }
}

/// Collapses functions with strictly identical sorted shingle slices before LSH banding.
///
/// Keying directly by `&[u64]` avoids SHA-256 digests and per-bucket `Vec` allocations
/// while guaranteeing exact equality and deterministic smallest-index representatives.
fn group_exact_shingles(
    candidates: &[FunctionCloneCandidate],
    dsu: &mut UnionFind,
    min_similarity: f64,
    weighted_edges: &mut Vec<WeightedEdge>,
) -> Vec<ExactGroup> {
    let mut by_shingles: BTreeMap<&[u64], (usize, u64)> = BTreeMap::new();
    for (idx, cand) in candidates.iter().enumerate() {
        if cand.shingles.is_empty() {
            continue;
        }
        match by_shingles.entry(cand.shingles.as_slice()) {
            Entry::Vacant(slot) => {
                slot.insert((idx, 1));
            }
            Entry::Occupied(mut slot) => {
                let (rep, count) = slot.get_mut();
                *count = count.saturating_add(1);
                if 1.0 >= min_similarity {
                    dsu.union(*rep, idx);
                }
            }
        }
    }

    let mut groups = Vec::with_capacity(by_shingles.len());
    for (rep, count) in by_shingles.into_values() {
        if count >= 2 && 1.0 >= min_similarity {
            let internal_pairs = count.saturating_mul(count.saturating_sub(1)) / 2;
            weighted_edges.push(WeightedEdge {
                a: rep,
                b: rep,
                sim: 1.0,
                weight: internal_pairs,
            });
        }
        groups.push(ExactGroup { rep, count });
    }

    groups.sort_unstable_by_key(|g| g.rep);
    groups
}

/// Exact monotone IEEE-754 upper bound pruning for Jaccard similarity.
#[inline]
fn could_meet_min_similarity(len_a: usize, len_b: usize, min_similarity: f64) -> bool {
    let (min_len, max_len) = if len_a <= len_b {
        (len_a, len_b)
    } else {
        (len_b, len_a)
    };
    if max_len == 0 {
        return false;
    }
    ((min_len as f64) / (max_len as f64)) >= min_similarity
}

/// Returns `true` when `ga` and `gb` already collided in any band `< band`.
///
/// Checking earlier bands in place eliminates the global `BTreeSet<(usize, usize)>`
/// candidate-pair table and ensures every unordered pair is verified exactly once.
#[inline]
fn collided_in_earlier_band(sig_a: &[u64], sig_b: &[u64], band: usize, rows: usize) -> bool {
    for prev in 0..band {
        let start = prev.saturating_mul(rows);
        let end = start.saturating_add(rows);
        if sig_a[start..end] == sig_b[start..end] {
            return true;
        }
    }
    false
}

/// Returns `true` when every group in `run` shares an identical slice in some band `< band`.
fn whole_run_collided_earlier(
    run: &[usize],
    signatures: &[u64],
    usable_hashes: usize,
    band: usize,
    rows: usize,
) -> bool {
    let Some(&first) = run.first() else {
        return true;
    };
    let first_base = first.saturating_mul(usable_hashes);
    for prev in 0..band {
        let start = prev.saturating_mul(rows);
        let end = start.saturating_add(rows);
        let target = &signatures[(first_base + start)..(first_base + end)];
        if run[1..].iter().all(|&g| {
            let base = g.saturating_mul(usable_hashes);
            &signatures[(base + start)..(base + end)] == target
        }) {
            return true;
        }
    }
    false
}

/// Clusters functions whose exact Jaccard similarity on winnowed shingles meets `min_similarity`.
///
/// Exact duplicate shingle sets are grouped once, distinct representatives are
/// indexed via flat MinHash-LSH band sorting (zero per-band hash maps or SHA-256
/// digests), candidate pairs are deduplicated without a global pair set, verified
/// using exact sorted-slice Jaccard similarity, and merged with an iterative
/// Disjoint-Set Union whose canonical root is the smallest member index.
///
/// Each emitted cluster's `similarity` is the exact mean Jaccard similarity across
/// all verified matching pairs (`>= min_similarity`) inside that cluster, summed
/// in deterministic sorted `(rep_a, rep_b)` index order.
pub(crate) fn cluster_shingles(
    candidates: &[FunctionCloneCandidate],
    cfg: &CloneConfig,
) -> Vec<RawCluster> {
    let n = candidates.len();
    if n < 2 || cfg.num_hashes == 0 || cfg.num_bands == 0 || !cfg.min_similarity.is_finite() {
        return Vec::new();
    }
    let rows = cfg.num_hashes / cfg.num_bands;
    if rows == 0 {
        return Vec::new();
    }
    let usable_hashes = rows.saturating_mul(cfg.num_bands);

    let mut dsu = UnionFind::new(n);
    let mut weighted_edges: Vec<WeightedEdge> = Vec::new();
    let groups = group_exact_shingles(
        candidates,
        &mut dsu,
        cfg.min_similarity,
        &mut weighted_edges,
    );

    // Distinct finite shingle sets can never achieve Jaccard >= 1.0.
    if groups.len() >= 2 && cfg.min_similarity < 1.0 {
        let perms = build_permutations(usable_hashes);
        let mut signatures = vec![u64::MAX; groups.len().saturating_mul(usable_hashes)];
        for (g_idx, group) in groups.iter().enumerate() {
            let base = g_idx.saturating_mul(usable_hashes);
            compute_signature_into(
                &candidates[group.rep].shingles,
                &perms,
                &mut signatures[base..(base + usable_hashes)],
            );
        }

        let mut order: Vec<usize> = (0..groups.len()).collect();
        for band in 0..cfg.num_bands {
            let start = band.saturating_mul(rows);
            let end = start.saturating_add(rows);

            order.sort_unstable_by(|&a, &b| {
                let a_base = a.saturating_mul(usable_hashes);
                let b_base = b.saturating_mul(usable_hashes);
                signatures[(a_base + start)..(a_base + end)]
                    .cmp(&signatures[(b_base + start)..(b_base + end)])
                    .then_with(|| a.cmp(&b))
            });

            let mut run_start = 0usize;
            while run_start < order.len() {
                let first_base = order[run_start].saturating_mul(usable_hashes);
                let band_key = &signatures[(first_base + start)..(first_base + end)];
                let mut run_end = run_start + 1;
                while run_end < order.len() {
                    let next_base = order[run_end].saturating_mul(usable_hashes);
                    if &signatures[(next_base + start)..(next_base + end)] == band_key {
                        run_end += 1;
                    } else {
                        break;
                    }
                }

                let run = &order[run_start..run_end];
                run_start = run_end;
                if run.len() < 2 {
                    continue;
                }
                if band > 0
                    && run.len() > FULL_BUCKET_PRECHECK_THRESHOLD
                    && whole_run_collided_earlier(run, &signatures, usable_hashes, band, rows)
                {
                    continue;
                }

                for i in 0..run.len() {
                    let ga = run[i];
                    let group_a = &groups[ga];
                    let shingles_a = candidates[group_a.rep].shingles.as_slice();
                    let a_base = ga.saturating_mul(usable_hashes);
                    let sig_a = &signatures[a_base..(a_base + usable_hashes)];

                    for &gb in &run[(i + 1)..] {
                        let group_b = &groups[gb];
                        let shingles_b = candidates[group_b.rep].shingles.as_slice();
                        if !could_meet_min_similarity(
                            shingles_a.len(),
                            shingles_b.len(),
                            cfg.min_similarity,
                        ) {
                            continue;
                        }
                        let b_base = gb.saturating_mul(usable_hashes);
                        let sig_b = &signatures[b_base..(b_base + usable_hashes)];
                        if band > 0 && collided_in_earlier_band(sig_a, sig_b, band, rows) {
                            continue;
                        }
                        let sim = jaccard_similarity_sorted(shingles_a, shingles_b);
                        if sim >= cfg.min_similarity {
                            dsu.union(group_a.rep, group_b.rep);
                            let cross_pairs = group_a.count.saturating_mul(group_b.count);
                            weighted_edges.push(WeightedEdge {
                                a: group_a.rep,
                                b: group_b.rep,
                                sim,
                                weight: cross_pairs,
                            });
                        }
                    }
                }
            }
        }
    }

    // Sort verified edges in canonical `(rep_a, rep_b)` order so floating-point sums
    // remain strictly deterministic regardless of band discovery order.
    weighted_edges.sort_unstable_by_key(|edge| (edge.a, edge.b));

    // Collect connected components keyed by deterministic smallest-index root.
    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..n {
        let root = dsu.canonical_root(idx);
        components.entry(root).or_default().push(idx);
    }

    // Accumulate exact weighted similarity sums per canonical root in sorted order.
    let mut sim_stats: BTreeMap<usize, (f64, u64)> = BTreeMap::new();
    for edge in weighted_edges {
        let root = dsu.canonical_root(edge.a);
        let entry = sim_stats.entry(root).or_insert((0.0, 0));
        entry.0 += edge.sim * (edge.weight as f64);
        entry.1 = entry.1.saturating_add(edge.weight);
    }

    let mut raw_clusters = Vec::new();
    for (root, members) in components {
        if members.len() < 2 {
            continue;
        }
        let (sum, count) = sim_stats.get(&root).copied().unwrap_or((0.0, 0));
        if count == 0 {
            continue;
        }
        let mean_sim = (sum / (count as f64)).clamp(0.0, 1.0);
        raw_clusters.push(RawCluster {
            members,
            similarity: mean_sim,
        });
    }

    raw_clusters
}
