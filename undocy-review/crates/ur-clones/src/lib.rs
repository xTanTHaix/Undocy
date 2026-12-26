//! Structural AST winnowing and MinHash-LSH clone detection engine.
//!
//! Extracts compact per-function winnowed shingle candidates from each
//! [`UirModule`] (falling back to flattened UIR operations when no overlapping
//! tokens exist in `module.tokens`), discovers candidate pairs via flat
//! MinHash-LSH band sorting, and emits clusters verified by exact Jaccard
//! similarity. Callers analyzing large workspaces can invoke
//! [`extract_module_clone_candidates`] per module in parallel, drop
//! `module.tokens` immediately, and finalize with [`cluster_clone_candidates`].

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod lsh;
mod normalize;
mod winnow;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;

use ur_core::{
    CloneCluster, CloneConfig, CloneMember, NormalizedToken, Span, UirModule, WorkspaceIr,
};

use crate::lsh::cluster_shingles;
use crate::normalize::{AlphaRenamer, NormTok, flatten_function_ops, normalize_raw_token};
use crate::winnow::winnow_shingles_into;

pub use crate::normalize::normalize_function_tokens;
pub use crate::winnow::{jaccard_similarity, winnow_shingles};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Minimum normalized token count floor preventing trivial 2-line helpers/getters from matching.
const MIN_TOKENS_FLOOR: usize = 32;

/// Compact per-function fingerprint record extracted from a [`UirModule`].
///
/// Stores sorted, deduplicated winnowed k-gram hashes in a single contiguous
/// `Vec<u64>` so callers can drop raw `module.tokens` immediately after extraction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionCloneCandidate {
    pub file: String,
    pub function: String,
    pub qualified_name: String,
    pub sym_id: u32,
    pub span: Span,
    pub token_count: usize,
    pub shingles: Vec<u64>,
}

/// Validates clone configuration parameters before extraction or clustering.
#[inline]
fn is_valid_config(cfg: &CloneConfig) -> bool {
    cfg.k_gram > 0
        && cfg.winnow_window > 0
        && cfg.num_hashes > 0
        && cfg.num_bands > 0
        && cfg.num_hashes / cfg.num_bands > 0
        && cfg.min_similarity.is_finite()
}

/// Returns `true` when `tokens` are non-decreasing by `start_byte` with valid spans.
fn tokens_sorted_by_start_byte(tokens: &[NormalizedToken]) -> bool {
    let mut prev_start = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.span.start_byte > tok.span.end_byte {
            return false;
        }
        if idx > 0 && tok.span.start_byte < prev_start {
            return false;
        }
        prev_start = tok.span.start_byte;
    }
    true
}

/// Returns `true` when `shingles` is already strictly ascending without duplicates.
#[inline]
fn is_strictly_sorted_unique(shingles: &[u64]) -> bool {
    shingles.windows(2).all(|pair| pair[0] < pair[1])
}

/// Extracts compact clone candidates for all eligible functions in a single `module`.
///
/// Uses a sorted-token fast path (forward cursor + `partition_point`) yielding
/// linear-ish traversal instead of scanning `module.tokens` per function, while
/// falling back to a full scan when `module.tokens` is unsorted and to
/// `module.function_ops(func)` when no raw tokens overlap `func.span`.
pub fn extract_module_clone_candidates(
    module: &UirModule,
    cfg: &CloneConfig,
) -> Vec<FunctionCloneCandidate> {
    if !is_valid_config(cfg) || module.functions.is_empty() {
        return Vec::new();
    }

    let min_tokens = cfg.k_gram.saturating_mul(2).max(MIN_TOKENS_FLOOR);
    let tokens_sorted = !module.tokens.is_empty() && tokens_sorted_by_start_byte(&module.tokens);

    let mut candidates = Vec::new();
    let mut renamer = AlphaRenamer::default();
    let mut norm_buf: Vec<NormTok<'_>> = Vec::new();
    let mut hashes_buf: Vec<u64> = Vec::new();
    let mut deque_buf: VecDeque<(usize, u64)> = VecDeque::with_capacity(cfg.winnow_window);
    let mut picked_buf: Vec<u64> = Vec::new();

    // Monotonic search hints avoid repeated binary searches across adjacent functions.
    let mut tok_cursor = 0usize;
    let mut end_cursor = 0usize;
    let mut prev_func_start = 0usize;
    let mut prev_func_end = 0usize;
    let mut has_prev_func = false;

    for func in &module.functions {
        renamer.clear();
        norm_buf.clear();
        let mut saw_raw = false;

        if !module.tokens.is_empty() && func.span.end_byte > func.span.start_byte {
            if tokens_sorted {
                let search_from = if has_prev_func && func.span.start_byte > prev_func_end {
                    end_cursor
                } else if has_prev_func && func.span.start_byte >= prev_func_start {
                    tok_cursor
                } else {
                    0
                };
                let start_idx = if search_from < module.tokens.len()
                    && module.tokens[search_from].span.start_byte >= func.span.start_byte
                {
                    search_from
                } else {
                    search_from
                        + module.tokens[search_from..]
                            .partition_point(|tok| tok.span.start_byte < func.span.start_byte)
                };

                let mut scan_idx = start_idx;
                while scan_idx < module.tokens.len() {
                    let tok = &module.tokens[scan_idx];
                    if tok.span.start_byte > func.span.end_byte {
                        break;
                    }
                    if tok.span.end_byte <= func.span.end_byte {
                        saw_raw = true;
                        if let Some(norm) =
                            normalize_raw_token(tok.token.as_str(), func.language, &mut renamer)
                        {
                            norm_buf.push(norm);
                        }
                    }
                    scan_idx += 1;
                }

                tok_cursor = start_idx;
                end_cursor = scan_idx;
                prev_func_start = func.span.start_byte;
                prev_func_end = func.span.end_byte;
                has_prev_func = true;
            } else {
                for tok in &module.tokens {
                    if tok.span.start_byte >= func.span.start_byte
                        && tok.span.end_byte <= func.span.end_byte
                    {
                        saw_raw = true;
                        if let Some(norm) =
                            normalize_raw_token(tok.token.as_str(), func.language, &mut renamer)
                        {
                            norm_buf.push(norm);
                        }
                    }
                }
            }
        }

        let token_count = if saw_raw {
            let count = norm_buf.len();
            if count < min_tokens {
                continue;
            }
            winnow_shingles_into(
                &norm_buf,
                cfg.k_gram,
                cfg.winnow_window,
                &mut hashes_buf,
                &mut deque_buf,
                &mut picked_buf,
            );
            count
        } else {
            let fallback = flatten_function_ops(func, module.function_ops(func), func.language);
            let count = fallback.len();
            if count < min_tokens {
                continue;
            }
            winnow_shingles_into(
                &fallback,
                cfg.k_gram,
                cfg.winnow_window,
                &mut hashes_buf,
                &mut deque_buf,
                &mut picked_buf,
            );
            count
        };

        if picked_buf.is_empty() {
            continue;
        }
        candidates.push(FunctionCloneCandidate {
            file: func.file.clone(),
            function: func.name.clone(),
            qualified_name: func.qualified_name.clone(),
            sym_id: func.sym_id.0,
            span: func.span.clone(),
            token_count,
            // Exact-size copy prevents retaining scratch capacity across thousands of functions.
            shingles: picked_buf.to_vec(),
        });
    }

    candidates
}

/// Clusters pre-extracted [`FunctionCloneCandidate`] records into deterministic clone clusters.
///
/// Output ordering and cluster identifiers (`"CL1"`, `"CL2"`, ...) are strictly
/// deterministic and independent of input slice order:
/// - candidates are canonicalized before clustering,
/// - members within each cluster are sorted by `(file, span.start_line, function)`,
/// - clusters are sorted by descending `(similarity, member_count)` and then
///   ascending first member `(file, function)`.
pub fn cluster_clone_candidates(
    mut candidates: Vec<FunctionCloneCandidate>,
    cfg: &CloneConfig,
) -> Vec<CloneCluster> {
    if !is_valid_config(cfg) || candidates.len() < 2 {
        return Vec::new();
    }

    // Canonicalize candidate ordering so indices, DSU roots, and float sums are order-independent.
    candidates.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.span.start_byte.cmp(&b.span.start_byte))
            .then_with(|| a.function.cmp(&b.function))
            .then_with(|| a.qualified_name.cmp(&b.qualified_name))
            .then_with(|| a.sym_id.cmp(&b.sym_id))
    });

    // Enforce the sorted unique invariant even for externally constructed candidates.
    for cand in &mut candidates {
        if !is_strictly_sorted_unique(&cand.shingles) {
            cand.shingles.sort_unstable();
            cand.shingles.dedup();
        }
    }

    let raw_clusters = cluster_shingles(&candidates, cfg);

    let mut clusters: Vec<CloneCluster> = raw_clusters
        .into_iter()
        .map(|raw| {
            let mut members: Vec<CloneMember> = raw
                .members
                .into_iter()
                .map(|idx| {
                    let cand = &mut candidates[idx];
                    CloneMember {
                        file: std::mem::take(&mut cand.file),
                        function: std::mem::take(&mut cand.function),
                        span: std::mem::replace(&mut cand.span, Span::synthetic(String::new(), 0)),
                        token_count: cand.token_count,
                    }
                })
                .collect();

            members.sort_by(|a, b| {
                a.file
                    .cmp(&b.file)
                    .then_with(|| a.span.start_line.cmp(&b.span.start_line))
                    .then_with(|| a.function.cmp(&b.function))
                    .then_with(|| a.span.start_byte.cmp(&b.span.start_byte))
            });

            CloneCluster {
                cluster_id: String::new(),
                similarity: raw.similarity,
                members,
            }
        })
        .collect();

    clusters.sort_by(|a, b| {
        b.similarity
            .total_cmp(&a.similarity)
            .then_with(|| b.members.len().cmp(&a.members.len()))
            .then_with(|| first_member_key(a).cmp(&first_member_key(b)))
    });

    for (idx, cluster) in clusters.iter_mut().enumerate() {
        cluster.cluster_id = format!("CL{}", idx + 1);
    }

    clusters
}

/// Detects structural code-clone clusters across all functions in `ir`.
///
/// Output ordering and cluster identifiers (`"CL1"`, `"CL2"`, ...) are strictly
/// deterministic and independent of module insertion order.
pub fn detect_clones(ir: &WorkspaceIr, cfg: &CloneConfig) -> Vec<CloneCluster> {
    if !is_valid_config(cfg) {
        return Vec::new();
    }

    let mut candidates = Vec::new();
    for module in ir.modules.values() {
        candidates.extend(extract_module_clone_candidates(module, cfg));
    }

    cluster_clone_candidates(candidates, cfg)
}

/// Filters `clusters` to those with `similarity >= min_similarity`, capped at `limit`.
///
/// Preserves the caller's ordering and returns an empty `Vec` if `limit == 0` or
/// `min_similarity` is non-finite.
pub fn filter_clone_clusters(
    clusters: &[CloneCluster],
    min_similarity: f64,
    limit: usize,
) -> Vec<CloneCluster> {
    if limit == 0 || !min_similarity.is_finite() {
        return Vec::new();
    }
    clusters
        .iter()
        .filter(|cluster| cluster.similarity.is_finite() && cluster.similarity >= min_similarity)
        .take(limit)
        .cloned()
        .collect()
}

fn first_member_key(cluster: &CloneCluster) -> (&str, &str, u32, usize) {
    cluster.members.first().map_or(("", "", 0, 0), |m| {
        (
            m.file.as_str(),
            m.function.as_str(),
            m.span.start_line,
            m.span.start_byte,
        )
    })
}
