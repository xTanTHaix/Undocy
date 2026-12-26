//! Deterministic k-gram shingling, sliding-window winnowing, and exact Jaccard similarity.

use std::cmp::Ordering;
use std::collections::{BTreeSet, VecDeque};

use crate::normalize::{NormTok, format_var_bytes};

/// FNV-1a 64-bit offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime multiplier.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Feeds a token's exact canonical byte sequence into FNV-1a 64-bit.
pub(crate) trait HashableToken {
    fn feed_fnv1a(&self, state: &mut u64);
}

impl HashableToken for String {
    #[inline]
    fn feed_fnv1a(&self, state: &mut u64) {
        feed_fnv1a_bytes(self.as_bytes(), state);
    }
}

impl HashableToken for NormTok<'_> {
    #[inline]
    fn feed_fnv1a(&self, state: &mut u64) {
        match *self {
            NormTok::Static(text) => feed_fnv1a_bytes(text.as_bytes(), state),
            NormTok::Var(id) => {
                let mut buf = [0u8; 22];
                feed_fnv1a_bytes(format_var_bytes(id, &mut buf), state);
            }
        }
    }
}

/// Computes winnowed k-gram fingerprints into caller-owned reusable buffers.
///
/// The returned contents of `out_sorted` are sorted ascending and deduplicated
/// when `sort_and_dedup` runs; callers control allocation reuse across functions.
pub(crate) fn winnow_shingles_into<T: HashableToken>(
    tokens: &[T],
    k_gram: usize,
    window: usize,
    hashes: &mut Vec<u64>,
    deque: &mut VecDeque<(usize, u64)>,
    out_sorted: &mut Vec<u64>,
) {
    out_sorted.clear();
    if k_gram == 0 || window == 0 || tokens.len() < k_gram {
        return;
    }

    let num_grams = tokens.len() - k_gram + 1;
    hashes.clear();
    hashes.reserve(num_grams);
    for gram in tokens.windows(k_gram) {
        hashes.push(hash_k_gram(gram));
    }

    // Fewer k-grams than one full window still emit the rightmost global minimum.
    if hashes.len() <= window {
        let mut best_hash = hashes[0];
        for &h in &hashes[1..] {
            if h <= best_hash {
                best_hash = h;
            }
        }
        out_sorted.push(best_hash);
        return;
    }

    deque.clear();
    let mut last_picked_idx: Option<usize> = None;

    for (idx, &hash) in hashes.iter().enumerate() {
        // Evict `>=` entries from the back so ties always favor the rightmost position.
        while let Some(&(_, back_hash)) = deque.back() {
            if back_hash >= hash {
                deque.pop_back();
            } else {
                break;
            }
        }
        deque.push_back((idx, hash));

        // Drop indices that have fallen behind the current window `[idx + 1 - window, idx]`.
        while let Some(&(front_idx, _)) = deque.front() {
            if front_idx.saturating_add(window) <= idx {
                deque.pop_front();
            } else {
                break;
            }
        }

        if idx + 1 >= window
            && let Some(&(min_idx, min_hash)) = deque.front()
            && last_picked_idx != Some(min_idx)
        {
            out_sorted.push(min_hash);
            last_picked_idx = Some(min_idx);
        }
    }

    out_sorted.sort_unstable();
    out_sorted.dedup();
}

/// Computes the winnowed k-gram fingerprint set of `tokens`.
///
/// Each contiguous `k_gram` slice is hashed deterministically using length-prefixed
/// FNV-1a 64-bit followed by a SplitMix64 avalanche finalizer (never SipHash).
/// A sliding window of size `window` then selects the rightmost minimum hash in
/// O(N) time via a monotonic deque, deduplicating consecutive picks at the same index.
///
/// Returns an empty set when `k_gram == 0`, `window == 0`, or `tokens.len() < k_gram`.
pub fn winnow_shingles(tokens: &[String], k_gram: usize, window: usize) -> BTreeSet<u64> {
    let mut hashes = Vec::new();
    let mut deque = VecDeque::with_capacity(window);
    let mut picked = Vec::new();
    winnow_shingles_into(tokens, k_gram, window, &mut hashes, &mut deque, &mut picked);
    picked.into_iter().collect()
}

/// Computes the exact Jaccard similarity `|A ∩ B| / |A ∪ B|` between two fingerprint sets.
///
/// Returns `0.0` when both sets are empty.
pub fn jaccard_similarity(a: &BTreeSet<u64>, b: &BTreeSet<u64>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let intersection = a.intersection(b).count();
    let union = a.len().saturating_add(b.len()).saturating_sub(intersection);
    if union == 0 {
        0.0
    } else {
        (intersection as f64) / (union as f64)
    }
}

/// Computes the exact Jaccard similarity between strictly sorted, deduplicated slices.
pub(crate) fn jaccard_similarity_sorted(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    let mut intersection = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => {
                intersection += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let union = a.len().saturating_add(b.len()).saturating_sub(intersection);
    if union == 0 {
        0.0
    } else {
        (intersection as f64) / (union as f64)
    }
}

/// Hashes a k-gram slice using length-prefixed FNV-1a 64-bit plus SplitMix64 mixing.
fn hash_k_gram<T: HashableToken>(gram: &[T]) -> u64 {
    let mut state = FNV_OFFSET_BASIS;
    for token in gram {
        token.feed_fnv1a(&mut state);
    }
    splitmix64_finalize(state)
}

#[inline]
fn feed_fnv1a_bytes(bytes: &[u8], state: &mut u64) {
    // Prefix each token with its byte length so ["ab", "c"] != ["a", "bc"].
    for &byte in &(bytes.len() as u64).to_le_bytes() {
        *state ^= u64::from(byte);
        *state = state.wrapping_mul(FNV_PRIME);
    }
    for &byte in bytes {
        *state ^= u64::from(byte);
        *state = state.wrapping_mul(FNV_PRIME);
    }
}

#[inline]
fn splitmix64_finalize(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
