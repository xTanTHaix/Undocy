//! Zero-dependency, bounded Least-Recently-Used (LRU) caches for Undocy Studio.
//!
//! Provides two complementary layers using strictly `std`:
//! 1. [`BoundedLru`]: generic in-memory LRU enforcing both `max_entries` and `max_bytes`,
//!    exposing live hit/miss/eviction telemetry.
//! 2. [`inspect_hub_disk_cache`] / [`enforce_hub_disk_lru`]: Hub-wide disk LRU sweeper over
//!    **only** regenerable Studio cache files (`heatmap_cache.json`, `history_secrets.json`).
//!    Never touches `prs.json`, `standup_notes.json`, `command_runs.jsonl`, `venv/`, or user repos.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::{STUDIO_DIR_NAME, StudioError};

/// Default maximum number of Hub projects allowed to keep regenerable Studio disk caches.
pub const DEFAULT_HUB_LRU_MAX_REPOS: usize = 20;

/// Default maximum total byte budget across Hub regenerable Studio disk caches (`32 MiB`).
pub const DEFAULT_HUB_LRU_MAX_BYTES: u64 = 32 * 1024 * 1024;

const HEATMAP_CACHE_FILE: &str = "heatmap_cache.json";
const HISTORY_SECRETS_FILE: &str = "history_secrets.json";
const MAX_HUB_SCAN_DIRS: usize = 2_000;

/// Live telemetry snapshot returned for any [`BoundedLru`] (or aggregated across multiple LRUs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LruStats {
    /// Current number of cached entries.
    pub entries: usize,
    /// Configured maximum entry count.
    pub max_entries: usize,
    /// Approximate heap bytes occupied by cached entries.
    pub bytes: usize,
    /// Configured byte budget.
    pub max_bytes: usize,
    /// Cumulative cache hits.
    pub hits: u64,
    /// Cumulative cache misses.
    pub misses: u64,
    /// Cumulative entries evicted due to entry or byte limits.
    pub evictions: u64,
    /// Integer hit percentage in `0..=100` (`0` when no lookups yet).
    pub hit_rate_pct: u8,
}

impl LruStats {
    /// Combine two [`LruStats`] snapshots into one aggregate telemetry view.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        let hits = self.hits.saturating_add(other.hits);
        let misses = self.misses.saturating_add(other.misses);
        Self {
            entries: self.entries.saturating_add(other.entries),
            max_entries: self.max_entries.saturating_add(other.max_entries),
            bytes: self.bytes.saturating_add(other.bytes),
            max_bytes: self.max_bytes.saturating_add(other.max_bytes),
            hits,
            misses,
            evictions: self.evictions.saturating_add(other.evictions),
            hit_rate_pct: compute_hit_rate_pct(hits, misses),
        }
    }
}

fn compute_hit_rate_pct(hits: u64, misses: u64) -> u8 {
    let total = hits.saturating_add(misses);
    if total == 0 {
        return 0;
    }
    let pct = (hits.saturating_mul(100)) / total;
    u8::try_from(pct.min(100)).unwrap_or(100)
}

struct LruEntry<V> {
    value: V,
    bytes: usize,
}

/// Pure `std` bounded LRU cache enforcing both entry count and approximate byte caps.
pub struct BoundedLru<K, V> {
    map: HashMap<K, LruEntry<V>>,
    /// Recency order: front = least-recently-used (evict first), back = most-recently-used.
    order: VecDeque<K>,
    max_entries: usize,
    max_bytes: usize,
    current_bytes: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl<K: Eq + Hash + Clone, V> BoundedLru<K, V> {
    /// Create a new bounded LRU cache. Both caps are clamped to at least `1`.
    #[must_use]
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1),
            current_bytes: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    /// Look up `key`, promoting it to most-recently-used on hit.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        if !self.map.contains_key(key) {
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        self.hits = self.hits.saturating_add(1);
        self.promote(key);
        self.map.get(key).map(|e| &e.value)
    }

    /// Insert or replace `key` with approximate payload size `bytes`, evicting oldest entries as needed.
    /// Entries larger than `max_bytes` alone are silently skipped so one huge payload cannot thrash the cache.
    pub fn insert(&mut self, key: K, value: V, bytes: usize) {
        if bytes > self.max_bytes {
            return;
        }
        if let Some(prev) = self.map.remove(&key) {
            self.current_bytes = self.current_bytes.saturating_sub(prev.bytes);
            self.remove_from_order(&key);
        }
        self.map.insert(key.clone(), LruEntry { value, bytes });
        self.order.push_back(key);
        self.current_bytes = self.current_bytes.saturating_add(bytes);
        self.evict_excess();
    }

    /// Remove every entry matching `predicate`, returning `(removed_count, freed_bytes)`.
    pub fn retain_not<F>(&mut self, mut predicate: F) -> (usize, usize)
    where
        F: FnMut(&K) -> bool,
    {
        let drop_keys: Vec<K> = self.map.keys().filter(|k| predicate(k)).cloned().collect();
        let mut freed = 0usize;
        for k in &drop_keys {
            if let Some(removed) = self.map.remove(k) {
                self.current_bytes = self.current_bytes.saturating_sub(removed.bytes);
                freed = freed.saturating_add(removed.bytes);
                self.remove_from_order(k);
            }
        }
        (drop_keys.len(), freed)
    }

    /// Remove all entries from memory, returning `(removed_count, freed_bytes)`.
    pub fn clear(&mut self) -> (usize, usize) {
        let count = self.map.len();
        let freed = self.current_bytes;
        self.map.clear();
        self.order.clear();
        self.current_bytes = 0;
        (count, freed)
    }

    /// Return a live telemetry snapshot of this cache.
    #[must_use]
    pub fn stats(&self) -> LruStats {
        LruStats {
            entries: self.map.len(),
            max_entries: self.max_entries,
            bytes: self.current_bytes,
            max_bytes: self.max_bytes,
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            hit_rate_pct: compute_hit_rate_pct(self.hits, self.misses),
        }
    }

    fn promote(&mut self, key: &K) {
        self.remove_from_order(key);
        self.order.push_back(key.clone());
    }

    fn remove_from_order(&mut self, key: &K) {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            let _ = self.order.remove(pos);
        }
    }

    fn evict_excess(&mut self) {
        while self.map.len() > self.max_entries || self.current_bytes > self.max_bytes {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.map.remove(&oldest) {
                self.current_bytes = self.current_bytes.saturating_sub(removed.bytes);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
    }
}

/// Summary of Hub-wide regenerable Studio disk cache usage and LRU eviction results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskLruReport {
    /// Normalized forward-slash path to the Hub root directory.
    pub hub_root: String,
    /// Number of Hub projects currently holding regenerable Studio cache files.
    pub repos_with_cache: usize,
    /// Maximum projects allowed to retain regenerable cache files.
    pub max_repos: usize,
    /// Total bytes across all scanned regenerable Studio cache files.
    pub total_bytes: u64,
    /// Configured Hub-wide byte ceiling.
    pub max_total_bytes: u64,
    /// Project slugs whose regenerable cache files were evicted (empty on read-only inspect).
    pub evicted_repos: Vec<String>,
    /// Total bytes freed during eviction (`0` on read-only inspect).
    pub freed_bytes: u64,
}

struct RepoCacheSlot {
    slug: String,
    files: Vec<(PathBuf, u64)>,
    total_bytes: u64,
    latest_mtime: SystemTime,
}

fn norm_slash(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn scan_hub_cache_slots(hub_root: &Path) -> Vec<RepoCacheSlot> {
    let Ok(entries) = fs::read_dir(hub_root) else {
        return Vec::new();
    };
    let mut slots = Vec::new();
    for (idx, entry) in entries.flatten().enumerate() {
        if idx >= MAX_HUB_SCAN_DIRS {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let slug = entry.file_name().to_string_lossy().into_owned();
        if slug.starts_with('.') {
            continue;
        }
        let studio_dir = entry.path().join(STUDIO_DIR_NAME);
        if !studio_dir.is_dir() {
            continue;
        }

        let mut files = Vec::new();
        let mut total_bytes = 0u64;
        let mut latest_mtime = SystemTime::UNIX_EPOCH;
        for name in [HEATMAP_CACHE_FILE, HISTORY_SECRETS_FILE] {
            let p = studio_dir.join(name);
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let len = meta.len();
            total_bytes = total_bytes.saturating_add(len);
            if let Ok(mt) = meta.modified()
                && mt > latest_mtime
            {
                latest_mtime = mt;
            }
            files.push((p, len));
        }

        if !files.is_empty() {
            slots.push(RepoCacheSlot {
                slug,
                files,
                total_bytes,
                latest_mtime,
            });
        }
    }
    slots
}

/// Inspect regenerable Studio disk cache usage across every tracked project in `hub_root` (read-only).
#[must_use]
pub fn inspect_hub_disk_cache(hub_root: &Path) -> DiskLruReport {
    let slots = scan_hub_cache_slots(hub_root);
    let total_bytes = slots
        .iter()
        .fold(0u64, |acc, s| acc.saturating_add(s.total_bytes));
    DiskLruReport {
        hub_root: norm_slash(hub_root),
        repos_with_cache: slots.len(),
        max_repos: DEFAULT_HUB_LRU_MAX_REPOS,
        total_bytes,
        max_total_bytes: DEFAULT_HUB_LRU_MAX_BYTES,
        evicted_repos: Vec::new(),
        freed_bytes: 0,
    }
}

/// Enforce Hub-wide LRU limits over regenerable Studio cache files (`heatmap_cache.json`,
/// `history_secrets.json`), preserving the newest `max_repos` projects within `max_total_bytes`.
///
/// # Errors
/// Returns [`StudioError::Io`] only on unexpected filesystem deletion failures.
pub fn enforce_hub_disk_lru(
    hub_root: &Path,
    max_repos: usize,
    max_total_bytes: u64,
    protect_slug: Option<&str>,
) -> Result<DiskLruReport, StudioError> {
    let mut slots = scan_hub_cache_slots(hub_root);
    let mut total_bytes = slots
        .iter()
        .fold(0u64, |acc, s| acc.saturating_add(s.total_bytes));
    let mut remaining_repos = slots.len();

    // Sort oldest-first so eviction drops the least-recently-used caches first.
    slots.sort_by_key(|s| s.latest_mtime);

    let mut evicted_repos = Vec::new();
    let mut freed_bytes = 0u64;

    for slot in slots {
        if remaining_repos <= max_repos && total_bytes <= max_total_bytes {
            break;
        }
        if protect_slug.is_some_and(|p| p == slot.slug) {
            continue;
        }
        let mut slot_freed = 0u64;
        for (path, len) in slot.files {
            if let Ok(meta) = fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.is_file()
            {
                fs::remove_file(&path)?;
                slot_freed = slot_freed.saturating_add(len);
            }
        }
        if slot_freed > 0 {
            remaining_repos = remaining_repos.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(slot_freed);
            freed_bytes = freed_bytes.saturating_add(slot_freed);
            evicted_repos.push(slot.slug);
        }
    }

    Ok(DiskLruReport {
        hub_root: norm_slash(hub_root),
        repos_with_cache: remaining_repos,
        max_repos,
        total_bytes,
        max_total_bytes,
        evicted_repos,
        freed_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn bounded_lru_promotes_hits_evicts_oldest_and_respects_byte_budget() {
        let mut lru: BoundedLru<String, String> = BoundedLru::new(2, 20);
        lru.insert("a".to_owned(), "va".to_owned(), 8);
        lru.insert("b".to_owned(), "vb".to_owned(), 8);

        // Accessing "a" promotes it to MRU so "b" must be evicted next.
        assert_eq!(lru.get(&"a".to_owned()).map(String::as_str), Some("va"));
        lru.insert("c".to_owned(), "vc".to_owned(), 8);
        assert!(lru.get(&"b".to_owned()).is_none());
        assert_eq!(lru.get(&"a".to_owned()).map(String::as_str), Some("va"));
        assert_eq!(lru.get(&"c".to_owned()).map(String::as_str), Some("vc"));

        // Oversized single entry must be ignored instead of wiping cache.
        lru.insert("huge".to_owned(), "vh".to_owned(), 999);
        assert!(lru.get(&"a".to_owned()).is_some());

        let st = lru.stats();
        assert_eq!(st.entries, 2);
        assert_eq!(st.bytes, 16);
        assert_eq!(st.hits, 4);
        assert_eq!(st.misses, 1);
        assert_eq!(st.evictions, 1);
        assert_eq!(st.hit_rate_pct, 80);

        let (removed, freed) = lru.retain_not(|k| k == "a");
        assert_eq!(removed, 1);
        assert_eq!(freed, 8);
    }

    #[test]
    fn hub_disk_lru_evicts_oldest_regenerable_caches_and_preserves_user_files() {
        let hub = tempfile::tempdir().unwrap();
        let mk = |slug: &str, bytes: usize| {
            let sdir = hub.path().join(slug).join(STUDIO_DIR_NAME);
            fs::create_dir_all(&sdir).unwrap();
            fs::write(sdir.join(HEATMAP_CACHE_FILE), vec![b'h'; bytes]).unwrap();
            fs::write(sdir.join("prs.json"), "{\"prs\":[1]}").unwrap();
            fs::write(sdir.join("standup_notes.json"), "{}").unwrap();
        };

        mk("oldest", 100);
        thread::sleep(Duration::from_millis(30));
        mk("middle", 100);
        thread::sleep(Duration::from_millis(30));
        mk("newest", 100);

        let before = inspect_hub_disk_cache(hub.path());
        assert_eq!(before.repos_with_cache, 3);
        assert_eq!(before.total_bytes, 300);

        let swept = enforce_hub_disk_lru(hub.path(), 2, 250, Some("newest")).unwrap();
        assert_eq!(swept.evicted_repos, vec!["oldest".to_owned()]);
        assert_eq!(swept.repos_with_cache, 2);
        assert_eq!(swept.freed_bytes, 100);

        // User-authored files inside evicted repo remain 100% untouched.
        assert!(
            !hub.path()
                .join("oldest")
                .join(STUDIO_DIR_NAME)
                .join(HEATMAP_CACHE_FILE)
                .exists()
        );
        assert!(
            hub.path()
                .join("oldest")
                .join(STUDIO_DIR_NAME)
                .join("prs.json")
                .is_file()
        );
        assert!(
            hub.path()
                .join("oldest")
                .join(STUDIO_DIR_NAME)
                .join("standup_notes.json")
                .is_file()
        );
        assert!(
            hub.path()
                .join("newest")
                .join(STUDIO_DIR_NAME)
                .join(HEATMAP_CACHE_FILE)
                .is_file()
        );
    }
}
