//! Content-addressed session and snapshot IR persistence stored inside the centralized
//! `WorkspaceHub` (`<UNDOCY_WORKSPACE_HOME>/<slug>/cache/`), keeping scanned repos untouched.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use undocy_automata::{
    ActionSpec, Anomaly, DistinguishingWitness, MealyMachine, NondeterminismContext,
};
use undocy_discover::ProjectGraphIR;
use undocy_harness::{QuarantineAudit, QuarantineMode};

use crate::telemetry::SessionMetrics;

/// Filename storing the previous [`ProjectGraphIR`] snapshot for `PROJECT_DIFF.md`.
pub const LAST_IR_FILENAME: &str = "last_ir.json";

static STORE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Complete persisted record for one active behavioral learning session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    /// Stable session identifier.
    pub session_id: String,
    /// Target identifier from `undocy://workspace/manifest`.
    pub target_id: String,
    /// BLAKE3 source digest recorded at learning time (for stale-cache detection).
    pub source_digest: String,
    /// Alphabet used during learning (preserved for `undocy_refine_abstraction`).
    pub alphabet: Vec<ActionSpec>,
    /// Quarantine mode selected during learning.
    pub quarantine_mode: QuarantineMode,
    /// Oracle mode selected during learning.
    pub oracle: String,
    /// Query budget used during learning.
    pub query_budget: u64,
    /// Learned minimal Mealy state machine.
    pub automaton: MealyMachine,
    /// True when learning converged cleanly within budget.
    pub converged: bool,
    /// Optional stop reason when `converged == false`.
    pub stop_reason: Option<String>,
    /// Nondeterministic edges quarantined during learning.
    pub nondeterministic_edges: Vec<NondeterminismContext>,
    /// Detected behavioral anomalies (updated by `undocy_hunt_anomalies`).
    pub anomalies: Vec<Anomaly>,
    /// Differential witnesses referencing this session (updated by `undocy_diff_behavior`).
    pub witnesses: Vec<DistinguishingWitness>,
    /// Cumulative quarantine audit snapshot.
    pub quarantine_audit: QuarantineAudit,
    /// Execution metrics.
    pub metrics: SessionMetrics,
}

/// Stateful in-memory session registry synchronized atomically inside a hub `cache/` directory.
#[derive(Debug)]
pub struct SessionStore {
    cache_dir: PathBuf,
    sessions: BTreeMap<String, StoredSession>,
    next_seq: u64,
}

impl SessionStore {
    /// Create or open a session store explicitly rooted inside `cache_dir`
    /// (`<UNDOCY_WORKSPACE_HOME>/<slug>/cache/`). Zero files are written inside target repos.
    #[must_use]
    pub fn new_in_dir(cache_dir: PathBuf) -> Self {
        let mut store = Self {
            cache_dir,
            sessions: BTreeMap::new(),
            next_seq: 1,
        };
        store.load_existing();
        store
    }

    /// Generate a fresh deterministic session ID scoped cleanly to this store.
    pub fn allocate_id(&mut self) -> String {
        let id = format!("sess-{:04}", self.next_seq);
        self.next_seq = self.next_seq.saturating_add(1);
        id
    }

    /// Return a borrowed session by ID.
    #[must_use]
    pub fn get(&self, session_id: &str) -> Option<&StoredSession> {
        self.sessions.get(session_id)
    }

    /// Return true if a session with `session_id` exists.
    #[cfg(test)]
    #[must_use]
    pub fn contains(&self, session_id: &str) -> bool {
        self.sessions.contains_key(session_id)
    }

    /// List all stored session IDs in sorted order.
    #[must_use]
    pub fn list_ids(&self) -> Vec<String> {
        self.sessions.keys().cloned().collect()
    }

    /// Insert or update a session and persist atomically to `<cache_dir>/<session_id>.json`.
    ///
    /// # Errors
    /// Returns [`std::io::Error`] if directory creation or atomic file replacement fails.
    pub fn save(&mut self, session: StoredSession) -> std::io::Result<()> {
        let id = session.session_id.clone();
        let bytes = serde_json::to_vec_pretty(&session)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.cache_dir, &self.session_path(&id), &bytes)?;
        self.sessions.insert(id, session);
        Ok(())
    }

    /// Persist the latest [`ProjectGraphIR`] snapshot as `last_ir.json` for delta diffing.
    ///
    /// # Errors
    /// Returns [`std::io::Error`] if serialization or atomic write fails.
    pub fn save_last_ir(&self, ir: &ProjectGraphIR) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(ir)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(
            &self.cache_dir,
            &self.cache_dir.join(LAST_IR_FILENAME),
            &bytes,
        )
    }

    /// Load the previously persisted [`ProjectGraphIR`] snapshot, if present and valid.
    #[must_use]
    pub fn load_last_ir(&self) -> Option<ProjectGraphIR> {
        let path = self.cache_dir.join(LAST_IR_FILENAME);
        let bytes = fs::read(&path).ok()?;
        match serde_json::from_slice::<ProjectGraphIR>(&bytes) {
            Ok(ir) => Some(ir),
            Err(_) => {
                let _ = fs::rename(&path, path.with_extension("json.corrupt"));
                None
            }
        }
    }

    /// Invalidate cached sessions whose `source_digest` no longer matches `current_digest`
    /// for `target_id` (Trap #12 stale-cache guard).
    pub fn invalidate_if_stale(&mut self, target_id: &str, current_digest: &str) -> usize {
        let stale_ids: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.target_id == target_id && s.source_digest != current_digest)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &stale_ids {
            self.sessions.remove(id);
            let _ = fs::remove_file(self.session_path(id));
        }
        stale_ids.len()
    }

    fn session_path(&self, session_id: &str) -> PathBuf {
        let safe_id: String = session_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        self.cache_dir.join(format!("{safe_id}.json"))
    }

    fn load_existing(&mut self) {
        let Ok(entries) = fs::read_dir(&self.cache_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if file_name == LAST_IR_FILENAME {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            match serde_json::from_slice::<StoredSession>(&bytes) {
                Ok(session) => {
                    if let Some(num) = session
                        .session_id
                        .strip_prefix("sess-")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        self.next_seq = self.next_seq.max(num.saturating_add(1));
                    }
                    self.sessions.insert(session.session_id.clone(), session);
                }
                Err(_) => {
                    let corrupt = path.with_extension("json.corrupt");
                    let _ = fs::rename(&path, corrupt);
                }
            }
        }
    }
}

fn write_atomic(cache_dir: &Path, target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::create_dir_all(cache_dir)?;
    let seq = STORE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = cache_dir.join(format!(
        ".{}.tmp.{}.{seq}",
        target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file"),
        std::process::id()
    ));
    if let Err(err) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if fs::rename(&tmp, target).is_ok() {
        return Ok(());
    }
    let backup = cache_dir.join(format!(
        ".{}.bak.{}.{seq}",
        target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file"),
        std::process::id()
    ));
    let had_existing = target.exists();
    if had_existing && fs::rename(target, &backup).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(std::io::Error::other("failed staging cache backup"));
    }
    match fs::rename(&tmp, target) {
        Ok(()) => {
            if had_existing {
                let _ = fs::remove_file(&backup);
            }
            Ok(())
        }
        Err(err) => {
            if had_existing {
                let _ = fs::rename(&backup, target);
            }
            let _ = fs::remove_file(&tmp);
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use undocy_automata::{Alphabet, OutputTable};

    #[test]
    fn save_reload_last_ir_corrupt_recovery_and_stale_invalidation() {
        let target_dir = tempfile::tempdir().expect("target tempdir");
        let hub_cache = tempfile::tempdir().expect("hub cache tempdir");
        let alpha = Alphabet::from_names(["a"]).expect("alpha");
        let machine = MealyMachine::new(alpha, OutputTable::new(), 1, 0).expect("machine");

        let mut store = SessionStore::new_in_dir(hub_cache.path().to_path_buf());
        let id = store.allocate_id();
        store
            .save(StoredSession {
                session_id: id.clone(),
                target_id: "py:app.py::Demo".to_owned(),
                source_digest: "abc123".to_owned(),
                alphabet: vec![ActionSpec::simple("a")],
                quarantine_mode: QuarantineMode::Strict,
                oracle: "wp".to_owned(),
                query_budget: 100,
                automaton: machine,
                converged: true,
                stop_reason: None,
                nondeterministic_edges: Vec::new(),
                anomalies: Vec::new(),
                witnesses: Vec::new(),
                quarantine_audit: QuarantineAudit::default(),
                metrics: SessionMetrics::default(),
            })
            .expect("save");

        let ir = ProjectGraphIR::empty(
            "demo".to_owned(),
            "L:/demo".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        store.save_last_ir(&ir).expect("save last_ir");

        // Write a corrupt session file alongside valid session and last_ir.
        fs::write(hub_cache.path().join("bad.json"), b"{not json").expect("corrupt");

        let mut reloaded = SessionStore::new_in_dir(hub_cache.path().to_path_buf());
        assert!(reloaded.contains(&id));
        assert_eq!(
            reloaded.load_last_ir().expect("last_ir").project_slug,
            "demo"
        );
        assert!(hub_cache.path().join("bad.json.corrupt").exists());
        assert!(!target_dir.path().join(".undocy").exists());
        assert_eq!(reloaded.invalidate_if_stale("py:app.py::Demo", "def456"), 1);
        assert!(!reloaded.contains(&id));
    }
}
