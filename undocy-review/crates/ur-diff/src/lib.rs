//! Unified diff parsing, deterministic SHA-256 manifest diffing, and git churn
//! hotspot analysis for Undocy Review.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod hotspots;
mod manifest;
mod path_util;
mod unified;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use hotspots::{ChurnStats, collect_git_churn, compute_hotspots, parse_git_numstat};
pub use manifest::{
    MANIFEST_SCHEMA_VERSION, build_manifest, diff_manifests, load_manifest, save_manifest,
    save_manifest_redacted,
};
pub use unified::parse_unified_diff;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ur_core::types::{DiffChange, DiffChangeKind, ManifestEntry, ReviewManifest};
    use ur_fs::WalkOptions;
    use ur_sha256::sha256_str;

    use super::*;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn create(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let name = format!("ur_diff_test_{}_{}_{}", std::process::id(), seq, label);
            let path = std::env::temp_dir().join(name);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn write(&self, rel: &str, contents: &str) {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent dirs");
            }
            fs::write(full, contents).expect("write test fixture file");
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn crate_version_is_populated() {
        assert!(!CRATE_VERSION.is_empty());
    }

    #[test]
    fn parse_unified_diff_added_modified_deleted_and_sorted() {
        let diff = "\
diff --git a/src/zebra.rs b/src/zebra.rs
index 1111111..2222222 100644
--- a/src/zebra.rs
+++ b/src/zebra.rs
@@ -1,2 +1,3 @@
 fn z() {}
+fn added_line() {}
 fn end() {}
@@ -10,2 +11,3 @@ fn tail() {
 let a = 1;
-let b = 2;
+let b = 3;
+let c = 4;
diff --git a/src/alpha.rs b/src/alpha.rs
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/src/alpha.rs
@@ -0,0 +1,2 @@
+pub fn alpha() {}
+pub fn beta() {}
diff --git a/src/gone.rs b/src/gone.rs
deleted file mode 100644
index 4444444..0000000
--- a/src/gone.rs
+++ /dev/null
@@ -1,2 +0,0 @@
-fn old_one() {}
-fn old_two() {}
";

        let changes = parse_unified_diff(diff);
        assert_eq!(
            changes,
            vec![
                DiffChange {
                    path: "src/alpha.rs".to_owned(),
                    kind: DiffChangeKind::Added,
                    changed_lines: vec![1, 2],
                },
                DiffChange {
                    path: "src/gone.rs".to_owned(),
                    kind: DiffChangeKind::Deleted,
                    changed_lines: vec![],
                },
                DiffChange {
                    path: "src/zebra.rs".to_owned(),
                    kind: DiffChangeKind::Modified,
                    changed_lines: vec![2, 12, 13],
                },
            ]
        );
    }

    #[test]
    fn parse_unified_diff_handles_crlf_plus_plus_lines_and_backslashes() {
        let diff = concat!(
            "\u{feff}",
            "--- a\\src\\win.rs\t2026-01-01 00:00:00 +0000\r\n",
            "+++ b\\src\\win.rs\t2026-01-02 00:00:00 +0000\r\n",
            "@@ -1,2 +1,3 @@\r\n",
            "--- old_comment\r\n",
            "+++ new_comment\r\n",
            " keep();\r\n",
            "+++extra();\r\n",
            "\\ No newline at end of file\r\n",
            "--- a/src/other.rs\r\n",
            "+++ b/src/other.rs\r\n",
            "@@ -5 +5 @@\r\n",
            "-old();\r\n",
            "+new();\r\n",
        );

        let changes = parse_unified_diff(diff);
        assert_eq!(
            changes,
            vec![
                DiffChange {
                    path: "src/other.rs".to_owned(),
                    kind: DiffChangeKind::Modified,
                    changed_lines: vec![5],
                },
                DiffChange {
                    path: "src/win.rs".to_owned(),
                    kind: DiffChangeKind::Modified,
                    changed_lines: vec![1, 3],
                },
            ]
        );
    }

    #[test]
    fn parse_unified_diff_handles_empty_added_file_and_quoted_spaces() {
        let diff = "\
diff --git \"a/dir/my file.rs\" \"b/dir/my file.rs\"
new file mode 100644
index 0000000..e69de29
";
        let changes = parse_unified_diff(diff);
        assert_eq!(
            changes,
            vec![DiffChange {
                path: "dir/my file.rs".to_owned(),
                kind: DiffChangeKind::Added,
                changed_lines: vec![],
            }]
        );
    }

    #[test]
    fn parse_unified_diff_handles_rename_and_multiple_patches_same_file() {
        let diff = "\
diff --git a/src/old.rs b/src/new.rs
similarity index 90%
rename from src/old.rs
rename to src/new.rs
--- a/src/old.rs
+++ b/src/new.rs
@@ -1 +1 @@
-a
+b
diff --git a/src/new.rs b/src/new.rs
--- a/src/new.rs
+++ b/src/new.rs
@@ -4 +4,2 @@
 c
+d
";
        let changes = parse_unified_diff(diff);
        assert_eq!(
            changes,
            vec![DiffChange {
                path: "src/new.rs".to_owned(),
                kind: DiffChangeKind::Modified,
                changed_lines: vec![1, 5],
            }]
        );
    }

    #[test]
    fn parse_unified_diff_empty_and_no_dev_null_false_positives() {
        assert!(parse_unified_diff("").is_empty());
        assert!(parse_unified_diff("random log text\nno diff here\n").is_empty());
        // Mode-only diff without hunks or add/delete markers emits nothing.
        let mode_only = "diff --git a/script.py b/script.py\nold mode 100644\nnew mode 100755\n";
        assert!(parse_unified_diff(mode_only).is_empty());
    }

    #[test]
    fn manifest_build_save_load_roundtrip_and_diff() {
        let repo = TempDirGuard::create("manifest");
        let base_lib = "\u{feff}pub fn one() -> u32 {\r\n\r\n    1\r\n}\r\n";
        let keep_py = "def keep():\n    return 42\n\n";
        let remove_rs = "pub fn gone() {}\n";

        repo.write("src/lib.rs", base_lib);
        repo.write("scripts/keep.py", keep_py);
        repo.write("src/remove.rs", remove_rs);
        repo.write("ignored.txt", "not scanned\n");

        let opts = WalkOptions::default();
        let base = build_manifest(repo.path(), &opts).expect("build base manifest");
        assert_eq!(base.schema_version, MANIFEST_SCHEMA_VERSION);
        assert_eq!(base.entries.len(), 3);

        let lib_entry = base.entries.get("src/lib.rs").expect("src/lib.rs present");
        assert_eq!(lib_entry.sha256, sha256_str(base_lib));
        assert_eq!(lib_entry.size_bytes, base_lib.len() as u64);
        assert_eq!(lib_entry.sloc, 3);

        let keep_entry = base
            .entries
            .get("scripts/keep.py")
            .expect("scripts/keep.py present");
        assert_eq!(keep_entry.sloc, 2);

        let manifest_path = repo.path().join("out").join("base_manifest.json");
        save_manifest(&manifest_path, &base).expect("save manifest");
        let loaded = load_manifest(&manifest_path).expect("load manifest");
        assert_eq!(loaded, base);

        // Mutate repo for head manifest: modify src/lib.rs, delete src/remove.rs, add src/added.rs.
        repo.write("src/lib.rs", "pub fn one() -> u32 {\n    2\n}\n");
        fs::remove_file(repo.path().join("src/remove.rs")).expect("remove file");
        repo.write("src/added.rs", "pub fn added() {}\n");

        let head = build_manifest(repo.path(), &opts).expect("build head manifest");
        let diffs = diff_manifests(&loaded, &head);
        assert_eq!(
            diffs,
            vec![
                DiffChange {
                    path: "src/added.rs".to_owned(),
                    kind: DiffChangeKind::Added,
                    changed_lines: vec![],
                },
                DiffChange {
                    path: "src/lib.rs".to_owned(),
                    kind: DiffChangeKind::Modified,
                    changed_lines: vec![],
                },
                DiffChange {
                    path: "src/remove.rs".to_owned(),
                    kind: DiffChangeKind::Deleted,
                    changed_lines: vec![],
                },
            ]
        );
    }

    #[test]
    fn manifest_bom_only_line_is_not_counted_as_sloc() {
        let repo = TempDirGuard::create("manifest_bom_blank");
        repo.write("src/only_bom.rs", "\u{feff}\r\n   \t\r\n");
        let manifest =
            build_manifest(repo.path(), &WalkOptions::default()).expect("build manifest");
        let entry = manifest
            .entries
            .get("src/only_bom.rs")
            .expect("entry present");
        assert_eq!(entry.sloc, 0);
    }

    #[test]
    fn load_manifest_rejects_bad_schema_and_mismatched_key() {
        let dir = TempDirGuard::create("manifest_invalid");
        let bad_schema = dir.path().join("bad_schema.json");
        fs::write(&bad_schema, r#"{"schema_version":"99","entries":{}}"#)
            .expect("write bad schema");
        let err = load_manifest(&bad_schema).expect_err("must reject unknown schema");
        assert!(err.contains("schema_version"));

        let bad_key = dir.path().join("bad_key.json");
        fs::write(
            &bad_key,
            r#"{"schema_version":"1","entries":{"a.rs":{"rel_path":"b.rs","sha256":"abc","size_bytes":1,"sloc":1}}}"#,
        )
        .expect("write bad key");
        let err = load_manifest(&bad_key).expect_err("must reject mismatched rel_path");
        assert!(err.contains("does not match"));

        // Verify diff_manifests handles synthetic unchanged entries cleanly.
        let mut entries = BTreeMap::new();
        entries.insert(
            "a.rs".to_owned(),
            ManifestEntry {
                rel_path: "a.rs".to_owned(),
                sha256: "abc".to_owned(),
                size_bytes: 10,
                sloc: 1,
            },
        );
        let m = ReviewManifest {
            schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
            entries,
        };
        assert!(diff_manifests(&m, &m).is_empty());
    }

    #[test]
    fn parse_git_numstat_handles_commits_binary_renames_backslashes_and_duplicates() {
        let log = "\
COMMIT:aaaa1111\r
10\t2\tsrc\\lib.rs\r
-\t-\tassets/logo.png\r
5\t1\tsrc/lib.rs\r
3\t4\tsrc/{old => new}/mod.rs\r
2\t0\tsrc/{sub => }/flat.rs\r
COMMIT:bbbb2222\r
7\t3\tsrc/lib.rs\r
1\t1\tlegacy/a.py => modern/b.py\r
4\t0\t\"dir/space file.rs\"\r
";
        let stats = parse_git_numstat(log);

        assert!(!stats.contains_key("assets/logo.png"));
        assert_eq!(
            stats.get("src/lib.rs"),
            Some(&ChurnStats {
                commit_frequency: 2,
                churn_lines: 28,
            })
        );
        assert_eq!(
            stats.get("src/new/mod.rs"),
            Some(&ChurnStats {
                commit_frequency: 1,
                churn_lines: 7,
            })
        );
        assert_eq!(
            stats.get("src/flat.rs"),
            Some(&ChurnStats {
                commit_frequency: 1,
                churn_lines: 2,
            })
        );
        assert_eq!(
            stats.get("modern/b.py"),
            Some(&ChurnStats {
                commit_frequency: 1,
                churn_lines: 2,
            })
        );
        assert_eq!(
            stats.get("dir/space file.rs"),
            Some(&ChurnStats {
                commit_frequency: 1,
                churn_lines: 4,
            })
        );
    }

    #[test]
    fn collect_git_churn_degrades_gracefully_without_git_dir() {
        let dir = TempDirGuard::create("no_git");
        dir.write("src/lib.rs", "pub fn demo() {}\n");

        let (stats, note) = collect_git_churn(dir.path(), 100);
        assert!(stats.is_empty());
        let msg = note.expect("expected degradation diagnostic note");
        assert!(msg.contains(".git"));
    }

    #[test]
    fn compute_hotspots_ranks_deterministically_and_stays_honest_without_git() {
        let dir = TempDirGuard::create("hotspots_no_git");
        let mut complexity = BTreeMap::new();
        complexity.insert("src/z_tie.rs".to_owned(), (15, 100));
        complexity.insert("src/a_tie.rs".to_owned(), (15, 80));
        complexity.insert("src/high.rs".to_owned(), (40, 200));
        complexity.insert("src/low.rs".to_owned(), (3, 20));

        let (hotspots, note) = compute_hotspots(dir.path(), &complexity, 50);
        assert!(note.is_some());
        assert_eq!(hotspots.len(), 4);

        let ordered_files: Vec<&str> = hotspots.iter().map(|h| h.file.as_str()).collect();
        assert_eq!(
            ordered_files,
            vec!["src/high.rs", "src/a_tie.rs", "src/z_tie.rs", "src/low.rs"]
        );

        for entry in &hotspots {
            assert_eq!(entry.commit_frequency, 0);
            assert_eq!(entry.churn_lines, 0);
            assert_eq!(entry.hotspot_index, 0);
        }
    }

    #[test]
    fn rank_hotspots_orders_by_index_complexity_churn_then_file() {
        let mut complexity = BTreeMap::new();
        complexity.insert("src/hot.rs".to_owned(), (10, 100)); // 5 * 10 = 50
        complexity.insert("src/tie_high_churn.rs".to_owned(), (10, 50)); // 2 * 10 = 20, churn 90
        complexity.insert("src/tie_low_churn.rs".to_owned(), (10, 50)); // 2 * 10 = 20, churn 10
        complexity.insert("src/tie_more_complex.rs".to_owned(), (20, 50)); // 1 * 20 = 20, cx 20
        complexity.insert("src/a_equal.rs".to_owned(), (10, 50)); // 2 * 10 = 20, churn 10
        complexity.insert("src/zero.rs".to_owned(), (5, 20)); // 0 * 5 = 0

        let mut churn = BTreeMap::new();
        churn.insert(
            "src/hot.rs".to_owned(),
            ChurnStats {
                commit_frequency: 5,
                churn_lines: 120,
            },
        );
        churn.insert(
            "src/tie_high_churn.rs".to_owned(),
            ChurnStats {
                commit_frequency: 2,
                churn_lines: 90,
            },
        );
        churn.insert(
            "src/tie_low_churn.rs".to_owned(),
            ChurnStats {
                commit_frequency: 2,
                churn_lines: 10,
            },
        );
        churn.insert(
            "src/tie_more_complex.rs".to_owned(),
            ChurnStats {
                commit_frequency: 1,
                churn_lines: 5,
            },
        );
        churn.insert(
            "src/a_equal.rs".to_owned(),
            ChurnStats {
                commit_frequency: 2,
                churn_lines: 10,
            },
        );

        let ranked = hotspots::rank_hotspots(&complexity, &churn);
        let order: Vec<&str> = ranked.iter().map(|h| h.file.as_str()).collect();
        assert_eq!(
            order,
            vec![
                "src/hot.rs",
                "src/tie_more_complex.rs",
                "src/tie_high_churn.rs",
                "src/a_equal.rs",
                "src/tie_low_churn.rs",
                "src/zero.rs",
            ]
        );
        assert_eq!(ranked[0].hotspot_index, 50);
        assert_eq!(ranked[5].commit_frequency, 0);
    }

    #[test]
    fn unquote_git_path_decodes_octal_utf8_and_escapes() {
        let decoded = path_util::unquote_git_path("\"src/caf\\303\\251 \\\"a\\\"\\\\b.rs\"");
        assert_eq!(decoded, "src/café \"a\"\\b.rs");
    }

    #[test]
    fn save_manifest_redacts_secret_filenames_preserving_dir_and_ext() {
        let dir = TempDirGuard::create("manifest_redact");
        let canary = format!("{}{}", "sk-", "fileNameSecret9988776655AbCd");
        let raw_rel = format!("src/mod_{canary}.py");
        let mut entries = BTreeMap::new();
        entries.insert(
            raw_rel.clone(),
            ManifestEntry {
                rel_path: raw_rel.clone(),
                sha256: "a".repeat(64),
                size_bytes: 12,
                sloc: 1,
            },
        );
        let manifest = ReviewManifest {
            schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
            entries,
        };
        let path = dir.path().join("review_manifest.json");
        save_manifest(&path, &manifest).expect("save redacted manifest");
        let text = fs::read_to_string(&path).expect("read manifest text");
        assert!(!text.contains(&canary), "raw canary leaked into manifest");
        let expected_path = ur_redact::redact_path(&raw_rel, &ur_core::RedactionConfig::default());
        assert!(expected_path.starts_with("src/mod_[REDACTED:len="));
        assert!(expected_path.ends_with(".py"));
        assert!(text.contains(&expected_path));

        let loaded = load_manifest(&path).expect("redacted manifest stays loadable");
        assert!(loaded.entries.contains_key(&expected_path));
    }
}
