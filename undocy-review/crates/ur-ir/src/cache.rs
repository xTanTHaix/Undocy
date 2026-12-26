//! SHA-256 keyed atomic incremental cache for parsed [`UirModule`] records.
//!
//! Stores each module as a self-contained deterministic JSON envelope at
//! `<cache_dir>/<sha256(normalized_rel_path)>.json` using atomic rename writes.
//! Reads are strictly corrupt-tolerant: any I/O error, invalid UTF-8, bad JSON,
//! schema mismatch, path mismatch, or SHA-256 mismatch cleanly returns `None`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ur_core::{JsonValue, UirModule, normalize_rel_path, parse_json, to_json_string};
use ur_fs::{atomic_write_str, read_file_bounded, strip_utf8_bom};
use ur_sha256::sha256_str;

use crate::codec::{decode_module, encode_module};

/// Cache envelope schema version. Bump on any incompatible JSON layout change.
pub const CACHE_SCHEMA_VERSION: &str = "1";

/// Hard upper bound on a single cached module JSON file (128 MiB).
const MAX_CACHE_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Directory-backed atomic incremental cache for parsed [`UirModule`]s.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleCache {
    cache_dir: PathBuf,
}

impl ModuleCache {
    /// Creates a cache rooted at `cache_dir`.
    #[must_use]
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
        }
    }

    /// Returns the cache directory path.
    #[must_use]
    pub fn cache_dir(&self) -> &std::path::Path {
        &self.cache_dir
    }

    /// Returns the cache file path corresponding to `rel_path`.
    #[must_use]
    pub fn cache_path(&self, rel_path: &str) -> PathBuf {
        let normalized = normalize_rel_path(rel_path);
        let digest = sha256_str(&normalized);
        self.cache_dir.join(format!("{digest}.json"))
    }

    /// Loads a cached [`UirModule`] if present, valid, schema-matched, and SHA-256-matched.
    ///
    /// Returns `None` on missing files, oversized files, invalid UTF-8, truncated or
    /// malformed JSON, schema-version drift, path mismatch, or stale content hash.
    #[must_use]
    pub fn load_module(&self, rel_path: &str, expected_sha256: &str) -> Option<UirModule> {
        if expected_sha256.is_empty() {
            return None;
        }
        let normalized_rel = normalize_rel_path(rel_path);
        let path = self
            .cache_dir
            .join(format!("{}.json", sha256_str(&normalized_rel)));
        let raw_bytes = read_file_bounded(&path, MAX_CACHE_FILE_BYTES).ok()?;
        let (body, _) = strip_utf8_bom(&raw_bytes);
        let text = std::str::from_utf8(body).ok()?;
        let root = parse_json(text).ok()?;
        let obj = root.as_object()?;

        let schema = obj.get("schema_version")?.as_str()?;
        if schema != CACHE_SCHEMA_VERSION {
            return None;
        }
        let stored_sha = obj.get("sha256")?.as_str()?;
        if stored_sha != expected_sha256 {
            return None;
        }

        let module = decode_module(obj.get("module")?)?;
        if module.sha256 != expected_sha256 {
            return None;
        }
        if normalize_rel_path(&module.path) != normalized_rel {
            return None;
        }

        Some(module)
    }

    /// Serializes `module` deterministically and writes it atomically into the cache.
    ///
    /// # Errors
    ///
    /// Returns an error message if serialization fails or the atomic filesystem write fails.
    pub fn store_module(&self, module: &UirModule) -> Result<(), String> {
        let mut envelope = BTreeMap::new();
        envelope.insert(
            "schema_version".to_owned(),
            JsonValue::Str(CACHE_SCHEMA_VERSION.to_owned()),
        );
        envelope.insert("sha256".to_owned(), JsonValue::Str(module.sha256.clone()));
        envelope.insert("module".to_owned(), encode_module(module)?);

        let payload = to_json_string(&JsonValue::Object(envelope));
        let path = self.cache_path(&module.path);
        atomic_write_str(&path, &payload).map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use ur_core::{
        FileId, Language, NormalizedToken, ParseDiagnostic, ScopeKind, Severity, Span,
        SuppressionNote, SymId, TypeKind, UirFunction, UirImport, UirOp, UirParam, UirTypeDef,
    };

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "ur_ir_cache_{}_{}_{}",
                std::process::id(),
                seq,
                label
            ));
            fs::create_dir_all(&dir).expect("create temp cache dir");
            Self { path: dir }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn full_sample_module() -> UirModule {
        let s = Span {
            file: "src/all_ops.rs".to_owned(),
            start_byte: 10,
            end_byte: 42,
            start_line: 3,
            start_col: 5,
            end_line: 7,
            end_col: 12,
        };
        let note = SuppressionNote {
            kind: "allow".to_owned(),
            rules: vec!["SEC-001".to_owned(), "HYG-002".to_owned()],
            reason: Some("verified constant \"ok\"\nline2".to_owned()),
            span: s.clone(),
        };

        let mut ops = vec![
            UirOp::ScopeEnter {
                kind: ScopeKind::Module,
                depth: 0,
                label: Some("root".to_owned()),
                span: s.clone(),
            },
            UirOp::ScopeExit {
                kind: ScopeKind::Module,
                depth: 0,
                span: s.clone(),
            },
            UirOp::Assign {
                target: "x".to_owned(),
                value_expr: "1 + 2".to_owned(),
                source_vars: vec!["a".to_owned(), "b".to_owned()],
                is_decl: true,
                is_mut: true,
                span: s.clone(),
            },
            UirOp::Call {
                callee: "execute".to_owned(),
                receiver: Some("client".to_owned()),
                args: vec!["q".to_owned()],
                kwargs: vec![("timeout".to_owned(), "30".to_owned())],
                result_var: Some("res".to_owned()),
                is_method: true,
                span: s.clone(),
            },
            UirOp::Return {
                expr: Some("res".to_owned()),
                span: s.clone(),
            },
            UirOp::Raise {
                exception_type: Some("RuntimeError".to_owned()),
                expr: Some("msg".to_owned()),
                span: s.clone(),
            },
            UirOp::Await {
                expr: "fut".to_owned(),
                result_var: Some("val".to_owned()),
                span: s.clone(),
            },
            UirOp::LockAcquire {
                target: "mutex".to_owned(),
                lock_kind: "Mutex".to_owned(),
                guard_var: Some("guard".to_owned()),
                span: s.clone(),
            },
            UirOp::LockRelease {
                target: "mutex".to_owned(),
                span: s.clone(),
            },
            UirOp::ResourceAcquire {
                target: "file".to_owned(),
                kind: "File".to_owned(),
                var: Some("fh".to_owned()),
                scoped: true,
                span: s.clone(),
            },
            UirOp::ResourceRelease {
                target: "file".to_owned(),
                span: s.clone(),
            },
            UirOp::BinOp {
                op: "+".to_owned(),
                lhs: "x".to_owned(),
                rhs: "y".to_owned(),
                result_var: Some("sum".to_owned()),
                span: s.clone(),
            },
            UirOp::Index {
                target: "arr".to_owned(),
                index: "0".to_owned(),
                result_var: Some("first".to_owned()),
                span: s.clone(),
            },
            UirOp::BranchCond {
                kind: "if".to_owned(),
                cond: "a && b".to_owned(),
                is_guard: true,
                span: s.clone(),
            },
            UirOp::Compare {
                op: "==".to_owned(),
                lhs: "a".to_owned(),
                rhs: "b".to_owned(),
                span: s.clone(),
            },
            UirOp::UnwrapOrDeref {
                kind: "unwrap".to_owned(),
                target: "opt".to_owned(),
                span: s.clone(),
            },
            UirOp::ExceptHandler {
                exception_types: vec!["KeyError".to_owned()],
                binding: Some("e".to_owned()),
                is_bare: false,
                is_swallowed: true,
                span: s.clone(),
            },
            UirOp::UnsafeOp {
                kind: "raw_ptr".to_owned(),
                detail: "*const u8".to_owned(),
                span: s.clone(),
            },
            UirOp::GlobalMut {
                target: "COUNTER".to_owned(),
                kind: "static_mut".to_owned(),
                span: s.clone(),
            },
            UirOp::SpawnTask {
                callee: "worker".to_owned(),
                detached: true,
                span: s.clone(),
            },
            UirOp::Assert {
                cond: "x > 0".to_owned(),
                message: Some("must be positive".to_owned()),
                is_test_assert: true,
                span: s.clone(),
            },
            UirOp::Suppression { note: note.clone() },
            UirOp::StringLit {
                value: "hello\t\"world\"\n😀".to_owned(),
                is_format: true,
                is_raw: false,
                span: s.clone(),
            },
        ];

        // Cover every ScopeKind variant explicitly.
        let all_scopes = [
            ScopeKind::Module,
            ScopeKind::Function,
            ScopeKind::Class,
            ScopeKind::Struct,
            ScopeKind::Impl,
            ScopeKind::Trait,
            ScopeKind::Block,
            ScopeKind::If,
            ScopeKind::Else,
            ScopeKind::Loop,
            ScopeKind::Match,
            ScopeKind::Try,
            ScopeKind::Except,
            ScopeKind::Finally,
            ScopeKind::With,
            ScopeKind::Unsafe,
            ScopeKind::Closure,
        ];
        for (i, kind) in all_scopes.into_iter().enumerate() {
            ops.push(UirOp::ScopeEnter {
                kind,
                depth: i as u32,
                label: None,
                span: s.clone(),
            });
        }

        let params = vec![
            UirParam {
                name: "a".to_owned(),
                type_hint: Some(TypeKind::Named("Foo".to_owned())),
                default_value: None,
                is_mut: false,
                is_self: true,
                is_variadic: false,
                span: s.clone(),
            },
            UirParam {
                name: "b".to_owned(),
                type_hint: Some(TypeKind::Optional("Bar".to_owned())),
                default_value: Some("None".to_owned()),
                is_mut: true,
                is_self: false,
                is_variadic: false,
                span: s.clone(),
            },
            UirParam {
                name: "c".to_owned(),
                type_hint: Some(TypeKind::Result("i32".to_owned())),
                default_value: None,
                is_mut: false,
                is_self: false,
                is_variadic: false,
                span: s.clone(),
            },
            UirParam {
                name: "d".to_owned(),
                type_hint: Some(TypeKind::Collection("Vec<u8>".to_owned())),
                default_value: None,
                is_mut: false,
                is_self: false,
                is_variadic: true,
                span: s.clone(),
            },
            UirParam {
                name: "e".to_owned(),
                type_hint: Some(TypeKind::Tuple(vec!["i32".to_owned(), "String".to_owned()])),
                default_value: None,
                is_mut: false,
                is_self: false,
                is_variadic: false,
                span: s.clone(),
            },
            UirParam {
                name: "f".to_owned(),
                type_hint: Some(TypeKind::Primitive("bool".to_owned())),
                default_value: None,
                is_mut: false,
                is_self: false,
                is_variadic: false,
                span: s.clone(),
            },
            UirParam {
                name: "g".to_owned(),
                type_hint: Some(TypeKind::Reference {
                    mutable: true,
                    target: "str".to_owned(),
                }),
                default_value: None,
                is_mut: false,
                is_self: false,
                is_variadic: false,
                span: s.clone(),
            },
            UirParam {
                name: "h".to_owned(),
                type_hint: Some(TypeKind::Unknown),
                default_value: None,
                is_mut: false,
                is_self: false,
                is_variadic: false,
                span: s.clone(),
            },
        ];

        UirModule {
            file_id: FileId(7),
            path: "src/all_ops.rs".to_owned(),
            language: Language::Rust,
            sha256: ur_sha256::sha256_str("payload"),
            sloc: 120,
            blank_lines: 14,
            comment_lines: 9,
            imports: vec![UirImport {
                raw: "use std::collections::BTreeMap as Map;".to_owned(),
                module: "std::collections".to_owned(),
                items: vec!["BTreeMap".to_owned()],
                alias: Some("Map".to_owned()),
                is_wildcard: false,
                is_relative: false,
                span: s.clone(),
            }],
            type_defs: vec![UirTypeDef {
                name: "Engine".to_owned(),
                qualified_name: "all_ops::Engine".to_owned(),
                sym_id: SymId(4),
                kind: "struct".to_owned(),
                bases: vec!["Base".to_owned()],
                fields: vec!["state".to_owned()],
                methods: vec!["run".to_owned()],
                decorators: vec!["derive(Debug)".to_owned()],
                is_public: true,
                span: s.clone(),
            }],
            functions: vec![UirFunction {
                name: "run".to_owned(),
                qualified_name: "all_ops::Engine::run".to_owned(),
                sym_id: SymId(5),
                file: "src/all_ops.rs".to_owned(),
                language: Language::Python,
                span: s.clone(),
                params,
                return_type: Some(TypeKind::Result("()".to_owned())),
                is_async: true,
                is_public: true,
                is_test: false,
                is_method: true,
                parent_type: Some("Engine".to_owned()),
                decorators: vec!["inline".to_owned()],
                cognitive_complexity: 12,
                cyclomatic_complexity: 8,
                max_nesting_depth: 3,
                sloc: 45,
                op_start: 0,
                op_end: ops.len(),
                has_docstring: true,
                body_hash: ur_sha256::sha256_str("body"),
            }],
            ops,
            suppressions: vec![note],
            diagnostics: vec![
                ParseDiagnostic {
                    file: "src/all_ops.rs".to_owned(),
                    span: s.clone(),
                    severity: Severity::Info,
                    message: "info".to_owned(),
                    code: "D0".to_owned(),
                },
                ParseDiagnostic {
                    file: "src/all_ops.rs".to_owned(),
                    span: s.clone(),
                    severity: Severity::Low,
                    message: "low".to_owned(),
                    code: "D1".to_owned(),
                },
                ParseDiagnostic {
                    file: "src/all_ops.rs".to_owned(),
                    span: s.clone(),
                    severity: Severity::Medium,
                    message: "med".to_owned(),
                    code: "D2".to_owned(),
                },
                ParseDiagnostic {
                    file: "src/all_ops.rs".to_owned(),
                    span: s.clone(),
                    severity: Severity::High,
                    message: "high".to_owned(),
                    code: "D3".to_owned(),
                },
                ParseDiagnostic {
                    file: "src/all_ops.rs".to_owned(),
                    span: s.clone(),
                    severity: Severity::Critical,
                    message: "crit".to_owned(),
                    code: "D4".to_owned(),
                },
            ],
            tokens: vec![NormalizedToken {
                token: "$ID0".to_owned(),
                span: s,
            }],
            max_nesting_depth: 16,
        }
    }

    #[test]
    fn module_cache_round_trips_all_variants_losslessly() {
        let dir = TempDirGuard::new("roundtrip");
        let cache = ModuleCache::new(&dir.path);
        let original = full_sample_module();

        cache.store_module(&original).expect("store full module");
        let loaded = cache
            .load_module(&original.path, &original.sha256)
            .expect("load full module");
        assert_eq!(loaded, original);

        // Windows backslash lookup resolves to the same normalized cache entry.
        let loaded_win = cache
            .load_module(r"src\all_ops.rs", &original.sha256)
            .expect("load with backslash path");
        assert_eq!(loaded_win, original);
    }

    #[test]
    fn module_cache_invalidates_stale_schema_corrupt_and_truncated_entries() {
        let dir = TempDirGuard::new("corrupt");
        let cache = ModuleCache::new(&dir.path);
        let original = full_sample_module();
        let path = cache.cache_path(&original.path);

        // Missing file.
        assert_eq!(cache.load_module(&original.path, &original.sha256), None);

        cache.store_module(&original).expect("store module");

        // Stale SHA-256 and empty expected SHA-256.
        assert_eq!(cache.load_module(&original.path, "deadbeef"), None);
        assert_eq!(cache.load_module(&original.path, ""), None);

        // Truncated JSON file (byte-level slice so multi-byte UTF-8 cannot panic the test).
        let valid_json = fs::read_to_string(&path).expect("read stored json");
        let half = valid_json.len() / 2;
        fs::write(&path, &valid_json.as_bytes()[..half]).expect("write truncated json");
        assert_eq!(cache.load_module(&original.path, &original.sha256), None);

        // Wrong field type inside otherwise valid JSON envelope.
        let bad_field = valid_json.replacen("\"sloc\":120", "\"sloc\":\"not_a_num\"", 1);
        fs::write(&path, bad_field).expect("write wrong-type field json");
        assert_eq!(cache.load_module(&original.path, &original.sha256), None);

        // Unknown UirOp tag.
        let bad_op_tag = valid_json.replacen("\"tag\":\"return\"", "\"tag\":\"bogus\"", 1);
        fs::write(&path, bad_op_tag).expect("write bad op tag json");
        assert_eq!(cache.load_module(&original.path, &original.sha256), None);

        // Malformed kwargs pair length.
        let bad_kwargs = valid_json.replacen(r#"[["timeout","30"]]"#, r#"[["timeout"]]"#, 1);
        fs::write(&path, bad_kwargs).expect("write bad kwargs json");
        assert_eq!(cache.load_module(&original.path, &original.sha256), None);

        // Corrupt JSON syntax.
        fs::write(&path, "{not valid json").expect("write corrupt json");
        assert_eq!(cache.load_module(&original.path, &original.sha256), None);

        // Invalid UTF-8 bytes.
        fs::write(&path, [0xffu8, 0xfe, 0x00]).expect("write invalid utf8");
        assert_eq!(cache.load_module(&original.path, &original.sha256), None);

        // Wrong schema version.
        let wrong_schema = valid_json.replacen(
            &format!("\"schema_version\":\"{CACHE_SCHEMA_VERSION}\""),
            "\"schema_version\":\"999\"",
            1,
        );
        fs::write(&path, wrong_schema).expect("write wrong schema json");
        assert_eq!(cache.load_module(&original.path, &original.sha256), None);

        // Path mismatch (swapped cache file).
        let wrong_path = cache.cache_path("src/other.rs");
        fs::write(&wrong_path, &valid_json).expect("write swapped entry");
        assert_eq!(cache.load_module("src/other.rs", &original.sha256), None);

        // Valid overwrite restores loading cleanly and leaves no temp files.
        cache.store_module(&original).expect("restore module");
        assert!(
            cache
                .load_module(&original.path, &original.sha256)
                .is_some()
        );
        for entry in fs::read_dir(&dir.path).expect("read cache dir") {
            let name = entry.expect("dir entry").file_name();
            assert!(!name.to_string_lossy().ends_with(".tmp"));
        }
    }
}
