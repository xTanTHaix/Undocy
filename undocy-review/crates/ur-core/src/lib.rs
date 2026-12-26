//! Core types, flat UIR arena, strict JSON/TOML codecs, deterministic PRNG,
//! and pure-Rust utilities for `undocy-review`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

pub mod config;
pub mod json;
pub mod rng;
pub mod types;
pub mod uir;
pub mod util;

pub use config::{
    CloneConfig, ConfigError, CriticalCaps, LayerConfig, LimitsConfig, PatternRule,
    RedactionConfig, ReviewConfig, ScoringConfig, ScoringLambdas, ScoringWeights,
    load_config_from_file, parse_toml_config,
};
pub use json::{
    JsonError, JsonValue, MAX_JSON_DEPTH, escape_json_string, parse_json, to_json_html_safe,
    to_json_pretty, to_json_string,
};
pub use rng::Xoshiro256PlusPlus;
pub use types::{
    CloneCluster, CloneMember, CutEdge, DiffChange, DiffChangeKind, DossierEntry, EffectFlags,
    EffectSummary, FileId, Finding, FunctionEffect, GraphCycle, GraphSummary, HotspotEntry,
    Language, LayerViolation, ManifestEntry, NormalizedToken, Pillar, PillarScore, PocWitness,
    ProveItem, ProveReport, ProveStatus, ReviewManifest, SanitizerMask, Severity, Span, SymId,
    TaintLevel, TaintStep, TaintTrace, Verdict, VerdictLabel, WhatIfResult,
};
pub use uir::{
    LiteralValue, ParseDiagnostic, ScopeKind, SuppressionNote, TypeKind, UirFunction, UirImport,
    UirModule, UirOp, UirParam, UirTypeDef, WorkspaceIr,
};
pub use util::{
    current_timestamp_rfc3339, extract_snippet, glob_match, is_test_path, normalize_rel_path,
};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn language_severity_pillar_and_verdict_helpers() {
        assert_eq!(Language::from_extension("rs"), Some(Language::Rust));
        assert_eq!(Language::from_extension(".PYI"), Some(Language::Python));
        assert_eq!(Language::from_extension("js"), None);
        assert_eq!(Language::Rust.as_str(), "rust");
        assert_eq!(Language::Python.as_str(), "python");

        assert_eq!(
            Severity::from_str_loose(" CRITICAL "),
            Some(Severity::Critical)
        );
        assert_eq!(Severity::from_str_loose("med"), Some(Severity::Medium));
        assert_eq!(Severity::Info.rank(), 0);
        assert_eq!(Severity::Critical.rank(), 4);
        assert_eq!(Severity::Info.penalty_points(), 0.5);
        assert_eq!(Severity::Low.penalty_points(), 1.5);
        assert_eq!(Severity::Medium.penalty_points(), 4.0);
        assert_eq!(Severity::High.penalty_points(), 10.0);
        assert_eq!(Severity::Critical.penalty_points(), 20.0);

        assert_eq!(Pillar::ALL.len(), 5);
        for pillar in Pillar::ALL {
            assert_eq!(Pillar::from_str_loose(pillar.as_str()), Some(pillar));
        }

        assert_eq!(VerdictLabel::Approve.exit_code(), 0);
        assert_eq!(VerdictLabel::ApproveWithNotes.exit_code(), 0);
        assert_eq!(VerdictLabel::RequestChanges.exit_code(), 1);
        assert_eq!(VerdictLabel::Block.exit_code(), 2);
    }

    #[test]
    fn taint_level_and_sanitizer_mask_algebra() {
        assert_eq!(
            TaintLevel::Clean.join(TaintLevel::Validated),
            TaintLevel::Validated
        );
        assert_eq!(
            TaintLevel::Tainted.join(TaintLevel::Ambiguous),
            TaintLevel::Tainted
        );
        assert_eq!(
            TaintLevel::Ambiguous.join(TaintLevel::Ambiguous),
            TaintLevel::Ambiguous
        );

        let sql_html = SanitizerMask::SQL_PARAM.union(SanitizerMask::HTML_ESC);
        assert!(sql_html.contains(SanitizerMask::SQL_PARAM));
        assert!(sql_html.contains(SanitizerMask::HTML_ESC));
        assert!(!sql_html.contains(SanitizerMask::SHELL_ESC));
        assert_eq!(
            sql_html.intersect(SanitizerMask::HTML_ESC),
            SanitizerMask::HTML_ESC
        );
        assert!(SanitizerMask::NONE.is_empty());
        assert_eq!(sql_html.names(), vec!["SQL_PARAM", "HTML_ESC"]);

        let mut flags = EffectFlags::NONE;
        flags.insert(EffectFlags::IS_ASYNC);
        flags.insert(EffectFlags::ACQUIRES_LOCK);
        assert!(flags.has(EffectFlags::IS_ASYNC));
        assert!(!flags.has(EffectFlags::UNSAFE_BLOCK));
        assert_eq!(flags.names(), vec!["IS_ASYNC", "ACQUIRES_LOCK"]);
    }

    #[test]
    fn flat_uir_supports_deep_nesting_without_stack_overflow() {
        let depth: u32 = 10_000;
        let mut ops = Vec::with_capacity((depth as usize) * 2 + 1);
        let span = Span::synthetic("deep.rs", 1);
        for d in 0..depth {
            ops.push(UirOp::ScopeEnter {
                kind: ScopeKind::Block,
                depth: d,
                label: None,
                span: span.clone(),
            });
        }
        ops.push(UirOp::Return {
            expr: Some("0".to_string()),
            span: span.clone(),
        });
        for d in (0..depth).rev() {
            ops.push(UirOp::ScopeExit {
                kind: ScopeKind::Block,
                depth: d,
                span: span.clone(),
            });
        }

        let func = UirFunction {
            name: "deep".to_string(),
            qualified_name: "deep::deep".to_string(),
            sym_id: SymId(1),
            file: "deep.rs".to_string(),
            language: Language::Rust,
            span,
            params: Vec::new(),
            return_type: Some(TypeKind::Primitive("i32".to_string())),
            is_async: false,
            is_public: true,
            is_test: false,
            is_method: false,
            parent_type: None,
            decorators: Vec::new(),
            cognitive_complexity: depth,
            cyclomatic_complexity: 1,
            max_nesting_depth: depth,
            sloc: 1,
            op_start: 0,
            op_end: ops.len(),
            has_docstring: false,
            body_hash: "abc".to_string(),
        };

        let module = UirModule {
            file_id: FileId(1),
            path: "deep.rs".to_string(),
            language: Language::Rust,
            sha256: "0".repeat(64),
            sloc: 10,
            blank_lines: 0,
            comment_lines: 0,
            imports: Vec::new(),
            type_defs: Vec::new(),
            functions: vec![func.clone()],
            ops,
            suppressions: Vec::new(),
            diagnostics: Vec::new(),
            tokens: Vec::new(),
            max_nesting_depth: depth,
        };
        assert_eq!(module.function_ops(&func).len(), 20_001);

        let mut ws = WorkspaceIr::new(".");
        ws.insert_module(module.clone());
        assert_eq!(ws.total_files, 1);
        assert_eq!(ws.total_sloc, 10);
        // Re-inserting same path replaces without double counting.
        ws.insert_module(module);
        assert_eq!(ws.total_files, 1);
        assert_eq!(ws.total_sloc, 10);
    }

    #[test]
    fn json_round_trip_and_deterministic_ordering() {
        let mut inner = BTreeMap::new();
        inner.insert("zeta".to_string(), JsonValue::Float(1.5));
        inner.insert(
            "alpha".to_string(),
            JsonValue::Array(vec![
                JsonValue::Null,
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Int(-42),
                JsonValue::Float(1.0),
                JsonValue::Str("line1\n\"quoted\"\t\\slash".to_string()),
            ]),
        );
        let val = JsonValue::Object(inner);

        let compact = to_json_string(&val);
        assert_eq!(
            compact,
            r#"{"alpha":[null,true,false,-42,1.0,"line1\n\"quoted\"\t\\slash"],"zeta":1.5}"#
        );
        let parsed = parse_json(&compact).expect("compact JSON must parse");
        assert_eq!(parsed, val);

        let pretty = to_json_pretty(&val);
        assert!(pretty.contains("\n  \"alpha\": ["));
        let reparsed = parse_json(&pretty).expect("pretty JSON must parse");
        assert_eq!(reparsed, val);
    }

    #[test]
    fn json_unicode_escapes_and_surrogate_pairs() {
        let parsed = parse_json(r#"{"emoji":"\uD83D\uDE00","bmp":"\u00e9","slash":"\/"}"#)
            .expect("valid unicode escapes");
        assert_eq!(parsed.get("emoji").and_then(JsonValue::as_str), Some("😀"));
        assert_eq!(parsed.get("bmp").and_then(JsonValue::as_str), Some("é"));
        assert_eq!(parsed.get("slash").and_then(JsonValue::as_str), Some("/"));

        assert!(parse_json(r#""\uD800""#).is_err());
        assert!(parse_json(r#""\uDC00""#).is_err());
        assert!(parse_json(r#""\uD83D\u0041""#).is_err());
    }

    #[test]
    fn json_rejects_deep_nesting_trailing_bytes_control_chars_and_bad_numbers() {
        let exact = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert!(parse_json(&exact).is_ok());

        let too_deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert!(parse_json(&too_deep).is_err());

        assert!(parse_json("true false").is_err());
        assert!(parse_json("123 trailing").is_err());
        assert!(parse_json("[1,]").is_err());
        assert!(parse_json(r#"{"a":1,}"#).is_err());
        assert!(parse_json("\"raw\nnewline\"").is_err());
        assert!(parse_json("\"raw\x00nul\"").is_err());
        assert!(parse_json("01").is_err());
        assert!(parse_json("-01").is_err());
        assert!(parse_json("1.").is_err());
        assert!(parse_json("1e").is_err());
        assert!(parse_json("1e9999").is_err());
    }

    #[test]
    fn json_html_safe_escaping() {
        let s = "<script>&\"hi\"\u{2028}\u{2029}</script>";
        let escaped = escape_json_string(s, true);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('&'));
        assert!(!escaped.contains('\u{2028}'));
        assert!(!escaped.contains('\u{2029}'));

        let json = to_json_html_safe(&JsonValue::Str(s.to_string()));
        assert_eq!(
            parse_json(&json).expect("html-safe JSON must remain valid JSON"),
            JsonValue::Str(s.to_string())
        );
    }

    #[test]
    fn json_typed_accessors_and_non_finite_floats() {
        let mut obj = BTreeMap::new();
        obj.insert("s".to_string(), JsonValue::Str("hi".to_string()));
        obj.insert("i".to_string(), JsonValue::Int(7));
        obj.insert("neg".to_string(), JsonValue::Int(-3));
        obj.insert("f".to_string(), JsonValue::Float(2.5));
        obj.insert("b".to_string(), JsonValue::Bool(true));
        obj.insert("a".to_string(), JsonValue::Array(vec![JsonValue::Null]));
        obj.insert("nan".to_string(), JsonValue::Float(f64::NAN));
        obj.insert("inf".to_string(), JsonValue::Float(f64::INFINITY));
        let root = JsonValue::Object(obj);

        assert_eq!(root.get("s").and_then(JsonValue::as_str), Some("hi"));
        assert_eq!(root.get("i").and_then(JsonValue::as_i64), Some(7));
        assert_eq!(root.get("i").and_then(JsonValue::as_u64), Some(7));
        assert_eq!(root.get("neg").and_then(JsonValue::as_u64), None);
        assert_eq!(root.get("i").and_then(JsonValue::as_f64), Some(7.0));
        assert_eq!(root.get("f").and_then(JsonValue::as_f64), Some(2.5));
        assert_eq!(root.get("b").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            root.get("a").and_then(JsonValue::as_array).map(<[_]>::len),
            Some(1)
        );
        assert!(root.as_object().is_some());

        let serialized = to_json_string(&root);
        assert!(serialized.contains(r#""inf":null"#));
        assert!(serialized.contains(r#""nan":null"#));
    }

    #[test]
    fn toml_default_rules_file_matches_default_config() {
        let raw = include_str!("../../../config/default_rules.toml");
        let parsed = parse_toml_config(raw).expect("default_rules.toml must parse cleanly");
        assert_eq!(parsed, ReviewConfig::default());
        assert_eq!(parsed.patterns.len(), 7);

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("config")
            .join("default_rules.toml");
        let loaded = load_config_from_file(&path).expect("load_config_from_file must succeed");
        assert_eq!(loaded, ReviewConfig::default());
    }

    #[test]
    fn toml_supports_multiline_arrays_and_rejects_errors() {
        let custom = r#"
[scoring]
approve_min_score = 90
approve_with_notes_min_score = 75
request_changes_min_score = 55

[redaction]
prefixes = [
    "tok_", # inline comment
    'lit_',
]

[[patterns]]
id = "PAT-CUSTOM"
pillar = "security"
severity = "high"
language = "rust"
pattern = "cmd($X)"
message = "Custom rule"
"#;
        let cfg = parse_toml_config(custom).expect("custom TOML must parse");
        assert_eq!(cfg.scoring.approve_min_score, 90);
        assert_eq!(cfg.redaction.prefixes, vec!["tok_", "lit_"]);
        assert_eq!(cfg.patterns.len(), 1);
        assert_eq!(cfg.patterns[0].id, "PAT-CUSTOM");

        assert!(parse_toml_config("[unknown]\na = 1").is_err());
        assert!(
            parse_toml_config(
                "[scoring]\napprove_min_score = 50\napprove_with_notes_min_score = 80"
            )
            .is_err()
        );
        assert!(parse_toml_config("[[patterns]]\nid = \"ONLY-ID\"").is_err());
    }

    #[test]
    fn xoshiro_determinism_and_range_bounds() {
        let mut a = Xoshiro256PlusPlus::new(42);
        let mut b = Xoshiro256PlusPlus::new(42);
        let mut c = Xoshiro256PlusPlus::new(43);

        let seq_a: Vec<u64> = (0..16).map(|_| a.next_u64()).collect();
        let seq_b: Vec<u64> = (0..16).map(|_| b.next_u64()).collect();
        let seq_c: Vec<u64> = (0..16).map(|_| c.next_u64()).collect();
        assert_eq!(seq_a, seq_b);
        assert_ne!(seq_a, seq_c);

        assert_eq!(a.gen_range(0), 0);
        assert_eq!(a.gen_range(1), 0);
        for _ in 0..1_000 {
            let v = a.gen_range(13);
            assert!(v < 13);
            let f = a.next_f64();
            assert!((0.0..1.0).contains(&f));
        }
    }

    #[test]
    fn path_glob_timestamp_and_snippet_utilities() {
        assert_eq!(normalize_rel_path(r".\src\\a\..\b\lib.rs"), "src/b/lib.rs");
        assert_eq!(normalize_rel_path("src/"), "src");

        assert!(glob_match("src/**/*.rs", "src/lib.rs"));
        assert!(glob_match("src/**/*.rs", "src/afoo.rs"));
        assert!(glob_match("src/**/*.rs", "src/a/b/c.rs"));
        assert!(!glob_match("src/**/foo.rs", "src/afoo.rs"));
        assert!(!glob_match("src/*.rs", "src/a/b.rs"));
        assert!(glob_match("src/?.rs", "src/a.rs"));
        assert!(!glob_match("src/?.rs", "src/ab.rs"));
        assert!(glob_match("**/*.py", "tests/unit/test_x.py"));
        assert!(glob_match("**/*.py", "main.py"));
        assert!(glob_match("src/**/foo.rs", r"src\nested\foo.rs"));
        // Verify pathological wildcard pattern completes instantly.
        assert!(!glob_match("a**/**/**/**/**/**b", &"a".repeat(200)));

        assert!(is_test_path("tests/integration.rs"));
        assert!(is_test_path("src/foo_test.rs"));
        assert!(is_test_path("pkg/test_auth.py"));
        assert!(is_test_path("pkg/conftest.py"));
        assert!(!is_test_path("src/contest.rs"));
        assert!(!is_test_path("pkg/latest.py"));

        assert_eq!(util::format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            util::format_unix_secs_rfc3339(951_782_400),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            util::format_unix_secs_rfc3339(1_709_164_800),
            "2024-02-29T00:00:00Z"
        );
        let now = current_timestamp_rfc3339();
        assert_eq!(now.len(), 20);
        assert!(now.ends_with('Z'));

        let src = "line1\nline2\nline3\nline4\nline5";
        assert_eq!(extract_snippet(src, 3, 1), "line2\nline3\nline4");
        assert_eq!(extract_snippet(src, 1, 2), "line1\nline2\nline3");
        assert_eq!(extract_snippet(src, 0, 1), "");
        assert_eq!(extract_snippet(src, 99, 1), "");
    }
}
