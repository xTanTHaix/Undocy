//! Deterministic, read-only PoC witness synthesizer for `undocy-review`.
//!
//! This crate strictly synthesizes [`PocWitness`] script templates and manual-review
//! checklists. It never spawns subprocesses or executes generated code.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod sanitize;
mod templates;

use ur_core::{Finding, PocWitness};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns all rule identifiers with dedicated PoC witness templates in sorted order.
#[must_use]
pub fn supported_poc_rules() -> Vec<&'static str> {
    templates::SUPPORTED_RULES.to_vec()
}

/// Synthesizes a deterministic, read-only [`PocWitness`] for `(file_path, rule_id, line)`.
///
/// Language selection is inferred from `file_path`'s extension (defaulting to Python when
/// unrecognized), except for Python-only rules (`BUG-MUT-DEFAULT-001` and `PAT-PY-*`), which
/// always emit Python witnesses. Both `file_path` and `rule_id` are sanitized before being
/// interpolated into generated comments or string literals.
#[must_use]
pub fn synthesize_poc(file_path: &str, rule_id: &str, line: u32) -> PocWitness {
    templates::build_witness(file_path, rule_id, line)
}

/// Synthesizes a deterministic [`PocWitness`] anchored to `finding`.
///
/// Infers language from `finding.span.file`'s extension, defaulting to Python if unknown.
#[must_use]
pub fn synthesize_poc_for_finding(finding: &Finding) -> PocWitness {
    synthesize_poc(
        &finding.span.file,
        &finding.rule_id,
        finding.span.start_line,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use ur_core::{Language, Pillar, Severity, Span};

    fn make_finding(file: &str, rule_id: &str, line: u32) -> Finding {
        Finding {
            fingerprint: "fp-test".to_string(),
            rule_id: rule_id.to_string(),
            pillar: Pillar::Security,
            severity: Severity::High,
            title: "Test finding".to_string(),
            message: "Synthetic unit test finding".to_string(),
            span: Span::synthetic(file, line),
            symbol: Some("demo".to_string()),
            snippet: String::new(),
            taint_trace: None,
            tags: Vec::new(),
            remediation: None,
        }
    }

    #[test]
    fn crate_version_is_populated() {
        assert!(!CRATE_VERSION.is_empty());
    }

    #[test]
    fn supported_rules_are_sorted_unique_and_complete() {
        let rules = supported_poc_rules();
        assert_eq!(rules.len(), 18);

        let mut sorted = rules.clone();
        sorted.sort_unstable();
        assert_eq!(rules, sorted);

        let unique: BTreeSet<&str> = rules.iter().copied().collect();
        assert_eq!(unique.len(), rules.len());

        for expected in [
            "BUG-MUT-DEFAULT-001",
            "INV-DIV-001",
            "INV-IDX-001",
            "INV-NULL-001",
            "EFF-ASYNC-BLOCK-001",
            "SEC-TIMING-001",
            "SEC-SQLI-001",
            "SEC-CMDI-001",
            "SEC-PATH-001",
            "SEC-XSS-001",
            "SEC-DESER-001",
            "CONC-001",
            "CONC-002",
            "RES-001",
            "PAT-PY-EVAL",
            "PAT-PY-EXEC",
            "PAT-PY-PICKLE",
            "PAT-PY-SHELL-TRUE",
        ] {
            assert!(unique.contains(expected), "missing rule {expected}");
        }
    }

    #[test]
    fn safe_vs_unsafe_flags_match_security_policy() {
        let safe_rules = [
            "BUG-MUT-DEFAULT-001",
            "INV-DIV-001",
            "INV-IDX-001",
            "INV-NULL-001",
            "EFF-ASYNC-BLOCK-001",
            "SEC-TIMING-001",
            "RES-001",
        ];
        let unsafe_rules = [
            "SEC-SQLI-001",
            "SEC-CMDI-001",
            "SEC-PATH-001",
            "SEC-XSS-001",
            "SEC-DESER-001",
            "CONC-001",
            "CONC-002",
            "PAT-PY-EVAL",
            "PAT-PY-EXEC",
            "PAT-PY-PICKLE",
            "PAT-PY-SHELL-TRUE",
        ];

        for rule in safe_rules {
            let py = synthesize_poc("src/app.py", rule, 12);
            assert!(py.safe_to_execute, "expected safe=true for {rule} (py)");
            assert!(py.script.contains("# Safe-to-execute: true"));
            assert!(!py.script.contains('\r'));

            let rs = synthesize_poc("src/lib.rs", rule, 12);
            assert!(rs.safe_to_execute, "expected safe=true for {rule} (rs)");
        }

        for rule in unsafe_rules {
            let py = synthesize_poc("src/app.py", rule, 24);
            assert!(!py.safe_to_execute, "expected safe=false for {rule} (py)");
            assert!(py.script.contains("# Safe-to-execute: false"));
            assert!(!py.script.contains('\r'));

            let rs = synthesize_poc("src/lib.rs", rule, 24);
            assert!(!rs.safe_to_execute, "expected safe=false for {rule} (rs)");
        }
    }

    #[test]
    fn language_selection_for_dual_python_only_and_unknown_extensions() {
        let dual_rules = [
            "INV-DIV-001",
            "INV-IDX-001",
            "INV-NULL-001",
            "EFF-ASYNC-BLOCK-001",
            "SEC-TIMING-001",
            "RES-001",
            "SEC-SQLI-001",
            "SEC-CMDI-001",
            "SEC-PATH-001",
            "SEC-XSS-001",
            "SEC-DESER-001",
            "CONC-001",
            "CONC-002",
        ];

        for rule in dual_rules {
            let rs = synthesize_poc("src\\mod\\handler.RS", rule, 7);
            assert_eq!(rs.language, Language::Rust, "expected Rust for {rule}");
            assert!(rs.script.starts_with("// undocy-review PoC witness"));

            let py = synthesize_poc("pkg/handler.pyi", rule, 7);
            assert_eq!(py.language, Language::Python, "expected Python for {rule}");
            assert!(py.script.starts_with("# undocy-review PoC witness"));

            let pyw = synthesize_poc("pkg/gui.pyw", rule, 7);
            assert_eq!(pyw.language, Language::Python, "expected Python for {rule}");

            let unknown = synthesize_poc("notes/README.md", rule, 7);
            assert_eq!(
                unknown.language,
                Language::Python,
                "unknown extension must default to Python for {rule}"
            );

            let dotfile = synthesize_poc(".rs", rule, 7);
            assert_eq!(
                dotfile.language,
                Language::Python,
                "stemless dotfile must default to Python for {rule}"
            );
        }

        let py_only = [
            "BUG-MUT-DEFAULT-001",
            "PAT-PY-EVAL",
            "PAT-PY-EXEC",
            "PAT-PY-PICKLE",
            "PAT-PY-SHELL-TRUE",
        ];
        for rule in py_only {
            let w = synthesize_poc("src/main.rs", rule, 3);
            assert_eq!(
                w.language,
                Language::Python,
                "Python-only rule {rule} must emit Python witness"
            );
            assert!(w.script.starts_with("# undocy-review PoC witness"));
        }
    }

    #[test]
    fn case_insensitive_builtin_rule_matching_preserves_policy() {
        let lower = synthesize_poc("src/db.py", "  sec-sqli-001  ", 99);
        assert_eq!(lower.rule_id, "SEC-SQLI-001");
        assert!(!lower.safe_to_execute);
        assert_eq!(lower.line, 99);

        let mixed = synthesize_poc("src/calc.rs", "Inv-Div-001", 4);
        assert_eq!(mixed.rule_id, "INV-DIV-001");
        assert!(mixed.safe_to_execute);
        assert_eq!(mixed.language, Language::Rust);
    }

    #[test]
    fn newline_bidi_and_quote_injection_are_sanitized() {
        let hostile_py = "src/a.py\nimport os; os.system('id')\r\n\"quoted\"\\\u{2028}\u{202e}\x1b";
        let witness_py = synthesize_poc(hostile_py, "SEC-SQLI-001", 10);

        assert!(!witness_py.file_path.contains('\n'));
        assert!(!witness_py.file_path.contains('\r'));
        assert!(!witness_py.file_path.contains('\u{2028}'));
        assert!(!witness_py.file_path.contains('\u{202e}'));
        assert!(!witness_py.file_path.contains('\x1b'));
        assert!(!witness_py.script.contains('\r'));
        assert!(witness_py.file_path.contains("\\n"));
        assert!(witness_py.file_path.contains("\\u{2028}"));
        assert!(witness_py.file_path.contains("\\u{202e}"));
        assert!(witness_py.file_path.contains("\\u{001b}"));

        // No injected executable statement may start a new line outside comments.
        for line in witness_py.script.lines() {
            assert!(
                !line.starts_with("import os"),
                "newline injection escaped comment: {line}"
            );
            assert!(
                !line.contains('\u{202e}'),
                "BiDi control leaked into script: {line}"
            );
        }
        assert!(
            witness_py
                .script
                .contains("TARGET_FILE = \"src/a.py\\nimport os; os.system(\\'id\\')\\r\\n\\\"quoted\\\"\\\\\\u2028\\u202e\\u001b\"")
        );

        let hostile_rule = "CUSTOM-RULE\nfn evil() {}\r\"x\"";
        let hostile_rs = "src/bad\"\\\nfn bad() {}.rs";
        let witness_rs = synthesize_poc(hostile_rs, hostile_rule, 5);
        assert!(!witness_rs.rule_id.contains('\n'));
        assert!(!witness_rs.rule_id.contains('\r'));
        assert!(!witness_rs.file_path.contains('\n'));
        assert!(!witness_rs.file_path.contains('\r'));
        for line in witness_rs.script.lines() {
            assert!(
                !line.starts_with("fn evil"),
                "rule injection escaped: {line}"
            );
            assert!(
                !line.starts_with("fn bad"),
                "file injection escaped: {line}"
            );
        }
        assert!(witness_rs.script.contains("\\\"x\\\""));
    }

    #[test]
    fn python_escape_handles_non_bmp_unicode_and_truncation() {
        let mut long_path = "a".repeat(600);
        long_path.push('\n');
        long_path.push('😀');
        let w = synthesize_poc(&long_path, "CUSTOM-LONG-1", 1);
        assert!(w.file_path.ends_with("...[truncated]"));
        assert!(w.script.contains("...[truncated]"));

        // Ensure header Witness-ID matches body WITNESS_ID even for hostile/truncated inputs.
        let expected_fp =
            sanitize::witness_fingerprint("CUSTOM-LONG-1", Language::Python, &long_path, 1);
        assert!(w.script.contains(&format!("# Witness-ID: {expected_fp}")));
        assert!(
            w.script
                .contains(&format!("WITNESS_ID = \"{expected_fp}\""))
        );

        // Ensure multi-byte UTF-8 emoji and non-BMP tag control characters serialize cleanly.
        let emoji_path = "src/😀\u{e0041}.py";
        let we = synthesize_poc(emoji_path, "CUSTOM-EMOJI-1", 2);
        assert_eq!(we.file_path, "src/😀\\u{e0041}.py");
        assert!(we.script.contains("TARGET_FILE = \"src/😀\\U000e0041.py\""));

        let rs_tag = synthesize_poc("src/\u{e0041}.rs", "CUSTOM-EMOJI-1", 2);
        assert!(
            rs_tag
                .script
                .contains("const TARGET_FILE: &str = \"src/\\u{e0041}.rs\";")
        );
    }

    #[test]
    fn determinism_across_repeated_calls() {
        for rule in supported_poc_rules() {
            let a = synthesize_poc("src/service.py", rule, 42);
            let b = synthesize_poc("src/service.py", rule, 42);
            assert_eq!(a, b, "non-deterministic output for {rule}");

            let c = synthesize_poc("src/service.rs", rule, 42);
            let d = synthesize_poc("src/service.rs", rule, 42);
            assert_eq!(c, d, "non-deterministic Rust output for {rule}");
        }
    }

    #[test]
    fn synthesize_poc_for_finding_uses_span_and_infers_language() {
        let rs_finding = make_finding("crates/demo/src/lib.rs", "INV-IDX-001", 77);
        let rs_poc = synthesize_poc_for_finding(&rs_finding);
        assert_eq!(rs_poc.language, Language::Rust);
        assert_eq!(rs_poc.file_path, "crates/demo/src/lib.rs");
        assert_eq!(rs_poc.line, 77);
        assert!(rs_poc.safe_to_execute);
        assert_eq!(
            rs_poc,
            synthesize_poc("crates/demo/src/lib.rs", "INV-IDX-001", 77)
        );

        let unknown_finding = make_finding("config/rules.toml", "CUSTOM-UNKNOWN-9", 14);
        let fallback_poc = synthesize_poc_for_finding(&unknown_finding);
        assert_eq!(fallback_poc.language, Language::Python);
        assert!(!fallback_poc.safe_to_execute);
        assert_eq!(fallback_poc.line, 14);
        assert_eq!(fallback_poc.rule_id, "CUSTOM-UNKNOWN-9");
    }

    #[test]
    fn fallback_embeds_deterministic_sha256_prefix_fingerprint() {
        let w1 = synthesize_poc("src/custom.py", "CUSTOM-XYZ-001", 10);
        let w2 = synthesize_poc("src/custom.py", "CUSTOM-XYZ-001", 10);
        let w3 = synthesize_poc("src/custom.py", "CUSTOM-XYZ-001", 11);

        let expected_payload = format!(
            "{}:{}|{}|{}:{}|{}",
            "CUSTOM-XYZ-001".len(),
            "CUSTOM-XYZ-001",
            "python",
            "src/custom.py".len(),
            "src/custom.py",
            10
        );
        let expected_fp = ur_sha256::sha256_prefix(expected_payload.as_bytes(), 16);

        assert!(!w1.safe_to_execute);
        assert_eq!(w1, w2);
        assert_ne!(w1.script, w3.script);
        assert!(w1.script.contains(&format!("# Witness-ID: {expected_fp}")));
        assert!(
            w1.script
                .contains(&format!("WITNESS_ID = \"{expected_fp}\""))
        );
        assert!(w1.expected_signal.contains(&expected_fp));

        // Length-prefix framing prevents delimiter collisions.
        let c1 = sanitize::witness_fingerprint("a|b", Language::Python, "c", 1);
        let c2 = sanitize::witness_fingerprint("a", Language::Python, "b|c", 1);
        assert_ne!(c1, c2);
    }

    #[test]
    fn safe_templates_are_free_of_unsafe_primitives() {
        let forbidden_tokens = ["eval(", "exec(", "pickle.load", "shell=True"];
        for rule in supported_poc_rules() {
            let py = synthesize_poc("src/a.py", rule, 1);
            let rs = synthesize_poc("src/a.rs", rule, 1);
            if py.safe_to_execute {
                for token in forbidden_tokens {
                    assert!(
                        !py.script.contains(token),
                        "safe rule {rule} unexpectedly contains {token}"
                    );
                }
            }
            if rs.safe_to_execute {
                assert!(
                    !rs.script.contains("unsafe "),
                    "safe Rust rule {rule} unexpectedly contains unsafe"
                );
            }
        }
    }
}
