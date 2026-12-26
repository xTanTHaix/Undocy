//! Deterministic scoring, critical circuit breaker, CI gate evaluation,
//! counterfactual what-if simulation, and anti-cheat fix verification.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

pub mod prove;
pub mod score;

pub use prove::{ProveContext, prove_fix};
pub use score::{
    VERDICT_SCHEMA_VERSION, VerdictContext, check_ci_gate, compute_verdict, what_if_fix,
};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;
    use ur_core::{
        Finding, Pillar, ProveStatus, ScoringConfig, Severity, Span, SuppressionNote, VerdictLabel,
        Xoshiro256PlusPlus,
    };

    fn make_finding(
        fingerprint: &str,
        rule_id: &str,
        pillar: Pillar,
        severity: Severity,
        file: &str,
        line: u32,
        symbol: Option<&str>,
    ) -> Finding {
        Finding {
            fingerprint: fingerprint.to_owned(),
            rule_id: rule_id.to_owned(),
            pillar,
            severity,
            title: format!("title {rule_id}"),
            message: format!("message {rule_id}"),
            span: Span::synthetic(file, line),
            symbol: symbol.map(str::to_owned),
            snippet: String::new(),
            taint_trace: None,
            tags: Vec::new(),
            remediation: None,
        }
    }

    fn make_ctx(sloc: usize) -> VerdictContext {
        VerdictContext {
            repo_name: "demo-repo".to_owned(),
            timestamp_rfc3339: "2026-01-02T03:04:05Z".to_owned(),
            sloc,
            files_scanned: 12,
            hotspots_count: 2,
            cycles_count: 1,
            clones_count: 3,
            layer_violations_count: 4,
            degraded_notes: vec!["note-a".to_owned()],
        }
    }

    fn make_suppression(kind: &str, rules: &[&str], file: &str, line: u32) -> SuppressionNote {
        SuppressionNote {
            kind: kind.to_owned(),
            rules: rules.iter().map(|s| (*s).to_owned()).collect(),
            reason: None,
            span: Span::synthetic(file, line),
        }
    }

    fn shuffle_findings(items: &mut [Finding], rng: &mut Xoshiro256PlusPlus) {
        if items.len() <= 1 {
            return;
        }
        for i in (1..items.len()).rev() {
            let j = rng.gen_range((i + 1) as u64) as usize;
            items.swap(i, j);
        }
    }

    fn random_finding(id: usize, rng: &mut Xoshiro256PlusPlus) -> Finding {
        let pillars = Pillar::ALL;
        let severities = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];
        let pillar = pillars[rng.gen_range(pillars.len() as u64) as usize];
        let severity = severities[rng.gen_range(severities.len() as u64) as usize];
        let rule_id = format!("R-{}-{}", pillar.as_str(), rng.gen_range(8));
        let fp = format!("fp-{id:04}-{}", rng.gen_range(10_000));
        let file = format!("src/mod_{}.rs", rng.gen_range(10));
        let line = (rng.gen_range(500) + 1) as u32;
        make_finding(&fp, &rule_id, pillar, severity, &file, line, Some("fn_x"))
    }

    #[test]
    fn empty_repo_scores_100_and_approves() {
        let cfg = ScoringConfig::default();
        let ctx = make_ctx(0);
        let verdict = compute_verdict(&[], &ctx, &cfg);

        assert_eq!(verdict.schema_version, VERDICT_SCHEMA_VERSION);
        assert_eq!(verdict.tool_version, CRATE_VERSION);
        assert_eq!(verdict.raw_score.to_bits(), 100.0_f64.to_bits());
        assert_eq!(verdict.final_score, 100);
        assert_eq!(verdict.cap_applied, 100);
        assert_eq!(verdict.critical_count, 0);
        assert_eq!(verdict.cap_reason, None);
        assert_eq!(verdict.verdict, VerdictLabel::Approve);
        assert_eq!(verdict.findings_count, 0);
        assert_eq!(verdict.pillars.len(), 5);
        for p in &verdict.pillars {
            assert_eq!(p.raw_penalty, 0.0);
            assert_eq!(p.density, 0.0);
            assert_eq!(p.score, 100.0);
            assert_eq!(p.finding_count, 0);
        }
        assert_eq!(verdict.by_severity.len(), 5);
        assert_eq!(verdict.by_severity.get("critical"), Some(&0));
        assert_eq!(verdict.hotspots_count, 2);
        assert_eq!(verdict.cycles_count, 1);
        assert_eq!(verdict.clones_count, 3);
        assert_eq!(verdict.layer_violations_count, 4);
        assert_eq!(verdict.degraded_notes, vec!["note-a".to_owned()]);
    }

    #[test]
    fn critical_circuit_breaker_caps_and_blocks() {
        let cfg = ScoringConfig::default();
        let ctx = make_ctx(1_000_000);

        let cases = [(1usize, 69u32), (2, 54), (3, 39), (5, 39)];
        for (count, expected_cap) in cases {
            let findings: Vec<Finding> = (0..count)
                .map(|i| {
                    let rule = if i % 2 == 0 { "SEC-001" } else { "SEC-002" };
                    make_finding(
                        &format!("crit-{i}"),
                        rule,
                        Pillar::Security,
                        Severity::Critical,
                        "src/main.rs",
                        (i + 1) as u32,
                        Some("handler"),
                    )
                })
                .collect();

            let v = compute_verdict(&findings, &ctx, &cfg);
            assert_eq!(v.critical_count, count);
            assert_eq!(v.cap_applied, expected_cap);
            assert_eq!(v.final_score, expected_cap);
            assert_eq!(v.verdict, VerdictLabel::Block);
            assert_eq!(v.verdict.exit_code(), 2);

            let reason = v.cap_reason.expect("critical cap must explain reason");
            assert!(reason.contains("SEC-001"));
            assert!(reason.contains(&expected_cap.to_string()));
            if count >= 2 {
                assert!(reason.contains("SEC-002"));
            }
            if count >= 3 {
                assert!(reason.contains("SEC-001 (x"));
            }
        }
    }

    #[test]
    fn exact_formula_matches_hand_calculated_values() {
        let cfg = ScoringConfig::default();
        let sloc = 4_000usize;
        let findings = vec![
            make_finding(
                "f1",
                "SEC-H",
                Pillar::Security,
                Severity::High,
                "a.rs",
                1,
                None,
            ),
            make_finding(
                "f2",
                "CORR-M",
                Pillar::Correctness,
                Severity::Medium,
                "b.rs",
                2,
                None,
            ),
            make_finding(
                "f3",
                "HYG-I",
                Pillar::Hygiene,
                Severity::Info,
                "c.rs",
                3,
                None,
            ),
            make_finding(
                "f4",
                "HYG-L",
                Pillar::Hygiene,
                Severity::Low,
                "c.rs",
                4,
                None,
            ),
        ];

        let verdict = compute_verdict(&findings, &make_ctx(sloc), &cfg);

        let denom = 4.0_f64.powf(0.85);
        let s_sec = 100.0 * (-0.055 * (10.0 / denom)).exp();
        let s_corr = 100.0 * (-0.040 * (4.0 / denom)).exp();
        let s_arch = 100.0;
        let s_comp = 100.0;
        let s_hyg = 100.0 * (-0.030 * (2.0 / denom)).exp();
        let expected_raw =
            (0.30 * s_sec + 0.25 * s_corr + 0.20 * s_arch + 0.15 * s_comp + 0.10 * s_hyg)
                .clamp(0.0, 100.0);

        assert!((verdict.raw_score - expected_raw).abs() < 1e-12);
        assert_eq!(verdict.final_score, expected_raw.round() as u32);
        assert_eq!(verdict.verdict, VerdictLabel::Approve);
        assert_eq!(verdict.by_severity.get("high"), Some(&1));
        assert_eq!(verdict.by_severity.get("medium"), Some(&1));
        assert_eq!(verdict.by_severity.get("low"), Some(&1));
        assert_eq!(verdict.by_severity.get("info"), Some(&1));
        assert_eq!(verdict.by_severity.get("critical"), Some(&0));

        assert!((verdict.pillars[0].score - s_sec).abs() < 1e-12);
        assert!((verdict.pillars[1].score - s_corr).abs() < 1e-12);
        assert!((verdict.pillars[4].score - s_hyg).abs() < 1e-12);
    }

    #[test]
    fn monotonicity_and_verdict_thresholds() {
        let cfg = ScoringConfig::default();
        let ctx = make_ctx(1_000);
        let mut findings = Vec::new();
        let mut prev_raw = 100.0_f64;
        let mut prev_final = 100u32;

        for i in 0..25 {
            findings.push(make_finding(
                &format!("h-{i}"),
                "CORR-H",
                Pillar::Correctness,
                Severity::High,
                "lib.rs",
                i + 1,
                None,
            ));
            let v = compute_verdict(&findings, &ctx, &cfg);
            assert!(v.raw_score <= prev_raw);
            assert!(v.final_score <= prev_final);
            prev_raw = v.raw_score;
            prev_final = v.final_score;
        }

        // Verify exact threshold boundaries without critical findings.
        let mut boundary_cfg = ScoringConfig::default();
        boundary_cfg.critical_caps.zero = 100;
        let high_ctx = make_ctx(1_000);
        let mut seen_approve_notes = false;
        let mut seen_request_changes = false;
        let mut seen_block_non_crit = false;
        let mut acc = Vec::new();
        for i in 0..120 {
            acc.push(make_finding(
                &format!("m-{i}"),
                "COMP-M",
                Pillar::Complexity,
                Severity::High,
                "x.rs",
                i + 1,
                None,
            ));
            let v = compute_verdict(&acc, &high_ctx, &boundary_cfg);
            if v.final_score >= 85 {
                assert_eq!(v.verdict, VerdictLabel::Approve);
            } else if v.final_score >= 70 {
                assert_eq!(v.verdict, VerdictLabel::ApproveWithNotes);
                seen_approve_notes = true;
            } else if v.final_score >= 50 {
                assert_eq!(v.verdict, VerdictLabel::RequestChanges);
                seen_request_changes = true;
            } else {
                assert_eq!(v.verdict, VerdictLabel::Block);
                seen_block_non_crit = true;
            }
        }
        // Complexity weight is 0.15, so worst score from complexity alone is 85.
        assert!(!seen_block_non_crit);
        assert!(!seen_request_changes);
        assert!(!seen_approve_notes);

        // Spread low findings across all pillars to step smoothly through every verdict band.
        let mut all_pillars_findings = Vec::new();
        let mut band_notes = false;
        let mut band_changes = false;
        let mut band_block = false;
        for i in 0..80 {
            for pillar in Pillar::ALL {
                all_pillars_findings.push(make_finding(
                    &format!("p-{i}-{}", pillar.as_str()),
                    "ALL-L",
                    pillar,
                    Severity::Low,
                    "x.rs",
                    i + 1,
                    None,
                ));
            }
            let v = compute_verdict(&all_pillars_findings, &high_ctx, &boundary_cfg);
            match v.verdict {
                VerdictLabel::ApproveWithNotes => band_notes = true,
                VerdictLabel::RequestChanges => band_changes = true,
                VerdictLabel::Block => band_block = true,
                VerdictLabel::Approve => {}
            }
        }
        assert!(band_notes);
        assert!(band_changes);
        assert!(band_block);
    }

    #[test]
    fn exact_threshold_boundaries_and_unvalidated_config_guards() {
        let ctx = make_ctx(1_000);
        let findings = vec![make_finding(
            "f-high",
            "SEC-H",
            Pillar::Security,
            Severity::High,
            "src/lib.rs",
            1,
            None,
        )];
        // Single Security High at 1 KLOC: s_sec = 100 * exp(-0.55) ~= 57.695 -> raw ~= 87.308 -> rounded 87.
        let mut cfg = ScoringConfig::default();
        assert_eq!(compute_verdict(&findings, &ctx, &cfg).final_score, 87);

        cfg.approve_min_score = 87;
        assert_eq!(
            compute_verdict(&findings, &ctx, &cfg).verdict,
            VerdictLabel::Approve
        );

        cfg.approve_min_score = 88;
        cfg.approve_with_notes_min_score = 87;
        assert_eq!(
            compute_verdict(&findings, &ctx, &cfg).verdict,
            VerdictLabel::ApproveWithNotes
        );

        cfg.approve_with_notes_min_score = 88;
        cfg.request_changes_min_score = 87;
        assert_eq!(
            compute_verdict(&findings, &ctx, &cfg).verdict,
            VerdictLabel::RequestChanges
        );

        cfg.request_changes_min_score = 88;
        assert_eq!(
            compute_verdict(&findings, &ctx, &cfg).verdict,
            VerdictLabel::Block
        );

        // Unvalidated config values must stay finite and bounded without NaN or panic.
        let mut bad_cfg = ScoringConfig {
            min_k_loc: 0.0,
            sloc_exponent: f64::NAN,
            ..ScoringConfig::default()
        };
        bad_cfg.lambdas.security = -1.0;
        bad_cfg.weights.hygiene = f64::NAN;
        let v_bad = compute_verdict(&findings, &make_ctx(0), &bad_cfg);
        assert!(v_bad.raw_score.is_finite());
        assert!((0.0..=100.0).contains(&v_bad.raw_score));
        assert!(v_bad.final_score <= 100);
    }

    #[test]
    fn permutation_invariance_is_exact_bit_for_bit() {
        let cfg = ScoringConfig::default();
        let ctx = make_ctx(2_500);
        let mut rng = Xoshiro256PlusPlus::new(0xC0DE_5EED_1234_5678);

        let base: Vec<Finding> = (0..60).map(|i| random_finding(i, &mut rng)).collect();
        let reference = compute_verdict(&base, &ctx, &cfg);

        let mut reversed = base.clone();
        reversed.reverse();
        let rev_verdict = compute_verdict(&reversed, &ctx, &cfg);
        assert_eq!(
            rev_verdict.raw_score.to_bits(),
            reference.raw_score.to_bits()
        );
        assert_eq!(rev_verdict.final_score, reference.final_score);
        assert_eq!(rev_verdict.cap_reason, reference.cap_reason);
        assert_eq!(rev_verdict.pillars, reference.pillars);

        let mut shuffled = base;
        for _ in 0..20 {
            shuffle_findings(&mut shuffled, &mut rng);
            let v = compute_verdict(&shuffled, &ctx, &cfg);
            assert_eq!(v.raw_score.to_bits(), reference.raw_score.to_bits());
            assert_eq!(v.final_score, reference.final_score);
            assert_eq!(v.cap_applied, reference.cap_applied);
            assert_eq!(v.cap_reason, reference.cap_reason);
            assert_eq!(v.verdict, reference.verdict);
            for (pa, pb) in v.pillars.iter().zip(&reference.pillars) {
                assert_eq!(pa.raw_penalty.to_bits(), pb.raw_penalty.to_bits());
                assert_eq!(pa.density.to_bits(), pb.density.to_bits());
                assert_eq!(pa.score.to_bits(), pb.score.to_bits());
            }
        }
    }

    #[test]
    fn what_if_fix_unlocks_critical_cap() {
        let cfg = ScoringConfig::default();
        let findings = vec![
            make_finding(
                "crit-1",
                "SEC-SQLI",
                Pillar::Security,
                Severity::Critical,
                "src/db.rs",
                42,
                Some("query"),
            ),
            make_finding(
                "low-1",
                "HYG-001",
                Pillar::Hygiene,
                Severity::Low,
                "src/util.rs",
                10,
                Some("helper"),
            ),
        ];

        let res = what_if_fix(
            &findings,
            5_000,
            &["crit-1".to_owned(), "nonexistent".to_owned()],
            &cfg,
        );
        assert_eq!(res.original_cap, 69);
        assert_eq!(res.projected_cap, 100);
        assert_eq!(res.original_score, 69);
        assert!(res.projected_score >= 95);
        assert!(res.delta_points > 0);
        assert!(res.cap_unlocked);
        assert_eq!(res.original_verdict, VerdictLabel::Block);
        assert_eq!(res.projected_verdict, VerdictLabel::Approve);
        assert_eq!(res.resolved_count, 1);

        let no_unlock = what_if_fix(&findings, 5_000, &["low-1".to_owned()], &cfg);
        assert!(!no_unlock.cap_unlocked);
        assert_eq!(no_unlock.original_cap, 69);
        assert_eq!(no_unlock.projected_cap, 69);
        assert_eq!(no_unlock.projected_verdict, VerdictLabel::Block);
        assert_eq!(no_unlock.resolved_count, 1);
    }

    #[test]
    fn check_ci_gate_exit_codes() {
        let cfg = ScoringConfig::default();
        let ok_verdict = compute_verdict(&[], &make_ctx(1_000), &cfg);
        assert_eq!(check_ci_gate(&ok_verdict, 0, 85), 0);
        assert_eq!(check_ci_gate(&ok_verdict, 0, 100), 0);

        let mut low_score = ok_verdict.clone();
        low_score.final_score = 72;
        low_score.verdict = VerdictLabel::ApproveWithNotes;
        assert_eq!(check_ci_gate(&low_score, 0, 70), 0);
        assert_eq!(check_ci_gate(&low_score, 0, 75), 1);

        let mut crit_override = low_score.clone();
        crit_override.critical_count = 1;
        assert_eq!(check_ci_gate(&crit_override, 0, 50), 2);

        let block_verdict = compute_verdict(
            &[make_finding(
                "c1",
                "SEC-1",
                Pillar::Security,
                Severity::Critical,
                "a.rs",
                1,
                None,
            )],
            &make_ctx(1_000),
            &cfg,
        );
        // Explicit max_critical threshold is honored even when VerdictLabel::Block is set.
        assert_eq!(check_ci_gate(&block_verdict, 10, 0), 0);
        assert_eq!(check_ci_gate(&block_verdict, 1, 70), 1);
        assert_eq!(check_ci_gate(&block_verdict, 0, 0), 2);
    }

    #[test]
    fn prove_fix_covers_all_statuses_and_line_shift_anti_cheat() {
        let f_fixed = make_finding(
            "fp-fixed",
            "SEC-SQLI",
            Pillar::Security,
            Severity::Critical,
            "src/db.rs",
            10,
            Some("run_query"),
        );
        let f_exact = make_finding(
            "fp-exact",
            "SEC-EXEC",
            Pillar::Security,
            Severity::High,
            "src/cmd.rs",
            20,
            Some("exec_cmd"),
        );
        let f_shifted = make_finding(
            "fp-shifted",
            "CORR-PANIC",
            Pillar::Correctness,
            Severity::Medium,
            "src/parser.rs",
            30,
            Some("parse_header"),
        );
        let f_shifted_after = make_finding(
            "fp-shifted-new-hash",
            "CORR-PANIC",
            Pillar::Correctness,
            Severity::Medium,
            r".\src\parser.rs",
            34,
            Some("parse_header"),
        );
        let f_no_sym = make_finding(
            "fp-no-sym",
            "HYG-001",
            Pillar::Hygiene,
            Severity::Low,
            "src/parser.rs",
            5,
            None,
        );
        let f_other_no_sym = make_finding(
            "fp-other-no-sym",
            "HYG-001",
            Pillar::Hygiene,
            Severity::Low,
            "src/parser.rs",
            99,
            None,
        );

        let ctx = ProveContext {
            before_findings: vec![
                f_fixed.clone(),
                f_exact.clone(),
                f_shifted.clone(),
                f_no_sym.clone(),
            ],
            after_findings: vec![f_exact.clone(), f_shifted_after, f_other_no_sym],
            before_suppressions: vec![make_suppression("noqa", &["E501"], "src/db.rs", 5)],
            after_suppressions: vec![make_suppression("noqa", &["E501"], "src/db.rs", 7)],
            before_test_count: 10,
            after_test_count: 10,
            before_assert_count: 25,
            after_assert_count: 25,
        };

        let targets = vec![
            "fp-fixed".to_owned(),
            "fp-exact".to_owned(),
            "fp-shifted".to_owned(),
            "fp-no-sym".to_owned(),
            "fp-missing".to_owned(),
        ];
        let report = prove_fix(&ctx, &targets);
        assert!(!report.all_verified);
        assert_eq!(report.items.len(), 5);
        assert_eq!(report.items[0].status, ProveStatus::VerifiedFixed);
        assert_eq!(report.items[1].status, ProveStatus::StillPresent);
        assert_eq!(report.items[2].status, ProveStatus::StillPresent);
        assert_eq!(report.items[3].status, ProveStatus::VerifiedFixed);
        assert_eq!(report.items[4].status, ProveStatus::NotFoundInBefore);

        // Test all-verified report and empty target behavior.
        let clean_report = prove_fix(&ctx, &["fp-fixed".to_owned()]);
        assert!(clean_report.all_verified);
        assert!(!prove_fix(&ctx, &[]).all_verified);

        // Test TestWeakened (tests decreased and asserts decreased).
        let mut weakened_tests = ctx.clone();
        weakened_tests.after_test_count = 9;
        assert_eq!(
            prove_fix(&weakened_tests, &["fp-fixed".to_owned()]).items[0].status,
            ProveStatus::TestWeakened
        );

        let mut weakened_asserts = ctx.clone();
        weakened_asserts.after_assert_count = 24;
        assert_eq!(
            prove_fix(&weakened_asserts, &["fp-fixed".to_owned()]).items[0].status,
            ProveStatus::TestWeakened
        );

        // Test FakeSuppression: targeted rule in same file.
        let mut sup_rule = ctx.clone();
        sup_rule.after_suppressions.push(make_suppression(
            "allow",
            &["sec-sqli"],
            r"src\db.rs",
            10,
        ));
        assert_eq!(
            prove_fix(&sup_rule, &["fp-fixed".to_owned()]).items[0].status,
            ProveStatus::FakeSuppression
        );

        // Test FakeSuppression: bare wildcard suppression even when net length is unchanged.
        let mut sup_swap_wildcard = ctx.clone();
        sup_swap_wildcard.after_suppressions = vec![make_suppression("noqa", &[], "src/db.rs", 10)];
        assert_eq!(
            prove_fix(&sup_swap_wildcard, &["fp-fixed".to_owned()]).items[0].status,
            ProveStatus::FakeSuppression
        );

        // Unrelated new suppression in another file must NOT reject a genuine fix.
        let mut sup_unrelated = ctx.clone();
        sup_unrelated.after_suppressions.push(make_suppression(
            "noqa",
            &["SEC-SQLI"],
            "src/other.rs",
            1,
        ));
        assert_eq!(
            prove_fix(&sup_unrelated, &["fp-fixed".to_owned()]).items[0].status,
            ProveStatus::VerifiedFixed
        );
    }

    #[test]
    fn test_file_and_in_test_tag_findings_are_downweighted_and_non_blocking() {
        let cfg = ScoringConfig::default();
        let ctx = make_ctx(1_000);
        let test_secret = make_finding(
            "t-crit-1",
            "SEC-SECRET-001",
            Pillar::Security,
            Severity::Critical,
            "tests/test_auth.py",
            5,
            None,
        );
        let v_test = compute_verdict(std::slice::from_ref(&test_secret), &ctx, &cfg);
        assert_eq!(v_test.findings_count, 1);
        assert_eq!(v_test.by_severity.get("critical"), Some(&1));
        assert_eq!(v_test.critical_count, 0);
        assert_eq!(v_test.cap_applied, 100);
        assert_eq!(v_test.cap_reason, None);
        assert_eq!(v_test.verdict, VerdictLabel::Approve);
        assert!(v_test.final_score >= 90);
        assert_eq!(check_ci_gate(&v_test, 0, 85), 0);

        let mut cfg_test_finding = make_finding(
            "t-crit-2",
            "SEC-SECRET-001",
            Pillar::Security,
            Severity::Critical,
            "src/lib.rs",
            120,
            None,
        );
        cfg_test_finding.tags.push("in-test".to_owned());
        let prod_low = make_finding(
            "p-low-1",
            "SLOP-SUPPRESS-001",
            Pillar::Hygiene,
            Severity::Low,
            "src/lib.rs",
            10,
            None,
        );
        let a = compute_verdict(
            &[
                test_secret.clone(),
                cfg_test_finding.clone(),
                prod_low.clone(),
            ],
            &ctx,
            &cfg,
        );
        let b = compute_verdict(&[prod_low, cfg_test_finding, test_secret], &ctx, &cfg);
        assert_eq!(a.raw_score.to_bits(), b.raw_score.to_bits());
        assert_eq!(a.critical_count, 0);
        assert_eq!(a.findings_count, 3);
    }

    #[test]
    fn xoshiro_10000_invariant_trials() {
        let cfg = ScoringConfig::default();
        let mut rng = Xoshiro256PlusPlus::new(0x5EED_0001_A2B3_C4D5);

        for trial in 0..10_000usize {
            let sloc = rng.gen_range(200_000) as usize;
            let count = rng.gen_range(25) as usize;
            let findings: Vec<Finding> = (0..count).map(|i| random_finding(i, &mut rng)).collect();
            let ctx = make_ctx(sloc);

            let v = compute_verdict(&findings, &ctx, &cfg);

            // Invariant 1: Bounded score in [0, 100] and finite raw_score.
            assert!(
                v.raw_score.is_finite(),
                "trial {trial}: non-finite raw_score"
            );
            assert!(
                (0.0..=100.0).contains(&v.raw_score),
                "trial {trial}: raw_score out of bounds"
            );
            assert!(v.final_score <= 100, "trial {trial}: final_score > 100");
            assert!(
                v.final_score <= v.cap_applied,
                "trial {trial}: final_score exceeded cap"
            );

            // Invariant 2: Critical circuit breaker.
            let crit_count = findings
                .iter()
                .filter(|f| f.severity == Severity::Critical)
                .count();
            assert_eq!(v.critical_count, crit_count);
            let expected_cap = match crit_count {
                0 => 100,
                1 => 69,
                2 => 54,
                _ => 39,
            };
            assert_eq!(v.cap_applied, expected_cap);
            if crit_count > 0 {
                assert_eq!(v.verdict, VerdictLabel::Block);
                assert!(v.cap_reason.is_some());
            } else {
                assert!(v.cap_reason.is_none());
            }

            // Invariant 3: Monotonicity under adding one random finding.
            let mut extended = findings.clone();
            extended.push(random_finding(count + 1, &mut rng));
            let v_ext = compute_verdict(&extended, &ctx, &cfg);
            assert!(
                v_ext.raw_score <= v.raw_score,
                "trial {trial}: raw_score increased after adding finding"
            );
            assert!(
                v_ext.final_score <= v.final_score,
                "trial {trial}: final_score increased after adding finding"
            );
            assert!(
                v_ext.cap_applied <= v.cap_applied,
                "trial {trial}: cap increased after adding finding"
            );

            // Invariant 4: Strict bit-for-bit permutation invariance.
            let mut perm = findings;
            shuffle_findings(&mut perm, &mut rng);
            let v_perm = compute_verdict(&perm, &ctx, &cfg);
            assert_eq!(
                v_perm.raw_score.to_bits(),
                v.raw_score.to_bits(),
                "trial {trial}: raw_score drifted across permutation"
            );
            assert_eq!(v_perm.final_score, v.final_score);
            assert_eq!(v_perm.cap_applied, v.cap_applied);
            assert_eq!(v_perm.cap_reason, v.cap_reason);
            assert_eq!(v_perm.verdict, v.verdict);
        }
    }
}
