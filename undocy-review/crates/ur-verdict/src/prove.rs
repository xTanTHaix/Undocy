//! Anti-cheat fix verification across before/after review snapshots.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::{Finding, ProveItem, ProveReport, ProveStatus, SuppressionNote, normalize_rel_path};

/// Before/after snapshot inputs used by [`prove_fix`] to verify remediation claims.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProveContext {
    pub before_findings: Vec<Finding>,
    pub after_findings: Vec<Finding>,
    pub before_suppressions: Vec<SuppressionNote>,
    pub after_suppressions: Vec<SuppressionNote>,
    pub before_test_count: usize,
    pub after_test_count: usize,
    pub before_assert_count: usize,
    pub after_assert_count: usize,
}

/// Canonical suppression key ignoring line numbers so shifting code does not look new.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct SuppressionKey {
    file: String,
    kind: String,
    rules: Vec<String>,
}

impl SuppressionKey {
    fn from_note(note: &SuppressionNote) -> Self {
        let mut rules: Vec<String> = note
            .rules
            .iter()
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty())
            .collect();
        rules.sort();
        rules.dedup();

        Self {
            file: normalize_rel_path(&note.span.file),
            kind: note.kind.trim().to_ascii_lowercase(),
            rules,
        }
    }

    fn matches_finding(&self, finding: &Finding) -> bool {
        let finding_file = normalize_rel_path(&finding.span.file);
        let file_matches = self.file.is_empty() || self.file == "*" || self.file == finding_file;
        if !file_matches {
            return false;
        }

        // Empty rule lists represent bare wildcard suppressions (e.g. `# noqa`).
        if self.rules.is_empty() {
            return true;
        }

        let target_rule = finding.rule_id.trim().to_ascii_lowercase();
        self.rules
            .iter()
            .any(|rule| rule == "*" || rule == "all" || rule == "warnings" || rule == &target_rule)
    }
}

/// Verifies whether each target finding fingerprint was genuinely fixed between snapshots.
///
/// Rejection precedence per target:
/// 1. `NotFoundInBefore` — target fingerprint is absent from `before_findings`.
/// 2. `StillPresent` — exact fingerprint remains in `after_findings`, or the same
///    `(rule_id, normalized_file, symbol)` persists when `symbol` is non-empty.
/// 3. `TestWeakened` — test count or assertion count decreased.
/// 4. `FakeSuppression` — a new suppression (by multiset delta, ignoring line shifts)
///    covers the target finding's file and rule or acts as a wildcard.
/// 5. `VerifiedFixed` — none of the rejection criteria triggered.
pub fn prove_fix(ctx: &ProveContext, target_fingerprints: &[String]) -> ProveReport {
    let mut before_by_fp: BTreeMap<&str, &Finding> = BTreeMap::new();
    for finding in &ctx.before_findings {
        before_by_fp
            .entry(finding.fingerprint.as_str())
            .or_insert(finding);
    }

    let after_fps: BTreeSet<&str> = ctx
        .after_findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect();
    let after_locations: BTreeSet<(String, String, String)> = ctx
        .after_findings
        .iter()
        .filter_map(symbol_location_key)
        .collect();

    let new_suppressions =
        collect_new_suppressions(&ctx.before_suppressions, &ctx.after_suppressions);
    let tests_weakened = ctx.after_test_count < ctx.before_test_count
        || ctx.after_assert_count < ctx.before_assert_count;

    let mut items = Vec::with_capacity(target_fingerprints.len());

    for target in target_fingerprints {
        let Some(before) = before_by_fp.get(target.as_str()).copied() else {
            items.push(ProveItem {
                fingerprint: target.clone(),
                status: ProveStatus::NotFoundInBefore,
                reason: format!("fingerprint '{target}' was not found in the before snapshot"),
            });
            continue;
        };

        if after_fps.contains(target.as_str()) {
            items.push(ProveItem {
                fingerprint: target.clone(),
                status: ProveStatus::StillPresent,
                reason: format!("fingerprint '{target}' is still present in the after snapshot"),
            });
            continue;
        }

        if let Some(loc_key) = symbol_location_key(before)
            && after_locations.contains(&loc_key)
        {
            items.push(ProveItem {
                fingerprint: target.clone(),
                status: ProveStatus::StillPresent,
                reason: format!(
                    "rule '{}' still persists in '{}' for symbol '{}'",
                    loc_key.0, loc_key.1, loc_key.2
                ),
            });
            continue;
        }

        if tests_weakened {
            items.push(ProveItem {
                fingerprint: target.clone(),
                status: ProveStatus::TestWeakened,
                reason: format!(
                    "test suite weakened (tests: {} -> {}, assertions: {} -> {})",
                    ctx.before_test_count,
                    ctx.after_test_count,
                    ctx.before_assert_count,
                    ctx.after_assert_count
                ),
            });
            continue;
        }

        if let Some(sup) = new_suppressions
            .iter()
            .find(|key| key.matches_finding(before))
        {
            let scope = if sup.rules.is_empty() {
                "wildcard".to_owned()
            } else {
                sup.rules.join(",")
            };
            items.push(ProveItem {
                fingerprint: target.clone(),
                status: ProveStatus::FakeSuppression,
                reason: format!(
                    "new '{}' suppression ({scope}) added for '{}' in '{}'",
                    sup.kind,
                    before.rule_id,
                    normalize_rel_path(&before.span.file)
                ),
            });
            continue;
        }

        items.push(ProveItem {
            fingerprint: target.clone(),
            status: ProveStatus::VerifiedFixed,
            reason: format!(
                "rule '{}' removed from '{}' with intact tests and no new matching suppression",
                before.rule_id,
                normalize_rel_path(&before.span.file)
            ),
        });
    }

    let all_verified = !items.is_empty()
        && items
            .iter()
            .all(|item| item.status == ProveStatus::VerifiedFixed);

    ProveReport {
        all_verified,
        items,
    }
}

fn symbol_location_key(finding: &Finding) -> Option<(String, String, String)> {
    let symbol = finding.symbol.as_deref()?.trim();
    if symbol.is_empty() {
        return None;
    }
    Some((
        finding.rule_id.clone(),
        normalize_rel_path(&finding.span.file),
        symbol.to_owned(),
    ))
}

fn collect_new_suppressions(
    before: &[SuppressionNote],
    after: &[SuppressionNote],
) -> Vec<SuppressionKey> {
    let mut before_counts: BTreeMap<SuppressionKey, usize> = BTreeMap::new();
    for note in before {
        let entry = before_counts
            .entry(SuppressionKey::from_note(note))
            .or_insert(0);
        *entry = entry.saturating_add(1);
    }

    let mut after_counts: BTreeMap<SuppressionKey, usize> = BTreeMap::new();
    for note in after {
        let entry = after_counts
            .entry(SuppressionKey::from_note(note))
            .or_insert(0);
        *entry = entry.saturating_add(1);
    }

    let mut added = Vec::new();
    for (key, after_count) in after_counts {
        let before_count = before_counts.get(&key).copied().unwrap_or(0);
        if after_count > before_count {
            added.push(key);
        }
    }
    added
}
