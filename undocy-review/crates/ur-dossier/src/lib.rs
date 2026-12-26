//! Living pedagogical dossier registry for `undocy-review`.
//!
//! Maps every built-in rule ID (and declarative `PAT-*` fallback rules) to a
//! structured [`DossierEntry`] covering root cause, blast radius, real-world
//! incident classes, safe remediation patterns, and primary references.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod architecture;
mod correctness;
mod patterns;
mod security;

use std::collections::BTreeMap;
use std::sync::LazyLock;

use ur_core::{DossierEntry, Pillar};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Static backing record for one dossier entry.
#[derive(Copy, Clone, Debug)]
pub(crate) struct RawDossier {
    pub(crate) rule_id: &'static str,
    pub(crate) title: &'static str,
    pub(crate) cwe: Option<&'static str>,
    pub(crate) pillar: Pillar,
    pub(crate) root_cause: &'static str,
    pub(crate) blast_radius: &'static str,
    pub(crate) real_world_casualties: &'static str,
    pub(crate) safe_fix_pattern: &'static str,
    pub(crate) references: &'static [&'static str],
}

impl RawDossier {
    fn to_entry(self) -> DossierEntry {
        DossierEntry {
            rule_id: self.rule_id.to_owned(),
            title: self.title.to_owned(),
            cwe: self.cwe.map(str::to_owned),
            pillar: self.pillar,
            root_cause: self.root_cause.to_owned(),
            blast_radius: self.blast_radius.to_owned(),
            real_world_casualties: self.real_world_casualties.to_owned(),
            safe_fix_pattern: self.safe_fix_pattern.to_owned(),
            references: self.references.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

/// Deterministic ordered registry keyed by canonical uppercase rule ID.
static REGISTRY: LazyLock<BTreeMap<&'static str, &'static RawDossier>> = LazyLock::new(|| {
    let mut map = BTreeMap::new();
    let sections: [&[RawDossier]; 4] = [
        security::ENTRIES,
        correctness::ENTRIES,
        architecture::ENTRIES,
        patterns::ENTRIES,
    ];
    for section in sections {
        for entry in section {
            map.insert(entry.rule_id, entry);
        }
    }
    map
});

/// Looks up a dossier entry by `rule_id` (case-insensitive, trimmed).
///
/// Lookup order:
/// 1. Exact match against registered built-in rule IDs.
/// 2. Prefix fallback returning the generic `PAT-*` dossier for custom
///    declarative `PAT-<name>` rules (or literal `"PAT-*"`).
/// 3. Unambiguous numbered-variant fallback when `rule_id` shares a
///    multi-segment stem (at least two `-`-delimited prefix tokens) followed by
///    ASCII digits and matches exactly one registered entry of the same shape
///    (for example, `"SEC-SQLI-002"` resolves to `"SEC-SQLI-001"`).
///
/// Returns `None` when the input is blank or does not match any known rule.
pub fn get_dossier(rule_id: &str) -> Option<DossierEntry> {
    let normalized = rule_id.trim().to_ascii_uppercase();
    if normalized.is_empty() {
        return None;
    }

    if let Some(entry) = REGISTRY.get(normalized.as_str()) {
        return Some(entry.to_entry());
    }

    prefix_fallback(&normalized).map(|entry| entry.to_entry())
}

/// Returns all registered concrete dossier entries sorted deterministically by
/// canonical `rule_id`.
///
/// The generic `"PAT-*"` fallback template is intentionally excluded from this
/// listing so callers enumerate only concrete rule identifiers.
pub fn list_dossiers() -> Vec<DossierEntry> {
    REGISTRY.values().map(|entry| entry.to_entry()).collect()
}

/// Returns all registered concrete rule IDs in deterministic sorted order.
pub fn dossier_ids() -> Vec<&'static str> {
    REGISTRY.keys().copied().collect()
}

/// Resolves safe prefix fallbacks for custom `PAT-*` rules and unambiguous
/// numbered sub-family variants.
fn prefix_fallback(normalized: &str) -> Option<&'static RawDossier> {
    if normalized == "PAT-*" {
        return Some(&patterns::FALLBACK_PATTERN);
    }
    if let Some(suffix) = normalized.strip_prefix("PAT-") {
        if suffix.bytes().any(|b| b.is_ascii_alphanumeric()) {
            return Some(&patterns::FALLBACK_PATTERN);
        }
    }

    // Require at least two dash-separated stem segments (e.g., "SEC-SQLI-") so
    // broad families such as "CONC-" or "BUG-" never fold unrelated rules.
    let (prefix, trailing) = normalized.rsplit_once('-')?;
    if trailing.is_empty() || !trailing.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !prefix.contains('-') {
        return None;
    }
    let stem = format!("{prefix}-");

    let mut matched: Option<&'static RawDossier> = None;
    for (candidate_id, entry) in REGISTRY.iter() {
        let Some(candidate_tail) = candidate_id.strip_prefix(stem.as_str()) else {
            continue;
        };
        if candidate_tail.is_empty() || !candidate_tail.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if matched.is_some() {
            return None;
        }
        matched = Some(*entry);
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED_IDS: &[&str] = &[
        "SEC-SQLI-001",
        "SEC-CMDI-001",
        "SEC-PATH-001",
        "SEC-XSS-001",
        "SEC-DESER-001",
        "SEC-SECRET-001",
        "SEC-TIMING-001",
        "CONC-001",
        "CONC-002",
        "RES-001",
        "INV-DIV-001",
        "INV-IDX-001",
        "INV-NULL-001",
        "EFF-ASYNC-BLOCK-001",
        "BUG-MUT-DEFAULT-001",
        "BUG-GLOBAL-MUT-001",
        "BUG-EXCEPT-SWALLOW-001",
        "BUG-UNSAFE-001",
        "ARCH-CYCLE-001",
        "LAYER-001",
        "CLONE-001",
        "SLOP-UNWRAP-001",
        "SLOP-SUPPRESS-001",
        "SLOP-COMPLEX-001",
        "STATE-001",
        "BRIDGE-001",
        "PAT-PY-EVAL",
        "PAT-PY-EXEC",
        "PAT-PY-PICKLE",
        "PAT-PY-SHELL-TRUE",
        "PAT-RS-MEM-TRANSMUTE",
        "PAT-RS-UNWRAP",
        "PAT-RS-TODO",
    ];

    const EXPECTED_CWES: &[(&str, &str)] = &[
        ("SEC-SQLI-001", "CWE-89"),
        ("SEC-CMDI-001", "CWE-78"),
        ("SEC-PATH-001", "CWE-22"),
        ("SEC-XSS-001", "CWE-79"),
        ("SEC-DESER-001", "CWE-502"),
        ("SEC-SECRET-001", "CWE-798"),
        ("SEC-TIMING-001", "CWE-208"),
        ("CONC-001", "CWE-833"),
        ("CONC-002", "CWE-833 / CWE-667"),
        ("RES-001", "CWE-404 / CWE-772"),
        ("INV-DIV-001", "CWE-369"),
        ("INV-IDX-001", "CWE-125 / CWE-787"),
        ("INV-NULL-001", "CWE-476"),
        ("EFF-ASYNC-BLOCK-001", "CWE-400"),
        ("BUG-GLOBAL-MUT-001", "CWE-362"),
        ("BUG-EXCEPT-SWALLOW-001", "CWE-396 / CWE-390"),
        ("PAT-PY-EVAL", "CWE-94"),
        ("PAT-PY-EXEC", "CWE-94"),
        ("PAT-PY-PICKLE", "CWE-502"),
        ("PAT-PY-SHELL-TRUE", "CWE-78"),
        ("PAT-RS-MEM-TRANSMUTE", "CWE-704"),
    ];

    #[test]
    fn no_duplicate_rule_ids_across_sections() {
        let total = security::ENTRIES.len()
            + correctness::ENTRIES.len()
            + architecture::ENTRIES.len()
            + patterns::ENTRIES.len();
        assert_eq!(REGISTRY.len(), total, "duplicate rule_id detected");
        assert_eq!(total, REQUIRED_IDS.len(), "registry count mismatch");
    }

    #[test]
    fn all_required_rule_ids_resolve_with_complete_fields() {
        for id in REQUIRED_IDS {
            let entry = get_dossier(id).expect("required rule id must resolve");
            assert_eq!(entry.rule_id, *id);
            assert!(!entry.title.trim().is_empty(), "{id} title empty");
            assert!(!entry.root_cause.trim().is_empty(), "{id} root_cause empty");
            assert!(
                !entry.blast_radius.trim().is_empty(),
                "{id} blast_radius empty"
            );
            assert!(
                !entry.real_world_casualties.trim().is_empty(),
                "{id} real_world_casualties empty"
            );
            assert!(
                !entry.safe_fix_pattern.trim().is_empty(),
                "{id} safe_fix_pattern empty"
            );
            assert!(
                !entry.references.is_empty(),
                "{id} must include at least one reference"
            );
        }
    }

    #[test]
    fn expected_cwes_and_pattern_pillars_match_spec() {
        for (id, expected_cwe) in EXPECTED_CWES {
            let entry = get_dossier(id).expect("rule id must resolve");
            assert_eq!(
                entry.cwe.as_deref(),
                Some(*expected_cwe),
                "CWE mismatch for {id}"
            );
        }

        let eval = get_dossier("PAT-PY-EVAL").expect("PAT-PY-EVAL must resolve");
        assert_eq!(eval.pillar, Pillar::Security);
        let transmute =
            get_dossier("PAT-RS-MEM-TRANSMUTE").expect("PAT-RS-MEM-TRANSMUTE must resolve");
        assert_eq!(transmute.pillar, Pillar::Correctness);
        let unwrap = get_dossier("PAT-RS-UNWRAP").expect("PAT-RS-UNWRAP must resolve");
        assert_eq!(unwrap.pillar, Pillar::Hygiene);
        let unfinished = get_dossier("PAT-RS-TODO").expect("PAT-RS-TODO must resolve");
        assert_eq!(unfinished.pillar, Pillar::Hygiene);
    }

    #[test]
    fn case_insensitive_trimmed_lookup() {
        let lower = get_dossier("  sec-sqli-001\t\n").expect("lowercase lookup must resolve");
        let exact = get_dossier("SEC-SQLI-001").expect("exact lookup must resolve");
        assert_eq!(lower, exact);

        let mixed = get_dossier("PaT-pY-pIcKlE").expect("mixed-case lookup must resolve");
        assert_eq!(mixed.rule_id, "PAT-PY-PICKLE");
    }

    #[test]
    fn list_and_ids_are_strictly_sorted_and_deterministic() {
        let ids_a = dossier_ids();
        let ids_b = dossier_ids();
        assert_eq!(ids_a, ids_b);
        assert_eq!(ids_a.len(), REQUIRED_IDS.len());
        assert!(!ids_a.contains(&"PAT-*"));

        let mut expected_sorted = REQUIRED_IDS.to_vec();
        expected_sorted.sort_unstable();
        assert_eq!(ids_a, expected_sorted);

        let list = list_dossiers();
        let list_ids: Vec<&str> = list.iter().map(|entry| entry.rule_id.as_str()).collect();
        assert_eq!(list_ids, expected_sorted);
    }

    #[test]
    fn prefix_fallback_and_unknown_ids() {
        let custom = get_dossier("pat-custom-check").expect("PAT-* fallback must resolve");
        assert_eq!(custom.rule_id, "PAT-*");
        assert!(!custom.title.is_empty());
        assert!(!custom.safe_fix_pattern.is_empty());

        let wildcard = get_dossier("PAT-*").expect("literal PAT-* must resolve");
        assert_eq!(wildcard, custom);

        let variant = get_dossier("sec-sqli-002").expect("unique numbered variant must resolve");
        assert_eq!(variant.rule_id, "SEC-SQLI-001");

        assert!(get_dossier("").is_none());
        assert!(get_dossier("   ").is_none());
        assert!(get_dossier("UNKNOWN-001").is_none());
        assert!(get_dossier("SEC-NONEXISTENT-001").is_none());
        assert!(get_dossier("CONC-999").is_none());
        assert!(get_dossier("PAT-").is_none());
        assert!(get_dossier("PAT---").is_none());
        assert!(get_dossier("SEC-SQLI-ALPHA").is_none());
    }
}
