//! Clean Architecture layer inference and explicit forbidden-edge checker.
//!
//! Only explicit `cfg.forbid` rules (e.g. `"domain -> infra"`) are enforced so
//! sibling or intentionally independent layers never generate false positives.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::config::LayerConfig;
use ur_core::types::{LayerViolation, Span};

/// Infers the architectural layer of a workspace-relative path using `layer_order`.
///
/// Matching is case-insensitive and prioritizes exact directory segments, then
/// filename stems, then `-`/`_`-delimited tokens in directory segments, and
/// finally `-`/`_`-delimited tokens in the filename stem.
pub fn infer_layer(rel_path: &str, layer_order: &[String]) -> Option<String> {
    if layer_order.is_empty() {
        return None;
    }

    let normalized = rel_path.replace('\\', "/");
    let raw_segments: Vec<&str> = normalized
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if raw_segments.is_empty() {
        return None;
    }

    let (dir_segments, file_stem) = match raw_segments.split_last() {
        Some((last, dirs)) => {
            let stem = match last.rsplit_once('.') {
                Some((prefix, _ext)) if !prefix.is_empty() => prefix,
                _ => *last,
            };
            (dirs, Some(stem))
        }
        None => (&[][..], None),
    };

    let lower_layers: Vec<(String, &str)> = layer_order
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| (l.trim().to_ascii_lowercase(), l.as_str()))
        .collect();

    // Pass 1: exact directory segment match (innermost directory checked first).
    for seg in dir_segments.iter().rev() {
        let lower_seg = seg.to_ascii_lowercase();
        for (layer_lower, layer_orig) in &lower_layers {
            if lower_seg == *layer_lower {
                return Some((*layer_orig).to_owned());
            }
        }
    }

    // Pass 2: exact filename stem match (e.g. `src/domain.rs`).
    if let Some(stem) = file_stem {
        let lower_stem = stem.to_ascii_lowercase();
        for (layer_lower, layer_orig) in &lower_layers {
            if lower_stem == *layer_lower {
                return Some((*layer_orig).to_owned());
            }
        }
    }

    // Pass 3: `-`/`_`-delimited token match in directory segments (e.g. `crates/ur-cli/src/main.rs`).
    for seg in dir_segments.iter().rev() {
        let lower_seg = seg.to_ascii_lowercase();
        for (layer_lower, layer_orig) in &lower_layers {
            if contains_delimited_token(&lower_seg, layer_lower) {
                return Some((*layer_orig).to_owned());
            }
        }
    }

    // Pass 4: `-`/`_`-delimited token match in filename stem (e.g. `app/infra_client.py`).
    if let Some(stem) = file_stem {
        let lower_stem = stem.to_ascii_lowercase();
        for (layer_lower, layer_orig) in &lower_layers {
            if contains_delimited_token(&lower_stem, layer_lower) {
                return Some((*layer_orig).to_owned());
            }
        }
    }

    None
}

/// Checks `edges` exclusively against explicit `cfg.forbid` layer rules.
///
/// Rules follow `"from_layer -> to_layer"` syntax (case-insensitive). Returned
/// violations are deduplicated and sorted deterministically by `(from_file, to_file, rule)`.
pub fn check_layer_violations(
    edges: &[(String, String)],
    spans: &BTreeMap<(String, String), Span>,
    cfg: &LayerConfig,
) -> Vec<LayerViolation> {
    let mut forbidden: BTreeSet<(String, String)> = BTreeSet::new();
    for raw_rule in &cfg.forbid {
        if let Some((from_raw, to_raw)) = raw_rule.split_once("->") {
            let from_layer = from_raw.trim().to_ascii_lowercase();
            let to_layer = to_raw.trim().to_ascii_lowercase();
            if !from_layer.is_empty() && !to_layer.is_empty() {
                forbidden.insert((from_layer, to_layer));
            }
        }
    }

    if forbidden.is_empty() || cfg.order.is_empty() {
        return Vec::new();
    }

    let mut layer_cache: BTreeMap<&str, Option<String>> = BTreeMap::new();
    let mut violations: Vec<LayerViolation> = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();

    for (from_file, to_file) in edges {
        let from_layer = layer_cache
            .entry(from_file.as_str())
            .or_insert_with(|| infer_layer(from_file, &cfg.order))
            .clone();
        let to_layer = layer_cache
            .entry(to_file.as_str())
            .or_insert_with(|| infer_layer(to_file, &cfg.order))
            .clone();

        let (Some(fl), Some(tl)) = (from_layer, to_layer) else {
            continue;
        };

        let key = (fl.to_ascii_lowercase(), tl.to_ascii_lowercase());
        if !forbidden.contains(&key) {
            continue;
        }

        let rule = format!("{fl} -> {tl}");
        if !seen.insert((from_file.clone(), to_file.clone(), rule.clone())) {
            continue;
        }

        let span = spans
            .get(&(from_file.clone(), to_file.clone()))
            .cloned()
            .unwrap_or_else(|| Span::synthetic(from_file.clone(), 1));

        violations.push(LayerViolation {
            from_file: from_file.clone(),
            to_file: to_file.clone(),
            from_layer: fl,
            to_layer: tl,
            rule,
            span,
        });
    }

    violations.sort_by(|a, b| {
        (&a.from_file, &a.to_file, &a.rule).cmp(&(&b.from_file, &b.to_file, &b.rule))
    });
    violations
}

/// Returns `true` when `needle` appears in `haystack` bounded by start/end, `-`, or `_`.
fn contains_delimited_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    for (idx, _) in haystack.match_indices(needle) {
        let before_ok = haystack[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| c == '-' || c == '_');
        let end = idx + needle.len();
        let after_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| c == '-' || c == '_');
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_layers_from_segments_and_delimited_tokens() {
        let order = LayerConfig::default().order;
        assert_eq!(
            infer_layer("src/domain/order.rs", &order).as_deref(),
            Some("domain")
        );
        assert_eq!(
            infer_layer("app/infra/db.py", &order).as_deref(),
            Some("infra")
        );
        assert_eq!(
            infer_layer("crates/ur-cli/src/main.rs", &order).as_deref(),
            Some("cli")
        );
        assert_eq!(
            infer_layer("src\\Domain\\User.rs", &order).as_deref(),
            Some("domain")
        );
        assert_eq!(
            infer_layer("src/infra/domain_model.rs", &order).as_deref(),
            Some("infra")
        );
        assert_eq!(infer_layer("src/client/http.rs", &order), None);
        assert_eq!(
            infer_layer("src/infra_client.py", &order).as_deref(),
            Some("infra")
        );
    }

    #[test]
    fn enforces_only_explicit_forbid_rules() {
        let cfg = LayerConfig::default();
        let edges = vec![
            (
                "src/domain/order.rs".to_string(),
                "src/infra/db.rs".to_string(),
            ),
            (
                "src/infra/db.rs".to_string(),
                "src/domain/order.rs".to_string(),
            ),
            (
                "src/service/api.rs".to_string(),
                "src/domain/order.rs".to_string(),
            ),
        ];
        let mut spans = BTreeMap::new();
        spans.insert(
            (
                "src/domain/order.rs".to_string(),
                "src/infra/db.rs".to_string(),
            ),
            Span::synthetic("src/domain/order.rs", 12),
        );

        let violations = check_layer_violations(&edges, &spans, &cfg);
        assert_eq!(violations.len(), 1);
        let v = &violations[0];
        assert_eq!(v.from_layer, "domain");
        assert_eq!(v.to_layer, "infra");
        assert_eq!(v.rule, "domain -> infra");
        assert_eq!(v.span.start_line, 12);
    }
}
