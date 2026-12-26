//! Candidate input alphabet synthesis (`Σ`) with AST literal constant seeding (Trap #4)
//! and combinatorial explosion caps (Trap #5).

use std::collections::BTreeSet;

use undocy_automata::{ActionSpec, ActionTag, ParamClass};

use crate::manifest::{
    ExtractedAction, NormalizerRuleHint, ProposedAlphabet, QuarantineRecommendation,
    SideEffectKind, TargetEntry, TargetKind, default_param_classes_for_hint,
};
use crate::reset_detector::detect_reset_strategy;

/// Abstraction granularity requested by `undocy_propose_alphabet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbstractionLevel {
    /// Minimal parameterless or single-representative actions for fastest TTT pass.
    Coarse,
    /// Representative equivalence classes + top AST literal constants (default).
    Standard,
    /// Finer equivalence partition including more AST literals per action.
    Fine,
}

impl AbstractionLevel {
    /// Parse a wire string (`"coarse"|"standard"|"fine"`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "coarse" => Some(Self::Coarse),
            "standard" => Some(Self::Standard),
            "fine" => Some(Self::Fine),
            _ => None,
        }
    }
}

fn infer_tags(action: &ExtractedAction) -> Vec<ActionTag> {
    let name = action.name.to_ascii_lowercase();
    let entry = action.entrypoint.to_ascii_lowercase();
    let mut tags = BTreeSet::new();
    if name.contains("login")
        || name.contains("auth")
        || name.contains("signin")
        || entry.contains("/login")
        || entry.contains("/auth")
    {
        tags.insert(ActionTag::Auth);
    }
    if name.contains("logout") || name.contains("revoke") || name.contains("signout") {
        tags.insert(ActionTag::RevokeAuth);
        tags.insert(ActionTag::Idempotent);
    }
    if name.contains("admin")
        || name.contains("secret")
        || name.contains("grant")
        || name.contains("priv")
        || name.contains("export")
        || entry.contains("/admin")
    {
        tags.insert(ActionTag::Privileged);
    }
    if name.contains("cancel")
        || name.contains("delete")
        || name.contains("reset")
        || name.contains("close")
    {
        tags.insert(ActionTag::Idempotent);
        tags.insert(ActionTag::Mutating);
    }
    if name.starts_with("get_")
        || name.starts_with("fetch")
        || name.starts_with("read_")
        || name.starts_with("list_")
        || entry.starts_with("GET ")
    {
        tags.insert(ActionTag::ReadOnly);
    } else if name.contains("set_")
        || name.contains("update")
        || name.contains("create")
        || name.contains("write")
        || name.contains("withdraw")
        || name.contains("deposit")
        || name.contains("charge")
        || name.contains("pay")
        || entry.starts_with("POST ")
        || entry.starts_with("PUT ")
        || entry.starts_with("DELETE ")
    {
        tags.insert(ActionTag::Mutating);
    }
    tags.into_iter().collect()
}

fn pick_param_variants(
    action: &ExtractedAction,
    target_literals: &[String],
    level: AbstractionLevel,
    remaining_slots: usize,
) -> Vec<Vec<ParamClass>> {
    if action.params.is_empty() || level == AbstractionLevel::Coarse {
        if action.params.is_empty() {
            return vec![Vec::new()];
        }
        let defaults: Vec<ParamClass> = action
            .params
            .iter()
            .map(|p| ParamClass {
                name: p.name.clone(),
                class_label: "default".to_owned(),
                sample_value: p
                    .default_value
                    .clone()
                    .unwrap_or_else(|| "\"sample\"".to_owned()),
            })
            .collect();
        return vec![defaults];
    }

    let mut merged_literals: Vec<String> = action.literals.clone();
    for lit in target_literals {
        if !merged_literals.contains(lit) {
            merged_literals.push(lit.clone());
        }
    }

    let max_per_action = match level {
        AbstractionLevel::Coarse => 1,
        AbstractionLevel::Standard => 2.min(remaining_slots.max(1)),
        AbstractionLevel::Fine => 4.min(remaining_slots.max(1)),
    };

    // Expand along the first parameter to keep |Σ| strictly bounded (Trap #5).
    let primary = &action.params[0];
    let primary_classes = default_param_classes_for_hint(
        &primary.name,
        primary.type_hint.as_deref(),
        &merged_literals,
    );

    let mut variants = Vec::new();
    let other_defaults: Vec<ParamClass> = action.params[1..]
        .iter()
        .map(|p| ParamClass {
            name: p.name.clone(),
            class_label: "default".to_owned(),
            sample_value: p.default_value.clone().unwrap_or_else(|| "0".to_owned()),
        })
        .collect();

    // Prioritize AST-extracted literals first (Trap #4 magic-value guard busting!), then standard classes.
    let mut ordered = primary_classes;
    ordered.sort_by_key(|c| {
        if c.class_label.starts_with("lit_") {
            0
        } else {
            1
        }
    });

    for p_class in ordered.into_iter().take(max_per_action) {
        let mut row = Vec::with_capacity(action.params.len());
        row.push(p_class);
        row.extend(other_defaults.iter().cloned());
        variants.push(row);
    }
    if variants.is_empty() {
        variants.push(Vec::new());
    }
    variants
}

/// Synthesize a bounded candidate input alphabet (`Σ`), reset strategy, quarantine advice,
/// and normalizer hints for a discovered [`TargetEntry`].
#[must_use]
pub fn synthesize_candidate_alphabet(
    target: &TargetEntry,
    max_actions: usize,
    abstraction: AbstractionLevel,
) -> ProposedAlphabet {
    let cap = max_actions.clamp(1, 64);
    let mut alphabet: Vec<ActionSpec> = Vec::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut total_candidates = 0usize;

    // Filter out private helpers unless target has no public actions at all.
    let public_actions: Vec<&ExtractedAction> = target
        .actions
        .iter()
        .filter(|a| !a.name.starts_with('_'))
        .collect();
    let source_actions: Vec<&ExtractedAction> = if public_actions.is_empty() {
        target.actions.iter().collect()
    } else {
        public_actions
    };

    for action in source_actions {
        let tags = infer_tags(action);
        let remaining = cap.saturating_sub(alphabet.len());
        let variants = pick_param_variants(action, &target.literals, abstraction, remaining);
        total_candidates += variants.len();

        for (v_idx, params) in variants.into_iter().enumerate() {
            if alphabet.len() >= cap {
                continue;
            }
            let base_name =
                if params.is_empty() || (v_idx == 0 && abstraction == AbstractionLevel::Coarse) {
                    action.name.clone()
                } else {
                    format!("{}__{}", action.name, params[0].class_label)
                };
            let mut candidate = base_name.clone();
            let mut disambig = 1usize;
            while seen_names.contains(&candidate) {
                candidate = format!("{base_name}_{disambig}");
                disambig += 1;
            }
            seen_names.insert(candidate.clone());
            alphabet.push(ActionSpec {
                name: candidate,
                entrypoint: action.entrypoint.clone(),
                params,
                tags: tags.clone(),
                refined_from: None,
            });
        }
    }

    // Fallback probe symbol when a target had zero parsed callables.
    if alphabet.is_empty() {
        alphabet.push(ActionSpec {
            name: "invoke_default".to_owned(),
            entrypoint: target.file.clone(),
            params: Vec::new(),
            tags: Vec::new(),
            refined_from: None,
        });
    }

    let pruned_count = total_candidates.saturating_sub(alphabet.len());
    let reset_strategy = detect_reset_strategy(target);

    let needs_loopback = matches!(
        target.kind,
        TargetKind::PythonHttpApp | TargetKind::RustHttpService
    ) || target
        .side_effects
        .iter()
        .any(|s| s.kind == SideEffectKind::NetworkEgress && s.detail.contains("127.0.0.1"));
    let native_extension_risk = target.kind == TargetKind::PyO3Bridge
        || target
            .side_effects
            .iter()
            .any(|s| s.kind == SideEffectKind::NativeFfi);

    let mut reasons = Vec::new();
    if target
        .side_effects
        .iter()
        .any(|s| s.kind == SideEffectKind::FilesystemWrite)
    {
        reasons.push("static filesystem write calls detected; redirect to VFS/tempdir".to_owned());
    }
    if target
        .side_effects
        .iter()
        .any(|s| s.kind == SideEffectKind::SubprocessExec)
    {
        reasons.push("static subprocess spawn calls detected; blocked under quarantine".to_owned());
    }
    if native_extension_risk {
        reasons.push(
            "native C-extension/ctypes/FFI usage detected; interpreter hooks cannot intercept raw syscalls"
                .to_owned(),
        );
    }
    if needs_loopback {
        reasons.push("HTTP/loopback service detected; allow_loopback recommended".to_owned());
    }
    if reasons.is_empty() {
        reasons.push("strict hermetic quarantine recommended by default".to_owned());
    }

    let quarantine_policy = QuarantineRecommendation {
        mode: if needs_loopback {
            "allow_loopback".to_owned()
        } else {
            "strict".to_owned()
        },
        native_extension_risk,
        reasons,
    };

    let normalizer_rules = vec![
        NormalizerRuleHint {
            id: "sort_json_keys".to_owned(),
            description: "Canonicalize JSON object key order prior to hashing output symbols."
                .to_owned(),
        },
        NormalizerRuleHint {
            id: "uuid".to_owned(),
            description: "Mask RFC 4122 UUIDs as <UUID>.".to_owned(),
        },
        NormalizerRuleHint {
            id: "iso_timestamp".to_owned(),
            description: "Mask ISO-8601 and epoch timestamps as <TS>.".to_owned(),
        },
        NormalizerRuleHint {
            id: "hex_addr".to_owned(),
            description: "Mask hex pointers and memory addresses as <HEX_ADDR>.".to_owned(),
        },
    ];

    ProposedAlphabet {
        target_id: target.target_id.clone(),
        alphabet,
        reset_strategy,
        quarantine_policy,
        normalizer_rules,
        pruned_count,
    }
}
