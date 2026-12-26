//! Cross-language PyO3 bridge linker matching Rust exports against Python imports/actions.

use std::collections::{BTreeMap, BTreeSet};

use crate::manifest::{
    ExtractedAction, FileAnalysis, PyO3Link, RustPyO3Export, SideEffectHint, SideEffectKind,
    TargetEntry, TargetKind,
};

const GENERIC_PYMETHOD_NAMES: &[&str] = &[
    "new", "init", "get", "set", "run", "reset", "close", "len", "str", "repr", "clear", "update",
];

/// Cross-reference Rust PyO3 exports (`#[pyfunction]`, `#[pyclass]`, `#[pymethods]`,
/// `#[pymodule]`) against Python imports and discovered Python targets.
///
/// Emits deterministic, duplicate-free [`PyO3Link`] records (with `ffi_panic_risk = true`
/// for Trap #15) and synthesized [`TargetEntry`] items tagged with [`TargetKind::PyO3Bridge`].
#[must_use]
pub fn link_pyo3_bridges(
    files: &[FileAnalysis],
    manifest_hints: &[String],
) -> (Vec<PyO3Link>, Vec<TargetEntry>) {
    // 1. Collect normalized Cargo package/lib hints plus any #[pymodule] names.
    let mut module_hints: BTreeSet<String> = manifest_hints
        .iter()
        .map(|h| h.trim().replace('-', "_"))
        .filter(|h| !h.is_empty())
        .collect();

    let mut exports_by_key: BTreeMap<(String, String), RustPyO3Export> = BTreeMap::new();
    let mut rust_files_by_path: BTreeMap<&str, &FileAnalysis> = BTreeMap::new();
    let mut py_files: Vec<&FileAnalysis> = Vec::new();

    for file in files {
        if file.rel_path.ends_with(".rs") {
            rust_files_by_path.insert(file.rel_path.as_str(), file);
            if !file.is_test_file {
                for export in &file.rust_pyo3_exports {
                    if export.kind == "pymodule" {
                        module_hints.insert(export.python_name.replace('-', "_"));
                    }
                    let key = (export.python_name.clone(), export.rust_symbol.clone());
                    exports_by_key
                        .entry(key)
                        .and_modify(|existing| {
                            if (export.file.as_str(), export.line)
                                < (existing.file.as_str(), existing.line)
                            {
                                *existing = export.clone();
                            }
                        })
                        .or_insert_with(|| export.clone());
                }
            }
        } else if file.rel_path.ends_with(".py") {
            py_files.push(file);
        }
    }

    py_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut links = Vec::with_capacity(exports_by_key.len());
    let mut targets = Vec::with_capacity(exports_by_key.len());

    for export in exports_by_key.values() {
        let mut callers = BTreeSet::new();
        let mut caller_digests = BTreeMap::new();

        for py in &py_files {
            if python_file_matches_export(py, export, &module_hints) {
                callers.insert(py.rel_path.clone());
                caller_digests.insert(py.rel_path.clone(), py.blake3_digest.as_str());
            }
        }

        let python_callers: Vec<String> = callers.into_iter().collect();
        links.push(PyO3Link {
            rust_symbol: export.rust_symbol.clone(),
            python_name: export.python_name.clone(),
            rust_file: export.file.clone(),
            rust_line: export.line,
            python_callers: python_callers.clone(),
            ffi_panic_risk: true,
        });

        let rust_file = rust_files_by_path.get(export.file.as_str()).copied();
        targets.push(synthesize_bridge_target(
            export,
            rust_file,
            &python_callers,
            &caller_digests,
        ));
    }

    links.sort_by(|a, b| {
        a.python_name
            .cmp(&b.python_name)
            .then_with(|| a.rust_symbol.cmp(&b.rust_symbol))
            .then_with(|| a.rust_file.cmp(&b.rust_file))
            .then_with(|| a.rust_line.cmp(&b.rust_line))
    });
    targets.sort_by(|a, b| a.target_id.cmp(&b.target_id));
    targets.dedup_by(|a, b| a.target_id == b.target_id);

    (links, targets)
}

fn python_file_matches_export(
    py: &FileAnalysis,
    export: &RustPyO3Export,
    module_hints: &BTreeSet<String>,
) -> bool {
    let imports_module_hint = py.python_imports.iter().any(|imp| {
        module_hints
            .iter()
            .any(|hint| token_matches_ident(imp, hint))
    });

    if export.kind == "pymodule" {
        return token_list_matches(&py.python_imports, &export.python_name)
            || token_list_matches(&py.python_imports, &export.rust_symbol)
            || imports_module_hint;
    }

    let owner_type = export.rust_symbol.split_once("::").map(|(owner, _)| owner);

    // 1. Direct import match against Python-facing name or raw Rust symbol.
    if token_list_matches(&py.python_imports, &export.python_name) {
        let is_generic = export.kind == "pymethods"
            && GENERIC_PYMETHOD_NAMES.contains(&export.python_name.as_str());
        if !is_generic || imports_module_hint || owner_referenced(py, owner_type) {
            return true;
        }
    }
    if export.rust_symbol != export.python_name
        && token_list_matches(&py.python_imports, &export.rust_symbol)
    {
        return true;
    }

    // 2. Qualified `Owner.method` import match for #[pymethods].
    if let Some(owner) = owner_type {
        let dotted = format!("{owner}.{}", export.python_name);
        if py.python_imports.iter().any(|imp| imp.contains(&dotted)) {
            return true;
        }
    }

    // 3. Python target action/symbol/entrypoint references.
    for target in &py.targets {
        if let Some(sym) = &target.symbol
            && (sym == &export.python_name || sym == &export.rust_symbol)
        {
            return true;
        }
        for action in &target.actions {
            let matches_action = action.name == export.python_name
                || action.name == export.rust_symbol
                || token_matches_ident(&action.entrypoint, &export.python_name);
            if matches_action {
                let is_generic = export.kind == "pymethods"
                    && GENERIC_PYMETHOD_NAMES.contains(&export.python_name.as_str());
                if !is_generic || imports_module_hint || owner_referenced(py, owner_type) {
                    return true;
                }
            }
        }
    }

    // 4. Module-level fallback when Python imports the crate's maturin module directly.
    if imports_module_hint {
        return match export.kind.as_str() {
            "pyfunction" | "pyclass" => true,
            "pymethods" => owner_referenced(py, owner_type),
            _ => false,
        };
    }

    false
}

fn owner_referenced(py: &FileAnalysis, owner_type: Option<&str>) -> bool {
    let Some(owner) = owner_type else {
        return false;
    };
    if token_list_matches(&py.python_imports, owner) {
        return true;
    }
    py.targets.iter().any(|t| {
        t.symbol.as_deref() == Some(owner)
            || t.actions
                .iter()
                .any(|a| token_matches_ident(&a.entrypoint, owner))
    })
}

fn token_list_matches(tokens: &[String], ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    tokens.iter().any(|tok| token_matches_ident(tok, ident))
}

fn token_matches_ident(token: &str, ident: &str) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty() || ident.is_empty() {
        return false;
    }
    if trimmed == ident {
        return true;
    }
    trimmed
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .any(|seg| seg == ident || seg.ends_with(&format!("::{ident}")))
}

fn synthesize_bridge_target(
    export: &RustPyO3Export,
    rust_file: Option<&FileAnalysis>,
    python_callers: &[String],
    caller_digests: &BTreeMap<String, &str>,
) -> TargetEntry {
    let target_id = format!("pyo3:{}<->{}", export.python_name, export.rust_symbol);
    let mut actions = Vec::new();
    let mut env_reads = BTreeSet::new();
    let mut literals = BTreeSet::new();
    let mut stateful_hints = BTreeSet::new();
    let mut side_effects = vec![SideEffectHint {
        kind: SideEffectKind::NativeFfi,
        file: export.file.clone(),
        line: export.line,
        detail: format!(
            "#[{}] {} <-> {} (panic-across-FFI risk)",
            export.kind, export.python_name, export.rust_symbol
        ),
    }];
    let mut base_score: u8 = 55;

    if let Some(rs) = rust_file {
        env_reads.extend(rs.env_reads.iter().cloned());
        if let Some((owner, method_name)) = export.rust_symbol.split_once("::") {
            for target in &rs.targets {
                if target.symbol.as_deref() == Some(owner) {
                    base_score = target.undocumented_score;
                    literals.extend(target.literals.iter().cloned());
                    stateful_hints.extend(target.stateful_hints.iter().cloned());
                    for action in &target.actions {
                        if action.name == method_name {
                            actions.push(action.clone());
                        }
                    }
                }
            }
        } else {
            for target in &rs.targets {
                if export.kind == "pyclass" && target.symbol.as_deref() == Some(&export.rust_symbol)
                {
                    base_score = target.undocumented_score;
                    actions.extend(target.actions.iter().cloned());
                    literals.extend(target.literals.iter().cloned());
                    stateful_hints.extend(target.stateful_hints.iter().cloned());
                } else {
                    for action in &target.actions {
                        if action.name == export.rust_symbol {
                            base_score = target.undocumented_score;
                            actions.push(action.clone());
                            literals.extend(action.literals.iter().cloned());
                        }
                    }
                }
            }
        }
        for fx in &rs.side_effects {
            let duplicate = side_effects
                .iter()
                .any(|s| s.kind == fx.kind && s.line == fx.line && s.detail == fx.detail);
            if !duplicate && fx.line == export.line {
                side_effects.push(fx.clone());
            }
        }
    }

    if actions.is_empty() && export.kind != "pymodule" {
        actions.push(ExtractedAction {
            name: export.python_name.clone(),
            entrypoint: format!("{}::{}", export.file, export.rust_symbol),
            params: Vec::new(),
            has_docstring: false,
            has_type_hints: true,
            line: export.line,
            literals: Vec::new(),
        });
    }

    if !python_callers.is_empty() {
        stateful_hints.insert(format!("python_callers:{}", python_callers.len()));
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(target_id.as_bytes());
    if let Some(rs) = rust_file {
        hasher.update(rs.blake3_digest.as_bytes());
    }
    for (path, digest) in caller_digests {
        hasher.update(path.as_bytes());
        hasher.update(digest.as_bytes());
    }

    let undocumented_score = base_score
        .saturating_add(15)
        .saturating_add(if python_callers.is_empty() { 0 } else { 10 })
        .min(100);

    TargetEntry {
        target_id,
        kind: TargetKind::PyO3Bridge,
        language: "pyo3".to_owned(),
        file: export.file.clone(),
        symbol: Some(export.python_name.clone()),
        undocumented_score,
        actions,
        env_reads: env_reads.into_iter().collect(),
        side_effects,
        literals: literals.into_iter().take(32).collect(),
        stateful_hints: stateful_hints.into_iter().collect(),
        blake3_digest: hasher.finalize().to_hex().to_string(),
    }
}
