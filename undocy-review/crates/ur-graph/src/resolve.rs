//! Workspace import resolver mapping Rust and Python `UirImport` entries to file edges.
//!
//! Rust `mod child;` declarations establish module-tree ownership rather than
//! runtime/type dependencies, so they are excluded from dependency edges to avoid
//! false `lib.rs <-> child.rs` and `lib.rs <-> tests.rs` cycles.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::types::{Language, Span};
use ur_core::uir::{UirImport, UirModule, WorkspaceIr};

/// Precomputed path index over all modules present in a [`WorkspaceIr`].
struct WorkspaceIndex<'a> {
    norm_to_orig: BTreeMap<String, &'a str>,
    /// Maps normalized Rust crate name (`-` replaced by `_`) to its `src` root paths.
    rust_crate_roots: BTreeMap<String, Vec<String>>,
    /// Candidate root directories for absolute Python imports (always includes `""`).
    python_roots: Vec<String>,
}

type IndexedModule<'a> = (&'a str, String, &'a UirModule);

impl<'a> WorkspaceIndex<'a> {
    fn build(ir: &'a WorkspaceIr) -> (Self, Vec<IndexedModule<'a>>) {
        let mut norm_to_orig: BTreeMap<String, &'a str> = BTreeMap::new();
        let mut entries: Vec<IndexedModule<'a>> = Vec::with_capacity(ir.modules.len());
        let mut rust_crate_roots_set: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut python_roots_set: BTreeSet<String> = BTreeSet::new();
        python_roots_set.insert(String::new());

        for (orig_path, module) in &ir.modules {
            let norm = normalize_rel_path(orig_path);
            norm_to_orig
                .entry(norm.clone())
                .or_insert(orig_path.as_str());

            match module.language {
                Language::Rust => {
                    let src_root = rust_src_root(&norm);
                    if let Some(crate_name) = rust_crate_name_from_src_root(src_root) {
                        rust_crate_roots_set
                            .entry(crate_name)
                            .or_default()
                            .insert(src_root.to_owned());
                    }
                }
                Language::Python => {
                    if let Some(src_root) = python_src_root(&norm) {
                        python_roots_set.insert(src_root.to_owned());
                    }
                }
            }

            entries.push((orig_path.as_str(), norm, module));
        }

        let rust_crate_roots = rust_crate_roots_set
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        let python_roots = python_roots_set.into_iter().collect();

        (
            Self {
                norm_to_orig,
                rust_crate_roots,
                python_roots,
            },
            entries,
        )
    }
}

/// Deduplicated workspace graph edges and their earliest import spans.
pub(crate) struct ResolvedGraph {
    pub(crate) nodes: Vec<String>,
    pub(crate) edges: Vec<(String, String)>,
    pub(crate) spans: BTreeMap<(String, String), Span>,
}

/// Resolves all workspace-internal dependency edges and records the earliest span per edge.
///
/// Rust `mod child;` ownership declarations are skipped so module hierarchy alone
/// cannot create artificial cycles with child `use super::...` imports.
pub(crate) fn resolve_workspace_edges(ir: &WorkspaceIr) -> ResolvedGraph {
    let (index, entries) = WorkspaceIndex::build(ir);
    let nodes: Vec<String> = entries
        .iter()
        .map(|(orig, _, _)| (*orig).to_owned())
        .collect();
    let mut edge_spans: BTreeMap<(&str, &str), &Span> = BTreeMap::new();

    for &(orig_path, ref norm_path, module) in &entries {
        match module.language {
            Language::Rust => {
                let src_root = rust_src_root(norm_path);
                for imp in &module.imports {
                    if is_rust_mod_decl(imp) {
                        continue;
                    }
                    let targets = resolve_rust_import(norm_path, src_root, imp, &index);
                    for (target_norm, target_orig) in targets {
                        if target_norm == norm_path.as_str() {
                            continue;
                        }
                        edge_spans
                            .entry((orig_path, target_orig))
                            .or_insert(&imp.span);
                    }
                }
            }
            Language::Python => {
                for imp in &module.imports {
                    let targets = resolve_python_import(norm_path, imp, &index);
                    for (target_norm, target_orig) in targets {
                        if target_norm == norm_path.as_str() {
                            continue;
                        }
                        edge_spans
                            .entry((orig_path, target_orig))
                            .or_insert(&imp.span);
                    }
                }
            }
        }
    }

    let mut edges: Vec<(String, String)> = Vec::with_capacity(edge_spans.len());
    let mut spans: BTreeMap<(String, String), Span> = BTreeMap::new();
    for ((from, to), span) in edge_spans {
        let key = (from.to_owned(), to.to_owned());
        edges.push(key.clone());
        spans.insert(key, span.clone());
    }

    ResolvedGraph {
        nodes,
        edges,
        spans,
    }
}

/// Normalizes separators to `/` and strips redundant leading `./` or `/` segments.
fn normalize_rel_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

fn parent_dir(norm_path: &str) -> &str {
    match norm_path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

fn pop_dir(dir: &str) -> Option<&str> {
    if dir.is_empty() {
        return None;
    }
    match dir.rsplit_once('/') {
        Some((parent, _)) => Some(parent),
        None => Some(""),
    }
}

/// Finds the enclosing `src` directory for a path, or `""` when none exists.
fn rust_src_root(norm_path: &str) -> &str {
    let dir = parent_dir(norm_path);
    if dir == "src" || dir.ends_with("/src") {
        return dir;
    }
    if let Some(pos) = dir.rfind("/src/") {
        return &dir[..pos + 4];
    }
    if dir.starts_with("src/") {
        return "src";
    }
    ""
}

/// Derives a normalized Rust crate identifier from `crates/ur-core/src` -> `ur_core`.
fn rust_crate_name_from_src_root(src_root: &str) -> Option<String> {
    let crate_dir = pop_dir(src_root)?;
    if crate_dir.is_empty() {
        return None;
    }
    let name = crate_dir.rsplit('/').next().unwrap_or(crate_dir);
    if name.is_empty() {
        None
    } else {
        Some(name.replace('-', "_"))
    }
}

/// Finds an enclosing `src` directory for a Python module path if present.
fn python_src_root(norm_path: &str) -> Option<&str> {
    let root = rust_src_root(norm_path);
    if root.is_empty() { None } else { Some(root) }
}

/// Computes the directory containing child modules declared inside `norm_path`.
fn rust_child_mod_dir(norm_path: &str) -> String {
    let file_name = norm_path.rsplit('/').next().unwrap_or(norm_path);
    let dir = parent_dir(norm_path);
    if matches!(file_name, "lib.rs" | "main.rs" | "mod.rs") {
        dir.to_owned()
    } else if let Some(stem) = file_name.strip_suffix(".rs") {
        if dir.is_empty() {
            stem.to_owned()
        } else {
            format!("{dir}/{stem}")
        }
    } else {
        dir.to_owned()
    }
}

/// Computes the module directory of `norm_path`'s parent module for `super::` resolution.
fn rust_super_dir<'a>(norm_path: &'a str, src_root: &'a str) -> &'a str {
    let file_name = norm_path.rsplit('/').next().unwrap_or(norm_path);
    let dir = parent_dir(norm_path);
    if file_name == "mod.rs" && dir != src_root {
        pop_dir(dir).unwrap_or(src_root)
    } else {
        dir
    }
}

fn find_rust_module_in_root<'m, 'a>(
    base_dir: &str,
    segments: &[&str],
    modules: &'m BTreeMap<String, &'a str>,
) -> Option<(&'m str, &'a str)> {
    if segments.is_empty() {
        let mut buf = String::with_capacity(base_dir.len() + 8);
        if !base_dir.is_empty() {
            buf.push_str(base_dir);
            buf.push('/');
        }
        let prefix_len = buf.len();
        for root_file in ["lib.rs", "main.rs", "mod.rs"] {
            buf.truncate(prefix_len);
            buf.push_str(root_file);
            if let Some((norm, &orig)) = modules.get_key_value(&buf) {
                return Some((norm.as_str(), orig));
            }
        }
        return None;
    }

    let seg_bytes: usize = segments.iter().map(|s| s.len() + 1).sum();
    let mut buf = String::with_capacity(base_dir.len() + seg_bytes + 8);
    if !base_dir.is_empty() {
        buf.push_str(base_dir);
        buf.push('/');
    }
    let mut ends: Vec<usize> = Vec::with_capacity(segments.len());
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            buf.push('/');
        }
        buf.push_str(seg);
        ends.push(buf.len());
    }

    // Walk from the longest path down to 1 segment so `use crate::foo::Item;`
    // resolves cleanly to `src/foo.rs` or `src/foo/mod.rs`.
    for &end in ends.iter().rev() {
        buf.truncate(end);
        buf.push_str(".rs");
        if let Some((norm, &orig)) = modules.get_key_value(&buf) {
            return Some((norm.as_str(), orig));
        }
        buf.truncate(end);
        buf.push_str("/mod.rs");
        if let Some((norm, &orig)) = modules.get_key_value(&buf) {
            return Some((norm.as_str(), orig));
        }
    }
    None
}

fn starts_with_kw(s: &str, kw: &str) -> bool {
    s.strip_prefix(kw)
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
}

/// Skips leading outer Rust attributes (`#[...]`), respecting string literals and nested brackets.
fn skip_leading_rust_attrs(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        let Some(after_hash) = trimmed.strip_prefix('#') else {
            return trimmed;
        };
        let after_hash = after_hash.trim_start();
        if !after_hash.starts_with('[') {
            return trimmed;
        }

        let bytes = after_hash.as_bytes();
        let mut idx = 0usize;
        let mut depth = 0usize;
        let mut closed = false;

        while idx < bytes.len() {
            match bytes[idx] {
                b'r' if idx == 0
                    || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_') =>
                {
                    let mut j = idx + 1;
                    while j < bytes.len() && bytes[j] == b'#' {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'"' {
                        let hashes = j - idx - 1;
                        idx = j + 1;
                        while idx < bytes.len() {
                            if bytes[idx] == b'"'
                                && bytes.len() - idx > hashes
                                && bytes[idx + 1..idx + 1 + hashes].iter().all(|&b| b == b'#')
                            {
                                idx += 1 + hashes;
                                break;
                            }
                            idx += 1;
                        }
                    } else {
                        idx += 1;
                    }
                }
                b'"' => {
                    idx += 1;
                    while idx < bytes.len() {
                        match bytes[idx] {
                            b'\\' => idx = idx.saturating_add(2),
                            b'"' => {
                                idx += 1;
                                break;
                            }
                            _ => idx += 1,
                        }
                    }
                }
                b'[' => {
                    depth += 1;
                    idx += 1;
                }
                b']' => {
                    depth = depth.saturating_sub(1);
                    idx += 1;
                    if depth == 0 {
                        s = &after_hash[idx..];
                        closed = true;
                        break;
                    }
                }
                _ => idx += 1,
            }
        }

        if !closed {
            return trimmed;
        }
    }
}

/// Strips a leading Rust visibility qualifier (`pub`, `pub(crate)`, `pub(in ...)`) if present.
fn strip_rust_visibility(s: &str) -> &str {
    let trimmed = s.trim_start();
    let Some(after_pub) = trimmed.strip_prefix("pub") else {
        return trimmed;
    };
    let rest = after_pub.trim_start();
    if let Some(after_paren) = rest.strip_prefix('(')
        && let Some((_, after_close)) = after_paren.split_once(')')
    {
        return after_close.trim_start();
    }
    if rest.len() < after_pub.len() {
        return rest;
    }
    trimmed
}

/// Returns `true` when `imp` is a Rust `mod child;` ownership declaration rather than a `use` import.
fn is_rust_mod_decl(imp: &UirImport) -> bool {
    let after_attrs = skip_leading_rust_attrs(&imp.raw);
    let after_vis = strip_rust_visibility(after_attrs);
    starts_with_kw(after_vis, "mod")
}

fn clean_rust_path_and_items<'a>(imp: &'a UirImport) -> (&'a str, Vec<&'a str>) {
    let mut raw_mod = imp.module.trim().trim_end_matches(';').trim();
    raw_mod = strip_rust_visibility(raw_mod);
    if let Some(stripped) = raw_mod
        .strip_prefix("use")
        .filter(|rest| rest.starts_with(char::is_whitespace))
    {
        raw_mod = stripped.trim_start();
    }
    raw_mod = raw_mod.trim_matches(':').trim();

    let mut items: Vec<&'a str> = imp.items.iter().map(|s| s.trim()).collect();

    if let Some((prefix, brace_part)) = raw_mod.split_once('{') {
        let base = prefix.trim().trim_end_matches(':').trim();
        let inner = brace_part.trim_end_matches('}');
        for piece in inner.split(',') {
            let cleaned = strip_alias(piece).trim();
            if !cleaned.is_empty() {
                items.push(cleaned);
            }
        }
        raw_mod = base;
    }

    (raw_mod, items)
}

fn strip_alias(item: &str) -> &str {
    item.split_once(" as ").map_or(item, |(name, _)| name)
}

fn resolve_rust_import<'m, 'a>(
    norm_path: &str,
    src_root: &str,
    imp: &UirImport,
    index: &'m WorkspaceIndex<'a>,
) -> Vec<(&'m str, &'a str)> {
    let (module_str, items) = clean_rust_path_and_items(imp);

    let base_segments: Vec<&str> = module_str
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let mut expanded_paths: Vec<Vec<&str>> = Vec::new();
    if items.is_empty() {
        if !base_segments.is_empty() {
            expanded_paths.push(base_segments.clone());
        }
    } else {
        for raw_item in &items {
            let item = strip_alias(raw_item).trim();
            if item.is_empty() || item == "*" {
                continue;
            }
            let mut full: Vec<&str> = base_segments.clone();
            if item != "self" {
                for seg in item.split("::").map(str::trim).filter(|s| !s.is_empty()) {
                    full.push(seg);
                }
            }
            if !full.is_empty() {
                expanded_paths.push(full);
            }
        }
        if expanded_paths.is_empty() && !base_segments.is_empty() {
            expanded_paths.push(base_segments.clone());
        }
    }

    let mut results: BTreeMap<&'m str, &'a str> = BTreeMap::new();
    for segs in expanded_paths {
        if let Some((norm, orig)) = resolve_single_rust_path(norm_path, src_root, &segs, index) {
            results.insert(norm, orig);
        } else if !items.is_empty()
            && segs.len() > base_segments.len()
            && let Some((norm, orig)) =
                resolve_single_rust_path(norm_path, src_root, &base_segments, index)
        {
            // Item may be a symbol declared inside the module file itself.
            results.insert(norm, orig);
        }
    }

    results.into_iter().collect()
}

fn resolve_single_rust_path<'m, 'a>(
    norm_path: &str,
    src_root: &str,
    segments: &[&str],
    index: &'m WorkspaceIndex<'a>,
) -> Option<(&'m str, &'a str)> {
    let first = *segments.first()?;

    if matches!(first, "std" | "core" | "alloc") {
        return None;
    }

    if first == "crate" {
        return find_rust_module_in_root(src_root, &segments[1..], &index.norm_to_orig);
    }

    if first == "self" {
        let child_dir = rust_child_mod_dir(norm_path);
        return find_rust_module_in_root(&child_dir, &segments[1..], &index.norm_to_orig);
    }

    if first == "super" {
        let mut cur_dir = rust_super_dir(norm_path, src_root);
        let mut idx = 1usize;
        while idx < segments.len() && segments[idx] == "super" {
            if cur_dir == src_root {
                break;
            }
            if let Some(parent) = pop_dir(cur_dir) {
                if parent.len() < src_root.len() {
                    cur_dir = src_root;
                    break;
                }
                cur_dir = parent;
            } else {
                break;
            }
            idx += 1;
        }
        if let Some(found) =
            find_rust_module_in_root(cur_dir, &segments[idx..], &index.norm_to_orig)
        {
            return Some(found);
        }
        // Single-segment `use super::Symbol;` imports an item declared in the parent module.
        if segments[idx..].len() == 1 {
            return find_rust_module_in_root(cur_dir, &[], &index.norm_to_orig);
        }
        return None;
    }

    // Cross-crate workspace import (e.g. `use ur_core::types::Span;`).
    let normalized_first = first.replace('-', "_");
    if let Some(roots) = index.rust_crate_roots.get(&normalized_first) {
        for root in roots {
            if let Some(found) = find_rust_module_in_root(root, &segments[1..], &index.norm_to_orig)
            {
                return Some(found);
            }
        }
    }

    // Fallback: resolve bare module paths relative to the current crate's `src` root.
    find_rust_module_in_root(src_root, segments, &index.norm_to_orig)
}

fn find_python_module_in_root<'m, 'a>(
    base_dir: &str,
    segments: &[&str],
    modules: &'m BTreeMap<String, &'a str>,
) -> Option<(&'m str, &'a str)> {
    let seg_bytes: usize = segments.iter().map(|s| s.len() + 1).sum();
    let mut buf = String::with_capacity(base_dir.len() + seg_bytes + 14);
    if !base_dir.is_empty() {
        buf.push_str(base_dir);
        buf.push('/');
    }

    if segments.is_empty() {
        let prefix_len = buf.len();
        for root_file in ["__init__.py", "__init__.pyi"] {
            buf.truncate(prefix_len);
            buf.push_str(root_file);
            if let Some((norm, &orig)) = modules.get_key_value(&buf) {
                return Some((norm.as_str(), orig));
            }
        }
        return None;
    }

    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            buf.push('/');
        }
        buf.push_str(seg);
    }
    let base_len = buf.len();
    for suffix in [".py", "/__init__.py", ".pyi", "/__init__.pyi"] {
        buf.truncate(base_len);
        buf.push_str(suffix);
        if let Some((norm, &orig)) = modules.get_key_value(&buf) {
            return Some((norm.as_str(), orig));
        }
    }
    None
}

fn find_python_in_candidates<'m, 'a>(
    rel_root: Option<&str>,
    python_roots: &[String],
    segments: &[&str],
    modules: &'m BTreeMap<String, &'a str>,
) -> Option<(&'m str, &'a str)> {
    if let Some(root) = rel_root {
        return find_python_module_in_root(root, segments, modules);
    }
    for root in python_roots {
        if let Some(found) = find_python_module_in_root(root, segments, modules) {
            return Some(found);
        }
    }
    None
}

fn count_python_relative_dots(imp: &UirImport) -> (usize, &str) {
    let trimmed = imp.module.trim();
    let mod_dots = trimmed.bytes().take_while(|&b| b == b'.').count();
    if mod_dots > 0 {
        return (mod_dots, &trimmed[mod_dots..]);
    }
    if imp.is_relative {
        let raw_trimmed = imp.raw.trim_start();
        if let Some(after_from) = raw_trimmed.strip_prefix("from ") {
            let raw_dots = after_from
                .trim_start()
                .bytes()
                .take_while(|&b| b == b'.')
                .count();
            if raw_dots > 0 {
                return (raw_dots, trimmed);
            }
        }
        return (1, trimmed);
    }
    (0, trimmed)
}

fn resolve_python_import<'m, 'a>(
    norm_path: &str,
    imp: &UirImport,
    index: &'m WorkspaceIndex<'a>,
) -> Vec<(&'m str, &'a str)> {
    let (dots, mod_tail) = count_python_relative_dots(imp);
    let mut results: BTreeMap<&'m str, &'a str> = BTreeMap::new();

    let rel_root: Option<&str> = if dots > 0 {
        let mut dir = parent_dir(norm_path);
        let levels_up = dots - 1;
        for _ in 0..levels_up {
            match pop_dir(dir) {
                Some(parent) => dir = parent,
                None => return Vec::new(),
            }
        }
        Some(dir)
    } else {
        None
    };

    let clean_mod_tail = mod_tail.trim();
    let base_segments: Vec<&str> = clean_mod_tail
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if imp.items.is_empty() {
        for raw_entry in clean_mod_tail.split(',') {
            let entry = strip_alias(raw_entry).trim();
            let segs: Vec<&str> = entry
                .split('.')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if segs.is_empty() {
                continue;
            }
            if let Some((norm, orig)) =
                find_python_in_candidates(rel_root, &index.python_roots, &segs, &index.norm_to_orig)
            {
                results.insert(norm, orig);
            }
        }
        return results.into_iter().collect();
    }

    let mut need_base_fallback = false;
    let mut sub_segs: Vec<&str> = Vec::with_capacity(base_segments.len() + 1);
    for raw_item in &imp.items {
        let item = strip_alias(raw_item).trim();
        if item.is_empty() || item == "*" {
            need_base_fallback = true;
            continue;
        }
        sub_segs.clear();
        sub_segs.extend_from_slice(&base_segments);
        sub_segs.push(item);

        if let Some((norm, orig)) = find_python_in_candidates(
            rel_root,
            &index.python_roots,
            &sub_segs,
            &index.norm_to_orig,
        ) {
            results.insert(norm, orig);
        } else {
            need_base_fallback = true;
        }
    }

    if need_base_fallback
        && (!base_segments.is_empty() || dots > 0)
        && let Some((norm, orig)) = find_python_in_candidates(
            rel_root,
            &index.python_roots,
            &base_segments,
            &index.norm_to_orig,
        )
    {
        results.insert(norm, orig);
    }

    results.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn imp(raw: &str) -> UirImport {
        UirImport {
            raw: raw.to_owned(),
            module: String::new(),
            items: Vec::new(),
            alias: None,
            is_wildcard: false,
            is_relative: false,
            span: Span::synthetic("src/lib.rs", 1),
        }
    }

    #[test]
    fn detects_rust_mod_decls_with_attributes_and_visibility() {
        assert!(is_rust_mod_decl(&imp("mod child;")));
        assert!(is_rust_mod_decl(&imp("mod\tchild;")));
        assert!(is_rust_mod_decl(&imp("pub mod child;")));
        assert!(is_rust_mod_decl(&imp("pub(crate) mod child;")));
        assert!(is_rust_mod_decl(&imp("pub (crate) mod child;")));
        assert!(is_rust_mod_decl(&imp("pub(in crate::a::b) mod child;")));
        assert!(is_rust_mod_decl(&imp("#[cfg(test)] mod tests;")));
        assert!(is_rust_mod_decl(&imp(
            "#[cfg(test)] #[allow(dead_code)] pub(crate) mod tests;"
        )));
        assert!(is_rust_mod_decl(&imp("#[doc = \"a]b\"] pub mod child;")));
        assert!(is_rust_mod_decl(&imp("#[doc = r#\"a]b\"#] mod child;")));
        assert!(is_rust_mod_decl(&imp("#[rustfmt::skip] mod fmt_child;")));

        assert!(!is_rust_mod_decl(&imp("use child::Helper;")));
        assert!(!is_rust_mod_decl(&imp("pub use child::Helper;")));
        assert!(!is_rust_mod_decl(&imp("pub(crate) use child::Helper;")));
        assert!(!is_rust_mod_decl(&imp("#[cfg(test)] use super::*;")));
        assert!(!is_rust_mod_decl(&imp(
            "#[doc = \"mod fake\"] use crate::real;"
        )));
        assert!(!is_rust_mod_decl(&imp("use mod_utils::helper;")));
        assert!(!is_rust_mod_decl(&imp("pub_utils::helper")));
        assert!(!is_rust_mod_decl(&imp("#[unclosed mod tests;")));
    }

    #[test]
    fn rust_src_root_matches_innermost_src_directory() {
        assert_eq!(rust_src_root("src/lib.rs"), "src");
        assert_eq!(rust_src_root("src/domain/order.rs"), "src");
        assert_eq!(
            rust_src_root("crates/ur-core/src/types.rs"),
            "crates/ur-core/src"
        );
        assert_eq!(
            rust_src_root("crates/ur-core/src/a/b.rs"),
            "crates/ur-core/src"
        );
        assert_eq!(rust_src_root("a/src/b/src/c.rs"), "a/src/b/src");
        assert_eq!(rust_src_root("a/src/b/src/c/d.rs"), "a/src/b/src");
        assert_eq!(rust_src_root("lib.rs"), "");
        assert_eq!(rust_src_root("a/src"), "");
        assert_eq!(rust_src_root("my_src/lib.rs"), "");
    }
}
