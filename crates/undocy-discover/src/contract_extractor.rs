//! Deterministic data, route, and configuration-key contract extraction.
//!
//! Aggregates AST-extracted [`ContractEntity`] declarations across Python, Rust, and
//! TypeScript, recursively unwraps generic type containers to populate clean cross-entity
//! relationships, collects HTTP/RPC/PyO3 [`RouteContract`] records, and cross-checks
//! environment variable keys (never values) against `.env.example` and Docker manifests.

use std::collections::{BTreeMap, BTreeSet};

use crate::config_analyzer::ConfigFacts;
use crate::graph_ir::{ConfigKeyContract, ContractEntity, RouteContract};
use crate::manifest::{FileAnalysis, PyO3Link, TargetKind};

/// Recursion guard preventing stack exhaustion on malformed or deeply nested type strings.
const MAX_TYPE_UNWRAP_DEPTH: usize = 32;

/// Recognized HTTP/route verbs allowed when extracting route contracts from entrypoints or hints.
const HTTP_ROUTE_VERBS: &[&str] = &[
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "TRACE",
    "CONNECT",
    "ANY",
    "ALL",
    "ROUTE",
    "USE",
    "WS",
    "WEBSOCKET",
];

/// Recognized generic container/wrapper type names whose type arguments are unwrapped recursively.
const GENERIC_WRAPPERS: &[&str] = &[
    "Option",
    "Optional",
    "Vec",
    "Box",
    "Arc",
    "Rc",
    "Weak",
    "Result",
    "BTreeMap",
    "HashMap",
    "BTreeSet",
    "HashSet",
    "IndexMap",
    "IndexSet",
    "SmallVec",
    "RefCell",
    "Mutex",
    "RwLock",
    "Cow",
    "Pin",
    "PhantomData",
    "list",
    "List",
    "dict",
    "Dict",
    "set",
    "Set",
    "frozenset",
    "FrozenSet",
    "tuple",
    "Tuple",
    "Sequence",
    "MutableSequence",
    "Mapping",
    "MutableMapping",
    "Iterable",
    "Iterator",
    "Collection",
    "Union",
    "Annotated",
    "Final",
    "ClassVar",
    "Array",
    "ReadonlyArray",
    "Promise",
    "Record",
    "Readonly",
    "Partial",
    "Required",
    "Pick",
    "Omit",
    "Exclude",
    "Extract",
    "NonNullable",
    "Map",
    "WeakMap",
    "WeakSet",
    "AsyncIterable",
    "AsyncGenerator",
    "Generator",
];

/// Extract sorted, deduplicated data entities, route contracts, and config key contracts.
///
/// Environment variable values are never read or retained. Self-references are excluded from
/// `ContractEntity::related_entities` so generated ER diagrams stay clean.
#[must_use]
pub fn extract_contracts(
    files: &[FileAnalysis],
    pyo3_links: &[PyO3Link],
    config: &ConfigFacts,
) -> (
    Vec<ContractEntity>,
    Vec<RouteContract>,
    Vec<ConfigKeyContract>,
) {
    let entities = extract_entities(files);
    let routes = extract_routes(files, pyo3_links);
    let config_keys = extract_config_keys(files, config);
    (entities, routes, config_keys)
}

fn extract_entities(files: &[FileAnalysis]) -> Vec<ContractEntity> {
    let mut by_id: BTreeMap<String, ContractEntity> = BTreeMap::new();
    for file in files {
        for entity in &file.contract_entities {
            by_id
                .entry(entity.id.clone())
                .and_modify(|existing| {
                    if entity.fields.len() > existing.fields.len() {
                        *existing = entity.clone();
                    }
                })
                .or_insert_with(|| entity.clone());
        }
    }

    let known_names: BTreeSet<String> = by_id
        .values()
        .map(|entity| entity.name.trim())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();

    let mut entities: Vec<ContractEntity> = by_id.into_values().collect();
    for entity in &mut entities {
        let mut refs: BTreeSet<String> = BTreeSet::new();
        for field in &entity.fields {
            extract_type_tokens(&field.type_expr, 0, &mut refs);
        }
        entity.related_entities = refs
            .into_iter()
            .filter(|name| name != &entity.name && known_names.contains(name))
            .collect();
    }
    entities
}

fn extract_routes(files: &[FileAnalysis], pyo3_links: &[PyO3Link]) -> Vec<RouteContract> {
    let mut routes: BTreeSet<RouteContract> = BTreeSet::new();
    let mut target_route_keys: BTreeSet<(String, String, String)> = BTreeSet::new();

    for file in files {
        for target in &file.targets {
            let is_http_target = matches!(
                target.kind,
                TargetKind::PythonHttpApp | TargetKind::RustHttpService
            );
            for action in &target.actions {
                if let Some((method, path)) =
                    parse_http_route_spec(&action.entrypoint, !is_http_target)
                {
                    target_route_keys.insert((target.file.clone(), method.clone(), path.clone()));
                    routes.insert(RouteContract {
                        method,
                        path,
                        handler: action.name.clone(),
                        language: target.language.clone(),
                        file: target.file.clone(),
                        line: action.line,
                    });
                }
            }
        }
    }

    for file in files {
        for hint in &file.dynamic_dispatch_hints {
            let Some(raw_spec) = hint.strip_prefix("http_route:") else {
                continue;
            };
            let trimmed = raw_spec.trim();
            let parsed = parse_http_route_spec(trimmed, true).or_else(|| {
                if trimmed.starts_with('/') {
                    Some(("ROUTE".to_owned(), trimmed.to_owned()))
                } else {
                    None
                }
            });
            let Some((method, path)) = parsed else {
                continue;
            };
            // Skip handler-less dispatch hints when a target action already captured the same route.
            if target_route_keys.contains(&(file.rel_path.clone(), method.clone(), path.clone())) {
                continue;
            }
            routes.insert(RouteContract {
                method,
                path,
                handler: String::new(),
                language: file.language.clone(),
                file: file.rel_path.clone(),
                line: 0,
            });
        }
    }

    for link in pyo3_links {
        routes.insert(RouteContract {
            method: "PYO3".to_owned(),
            path: link.python_name.clone(),
            handler: link.rust_symbol.clone(),
            language: "pyo3".to_owned(),
            file: link.rust_file.clone(),
            line: link.rust_line,
        });
    }

    routes.into_iter().collect()
}

fn extract_config_keys(files: &[FileAnalysis], config: &ConfigFacts) -> Vec<ConfigKeyContract> {
    let mut by_key: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in files {
        for raw_key in &file.env_reads {
            // Defensively strip any accidental `=value` suffix so secret values are never retained.
            let key_part = raw_key.split('=').next().unwrap_or("").trim();
            if key_part.is_empty() {
                continue;
            }
            by_key
                .entry(key_part.to_owned())
                .or_default()
                .insert(file.rel_path.clone());
        }
    }

    by_key
        .into_iter()
        .map(|(key, readers)| ConfigKeyContract {
            in_env_template: config.env_template_keys.contains(&key),
            in_docker: config.docker_env_keys.contains(&key),
            key,
            read_in_files: readers.into_iter().collect(),
        })
        .collect()
}

fn parse_http_route_spec(raw: &str, require_leading_slash: bool) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split_whitespace();
    let raw_verb = parts.next()?;
    let raw_path = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let verb = raw_verb.to_ascii_uppercase();
    if !HTTP_ROUTE_VERBS.contains(&verb.as_str()) {
        return None;
    }
    if require_leading_slash && !raw_path.starts_with('/') {
        return None;
    }
    Some((verb, raw_path.to_owned()))
}

fn extract_type_tokens(type_expr: &str, depth: usize, out: &mut BTreeSet<String>) {
    if depth >= MAX_TYPE_UNWRAP_DEPTH {
        return;
    }
    let cleaned = normalize_type_expr(type_expr);
    if cleaned.is_empty() {
        return;
    }

    // Split top-level unions (`A | B | null | undefined`) and intersections (`A & B`).
    let union_parts = split_top_level(cleaned, &['|', '&']);
    if union_parts.len() > 1 {
        for part in union_parts {
            extract_type_tokens(part, depth + 1, out);
        }
        return;
    }

    // Unwrap outer tuple parentheses `(User, Order)` or grouping `(Option<User>)`.
    if let Some(inner) = strip_matching_delimiters(cleaned, '(', ')') {
        for item in split_top_level(inner, &[',']) {
            extract_type_tokens(item, depth + 1, out);
        }
        return;
    }

    // Unwrap inline object types `{ user: User; tags: Tag[] }` using only property type annotations.
    if let Some(inner) = strip_matching_delimiters(cleaned, '{', '}') {
        for entry in split_top_level(inner, &[';', ',']) {
            let value_part = entry.split_once(':').map_or(entry, |(_field, ty)| ty);
            extract_type_tokens(value_part, depth + 1, out);
        }
        return;
    }

    // Handle generic containers in angle (`Option<User>`) or bracket (`list[Item]`) syntax.
    if let Some((outer, inner)) = split_outer_generic(cleaned) {
        let outer_leaf = extract_leaf_identifier(outer.trim());
        if let Some(name) = outer_leaf
            && !is_generic_wrapper(name)
            && !is_primitive_or_null(name)
        {
            out.insert(name.to_owned());
        }
        for arg in split_top_level(inner, &[',']) {
            extract_type_tokens(arg, depth + 1, out);
        }
        return;
    }

    // Fallback for malformed/unbalanced generic strings: scan identifier tokens safely.
    if cleaned.contains('<')
        || cleaned.contains('>')
        || cleaned.contains('[')
        || cleaned.contains(']')
    {
        for token in split_identifier_runs(cleaned) {
            if !is_generic_wrapper(token) && !is_primitive_or_null(token) {
                out.insert(token.to_owned());
            }
        }
        return;
    }

    if let Some(leaf) = extract_leaf_identifier(cleaned)
        && !is_generic_wrapper(leaf)
        && !is_primitive_or_null(leaf)
    {
        out.insert(leaf.to_owned());
    }
}

fn normalize_type_expr(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        let prev = s;
        s = s.trim();
        if let Some(stripped) = s
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .filter(|v| !v.contains('"'))
            .or_else(|| {
                s.strip_prefix('\'')
                    .and_then(|v| v.strip_suffix('\''))
                    .filter(|v| !v.contains('\''))
            })
        {
            s = stripped;
            continue;
        }
        if let Some(stripped) = s.strip_prefix("readonly ") {
            s = stripped;
            continue;
        }
        if let Some(stripped) = s.strip_prefix('&') {
            let after_ref = stripped.trim_start();
            let after_lt = if after_ref.starts_with('\'') {
                after_ref
                    .split_once(char::is_whitespace)
                    .map_or("", |(_lt, rest)| rest)
            } else {
                after_ref
            };
            s = after_lt
                .trim_start()
                .strip_prefix("mut ")
                .unwrap_or(after_lt);
            continue;
        }
        if let Some(stripped) = s.strip_suffix('?') {
            s = stripped;
            continue;
        }
        if let Some(stripped) = s.strip_suffix("[]") {
            s = stripped;
            continue;
        }
        if s == prev {
            break;
        }
    }
    s
}

fn split_outer_generic(s: &str) -> Option<(&str, &str)> {
    let angle_pos = s.find('<');
    let bracket_pos = s.find('[');
    let (open_idx, open_ch, close_ch) = match (angle_pos, bracket_pos) {
        (Some(a), Some(b)) if a < b => (a, '<', '>'),
        (Some(_), Some(b)) => (b, '[', ']'),
        (Some(a), None) => (a, '<', '>'),
        (None, Some(b)) => (b, '[', ']'),
        (None, None) => return None,
    };

    let close_idx = find_matching_delimiter(s, open_idx, open_ch, close_ch)?;
    if !s[close_idx + close_ch.len_utf8()..].trim().is_empty() {
        return None;
    }
    let outer = s[..open_idx].trim();
    if outer.is_empty() {
        return None;
    }
    let inner = &s[open_idx + open_ch.len_utf8()..close_idx];
    Some((outer, inner))
}

fn strip_matching_delimiters(s: &str, open_ch: char, close_ch: char) -> Option<&str> {
    if !s.starts_with(open_ch) {
        return None;
    }
    let close_idx = find_matching_delimiter(s, 0, open_ch, close_ch)?;
    if !s[close_idx + close_ch.len_utf8()..].trim().is_empty() {
        return None;
    }
    Some(&s[open_ch.len_utf8()..close_idx])
}

fn find_matching_delimiter(
    s: &str,
    open_idx: usize,
    open_ch: char,
    close_ch: char,
) -> Option<usize> {
    let mut depth: usize = 0;
    for (offset, ch) in s[open_idx..].char_indices() {
        if ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(open_idx + offset);
            }
        }
    }
    None
}

fn split_top_level<'a>(s: &'a str, delimiters: &[char]) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut angle: usize = 0;
    let mut bracket: usize = 0;
    let mut paren: usize = 0;
    let mut brace: usize = 0;
    let mut start: usize = 0;

    for (idx, ch) in s.char_indices() {
        match ch {
            '<' => angle += 1,
            '>' => angle = angle.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '{' => brace += 1,
            '}' => brace = brace.saturating_sub(1),
            _ if angle == 0
                && bracket == 0
                && paren == 0
                && brace == 0
                && delimiters.contains(&ch) =>
            {
                let chunk = s[start..idx].trim();
                if !chunk.is_empty() {
                    parts.push(chunk);
                }
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn extract_leaf_identifier(expr: &str) -> Option<&str> {
    let last = expr
        .split("::")
        .flat_map(|seg| seg.split('.'))
        .map(str::trim)
        .filter(|seg| !seg.is_empty())
        .last()?;
    let mut chars = last.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return None;
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        Some(last)
    } else {
        None
    }
}

fn split_identifier_runs(s: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, ch) in s.char_indices() {
        let is_ident_char = ch.is_ascii_alphanumeric() || ch == '_' || ch == '$';
        match (start, is_ident_char) {
            (None, true) if !ch.is_ascii_digit() => start = Some(idx),
            (Some(s_idx), false) => {
                tokens.push(&s[s_idx..idx]);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s_idx) = start {
        tokens.push(&s[s_idx..]);
    }
    tokens
}

fn is_generic_wrapper(name: &str) -> bool {
    GENERIC_WRAPPERS.contains(&name)
}

fn is_primitive_or_null(name: &str) -> bool {
    matches!(
        name,
        "null"
            | "undefined"
            | "None"
            | "Any"
            | "any"
            | "unknown"
            | "never"
            | "void"
            | "string"
            | "String"
            | "str"
            | "number"
            | "boolean"
            | "bool"
            | "int"
            | "float"
            | "bytes"
            | "usize"
            | "isize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "f32"
            | "f64"
            | "char"
            | "object"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::ContractField;
    use crate::manifest::{ExtractedAction, TargetEntry};

    fn make_entity(
        file: &str,
        name: &str,
        language: &str,
        fields: Vec<(&str, &str, bool)>,
    ) -> ContractEntity {
        ContractEntity {
            id: format!("{file}::{name}"),
            name: name.to_owned(),
            kind: "struct".to_owned(),
            language: language.to_owned(),
            file: file.to_owned(),
            line: 1,
            fields: fields
                .into_iter()
                .map(|(f_name, ty, opt)| ContractField {
                    name: f_name.to_owned(),
                    type_expr: ty.to_owned(),
                    optional: opt,
                })
                .collect(),
            related_entities: Vec::new(),
        }
    }

    #[test]
    fn unwraps_nested_generics_unions_and_excludes_self_reference() {
        let files = vec![FileAnalysis {
            rel_path: "src/models.rs".to_owned(),
            language: "rust".to_owned(),
            contract_entities: vec![
                make_entity(
                    "src/models.rs",
                    "Cart",
                    "rust",
                    vec![
                        ("owner", "Option<User>", true),
                        ("orders", "Vec<Order>", false),
                        ("items", "list[Item]", false),
                        ("catalog", "Promise<Array<Product>>", false),
                        ("tags", "Record<string, Tag>", false),
                        ("fallback", "Address | User | null | undefined", true),
                        ("parent", "Option<Box<Cart>>", true),
                        ("external", "Option<UnknownType>", true),
                    ],
                ),
                make_entity("src/models.rs", "User", "rust", vec![("id", "u64", false)]),
                make_entity("src/models.rs", "Order", "rust", vec![("id", "u64", false)]),
                make_entity(
                    "src/models.py",
                    "Item",
                    "python",
                    vec![("sku", "str", false)],
                ),
                make_entity(
                    "web/types.ts",
                    "Product",
                    "typescript",
                    vec![("name", "string", false)],
                ),
                make_entity(
                    "web/types.ts",
                    "Tag",
                    "typescript",
                    vec![("slug", "string", false)],
                ),
                make_entity(
                    "src/models.rs",
                    "Address",
                    "rust",
                    vec![("city", "String", false)],
                ),
            ],
            ..FileAnalysis::default()
        }];

        let (entities, _, _) = extract_contracts(&files, &[], &ConfigFacts::default());
        let cart = entities
            .iter()
            .find(|e| e.name == "Cart")
            .expect("Cart entity present");
        assert_eq!(
            cart.related_entities,
            vec!["Address", "Item", "Order", "Product", "Tag", "User"]
        );
    }

    #[test]
    fn extracts_http_dispatch_and_pyo3_routes_without_duplicates() {
        let files = vec![
            FileAnalysis {
                rel_path: "api/app.py".to_owned(),
                language: "python".to_owned(),
                targets: vec![TargetEntry {
                    target_id: "py:api/app.py".to_owned(),
                    kind: TargetKind::PythonHttpApp,
                    language: "python".to_owned(),
                    file: "api/app.py".to_owned(),
                    symbol: None,
                    undocumented_score: 40,
                    actions: vec![
                        ExtractedAction {
                            name: "list_orders".to_owned(),
                            entrypoint: "GET /orders".to_owned(),
                            params: Vec::new(),
                            has_docstring: true,
                            has_type_hints: true,
                            line: 12,
                            literals: Vec::new(),
                        },
                        ExtractedAction {
                            name: "helper".to_owned(),
                            entrypoint: "app.helper".to_owned(),
                            params: Vec::new(),
                            has_docstring: false,
                            has_type_hints: false,
                            line: 20,
                            literals: Vec::new(),
                        },
                    ],
                    env_reads: Vec::new(),
                    side_effects: Vec::new(),
                    literals: Vec::new(),
                    stateful_hints: Vec::new(),
                    blake3_digest: String::new(),
                }],
                dynamic_dispatch_hints: vec!["http_route:GET /orders".to_owned()],
                ..FileAnalysis::default()
            },
            FileAnalysis {
                rel_path: "web/routes.ts".to_owned(),
                language: "typescript".to_owned(),
                dynamic_dispatch_hints: vec![
                    "http_route:POST /checkout".to_owned(),
                    "http_route:/status".to_owned(),
                ],
                ..FileAnalysis::default()
            },
        ];

        let pyo3_links = vec![PyO3Link {
            rust_symbol: "score_cart_rs".to_owned(),
            python_name: "score_cart".to_owned(),
            rust_file: "crates/core/src/lib.rs".to_owned(),
            rust_line: 44,
            python_callers: vec!["api/app.py".to_owned()],
            ffi_panic_risk: false,
        }];

        let (_, routes, _) = extract_contracts(&files, &pyo3_links, &ConfigFacts::default());
        assert_eq!(routes.len(), 4);
        assert!(routes.iter().any(|r| {
            r.method == "GET" && r.path == "/orders" && r.handler == "list_orders" && r.line == 12
        }));
        assert!(
            routes.iter().any(|r| {
                r.method == "POST" && r.path == "/checkout" && r.file == "web/routes.ts"
            })
        );
        assert!(
            routes.iter().any(|r| {
                r.method == "ROUTE" && r.path == "/status" && r.file == "web/routes.ts"
            })
        );
        assert!(routes.iter().any(|r| {
            r.method == "PYO3"
                && r.path == "score_cart"
                && r.handler == "score_cart_rs"
                && r.file == "crates/core/src/lib.rs"
                && r.line == 44
        }));
    }

    #[test]
    fn cross_checks_env_keys_against_template_and_docker_without_values() {
        let files = vec![
            FileAnalysis {
                rel_path: "src/db.py".to_owned(),
                env_reads: vec![
                    "DATABASE_URL".to_owned(),
                    "API_TOKEN=super-secret-must-drop".to_owned(),
                ],
                ..FileAnalysis::default()
            },
            FileAnalysis {
                rel_path: "src/worker.py".to_owned(),
                env_reads: vec!["DATABASE_URL".to_owned(), "QUEUE_URL".to_owned()],
                ..FileAnalysis::default()
            },
        ];

        let mut config = ConfigFacts::default();
        config.env_template_keys.insert("DATABASE_URL".to_owned());
        config.docker_env_keys.insert("QUEUE_URL".to_owned());
        config.docker_env_keys.insert("DATABASE_URL".to_owned());

        let (_, _, keys) = extract_contracts(&files, &[], &config);
        assert_eq!(
            keys,
            vec![
                ConfigKeyContract {
                    key: "API_TOKEN".to_owned(),
                    read_in_files: vec!["src/db.py".to_owned()],
                    in_env_template: false,
                    in_docker: false,
                },
                ConfigKeyContract {
                    key: "DATABASE_URL".to_owned(),
                    read_in_files: vec!["src/db.py".to_owned(), "src/worker.py".to_owned()],
                    in_env_template: true,
                    in_docker: true,
                },
                ConfigKeyContract {
                    key: "QUEUE_URL".to_owned(),
                    read_in_files: vec!["src/worker.py".to_owned()],
                    in_env_template: false,
                    in_docker: true,
                },
            ]
        );
    }
}
