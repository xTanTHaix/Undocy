//! Built-in deterministic rule families for `undocy-review`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ur_core::{
    CloneCluster, EffectFlags, EffectSummary, Finding, FunctionEffect, GraphSummary, Language,
    NormalizedToken, Pillar, Severity, Span, UirFunction, UirModule, UirOp, is_test_path,
};
use ur_effects::resolve_callee_effects;
use ur_graph::find_lock_deadlock_cycles;

use crate::{FindingSpec, compute_cfg_test_token_mask, make_finding};

/// Maximum call hops inspected while reconstructing a blocking callee chain.
const MAX_BLOCKING_CHAIN_HOPS: usize = 8;

/// Cognitive complexity threshold above which `SLOP-COMPLEX-001` fires.
const COGNITIVE_COMPLEXITY_THRESHOLD: u32 = 25;

/// `EFF-ASYNC-BLOCK-001`: Flags async functions executing blocking I/O directly
/// or transitively across files.
pub(crate) fn check_async_blocking(effects: &EffectSummary, out: &mut Vec<Finding>) {
    for (caller_key, fe) in &effects.functions {
        if !fe.flags.has(EffectFlags::IS_ASYNC) || !fe.flags.has(EffectFlags::CALLS_BLOCKING_IO) {
            continue;
        }

        let (chain, is_direct) = reconstruct_blocking_chain(effects, caller_key, fe);
        let chain_text = chain.join(" -> ");
        let kind_label = if is_direct { "direct" } else { "transitive" };
        let blocking_list = if fe.blocking_callees.is_empty() {
            "unknown blocking call".to_string()
        } else {
            fe.blocking_callees.join(", ")
        };
        let remediation = if fe.file.ends_with(".py")
            || fe.file.ends_with(".pyi")
            || fe.file.ends_with(".pyw")
        {
            "Offload blocking I/O via `await asyncio.to_thread(...)` or `loop.run_in_executor(...)`, or switch to an async client."
        } else {
            "Offload blocking I/O via `tokio::task::spawn_blocking(...)` (or equivalent executor pool), or switch to async I/O primitives."
        };

        let discriminator = format!("{}:{chain_text}:{blocking_list}", fe.qualified_name);
        out.push(make_finding(FindingSpec {
            rule_id: "EFF-ASYNC-BLOCK-001",
            pillar: Pillar::Correctness,
            severity: Severity::High,
            title: format!("Blocking I/O in async function `{}`", fe.name),
            message: format!(
                "Async function `{}` performs {kind_label} blocking I/O via chain `{chain_text}` (blocking callees: [{blocking_list}]).",
                fe.qualified_name
            ),
            span: fe.span.clone(),
            symbol: Some(fe.qualified_name.clone()),
            snippet: chain_text,
            tags: vec![
                "effects".to_string(),
                "async".to_string(),
                "blocking-io".to_string(),
                kind_label.to_string(),
            ],
            remediation: Some(remediation.to_string()),
            discriminator: &discriminator,
        }));
    }
}

fn reconstruct_blocking_chain(
    effects: &EffectSummary,
    start_key: &str,
    start_fe: &FunctionEffect,
) -> (Vec<String>, bool) {
    let blocking_targets: BTreeSet<&str> = start_fe
        .blocking_callees
        .iter()
        .map(String::as_str)
        .collect();

    // Direct call match takes priority so direct violations report a 1-hop chain.
    for callee in &start_fe.callees {
        if blocking_targets.contains(callee.as_str()) {
            return (vec![start_fe.qualified_name.clone(), callee.clone()], true);
        }
    }

    // BFS across resolved callees to produce a deterministic shortest transitive chain.
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(start_key.to_string());
    let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
    queue.push_back((start_key.to_string(), vec![start_fe.qualified_name.clone()]));
    let mut best_partial: Option<Vec<String>> = None;

    while let Some((curr_key, path)) = queue.pop_front() {
        if path.len() > MAX_BLOCKING_CHAIN_HOPS {
            continue;
        }
        let Some(curr_fe) = effects.functions.get(&curr_key) else {
            continue;
        };

        for callee in &curr_fe.callees {
            if is_offload_boundary(callee) {
                continue;
            }
            if blocking_targets.contains(callee.as_str()) {
                let mut full = path;
                full.push(callee.clone());
                return (full, false);
            }
            for target in resolve_callee_effects(effects, &curr_fe.file, callee) {
                if !target.flags.has(EffectFlags::CALLS_BLOCKING_IO) {
                    continue;
                }
                let target_key = format!("{}::{}", target.file, target.qualified_name);
                if !visited.insert(target_key.clone()) {
                    continue;
                }
                let mut next_path = path.clone();
                next_path.push(format!("{}::{}", target.file, target.qualified_name));
                if best_partial.is_none() {
                    best_partial = Some(next_path.clone());
                }
                queue.push_back((target_key, next_path));
            }
        }
    }

    let mut fallback = best_partial.unwrap_or_else(|| vec![start_fe.qualified_name.clone()]);
    if let Some(first_blocking) = start_fe.blocking_callees.first() {
        fallback.push(first_blocking.clone());
    }
    (fallback, false)
}

fn is_offload_boundary(callee: &str) -> bool {
    let lower = callee.to_ascii_lowercase();
    lower.contains("spawn_blocking")
        || lower.contains("run_in_executor")
        || lower.contains("to_thread")
}

/// `ARCH-CYCLE-001`: Flags every strongly connected component cycle in the dependency graph.
pub(crate) fn check_graph_cycles(graph: &GraphSummary, out: &mut Vec<Finding>) {
    for cycle in &graph.cycles {
        let mut nodes = cycle.nodes.clone();
        nodes.sort();
        let node_list = nodes.join(", ");

        let (anchor_file, cut_summary) = if let Some(cut) = &cycle.recommended_cut {
            (
                cut.from.as_str(),
                format!(
                    "recommended cut edge `{}` -> `{}` (cut_impact={:.3}, shared_cycles={}, fan_out_from={}, fan_in_to={})",
                    cut.from,
                    cut.to,
                    cut.cut_impact,
                    cut.shared_cycles,
                    cut.fan_out_from,
                    cut.fan_in_to
                ),
            )
        } else {
            let first = nodes.first().map_or("(workspace)", String::as_str);
            (first, "no cut edge computed".to_string())
        };

        out.push(make_finding(FindingSpec {
            rule_id: "ARCH-CYCLE-001",
            pillar: Pillar::Architecture,
            severity: Severity::High,
            title: format!("Dependency cycle {} ({} modules)", cycle.scc_id, nodes.len()),
            message: format!(
                "Cycle `{}` involves [{}] ({} internal edges); {cut_summary}.",
                cycle.scc_id,
                node_list,
                cycle.edges.len()
            ),
            span: Span::synthetic(anchor_file, 1),
            symbol: None,
            snippet: node_list,
            tags: vec![
                "architecture".to_string(),
                "cycle".to_string(),
                "scc".to_string(),
            ],
            remediation: Some(
                "Break the cycle by extracting shared abstractions or inverting the dependency at the recommended cut edge."
                    .to_string(),
            ),
            discriminator: &cycle.scc_id,
        }));
    }
}

/// `LAYER-001`: Flags forbidden architectural layer import edges.
pub(crate) fn check_layer_violations(graph: &GraphSummary, out: &mut Vec<Finding>) {
    for violation in &graph.layer_violations {
        let edge = format!("{} -> {}", violation.from_file, violation.to_file);
        let discriminator = format!(
            "{}:{}:{}->{}",
            violation.from_layer, violation.to_layer, violation.from_file, violation.to_file
        );
        out.push(make_finding(FindingSpec {
            rule_id: "LAYER-001",
            pillar: Pillar::Architecture,
            severity: Severity::High,
            title: format!(
                "Layer violation: {} -> {}",
                violation.from_layer, violation.to_layer
            ),
            message: format!(
                "Forbidden layer dependency `{}` ({} -> {}): `{}` imports `{}`.",
                violation.rule,
                violation.from_layer,
                violation.to_layer,
                violation.from_file,
                violation.to_file
            ),
            span: violation.span.clone(),
            symbol: None,
            snippet: edge,
            tags: vec!["architecture".to_string(), "layer-violation".to_string()],
            remediation: Some(
                "Invert the dependency using an interface/trait in the inner layer or relocate shared types downward."
                    .to_string(),
            ),
            discriminator: &discriminator,
        }));
    }
}

/// `CLONE-001`: Flags duplicated code clone clusters with Jaccard similarity and member locations.
pub(crate) fn check_clone_clusters(clones: &[CloneCluster], out: &mut Vec<Finding>) {
    for cluster in clones {
        if cluster.members.is_empty() {
            continue;
        }
        let mut sorted_members = cluster.members.clone();
        sorted_members.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.span.start_line.cmp(&b.span.start_line))
                .then_with(|| a.function.cmp(&b.function))
        });

        let anchor = &sorted_members[0];
        let locations: Vec<String> = sorted_members
            .iter()
            .map(|m| format!("{}::{} (line {})", m.file, m.function, m.span.start_line))
            .collect();
        let loc_summary = locations.join(", ");

        out.push(make_finding(FindingSpec {
            rule_id: "CLONE-001",
            pillar: Pillar::Complexity,
            severity: Severity::Medium,
            title: format!(
                "Clone cluster {} ({:.1}% similarity, {} members)",
                cluster.cluster_id,
                cluster.similarity * 100.0,
                sorted_members.len()
            ),
            message: format!(
                "Clone cluster `{}` contains {} members with Jaccard similarity {:.4}: {loc_summary}.",
                cluster.cluster_id,
                sorted_members.len(),
                cluster.similarity
            ),
            span: anchor.span.clone(),
            symbol: Some(anchor.function.clone()),
            snippet: loc_summary,
            tags: vec![
                "complexity".to_string(),
                "clone".to_string(),
                "duplication".to_string(),
            ],
            remediation: Some(
                "Extract the duplicated logic into a single reusable helper function or parameterized module."
                    .to_string(),
            ),
            discriminator: &cluster.cluster_id,
        }));
    }
}

/// Checks `BUG-MUT-DEFAULT-001`, `BUG-GLOBAL-MUT-001`, `BUG-EXCEPT-SWALLOW-001`,
/// and `BUG-UNSAFE-001` on a single module.
pub(crate) fn check_module_bugs(module: &UirModule, out: &mut Vec<Finding>) {
    // BUG-MUT-DEFAULT-001 (Python mutable parameter defaults).
    if module.language == Language::Python {
        for func in &module.functions {
            for param in &func.params {
                let Some(default_val) = param.default_value.as_deref() else {
                    continue;
                };
                if !is_mutable_python_default(default_val) {
                    continue;
                }
                let disc = format!("{}::{}={}", func.qualified_name, param.name, default_val);
                out.push(make_finding(FindingSpec {
                    rule_id: "BUG-MUT-DEFAULT-001",
                    pillar: Pillar::Correctness,
                    severity: Severity::Medium,
                    title: format!("Mutable default argument `{}` in `{}`", param.name, func.name),
                    message: format!(
                        "Python parameter `{}` of `{}` uses mutable default `{}` which is shared across invocations.",
                        param.name, func.qualified_name, default_val
                    ),
                    span: param.span.clone(),
                    symbol: Some(func.qualified_name.clone()),
                    snippet: format!("{}={}", param.name, default_val),
                    tags: vec![
                        "bug".to_string(),
                        "python".to_string(),
                        "mutable-default".to_string(),
                    ],
                    remediation: Some(
                        "Default the parameter to `None` and allocate a fresh container inside the function body."
                            .to_string(),
                    ),
                    discriminator: &disc,
                }));
            }
        }
    }

    // Track lines that already emit a concrete unsafe op so redundant `unsafe_block`
    // wrapper markers on the exact same line (e.g. `unsafe { *p }`) do not inflate counts.
    let specific_unsafe_lines: BTreeSet<u32> = module
        .ops
        .iter()
        .filter_map(|op| match op {
            UirOp::UnsafeOp { kind, span, .. } if kind != "unsafe_block" => Some(span.start_line),
            _ => None,
        })
        .collect();

    for (op_idx, op) in module.ops.iter().enumerate() {
        let enclosing = find_enclosing_function(&module.functions, op_idx);
        let symbol = enclosing.map(|f| f.qualified_name.clone());

        match op {
            // BUG-GLOBAL-MUT-001
            UirOp::GlobalMut { target, kind, span } => {
                let remediation = match module.language {
                    Language::Rust => {
                        "Replace `static mut` with `OnceLock`, `Atomic*`, `Mutex`, or `RwLock`."
                    }
                    Language::Python => {
                        "Encapsulate mutable state inside a class/context object or pass it explicitly instead of using `global`."
                    }
                };
                let disc = format!("{kind}:{target}");
                out.push(make_finding(FindingSpec {
                    rule_id: "BUG-GLOBAL-MUT-001",
                    pillar: Pillar::Correctness,
                    severity: Severity::High,
                    title: format!("Mutable global state `{target}`"),
                    message: format!(
                        "Mutable global operation (`{kind}`) on `{target}` introduces hidden coupling and data-race risk."
                    ),
                    span: span.clone(),
                    symbol,
                    snippet: format!("{kind} {target}"),
                    tags: vec![
                        "bug".to_string(),
                        "global-mut".to_string(),
                        "state".to_string(),
                    ],
                    remediation: Some(remediation.to_string()),
                    discriminator: &disc,
                }));
            }
            // BUG-EXCEPT-SWALLOW-001
            UirOp::ExceptHandler {
                exception_types,
                is_bare,
                is_swallowed,
                span,
                ..
            } if module.language == Language::Python && (*is_bare || *is_swallowed) => {
                let title = match (*is_bare, *is_swallowed) {
                    (true, true) => "Bare swallowed `except:` handler",
                    (true, false) => "Bare `except:` handler",
                    (false, true) => "Swallowed exception handler",
                    (false, false) => continue,
                };
                let types_label = if exception_types.is_empty() {
                    "all exceptions (including BaseException)".to_string()
                } else {
                    exception_types.join(", ")
                };
                let reason = match (*is_bare, *is_swallowed) {
                    (true, true) => {
                        "catches all exceptions without type filtering and silently suppresses them"
                    }
                    (true, false) => {
                        "catches BaseException subclasses such as KeyboardInterrupt and SystemExit"
                    }
                    (false, true) => {
                        "silently swallows the exception without logging, handling, or re-raising"
                    }
                    (false, false) => continue,
                };
                let disc = format!(
                    "bare={is_bare}:swallowed={is_swallowed}:{}",
                    exception_types.join(",")
                );
                out.push(make_finding(FindingSpec {
                    rule_id: "BUG-EXCEPT-SWALLOW-001",
                    pillar: Pillar::Correctness,
                    severity: Severity::Medium,
                    title: title.to_string(),
                    message: format!("Exception handler for [{types_label}] {reason}."),
                    span: span.clone(),
                    symbol,
                    snippet: format!("except {types_label}"),
                    tags: vec![
                        "bug".to_string(),
                        "python".to_string(),
                        "exception".to_string(),
                    ],
                    remediation: Some(
                        "Catch specific exception subclasses and explicitly handle, log, or re-raise errors."
                            .to_string(),
                    ),
                    discriminator: &disc,
                }));
            }
            // BUG-UNSAFE-001 (only real UirOp::UnsafeOp; attributes like #![forbid(unsafe_code)] never emit it).
            UirOp::UnsafeOp { kind, detail, span } if module.language == Language::Rust => {
                if kind == "unsafe_block" && specific_unsafe_lines.contains(&span.start_line) {
                    continue;
                }
                let lower_kind = kind.to_ascii_lowercase();
                let lower_detail = detail.to_ascii_lowercase();
                let is_high = lower_kind.contains("transmute")
                    || lower_detail.contains("transmute")
                    || lower_kind == "raw_deref"
                    || lower_kind.contains("deref")
                    || lower_kind == "from_raw_parts"
                    || lower_kind == "from_raw_parts_mut";
                let severity = if is_high {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let label = if detail.is_empty() {
                    kind.clone()
                } else {
                    format!("{kind}: {detail}")
                };
                let disc = format!("{kind}:{detail}");
                out.push(make_finding(FindingSpec {
                    rule_id: "BUG-UNSAFE-001",
                    pillar: Pillar::Correctness,
                    severity,
                    title: format!("Unsafe operation `{kind}`"),
                    message: format!(
                        "Rust unsafe operation `{label}` bypasses compiler memory/type safety guarantees and requires manual invariant auditing."
                    ),
                    span: span.clone(),
                    symbol,
                    snippet: label,
                    tags: vec![
                        "bug".to_string(),
                        "rust".to_string(),
                        "unsafe".to_string(),
                    ],
                    remediation: Some(
                        "Prefer a safe abstraction; if unsafe is required, document exact invariants with a `// SAFETY:` comment."
                            .to_string(),
                    ),
                    discriminator: &disc,
                }));
            }
            _ => {}
        }
    }
}

fn is_mutable_python_default(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    if (s.starts_with('[') && s.ends_with(']')) || (s.starts_with('{') && s.ends_with('}')) {
        return true;
    }
    for prefix in ["set(", "dict(", "list(", "bytearray(", "defaultdict("] {
        if s.starts_with(prefix) && s.ends_with(')') {
            return true;
        }
    }
    false
}

/// `SEC-TIMING-001`: Flags non-constant-time equality comparisons involving
/// secret/token/signature/digest/hmac/password identifiers.
pub(crate) fn check_module_timing_compare(module: &UirModule, out: &mut Vec<Finding>) {
    for (op_idx, op) in module.ops.iter().enumerate() {
        let UirOp::Compare {
            op: cmp,
            lhs,
            rhs,
            span,
        } = op
        else {
            continue;
        };
        if cmp != "==" && cmp != "!=" {
            continue;
        }
        if is_trivial_comparison_operand(lhs) || is_trivial_comparison_operand(rhs) {
            continue;
        }
        // Skip enum variant / type-constant comparisons (`t.kind == TokenKind::CharLit`,
        // `out.last() != Some(&GlobToken::Star)`), which are not secret bytes.
        if is_enum_variant_operand(lhs) || is_enum_variant_operand(rhs) {
            continue;
        }
        // Skip slice-range comparisons (`sig_a[start..end] == sig_b[start..end]`).
        if is_slice_range_operand(lhs) || is_slice_range_operand(rhs) {
            continue;
        }
        let lhs_secret = looks_like_secret_ident(lhs);
        let rhs_secret = looks_like_secret_ident(rhs);
        if !lhs_secret && !rhs_secret {
            continue;
        }

        let symbol =
            find_enclosing_function(&module.functions, op_idx).map(|f| f.qualified_name.clone());
        let expr = format!("{lhs} {cmp} {rhs}");
        let remediation = match module.language {
            Language::Python => {
                "Use `hmac.compare_digest(lhs, rhs)` for constant-time secret comparison."
            }
            Language::Rust => {
                "Use a constant-time equality helper (e.g., XOR accumulator over equal-length byte slices or `subtle::ConstantTimeEq`)."
            }
        };
        out.push(make_finding(FindingSpec {
            rule_id: "SEC-TIMING-001",
            pillar: Pillar::Security,
            severity: Severity::Medium,
            title: "Potential timing side-channel in secret comparison".to_string(),
            message: format!(
                "Equality comparison `{expr}` may leak secret bytes via early-exit timing differences."
            ),
            span: span.clone(),
            symbol,
            snippet: expr.clone(),
            tags: vec![
                "security".to_string(),
                "timing".to_string(),
                "crypto".to_string(),
            ],
            remediation: Some(remediation.to_string()),
            discriminator: &expr,
        }));
    }
}

fn is_trivial_comparison_operand(raw: &str) -> bool {
    let s = raw.trim();
    matches!(
        s,
        "" | "\"\""
            | "''"
            | "b\"\""
            | "b''"
            | "r\"\""
            | "r''"
            | "None"
            | "null"
            | "nil"
            | "true"
            | "false"
            | "True"
            | "False"
            | "0"
    )
}

fn is_enum_variant_operand(raw: &str) -> bool {
    let mut s = raw.trim();
    for wrapper in ["Some(", "Ok(", "Err("] {
        if let Some(inner) = s.strip_prefix(wrapper).and_then(|r| r.strip_suffix(')')) {
            s = inner.trim();
        }
    }
    let s = s.trim_start_matches(['&', '*']).trim();
    let Some((prefix, tail)) = s.rsplit_once("::") else {
        return false;
    };
    let type_name = prefix.rsplit("::").next().unwrap_or(prefix).trim();
    let variant = tail.split('(').next().unwrap_or(tail).trim();
    let type_is_pascal = type_name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase());
    let variant_is_pascal = variant
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase());
    type_is_pascal && variant_is_pascal
}

fn is_slice_range_operand(raw: &str) -> bool {
    let s = raw.trim();
    if let (Some(open), Some(close)) = (s.find('['), s.rfind(']'))
        && close > open
    {
        return s[open + 1..close].contains("..");
    }
    false
}

fn looks_like_secret_ident(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    // Quoted string literals (e.g., `kind == "token"`) are not secret identifiers.
    if is_quoted_literal(s) {
        return false;
    }
    // Skip length/emptiness predicates like `len(token) == 0` or `token.is_empty()`.
    if s.starts_with("len(") || s.contains(".len(") || s.contains(".is_empty(") {
        return false;
    }
    // Skip compiler/lexer token-struct field accesses (`tok.token`, `tokens[i].token`, `t.token`).
    if let Some(recv) = s.strip_suffix(".token") {
        let recv_norm = recv.trim_start_matches(['&', '*']).trim();
        let recv_base = recv_norm
            .split('[')
            .next()
            .unwrap_or(recv_norm)
            .rsplit(['.', ':'])
            .next()
            .unwrap_or(recv_norm);
        if matches!(
            recv_base,
            "tok"
                | "tokens"
                | "t"
                | "n"
                | "w"
                | "prev"
                | "next"
                | "cur"
                | "curr"
                | "first"
                | "last"
                | "first_tok"
                | "last_tok"
                | "prev_tok"
                | "next_tok"
                | "cur_tok"
        ) {
            return false;
        }
    }

    let words = split_identifier_words(s);
    if words.is_empty() {
        return false;
    }

    // Any lexer/AST/parser metadata term disqualifies the identifier from secret-timing checks.
    const NON_SECRET_CONTEXT: &[&str] = &[
        "kind", "glob", "lex", "lexer", "ast", "parser", "uir", "syntax", "punct", "keyword",
        "delim", "charlit", "strlit", "numlit", "minhash", "shingle", "normtok",
    ];
    if words
        .iter()
        .any(|w| NON_SECRET_CONTEXT.contains(&w.as_str()))
    {
        return false;
    }

    const NON_SECRET_METADATA: &[&str] = &[
        "count",
        "len",
        "length",
        "size",
        "version",
        "ver",
        "type",
        "ttl",
        "expiry",
        "expires",
        "index",
        "idx",
        "limit",
        "timeout",
        "enabled",
        "mode",
        "status",
        "alg",
        "algorithm",
        "header",
        "param",
        "column",
        "col",
        "field",
        "label",
        "path",
        "file",
        "dir",
        "url",
        "uri",
        "min",
        "max",
        "offset",
        "pos",
    ];
    if let Some(last) = words.last()
        && NON_SECRET_METADATA.contains(&last.as_str())
    {
        return false;
    }

    const STRONG_SECRET_WORDS: &[&str] = &[
        "secret",
        "token",
        "signature",
        "digest",
        "hmac",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "passcode",
        "apikey",
        "otp",
        "totp",
        "csrf",
        "xsrf",
    ];
    if words
        .iter()
        .any(|w| STRONG_SECRET_WORDS.contains(&w.as_str()))
    {
        return true;
    }

    // Require authentication/verification context when matching abbreviated `sig` so
    // non-crypto identifiers like MinHash `sig_a` / `sig_b` do not trigger false positives.
    const SIG_AUTH_CONTEXT: &[&str] = &[
        "expected", "actual", "computed", "provided", "given", "stored", "valid", "verify", "req",
        "request", "response", "webhook", "jwt", "mac", "hmac", "auth", "oauth", "digest",
        "client", "server", "remote", "body", "payload", "signed", "key", "secret",
    ];
    if words.iter().any(|w| w == "sig")
        && words.iter().any(|w| SIG_AUTH_CONTEXT.contains(&w.as_str()))
    {
        return true;
    }

    // Detect adjacent compound terms such as `api_key` or `private_key`.
    words.windows(2).any(|pair| {
        matches!(
            (pair[0].as_str(), pair[1].as_str()),
            ("api", "key") | ("private", "key") | ("access", "key") | ("secret", "key")
        )
    })
}

fn is_quoted_literal(s: &str) -> bool {
    let trimmed = s
        .strip_prefix("br")
        .or_else(|| s.strip_prefix("rb"))
        .or_else(|| s.strip_prefix('b'))
        .or_else(|| s.strip_prefix('r'))
        .or_else(|| s.strip_prefix('f'))
        .or_else(|| s.strip_prefix('u'))
        .unwrap_or(s);
    (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
}

fn split_identifier_words(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut prev_lower_or_digit = false;

    for ch in raw.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower_or_digit = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower_or_digit && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(ch.to_ascii_lowercase());
        prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }

    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// `STATE-001`: Flags intra-module lock/state anomalies such as unreleased
/// Python locks, lock/global mutations inside async or task-spawning modules,
/// and AB-BA lock-order deadlock cycles.
pub(crate) fn check_module_state_anomalies(module: &UirModule, out: &mut Vec<Finding>) {
    let module_has_async_or_spawn = module.functions.iter().any(|f| f.is_async)
        || module
            .ops
            .iter()
            .any(|op| matches!(op, UirOp::SpawnTask { .. }));

    let mut emitted_lock_lines: BTreeSet<(u32, String)> = BTreeSet::new();
    let mut lock_edges: BTreeSet<(String, String)> = BTreeSet::new();

    for func in &module.functions {
        let ops = module.function_ops(func);
        let mut acquire_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut release_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut first_acquire: BTreeMap<String, (Span, String)> = BTreeMap::new();
        let mut held_locks: Vec<(String, String, Option<String>, Span, usize)> = Vec::new();
        let mut scope_depth = 0usize;

        for op in ops {
            match op {
                UirOp::ScopeEnter { .. } => {
                    scope_depth = scope_depth.saturating_add(1);
                }
                UirOp::ScopeExit { .. } => {
                    held_locks.retain(|entry| entry.4 < scope_depth);
                    scope_depth = scope_depth.saturating_sub(1);
                }
                UirOp::LockAcquire {
                    target,
                    lock_kind,
                    guard_var,
                    span,
                    ..
                } => {
                    let norm_target = target.trim().to_string();
                    if norm_target.is_empty() {
                        continue;
                    }
                    *acquire_counts.entry(norm_target.clone()).or_insert(0) += 1;
                    first_acquire
                        .entry(norm_target.clone())
                        .or_insert_with(|| (span.clone(), lock_kind.clone()));

                    for prev in &held_locks {
                        if prev.0 != norm_target {
                            lock_edges.insert((prev.0.clone(), norm_target.clone()));
                        }
                    }
                    held_locks.push((
                        norm_target,
                        lock_kind.clone(),
                        guard_var.clone(),
                        span.clone(),
                        scope_depth,
                    ));
                }
                UirOp::Await { .. } if module_has_async_or_spawn => {
                    for (norm_target, lock_kind, _guard, acq_span, _) in &held_locks {
                        if is_sync_lock_kind(module.language, lock_kind)
                            && emitted_lock_lines.insert((acq_span.start_line, norm_target.clone()))
                        {
                            let disc = format!("async-lock:{norm_target}:{lock_kind}");
                            out.push(make_finding(FindingSpec {
                                rule_id: "STATE-001",
                                pillar: Pillar::Correctness,
                                severity: Severity::Medium,
                                title: format!(
                                    "Lock `{norm_target}` held across await in async context"
                                ),
                                message: format!(
                                    "Function `{}` holds lock `{norm_target}` (`{lock_kind}`) across an await point; holding synchronous locks across awaits risks deadlocks or executor stalls.",
                                    func.qualified_name
                                ),
                                span: acq_span.clone(),
                                symbol: Some(func.qualified_name.clone()),
                                snippet: format!("{norm_target}.{lock_kind}"),
                                tags: vec![
                                    "state".to_string(),
                                    "concurrency".to_string(),
                                    "lock".to_string(),
                                ],
                                remediation: Some(
                                    "Minimize lock hold scope (drop guard before `.await`) or use an async-aware lock primitive."
                                        .to_string(),
                                ),
                                discriminator: &disc,
                            }));
                        }
                    }
                }
                UirOp::LockRelease { target, .. } => {
                    let norm_target = target.trim().to_string();
                    if norm_target.is_empty() {
                        // A bare release/drop matches the most recently acquired lock.
                        if let Some(last) = held_locks.pop() {
                            *release_counts.entry(last.0).or_insert(0) += 1;
                        }
                    } else if let Some(pos) = held_locks
                        .iter()
                        .rposition(|t| t.2.as_deref() == Some(norm_target.as_str()))
                    {
                        let released = held_locks.remove(pos);
                        *release_counts.entry(released.0).or_insert(0) += 1;
                    } else {
                        *release_counts.entry(norm_target.clone()).or_insert(0) += 1;
                        if let Some(pos) = held_locks.iter().rposition(|t| t.0 == norm_target) {
                            held_locks.remove(pos);
                        }
                    }
                }
                _ => {}
            }
        }

        // Python explicit `LockAcquire` without matching `LockRelease` risks deadlocks/leaks.
        if module.language == Language::Python {
            for (target, acquired) in acquire_counts {
                let released = release_counts.get(&target).copied().unwrap_or(0);
                if acquired > released
                    && let Some((span, lock_kind)) = first_acquire.get(&target)
                    && emitted_lock_lines.insert((span.start_line, target.clone()))
                {
                    let disc = format!("unreleased-lock:{target}");
                    out.push(make_finding(FindingSpec {
                        rule_id: "STATE-001",
                        pillar: Pillar::Correctness,
                        severity: Severity::Medium,
                        title: format!("Lock `{target}` acquired without matching release"),
                        message: format!(
                            "Python function `{}` acquires lock `{target}` (`{lock_kind}`) {acquired} time(s) but releases it {released} time(s).",
                            func.qualified_name
                        ),
                        span: span.clone(),
                        symbol: Some(func.qualified_name.clone()),
                        snippet: format!("{target}.{lock_kind}"),
                        tags: vec![
                            "state".to_string(),
                            "lock".to_string(),
                            "resource-leak".to_string(),
                        ],
                        remediation: Some(
                            "Use a `with lock:` / `async with lock:` context manager or release inside a `try/finally` block."
                                .to_string(),
                        ),
                        discriminator: &disc,
                    }));
                }
            }
        }
    }

    // Global mutations inside an async or task-spawning module risk races/state confusion.
    if module_has_async_or_spawn {
        for (op_idx, op) in module.ops.iter().enumerate() {
            if let UirOp::GlobalMut { target, kind, span } = op {
                let symbol = find_enclosing_function(&module.functions, op_idx)
                    .map(|f| f.qualified_name.clone());
                let disc = format!("async-global:{kind}:{target}");
                out.push(make_finding(FindingSpec {
                    rule_id: "STATE-001",
                    pillar: Pillar::Correctness,
                    severity: Severity::Medium,
                    title: format!("Global mutation `{target}` in async/concurrent module"),
                    message: format!(
                        "Module `{}` combines async/task-spawning execution with mutable global `{target}` (`{kind}`), risking race conditions or interleaved state corruption.",
                        module.path
                    ),
                    span: span.clone(),
                    symbol,
                    snippet: format!("{kind} {target}"),
                    tags: vec![
                        "state".to_string(),
                        "concurrency".to_string(),
                        "global-mut".to_string(),
                    ],
                    remediation: Some(
                        "Isolate mutable state behind scoped synchronization or message passing."
                            .to_string(),
                    ),
                    discriminator: &disc,
                }));
            }
        }
    }

    // Detect AB-BA lock-acquisition ordering cycles using `ur_graph::find_lock_deadlock_cycles`.
    if !lock_edges.is_empty() {
        let edge_vec: Vec<(String, String)> = lock_edges.into_iter().collect();
        for cycle in find_lock_deadlock_cycles(&edge_vec) {
            let joined = cycle.nodes.join(" <-> ");
            let disc = format!("lock-cycle:{}", cycle.scc_id);
            out.push(make_finding(FindingSpec {
                rule_id: "STATE-001",
                pillar: Pillar::Correctness,
                severity: Severity::Medium,
                title: format!("Lock-order deadlock cycle {}", cycle.scc_id),
                message: format!(
                    "Conflicting lock-acquisition order detected in `{}`: [{joined}].",
                    module.path
                ),
                span: Span::synthetic(&module.path, 1),
                symbol: None,
                snippet: joined,
                tags: vec![
                    "state".to_string(),
                    "deadlock".to_string(),
                    "lock-cycle".to_string(),
                ],
                remediation: Some(
                    "Enforce a single global lock acquisition order across all call paths."
                        .to_string(),
                ),
                discriminator: &disc,
            }));
        }
    }
}

fn is_sync_lock_kind(language: Language, lock_kind: &str) -> bool {
    match language {
        Language::Rust => matches!(
            lock_kind,
            "lock"
                | "read"
                | "write"
                | "try_lock"
                | "try_read"
                | "try_write"
                | "blocking_lock"
                | "blocking_read"
                | "blocking_write"
        ),
        Language::Python => true,
    }
}

/// `BRIDGE-001`: Flags cross-boundary PyO3 / FFI / `ctypes` / `extern "C"` audit points.
pub(crate) fn check_module_bridge_points(module: &UirModule, out: &mut Vec<Finding>) {
    let mut hits_by_line: BTreeMap<u32, (Span, BTreeSet<String>)> = BTreeMap::new();

    let mut record = |span: &Span, marker: &str| {
        hits_by_line
            .entry(span.start_line)
            .and_modify(|(_, set)| {
                set.insert(marker.to_string());
            })
            .or_insert_with(|| {
                let mut set = BTreeSet::new();
                set.insert(marker.to_string());
                (span.clone(), set)
            });
    };

    // Inspect imports.
    for imp in &module.imports {
        for seg in imp.module.split(['.', ':']) {
            if matches!(
                seg,
                "ctypes" | "CDLL" | "WinDLL" | "OleDLL" | "PyDLL" | "pyo3"
            ) {
                record(&imp.span, seg);
            }
        }
        for item in &imp.items {
            for seg in item.split(['.', ':']) {
                if matches!(
                    seg,
                    "ctypes" | "CDLL" | "WinDLL" | "OleDLL" | "PyDLL" | "pyo3" | "pyfunction"
                ) {
                    record(&imp.span, seg);
                }
            }
        }
    }

    // Inspect function and type decorators for PyO3 annotations.
    for func in &module.functions {
        for dec in &func.decorators {
            for marker in ["pyfunction", "pyclass", "pymethods", "pymodule", "pyo3"] {
                if dec.contains(marker) {
                    record(&func.span, marker);
                }
            }
        }
    }
    for td in &module.type_defs {
        for dec in &td.decorators {
            for marker in ["pyfunction", "pyclass", "pymethods", "pymodule", "pyo3"] {
                if dec.contains(marker) {
                    record(&td.span, marker);
                }
            }
        }
    }

    // Inspect non-comment, non-string-literal tokens (comments are excluded by parsers).
    for (i, tok) in module.tokens.iter().enumerate() {
        let t = tok.token.as_str();
        if is_quoted_literal(t) {
            continue;
        }
        match module.language {
            Language::Rust => {
                if t == "extern" {
                    let next = module.tokens.get(i + 1).map(|n| n.token.as_str());
                    if next.is_some_and(|n| n == "{" || is_abi_string_literal(n)) {
                        let label = match next {
                            Some(abi) if abi != "{" => format!("extern {abi}"),
                            _ => "extern".to_string(),
                        };
                        record(&tok.span, &label);
                    }
                } else if matches!(
                    t,
                    "pyo3" | "pyfunction" | "pyclass" | "pymethods" | "pymodule"
                ) {
                    record(&tok.span, t);
                }
            }
            Language::Python => {
                if matches!(
                    t,
                    "ctypes" | "CDLL" | "WinDLL" | "OleDLL" | "PyDLL" | "pyo3" | "pyfunction"
                ) {
                    record(&tok.span, t);
                }
            }
        }
    }

    for (_line, (span, markers)) in hits_by_line {
        let marker_list: Vec<String> = markers.into_iter().collect();
        let summary = marker_list.join(", ");
        let disc = format!("bridge:{summary}");
        out.push(make_finding(FindingSpec {
            rule_id: "BRIDGE-001",
            pillar: Pillar::Architecture,
            severity: Severity::Low,
            title: format!("Cross-boundary FFI/PyO3 audit point ({summary})"),
            message: format!(
                "Cross-language boundary marker(s) [{summary}] detected in `{}`; verify ABI layout, null checks, error mapping, and ownership lifetimes.",
                module.path
            ),
            span,
            symbol: None,
            snippet: summary,
            tags: vec![
                "architecture".to_string(),
                "ffi".to_string(),
                "bridge".to_string(),
            ],
            remediation: Some(
                "Audit FFI signatures, ABI alignment, exception/error boundaries, and GIL/thread-safety contracts."
                    .to_string(),
            ),
            discriminator: &disc,
        }));
    }
}

fn is_abi_string_literal(tok: &str) -> bool {
    is_quoted_literal(tok)
}

/// Checks `SLOP-UNWRAP-001`, `SLOP-SUPPRESS-001`, and `SLOP-COMPLEX-001` on a module.
pub(crate) fn check_module_slop(module: &UirModule, out: &mut Vec<Finding>) {
    let test_file = is_test_path(&module.path);
    let cfg_test_mask = if module.language == Language::Rust {
        compute_cfg_test_token_mask(&module.tokens)
    } else {
        Vec::new()
    };

    // SLOP-UNWRAP-001 (Rust bare .unwrap() outside tests).
    if module.language == Language::Rust && !test_file {
        for (op_idx, op) in module.ops.iter().enumerate() {
            let UirOp::UnwrapOrDeref { kind, target, span } = op else {
                continue;
            };
            if kind != "unwrap" {
                continue;
            }
            let enclosing = find_enclosing_function(&module.functions, op_idx);
            if enclosing.is_some_and(|f| f.is_test) {
                continue;
            }
            if is_line_in_cfg_test(&module.tokens, &cfg_test_mask, span.start_line) {
                continue;
            }

            let disc = format!("unwrap:{target}");
            out.push(make_finding(FindingSpec {
                rule_id: "SLOP-UNWRAP-001",
                pillar: Pillar::Hygiene,
                severity: Severity::Medium,
                title: "Bare `.unwrap()` in production code".to_string(),
                message: format!(
                    "Bare `.unwrap()` on `{target}` panics on `None`/`Err`; propagate errors with `?` or justify the invariant with `.expect(\"reason\")`."
                ),
                span: span.clone(),
                symbol: enclosing.map(|f| f.qualified_name.clone()),
                snippet: format!("{target}.unwrap()"),
                tags: vec![
                    "hygiene".to_string(),
                    "unwrap".to_string(),
                    "panic".to_string(),
                ],
                remediation: Some(
                    "Replace `.unwrap()` with `?`, explicit error handling, or `.expect(\"reason\")`."
                        .to_string(),
                ),
                discriminator: &disc,
            }));
        }
    }

    // SLOP-SUPPRESS-001 (suppression directives lacking a reason).
    let mut seen_supps: BTreeSet<(u32, String)> = BTreeSet::new();
    for note in &module.suppressions {
        check_suppression_note(module, note, &mut seen_supps, out);
    }
    for op in &module.ops {
        if let UirOp::Suppression { note } = op {
            check_suppression_note(module, note, &mut seen_supps, out);
        }
    }

    // SLOP-COMPLEX-001 (functions with cognitive complexity > 25).
    for func in &module.functions {
        if func.cognitive_complexity <= COGNITIVE_COMPLEXITY_THRESHOLD {
            continue;
        }
        out.push(make_finding(FindingSpec {
            rule_id: "SLOP-COMPLEX-001",
            pillar: Pillar::Complexity,
            severity: Severity::Medium,
            title: format!(
                "High cognitive complexity ({}) in `{}`",
                func.cognitive_complexity, func.name
            ),
            message: format!(
                "Function `{}` has cognitive complexity {} (limit: {COGNITIVE_COMPLEXITY_THRESHOLD}), cyclomatic complexity {}, max nesting depth {}.",
                func.qualified_name,
                func.cognitive_complexity,
                func.cyclomatic_complexity,
                func.max_nesting_depth
            ),
            span: func.span.clone(),
            symbol: Some(func.qualified_name.clone()),
            snippet: format!("fn {} (cognitive={})", func.name, func.cognitive_complexity),
            tags: vec![
                "complexity".to_string(),
                "cognitive-complexity".to_string(),
                "maintainability".to_string(),
            ],
            remediation: Some(
                "Decompose deep branches and loops into smaller, cohesive helper functions with early returns."
                    .to_string(),
            ),
            discriminator: &func.qualified_name,
        }));
    }
}

fn check_suppression_note(
    module: &UirModule,
    note: &ur_core::SuppressionNote,
    seen: &mut BTreeSet<(u32, String)>,
    out: &mut Vec<Finding>,
) {
    let kind_lower = note.kind.to_ascii_lowercase();
    let is_tracked = matches!(
        kind_lower.as_str(),
        "allow" | "noqa" | "type: ignore" | "ur-ignore" | "undocy-ignore" | "nosec"
    );
    if !is_tracked {
        return;
    }

    let has_reason = note
        .reason
        .as_deref()
        .map(str::trim)
        .is_some_and(|r| !r.is_empty());
    if has_reason {
        return;
    }
    if kind_lower == "allow"
        && has_inline_rust_allow_reason(&module.tokens, note.span.start_line, note.span.end_line)
    {
        return;
    }
    if !seen.insert((note.span.start_line, kind_lower.clone())) {
        return;
    }

    let rules_text = if note.rules.is_empty() {
        "(unspecified)".to_string()
    } else {
        note.rules.join(", ")
    };
    let disc = format!("{kind_lower}:{rules_text}");
    out.push(make_finding(FindingSpec {
        rule_id: "SLOP-SUPPRESS-001",
        pillar: Pillar::Hygiene,
        severity: Severity::Low,
        title: format!("Suppression `{}` missing justification reason", note.kind),
        message: format!(
            "Suppression directive `{}` for [{rules_text}] lacks an explicit rationale explaining why the warning is suppressed.",
            note.kind
        ),
        span: note.span.clone(),
        symbol: None,
        snippet: format!("{} [{rules_text}]", note.kind),
        tags: vec!["hygiene".to_string(), "suppression".to_string()],
        remediation: Some(
            "Add an explicit reason explaining why this suppression is safe (e.g., `reason = \"...\"` or `-- <reason>`)."
                .to_string(),
        ),
        discriminator: &disc,
    }));
}

fn has_inline_rust_allow_reason(
    tokens: &[NormalizedToken],
    start_line: u32,
    end_line: u32,
) -> bool {
    let span_end = end_line.max(start_line);
    let line_tokens: Vec<&str> = tokens
        .iter()
        .filter(|t| t.span.start_line >= start_line && t.span.start_line <= span_end)
        .map(|t| t.token.as_str())
        .collect();
    line_tokens
        .windows(3)
        .any(|w| w[0] == "reason" && w[1] == "=" && is_quoted_literal(w[2]))
}

fn is_line_in_cfg_test(tokens: &[NormalizedToken], mask: &[bool], line: u32) -> bool {
    tokens
        .iter()
        .zip(mask.iter())
        .any(|(tok, &in_test)| in_test && tok.span.start_line == line)
}

fn find_enclosing_function(functions: &[UirFunction], op_idx: usize) -> Option<&UirFunction> {
    functions
        .iter()
        .filter(|f| op_idx >= f.op_start && op_idx < f.op_end)
        .min_by_key(|f| f.op_end.saturating_sub(f.op_start))
}
