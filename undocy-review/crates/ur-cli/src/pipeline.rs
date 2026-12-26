//! Multi-pass review pipeline, workspace containment checks, and artifact writing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::Instant;

use ur_clones::FunctionCloneCandidate;
use ur_core::{
    CloneCluster, Finding, GraphSummary, HotspotEntry, JsonValue, Language, ManifestEntry,
    RedactionConfig, ReviewConfig, ReviewManifest, SuppressionNote, UirModule, UirOp, Verdict,
    WorkspaceIr, current_timestamp_rfc3339, is_test_path, load_config_from_file,
    normalize_rel_path, to_json_pretty,
};
use ur_diff::{MANIFEST_SCHEMA_VERSION, compute_hotspots, save_manifest_redacted};
use ur_export::{ExportBundle, ExportFormat, export_all};
use ur_fs::{
    PathJail, WalkOptions, atomic_write_str, decode_utf8_lossy_stripped, derive_isolated_log_dir,
    is_forbidden_windows_path, read_file_bounded, strip_utf8_bom, walk_repo,
};
use ur_ir::{ModuleCache, apply_complexity_metrics, finalize_workspace_ir_prescored};
use ur_pool::par_map;
use ur_redact::{redact_findings, redact_text, scan_for_secret_findings};
use ur_sha256::{sha256_hex, sha256_prefix};
use ur_verdict::{VerdictContext, check_ci_gate, compute_verdict};

use crate::CliError;
use crate::args::{DEFAULT_MAX_COMMITS, ScanMode};

/// Canonical filename for the SHA-256 repository manifest emitted alongside review artifacts.
pub const FILE_MANIFEST_JSON: &str = "review_manifest.json";

/// Canonical filename for test/assertion/suppression metadata consumed by `prove`.
pub const FILE_META_JSON: &str = "review_meta.json";

/// Canonical filename for diff summary output produced by `undocy-review diff`.
pub const FILE_DIFF_JSON: &str = "review_diff.json";

/// Schema version stamped onto `review_meta.json`.
pub const META_SCHEMA_VERSION: &str = "1";

/// Threshold above which `pr` mode skips whole-repo clone detection.
const PR_MODE_CLONE_FILE_LIMIT: usize = 200;

/// Options controlling a [`run_scan`] execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanOptions {
    pub repo_path: PathBuf,
    pub mode: ScanMode,
    pub out_dir: Option<PathBuf>,
    pub format: ExportFormat,
    pub threads: usize,
    pub config_path: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub no_cache: bool,
    pub max_critical: Option<usize>,
    pub min_score: Option<u32>,
    pub timestamp_override: Option<String>,
    pub filter_paths: Option<BTreeSet<String>>,
}

/// Snapshot metadata consumed by `undocy-review prove` to prevent fake fixes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReviewMeta {
    pub schema_version: String,
    pub test_count: usize,
    pub assert_count: usize,
    pub suppressions: Vec<SuppressionNote>,
}

/// Complete outcome returned by [`run_scan`].
#[derive(Clone, Debug, PartialEq)]
pub struct ScanSummary {
    pub repo_root: PathBuf,
    pub repo_name: String,
    pub repo_hash_prefix: String,
    pub out_dir: PathBuf,
    pub log_path: PathBuf,
    pub mode: ScanMode,
    pub threads: usize,
    pub elapsed_ms: u64,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub graph: GraphSummary,
    pub clones: Vec<CloneCluster>,
    pub hotspots: Vec<HotspotEntry>,
    pub manifest: ReviewManifest,
    pub meta: ReviewMeta,
    pub written_files: Vec<PathBuf>,
    pub exit_code: i32,
}

/// Per-file result produced by parallel worker threads.
///
/// Token streams are dropped inside each worker right after per-module rules and
/// clone shingling finish so peak RSS stays bounded on large repositories.
struct ParsedFileResult {
    module: UirModule,
    module_findings: Vec<Finding>,
    cfg_test_ranges: Vec<(u32, u32)>,
    test_fn_ranges: Vec<(u32, u32)>,
    clone_candidates: Vec<FunctionCloneCandidate>,
    manifest_entry: ManifestEntry,
    warnings: Vec<String>,
}

/// Runs the complete multi-pass `undocy-review` pipeline without writing inside `opts.repo_path`.
///
/// The pipeline is strictly deterministic across thread counts for all analysis
/// artifacts (`review_threads.jsonl`, `review_manifest.json`, `review_meta.json`,
/// and all artifacts when `opts.timestamp_override` is supplied).
pub fn run_scan(opts: &ScanOptions) -> Result<ScanSummary, CliError> {
    let start = Instant::now();
    let (repo_root, repo_name, repo_hash_prefix) = validate_repo_root(&opts.repo_path)?;
    let repo_root_str = repo_root.to_string_lossy().into_owned();
    let cfg = load_review_config(opts.config_path.as_deref())?;
    let mut walk_opts = default_walk_options(&cfg);
    let out_dir = resolve_output_dir(
        &repo_root,
        &repo_name,
        &repo_hash_prefix,
        opts.out_dir.as_deref(),
        &walk_opts.skip_dirs,
    )?;
    // Exclude resolved --out directory so Undocy never scans its own review artifacts.
    walk_opts.exclude_dirs.insert(out_dir.clone());

    let active_cache_dir = match (&opts.cache_dir, opts.no_cache) {
        (Some(dir), false) => Some(validate_external_dir(dir, &repo_root, "--cache-dir")?),
        _ => None,
    };

    let timestamp_rfc3339 = match &opts.timestamp_override {
        Some(ts) => crate::args::validate_timestamp(ts)?,
        None => current_timestamp_rfc3339(),
    };

    let threads = opts.threads.clamp(1, 256);
    let (entries, walk_warnings) = walk_repo(&repo_root, &walk_opts)
        .map_err(|err| CliError::invalid(format!("failed to walk repository: {err}")))?;

    let mut degraded_notes: Vec<String> = walk_warnings;
    let cache = active_cache_dir.map(ModuleCache::new);
    let want_clones = match opts.mode {
        ScanMode::Deep => true,
        ScanMode::Pr => entries.len() <= PR_MODE_CLONE_FILE_LIMIT,
    };

    let worker_results = par_map(threads, &entries, |_, entry| {
        parse_single_entry(
            entry,
            walk_opts.max_file_bytes,
            &cfg,
            cache.as_ref(),
            true,
            want_clones,
        )
    })
    .map_err(|err| CliError::invalid(format!("parallel parse worker failed: {err}")))?;

    let mut modules = Vec::with_capacity(worker_results.len());
    let mut findings = Vec::new();
    let mut clone_candidates = Vec::new();
    let mut manifest_entries = BTreeMap::new();
    let mut file_test_ranges: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();

    for outcome in worker_results {
        match outcome {
            Ok(parsed) => {
                degraded_notes.extend(parsed.warnings);
                findings.extend(parsed.module_findings);
                clone_candidates.extend(parsed.clone_candidates);
                let mut ranges = parsed.cfg_test_ranges;
                ranges.extend(parsed.test_fn_ranges);
                if !ranges.is_empty() {
                    file_test_ranges.insert(parsed.module.path.clone(), ranges);
                }
                manifest_entries.insert(
                    parsed.manifest_entry.rel_path.clone(),
                    parsed.manifest_entry,
                );
                modules.push(parsed.module);
            }
            Err(note) => {
                degraded_notes.push(note);
            }
        }
    }

    let manifest = ReviewManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        entries: manifest_entries,
    };

    let (ir, _symbols) = finalize_workspace_ir_prescored(&repo_root_str, modules);
    let meta = collect_review_meta(&ir, &cfg.redaction);

    let effects = ur_effects::build_effect_index(&ir, cfg.limits.max_effect_iters);
    let graph = ur_graph::build_dependency_graph(&ir, &cfg.layers);

    let clones = if want_clones {
        ur_clones::cluster_clone_candidates(clone_candidates, &cfg.clones)
    } else {
        degraded_notes.push(format!(
            "clone detection skipped in pr mode ({} files > {PR_MODE_CLONE_FILE_LIMIT})",
            ir.total_files
        ));
        Vec::new()
    };

    let module_refs: Vec<&UirModule> = ir.modules.values().collect();
    let invariant_batches = par_map(threads, &module_refs, |_, module| {
        ur_invariant::analyze_module_invariants(module, &effects, cfg.limits.max_widening_iters)
    })
    .map_err(|err| CliError::invalid(format!("parallel invariant worker failed: {err}")))?;
    for batch in invariant_batches {
        findings.extend(batch);
    }

    findings.extend(ur_ownership::analyze_workspace_ownership(&ir));
    findings.extend(ur_rules::run_workspace_summary_rules(
        &effects, &graph, &clones,
    ));

    let file_complexity = compute_file_complexity(&ir);
    let (mut hotspots, hotspot_note) =
        compute_hotspots(&repo_root, &file_complexity, DEFAULT_MAX_COMMITS);
    if let Some(note) = hotspot_note {
        degraded_notes.push(note);
    }

    if let Some(changed) = &opts.filter_paths {
        let normalized_filter: BTreeSet<String> =
            changed.iter().map(|p| normalize_rel_path(p)).collect();
        findings.retain(|f| normalized_filter.contains(&normalize_rel_path(&f.span.file)));
        hotspots.retain(|h| normalized_filter.contains(&normalize_rel_path(&h.file)));
        degraded_notes.push(format!(
            "diff mode: findings and hotspots filtered to {} added/modified files",
            normalized_filter.len()
        ));
    }

    // Tag test-file, `#[cfg(test)]`, and `#[test]` / `test_*` findings before scoring.
    tag_in_test_findings(&mut findings, &file_test_ranges);

    // Fail-closed second redaction pass before sorting, scoring, and exporting.
    redact_findings(&mut findings, &cfg.redaction);
    sort_and_dedup_findings(&mut findings);

    let redacted_notes: Vec<String> = degraded_notes
        .into_iter()
        .map(|n| redact_text(&n, &cfg.redaction).text)
        .collect();

    let verdict_ctx = VerdictContext {
        repo_name: repo_name.clone(),
        timestamp_rfc3339: timestamp_rfc3339.clone(),
        sloc: ir.total_sloc,
        files_scanned: ir.total_files,
        hotspots_count: hotspots.len(),
        cycles_count: graph.cycles.len(),
        clones_count: clones.len(),
        layer_violations_count: graph.layer_violations.len(),
        degraded_notes: redacted_notes,
    };
    let verdict = compute_verdict(&findings, &verdict_ctx, &cfg.scoring);

    let bundle = ExportBundle {
        verdict: &verdict,
        findings: &findings,
        graph: &graph,
        hotspots: &hotspots,
        clones: &clones,
        redact_cfg: &cfg.redaction,
        max_html_bytes: cfg.limits.max_html_bytes,
    };

    let mut written_files = export_all(&out_dir, &bundle, opts.format)
        .map_err(|err| CliError::invalid(format!("failed to export review artifacts: {err}")))?;

    let manifest_path = out_dir.join(FILE_MANIFEST_JSON);
    save_manifest_redacted(&manifest_path, &manifest, &cfg.redaction)
        .map_err(|err| CliError::invalid(format!("failed to write manifest: {err}")))?;
    written_files.push(manifest_path);

    let meta_path = out_dir.join(FILE_META_JSON);
    let meta_json = render_review_meta_json(&meta, &cfg.redaction);
    atomic_write_str(&meta_path, &meta_json)
        .map_err(|err| CliError::invalid(format!("failed to write review metadata: {err}")))?;
    written_files.push(meta_path);

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let log_path = append_run_log(
        &out_dir,
        &repo_root,
        &repo_hash_prefix,
        &timestamp_rfc3339,
        opts.mode,
        threads,
        ir.total_files,
        ir.total_sloc,
        elapsed_ms,
        &verdict,
        &cfg.redaction,
    )?;

    let exit_code = if opts.max_critical.is_some() || opts.min_score.is_some() {
        check_ci_gate(
            &verdict,
            opts.max_critical.unwrap_or(0),
            opts.min_score.unwrap_or(0),
        )
    } else {
        verdict.verdict.exit_code()
    };

    Ok(ScanSummary {
        repo_root,
        repo_name,
        repo_hash_prefix,
        out_dir,
        log_path,
        mode: opts.mode,
        threads,
        elapsed_ms,
        verdict,
        findings,
        graph,
        clones,
        hotspots,
        manifest,
        meta,
        written_files,
        exit_code,
    })
}

/// Validates and canonicalizes the target repository root using [`PathJail`].
pub(crate) fn validate_repo_root(raw: &Path) -> Result<(PathBuf, String, String), CliError> {
    if let Some(raw_str) = raw.to_str()
        && let Some(reason) = is_forbidden_windows_path(raw_str)
    {
        return Err(CliError::invalid(format!(
            "target repository path rejected ({reason}): '{raw_str}'"
        )));
    }
    let jail = PathJail::new(raw)
        .map_err(|err| CliError::invalid(format!("invalid repository path: {err}")))?;
    let root = jail.root().to_path_buf();
    let repo_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("repo")
        .to_owned();
    let hash_prefix = sha256_prefix(root.to_string_lossy().as_bytes(), 12);
    Ok((root, repo_name, hash_prefix))
}

/// Builds workspace-consistent [`WalkOptions`] bounded by `cfg.limits.max_file_bytes`.
pub(crate) fn default_walk_options(cfg: &ReviewConfig) -> WalkOptions {
    WalkOptions {
        max_file_bytes: u64::try_from(cfg.limits.max_file_bytes).unwrap_or(u64::MAX),
        ..WalkOptions::default()
    }
}

/// Loads `ReviewConfig` strictly from `--config` or beside the binary, never from `<repo>`.
pub(crate) fn load_review_config(config_path: Option<&Path>) -> Result<ReviewConfig, CliError> {
    if let Some(path) = config_path {
        if let Some(raw_str) = path.to_str()
            && let Some(reason) = is_forbidden_windows_path(raw_str)
        {
            return Err(CliError::invalid(format!(
                "config path rejected ({reason}): '{raw_str}'"
            )));
        }
        return load_config_from_file(path).map_err(|err| CliError::invalid(err.to_string()));
    }

    if let Ok(exe_path) = std::env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        let candidates = [
            exe_dir.join("config").join("default_rules.toml"),
            exe_dir.join("..").join("config").join("default_rules.toml"),
        ];
        for candidate in candidates {
            if candidate.is_file() {
                return load_config_from_file(&candidate)
                    .map_err(|err| CliError::invalid(err.to_string()));
            }
        }
    }

    Ok(ReviewConfig::default())
}

/// Resolves the output directory using `--out` or `UNDOCY_WORKSPACE_HOME`.
///
/// Permits `--out` inside `repo_root` solely when it sits strictly under a skipped
/// or non-source output directory (such as `workspaces/`, `.md/`, `.undocy/`, `target/`,
/// or `build/`), while still rejecting `--out` equal to `repo_root` itself or inside
/// regular source directories.
pub(crate) fn resolve_output_dir(
    repo_root: &Path,
    repo_name: &str,
    repo_hash_prefix: &str,
    explicit_out: Option<&Path>,
    skip_dirs: &BTreeSet<String>,
) -> Result<PathBuf, CliError> {
    let candidate = match explicit_out {
        Some(path) => path.to_path_buf(),
        None => match std::env::var_os("UNDOCY_WORKSPACE_HOME") {
            Some(home) if !home.is_empty() => {
                let slug = build_workspace_slug(repo_name, repo_hash_prefix);
                PathBuf::from(home).join(slug).join("review")
            }
            _ => {
                return Err(CliError::invalid(
                    "missing --out <dir> (and UNDOCY_WORKSPACE_HOME is unset); refusing to write inside target repository",
                ));
            }
        },
    };
    validate_output_dir(&candidate, repo_root, "--out", skip_dirs)
}

/// Non-source output directory roots allowed to hold `--out` strictly inside `repo_root`.
const ALLOWED_IN_REPO_OUT_ROOTS: &[&str] = &["workspaces", ".undocy", "undocy-out", "review-out"];

/// Validates `--out`: forbids equal-to-root or source-directory targets while permitting
/// skipped/non-source output roots inside `repo_root` (which the walker also excludes).
pub(crate) fn validate_output_dir(
    candidate: &Path,
    repo_root: &Path,
    label: &str,
    skip_dirs: &BTreeSet<String>,
) -> Result<PathBuf, CliError> {
    let raw = candidate
        .to_str()
        .ok_or_else(|| CliError::invalid(format!("{label} path is not valid UTF-8")))?;
    if raw.trim().is_empty() {
        return Err(CliError::invalid(format!("{label} path must not be empty")));
    }
    if let Some(reason) = is_forbidden_windows_path(raw) {
        return Err(CliError::invalid(format!(
            "{label} path rejected ({reason}): '{raw}'"
        )));
    }

    let resolved = resolve_normalized_path(candidate)?;
    if !is_path_inside(&resolved, repo_root) {
        return Ok(resolved);
    }

    let cand_comps = normalized_components(&resolved);
    let root_comps = normalized_components(repo_root);
    if cand_comps.len() == root_comps.len() {
        return Err(CliError::invalid(format!(
            "{label} directory '{}' must not equal target repository root '{}'",
            resolved.display(),
            repo_root.display()
        )));
    }

    let first_rel = cand_comps[root_comps.len()].to_lowercase();
    let is_skip = skip_dirs.iter().any(|d| d.to_lowercase() == first_rel);
    let is_allowed_out = ALLOWED_IN_REPO_OUT_ROOTS.contains(&first_rel.as_str());
    if is_skip || is_allowed_out {
        return Ok(resolved);
    }

    Err(CliError::invalid(format!(
        "{label} directory '{}' must not be inside target repository '{}' (unless under a skipped/non-source output dir such as workspaces/)",
        resolved.display(),
        repo_root.display()
    )))
}

/// Ensures `candidate` is path-safe and does not resolve inside (or equal to) `repo_root`.
pub(crate) fn validate_external_dir(
    candidate: &Path,
    repo_root: &Path,
    label: &str,
) -> Result<PathBuf, CliError> {
    let raw = candidate
        .to_str()
        .ok_or_else(|| CliError::invalid(format!("{label} path is not valid UTF-8")))?;
    if raw.trim().is_empty() {
        return Err(CliError::invalid(format!("{label} path must not be empty")));
    }
    if let Some(reason) = is_forbidden_windows_path(raw) {
        return Err(CliError::invalid(format!(
            "{label} path rejected ({reason}): '{raw}'"
        )));
    }

    let resolved = resolve_normalized_path(candidate)?;
    if is_path_inside(&resolved, repo_root) {
        return Err(CliError::invalid(format!(
            "{label} directory '{}' must not be inside target repository '{}'",
            resolved.display(),
            repo_root.display()
        )));
    }
    Ok(resolved)
}

/// Computes per-file `(total_cognitive_complexity, sloc)` sorted deterministically by path.
pub(crate) fn compute_file_complexity(ir: &WorkspaceIr) -> BTreeMap<String, (u32, usize)> {
    let mut map = BTreeMap::new();
    for (path, module) in &ir.modules {
        let cognitive: u32 = module
            .functions
            .iter()
            .fold(0u32, |acc, f| acc.saturating_add(f.cognitive_complexity));
        map.insert(path.clone(), (cognitive, module.sloc));
    }
    map
}

/// Parses a single walked source file, executes per-module passes, and drops `tokens`.
fn parse_single_entry(
    entry: &ur_fs::WalkEntry,
    max_file_bytes: u64,
    cfg: &ReviewConfig,
    cache: Option<&ModuleCache>,
    run_module_passes: bool,
    want_clones: bool,
) -> Result<ParsedFileResult, String> {
    let raw_bytes = read_file_bounded(&entry.abs_path, max_file_bytes)
        .map_err(|err| format!("skipped unreadable file '{}': {err}", entry.rel_path))?;
    let sha256 = sha256_hex(&raw_bytes);
    let manifest_sloc = count_non_blank_lines(&raw_bytes);
    let (decoded_text, _had_bom, _had_invalid_utf8) = decode_utf8_lossy_stripped(&raw_bytes);

    let mut module_findings = if run_module_passes {
        scan_for_secret_findings(&entry.rel_path, &decoded_text, &cfg.redaction)
    } else {
        Vec::new()
    };
    drop(decoded_text);

    let ext = Path::new(&entry.rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    let language = Language::from_extension(ext)
        .ok_or_else(|| format!("skipped unsupported file extension '{}'", entry.rel_path))?;

    let mut warnings = Vec::new();
    let mut module =
        if let Some(cached) = cache.and_then(|c| c.load_module(&entry.rel_path, &sha256)) {
            cached
        } else {
            let parsed = match language {
                Language::Rust => {
                    let lex = ur_lexer::lex_rust(&raw_bytes);
                    ur_parser_rs::parse_rust_tokens(&entry.rel_path, &raw_bytes, &sha256, &lex)
                }
                Language::Python => {
                    let lex = ur_lexer::lex_python(&raw_bytes);
                    ur_parser_py::parse_python_tokens(&entry.rel_path, &raw_bytes, &sha256, &lex)
                }
            };
            if let Some(c) = cache
                && let Err(err) = c.store_module(&parsed)
            {
                warnings.push(format!(
                    "cache write skipped for '{}': {err}",
                    entry.rel_path
                ));
            }
            parsed
        };
    let raw_size = u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX);
    drop(raw_bytes);

    module.path = normalize_rel_path(&module.path);
    apply_complexity_metrics(&mut module);

    let clone_candidates = if run_module_passes && want_clones {
        ur_clones::extract_module_clone_candidates(&module, &cfg.clones)
    } else {
        Vec::new()
    };

    if run_module_passes {
        module_findings.extend(ur_taint::analyze_module_taint(&module));
        module_findings.extend(ur_rules::run_module_rules(&module, cfg));
    }

    let cfg_test_ranges =
        if run_module_passes && module.language == Language::Rust && !is_test_path(&module.path) {
            ur_rules::cfg_test_line_ranges(&module.tokens)
        } else {
            Vec::new()
        };
    let test_fn_ranges: Vec<(u32, u32)> = if run_module_passes && !is_test_path(&module.path) {
        module
            .functions
            .iter()
            .filter(|f| f.is_test)
            .map(|f| (f.span.start_line, f.span.end_line.max(f.span.start_line)))
            .collect()
    } else {
        Vec::new()
    };

    // Release token buffers immediately after token-dependent passes finish.
    module.tokens = Vec::new();

    let manifest_entry = ManifestEntry {
        rel_path: entry.rel_path.clone(),
        sha256,
        size_bytes: raw_size,
        sloc: manifest_sloc,
    };

    Ok(ParsedFileResult {
        module,
        module_findings,
        cfg_test_ranges,
        test_fn_ranges,
        clone_candidates,
        manifest_entry,
        warnings,
    })
}

/// Parses walked entries in parallel for `hotspots`, returning a finalized [`WorkspaceIr`].
pub(crate) fn parse_workspace_for_hotspots(
    repo_root: &Path,
    threads: usize,
    cfg: &ReviewConfig,
    exclude_dir: Option<&Path>,
) -> Result<(WorkspaceIr, Vec<String>), CliError> {
    let mut walk_opts = default_walk_options(cfg);
    if let Some(dir) = exclude_dir {
        walk_opts.exclude_dirs.insert(dir.to_path_buf());
    }
    let (entries, mut notes) = walk_repo(repo_root, &walk_opts)
        .map_err(|err| CliError::invalid(format!("failed to walk repository: {err}")))?;

    let worker_results = par_map(threads.clamp(1, 256), &entries, |_, entry| {
        parse_single_entry(entry, walk_opts.max_file_bytes, cfg, None, false, false)
    })
    .map_err(|err| CliError::invalid(format!("parallel parse worker failed: {err}")))?;

    let mut modules = Vec::with_capacity(worker_results.len());
    for outcome in worker_results {
        match outcome {
            Ok(parsed) => {
                notes.extend(parsed.warnings);
                modules.push(parsed.module);
            }
            Err(note) => notes.push(note),
        }
    }

    let (ir, _symbols) = finalize_workspace_ir_prescored(&repo_root.to_string_lossy(), modules);
    Ok((ir, notes))
}

fn collect_review_meta(ir: &WorkspaceIr, redact_cfg: &RedactionConfig) -> ReviewMeta {
    let mut test_count = 0usize;
    let mut assert_count = 0usize;
    let mut suppressions = Vec::new();

    for module in ir.modules.values() {
        let in_test_file = is_test_path(&module.path);
        for func in &module.functions {
            if func.is_test {
                test_count = test_count.saturating_add(1);
            }
        }
        for op in &module.ops {
            if let UirOp::Assert { is_test_assert, .. } = op
                && (*is_test_assert || in_test_file)
            {
                assert_count = assert_count.saturating_add(1);
            }
        }
        for note in &module.suppressions {
            let mut clean = note.clone();
            clean.span.file = normalize_rel_path(&clean.span.file);
            clean.reason = clean.reason.map(|r| redact_text(&r, redact_cfg).text);
            suppressions.push(clean);
        }
    }

    suppressions.sort_by(|a, b| {
        a.span
            .file
            .cmp(&b.span.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.span.start_col.cmp(&b.span.start_col))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.rules.cmp(&b.rules))
    });

    ReviewMeta {
        schema_version: META_SCHEMA_VERSION.to_owned(),
        test_count,
        assert_count,
        suppressions,
    }
}

fn render_review_meta_json(meta: &ReviewMeta, redact_cfg: &RedactionConfig) -> String {
    let suppressions = meta
        .suppressions
        .iter()
        .map(|s| {
            let mut span_map = BTreeMap::new();
            span_map.insert("end_byte".to_owned(), js_usize(s.span.end_byte));
            span_map.insert(
                "end_col".to_owned(),
                JsonValue::Int(i64::from(s.span.end_col)),
            );
            span_map.insert(
                "end_line".to_owned(),
                JsonValue::Int(i64::from(s.span.end_line)),
            );
            span_map.insert("file".to_owned(), JsonValue::Str(s.span.file.clone()));
            span_map.insert("start_byte".to_owned(), js_usize(s.span.start_byte));
            span_map.insert(
                "start_col".to_owned(),
                JsonValue::Int(i64::from(s.span.start_col)),
            );
            span_map.insert(
                "start_line".to_owned(),
                JsonValue::Int(i64::from(s.span.start_line)),
            );

            let mut map = BTreeMap::new();
            map.insert(
                "kind".to_owned(),
                JsonValue::Str(redact_text(&s.kind, redact_cfg).text),
            );
            map.insert(
                "reason".to_owned(),
                match &s.reason {
                    Some(r) => JsonValue::Str(redact_text(r, redact_cfg).text),
                    None => JsonValue::Null,
                },
            );
            map.insert(
                "rules".to_owned(),
                JsonValue::Array(
                    s.rules
                        .iter()
                        .map(|r| JsonValue::Str(redact_text(r, redact_cfg).text))
                        .collect(),
                ),
            );
            map.insert("span".to_owned(), JsonValue::Object(span_map));
            JsonValue::Object(map)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert("assert_count".to_owned(), js_usize(meta.assert_count));
    root.insert(
        "schema_version".to_owned(),
        JsonValue::Str(meta.schema_version.clone()),
    );
    root.insert("suppressions".to_owned(), JsonValue::Array(suppressions));
    root.insert("test_count".to_owned(), js_usize(meta.test_count));

    let mut out = to_json_pretty(&JsonValue::Object(root));
    out.push('\n');
    out
}

#[allow(clippy::too_many_arguments)]
fn append_run_log(
    out_dir: &Path,
    repo_root: &Path,
    repo_hash_prefix: &str,
    timestamp_rfc3339: &str,
    mode: ScanMode,
    threads: usize,
    files: usize,
    sloc: usize,
    elapsed_ms: u64,
    verdict: &Verdict,
    redact_cfg: &RedactionConfig,
) -> Result<PathBuf, CliError> {
    let parent = out_dir.parent().unwrap_or(out_dir);
    let candidate_dir = derive_isolated_log_dir(parent, repo_hash_prefix);
    let log_dir = if is_path_inside(&candidate_dir, repo_root) {
        derive_isolated_log_dir(out_dir, repo_hash_prefix)
    } else {
        candidate_dir
    };

    fs::create_dir_all(&log_dir).map_err(|err| {
        CliError::invalid(format!(
            "failed to create isolated log directory '{}': {err}",
            log_dir.display()
        ))
    })?;
    let log_path = log_dir.join("runs.log");
    let raw_line = format!(
        "{timestamp_rfc3339} repo={repo_hash_prefix} mode={} threads={threads} files={files} sloc={sloc} elapsed_ms={elapsed_ms} score={} verdict={} findings={}\n",
        mode.as_str(),
        verdict.final_score,
        verdict.verdict.as_str(),
        verdict.findings_count
    );
    let safe_line = redact_text(&raw_line, redact_cfg).text;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|err| {
            CliError::invalid(format!(
                "failed to open run log '{}': {err}",
                log_path.display()
            ))
        })?;
    file.write_all(safe_line.as_bytes()).map_err(|err| {
        CliError::invalid(format!(
            "failed to append run log '{}': {err}",
            log_path.display()
        ))
    })?;

    Ok(log_path)
}

fn tag_in_test_findings(
    findings: &mut [Finding],
    file_test_ranges: &BTreeMap<String, Vec<(u32, u32)>>,
) {
    for finding in findings {
        let in_test_file = is_test_path(&finding.span.file);
        let in_test_span = if in_test_file {
            true
        } else {
            let norm = normalize_rel_path(&finding.span.file);
            file_test_ranges.get(&norm).is_some_and(|ranges| {
                ranges
                    .iter()
                    .any(|&(s, e)| finding.span.start_line >= s && finding.span.start_line <= e)
            })
        };
        if in_test_span && !finding.tags.iter().any(|t| t == "in-test") {
            finding.tags.push("in-test".to_owned());
        }
    }
}

fn sort_and_dedup_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        a.span
            .file
            .cmp(&b.span.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    findings.dedup_by(|a, b| {
        a.span.file == b.span.file
            && a.span.start_line == b.span.start_line
            && a.rule_id == b.rule_id
            && a.fingerprint == b.fingerprint
    });
}

fn count_non_blank_lines(raw_bytes: &[u8]) -> usize {
    let (body, _) = strip_utf8_bom(raw_bytes);
    let text = String::from_utf8_lossy(body);
    text.lines().filter(|line| !line.trim().is_empty()).count()
}

fn build_workspace_slug(repo_name: &str, repo_hash_prefix: &str) -> String {
    let clean_name: String = repo_name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    let stem = clean_name.trim_matches('-');
    if stem.is_empty() {
        format!("repo-{repo_hash_prefix}")
    } else {
        format!("{stem}-{repo_hash_prefix}")
    }
}

fn resolve_normalized_path(path: &Path) -> Result<PathBuf, CliError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir()
            .map_err(|err| CliError::invalid(format!("failed to read current directory: {err}")))?;
        cwd.join(path)
    };

    let mut existing = abs.clone();
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        missing.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }

    let mut base = if existing.exists() {
        strip_verbatim_drive(fs::canonicalize(&existing).map_err(|err| {
            CliError::invalid(format!(
                "failed to canonicalize path '{}': {err}",
                existing.display()
            ))
        })?)
    } else {
        strip_verbatim_drive(existing)
    };

    for part in missing.into_iter().rev() {
        if part == "." {
            continue;
        }
        if part == ".." {
            let _ = base.pop();
            continue;
        }
        base.push(part);
    }

    Ok(base)
}

fn is_path_inside(candidate: &Path, root: &Path) -> bool {
    let cand_comps = normalized_components(candidate);
    let root_comps = normalized_components(root);
    cand_comps.len() >= root_comps.len() && cand_comps[..root_comps.len()] == root_comps
}

fn normalized_components(path: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                    out.push(format!("disk:{}", char::from(drive.to_ascii_lowercase())));
                }
                Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                    out.push(format!(
                        "unc:{}:{}",
                        server.to_string_lossy().to_lowercase(),
                        share.to_string_lossy().to_lowercase()
                    ));
                }
                Prefix::Verbatim(name) => {
                    out.push(format!("verb:{}", name.to_string_lossy().to_lowercase()));
                }
                Prefix::DeviceNS(name) => {
                    out.push(format!("dev:{}", name.to_string_lossy().to_lowercase()));
                }
            },
            Component::RootDir => out.push("/".to_owned()),
            Component::CurDir | Component::ParentDir => {}
            Component::Normal(os) => {
                #[cfg(windows)]
                {
                    out.push(os.to_string_lossy().to_lowercase());
                }
                #[cfg(not(windows))]
                {
                    out.push(os.to_string_lossy().into_owned());
                }
            }
        }
    }
    out
}

fn strip_verbatim_drive(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str()
            && let Some(rest) = s.strip_prefix(r"\\?\")
        {
            let b = rest.as_bytes();
            if b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && matches!(b[2], b'\\' | b'/')
            {
                return PathBuf::from(rest);
            }
        }
    }
    path
}

fn js_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}
