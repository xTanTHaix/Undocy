//! Subcommand execution handlers and pure-Rust JSON artifact readers.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ur_core::{
    DiffChange, DiffChangeKind, DossierEntry, Finding, JsonValue, Pillar, PillarScore, PocWitness,
    ProveReport, RedactionConfig, SanitizerMask, Severity, Span, SuppressionNote, TaintLevel,
    TaintStep, TaintTrace, Verdict, VerdictLabel, parse_json, to_json_pretty,
};
use ur_diff::{build_manifest, diff_manifests, load_manifest};
use ur_dossier::get_dossier;
use ur_export::{
    ExportFormat, FILE_HOTSPOTS_JSON, FILE_THREADS_JSONL, FILE_VERDICT_JSON, write_hotspots_json,
};
use ur_fs::{atomic_write_str, is_forbidden_windows_path, read_file_bounded, strip_utf8_bom};
use ur_poc::synthesize_poc_for_finding;
use ur_redact::{redact_finding, redact_poc, redact_text};
use ur_verdict::{ProveContext, check_ci_gate, prove_fix};

use crate::args::{
    CheckArgs, Command, DiffArgs, ExplainArgs, HotspotsArgs, ProveArgs, ScanArgs, ScanMode,
};
use crate::pipeline::{
    FILE_DIFF_JSON, FILE_META_JSON, ReviewMeta, ScanOptions, compute_file_complexity,
    default_walk_options, load_review_config, parse_workspace_for_hotspots, resolve_output_dir,
    run_scan, validate_repo_root,
};
use crate::{CliError, EXIT_OK, EXIT_REQUEST_CHANGES};

/// Maximum JSON artifact size read back by `explain`, `prove`, and `check` (128 MiB).
const MAX_ARTIFACT_BYTES: u64 = 128 * 1024 * 1024;

/// Dispatches any parsed [`Command`] and returns its deterministic process exit code.
pub fn execute_command(cmd: Command) -> Result<i32, CliError> {
    match cmd {
        Command::Help(text) => {
            let _ = write!(io::stdout(), "{text}");
            Ok(EXIT_OK)
        }
        Command::Version => {
            let _ = writeln!(io::stdout(), "undocy-review {}", crate::CRATE_VERSION);
            Ok(EXIT_OK)
        }
        Command::Scan(args) => execute_scan(&args),
        Command::Diff(args) => execute_diff(&args),
        Command::Explain(args) => execute_explain(&args),
        Command::Hotspots(args) => execute_hotspots(&args),
        Command::Prove(args) => execute_prove(&args),
        Command::Check(args) => execute_check(&args),
    }
}

/// Executes `undocy-review scan`.
pub fn execute_scan(args: &ScanArgs) -> Result<i32, CliError> {
    let summary = run_scan(&ScanOptions {
        repo_path: args.repo.clone(),
        mode: args.mode,
        out_dir: args.out.clone(),
        format: args.format,
        threads: args.threads,
        config_path: args.config.clone(),
        cache_dir: args.cache_dir.clone(),
        no_cache: args.no_cache,
        max_critical: args.max_critical,
        min_score: args.min_score,
        timestamp_override: args.timestamp.clone(),
        filter_paths: None,
    })?;

    let cfg = load_review_config(args.config.as_deref())?;
    let redact_cfg = &cfg.redaction;
    if args.json_stdout {
        let obj = scan_summary_json(&summary, redact_cfg);
        let _ = writeln!(io::stdout(), "{}", to_json_pretty(&obj));
    } else {
        let safe_out = redact_text(&summary.out_dir.to_string_lossy(), redact_cfg).text;
        let _ = writeln!(
            io::stdout(),
            "verdict={} score={} critical={} findings={} files={} sloc={} mode={} threads={} out={safe_out}",
            summary.verdict.verdict.as_str(),
            summary.verdict.final_score,
            summary.verdict.critical_count,
            summary.verdict.findings_count,
            summary.verdict.files_scanned,
            summary.verdict.sloc,
            summary.mode.as_str(),
            summary.threads,
        );
    }

    Ok(summary.exit_code)
}

/// Executes `undocy-review diff <base_manifest> <head_repo>`.
pub fn execute_diff(args: &DiffArgs) -> Result<i32, CliError> {
    validate_cli_path(&args.base_manifest, "<base_manifest>")?;
    let base_manifest = load_manifest(&args.base_manifest)
        .map_err(|err| CliError::invalid(format!("failed to load base manifest: {err}")))?;

    let (head_root, head_name, head_hash) = validate_repo_root(&args.head_repo)?;
    let cfg = load_review_config(args.config.as_deref())?;
    let mut walk_opts = default_walk_options(&cfg);
    if args.out.is_some()
        && let Ok(out_dir) = resolve_output_dir(
            &head_root,
            &head_name,
            &head_hash,
            args.out.as_deref(),
            &walk_opts.skip_dirs,
        )
    {
        walk_opts.exclude_dirs.insert(out_dir);
    }
    let head_manifest = build_manifest(&head_root, &walk_opts)
        .map_err(|err| CliError::invalid(format!("failed to build head manifest: {err}")))?;

    let changes = diff_manifests(&base_manifest, &head_manifest);
    let changed_paths: BTreeSet<String> = changes
        .iter()
        .filter(|c| matches!(c.kind, DiffChangeKind::Added | DiffChangeKind::Modified))
        .map(|c| c.path.clone())
        .collect();

    let summary = run_scan(&ScanOptions {
        repo_path: args.head_repo.clone(),
        mode: ScanMode::Pr,
        out_dir: args.out.clone(),
        format: args.format,
        threads: args.threads,
        config_path: args.config.clone(),
        cache_dir: None,
        no_cache: true,
        max_critical: None,
        min_score: None,
        timestamp_override: args.timestamp.clone(),
        filter_paths: Some(changed_paths),
    })?;

    let diff_json = render_diff_json(
        &args.base_manifest,
        &head_root,
        &changes,
        &summary.verdict,
        &cfg.redaction,
    );
    let diff_path = summary.out_dir.join(FILE_DIFF_JSON);
    atomic_write_str(&diff_path, &diff_json)
        .map_err(|err| CliError::invalid(format!("failed to write diff summary: {err}")))?;

    if args.json_stdout {
        let _ = write!(io::stdout(), "{diff_json}");
    } else {
        let added = changes
            .iter()
            .filter(|c| c.kind == DiffChangeKind::Added)
            .count();
        let modified = changes
            .iter()
            .filter(|c| c.kind == DiffChangeKind::Modified)
            .count();
        let deleted = changes
            .iter()
            .filter(|c| c.kind == DiffChangeKind::Deleted)
            .count();
        let safe_out = redact_text(&summary.out_dir.to_string_lossy(), &cfg.redaction).text;
        let _ = writeln!(
            io::stdout(),
            "diff added={added} modified={modified} deleted={deleted} findings={} verdict={} score={} out={safe_out}",
            summary.verdict.findings_count,
            summary.verdict.verdict.as_str(),
            summary.verdict.final_score,
        );
    }

    Ok(summary.exit_code)
}

/// Executes `undocy-review explain <fingerprint> --workspace <dir>`.
pub fn execute_explain(args: &ExplainArgs) -> Result<i32, CliError> {
    let threads_path = locate_workspace_file(&args.workspace, FILE_THREADS_JSONL)?;
    let findings = load_findings_jsonl(&threads_path)?;
    let target = args.fingerprint.trim();

    let Some(mut finding) = findings.into_iter().find(|f| f.fingerprint == target) else {
        return Err(CliError::invalid(format!(
            "finding fingerprint '{target}' not found in '{}'",
            threads_path.display()
        )));
    };

    let redact_cfg = RedactionConfig::default();
    redact_finding(&mut finding, &redact_cfg);
    let dossier = get_dossier(&finding.rule_id);
    let mut poc = synthesize_poc_for_finding(&finding);
    redact_poc(&mut poc, &redact_cfg);

    if args.json {
        let payload = render_explain_json(&finding, dossier.as_ref(), &poc);
        let _ = writeln!(io::stdout(), "{}", to_json_pretty(&payload));
    } else {
        let text = render_explain_text(&finding, dossier.as_ref(), &poc);
        let _ = write!(io::stdout(), "{text}");
    }

    Ok(EXIT_OK)
}

/// Executes `undocy-review hotspots <repo> --out <dir>`.
pub fn execute_hotspots(args: &HotspotsArgs) -> Result<i32, CliError> {
    let (repo_root, repo_name, repo_hash_prefix) = validate_repo_root(&args.repo)?;
    let cfg = load_review_config(args.config.as_deref())?;
    let walk_opts = default_walk_options(&cfg);
    let out_dir = resolve_output_dir(
        &repo_root,
        &repo_name,
        &repo_hash_prefix,
        args.out.as_deref(),
        &walk_opts.skip_dirs,
    )?;

    let (ir, mut notes) =
        parse_workspace_for_hotspots(&repo_root, args.threads, &cfg, Some(&out_dir))?;
    let file_complexity = compute_file_complexity(&ir);
    let (hotspots, hotspot_note) =
        ur_diff::compute_hotspots(&repo_root, &file_complexity, args.max_commits);
    if let Some(note) = hotspot_note {
        notes.push(note);
    }

    let redacted_notes: Vec<String> = notes
        .into_iter()
        .map(|n| redact_text(&n, &cfg.redaction).text)
        .collect();

    let out_path = out_dir.join(FILE_HOTSPOTS_JSON);
    write_hotspots_json(&out_path, &hotspots, &redacted_notes, &cfg.redaction)
        .map_err(|err| CliError::invalid(format!("failed to write hotspots artifact: {err}")))?;

    if args.json {
        let content = read_text_bounded(&out_path)?;
        let _ = write!(io::stdout(), "{content}");
    } else {
        let _ = writeln!(
            io::stdout(),
            "hotspots={} out={}",
            hotspots.len(),
            out_path.display()
        );
        for (idx, h) in hotspots.iter().take(10).enumerate() {
            let _ = writeln!(
                io::stdout(),
                "{}. {} index={} commits={} complexity={} sloc={} churn={}",
                idx + 1,
                redact_text(&h.file, &cfg.redaction).text,
                h.hotspot_index,
                h.commit_frequency,
                h.cognitive_complexity,
                h.sloc,
                h.churn_lines
            );
        }
        for note in &redacted_notes {
            let _ = writeln!(io::stdout(), "note: {note}");
        }
    }

    Ok(EXIT_OK)
}

/// Executes `undocy-review prove --before <dir> --after <dir> --targets <fps>`.
pub fn execute_prove(args: &ProveArgs) -> Result<i32, CliError> {
    let before_threads = locate_workspace_file(&args.before, FILE_THREADS_JSONL)?;
    let after_threads = locate_workspace_file(&args.after, FILE_THREADS_JSONL)?;

    let before_findings = load_findings_jsonl(&before_threads)?;
    let after_findings = load_findings_jsonl(&after_threads)?;

    let before_meta = load_optional_meta(&args.before)?;
    let after_meta = load_optional_meta(&args.after)?;

    let ctx = ProveContext {
        before_findings,
        after_findings,
        before_suppressions: before_meta.suppressions,
        after_suppressions: after_meta.suppressions,
        before_test_count: before_meta.test_count,
        after_test_count: after_meta.test_count,
        before_assert_count: before_meta.assert_count,
        after_assert_count: after_meta.assert_count,
    };

    let report = prove_fix(&ctx, &args.targets);
    let json = render_prove_json(&report, &RedactionConfig::default());
    let _ = write!(io::stdout(), "{json}");

    if report.all_verified {
        Ok(EXIT_OK)
    } else {
        Ok(EXIT_REQUEST_CHANGES)
    }
}

/// Executes `undocy-review check` against an existing workspace or a live repository scan.
pub fn execute_check(args: &CheckArgs) -> Result<i32, CliError> {
    let verdict = if let Some(workspace) = &args.workspace {
        let verdict_path = locate_workspace_file(workspace, FILE_VERDICT_JSON)?;
        load_verdict_json(&verdict_path)?
    } else if let Some(repo) = &args.repo {
        let summary = run_scan(&ScanOptions {
            repo_path: repo.clone(),
            mode: ScanMode::Deep,
            out_dir: args.out.clone(),
            format: ExportFormat::All,
            threads: args.threads,
            config_path: args.config.clone(),
            cache_dir: None,
            no_cache: true,
            max_critical: args.max_critical,
            min_score: args.min_score,
            timestamp_override: None,
            filter_paths: None,
        })?;
        summary.verdict
    } else {
        return Err(CliError::invalid(
            "check requires either --workspace <dir> or --repo <repo>",
        ));
    };

    let exit_code = if args.max_critical.is_some() || args.min_score.is_some() {
        check_ci_gate(
            &verdict,
            args.max_critical.unwrap_or(0),
            args.min_score.unwrap_or(0),
        )
    } else {
        verdict.verdict.exit_code()
    };

    if args.json {
        let mut map = BTreeMap::new();
        map.insert(
            "critical_count".to_owned(),
            js_usize(verdict.critical_count),
        );
        map.insert("exit_code".to_owned(), JsonValue::Int(i64::from(exit_code)));
        map.insert(
            "final_score".to_owned(),
            JsonValue::Int(i64::from(verdict.final_score)),
        );
        map.insert(
            "max_critical".to_owned(),
            match args.max_critical {
                Some(n) => js_usize(n),
                None => JsonValue::Null,
            },
        );
        map.insert(
            "min_score".to_owned(),
            match args.min_score {
                Some(n) => JsonValue::Int(i64::from(n)),
                None => JsonValue::Null,
            },
        );
        map.insert("passed".to_owned(), JsonValue::Bool(exit_code == EXIT_OK));
        map.insert(
            "verdict".to_owned(),
            JsonValue::Str(verdict.verdict.as_str().to_owned()),
        );
        let _ = writeln!(io::stdout(), "{}", to_json_pretty(&JsonValue::Object(map)));
    } else {
        let _ = writeln!(
            io::stdout(),
            "check verdict={} score={} critical={} exit_code={exit_code}",
            verdict.verdict.as_str(),
            verdict.final_score,
            verdict.critical_count
        );
    }

    Ok(exit_code)
}

/// Resolves `<dir>/<filename>` or `<dir>/review/<filename>` cleanly.
pub(crate) fn locate_workspace_file(dir: &Path, filename: &str) -> Result<PathBuf, CliError> {
    validate_cli_path(dir, "workspace")?;
    let direct = dir.join(filename);
    if direct.is_file() {
        return Ok(direct);
    }
    let nested = dir.join("review").join(filename);
    if nested.is_file() {
        return Ok(nested);
    }
    Err(CliError::invalid(format!(
        "required artifact '{filename}' not found in '{}' or '{}'",
        direct.display(),
        nested.display()
    )))
}

/// Loads all findings from a `review_threads.jsonl` artifact.
pub(crate) fn load_findings_jsonl(path: &Path) -> Result<Vec<Finding>, CliError> {
    let text = read_text_bounded(path)?;
    let mut findings = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = parse_json(trimmed).map_err(|err| {
            CliError::invalid(format!(
                "invalid JSON on line {} of '{}': {err}",
                idx + 1,
                path.display()
            ))
        })?;
        findings.push(decode_finding(&val).map_err(|msg| {
            CliError::invalid(format!(
                "invalid finding on line {} of '{}': {msg}",
                idx + 1,
                path.display()
            ))
        })?);
    }
    Ok(findings)
}

/// Loads a [`Verdict`] from `review_verdict.json`.
pub(crate) fn load_verdict_json(path: &Path) -> Result<Verdict, CliError> {
    let text = read_text_bounded(path)?;
    let val = parse_json(&text)
        .map_err(|err| CliError::invalid(format!("invalid JSON in '{}': {err}", path.display())))?;
    decode_verdict(&val)
        .map_err(|msg| CliError::invalid(format!("invalid verdict in '{}': {msg}", path.display())))
}

/// Loads optional `review_meta.json` from `dir` (or `dir/review/`), defaulting cleanly when absent.
pub(crate) fn load_optional_meta(dir: &Path) -> Result<ReviewMeta, CliError> {
    validate_cli_path(dir, "workspace")?;
    let direct = dir.join(FILE_META_JSON);
    let path = if direct.is_file() {
        direct
    } else {
        let nested = dir.join("review").join(FILE_META_JSON);
        if nested.is_file() {
            nested
        } else {
            return Ok(ReviewMeta::default());
        }
    };

    let text = read_text_bounded(&path)?;
    let val = parse_json(&text)
        .map_err(|err| CliError::invalid(format!("invalid JSON in '{}': {err}", path.display())))?;
    decode_meta(&val).map_err(|msg| {
        CliError::invalid(format!("invalid metadata in '{}': {msg}", path.display()))
    })
}

fn validate_cli_path(path: &Path, label: &str) -> Result<(), CliError> {
    if let Some(s) = path.to_str()
        && let Some(reason) = is_forbidden_windows_path(s)
    {
        return Err(CliError::invalid(format!(
            "{label} path rejected ({reason}): '{s}'"
        )));
    }
    Ok(())
}

fn read_text_bounded(path: &Path) -> Result<String, CliError> {
    let bytes = read_file_bounded(path, MAX_ARTIFACT_BYTES)
        .map_err(|err| CliError::invalid(format!("failed to read '{}': {err}", path.display())))?;
    let (body, _) = strip_utf8_bom(&bytes);
    std::str::from_utf8(body)
        .map(str::to_owned)
        .map_err(|_| CliError::invalid(format!("file '{}' is not valid UTF-8", path.display())))
}

fn decode_span(val: &JsonValue) -> Result<Span, String> {
    let obj = val.as_object().ok_or("span must be an object")?;
    Ok(Span {
        file: req_str(obj, "file")?,
        start_byte: req_usize(obj, "start_byte")?,
        end_byte: req_usize(obj, "end_byte")?,
        start_line: req_u32(obj, "start_line")?,
        start_col: req_u32(obj, "start_col")?,
        end_line: req_u32(obj, "end_line")?,
        end_col: req_u32(obj, "end_col")?,
    })
}

fn decode_mask(val: &JsonValue) -> SanitizerMask {
    let mut mask = SanitizerMask::NONE;
    if let Some(arr) = val.as_array() {
        for item in arr {
            if let Some(name) = item.as_str() {
                mask = mask.union(match name {
                    "SQL_PARAM" => SanitizerMask::SQL_PARAM,
                    "SHELL_ESC" => SanitizerMask::SHELL_ESC,
                    "PATH_CANON" => SanitizerMask::PATH_CANON,
                    "HTML_ESC" => SanitizerMask::HTML_ESC,
                    "DESER_SAFE" => SanitizerMask::DESER_SAFE,
                    _ => SanitizerMask::NONE,
                });
            }
        }
    }
    mask
}

fn decode_taint_level(raw: &str) -> TaintLevel {
    match raw {
        "validated" => TaintLevel::Validated,
        "ambiguous" => TaintLevel::Ambiguous,
        "tainted" => TaintLevel::Tainted,
        _ => TaintLevel::Clean,
    }
}

fn decode_taint_trace(val: &JsonValue) -> Result<Option<TaintTrace>, String> {
    if matches!(val, JsonValue::Null) {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or("taint_trace must be object or null")?;
    let mut steps = Vec::new();
    if let Some(arr) = obj.get("steps").and_then(JsonValue::as_array) {
        for item in arr {
            let sm = item.as_object().ok_or("taint step must be an object")?;
            steps.push(TaintStep {
                kind: req_str(sm, "kind")?,
                symbol: req_str(sm, "symbol")?,
                span: decode_span(sm.get("span").ok_or("taint step missing span")?)?,
                level: decode_taint_level(&req_str(sm, "level")?),
                mask: sm
                    .get("mask")
                    .map(decode_mask)
                    .unwrap_or(SanitizerMask::NONE),
                note: req_str(sm, "note")?,
            });
        }
    }
    Ok(Some(TaintTrace {
        source: req_str(obj, "source")?,
        sink: req_str(obj, "sink")?,
        required_sanitizer: obj
            .get("required_sanitizer")
            .map(decode_mask)
            .unwrap_or(SanitizerMask::NONE),
        missing_sanitizer: obj
            .get("missing_sanitizer")
            .map(decode_mask)
            .unwrap_or(SanitizerMask::NONE),
        steps,
    }))
}

fn decode_finding(val: &JsonValue) -> Result<Finding, String> {
    let obj = val.as_object().ok_or("finding must be a JSON object")?;
    let pillar_str = req_str(obj, "pillar")?;
    let pillar = Pillar::from_str_loose(&pillar_str)
        .ok_or_else(|| format!("unknown pillar '{pillar_str}'"))?;
    let sev_str = req_str(obj, "severity")?;
    let severity = Severity::from_str_loose(&sev_str)
        .ok_or_else(|| format!("unknown severity '{sev_str}'"))?;

    let tags = match obj.get("tags") {
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };

    let taint_trace = match obj.get("taint_trace") {
        Some(v) => decode_taint_trace(v)?,
        None => None,
    };

    Ok(Finding {
        fingerprint: req_str(obj, "fingerprint")?,
        rule_id: req_str(obj, "rule_id")?,
        pillar,
        severity,
        title: req_str(obj, "title")?,
        message: req_str(obj, "message")?,
        span: decode_span(obj.get("span").ok_or("missing span")?)?,
        symbol: opt_str(obj, "symbol")?,
        snippet: obj
            .get("snippet")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_owned(),
        taint_trace,
        tags,
        remediation: opt_str(obj, "remediation")?,
    })
}

fn decode_verdict(val: &JsonValue) -> Result<Verdict, String> {
    let obj = val.as_object().ok_or("verdict must be a JSON object")?;
    let verdict_str = req_str(obj, "verdict")?;
    let verdict_label = match verdict_str.trim().to_ascii_uppercase().as_str() {
        "APPROVE" => VerdictLabel::Approve,
        "APPROVE_WITH_NOTES" => VerdictLabel::ApproveWithNotes,
        "REQUEST_CHANGES" => VerdictLabel::RequestChanges,
        "BLOCK" => VerdictLabel::Block,
        other => return Err(format!("unknown verdict label '{other}'")),
    };

    let mut pillars = Vec::new();
    if let Some(arr) = obj.get("pillars").and_then(JsonValue::as_array) {
        for item in arr {
            let pm = item.as_object().ok_or("pillar entry must be an object")?;
            let p_name = req_str(pm, "pillar")?;
            let pillar = Pillar::from_str_loose(&p_name)
                .ok_or_else(|| format!("unknown pillar '{p_name}'"))?;
            pillars.push(PillarScore {
                pillar,
                weight: pm.get("weight").and_then(JsonValue::as_f64).unwrap_or(0.0),
                lambda: pm.get("lambda").and_then(JsonValue::as_f64).unwrap_or(0.0),
                raw_penalty: pm
                    .get("raw_penalty")
                    .and_then(JsonValue::as_f64)
                    .unwrap_or(0.0),
                density: pm.get("density").and_then(JsonValue::as_f64).unwrap_or(0.0),
                score: pm.get("score").and_then(JsonValue::as_f64).unwrap_or(0.0),
                finding_count: req_usize(pm, "finding_count").unwrap_or(0),
            });
        }
    }

    let mut by_severity = BTreeMap::new();
    if let Some(sev_obj) = obj.get("by_severity").and_then(JsonValue::as_object) {
        for (k, v) in sev_obj {
            if let Some(n) = v.as_u64() {
                by_severity.insert(k.clone(), usize::try_from(n).unwrap_or(usize::MAX));
            }
        }
    }

    let degraded_notes = obj
        .get("degraded_notes")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    Ok(Verdict {
        schema_version: req_str(obj, "schema_version")?,
        tool_version: req_str(obj, "tool_version").unwrap_or_default(),
        repo_name: req_str(obj, "repo_name").unwrap_or_default(),
        timestamp_rfc3339: req_str(obj, "timestamp_rfc3339").unwrap_or_default(),
        sloc: req_usize(obj, "sloc").unwrap_or(0),
        files_scanned: req_usize(obj, "files_scanned").unwrap_or(0),
        raw_score: obj
            .get("raw_score")
            .and_then(JsonValue::as_f64)
            .unwrap_or(0.0),
        final_score: req_u32(obj, "final_score")?,
        cap_applied: req_u32(obj, "cap_applied").unwrap_or(100),
        critical_count: req_usize(obj, "critical_count")?,
        cap_reason: opt_str(obj, "cap_reason")?,
        verdict: verdict_label,
        pillars,
        findings_count: req_usize(obj, "findings_count").unwrap_or(0),
        by_severity,
        hotspots_count: req_usize(obj, "hotspots_count").unwrap_or(0),
        cycles_count: req_usize(obj, "cycles_count").unwrap_or(0),
        clones_count: req_usize(obj, "clones_count").unwrap_or(0),
        layer_violations_count: req_usize(obj, "layer_violations_count").unwrap_or(0),
        degraded_notes,
    })
}

fn decode_meta(val: &JsonValue) -> Result<ReviewMeta, String> {
    let obj = val.as_object().ok_or("meta must be a JSON object")?;
    let mut suppressions = Vec::new();
    if let Some(arr) = obj.get("suppressions").and_then(JsonValue::as_array) {
        for item in arr {
            let sm = item.as_object().ok_or("suppression must be an object")?;
            let rules = sm
                .get("rules")
                .and_then(JsonValue::as_array)
                .map(|r| {
                    r.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            suppressions.push(SuppressionNote {
                kind: req_str(sm, "kind")?,
                rules,
                reason: opt_str(sm, "reason")?,
                span: decode_span(sm.get("span").ok_or("suppression missing span")?)?,
            });
        }
    }

    Ok(ReviewMeta {
        schema_version: req_str(obj, "schema_version")?,
        test_count: req_usize(obj, "test_count")?,
        assert_count: req_usize(obj, "assert_count")?,
        suppressions,
    })
}

fn req_str(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("missing or non-string field '{key}'"))
}

fn opt_str(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("field '{key}' must be string or null")),
    }
}

fn req_usize(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<usize, String> {
    let v = obj
        .get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| format!("missing or non-integer field '{key}'"))?;
    usize::try_from(v).map_err(|_| format!("field '{key}' overflows usize"))
}

fn req_u32(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u32, String> {
    let v = obj
        .get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| format!("missing or non-integer field '{key}'"))?;
    u32::try_from(v).map_err(|_| format!("field '{key}' overflows u32"))
}

fn scan_summary_json(
    summary: &crate::pipeline::ScanSummary,
    redact_cfg: &RedactionConfig,
) -> JsonValue {
    let written = summary
        .written_files
        .iter()
        .map(|p| JsonValue::Str(redact_text(&p.to_string_lossy(), redact_cfg).text))
        .collect();
    let mut map = BTreeMap::new();
    map.insert(
        "critical_count".to_owned(),
        js_usize(summary.verdict.critical_count),
    );
    map.insert(
        "elapsed_ms".to_owned(),
        JsonValue::Int(i64::try_from(summary.elapsed_ms).unwrap_or(i64::MAX)),
    );
    map.insert(
        "exit_code".to_owned(),
        JsonValue::Int(i64::from(summary.exit_code)),
    );
    map.insert(
        "files_scanned".to_owned(),
        js_usize(summary.verdict.files_scanned),
    );
    map.insert(
        "final_score".to_owned(),
        JsonValue::Int(i64::from(summary.verdict.final_score)),
    );
    map.insert(
        "findings_count".to_owned(),
        js_usize(summary.verdict.findings_count),
    );
    map.insert(
        "log_path".to_owned(),
        JsonValue::Str(redact_text(&summary.log_path.to_string_lossy(), redact_cfg).text),
    );
    map.insert(
        "mode".to_owned(),
        JsonValue::Str(summary.mode.as_str().to_owned()),
    );
    map.insert(
        "out_dir".to_owned(),
        JsonValue::Str(redact_text(&summary.out_dir.to_string_lossy(), redact_cfg).text),
    );
    map.insert(
        "repo_hash_prefix".to_owned(),
        JsonValue::Str(summary.repo_hash_prefix.clone()),
    );
    map.insert(
        "repo_name".to_owned(),
        JsonValue::Str(redact_text(&summary.repo_name, redact_cfg).text),
    );
    map.insert("sloc".to_owned(), js_usize(summary.verdict.sloc));
    map.insert("threads".to_owned(), js_usize(summary.threads));
    map.insert(
        "verdict".to_owned(),
        JsonValue::Str(summary.verdict.verdict.as_str().to_owned()),
    );
    map.insert("written_files".to_owned(), JsonValue::Array(written));
    JsonValue::Object(map)
}

fn render_diff_json(
    base_manifest: &Path,
    head_repo: &Path,
    changes: &[DiffChange],
    verdict: &Verdict,
    redact_cfg: &RedactionConfig,
) -> String {
    let added = changes
        .iter()
        .filter(|c| c.kind == DiffChangeKind::Added)
        .count();
    let modified = changes
        .iter()
        .filter(|c| c.kind == DiffChangeKind::Modified)
        .count();
    let deleted = changes
        .iter()
        .filter(|c| c.kind == DiffChangeKind::Deleted)
        .count();

    let change_items = changes
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert(
                "changed_lines".to_owned(),
                JsonValue::Array(
                    c.changed_lines
                        .iter()
                        .map(|line| JsonValue::Int(i64::from(*line)))
                        .collect(),
                ),
            );
            m.insert(
                "kind".to_owned(),
                JsonValue::Str(c.kind.as_str().to_owned()),
            );
            m.insert(
                "path".to_owned(),
                JsonValue::Str(redact_text(&c.path, redact_cfg).text),
            );
            JsonValue::Object(m)
        })
        .collect();

    let mut map = BTreeMap::new();
    map.insert("added_count".to_owned(), js_usize(added));
    map.insert(
        "base_manifest".to_owned(),
        JsonValue::Str(redact_text(&base_manifest.to_string_lossy(), redact_cfg).text),
    );
    map.insert("changes".to_owned(), JsonValue::Array(change_items));
    map.insert(
        "critical_count".to_owned(),
        js_usize(verdict.critical_count),
    );
    map.insert("deleted_count".to_owned(), js_usize(deleted));
    map.insert(
        "final_score".to_owned(),
        JsonValue::Int(i64::from(verdict.final_score)),
    );
    map.insert(
        "findings_in_diff".to_owned(),
        js_usize(verdict.findings_count),
    );
    map.insert(
        "head_repo".to_owned(),
        JsonValue::Str(redact_text(&head_repo.to_string_lossy(), redact_cfg).text),
    );
    map.insert("modified_count".to_owned(), js_usize(modified));
    map.insert(
        "verdict".to_owned(),
        JsonValue::Str(verdict.verdict.as_str().to_owned()),
    );
    let mut out = to_json_pretty(&JsonValue::Object(map));
    out.push('\n');
    out
}

fn render_explain_json(
    finding: &Finding,
    dossier: Option<&DossierEntry>,
    poc: &PocWitness,
) -> JsonValue {
    let mut fm = BTreeMap::new();
    fm.insert(
        "fingerprint".to_owned(),
        JsonValue::Str(finding.fingerprint.clone()),
    );
    fm.insert(
        "message".to_owned(),
        JsonValue::Str(finding.message.clone()),
    );
    fm.insert(
        "pillar".to_owned(),
        JsonValue::Str(finding.pillar.as_str().to_owned()),
    );
    fm.insert(
        "rule_id".to_owned(),
        JsonValue::Str(finding.rule_id.clone()),
    );
    fm.insert(
        "severity".to_owned(),
        JsonValue::Str(finding.severity.as_str().to_owned()),
    );
    fm.insert(
        "snippet".to_owned(),
        JsonValue::Str(finding.snippet.clone()),
    );
    fm.insert("file".to_owned(), JsonValue::Str(finding.span.file.clone()));
    fm.insert(
        "start_line".to_owned(),
        JsonValue::Int(i64::from(finding.span.start_line)),
    );
    fm.insert("title".to_owned(), JsonValue::Str(finding.title.clone()));
    fm.insert(
        "remediation".to_owned(),
        match &finding.remediation {
            Some(r) => JsonValue::Str(r.clone()),
            None => JsonValue::Null,
        },
    );
    fm.insert(
        "taint_trace".to_owned(),
        match &finding.taint_trace {
            Some(trace) => {
                let steps = trace
                    .steps
                    .iter()
                    .map(|s| {
                        let mut sm = BTreeMap::new();
                        sm.insert("kind".to_owned(), JsonValue::Str(s.kind.clone()));
                        sm.insert(
                            "level".to_owned(),
                            JsonValue::Str(s.level.as_str().to_owned()),
                        );
                        sm.insert(
                            "line".to_owned(),
                            JsonValue::Int(i64::from(s.span.start_line)),
                        );
                        sm.insert("note".to_owned(), JsonValue::Str(s.note.clone()));
                        sm.insert("symbol".to_owned(), JsonValue::Str(s.symbol.clone()));
                        JsonValue::Object(sm)
                    })
                    .collect();
                let mut tm = BTreeMap::new();
                tm.insert("sink".to_owned(), JsonValue::Str(trace.sink.clone()));
                tm.insert("source".to_owned(), JsonValue::Str(trace.source.clone()));
                tm.insert(
                    "missing_sanitizer".to_owned(),
                    JsonValue::Array(
                        trace
                            .missing_sanitizer
                            .names()
                            .into_iter()
                            .map(|n| JsonValue::Str(n.to_owned()))
                            .collect(),
                    ),
                );
                tm.insert("steps".to_owned(), JsonValue::Array(steps));
                JsonValue::Object(tm)
            }
            None => JsonValue::Null,
        },
    );

    let dossier_json = match dossier {
        Some(d) => {
            let mut dm = BTreeMap::new();
            dm.insert(
                "blast_radius".to_owned(),
                JsonValue::Str(d.blast_radius.clone()),
            );
            dm.insert(
                "cwe".to_owned(),
                match &d.cwe {
                    Some(c) => JsonValue::Str(c.clone()),
                    None => JsonValue::Null,
                },
            );
            dm.insert(
                "real_world_casualties".to_owned(),
                JsonValue::Str(d.real_world_casualties.clone()),
            );
            dm.insert(
                "references".to_owned(),
                JsonValue::Array(
                    d.references
                        .iter()
                        .map(|r| JsonValue::Str(r.clone()))
                        .collect(),
                ),
            );
            dm.insert(
                "root_cause".to_owned(),
                JsonValue::Str(d.root_cause.clone()),
            );
            dm.insert("rule_id".to_owned(), JsonValue::Str(d.rule_id.clone()));
            dm.insert(
                "safe_fix_pattern".to_owned(),
                JsonValue::Str(d.safe_fix_pattern.clone()),
            );
            dm.insert("title".to_owned(), JsonValue::Str(d.title.clone()));
            JsonValue::Object(dm)
        }
        None => JsonValue::Null,
    };

    let mut pm = BTreeMap::new();
    pm.insert(
        "expected_signal".to_owned(),
        JsonValue::Str(poc.expected_signal.clone()),
    );
    pm.insert(
        "language".to_owned(),
        JsonValue::Str(poc.language.as_str().to_owned()),
    );
    pm.insert(
        "rationale".to_owned(),
        JsonValue::Str(poc.rationale.clone()),
    );
    pm.insert(
        "safe_to_execute".to_owned(),
        JsonValue::Bool(poc.safe_to_execute),
    );
    pm.insert("script".to_owned(), JsonValue::Str(poc.script.clone()));
    pm.insert("title".to_owned(), JsonValue::Str(poc.title.clone()));

    let mut root = BTreeMap::new();
    root.insert("dossier".to_owned(), dossier_json);
    root.insert("finding".to_owned(), JsonValue::Object(fm));
    root.insert("poc".to_owned(), JsonValue::Object(pm));
    JsonValue::Object(root)
}

fn render_explain_text(
    finding: &Finding,
    dossier: Option<&DossierEntry>,
    poc: &PocWitness,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "[{}] {} ({} / {})\n",
        finding.severity.as_str().to_uppercase(),
        finding.title,
        finding.rule_id,
        finding.pillar.as_str()
    ));
    out.push_str(&format!(
        "Fingerprint: {}\nLocation: {}:{}\nMessage: {}\n",
        finding.fingerprint, finding.span.file, finding.span.start_line, finding.message
    ));
    if !finding.snippet.is_empty() {
        out.push_str(&format!("Snippet:\n{}\n", finding.snippet));
    }
    if let Some(trace) = &finding.taint_trace {
        out.push_str(&format!(
            "\nTaint Trace: {} -> {} (missing: {})\n",
            trace.source,
            trace.sink,
            trace.missing_sanitizer.names().join(", ")
        ));
        for step in &trace.steps {
            out.push_str(&format!(
                "  - line {} [{} / {}] {}: {}\n",
                step.span.start_line,
                step.kind,
                step.level.as_str(),
                step.symbol,
                step.note
            ));
        }
    }
    if let Some(d) = dossier {
        out.push_str(&format!("\nDossier: {} ({})\n", d.title, d.rule_id));
        if let Some(cwe) = &d.cwe {
            out.push_str(&format!("CWE: {cwe}\n"));
        }
        out.push_str(&format!("Root Cause: {}\n", d.root_cause));
        out.push_str(&format!("Blast Radius: {}\n", d.blast_radius));
        out.push_str(&format!("Safe Fix Pattern:\n{}\n", d.safe_fix_pattern));
    }
    out.push_str(&format!(
        "\nPoC Witness ({}, safe_to_execute={}): {}\n{}\n",
        poc.language.as_str(),
        poc.safe_to_execute,
        poc.title,
        poc.rationale
    ));
    out
}

fn render_prove_json(report: &ProveReport, redact_cfg: &RedactionConfig) -> String {
    let items = report
        .items
        .iter()
        .map(|item| {
            let mut m = BTreeMap::new();
            m.insert(
                "fingerprint".to_owned(),
                JsonValue::Str(redact_text(&item.fingerprint, redact_cfg).text),
            );
            m.insert(
                "reason".to_owned(),
                JsonValue::Str(redact_text(&item.reason, redact_cfg).text),
            );
            m.insert(
                "status".to_owned(),
                JsonValue::Str(item.status.as_str().to_owned()),
            );
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert(
        "all_verified".to_owned(),
        JsonValue::Bool(report.all_verified),
    );
    root.insert("items".to_owned(), JsonValue::Array(items));
    let mut out = to_json_pretty(&JsonValue::Object(root));
    out.push('\n');
    out
}

fn js_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}
