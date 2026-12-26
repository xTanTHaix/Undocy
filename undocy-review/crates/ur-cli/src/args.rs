//! Pure-Rust command-line argument parser for `undocy-review`.

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::thread;

use ur_export::ExportFormat;

use crate::{CRATE_VERSION, CliError};

/// Default maximum git commits inspected during hotspot analysis.
pub const DEFAULT_MAX_COMMITS: usize = 500;

/// Analysis depth profile selected for a scan.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ScanMode {
    Deep,
    Pr,
}

impl ScanMode {
    /// Returns the canonical lowercase label for this scan mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deep => "deep",
            Self::Pr => "pr",
        }
    }

    /// Parses a scan mode name case-insensitively.
    #[must_use]
    pub fn from_str_loose(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deep" => Some(Self::Deep),
            "pr" | "fast" => Some(Self::Pr),
            _ => None,
        }
    }
}

/// Parsed arguments for `undocy-review scan`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanArgs {
    pub repo: PathBuf,
    pub mode: ScanMode,
    pub out: Option<PathBuf>,
    pub format: ExportFormat,
    pub threads: usize,
    pub config: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub no_cache: bool,
    pub max_critical: Option<usize>,
    pub min_score: Option<u32>,
    pub json_stdout: bool,
    pub timestamp: Option<String>,
}

/// Parsed arguments for `undocy-review diff`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiffArgs {
    pub base_manifest: PathBuf,
    pub head_repo: PathBuf,
    pub out: Option<PathBuf>,
    pub format: ExportFormat,
    pub threads: usize,
    pub config: Option<PathBuf>,
    pub timestamp: Option<String>,
    pub json_stdout: bool,
}

/// Parsed arguments for `undocy-review explain`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExplainArgs {
    pub fingerprint: String,
    pub workspace: PathBuf,
    pub json: bool,
}

/// Parsed arguments for `undocy-review hotspots`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HotspotsArgs {
    pub repo: PathBuf,
    pub out: Option<PathBuf>,
    pub threads: usize,
    pub max_commits: usize,
    pub config: Option<PathBuf>,
    pub json: bool,
}

/// Parsed arguments for `undocy-review prove`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProveArgs {
    pub before: PathBuf,
    pub after: PathBuf,
    pub targets: Vec<String>,
}

/// Parsed arguments for `undocy-review check`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckArgs {
    pub workspace: Option<PathBuf>,
    pub repo: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub threads: usize,
    pub config: Option<PathBuf>,
    pub max_critical: Option<usize>,
    pub min_score: Option<u32>,
    pub json: bool,
}

/// Top-level parsed CLI command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    Help(String),
    Version,
    Scan(ScanArgs),
    Diff(DiffArgs),
    Explain(ExplainArgs),
    Hotspots(HotspotsArgs),
    Prove(ProveArgs),
    Check(CheckArgs),
}

/// Returns the default worker thread count clamped to at least 1.
#[must_use]
pub fn default_threads() -> usize {
    thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(1, 256)
}

/// Returns top-level or subcommand-specific help text.
#[must_use]
pub fn usage_for(topic: Option<&str>) -> String {
    match topic {
        Some("scan") => format!(
            "undocy-review {CRATE_VERSION} - scan\n\
\n\
USAGE:\n\
  undocy-review scan <repo> [OPTIONS]\n\
\n\
OPTIONS:\n\
  --mode <deep|pr>        Analysis depth (default: deep)\n\
  --out <dir>             Output directory outside <repo> (or set UNDOCY_WORKSPACE_HOME)\n\
  --format <fmt>          json|md|sarif|html|all (default: all)\n\
  --threads <N>           Worker thread count >= 1 (default: available parallelism)\n\
  --config <path>         Explicit TOML review config file\n\
  --cache-dir <dir>       Optional incremental UIR cache dir outside <repo>\n\
  --no-cache              Disable incremental UIR caching even if --cache-dir is set\n\
  --max-critical <N>      CI gate maximum allowed critical findings\n\
  --min-score <N>         CI gate minimum allowed score (0..=100)\n\
  --timestamp <rfc3339>   Override live RFC 3339 timestamp for reproducible snapshots\n\
  --json-stdout           Emit a single JSON summary object to stdout\n\
  -h, --help              Show this help text\n"
        ),
        Some("diff") => format!(
            "undocy-review {CRATE_VERSION} - diff\n\
\n\
USAGE:\n\
  undocy-review diff <base_manifest> <head_repo> [OPTIONS]\n\
\n\
OPTIONS:\n\
  --out <dir>             Output directory outside <head_repo> (or set UNDOCY_WORKSPACE_HOME)\n\
  --format <fmt>          json|md|sarif|html|all (default: all)\n\
  --threads <N>           Worker thread count >= 1\n\
  --config <path>         Explicit TOML review config file\n\
  --timestamp <rfc3339>   Override live RFC 3339 timestamp\n\
  --json-stdout           Emit a single JSON diff summary object to stdout\n\
  -h, --help              Show this help text\n"
        ),
        Some("explain") => format!(
            "undocy-review {CRATE_VERSION} - explain\n\
\n\
USAGE:\n\
  undocy-review explain <fingerprint> --workspace <dir> [--json]\n\
\n\
OPTIONS:\n\
  --workspace <dir>       Review output directory (or parent containing review/)\n\
  --json                  Emit structured JSON explanation\n\
  -h, --help              Show this help text\n"
        ),
        Some("hotspots") => format!(
            "undocy-review {CRATE_VERSION} - hotspots\n\
\n\
USAGE:\n\
  undocy-review hotspots <repo> [OPTIONS]\n\
\n\
OPTIONS:\n\
  --out <dir>             Output directory outside <repo> (or set UNDOCY_WORKSPACE_HOME)\n\
  --threads <N>           Worker thread count >= 1\n\
  --max-commits <N>       Maximum git commits to inspect (default: {DEFAULT_MAX_COMMITS})\n\
  --config <path>         Explicit TOML review config file\n\
  --json                  Emit structured JSON output\n\
  -h, --help              Show this help text\n"
        ),
        Some("prove") => format!(
            "undocy-review {CRATE_VERSION} - prove\n\
\n\
USAGE:\n\
  undocy-review prove --before <dir> --after <dir> --targets <fp1,fp2,...>\n\
\n\
OPTIONS:\n\
  --before <dir>          Baseline review output directory\n\
  --after <dir>           Post-fix review output directory\n\
  --targets <list>        Comma-separated finding fingerprints to verify\n\
  -h, --help              Show this help text\n"
        ),
        Some("check") => format!(
            "undocy-review {CRATE_VERSION} - check\n\
\n\
USAGE:\n\
  undocy-review check (--workspace <dir> | --repo <repo>) [OPTIONS]\n\
\n\
OPTIONS:\n\
  --workspace <dir>       Existing review directory containing review_verdict.json\n\
  --repo <repo>           Target repository to scan before evaluating the gate\n\
  --out <dir>             Output directory when --repo is used\n\
  --threads <N>           Worker thread count >= 1 when --repo is used\n\
  --config <path>         Explicit TOML review config file when --repo is used\n\
  --max-critical <N>      Maximum allowed critical findings (default: 0 when gated)\n\
  --min-score <N>         Minimum allowed final score 0..=100\n\
  --json                  Emit structured JSON gate result\n\
  -h, --help              Show this help text\n"
        ),
        _ => format!(
            "undocy-review {CRATE_VERSION}\n\
Pure-Rust static code review, invariant verification, and redacted reporting CLI.\n\
\n\
USAGE:\n\
  undocy-review <SUBCOMMAND> [ARGS]\n\
\n\
SUBCOMMANDS:\n\
  scan <repo>                             Run full multi-pass review scan\n\
  diff <base_manifest> <head_repo>        Diff against a base manifest and scan changed files\n\
  explain <fingerprint> --workspace <dir> Show redacted finding explanation, dossier, and PoC\n\
  hotspots <repo>                         Compute complexity x churn hotspots\n\
  prove --before <d> --after <d> --targets <fps>\n\
                                          Verify fixes without test weakening or fake suppressions\n\
  check (--workspace <d> | --repo <r>)    Enforce CI gate exit codes (0/1/2/3)\n\
\n\
GLOBAL OPTIONS:\n\
  -h, --help      Show help information\n\
  -V, --version   Print version information\n\
\n\
EXIT CODES:\n\
  0  Approve / ApproveWithNotes / checks passed\n\
  1  RequestChanges / below --min-score / fix proof failed\n\
  2  Block / Critical finding / Secret leak / above --max-critical\n\
  3  Invalid arguments / PathJail violation / missing input / config error\n"
        ),
    }
}

/// Parses command-line arguments excluding `argv[0]`.
pub fn parse_args<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let tokens: Vec<String> = args.into_iter().map(Into::into).collect();
    let Some(first) = tokens.first() else {
        return Err(CliError::invalid(format!(
            "missing subcommand\n\n{}",
            usage_for(None)
        )));
    };

    match first.as_str() {
        "-h" | "--help" => Ok(Command::Help(usage_for(None))),
        "help" => {
            if tokens.len() > 2 {
                return Err(CliError::invalid("unexpected extra argument after 'help'"));
            }
            let topic = tokens.get(1).map(String::as_str);
            if let Some(name) = topic
                && !matches!(
                    name,
                    "scan" | "diff" | "explain" | "hotspots" | "prove" | "check"
                )
            {
                return Err(CliError::invalid(format!("unknown help topic '{name}'")));
            }
            Ok(Command::Help(usage_for(topic)))
        }
        "-V" | "--version" => {
            if tokens.len() > 1 {
                return Err(CliError::invalid(
                    "unexpected extra argument after '--version'",
                ));
            }
            Ok(Command::Version)
        }
        "scan" => parse_scan(&tokens[1..]),
        "diff" => parse_diff(&tokens[1..]),
        "explain" => parse_explain(&tokens[1..]),
        "hotspots" => parse_hotspots(&tokens[1..]),
        "prove" => parse_prove(&tokens[1..]),
        "check" => parse_check(&tokens[1..]),
        other => Err(CliError::invalid(format!(
            "unknown subcommand '{other}'\n\n{}",
            usage_for(None)
        ))),
    }
}

fn parse_scan(tokens: &[String]) -> Result<Command, CliError> {
    let mut repo: Option<PathBuf> = None;
    let mut mode = ScanMode::Deep;
    let mut out: Option<PathBuf> = None;
    let mut format = ExportFormat::All;
    let mut threads = default_threads();
    let mut config: Option<PathBuf> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut no_cache = false;
    let mut max_critical: Option<usize> = None;
    let mut min_score: Option<u32> = None;
    let mut json_stdout = false;
    let mut timestamp: Option<String> = None;

    let mut i = 0usize;
    let mut positional_only = false;
    while i < tokens.len() {
        let tok = &tokens[i];
        if !positional_only && matches!(tok.as_str(), "-h" | "--help") {
            return Ok(Command::Help(usage_for(Some("scan"))));
        }
        if !positional_only && tok == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if !positional_only && tok.starts_with('-') {
            let (flag, inline) = split_flag(tok);
            match flag {
                "--mode" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    mode = ScanMode::from_str_loose(&val).ok_or_else(|| {
                        CliError::invalid(format!(
                            "invalid --mode '{val}'; expected 'deep' or 'pr'"
                        ))
                    })?;
                }
                "--out" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    out = Some(non_empty_path(&val, flag)?);
                }
                "--format" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    format = ExportFormat::from_str_loose(&val).ok_or_else(|| {
                        CliError::invalid(format!(
                            "invalid --format '{val}'; expected json, md, sarif, html, or all"
                        ))
                    })?;
                }
                "--threads" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    threads = parse_positive_usize(&val, flag)?;
                }
                "--config" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    config = Some(non_empty_path(&val, flag)?);
                }
                "--cache-dir" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    cache_dir = Some(non_empty_path(&val, flag)?);
                }
                "--no-cache" => {
                    reject_inline_value(flag, inline)?;
                    no_cache = true;
                }
                "--max-critical" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    max_critical = Some(parse_usize(&val, flag)?);
                }
                "--min-score" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    min_score = Some(parse_score(&val, flag)?);
                }
                "--json-stdout" => {
                    reject_inline_value(flag, inline)?;
                    json_stdout = true;
                }
                "--timestamp" | "--deterministic-ts" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    timestamp = Some(validate_timestamp(&val)?);
                }
                _ => {
                    return Err(CliError::invalid(format!(
                        "unknown flag '{flag}' for 'scan'"
                    )));
                }
            }
        } else if repo.is_none() {
            repo = Some(non_empty_path(tok, "<repo>")?);
        } else {
            return Err(CliError::invalid(format!(
                "unexpected positional argument '{tok}' for 'scan'"
            )));
        }
        i += 1;
    }

    let Some(repo) = repo else {
        return Err(CliError::invalid(
            "missing required <repo> argument for 'scan'",
        ));
    };

    Ok(Command::Scan(ScanArgs {
        repo,
        mode,
        out,
        format,
        threads,
        config,
        cache_dir,
        no_cache,
        max_critical,
        min_score,
        json_stdout,
        timestamp,
    }))
}

fn parse_diff(tokens: &[String]) -> Result<Command, CliError> {
    let mut base_manifest: Option<PathBuf> = None;
    let mut head_repo: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut format = ExportFormat::All;
    let mut threads = default_threads();
    let mut config: Option<PathBuf> = None;
    let mut timestamp: Option<String> = None;
    let mut json_stdout = false;

    let mut i = 0usize;
    let mut positional_only = false;
    while i < tokens.len() {
        let tok = &tokens[i];
        if !positional_only && matches!(tok.as_str(), "-h" | "--help") {
            return Ok(Command::Help(usage_for(Some("diff"))));
        }
        if !positional_only && tok == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if !positional_only && tok.starts_with('-') {
            let (flag, inline) = split_flag(tok);
            match flag {
                "--out" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    out = Some(non_empty_path(&val, flag)?);
                }
                "--format" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    format = ExportFormat::from_str_loose(&val).ok_or_else(|| {
                        CliError::invalid(format!(
                            "invalid --format '{val}'; expected json, md, sarif, html, or all"
                        ))
                    })?;
                }
                "--threads" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    threads = parse_positive_usize(&val, flag)?;
                }
                "--config" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    config = Some(non_empty_path(&val, flag)?);
                }
                "--timestamp" | "--deterministic-ts" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    timestamp = Some(validate_timestamp(&val)?);
                }
                "--json-stdout" => {
                    reject_inline_value(flag, inline)?;
                    json_stdout = true;
                }
                _ => {
                    return Err(CliError::invalid(format!(
                        "unknown flag '{flag}' for 'diff'"
                    )));
                }
            }
        } else if base_manifest.is_none() {
            base_manifest = Some(non_empty_path(tok, "<base_manifest>")?);
        } else if head_repo.is_none() {
            head_repo = Some(non_empty_path(tok, "<head_repo>")?);
        } else {
            return Err(CliError::invalid(format!(
                "unexpected positional argument '{tok}' for 'diff'"
            )));
        }
        i += 1;
    }

    let Some(base_manifest) = base_manifest else {
        return Err(CliError::invalid(
            "missing required <base_manifest> argument for 'diff'",
        ));
    };
    let Some(head_repo) = head_repo else {
        return Err(CliError::invalid(
            "missing required <head_repo> argument for 'diff'",
        ));
    };

    Ok(Command::Diff(DiffArgs {
        base_manifest,
        head_repo,
        out,
        format,
        threads,
        config,
        timestamp,
        json_stdout,
    }))
}

fn parse_explain(tokens: &[String]) -> Result<Command, CliError> {
    let mut fingerprint: Option<String> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0usize;
    let mut positional_only = false;
    while i < tokens.len() {
        let tok = &tokens[i];
        if !positional_only && matches!(tok.as_str(), "-h" | "--help") {
            return Ok(Command::Help(usage_for(Some("explain"))));
        }
        if !positional_only && tok == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if !positional_only && tok.starts_with('-') {
            let (flag, inline) = split_flag(tok);
            match flag {
                "--workspace" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    workspace = Some(non_empty_path(&val, flag)?);
                }
                "--json" => {
                    reject_inline_value(flag, inline)?;
                    json = true;
                }
                _ => {
                    return Err(CliError::invalid(format!(
                        "unknown flag '{flag}' for 'explain'"
                    )));
                }
            }
        } else if fingerprint.is_none() {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                return Err(CliError::invalid("fingerprint must not be empty"));
            }
            fingerprint = Some(trimmed.to_owned());
        } else {
            return Err(CliError::invalid(format!(
                "unexpected positional argument '{tok}' for 'explain'"
            )));
        }
        i += 1;
    }

    let Some(fingerprint) = fingerprint else {
        return Err(CliError::invalid(
            "missing required <fingerprint> argument for 'explain'",
        ));
    };
    let Some(workspace) = workspace else {
        return Err(CliError::invalid(
            "missing required --workspace <dir> option for 'explain'",
        ));
    };

    Ok(Command::Explain(ExplainArgs {
        fingerprint,
        workspace,
        json,
    }))
}

fn parse_hotspots(tokens: &[String]) -> Result<Command, CliError> {
    let mut repo: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut threads = default_threads();
    let mut max_commits = DEFAULT_MAX_COMMITS;
    let mut config: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0usize;
    let mut positional_only = false;
    while i < tokens.len() {
        let tok = &tokens[i];
        if !positional_only && matches!(tok.as_str(), "-h" | "--help") {
            return Ok(Command::Help(usage_for(Some("hotspots"))));
        }
        if !positional_only && tok == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if !positional_only && tok.starts_with('-') {
            let (flag, inline) = split_flag(tok);
            match flag {
                "--out" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    out = Some(non_empty_path(&val, flag)?);
                }
                "--threads" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    threads = parse_positive_usize(&val, flag)?;
                }
                "--max-commits" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    max_commits = parse_positive_usize(&val, flag)?;
                }
                "--config" => {
                    let val = take_value(tokens, &mut i, flag, inline)?;
                    config = Some(non_empty_path(&val, flag)?);
                }
                "--json" => {
                    reject_inline_value(flag, inline)?;
                    json = true;
                }
                _ => {
                    return Err(CliError::invalid(format!(
                        "unknown flag '{flag}' for 'hotspots'"
                    )));
                }
            }
        } else if repo.is_none() {
            repo = Some(non_empty_path(tok, "<repo>")?);
        } else {
            return Err(CliError::invalid(format!(
                "unexpected positional argument '{tok}' for 'hotspots'"
            )));
        }
        i += 1;
    }

    let Some(repo) = repo else {
        return Err(CliError::invalid(
            "missing required <repo> argument for 'hotspots'",
        ));
    };

    Ok(Command::Hotspots(HotspotsArgs {
        repo,
        out,
        threads,
        max_commits,
        config,
        json,
    }))
}

fn parse_prove(tokens: &[String]) -> Result<Command, CliError> {
    let mut before: Option<PathBuf> = None;
    let mut after: Option<PathBuf> = None;
    let mut targets: Option<Vec<String>> = None;

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if matches!(tok.as_str(), "-h" | "--help") {
            return Ok(Command::Help(usage_for(Some("prove"))));
        }
        if !tok.starts_with('-') {
            return Err(CliError::invalid(format!(
                "unexpected positional argument '{tok}' for 'prove'"
            )));
        }
        let (flag, inline) = split_flag(tok);
        match flag {
            "--before" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                before = Some(non_empty_path(&val, flag)?);
            }
            "--after" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                after = Some(non_empty_path(&val, flag)?);
            }
            "--targets" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                let list = parse_targets(&val)?;
                targets = Some(list);
            }
            _ => {
                return Err(CliError::invalid(format!(
                    "unknown flag '{flag}' for 'prove'"
                )));
            }
        }
        i += 1;
    }

    let Some(before) = before else {
        return Err(CliError::invalid(
            "missing required --before <dir> option for 'prove'",
        ));
    };
    let Some(after) = after else {
        return Err(CliError::invalid(
            "missing required --after <dir> option for 'prove'",
        ));
    };
    let Some(targets) = targets else {
        return Err(CliError::invalid(
            "missing required --targets <fp1,fp2,...> option for 'prove'",
        ));
    };

    Ok(Command::Prove(ProveArgs {
        before,
        after,
        targets,
    }))
}

fn parse_check(tokens: &[String]) -> Result<Command, CliError> {
    let mut workspace: Option<PathBuf> = None;
    let mut repo: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut threads = default_threads();
    let mut config: Option<PathBuf> = None;
    let mut max_critical: Option<usize> = None;
    let mut min_score: Option<u32> = None;
    let mut json = false;

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if matches!(tok.as_str(), "-h" | "--help") {
            return Ok(Command::Help(usage_for(Some("check"))));
        }
        if !tok.starts_with('-') {
            return Err(CliError::invalid(format!(
                "unexpected positional argument '{tok}' for 'check'"
            )));
        }
        let (flag, inline) = split_flag(tok);
        match flag {
            "--workspace" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                workspace = Some(non_empty_path(&val, flag)?);
            }
            "--repo" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                repo = Some(non_empty_path(&val, flag)?);
            }
            "--out" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                out = Some(non_empty_path(&val, flag)?);
            }
            "--threads" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                threads = parse_positive_usize(&val, flag)?;
            }
            "--config" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                config = Some(non_empty_path(&val, flag)?);
            }
            "--max-critical" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                max_critical = Some(parse_usize(&val, flag)?);
            }
            "--min-score" => {
                let val = take_value(tokens, &mut i, flag, inline)?;
                min_score = Some(parse_score(&val, flag)?);
            }
            "--json" => {
                reject_inline_value(flag, inline)?;
                json = true;
            }
            _ => {
                return Err(CliError::invalid(format!(
                    "unknown flag '{flag}' for 'check'"
                )));
            }
        }
        i += 1;
    }

    match (&workspace, &repo) {
        (Some(_), Some(_)) => {
            return Err(CliError::invalid(
                "pass either --workspace <dir> or --repo <repo>, not both",
            ));
        }
        (None, None) => {
            return Err(CliError::invalid(
                "missing required --workspace <dir> or --repo <repo> option for 'check'",
            ));
        }
        _ => {}
    }

    Ok(Command::Check(CheckArgs {
        workspace,
        repo,
        out,
        threads,
        config,
        max_critical,
        min_score,
        json,
    }))
}

fn split_flag(tok: &str) -> (&str, Option<&str>) {
    match tok.split_once('=') {
        Some((flag, val)) => (flag, Some(val)),
        None => (tok, None),
    }
}

fn take_value(
    tokens: &[String],
    idx: &mut usize,
    flag: &str,
    inline: Option<&str>,
) -> Result<String, CliError> {
    if let Some(val) = inline {
        return Ok(val.to_owned());
    }
    let next_idx = *idx + 1;
    let Some(val) = tokens.get(next_idx) else {
        return Err(CliError::invalid(format!(
            "missing value for flag '{flag}'"
        )));
    };
    *idx = next_idx;
    Ok(val.clone())
}

fn reject_inline_value(flag: &str, inline: Option<&str>) -> Result<(), CliError> {
    if inline.is_some() {
        return Err(CliError::invalid(format!(
            "flag '{flag}' does not accept a value"
        )));
    }
    Ok(())
}

fn non_empty_path(raw: &str, label: &str) -> Result<PathBuf, CliError> {
    if raw.trim().is_empty() {
        return Err(CliError::invalid(format!("{label} must not be empty")));
    }
    if raw.contains('\0') {
        return Err(CliError::invalid(format!(
            "{label} must not contain NUL bytes"
        )));
    }
    Ok(PathBuf::from(raw))
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, CliError> {
    raw.trim()
        .parse::<usize>()
        .map_err(|_| CliError::invalid(format!("invalid integer '{raw}' for {flag}")))
}

fn parse_positive_usize(raw: &str, flag: &str) -> Result<usize, CliError> {
    let value = parse_usize(raw, flag)?;
    if value == 0 {
        return Err(CliError::invalid(format!("{flag} must be >= 1")));
    }
    Ok(value)
}

fn parse_score(raw: &str, flag: &str) -> Result<u32, CliError> {
    let value = raw
        .trim()
        .parse::<u32>()
        .map_err(|_| CliError::invalid(format!("invalid score '{raw}' for {flag}")))?;
    if value > 100 {
        return Err(CliError::invalid(format!("{flag} must be within 0..=100")));
    }
    Ok(value)
}

fn parse_targets(raw: &str) -> Result<Vec<String>, CliError> {
    if raw.trim().is_empty() {
        return Err(CliError::invalid(
            "--targets must contain at least one fingerprint",
        ));
    }
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return Err(CliError::invalid(
                "--targets must not contain empty entries",
            ));
        }
        out.push(trimmed.to_owned());
    }
    Ok(out)
}

/// Validates an explicit RFC 3339-like timestamp override so snapshots never accept control bytes.
pub(crate) fn validate_timestamp(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 20 {
        return Err(CliError::invalid(format!(
            "invalid --timestamp '{raw}'; expected RFC 3339 format (e.g. 2026-01-02T03:04:05Z)"
        )));
    }
    if bytes.iter().any(|b| b.is_ascii_control()) {
        return Err(CliError::invalid(
            "--timestamp must not contain control characters",
        ));
    }
    let valid_prefix = bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && (bytes[10] == b'T' || bytes[10] == b't')
        && bytes[11..13].iter().all(u8::is_ascii_digit)
        && bytes[13] == b':'
        && bytes[14..16].iter().all(u8::is_ascii_digit)
        && bytes[16] == b':'
        && bytes[17..19].iter().all(u8::is_ascii_digit);
    let tail = &trimmed[19..];
    let valid_tail = tail == "Z"
        || tail == "z"
        || tail.starts_with('+')
        || tail.starts_with('-')
        || tail.starts_with('.');
    if !valid_prefix || !valid_tail {
        return Err(CliError::invalid(format!(
            "invalid --timestamp '{raw}'; expected RFC 3339 format (e.g. 2026-01-02T03:04:05Z)"
        )));
    }
    Ok(trimmed.to_owned())
}
