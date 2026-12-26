//! Review configuration model and strict pure-Rust TOML subset parser.

use std::fmt;
use std::fs;
use std::path::Path;

use crate::types::{Language, Pillar, Severity};

/// Error produced when reading, parsing, or validating a TOML review configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigError {
    pub line: Option<usize>,
    pub message: String,
}

impl ConfigError {
    fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            line: Some(line),
            message: message.into(),
        }
    }

    fn general(message: impl Into<String>) -> Self {
        Self {
            line: None,
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "config error at line {line}: {}", self.message),
            None => write!(f, "config error: {}", self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Per-pillar weighting coefficients summing to the overall weighted score.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoringWeights {
    pub security: f64,
    pub correctness: f64,
    pub architecture: f64,
    pub complexity: f64,
    pub hygiene: f64,
}

impl ScoringWeights {
    /// Returns the weight assigned to `pillar`.
    pub const fn for_pillar(&self, pillar: Pillar) -> f64 {
        match pillar {
            Pillar::Security => self.security,
            Pillar::Correctness => self.correctness,
            Pillar::Architecture => self.architecture,
            Pillar::Complexity => self.complexity,
            Pillar::Hygiene => self.hygiene,
        }
    }
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            security: 0.30,
            correctness: 0.25,
            architecture: 0.20,
            complexity: 0.15,
            hygiene: 0.10,
        }
    }
}

/// Per-pillar exponential decay parameters (`100 * exp(-lambda * density)`).
#[derive(Clone, Debug, PartialEq)]
pub struct ScoringLambdas {
    pub security: f64,
    pub correctness: f64,
    pub architecture: f64,
    pub complexity: f64,
    pub hygiene: f64,
}

impl ScoringLambdas {
    /// Returns the decay parameter assigned to `pillar`.
    pub const fn for_pillar(&self, pillar: Pillar) -> f64 {
        match pillar {
            Pillar::Security => self.security,
            Pillar::Correctness => self.correctness,
            Pillar::Architecture => self.architecture,
            Pillar::Complexity => self.complexity,
            Pillar::Hygiene => self.hygiene,
        }
    }
}

impl Default for ScoringLambdas {
    fn default() -> Self {
        Self {
            security: 0.055,
            correctness: 0.040,
            architecture: 0.035,
            complexity: 0.025,
            hygiene: 0.030,
        }
    }
}

/// Score caps applied based on the count of unresolved critical findings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CriticalCaps {
    pub zero: u32,
    pub one: u32,
    pub two: u32,
    pub three_or_more: u32,
}

impl CriticalCaps {
    /// Returns the score ceiling corresponding to `critical_count`.
    pub const fn cap_for_count(&self, critical_count: usize) -> u32 {
        match critical_count {
            0 => self.zero,
            1 => self.one,
            2 => self.two,
            _ => self.three_or_more,
        }
    }
}

impl Default for CriticalCaps {
    fn default() -> Self {
        Self {
            zero: 100,
            one: 69,
            two: 54,
            three_or_more: 39,
        }
    }
}

/// Scoring curve, verdict thresholds, and pillar configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoringConfig {
    pub sloc_exponent: f64,
    pub min_k_loc: f64,
    pub approve_min_score: u32,
    pub approve_with_notes_min_score: u32,
    pub request_changes_min_score: u32,
    pub weights: ScoringWeights,
    pub lambdas: ScoringLambdas,
    pub critical_caps: CriticalCaps,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            sloc_exponent: 0.85,
            min_k_loc: 1.0,
            approve_min_score: 85,
            approve_with_notes_min_score: 70,
            request_changes_min_score: 50,
            weights: ScoringWeights::default(),
            lambdas: ScoringLambdas::default(),
            critical_caps: CriticalCaps::default(),
        }
    }
}

/// Secret redaction thresholds and known token prefixes.
#[derive(Clone, Debug, PartialEq)]
pub struct RedactionConfig {
    pub entropy_threshold: f64,
    pub min_entropy_len: usize,
    pub prefixes: Vec<String>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            entropy_threshold: 4.2,
            min_entropy_len: 20,
            prefixes: [
                "AKIA",
                "ASIA",
                "ghp_",
                "gho_",
                "ghu_",
                "ghs_",
                "github_pat_",
                "sk-",
                "xoxb-",
                "xoxp-",
                "AIza",
                "-----BEGIN",
                "glpat-",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        }
    }
}

/// Winnowing and MinHash-LSH clone detection parameters.
#[derive(Clone, Debug, PartialEq)]
pub struct CloneConfig {
    pub k_gram: usize,
    pub winnow_window: usize,
    pub num_hashes: usize,
    pub num_bands: usize,
    pub min_similarity: f64,
}

impl Default for CloneConfig {
    fn default() -> Self {
        Self {
            k_gram: 5,
            winnow_window: 4,
            num_hashes: 64,
            num_bands: 16,
            min_similarity: 0.85,
        }
    }
}

/// Resource, iteration, and output-size safety limits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LimitsConfig {
    pub max_nesting_depth: usize,
    pub max_file_bytes: usize,
    pub max_widening_iters: usize,
    pub max_effect_iters: usize,
    pub max_html_bytes: usize,
    pub max_diff_files: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_nesting_depth: 10_000,
            max_file_bytes: 67_108_864,
            max_widening_iters: 3,
            max_effect_iters: 16,
            max_html_bytes: 153_600,
            max_diff_files: 5_000,
        }
    }
}

/// Architectural layering hierarchy and forbidden edge declarations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayerConfig {
    pub order: Vec<String>,
    pub forbid: Vec<String>,
}

impl Default for LayerConfig {
    fn default() -> Self {
        Self {
            order: ["domain", "application", "service", "infra", "cli", "mcp"]
                .into_iter()
                .map(String::from)
                .collect(),
            forbid: [
                "domain -> infra",
                "domain -> cli",
                "domain -> mcp",
                "application -> cli",
                "application -> mcp",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        }
    }
}

/// Structural token-pattern rule loaded from `[[patterns]]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatternRule {
    pub id: String,
    pub pillar: Pillar,
    pub severity: Severity,
    pub language: Language,
    pub pattern: String,
    pub message: String,
}

/// Complete configuration governing an `undocy-review` run.
#[derive(Clone, Debug, PartialEq)]
pub struct ReviewConfig {
    pub scoring: ScoringConfig,
    pub redaction: RedactionConfig,
    pub clones: CloneConfig,
    pub limits: LimitsConfig,
    pub layers: LayerConfig,
    pub patterns: Vec<PatternRule>,
}

impl Default for ReviewConfig {
    fn default() -> Self {
        Self {
            scoring: ScoringConfig::default(),
            redaction: RedactionConfig::default(),
            clones: CloneConfig::default(),
            limits: LimitsConfig::default(),
            layers: LayerConfig::default(),
            patterns: default_patterns(),
        }
    }
}

fn default_patterns() -> Vec<PatternRule> {
    vec![
        PatternRule {
            id: "PAT-PY-EVAL".to_string(),
            pillar: Pillar::Security,
            severity: Severity::Critical,
            language: Language::Python,
            pattern: "eval($VAR)".to_string(),
            message: "Dynamic eval() executes arbitrary code; replace with ast.literal_eval or explicit dispatch.".to_string(),
        },
        PatternRule {
            id: "PAT-PY-EXEC".to_string(),
            pillar: Pillar::Security,
            severity: Severity::Critical,
            language: Language::Python,
            pattern: "exec($VAR)".to_string(),
            message: "Dynamic exec() executes arbitrary code and bypasses static verification.".to_string(),
        },
        PatternRule {
            id: "PAT-PY-PICKLE".to_string(),
            pillar: Pillar::Security,
            severity: Severity::High,
            language: Language::Python,
            pattern: "pickle.loads($VAR)".to_string(),
            message: "Untrusted pickle.loads() enables arbitrary code execution during deserialization.".to_string(),
        },
        PatternRule {
            id: "PAT-PY-SHELL-TRUE".to_string(),
            pillar: Pillar::Security,
            severity: Severity::High,
            language: Language::Python,
            pattern: "subprocess.run(..., shell = True ...)".to_string(),
            message: "subprocess.run(..., shell=True) invokes a shell and risks command injection; pass explicit argv list with shell=False.".to_string(),
        },
        PatternRule {
            id: "PAT-RS-MEM-TRANSMUTE".to_string(),
            pillar: Pillar::Correctness,
            severity: Severity::High,
            language: Language::Rust,
            pattern: "transmute($VAR)".to_string(),
            message: "std::mem::transmute bypasses type safety invariants; prefer safe conversions.".to_string(),
        },
        PatternRule {
            id: "PAT-RS-UNWRAP".to_string(),
            pillar: Pillar::Hygiene,
            severity: Severity::Medium,
            language: Language::Rust,
            pattern: "unwrap()".to_string(),
            message: "Bare .unwrap() can panic in production; propagate Result/Option or document invariant with .expect().".to_string(),
        },
        PatternRule {
            id: "PAT-RS-TODO".to_string(),
            pillar: Pillar::Hygiene,
            severity: Severity::Medium,
            language: Language::Rust,
            pattern: "todo!($MSG)".to_string(),
            message: "Unfinished todo!() macro panics at runtime.".to_string(),
        },
    ]
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Section {
    Root,
    Scoring,
    ScoringWeights,
    ScoringLambdas,
    ScoringCriticalCaps,
    Redaction,
    Clones,
    Limits,
    Layers,
    Patterns,
}

#[derive(Default)]
struct PartialPattern {
    start_line: usize,
    id: Option<String>,
    pillar: Option<Pillar>,
    severity: Option<Severity>,
    language: Option<Language>,
    pattern: Option<String>,
    message: Option<String>,
}

impl PartialPattern {
    fn finish(self) -> Result<PatternRule, ConfigError> {
        let line = self.start_line;
        let id = self
            .id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ConfigError::at(line, "[[patterns]] entry missing non-empty 'id'"))?;
        let pillar = self
            .pillar
            .ok_or_else(|| ConfigError::at(line, format!("pattern '{id}' missing 'pillar'")))?;
        let severity = self
            .severity
            .ok_or_else(|| ConfigError::at(line, format!("pattern '{id}' missing 'severity'")))?;
        let language = self
            .language
            .ok_or_else(|| ConfigError::at(line, format!("pattern '{id}' missing 'language'")))?;
        let pattern = self.pattern.filter(|s| !s.is_empty()).ok_or_else(|| {
            ConfigError::at(line, format!("pattern '{id}' missing non-empty 'pattern'"))
        })?;
        let message = self.message.filter(|s| !s.is_empty()).ok_or_else(|| {
            ConfigError::at(line, format!("pattern '{id}' missing non-empty 'message'"))
        })?;
        Ok(PatternRule {
            id,
            pillar,
            severity,
            language,
            pattern,
            message,
        })
    }
}

/// Reads a UTF-8 TOML configuration file from disk and parses it into [`ReviewConfig`].
pub fn load_config_from_file(path: &Path) -> Result<ReviewConfig, ConfigError> {
    let text = fs::read_to_string(path).map_err(|err| {
        ConfigError::general(format!("failed to read config '{}': {err}", path.display()))
    })?;
    parse_toml_config(&text)
}

/// Parses a TOML configuration string starting from [`ReviewConfig::default()`].
///
/// If one or more `[[patterns]]` tables appear in `input`, they replace the
/// built-in default pattern list rather than duplicating it.
pub fn parse_toml_config(input: &str) -> Result<ReviewConfig, ConfigError> {
    let text = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut cfg = ReviewConfig::default();
    let mut section = Section::Root;
    let mut saw_patterns = false;
    let mut current_pattern: Option<PartialPattern> = None;

    let logical_lines = collect_logical_lines(text)?;
    for (line_no, raw_stmt) in logical_lines {
        let stmt = strip_toml_comment(&raw_stmt).trim();
        if stmt.is_empty() {
            continue;
        }

        if let Some(rest) = stmt.strip_prefix("[[") {
            let name = rest
                .strip_suffix("]]")
                .map(str::trim)
                .ok_or_else(|| ConfigError::at(line_no, "unterminated array-of-tables header"))?;
            if name != "patterns" {
                return Err(ConfigError::at(
                    line_no,
                    format!("unknown array-of-tables section '[[{name}]]'"),
                ));
            }
            if let Some(prev) = current_pattern.take() {
                cfg.patterns.push(prev.finish()?);
            }
            if !saw_patterns {
                cfg.patterns.clear();
                saw_patterns = true;
            }
            section = Section::Patterns;
            current_pattern = Some(PartialPattern {
                start_line: line_no,
                ..PartialPattern::default()
            });
            continue;
        }

        if let Some(rest) = stmt.strip_prefix('[') {
            if let Some(prev) = current_pattern.take() {
                cfg.patterns.push(prev.finish()?);
            }
            let name = rest
                .strip_suffix(']')
                .map(str::trim)
                .ok_or_else(|| ConfigError::at(line_no, "unterminated table header"))?;
            section = match name {
                "scoring" => Section::Scoring,
                "scoring.weights" => Section::ScoringWeights,
                "scoring.lambdas" => Section::ScoringLambdas,
                "scoring.critical_caps" => Section::ScoringCriticalCaps,
                "redaction" => Section::Redaction,
                "clones" => Section::Clones,
                "limits" => Section::Limits,
                "layers" => Section::Layers,
                _ => {
                    return Err(ConfigError::at(
                        line_no,
                        format!("unknown config section '[{name}]'"),
                    ));
                }
            };
            continue;
        }

        let (key, value_raw) = split_key_value(stmt, line_no)?;
        match section {
            Section::Root => {
                return Err(ConfigError::at(
                    line_no,
                    format!("unexpected top-level key '{key}' outside any section"),
                ));
            }
            Section::Scoring => match key {
                "sloc_exponent" => cfg.scoring.sloc_exponent = parse_f64(value_raw, line_no)?,
                "min_k_loc" => cfg.scoring.min_k_loc = parse_f64(value_raw, line_no)?,
                "approve_min_score" => {
                    cfg.scoring.approve_min_score = parse_u32(value_raw, line_no)?;
                }
                "approve_with_notes_min_score" => {
                    cfg.scoring.approve_with_notes_min_score = parse_u32(value_raw, line_no)?;
                }
                "request_changes_min_score" => {
                    cfg.scoring.request_changes_min_score = parse_u32(value_raw, line_no)?;
                }
                _ => return Err(unknown_key(line_no, "scoring", key)),
            },
            Section::ScoringWeights => match key {
                "security" => cfg.scoring.weights.security = parse_f64(value_raw, line_no)?,
                "correctness" => cfg.scoring.weights.correctness = parse_f64(value_raw, line_no)?,
                "architecture" => {
                    cfg.scoring.weights.architecture = parse_f64(value_raw, line_no)?;
                }
                "complexity" => cfg.scoring.weights.complexity = parse_f64(value_raw, line_no)?,
                "hygiene" => cfg.scoring.weights.hygiene = parse_f64(value_raw, line_no)?,
                _ => return Err(unknown_key(line_no, "scoring.weights", key)),
            },
            Section::ScoringLambdas => match key {
                "security" => cfg.scoring.lambdas.security = parse_f64(value_raw, line_no)?,
                "correctness" => cfg.scoring.lambdas.correctness = parse_f64(value_raw, line_no)?,
                "architecture" => {
                    cfg.scoring.lambdas.architecture = parse_f64(value_raw, line_no)?;
                }
                "complexity" => cfg.scoring.lambdas.complexity = parse_f64(value_raw, line_no)?,
                "hygiene" => cfg.scoring.lambdas.hygiene = parse_f64(value_raw, line_no)?,
                _ => return Err(unknown_key(line_no, "scoring.lambdas", key)),
            },
            Section::ScoringCriticalCaps => match key {
                "zero" => cfg.scoring.critical_caps.zero = parse_u32(value_raw, line_no)?,
                "one" => cfg.scoring.critical_caps.one = parse_u32(value_raw, line_no)?,
                "two" => cfg.scoring.critical_caps.two = parse_u32(value_raw, line_no)?,
                "three_or_more" => {
                    cfg.scoring.critical_caps.three_or_more = parse_u32(value_raw, line_no)?;
                }
                _ => return Err(unknown_key(line_no, "scoring.critical_caps", key)),
            },
            Section::Redaction => match key {
                "entropy_threshold" => {
                    cfg.redaction.entropy_threshold = parse_f64(value_raw, line_no)?;
                }
                "min_entropy_len" => {
                    cfg.redaction.min_entropy_len = parse_usize(value_raw, line_no)?;
                }
                "prefixes" => cfg.redaction.prefixes = parse_string_array(value_raw, line_no)?,
                _ => return Err(unknown_key(line_no, "redaction", key)),
            },
            Section::Clones => match key {
                "k_gram" => cfg.clones.k_gram = parse_usize(value_raw, line_no)?,
                "winnow_window" => cfg.clones.winnow_window = parse_usize(value_raw, line_no)?,
                "num_hashes" => cfg.clones.num_hashes = parse_usize(value_raw, line_no)?,
                "num_bands" => cfg.clones.num_bands = parse_usize(value_raw, line_no)?,
                "min_similarity" => cfg.clones.min_similarity = parse_f64(value_raw, line_no)?,
                _ => return Err(unknown_key(line_no, "clones", key)),
            },
            Section::Limits => match key {
                "max_nesting_depth" => {
                    cfg.limits.max_nesting_depth = parse_usize(value_raw, line_no)?;
                }
                "max_file_bytes" => cfg.limits.max_file_bytes = parse_usize(value_raw, line_no)?,
                "max_widening_iters" => {
                    cfg.limits.max_widening_iters = parse_usize(value_raw, line_no)?;
                }
                "max_effect_iters" => {
                    cfg.limits.max_effect_iters = parse_usize(value_raw, line_no)?;
                }
                "max_html_bytes" => cfg.limits.max_html_bytes = parse_usize(value_raw, line_no)?,
                "max_diff_files" => cfg.limits.max_diff_files = parse_usize(value_raw, line_no)?,
                _ => return Err(unknown_key(line_no, "limits", key)),
            },
            Section::Layers => match key {
                "order" => cfg.layers.order = parse_string_array(value_raw, line_no)?,
                "forbid" => cfg.layers.forbid = parse_string_array(value_raw, line_no)?,
                _ => return Err(unknown_key(line_no, "layers", key)),
            },
            Section::Patterns => {
                let pat = current_pattern
                    .as_mut()
                    .ok_or_else(|| ConfigError::at(line_no, "missing active [[patterns]] table"))?;
                match key {
                    "id" => pat.id = Some(parse_string(value_raw, line_no)?),
                    "pillar" => {
                        let s = parse_string(value_raw, line_no)?;
                        let pillar = Pillar::from_str_loose(&s).ok_or_else(|| {
                            ConfigError::at(line_no, format!("invalid pillar '{s}'"))
                        })?;
                        pat.pillar = Some(pillar);
                    }
                    "severity" => {
                        let s = parse_string(value_raw, line_no)?;
                        let sev = Severity::from_str_loose(&s).ok_or_else(|| {
                            ConfigError::at(line_no, format!("invalid severity '{s}'"))
                        })?;
                        pat.severity = Some(sev);
                    }
                    "language" => {
                        let s = parse_string(value_raw, line_no)?;
                        let lang = Language::from_str_loose(&s).ok_or_else(|| {
                            ConfigError::at(line_no, format!("invalid language '{s}'"))
                        })?;
                        pat.language = Some(lang);
                    }
                    "pattern" => pat.pattern = Some(parse_string(value_raw, line_no)?),
                    "message" => pat.message = Some(parse_string(value_raw, line_no)?),
                    _ => return Err(unknown_key(line_no, "patterns", key)),
                }
            }
        }
    }

    if let Some(prev) = current_pattern.take() {
        cfg.patterns.push(prev.finish()?);
    }

    validate_config(&cfg)?;
    Ok(cfg)
}

fn unknown_key(line_no: usize, section: &str, key: &str) -> ConfigError {
    ConfigError::at(
        line_no,
        format!("unknown key '{key}' in section [{section}]"),
    )
}

fn validate_config(cfg: &ReviewConfig) -> Result<(), ConfigError> {
    let s = &cfg.scoring;
    if !s.sloc_exponent.is_finite() || s.sloc_exponent <= 0.0 {
        return Err(ConfigError::general(
            "scoring.sloc_exponent must be finite and > 0",
        ));
    }
    if !s.min_k_loc.is_finite() || s.min_k_loc <= 0.0 {
        return Err(ConfigError::general(
            "scoring.min_k_loc must be finite and > 0",
        ));
    }
    if s.approve_min_score > 100
        || s.approve_with_notes_min_score > 100
        || s.request_changes_min_score > 100
    {
        return Err(ConfigError::general("scoring thresholds must be <= 100"));
    }
    if !(s.approve_min_score >= s.approve_with_notes_min_score
        && s.approve_with_notes_min_score >= s.request_changes_min_score)
    {
        return Err(ConfigError::general(
            "scoring thresholds must be descending: approve >= approve_with_notes >= request_changes",
        ));
    }

    let mut weight_sum = 0.0;
    for pillar in Pillar::ALL {
        let w = s.weights.for_pillar(pillar);
        if !w.is_finite() || w < 0.0 {
            return Err(ConfigError::general(format!(
                "scoring.weights.{pillar} must be finite and >= 0"
            )));
        }
        weight_sum += w;

        let l = s.lambdas.for_pillar(pillar);
        if !l.is_finite() || l < 0.0 {
            return Err(ConfigError::general(format!(
                "scoring.lambdas.{pillar} must be finite and >= 0"
            )));
        }
    }
    if weight_sum <= 0.0 {
        return Err(ConfigError::general("scoring.weights must sum to > 0"));
    }

    if s.critical_caps.zero > 100
        || s.critical_caps.one > 100
        || s.critical_caps.two > 100
        || s.critical_caps.three_or_more > 100
    {
        return Err(ConfigError::general(
            "scoring.critical_caps values must be <= 100",
        ));
    }

    if !cfg.redaction.entropy_threshold.is_finite() || cfg.redaction.entropy_threshold < 0.0 {
        return Err(ConfigError::general(
            "redaction.entropy_threshold must be finite and >= 0",
        ));
    }
    if cfg.redaction.min_entropy_len == 0 {
        return Err(ConfigError::general(
            "redaction.min_entropy_len must be > 0",
        ));
    }

    if cfg.clones.k_gram == 0 || cfg.clones.winnow_window == 0 {
        return Err(ConfigError::general(
            "clones.k_gram and winnow_window must be > 0",
        ));
    }
    if cfg.clones.num_hashes == 0 || cfg.clones.num_bands == 0 {
        return Err(ConfigError::general(
            "clones.num_hashes and num_bands must be > 0",
        ));
    }
    if cfg.clones.num_hashes % cfg.clones.num_bands != 0 {
        return Err(ConfigError::general(
            "clones.num_hashes must be evenly divisible by clones.num_bands",
        ));
    }
    if !cfg.clones.min_similarity.is_finite()
        || cfg.clones.min_similarity < 0.0
        || cfg.clones.min_similarity > 1.0
    {
        return Err(ConfigError::general(
            "clones.min_similarity must be within [0.0, 1.0]",
        ));
    }

    Ok(())
}

/// Joins multi-line `[...]` array statements while tracking line numbers and strings.
fn collect_logical_lines(input: &str) -> Result<Vec<(usize, String)>, ConfigError> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 0usize;
    let mut bracket_depth = 0usize;

    for (idx, line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let cleaned = strip_toml_comment(line);
        if buf.is_empty() {
            if cleaned.trim().is_empty() {
                continue;
            }
            start_line = line_no;
            buf.push_str(cleaned);
        } else {
            buf.push(' ');
            buf.push_str(cleaned);
        }

        // Strings do not span lines in this TOML subset, so bracket depth tracks per segment.
        update_bracket_depth(cleaned, &mut bracket_depth, line_no)?;
        if bracket_depth == 0 {
            out.push((start_line, std::mem::take(&mut buf)));
        }
    }

    if bracket_depth != 0 {
        return Err(ConfigError::at(
            start_line,
            "unterminated array literal '['",
        ));
    }
    Ok(out)
}

fn update_bracket_depth(line: &str, depth: &mut usize, line_no: usize) -> Result<(), ConfigError> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'"') => {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
            }
            Some(b'\'') => {
                if b == b'\'' {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'[' => *depth += 1,
                b']' => {
                    if *depth == 0 {
                        return Err(ConfigError::at(line_no, "unexpected closing ']'"));
                    }
                    *depth -= 1;
                }
                _ => {}
            },
            Some(_) => {}
        }
        i += 1;
    }

    if quote.is_some() {
        return Err(ConfigError::at(line_no, "unterminated string literal"));
    }
    Ok(())
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'"') => {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
            }
            Some(b'\'') => {
                if b == b'\'' {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'#' => return &line[..i],
                _ => {}
            },
            Some(_) => {}
        }
        i += 1;
    }
    line
}

fn split_key_value(stmt: &str, line_no: usize) -> Result<(&str, &str), ConfigError> {
    let Some(eq_idx) = stmt.find('=') else {
        return Err(ConfigError::at(
            line_no,
            "expected 'key = value' assignment",
        ));
    };
    let key = stmt[..eq_idx].trim();
    let val = stmt[eq_idx + 1..].trim();
    if key.is_empty() || val.is_empty() {
        return Err(ConfigError::at(line_no, "empty key or value in assignment"));
    }
    Ok((key, val))
}

fn parse_f64(raw: &str, line_no: usize) -> Result<f64, ConfigError> {
    let cleaned = raw.replace('_', "");
    let v = cleaned
        .parse::<f64>()
        .map_err(|_| ConfigError::at(line_no, format!("expected float, got '{raw}'")))?;
    if !v.is_finite() {
        return Err(ConfigError::at(
            line_no,
            format!("non-finite float '{raw}'"),
        ));
    }
    Ok(v)
}

fn parse_u32(raw: &str, line_no: usize) -> Result<u32, ConfigError> {
    let cleaned = raw.replace('_', "");
    cleaned
        .parse::<u32>()
        .map_err(|_| ConfigError::at(line_no, format!("expected u32 integer, got '{raw}'")))
}

fn parse_usize(raw: &str, line_no: usize) -> Result<usize, ConfigError> {
    let cleaned = raw.replace('_', "");
    cleaned
        .parse::<usize>()
        .map_err(|_| ConfigError::at(line_no, format!("expected unsigned integer, got '{raw}'")))
}

fn parse_string(raw: &str, line_no: usize) -> Result<String, ConfigError> {
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    let s = parse_string_at(raw, bytes, &mut pos, line_no)?;
    if !raw[pos..].trim().is_empty() {
        return Err(ConfigError::at(
            line_no,
            format!(
                "unexpected trailing characters after string: '{}'",
                raw[pos..].trim()
            ),
        ));
    }
    Ok(s)
}

fn parse_string_at(
    raw: &str,
    bytes: &[u8],
    pos: &mut usize,
    line_no: usize,
) -> Result<String, ConfigError> {
    let Some(&quote) = bytes.get(*pos) else {
        return Err(ConfigError::at(line_no, "expected string literal"));
    };
    if quote == b'\'' {
        *pos += 1;
        let start = *pos;
        while let Some(&b) = bytes.get(*pos) {
            if b == b'\'' {
                let s = raw[start..*pos].to_string();
                *pos += 1;
                return Ok(s);
            }
            *pos += 1;
        }
        return Err(ConfigError::at(line_no, "unterminated literal string"));
    }
    if quote != b'"' {
        return Err(ConfigError::at(line_no, "expected quoted string literal"));
    }
    *pos += 1;
    let mut out = String::new();
    let mut chunk_start = *pos;

    while let Some(&b) = bytes.get(*pos) {
        if b == b'"' {
            out.push_str(&raw[chunk_start..*pos]);
            *pos += 1;
            return Ok(out);
        }
        if b == b'\\' {
            out.push_str(&raw[chunk_start..*pos]);
            *pos += 1;
            let Some(&esc) = bytes.get(*pos) else {
                return Err(ConfigError::at(line_no, "unterminated string escape"));
            };
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    *pos += 1;
                    let hex = raw
                        .get(*pos..pos.saturating_add(4))
                        .ok_or_else(|| ConfigError::at(line_no, "incomplete \\uXXXX escape"))?;
                    let code = u32::from_str_radix(hex, 16)
                        .map_err(|_| ConfigError::at(line_no, "invalid \\uXXXX escape"))?;
                    let ch = char::from_u32(code)
                        .ok_or_else(|| ConfigError::at(line_no, "invalid Unicode scalar"))?;
                    out.push(ch);
                    *pos += 4;
                    chunk_start = *pos;
                    continue;
                }
                _ => {
                    return Err(ConfigError::at(
                        line_no,
                        "unsupported string escape sequence",
                    ));
                }
            }
            *pos += 1;
            chunk_start = *pos;
        } else {
            *pos += 1;
        }
    }
    Err(ConfigError::at(line_no, "unterminated basic string"))
}

fn parse_string_array(raw: &str, line_no: usize) -> Result<Vec<String>, ConfigError> {
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    skip_toml_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'[') {
        return Err(ConfigError::at(line_no, "expected array starting with '['"));
    }
    pos += 1;

    let mut out = Vec::new();
    loop {
        skip_toml_ws(bytes, &mut pos);
        match bytes.get(pos) {
            Some(b']') => {
                pos += 1;
                skip_toml_ws(bytes, &mut pos);
                if pos != bytes.len() {
                    return Err(ConfigError::at(line_no, "trailing characters after array"));
                }
                return Ok(out);
            }
            Some(b'"' | b'\'') => {
                let item = parse_string_at(raw, bytes, &mut pos, line_no)?;
                out.push(item);
                skip_toml_ws(bytes, &mut pos);
                match bytes.get(pos) {
                    Some(b',') => pos += 1,
                    Some(b']') => {}
                    _ => {
                        return Err(ConfigError::at(
                            line_no,
                            "expected ',' or ']' after array element",
                        ));
                    }
                }
            }
            _ => return Err(ConfigError::at(line_no, "expected string or ']' in array")),
        }
    }
}

fn skip_toml_ws(bytes: &[u8], pos: &mut usize) {
    while matches!(bytes.get(*pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        *pos += 1;
    }
}
