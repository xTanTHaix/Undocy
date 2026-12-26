//! Core domain types shared across the `undocy-review` pipeline.

use std::collections::BTreeMap;
use std::fmt;

/// Supported source languages for static analysis.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Language {
    Rust,
    Python,
}

impl Language {
    /// Returns the canonical lowercase identifier for this language.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
        }
    }

    /// Maps a file extension (with or without a leading dot) to a [`Language`].
    pub fn from_extension(ext: &str) -> Option<Self> {
        let trimmed = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        match trimmed.as_str() {
            "rs" => Some(Self::Rust),
            "py" | "pyi" | "pyw" => Some(Self::Python),
            _ => None,
        }
    }

    /// Parses a language name case-insensitively.
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "python" | "py" => Some(Self::Python),
            _ => None,
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable identifier for a symbol within a workspace index.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub struct SymId(pub u32);

/// Stable identifier for a parsed file within a workspace index.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub struct FileId(pub u32);

/// Byte and 1-indexed line/column span inside a workspace-relative source file.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Span {
    pub file: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

impl Span {
    /// Creates a zero-width synthetic span anchored at `line` (1-indexed).
    pub fn synthetic(file: impl Into<String>, line: u32) -> Self {
        Self {
            file: file.into(),
            start_byte: 0,
            end_byte: 0,
            start_line: line,
            start_col: 1,
            end_line: line,
            end_col: 1,
        }
    }
}

/// Severity classification for a finding, ordered from lowest to highest impact.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Returns the canonical lowercase label for this severity.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parses a severity string loosely (case-insensitive, trimmed).
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Some(Self::Info),
            "low" | "minor" => Some(Self::Low),
            "medium" | "med" | "moderate" => Some(Self::Medium),
            "high" | "major" => Some(Self::High),
            "critical" | "crit" | "blocker" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Returns the numeric rank (`0` for `Info` through `4` for `Critical`).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    /// Returns the raw scoring penalty points assigned to a finding of this severity.
    pub const fn penalty_points(self) -> f64 {
        match self {
            Self::Info => 0.5,
            Self::Low => 1.5,
            Self::Medium => 4.0,
            Self::High => 10.0,
            Self::Critical => 20.0,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Architectural and quality pillars used to bucket findings and scores.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Pillar {
    Security,
    Correctness,
    Architecture,
    Complexity,
    Hygiene,
}

impl Pillar {
    /// All pillars in canonical deterministic order.
    pub const ALL: [Pillar; 5] = [
        Pillar::Security,
        Pillar::Correctness,
        Pillar::Architecture,
        Pillar::Complexity,
        Pillar::Hygiene,
    ];

    /// Returns the canonical lowercase label for this pillar.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Correctness => "correctness",
            Self::Architecture => "architecture",
            Self::Complexity => "complexity",
            Self::Hygiene => "hygiene",
        }
    }

    /// Parses a pillar string loosely (case-insensitive, trimmed).
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "security" | "sec" => Some(Self::Security),
            "correctness" | "corr" => Some(Self::Correctness),
            "architecture" | "arch" => Some(Self::Architecture),
            "complexity" | "comp" => Some(Self::Complexity),
            "hygiene" | "hyg" => Some(Self::Hygiene),
            _ => None,
        }
    }
}

impl fmt::Display for Pillar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lattice level representing data-flow taint certainty.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub enum TaintLevel {
    #[default]
    Clean = 0,
    Validated = 1,
    Ambiguous = 2,
    Tainted = 3,
}

impl TaintLevel {
    /// Computes the lattice join (`max`) of two taint levels.
    pub const fn join(self, other: Self) -> Self {
        if (self as u8) >= (other as u8) {
            self
        } else {
            other
        }
    }

    /// Returns the canonical label for this taint level.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Validated => "validated",
            Self::Ambiguous => "ambiguous",
            Self::Tainted => "tainted",
        }
    }
}

/// Bitmask tracking sink-specific sanitizers applied along a taint path.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub struct SanitizerMask(pub u8);

impl SanitizerMask {
    pub const NONE: Self = Self(0);
    pub const SQL_PARAM: Self = Self(1 << 0);
    pub const SHELL_ESC: Self = Self(1 << 1);
    pub const PATH_CANON: Self = Self(1 << 2);
    pub const HTML_ESC: Self = Self(1 << 3);
    pub const DESER_SAFE: Self = Self(1 << 4);

    /// Returns `true` if every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the bitwise union of `self` and `other`.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection of `self` and `other`.
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns bits present in `self` but absent from `other`.
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Returns `true` when no sanitizer bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the canonical names of all set sanitizer bits in deterministic bit order.
    pub fn names(&self) -> Vec<&'static str> {
        const TABLE: [(SanitizerMask, &str); 5] = [
            (SanitizerMask::SQL_PARAM, "SQL_PARAM"),
            (SanitizerMask::SHELL_ESC, "SHELL_ESC"),
            (SanitizerMask::PATH_CANON, "PATH_CANON"),
            (SanitizerMask::HTML_ESC, "HTML_ESC"),
            (SanitizerMask::DESER_SAFE, "DESER_SAFE"),
        ];
        let mut out = Vec::new();
        for (bit, name) in TABLE {
            if self.contains(bit) {
                out.push(name);
            }
        }
        out
    }
}

/// One propagation step within a taint trace from source to sink.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaintStep {
    pub kind: String,
    pub symbol: String,
    pub span: Span,
    pub level: TaintLevel,
    pub mask: SanitizerMask,
    pub note: String,
}

/// Complete taint path proving how untrusted data reaches a sensitive sink.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaintTrace {
    pub source: String,
    pub sink: String,
    pub required_sanitizer: SanitizerMask,
    pub missing_sanitizer: SanitizerMask,
    pub steps: Vec<TaintStep>,
}

/// Single diagnostic finding emitted by an analysis pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Finding {
    pub fingerprint: String,
    pub rule_id: String,
    pub pillar: Pillar,
    pub severity: Severity,
    pub title: String,
    pub message: String,
    pub span: Span,
    pub symbol: Option<String>,
    pub snippet: String,
    pub taint_trace: Option<TaintTrace>,
    pub tags: Vec<String>,
    pub remediation: Option<String>,
}

/// High-level gate verdict derived from final score and critical-cap rules.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VerdictLabel {
    Approve,
    ApproveWithNotes,
    RequestChanges,
    Block,
}

impl VerdictLabel {
    /// Returns the canonical uppercase label for this verdict.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "APPROVE",
            Self::ApproveWithNotes => "APPROVE_WITH_NOTES",
            Self::RequestChanges => "REQUEST_CHANGES",
            Self::Block => "BLOCK",
        }
    }

    /// Maps the verdict to a deterministic process exit code.
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Approve | Self::ApproveWithNotes => 0,
            Self::RequestChanges => 1,
            Self::Block => 2,
        }
    }
}

impl fmt::Display for VerdictLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Computed score breakdown for one quality pillar.
#[derive(Clone, Debug, PartialEq)]
pub struct PillarScore {
    pub pillar: Pillar,
    pub weight: f64,
    pub lambda: f64,
    pub raw_penalty: f64,
    pub density: f64,
    pub score: f64,
    pub finding_count: usize,
}

/// Top-level review verdict and aggregate telemetry.
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub schema_version: String,
    pub tool_version: String,
    pub repo_name: String,
    pub timestamp_rfc3339: String,
    pub sloc: usize,
    pub files_scanned: usize,
    pub raw_score: f64,
    pub final_score: u32,
    pub cap_applied: u32,
    pub critical_count: usize,
    pub cap_reason: Option<String>,
    pub verdict: VerdictLabel,
    pub pillars: Vec<PillarScore>,
    pub findings_count: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub hotspots_count: usize,
    pub cycles_count: usize,
    pub clones_count: usize,
    pub layer_violations_count: usize,
    pub degraded_notes: Vec<String>,
}

/// File-level churn x complexity hotspot record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HotspotEntry {
    pub file: String,
    pub commit_frequency: u64,
    pub cognitive_complexity: u32,
    pub hotspot_index: u64,
    pub sloc: usize,
    pub churn_lines: u64,
}

/// Candidate edge recommended for breaking one or more dependency cycles.
#[derive(Clone, Debug, PartialEq)]
pub struct CutEdge {
    pub from: String,
    pub to: String,
    pub shared_cycles: usize,
    pub fan_out_from: usize,
    pub fan_in_to: usize,
    pub cut_impact: f64,
}

/// Strongly connected component representing a dependency cycle.
#[derive(Clone, Debug, PartialEq)]
pub struct GraphCycle {
    pub scc_id: String,
    pub nodes: Vec<String>,
    pub edges: Vec<(String, String)>,
    pub recommended_cut: Option<CutEdge>,
}

/// Forbidden dependency edge crossing architectural layer boundaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayerViolation {
    pub from_file: String,
    pub to_file: String,
    pub from_layer: String,
    pub to_layer: String,
    pub rule: String,
    pub span: Span,
}

/// Summary of the workspace dependency graph, cycles, and layer violations.
#[derive(Clone, Debug, PartialEq)]
pub struct GraphSummary {
    pub node_count: usize,
    pub edge_count: usize,
    pub nodes: Vec<String>,
    pub edges: Vec<(String, String)>,
    pub cycles: Vec<GraphCycle>,
    pub layer_violations: Vec<LayerViolation>,
}

/// Single function participating in a detected code-clone cluster.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloneMember {
    pub file: String,
    pub function: String,
    pub span: Span,
    pub token_count: usize,
}

/// Group of structurally similar functions detected via shingling/LSH.
#[derive(Clone, Debug, PartialEq)]
pub struct CloneCluster {
    pub cluster_id: String,
    pub similarity: f64,
    pub members: Vec<CloneMember>,
}

/// Bitmask summarizing interprocedural side effects on a function.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub struct EffectFlags(pub u16);

impl EffectFlags {
    pub const NONE: Self = Self(0);
    pub const IS_ASYNC: Self = Self(1 << 0);
    pub const CALLS_BLOCKING_IO: Self = Self(1 << 1);
    pub const RETURNS_OPTIONAL: Self = Self(1 << 2);
    pub const SPAWNS_TASK: Self = Self(1 << 3);
    pub const HOLDS_GLOBAL_MUT: Self = Self(1 << 4);
    pub const ACQUIRES_LOCK: Self = Self(1 << 5);
    pub const OPENS_RESOURCE: Self = Self(1 << 6);
    pub const UNSAFE_BLOCK: Self = Self(1 << 7);
    pub const SWALLOWS_EXCEPTION: Self = Self(1 << 8);

    /// Returns `true` if every bit in `flag` is set in `self`.
    pub const fn has(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    /// Sets all bits in `flag` on `self`.
    pub fn insert(&mut self, flag: Self) {
        self.0 |= flag.0;
    }

    /// Returns the bitwise union of `self` and `other`.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns canonical names for all set effect flags in deterministic bit order.
    pub fn names(&self) -> Vec<&'static str> {
        const TABLE: [(EffectFlags, &str); 9] = [
            (EffectFlags::IS_ASYNC, "IS_ASYNC"),
            (EffectFlags::CALLS_BLOCKING_IO, "CALLS_BLOCKING_IO"),
            (EffectFlags::RETURNS_OPTIONAL, "RETURNS_OPTIONAL"),
            (EffectFlags::SPAWNS_TASK, "SPAWNS_TASK"),
            (EffectFlags::HOLDS_GLOBAL_MUT, "HOLDS_GLOBAL_MUT"),
            (EffectFlags::ACQUIRES_LOCK, "ACQUIRES_LOCK"),
            (EffectFlags::OPENS_RESOURCE, "OPENS_RESOURCE"),
            (EffectFlags::UNSAFE_BLOCK, "UNSAFE_BLOCK"),
            (EffectFlags::SWALLOWS_EXCEPTION, "SWALLOWS_EXCEPTION"),
        ];
        let mut out = Vec::new();
        for (bit, name) in TABLE {
            if self.has(bit) {
                out.push(name);
            }
        }
        out
    }
}

/// Propagated effect summary for a single function.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionEffect {
    pub file: String,
    pub name: String,
    pub qualified_name: String,
    pub sym_id: SymId,
    pub span: Span,
    pub flags: EffectFlags,
    pub callees: Vec<String>,
    pub blocking_callees: Vec<String>,
    pub lock_targets: Vec<String>,
}

/// Workspace-wide fixed-point effect analysis output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectSummary {
    pub functions: BTreeMap<String, FunctionEffect>,
    pub by_short_name: BTreeMap<String, Vec<String>>,
    pub iterations: usize,
    pub converged: bool,
}

/// Reference knowledge-base entry explaining a rule's rationale and remediation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DossierEntry {
    pub rule_id: String,
    pub title: String,
    pub cwe: Option<String>,
    pub pillar: Pillar,
    pub root_cause: String,
    pub blast_radius: String,
    pub real_world_casualties: String,
    pub safe_fix_pattern: String,
    pub references: Vec<String>,
}

/// Proof-of-concept witness script demonstrating a finding safely.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PocWitness {
    pub rule_id: String,
    pub language: Language,
    pub file_path: String,
    pub line: u32,
    pub title: String,
    pub safe_to_execute: bool,
    pub rationale: String,
    pub script: String,
    pub expected_signal: String,
}

/// File entry recorded inside a deterministic review manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestEntry {
    pub rel_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub sloc: usize,
}

/// Snapshot manifest mapping workspace-relative paths to content hashes and SLOC.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewManifest {
    pub schema_version: String,
    pub entries: BTreeMap<String, ManifestEntry>,
}

/// Classification of a file change in a diff.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DiffChangeKind {
    Added,
    Modified,
    Deleted,
}

impl DiffChangeKind {
    /// Returns the canonical lowercase label for this change kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

/// Changed file entry and its 1-indexed modified line numbers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiffChange {
    pub path: String,
    pub kind: DiffChangeKind,
    pub changed_lines: Vec<u32>,
}

/// Verification outcome for a previously reported finding during proof checking.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ProveStatus {
    VerifiedFixed,
    StillPresent,
    TestWeakened,
    FakeSuppression,
    NotFoundInBefore,
}

impl ProveStatus {
    /// Returns the canonical snake_case label for this verification status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedFixed => "verified_fixed",
            Self::StillPresent => "still_present",
            Self::TestWeakened => "test_weakened",
            Self::FakeSuppression => "fake_suppression",
            Self::NotFoundInBefore => "not_found_in_before",
        }
    }
}

/// Per-fingerprint proof verification outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProveItem {
    pub fingerprint: String,
    pub status: ProveStatus,
    pub reason: String,
}

/// Aggregate proof verification report across one or more target findings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProveReport {
    pub all_verified: bool,
    pub items: Vec<ProveItem>,
}

/// Counterfactual scoring simulation result after resolving selected findings.
#[derive(Clone, Debug, PartialEq)]
pub struct WhatIfResult {
    pub original_score: u32,
    pub projected_score: u32,
    pub original_raw_score: f64,
    pub projected_raw_score: f64,
    pub original_cap: u32,
    pub projected_cap: u32,
    pub delta_points: i32,
    pub original_verdict: VerdictLabel,
    pub projected_verdict: VerdictLabel,
    pub resolved_count: usize,
    pub cap_unlocked: bool,
}

/// Alpha-renamed or normalized lexical token used by clone detection and pattern rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedToken {
    pub token: String,
    pub span: Span,
}
