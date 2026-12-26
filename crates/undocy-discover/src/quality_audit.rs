//! Static quality aggregation: code smells, unused imports, God files, and normalized AST duplicates.

use std::collections::BTreeMap;

use crate::graph_ir::{
    CodeSmell, DuplicateGroup, DuplicateOccurrence, GodFileFinding, GraphNode, NodeKind,
    UnusedImport,
};
use crate::manifest::FileAnalysis;

/// Default minimum LOC to qualify as a God file candidate.
pub const GOD_FILE_MIN_LOC: usize = 400;
/// Default minimum outgoing dependency count paired with `GOD_FILE_MIN_LOC`.
pub const GOD_FILE_MIN_FAN_OUT: usize = 10;
/// Default minimum max function complexity paired with `GOD_FILE_MIN_LOC`.
pub const GOD_FILE_MIN_COMPLEXITY: u32 = 20;

/// Aggregated quality audit output ready to attach to [`crate::graph_ir::ProjectGraphIR`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QualityAuditResult {
    /// Oversized coupled or overly complex production files.
    pub god_files: Vec<GodFileFinding>,
    /// Deduplicated static code smells.
    pub code_smells: Vec<CodeSmell>,
    /// Deduplicated potentially unused imports.
    pub unused_imports: Vec<UnusedImport>,
    /// Cross-file or intra-file duplicate logic blocks (`>= 24` normalized AST tokens).
    pub duplicate_blocks: Vec<DuplicateGroup>,
}

/// Aggregate smells, unused imports, God files, and duplicate AST fingerprints deterministically.
#[must_use]
pub fn run_quality_audit(files: &[FileAnalysis], nodes: &[GraphNode]) -> QualityAuditResult {
    let mut smells = Vec::new();
    let mut unused_imports = Vec::new();
    let mut dup_buckets: BTreeMap<String, (usize, Vec<DuplicateOccurrence>)> = BTreeMap::new();

    for f in files {
        smells.extend(f.code_smells.iter().cloned());
        unused_imports.extend(f.unused_imports.iter().cloned());
        if f.is_test_file {
            continue;
        }
        for fp in &f.duplicate_fingerprints {
            let entry = dup_buckets
                .entry(fp.hash.clone())
                .or_insert_with(|| (fp.token_count, Vec::new()));
            entry.0 = entry.0.max(fp.token_count);
            entry.1.push(DuplicateOccurrence {
                file: fp.file.clone(),
                symbol: fp.symbol.clone(),
                line: fp.line,
            });
        }
    }

    let mut god_files = Vec::new();
    for node in nodes {
        if node.kind != NodeKind::File || node.has_tests && node.file.contains("/tests/") {
            continue;
        }
        let is_test = files
            .iter()
            .any(|f| f.rel_path == node.file && f.is_test_file);
        if is_test {
            continue;
        }
        if node.loc >= GOD_FILE_MIN_LOC
            && (node.fan_out >= GOD_FILE_MIN_FAN_OUT || node.complexity >= GOD_FILE_MIN_COMPLEXITY)
        {
            god_files.push(GodFileFinding {
                file: node.file.clone(),
                loc: node.loc,
                fan_out: node.fan_out,
                max_complexity: node.complexity,
            });
        }
    }

    let mut duplicate_blocks: Vec<DuplicateGroup> = dup_buckets
        .into_iter()
        .filter_map(|(hash, (token_count, mut occurrences))| {
            occurrences.sort();
            occurrences.dedup();
            if occurrences.len() >= 2 {
                Some(DuplicateGroup {
                    hash,
                    token_count,
                    occurrences,
                })
            } else {
                None
            }
        })
        .collect();

    god_files.sort_by(|a, b| b.loc.cmp(&a.loc).then_with(|| a.file.cmp(&b.file)));
    smells.sort();
    smells.dedup();
    unused_imports.sort();
    unused_imports.dedup();
    duplicate_blocks.sort_by(|a, b| {
        b.token_count
            .cmp(&a.token_count)
            .then_with(|| b.occurrences.len().cmp(&a.occurrences.len()))
            .then_with(|| a.hash.cmp(&b.hash))
    });

    QualityAuditResult {
        god_files,
        code_smells: smells,
        unused_imports,
        duplicate_blocks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::{DuplicateFingerprint, WiringStatus};

    #[test]
    fn flags_god_files_and_groups_duplicates_deterministically() {
        let mut f1 = FileAnalysis {
            rel_path: "src/big.rs".to_owned(),
            loc: 450,
            ..FileAnalysis::default()
        };
        f1.duplicate_fingerprints.push(DuplicateFingerprint {
            symbol: "dup_one".to_owned(),
            file: "src/big.rs".to_owned(),
            line: 10,
            token_count: 32,
            hash: "h_abc".to_owned(),
        });
        let mut f2 = FileAnalysis {
            rel_path: "src/other.rs".to_owned(),
            loc: 80,
            ..FileAnalysis::default()
        };
        f2.duplicate_fingerprints.push(DuplicateFingerprint {
            symbol: "dup_two".to_owned(),
            file: "src/other.rs".to_owned(),
            line: 20,
            token_count: 32,
            hash: "h_abc".to_owned(),
        });
        let nodes = vec![GraphNode {
            id: "file:src/big.rs".to_owned(),
            label: "src/big.rs".to_owned(),
            kind: NodeKind::File,
            language: "rust".to_owned(),
            file: "src/big.rs".to_owned(),
            line: 0,
            loc: 450,
            wiring_status: WiringStatus::Wired,
            exported: true,
            has_docs: false,
            has_tests: false,
            complexity: 25,
            max_nesting: 5,
            fan_in: 3,
            fan_out: 4,
            runtime_verified: false,
            covered_by_sessions: Vec::new(),
        }];

        let res = run_quality_audit(&[f1, f2], &nodes);
        assert_eq!(res.god_files.len(), 1);
        assert_eq!(res.god_files[0].file, "src/big.rs");
        assert_eq!(res.duplicate_blocks.len(), 1);
        assert_eq!(res.duplicate_blocks[0].occurrences.len(), 2);
    }
}
