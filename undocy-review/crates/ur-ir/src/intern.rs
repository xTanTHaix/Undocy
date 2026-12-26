//! Deterministic lexicographical symbol interning and workspace IR finalization.
//!
//! Symbol identifiers (`SymId`) and file identifiers (`FileId`) are assigned only
//! after sorting across the full workspace so results are byte-identical
//! regardless of parallel parsing completion order.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::{FileId, ParseDiagnostic, SymId, UirModule, WorkspaceIr, normalize_rel_path};

use crate::complexity::apply_complexity_metrics;

/// Mutable collector of unique symbol names backed by a sorted [`BTreeSet`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SymbolInterner {
    symbols: BTreeSet<String>,
}

impl SymbolInterner {
    /// Creates an empty [`SymbolInterner`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            symbols: BTreeSet::new(),
        }
    }

    /// Registers a symbol string for inclusion in the frozen table.
    pub fn register(&mut self, name: &str) {
        if !self.symbols.contains(name) {
            self.symbols.insert(name.to_owned());
        }
    }

    /// Consumes the interner and assigns `SymId(0..N)` in sorted lexicographical order.
    #[must_use]
    pub fn freeze(self) -> FrozenSymbols {
        let mut by_name = BTreeMap::new();
        let mut by_id = Vec::with_capacity(self.symbols.len());

        for (idx, name) in self.symbols.into_iter().enumerate() {
            // Guard against theoretical u32 overflow without truncating or panicking.
            let Ok(raw_id) = u32::try_from(idx) else {
                break;
            };
            by_id.push(name.clone());
            by_name.insert(name, SymId(raw_id));
        }

        FrozenSymbols { by_name, by_id }
    }
}

/// Immutable bidirectional mapping between symbol names and deterministic [`SymId`]s.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrozenSymbols {
    by_name: BTreeMap<String, SymId>,
    by_id: Vec<String>,
}

impl FrozenSymbols {
    /// Returns the [`SymId`] assigned to `name`, if present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<SymId> {
        self.by_name.get(name).copied()
    }

    /// Resolves a [`SymId`] back to its interned string slice, if valid.
    #[must_use]
    pub fn resolve(&self, id: SymId) -> Option<&str> {
        self.by_id.get(id.0 as usize).map(String::as_str)
    }

    /// Returns the total number of interned symbols.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Returns `true` when no symbols are interned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Iterates over `(SymId, &str)` pairs in sorted lexicographical order.
    pub fn iter(&self) -> impl Iterator<Item = (SymId, &str)> {
        self.by_name.iter().map(|(name, id)| (*id, name.as_str()))
    }
}

/// Finalizes parsed modules into a deterministic [`WorkspaceIr`] and [`FrozenSymbols`].
///
/// The output is strictly independent of the order of `modules`:
/// - modules are keyed by normalized POSIX relative path in a [`BTreeMap`],
/// - `FileId(0..M)` is assigned in sorted path order,
/// - `SymId(0..N)` is assigned in sorted lexicographical order across all type
///   and function names and qualified names,
/// - complexity metrics and canonical body hashes are recomputed for every module,
/// - workspace diagnostics are aggregated and sorted deterministically.
#[must_use]
pub fn finalize_workspace_ir(root: &str, modules: Vec<UirModule>) -> (WorkspaceIr, FrozenSymbols) {
    finalize_workspace_ir_inner(root, modules, true)
}

/// Finalizes modules whose complexity metrics and body hashes were already computed
/// (for example inside parallel worker threads) without rescanning `ops` single-threaded.
#[must_use]
pub fn finalize_workspace_ir_prescored(
    root: &str,
    modules: Vec<UirModule>,
) -> (WorkspaceIr, FrozenSymbols) {
    finalize_workspace_ir_inner(root, modules, false)
}

fn finalize_workspace_ir_inner(
    root: &str,
    modules: Vec<UirModule>,
    recompute_complexity: bool,
) -> (WorkspaceIr, FrozenSymbols) {
    let mut ordered: BTreeMap<String, UirModule> = BTreeMap::new();
    for mut module in modules {
        let norm_path = normalize_rel_path(&module.path);
        module.path = norm_path.clone();
        ordered.insert(norm_path, module);
    }

    let mut interner = SymbolInterner::new();
    for module in ordered.values() {
        for ty in &module.type_defs {
            if !ty.name.is_empty() {
                interner.register(&ty.name);
            }
            if !ty.qualified_name.is_empty() {
                interner.register(&ty.qualified_name);
            }
        }
        for func in &module.functions {
            if !func.name.is_empty() {
                interner.register(&func.name);
            }
            if !func.qualified_name.is_empty() {
                interner.register(&func.qualified_name);
            }
        }
    }

    let frozen = interner.freeze();
    let mut workspace = WorkspaceIr::new(root);

    for (idx, (_, mut module)) in ordered.into_iter().enumerate() {
        if let Ok(raw_file_id) = u32::try_from(idx) {
            module.file_id = FileId(raw_file_id);
        }

        if recompute_complexity {
            apply_complexity_metrics(&mut module);
        }

        for ty in &mut module.type_defs {
            let key = if !ty.qualified_name.is_empty() {
                ty.qualified_name.as_str()
            } else {
                ty.name.as_str()
            };
            if let Some(sym_id) = frozen.get(key) {
                ty.sym_id = sym_id;
            }
        }

        for func in &mut module.functions {
            let key = if !func.qualified_name.is_empty() {
                func.qualified_name.as_str()
            } else {
                func.name.as_str()
            };
            if let Some(sym_id) = frozen.get(key) {
                func.sym_id = sym_id;
            }
        }

        workspace
            .diagnostics
            .extend(module.diagnostics.iter().cloned());
        workspace.insert_module(module);
    }

    workspace.diagnostics.sort_by(cmp_diagnostic);

    (workspace, frozen)
}

fn cmp_diagnostic(a: &ParseDiagnostic, b: &ParseDiagnostic) -> std::cmp::Ordering {
    (
        a.file.as_str(),
        a.span.start_byte,
        a.span.end_byte,
        a.span.start_line,
        a.span.start_col,
        a.severity.rank(),
        a.code.as_str(),
        a.message.as_str(),
    )
        .cmp(&(
            b.file.as_str(),
            b.span.start_byte,
            b.span.end_byte,
            b.span.start_line,
            b.span.start_col,
            b.severity.rank(),
            b.code.as_str(),
            b.message.as_str(),
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ur_core::{Language, ScopeKind, Severity, Span, UirFunction, UirOp, UirTypeDef};

    struct ModuleSpec<'a> {
        path: &'a str,
        lang: Language,
        sloc: usize,
        type_name: &'a str,
        type_qname: &'a str,
        fn_name: &'a str,
        fn_qname: &'a str,
        ops: Vec<UirOp>,
        diags: Vec<ParseDiagnostic>,
    }

    fn make_module(spec: ModuleSpec<'_>) -> UirModule {
        let span = Span::synthetic(spec.path, 1);
        let op_end = spec.ops.len();
        UirModule {
            file_id: FileId(99),
            path: spec.path.to_owned(),
            language: spec.lang,
            sha256: ur_sha256::sha256_str(spec.path),
            sloc: spec.sloc,
            blank_lines: 1,
            comment_lines: 2,
            imports: Vec::new(),
            type_defs: vec![UirTypeDef {
                name: spec.type_name.to_owned(),
                qualified_name: spec.type_qname.to_owned(),
                sym_id: SymId(99),
                kind: "struct".to_owned(),
                bases: Vec::new(),
                fields: Vec::new(),
                methods: vec![spec.fn_name.to_owned()],
                decorators: Vec::new(),
                is_public: true,
                span: span.clone(),
            }],
            functions: vec![UirFunction {
                name: spec.fn_name.to_owned(),
                qualified_name: spec.fn_qname.to_owned(),
                sym_id: SymId(99),
                file: spec.path.to_owned(),
                language: spec.lang,
                span,
                params: Vec::new(),
                return_type: None,
                is_async: false,
                is_public: true,
                is_test: false,
                is_method: false,
                parent_type: None,
                decorators: Vec::new(),
                cognitive_complexity: 0,
                cyclomatic_complexity: 0,
                max_nesting_depth: 0,
                sloc: spec.sloc,
                op_start: 0,
                op_end,
                has_docstring: false,
                body_hash: String::new(),
            }],
            ops: spec.ops,
            suppressions: Vec::new(),
            diagnostics: spec.diags,
            tokens: Vec::new(),
            max_nesting_depth: 0,
        }
    }

    #[test]
    fn symbol_interner_assigns_lexicographical_ids() {
        let empty = SymbolInterner::new().freeze();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.get("alpha"), None);
        assert_eq!(empty.resolve(SymId(0)), None);

        let mut interner = SymbolInterner::new();
        interner.register("zeta");
        interner.register("alpha");
        interner.register("mid");
        interner.register("alpha");

        let frozen = interner.freeze();
        assert!(!frozen.is_empty());
        assert_eq!(frozen.len(), 3);
        assert_eq!(frozen.get("alpha"), Some(SymId(0)));
        assert_eq!(frozen.get("mid"), Some(SymId(1)));
        assert_eq!(frozen.get("zeta"), Some(SymId(2)));
        assert_eq!(frozen.resolve(SymId(0)), Some("alpha"));
        assert_eq!(frozen.resolve(SymId(1)), Some("mid"));
        assert_eq!(frozen.resolve(SymId(2)), Some("zeta"));
        assert_eq!(frozen.resolve(SymId(3)), None);

        let collected: Vec<(SymId, &str)> = frozen.iter().collect();
        assert_eq!(
            collected,
            vec![(SymId(0), "alpha"), (SymId(1), "mid"), (SymId(2), "zeta")]
        );
    }

    #[test]
    fn finalize_workspace_ir_is_identical_across_module_orders() {
        let if_ops = |f: &str| {
            let s = Span::synthetic(f, 2);
            vec![
                UirOp::BranchCond {
                    kind: "if".to_owned(),
                    cond: "a && b".to_owned(),
                    is_guard: false,
                    span: s.clone(),
                },
                UirOp::ScopeEnter {
                    kind: ScopeKind::If,
                    depth: 0,
                    label: None,
                    span: s.clone(),
                },
                UirOp::Return {
                    expr: Some("1".to_owned()),
                    span: s.clone(),
                },
                UirOp::ScopeExit {
                    kind: ScopeKind::If,
                    depth: 0,
                    span: s,
                },
            ]
        };

        let m_z = make_module(ModuleSpec {
            path: "src/z.rs",
            lang: Language::Rust,
            sloc: 30,
            type_name: "Zeta",
            type_qname: "z::Zeta",
            fn_name: "helper",
            fn_qname: "z::helper",
            ops: if_ops("src/z.rs"),
            diags: vec![ParseDiagnostic {
                file: "src/z.rs".to_owned(),
                span: Span::synthetic("src/z.rs", 5),
                severity: Severity::Low,
                message: "warn z".to_owned(),
                code: "P002".to_owned(),
            }],
        });
        let m_a = make_module(ModuleSpec {
            path: "src/a.rs",
            lang: Language::Rust,
            sloc: 10,
            type_name: "Alpha",
            type_qname: "a::Alpha",
            fn_name: "helper",
            fn_qname: "a::helper",
            ops: if_ops("src/a.rs"),
            diags: vec![ParseDiagnostic {
                file: "src/a.rs".to_owned(),
                span: Span::synthetic("src/a.rs", 1),
                severity: Severity::High,
                message: "warn a".to_owned(),
                code: "P001".to_owned(),
            }],
        });
        let m_b = make_module(ModuleSpec {
            path: "pkg/b.py",
            lang: Language::Python,
            sloc: 20,
            type_name: "Beta",
            type_qname: "pkg.b.Beta",
            fn_name: "run",
            fn_qname: "pkg.b.run",
            ops: Vec::new(),
            diags: Vec::new(),
        });
        let m_m = make_module(ModuleSpec {
            path: r"src\m.rs",
            lang: Language::Rust,
            sloc: 15,
            type_name: "Mid",
            type_qname: "m::Mid",
            fn_name: "exec",
            fn_qname: "m::exec",
            ops: Vec::new(),
            diags: Vec::new(),
        });

        let permutations = [
            vec![m_z.clone(), m_a.clone(), m_b.clone(), m_m.clone()],
            vec![m_m.clone(), m_b.clone(), m_a.clone(), m_z.clone()],
            vec![m_b.clone(), m_m.clone(), m_z.clone(), m_a.clone()],
            vec![m_a, m_z, m_m, m_b],
        ];

        let (base_ws, base_syms) = finalize_workspace_ir("/repo", permutations[0].clone());

        assert_eq!(base_ws.total_files, 4);
        assert_eq!(base_ws.total_sloc, 75);
        assert_eq!(base_ws.modules["pkg/b.py"].file_id, FileId(0));
        assert_eq!(base_ws.modules["src/a.rs"].file_id, FileId(1));
        assert_eq!(base_ws.modules["src/m.rs"].file_id, FileId(2));
        assert_eq!(base_ws.modules["src/z.rs"].file_id, FileId(3));

        // Verify complexity and body hashes were populated.
        let a_fn = &base_ws.modules["src/a.rs"].functions[0];
        assert_eq!(a_fn.cognitive_complexity, 2);
        assert_eq!(a_fn.cyclomatic_complexity, 3);
        assert_eq!(a_fn.max_nesting_depth, 1);
        assert_eq!(a_fn.body_hash.len(), 64);
        assert_eq!(base_ws.modules["src/a.rs"].max_nesting_depth, 1);

        // Qualified name SymId assignment must match the frozen lexicographical table.
        assert_eq!(
            a_fn.sym_id,
            base_syms
                .get("a::helper")
                .expect("a::helper must be interned")
        );
        assert_eq!(
            base_ws.modules["src/z.rs"].functions[0].sym_id,
            base_syms
                .get("z::helper")
                .expect("z::helper must be interned")
        );
        assert_eq!(base_ws.diagnostics.len(), 2);
        assert_eq!(base_ws.diagnostics[0].file, "src/a.rs");
        assert_eq!(base_ws.diagnostics[1].file, "src/z.rs");

        for perm in &permutations[1..] {
            let (ws, syms) = finalize_workspace_ir("/repo", perm.clone());
            assert_eq!(ws, base_ws);
            assert_eq!(syms, base_syms);
        }
    }
}
