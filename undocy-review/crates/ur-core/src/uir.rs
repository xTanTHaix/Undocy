//! Flat arena-backed Universal Intermediate Representation (UIR).
//!
//! All operations for a module live in a contiguous `Vec<UirOp>` indexed by
//! `(op_start..op_end)` on each [`UirFunction`]. Keeping operations flat avoids
//! recursive AST ownership graphs so 10,000-deep nesting never overflows the
//! call stack during traversal or `Drop`.

use std::collections::BTreeMap;

use crate::types::{FileId, Language, NormalizedToken, Severity, Span, SymId};

/// Lexical or control-flow scope category emitted in balanced enter/exit pairs.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ScopeKind {
    Module,
    Function,
    Class,
    Struct,
    Impl,
    Trait,
    Block,
    If,
    Else,
    Loop,
    Match,
    Try,
    Except,
    Finally,
    With,
    Unsafe,
    Closure,
}

impl ScopeKind {
    /// Returns the canonical lowercase name for this scope kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Function => "function",
            Self::Class => "class",
            Self::Struct => "struct",
            Self::Impl => "impl",
            Self::Trait => "trait",
            Self::Block => "block",
            Self::If => "if",
            Self::Else => "else",
            Self::Loop => "loop",
            Self::Match => "match",
            Self::Try => "try",
            Self::Except => "except",
            Self::Finally => "finally",
            Self::With => "with",
            Self::Unsafe => "unsafe",
            Self::Closure => "closure",
        }
    }
}

/// Scalar literal representation in UIR nodes.
#[derive(Clone, Debug, PartialEq)]
pub enum LiteralValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
}

/// Normalized static type annotation summary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TypeKind {
    Named(String),
    Optional(String),
    Result(String),
    Collection(String),
    Tuple(Vec<String>),
    Primitive(String),
    Reference { mutable: bool, target: String },
    Unknown,
}

/// Non-fatal parser or IR lowering diagnostic attached to a module or workspace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseDiagnostic {
    pub file: String,
    pub span: Span,
    pub severity: Severity,
    pub message: String,
    pub code: String,
}

/// Inline rule-suppression directive discovered during parsing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuppressionNote {
    pub kind: String,
    pub rules: Vec<String>,
    pub reason: Option<String>,
    pub span: Span,
}

/// Normalized import statement (`use` in Rust, `import`/`from ... import` in Python).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UirImport {
    pub raw: String,
    pub module: String,
    pub items: Vec<String>,
    pub alias: Option<String>,
    pub is_wildcard: bool,
    pub is_relative: bool,
    pub span: Span,
}

/// Normalized type definition (`struct`, `enum`, `trait`, `class`, etc.).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UirTypeDef {
    pub name: String,
    pub qualified_name: String,
    pub sym_id: SymId,
    pub kind: String,
    pub bases: Vec<String>,
    pub fields: Vec<String>,
    pub methods: Vec<String>,
    pub decorators: Vec<String>,
    pub is_public: bool,
    pub span: Span,
}

/// Function or method parameter descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UirParam {
    pub name: String,
    pub type_hint: Option<TypeKind>,
    pub default_value: Option<String>,
    pub is_mut: bool,
    pub is_self: bool,
    pub is_variadic: bool,
    pub span: Span,
}

/// Flat intermediate operation stored inside [`UirModule::ops`].
///
/// No variant owns nested `UirOp` values, ensuring constant stack depth on drop.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UirOp {
    ScopeEnter {
        kind: ScopeKind,
        depth: u32,
        label: Option<String>,
        span: Span,
    },
    ScopeExit {
        kind: ScopeKind,
        depth: u32,
        span: Span,
    },
    Assign {
        target: String,
        value_expr: String,
        source_vars: Vec<String>,
        is_decl: bool,
        is_mut: bool,
        span: Span,
    },
    Call {
        callee: String,
        receiver: Option<String>,
        args: Vec<String>,
        kwargs: Vec<(String, String)>,
        result_var: Option<String>,
        is_method: bool,
        span: Span,
    },
    Return {
        expr: Option<String>,
        span: Span,
    },
    Raise {
        exception_type: Option<String>,
        expr: Option<String>,
        span: Span,
    },
    Await {
        expr: String,
        result_var: Option<String>,
        span: Span,
    },
    LockAcquire {
        target: String,
        lock_kind: String,
        guard_var: Option<String>,
        span: Span,
    },
    LockRelease {
        target: String,
        span: Span,
    },
    ResourceAcquire {
        target: String,
        kind: String,
        var: Option<String>,
        scoped: bool,
        span: Span,
    },
    ResourceRelease {
        target: String,
        span: Span,
    },
    BinOp {
        op: String,
        lhs: String,
        rhs: String,
        result_var: Option<String>,
        span: Span,
    },
    Index {
        target: String,
        index: String,
        result_var: Option<String>,
        span: Span,
    },
    BranchCond {
        kind: String,
        cond: String,
        is_guard: bool,
        span: Span,
    },
    Compare {
        op: String,
        lhs: String,
        rhs: String,
        span: Span,
    },
    UnwrapOrDeref {
        kind: String,
        target: String,
        span: Span,
    },
    ExceptHandler {
        exception_types: Vec<String>,
        binding: Option<String>,
        is_bare: bool,
        is_swallowed: bool,
        span: Span,
    },
    UnsafeOp {
        kind: String,
        detail: String,
        span: Span,
    },
    GlobalMut {
        target: String,
        kind: String,
        span: Span,
    },
    SpawnTask {
        callee: String,
        detached: bool,
        span: Span,
    },
    Assert {
        cond: String,
        message: Option<String>,
        is_test_assert: bool,
        span: Span,
    },
    Suppression {
        note: SuppressionNote,
    },
    StringLit {
        value: String,
        is_format: bool,
        is_raw: bool,
        span: Span,
    },
}

impl UirOp {
    /// Returns the source span associated with this operation.
    pub fn span(&self) -> &Span {
        match self {
            Self::ScopeEnter { span, .. }
            | Self::ScopeExit { span, .. }
            | Self::Assign { span, .. }
            | Self::Call { span, .. }
            | Self::Return { span, .. }
            | Self::Raise { span, .. }
            | Self::Await { span, .. }
            | Self::LockAcquire { span, .. }
            | Self::LockRelease { span, .. }
            | Self::ResourceAcquire { span, .. }
            | Self::ResourceRelease { span, .. }
            | Self::BinOp { span, .. }
            | Self::Index { span, .. }
            | Self::BranchCond { span, .. }
            | Self::Compare { span, .. }
            | Self::UnwrapOrDeref { span, .. }
            | Self::ExceptHandler { span, .. }
            | Self::UnsafeOp { span, .. }
            | Self::GlobalMut { span, .. }
            | Self::SpawnTask { span, .. }
            | Self::Assert { span, .. }
            | Self::StringLit { span, .. } => span,
            Self::Suppression { note } => &note.span,
        }
    }
}

/// Metadata and flat operation slice descriptor for a single function or method.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UirFunction {
    pub name: String,
    pub qualified_name: String,
    pub sym_id: SymId,
    pub file: String,
    pub language: Language,
    pub span: Span,
    pub params: Vec<UirParam>,
    pub return_type: Option<TypeKind>,
    pub is_async: bool,
    pub is_public: bool,
    pub is_test: bool,
    pub is_method: bool,
    pub parent_type: Option<String>,
    pub decorators: Vec<String>,
    pub cognitive_complexity: u32,
    pub cyclomatic_complexity: u32,
    pub max_nesting_depth: u32,
    pub sloc: usize,
    pub op_start: usize,
    pub op_end: usize,
    pub has_docstring: bool,
    pub body_hash: String,
}

/// Flat arena representation of one parsed source file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UirModule {
    pub file_id: FileId,
    pub path: String,
    pub language: Language,
    pub sha256: String,
    pub sloc: usize,
    pub blank_lines: usize,
    pub comment_lines: usize,
    pub imports: Vec<UirImport>,
    pub type_defs: Vec<UirTypeDef>,
    pub functions: Vec<UirFunction>,
    pub ops: Vec<UirOp>,
    pub suppressions: Vec<SuppressionNote>,
    pub diagnostics: Vec<ParseDiagnostic>,
    pub tokens: Vec<NormalizedToken>,
    pub max_nesting_depth: u32,
}

impl UirModule {
    /// Returns the contiguous slice of [`UirOp`] belonging to `func`.
    ///
    /// Returns an empty slice if the stored range is inverted or out of bounds.
    pub fn function_ops(&self, func: &UirFunction) -> &[UirOp] {
        if func.op_start <= func.op_end && func.op_end <= self.ops.len() {
            &self.ops[func.op_start..func.op_end]
        } else {
            &[]
        }
    }
}

/// Deterministic collection of all parsed modules across a repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceIr {
    pub root: String,
    pub modules: BTreeMap<String, UirModule>,
    pub diagnostics: Vec<ParseDiagnostic>,
    pub total_sloc: usize,
    pub total_files: usize,
}

impl WorkspaceIr {
    /// Creates an empty [`WorkspaceIr`] rooted at `root`.
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            modules: BTreeMap::new(),
            diagnostics: Vec::new(),
            total_sloc: 0,
            total_files: 0,
        }
    }

    /// Inserts or replaces a module by its normalized relative path, keeping totals consistent.
    pub fn insert_module(&mut self, module: UirModule) {
        let key = module.path.clone();
        let new_sloc = module.sloc;
        if let Some(prev) = self.modules.insert(key, module) {
            self.total_sloc = self.total_sloc.saturating_sub(prev.sloc);
        } else {
            self.total_files = self.total_files.saturating_add(1);
        }
        self.total_sloc = self.total_sloc.saturating_add(new_sloc);
    }
}
