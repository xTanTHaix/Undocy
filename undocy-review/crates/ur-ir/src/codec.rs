//! Strict lossless JSON codec for [`UirModule`] and all nested UIR records.
//!
//! Uses `ur_core::json::JsonValue` directly so serialization is deterministic
//! (`BTreeMap` key ordering) and deserialization rejects malformed shapes cleanly.

use std::collections::BTreeMap;

use ur_core::{
    FileId, JsonValue, Language, NormalizedToken, ParseDiagnostic, ScopeKind, Severity, Span,
    SuppressionNote, SymId, TypeKind, UirFunction, UirImport, UirModule, UirOp, UirParam,
    UirTypeDef,
};

pub(crate) fn encode_module(module: &UirModule) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    obj.insert("file_id".to_owned(), u32_to_json(module.file_id.0));
    obj.insert("path".to_owned(), JsonValue::Str(module.path.clone()));
    obj.insert(
        "language".to_owned(),
        JsonValue::Str(module.language.as_str().to_owned()),
    );
    obj.insert("sha256".to_owned(), JsonValue::Str(module.sha256.clone()));
    obj.insert("sloc".to_owned(), usize_to_json(module.sloc)?);
    obj.insert("blank_lines".to_owned(), usize_to_json(module.blank_lines)?);
    obj.insert(
        "comment_lines".to_owned(),
        usize_to_json(module.comment_lines)?,
    );
    obj.insert(
        "imports".to_owned(),
        encode_vec(&module.imports, encode_import)?,
    );
    obj.insert(
        "type_defs".to_owned(),
        encode_vec(&module.type_defs, encode_type_def)?,
    );
    obj.insert(
        "functions".to_owned(),
        encode_vec(&module.functions, encode_function)?,
    );
    obj.insert("ops".to_owned(), encode_vec(&module.ops, encode_op)?);
    obj.insert(
        "suppressions".to_owned(),
        encode_vec(&module.suppressions, encode_suppression)?,
    );
    obj.insert(
        "diagnostics".to_owned(),
        encode_vec(&module.diagnostics, encode_diagnostic)?,
    );
    obj.insert(
        "tokens".to_owned(),
        encode_vec(&module.tokens, encode_token)?,
    );
    obj.insert(
        "max_nesting_depth".to_owned(),
        u32_to_json(module.max_nesting_depth),
    );
    Ok(JsonValue::Object(obj))
}

pub(crate) fn decode_module(val: &JsonValue) -> Option<UirModule> {
    let map = val.as_object()?;
    Some(UirModule {
        file_id: FileId(req_u32(map, "file_id")?),
        path: req_str(map, "path")?,
        language: decode_language(&req_str(map, "language")?)?,
        sha256: req_str(map, "sha256")?,
        sloc: req_usize(map, "sloc")?,
        blank_lines: req_usize(map, "blank_lines")?,
        comment_lines: req_usize(map, "comment_lines")?,
        imports: req_vec(map, "imports", decode_import)?,
        type_defs: req_vec(map, "type_defs", decode_type_def)?,
        functions: req_vec(map, "functions", decode_function)?,
        ops: req_vec(map, "ops", decode_op)?,
        suppressions: req_vec(map, "suppressions", decode_suppression)?,
        diagnostics: req_vec(map, "diagnostics", decode_diagnostic)?,
        tokens: req_vec(map, "tokens", decode_token)?,
        max_nesting_depth: req_u32(map, "max_nesting_depth")?,
    })
}

fn encode_span(span: &Span) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    obj.insert("file".to_owned(), JsonValue::Str(span.file.clone()));
    obj.insert("start_byte".to_owned(), usize_to_json(span.start_byte)?);
    obj.insert("end_byte".to_owned(), usize_to_json(span.end_byte)?);
    obj.insert("start_line".to_owned(), u32_to_json(span.start_line));
    obj.insert("start_col".to_owned(), u32_to_json(span.start_col));
    obj.insert("end_line".to_owned(), u32_to_json(span.end_line));
    obj.insert("end_col".to_owned(), u32_to_json(span.end_col));
    Ok(JsonValue::Object(obj))
}

fn decode_span(val: &JsonValue) -> Option<Span> {
    let map = val.as_object()?;
    Some(Span {
        file: req_str(map, "file")?,
        start_byte: req_usize(map, "start_byte")?,
        end_byte: req_usize(map, "end_byte")?,
        start_line: req_u32(map, "start_line")?,
        start_col: req_u32(map, "start_col")?,
        end_line: req_u32(map, "end_line")?,
        end_col: req_u32(map, "end_col")?,
    })
}

fn encode_diagnostic(diag: &ParseDiagnostic) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    obj.insert("file".to_owned(), JsonValue::Str(diag.file.clone()));
    obj.insert("span".to_owned(), encode_span(&diag.span)?);
    obj.insert(
        "severity".to_owned(),
        JsonValue::Str(diag.severity.as_str().to_owned()),
    );
    obj.insert("message".to_owned(), JsonValue::Str(diag.message.clone()));
    obj.insert("code".to_owned(), JsonValue::Str(diag.code.clone()));
    Ok(JsonValue::Object(obj))
}

fn decode_diagnostic(val: &JsonValue) -> Option<ParseDiagnostic> {
    let map = val.as_object()?;
    Some(ParseDiagnostic {
        file: req_str(map, "file")?,
        span: decode_span(map.get("span")?)?,
        severity: decode_severity(&req_str(map, "severity")?)?,
        message: req_str(map, "message")?,
        code: req_str(map, "code")?,
    })
}

fn encode_suppression(note: &SuppressionNote) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    obj.insert("kind".to_owned(), JsonValue::Str(note.kind.clone()));
    obj.insert("rules".to_owned(), encode_str_vec(&note.rules));
    obj.insert("reason".to_owned(), encode_opt_str(&note.reason));
    obj.insert("span".to_owned(), encode_span(&note.span)?);
    Ok(JsonValue::Object(obj))
}

fn decode_suppression(val: &JsonValue) -> Option<SuppressionNote> {
    let map = val.as_object()?;
    Some(SuppressionNote {
        kind: req_str(map, "kind")?,
        rules: req_str_vec(map, "rules")?,
        reason: req_opt_str(map, "reason")?,
        span: decode_span(map.get("span")?)?,
    })
}

fn encode_import(imp: &UirImport) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    obj.insert("raw".to_owned(), JsonValue::Str(imp.raw.clone()));
    obj.insert("module".to_owned(), JsonValue::Str(imp.module.clone()));
    obj.insert("items".to_owned(), encode_str_vec(&imp.items));
    obj.insert("alias".to_owned(), encode_opt_str(&imp.alias));
    obj.insert("is_wildcard".to_owned(), JsonValue::Bool(imp.is_wildcard));
    obj.insert("is_relative".to_owned(), JsonValue::Bool(imp.is_relative));
    obj.insert("span".to_owned(), encode_span(&imp.span)?);
    Ok(JsonValue::Object(obj))
}

fn decode_import(val: &JsonValue) -> Option<UirImport> {
    let map = val.as_object()?;
    Some(UirImport {
        raw: req_str(map, "raw")?,
        module: req_str(map, "module")?,
        items: req_str_vec(map, "items")?,
        alias: req_opt_str(map, "alias")?,
        is_wildcard: req_bool(map, "is_wildcard")?,
        is_relative: req_bool(map, "is_relative")?,
        span: decode_span(map.get("span")?)?,
    })
}

fn encode_type_def(ty: &UirTypeDef) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    obj.insert("name".to_owned(), JsonValue::Str(ty.name.clone()));
    obj.insert(
        "qualified_name".to_owned(),
        JsonValue::Str(ty.qualified_name.clone()),
    );
    obj.insert("sym_id".to_owned(), u32_to_json(ty.sym_id.0));
    obj.insert("kind".to_owned(), JsonValue::Str(ty.kind.clone()));
    obj.insert("bases".to_owned(), encode_str_vec(&ty.bases));
    obj.insert("fields".to_owned(), encode_str_vec(&ty.fields));
    obj.insert("methods".to_owned(), encode_str_vec(&ty.methods));
    obj.insert("decorators".to_owned(), encode_str_vec(&ty.decorators));
    obj.insert("is_public".to_owned(), JsonValue::Bool(ty.is_public));
    obj.insert("span".to_owned(), encode_span(&ty.span)?);
    Ok(JsonValue::Object(obj))
}

fn decode_type_def(val: &JsonValue) -> Option<UirTypeDef> {
    let map = val.as_object()?;
    Some(UirTypeDef {
        name: req_str(map, "name")?,
        qualified_name: req_str(map, "qualified_name")?,
        sym_id: SymId(req_u32(map, "sym_id")?),
        kind: req_str(map, "kind")?,
        bases: req_str_vec(map, "bases")?,
        fields: req_str_vec(map, "fields")?,
        methods: req_str_vec(map, "methods")?,
        decorators: req_str_vec(map, "decorators")?,
        is_public: req_bool(map, "is_public")?,
        span: decode_span(map.get("span")?)?,
    })
}

fn encode_type_kind(kind: &TypeKind) -> JsonValue {
    let mut obj = BTreeMap::new();
    match kind {
        TypeKind::Named(v) => {
            obj.insert("tag".to_owned(), JsonValue::Str("named".to_owned()));
            obj.insert("value".to_owned(), JsonValue::Str(v.clone()));
        }
        TypeKind::Optional(v) => {
            obj.insert("tag".to_owned(), JsonValue::Str("optional".to_owned()));
            obj.insert("value".to_owned(), JsonValue::Str(v.clone()));
        }
        TypeKind::Result(v) => {
            obj.insert("tag".to_owned(), JsonValue::Str("result".to_owned()));
            obj.insert("value".to_owned(), JsonValue::Str(v.clone()));
        }
        TypeKind::Collection(v) => {
            obj.insert("tag".to_owned(), JsonValue::Str("collection".to_owned()));
            obj.insert("value".to_owned(), JsonValue::Str(v.clone()));
        }
        TypeKind::Tuple(items) => {
            obj.insert("tag".to_owned(), JsonValue::Str("tuple".to_owned()));
            obj.insert("values".to_owned(), encode_str_vec(items));
        }
        TypeKind::Primitive(v) => {
            obj.insert("tag".to_owned(), JsonValue::Str("primitive".to_owned()));
            obj.insert("value".to_owned(), JsonValue::Str(v.clone()));
        }
        TypeKind::Reference { mutable, target } => {
            obj.insert("tag".to_owned(), JsonValue::Str("reference".to_owned()));
            obj.insert("mutable".to_owned(), JsonValue::Bool(*mutable));
            obj.insert("target".to_owned(), JsonValue::Str(target.clone()));
        }
        TypeKind::Unknown => {
            obj.insert("tag".to_owned(), JsonValue::Str("unknown".to_owned()));
        }
    }
    JsonValue::Object(obj)
}

fn decode_type_kind(val: &JsonValue) -> Option<TypeKind> {
    let map = val.as_object()?;
    match req_str(map, "tag")?.as_str() {
        "named" => Some(TypeKind::Named(req_str(map, "value")?)),
        "optional" => Some(TypeKind::Optional(req_str(map, "value")?)),
        "result" => Some(TypeKind::Result(req_str(map, "value")?)),
        "collection" => Some(TypeKind::Collection(req_str(map, "value")?)),
        "tuple" => Some(TypeKind::Tuple(req_str_vec(map, "values")?)),
        "primitive" => Some(TypeKind::Primitive(req_str(map, "value")?)),
        "reference" => Some(TypeKind::Reference {
            mutable: req_bool(map, "mutable")?,
            target: req_str(map, "target")?,
        }),
        "unknown" => Some(TypeKind::Unknown),
        _ => None,
    }
}

fn encode_opt_type_kind(opt: &Option<TypeKind>) -> JsonValue {
    match opt {
        Some(tk) => encode_type_kind(tk),
        None => JsonValue::Null,
    }
}

fn decode_opt_type_kind(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<Option<TypeKind>> {
    match map.get(key)? {
        JsonValue::Null => Some(None),
        other => decode_type_kind(other).map(Some),
    }
}

fn encode_param(param: &UirParam) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    obj.insert("name".to_owned(), JsonValue::Str(param.name.clone()));
    obj.insert(
        "type_hint".to_owned(),
        encode_opt_type_kind(&param.type_hint),
    );
    obj.insert(
        "default_value".to_owned(),
        encode_opt_str(&param.default_value),
    );
    obj.insert("is_mut".to_owned(), JsonValue::Bool(param.is_mut));
    obj.insert("is_self".to_owned(), JsonValue::Bool(param.is_self));
    obj.insert("is_variadic".to_owned(), JsonValue::Bool(param.is_variadic));
    obj.insert("span".to_owned(), encode_span(&param.span)?);
    Ok(JsonValue::Object(obj))
}

fn decode_param(val: &JsonValue) -> Option<UirParam> {
    let map = val.as_object()?;
    Some(UirParam {
        name: req_str(map, "name")?,
        type_hint: decode_opt_type_kind(map, "type_hint")?,
        default_value: req_opt_str(map, "default_value")?,
        is_mut: req_bool(map, "is_mut")?,
        is_self: req_bool(map, "is_self")?,
        is_variadic: req_bool(map, "is_variadic")?,
        span: decode_span(map.get("span")?)?,
    })
}

fn encode_function(func: &UirFunction) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    obj.insert("name".to_owned(), JsonValue::Str(func.name.clone()));
    obj.insert(
        "qualified_name".to_owned(),
        JsonValue::Str(func.qualified_name.clone()),
    );
    obj.insert("sym_id".to_owned(), u32_to_json(func.sym_id.0));
    obj.insert("file".to_owned(), JsonValue::Str(func.file.clone()));
    obj.insert(
        "language".to_owned(),
        JsonValue::Str(func.language.as_str().to_owned()),
    );
    obj.insert("span".to_owned(), encode_span(&func.span)?);
    obj.insert("params".to_owned(), encode_vec(&func.params, encode_param)?);
    obj.insert(
        "return_type".to_owned(),
        encode_opt_type_kind(&func.return_type),
    );
    obj.insert("is_async".to_owned(), JsonValue::Bool(func.is_async));
    obj.insert("is_public".to_owned(), JsonValue::Bool(func.is_public));
    obj.insert("is_test".to_owned(), JsonValue::Bool(func.is_test));
    obj.insert("is_method".to_owned(), JsonValue::Bool(func.is_method));
    obj.insert("parent_type".to_owned(), encode_opt_str(&func.parent_type));
    obj.insert("decorators".to_owned(), encode_str_vec(&func.decorators));
    obj.insert(
        "cognitive_complexity".to_owned(),
        u32_to_json(func.cognitive_complexity),
    );
    obj.insert(
        "cyclomatic_complexity".to_owned(),
        u32_to_json(func.cyclomatic_complexity),
    );
    obj.insert(
        "max_nesting_depth".to_owned(),
        u32_to_json(func.max_nesting_depth),
    );
    obj.insert("sloc".to_owned(), usize_to_json(func.sloc)?);
    obj.insert("op_start".to_owned(), usize_to_json(func.op_start)?);
    obj.insert("op_end".to_owned(), usize_to_json(func.op_end)?);
    obj.insert(
        "has_docstring".to_owned(),
        JsonValue::Bool(func.has_docstring),
    );
    obj.insert(
        "body_hash".to_owned(),
        JsonValue::Str(func.body_hash.clone()),
    );
    Ok(JsonValue::Object(obj))
}

fn decode_function(val: &JsonValue) -> Option<UirFunction> {
    let map = val.as_object()?;
    Some(UirFunction {
        name: req_str(map, "name")?,
        qualified_name: req_str(map, "qualified_name")?,
        sym_id: SymId(req_u32(map, "sym_id")?),
        file: req_str(map, "file")?,
        language: decode_language(&req_str(map, "language")?)?,
        span: decode_span(map.get("span")?)?,
        params: req_vec(map, "params", decode_param)?,
        return_type: decode_opt_type_kind(map, "return_type")?,
        is_async: req_bool(map, "is_async")?,
        is_public: req_bool(map, "is_public")?,
        is_test: req_bool(map, "is_test")?,
        is_method: req_bool(map, "is_method")?,
        parent_type: req_opt_str(map, "parent_type")?,
        decorators: req_str_vec(map, "decorators")?,
        cognitive_complexity: req_u32(map, "cognitive_complexity")?,
        cyclomatic_complexity: req_u32(map, "cyclomatic_complexity")?,
        max_nesting_depth: req_u32(map, "max_nesting_depth")?,
        sloc: req_usize(map, "sloc")?,
        op_start: req_usize(map, "op_start")?,
        op_end: req_usize(map, "op_end")?,
        has_docstring: req_bool(map, "has_docstring")?,
        body_hash: req_str(map, "body_hash")?,
    })
}

fn encode_token(tok: &NormalizedToken) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    obj.insert("token".to_owned(), JsonValue::Str(tok.token.clone()));
    obj.insert("span".to_owned(), encode_span(&tok.span)?);
    Ok(JsonValue::Object(obj))
}

fn decode_token(val: &JsonValue) -> Option<NormalizedToken> {
    let map = val.as_object()?;
    Some(NormalizedToken {
        token: req_str(map, "token")?,
        span: decode_span(map.get("span")?)?,
    })
}

fn encode_op(op: &UirOp) -> Result<JsonValue, String> {
    let mut obj = BTreeMap::new();
    // Use `"tag"` rather than `"op"` or `"kind"` to avoid colliding with variant fields.
    match op {
        UirOp::ScopeEnter {
            kind,
            depth,
            label,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("scope_enter".to_owned()));
            obj.insert("kind".to_owned(), JsonValue::Str(kind.as_str().to_owned()));
            obj.insert("depth".to_owned(), u32_to_json(*depth));
            obj.insert("label".to_owned(), encode_opt_str(label));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::ScopeExit { kind, depth, span } => {
            obj.insert("tag".to_owned(), JsonValue::Str("scope_exit".to_owned()));
            obj.insert("kind".to_owned(), JsonValue::Str(kind.as_str().to_owned()));
            obj.insert("depth".to_owned(), u32_to_json(*depth));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::Assign {
            target,
            value_expr,
            source_vars,
            is_decl,
            is_mut,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("assign".to_owned()));
            obj.insert("target".to_owned(), JsonValue::Str(target.clone()));
            obj.insert("value_expr".to_owned(), JsonValue::Str(value_expr.clone()));
            obj.insert("source_vars".to_owned(), encode_str_vec(source_vars));
            obj.insert("is_decl".to_owned(), JsonValue::Bool(*is_decl));
            obj.insert("is_mut".to_owned(), JsonValue::Bool(*is_mut));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::Call {
            callee,
            receiver,
            args,
            kwargs,
            result_var,
            is_method,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("call".to_owned()));
            obj.insert("callee".to_owned(), JsonValue::Str(callee.clone()));
            obj.insert("receiver".to_owned(), encode_opt_str(receiver));
            obj.insert("args".to_owned(), encode_str_vec(args));
            let kw_json = kwargs
                .iter()
                .map(|(k, v)| {
                    JsonValue::Array(vec![JsonValue::Str(k.clone()), JsonValue::Str(v.clone())])
                })
                .collect();
            obj.insert("kwargs".to_owned(), JsonValue::Array(kw_json));
            obj.insert("result_var".to_owned(), encode_opt_str(result_var));
            obj.insert("is_method".to_owned(), JsonValue::Bool(*is_method));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::Return { expr, span } => {
            obj.insert("tag".to_owned(), JsonValue::Str("return".to_owned()));
            obj.insert("expr".to_owned(), encode_opt_str(expr));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::Raise {
            exception_type,
            expr,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("raise".to_owned()));
            obj.insert("exception_type".to_owned(), encode_opt_str(exception_type));
            obj.insert("expr".to_owned(), encode_opt_str(expr));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::Await {
            expr,
            result_var,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("await".to_owned()));
            obj.insert("expr".to_owned(), JsonValue::Str(expr.clone()));
            obj.insert("result_var".to_owned(), encode_opt_str(result_var));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::LockAcquire {
            target,
            lock_kind,
            guard_var,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("lock_acquire".to_owned()));
            obj.insert("target".to_owned(), JsonValue::Str(target.clone()));
            obj.insert("lock_kind".to_owned(), JsonValue::Str(lock_kind.clone()));
            obj.insert("guard_var".to_owned(), encode_opt_str(guard_var));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::LockRelease { target, span } => {
            obj.insert("tag".to_owned(), JsonValue::Str("lock_release".to_owned()));
            obj.insert("target".to_owned(), JsonValue::Str(target.clone()));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::ResourceAcquire {
            target,
            kind,
            var,
            scoped,
            span,
        } => {
            obj.insert(
                "tag".to_owned(),
                JsonValue::Str("resource_acquire".to_owned()),
            );
            obj.insert("target".to_owned(), JsonValue::Str(target.clone()));
            obj.insert("kind".to_owned(), JsonValue::Str(kind.clone()));
            obj.insert("var".to_owned(), encode_opt_str(var));
            obj.insert("scoped".to_owned(), JsonValue::Bool(*scoped));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::ResourceRelease { target, span } => {
            obj.insert(
                "tag".to_owned(),
                JsonValue::Str("resource_release".to_owned()),
            );
            obj.insert("target".to_owned(), JsonValue::Str(target.clone()));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::BinOp {
            op,
            lhs,
            rhs,
            result_var,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("bin_op".to_owned()));
            obj.insert("op".to_owned(), JsonValue::Str(op.clone()));
            obj.insert("lhs".to_owned(), JsonValue::Str(lhs.clone()));
            obj.insert("rhs".to_owned(), JsonValue::Str(rhs.clone()));
            obj.insert("result_var".to_owned(), encode_opt_str(result_var));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::Index {
            target,
            index,
            result_var,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("index".to_owned()));
            obj.insert("target".to_owned(), JsonValue::Str(target.clone()));
            obj.insert("index".to_owned(), JsonValue::Str(index.clone()));
            obj.insert("result_var".to_owned(), encode_opt_str(result_var));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::BranchCond {
            kind,
            cond,
            is_guard,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("branch_cond".to_owned()));
            obj.insert("kind".to_owned(), JsonValue::Str(kind.clone()));
            obj.insert("cond".to_owned(), JsonValue::Str(cond.clone()));
            obj.insert("is_guard".to_owned(), JsonValue::Bool(*is_guard));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::Compare { op, lhs, rhs, span } => {
            obj.insert("tag".to_owned(), JsonValue::Str("compare".to_owned()));
            obj.insert("op".to_owned(), JsonValue::Str(op.clone()));
            obj.insert("lhs".to_owned(), JsonValue::Str(lhs.clone()));
            obj.insert("rhs".to_owned(), JsonValue::Str(rhs.clone()));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::UnwrapOrDeref { kind, target, span } => {
            obj.insert(
                "tag".to_owned(),
                JsonValue::Str("unwrap_or_deref".to_owned()),
            );
            obj.insert("kind".to_owned(), JsonValue::Str(kind.clone()));
            obj.insert("target".to_owned(), JsonValue::Str(target.clone()));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::ExceptHandler {
            exception_types,
            binding,
            is_bare,
            is_swallowed,
            span,
        } => {
            obj.insert(
                "tag".to_owned(),
                JsonValue::Str("except_handler".to_owned()),
            );
            obj.insert(
                "exception_types".to_owned(),
                encode_str_vec(exception_types),
            );
            obj.insert("binding".to_owned(), encode_opt_str(binding));
            obj.insert("is_bare".to_owned(), JsonValue::Bool(*is_bare));
            obj.insert("is_swallowed".to_owned(), JsonValue::Bool(*is_swallowed));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::UnsafeOp { kind, detail, span } => {
            obj.insert("tag".to_owned(), JsonValue::Str("unsafe_op".to_owned()));
            obj.insert("kind".to_owned(), JsonValue::Str(kind.clone()));
            obj.insert("detail".to_owned(), JsonValue::Str(detail.clone()));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::GlobalMut { target, kind, span } => {
            obj.insert("tag".to_owned(), JsonValue::Str("global_mut".to_owned()));
            obj.insert("target".to_owned(), JsonValue::Str(target.clone()));
            obj.insert("kind".to_owned(), JsonValue::Str(kind.clone()));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::SpawnTask {
            callee,
            detached,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("spawn_task".to_owned()));
            obj.insert("callee".to_owned(), JsonValue::Str(callee.clone()));
            obj.insert("detached".to_owned(), JsonValue::Bool(*detached));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::Assert {
            cond,
            message,
            is_test_assert,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("assert".to_owned()));
            obj.insert("cond".to_owned(), JsonValue::Str(cond.clone()));
            obj.insert("message".to_owned(), encode_opt_str(message));
            obj.insert(
                "is_test_assert".to_owned(),
                JsonValue::Bool(*is_test_assert),
            );
            obj.insert("span".to_owned(), encode_span(span)?);
        }
        UirOp::Suppression { note } => {
            obj.insert("tag".to_owned(), JsonValue::Str("suppression".to_owned()));
            obj.insert("note".to_owned(), encode_suppression(note)?);
        }
        UirOp::StringLit {
            value,
            is_format,
            is_raw,
            span,
        } => {
            obj.insert("tag".to_owned(), JsonValue::Str("string_lit".to_owned()));
            obj.insert("value".to_owned(), JsonValue::Str(value.clone()));
            obj.insert("is_format".to_owned(), JsonValue::Bool(*is_format));
            obj.insert("is_raw".to_owned(), JsonValue::Bool(*is_raw));
            obj.insert("span".to_owned(), encode_span(span)?);
        }
    }
    Ok(JsonValue::Object(obj))
}

fn decode_op(val: &JsonValue) -> Option<UirOp> {
    let map = val.as_object()?;
    match req_str(map, "tag")?.as_str() {
        "scope_enter" => Some(UirOp::ScopeEnter {
            kind: decode_scope_kind(&req_str(map, "kind")?)?,
            depth: req_u32(map, "depth")?,
            label: req_opt_str(map, "label")?,
            span: decode_span(map.get("span")?)?,
        }),
        "scope_exit" => Some(UirOp::ScopeExit {
            kind: decode_scope_kind(&req_str(map, "kind")?)?,
            depth: req_u32(map, "depth")?,
            span: decode_span(map.get("span")?)?,
        }),
        "assign" => Some(UirOp::Assign {
            target: req_str(map, "target")?,
            value_expr: req_str(map, "value_expr")?,
            source_vars: req_str_vec(map, "source_vars")?,
            is_decl: req_bool(map, "is_decl")?,
            is_mut: req_bool(map, "is_mut")?,
            span: decode_span(map.get("span")?)?,
        }),
        "call" => {
            let kw_items = map.get("kwargs")?.as_array()?;
            let mut kwargs = Vec::with_capacity(kw_items.len());
            for pair in kw_items {
                let arr = pair.as_array()?;
                if arr.len() != 2 {
                    return None;
                }
                kwargs.push((arr[0].as_str()?.to_owned(), arr[1].as_str()?.to_owned()));
            }
            Some(UirOp::Call {
                callee: req_str(map, "callee")?,
                receiver: req_opt_str(map, "receiver")?,
                args: req_str_vec(map, "args")?,
                kwargs,
                result_var: req_opt_str(map, "result_var")?,
                is_method: req_bool(map, "is_method")?,
                span: decode_span(map.get("span")?)?,
            })
        }
        "return" => Some(UirOp::Return {
            expr: req_opt_str(map, "expr")?,
            span: decode_span(map.get("span")?)?,
        }),
        "raise" => Some(UirOp::Raise {
            exception_type: req_opt_str(map, "exception_type")?,
            expr: req_opt_str(map, "expr")?,
            span: decode_span(map.get("span")?)?,
        }),
        "await" => Some(UirOp::Await {
            expr: req_str(map, "expr")?,
            result_var: req_opt_str(map, "result_var")?,
            span: decode_span(map.get("span")?)?,
        }),
        "lock_acquire" => Some(UirOp::LockAcquire {
            target: req_str(map, "target")?,
            lock_kind: req_str(map, "lock_kind")?,
            guard_var: req_opt_str(map, "guard_var")?,
            span: decode_span(map.get("span")?)?,
        }),
        "lock_release" => Some(UirOp::LockRelease {
            target: req_str(map, "target")?,
            span: decode_span(map.get("span")?)?,
        }),
        "resource_acquire" => Some(UirOp::ResourceAcquire {
            target: req_str(map, "target")?,
            kind: req_str(map, "kind")?,
            var: req_opt_str(map, "var")?,
            scoped: req_bool(map, "scoped")?,
            span: decode_span(map.get("span")?)?,
        }),
        "resource_release" => Some(UirOp::ResourceRelease {
            target: req_str(map, "target")?,
            span: decode_span(map.get("span")?)?,
        }),
        "bin_op" => Some(UirOp::BinOp {
            op: req_str(map, "op")?,
            lhs: req_str(map, "lhs")?,
            rhs: req_str(map, "rhs")?,
            result_var: req_opt_str(map, "result_var")?,
            span: decode_span(map.get("span")?)?,
        }),
        "index" => Some(UirOp::Index {
            target: req_str(map, "target")?,
            index: req_str(map, "index")?,
            result_var: req_opt_str(map, "result_var")?,
            span: decode_span(map.get("span")?)?,
        }),
        "branch_cond" => Some(UirOp::BranchCond {
            kind: req_str(map, "kind")?,
            cond: req_str(map, "cond")?,
            is_guard: req_bool(map, "is_guard")?,
            span: decode_span(map.get("span")?)?,
        }),
        "compare" => Some(UirOp::Compare {
            op: req_str(map, "op")?,
            lhs: req_str(map, "lhs")?,
            rhs: req_str(map, "rhs")?,
            span: decode_span(map.get("span")?)?,
        }),
        "unwrap_or_deref" => Some(UirOp::UnwrapOrDeref {
            kind: req_str(map, "kind")?,
            target: req_str(map, "target")?,
            span: decode_span(map.get("span")?)?,
        }),
        "except_handler" => Some(UirOp::ExceptHandler {
            exception_types: req_str_vec(map, "exception_types")?,
            binding: req_opt_str(map, "binding")?,
            is_bare: req_bool(map, "is_bare")?,
            is_swallowed: req_bool(map, "is_swallowed")?,
            span: decode_span(map.get("span")?)?,
        }),
        "unsafe_op" => Some(UirOp::UnsafeOp {
            kind: req_str(map, "kind")?,
            detail: req_str(map, "detail")?,
            span: decode_span(map.get("span")?)?,
        }),
        "global_mut" => Some(UirOp::GlobalMut {
            target: req_str(map, "target")?,
            kind: req_str(map, "kind")?,
            span: decode_span(map.get("span")?)?,
        }),
        "spawn_task" => Some(UirOp::SpawnTask {
            callee: req_str(map, "callee")?,
            detached: req_bool(map, "detached")?,
            span: decode_span(map.get("span")?)?,
        }),
        "assert" => Some(UirOp::Assert {
            cond: req_str(map, "cond")?,
            message: req_opt_str(map, "message")?,
            is_test_assert: req_bool(map, "is_test_assert")?,
            span: decode_span(map.get("span")?)?,
        }),
        "suppression" => Some(UirOp::Suppression {
            note: decode_suppression(map.get("note")?)?,
        }),
        "string_lit" => Some(UirOp::StringLit {
            value: req_str(map, "value")?,
            is_format: req_bool(map, "is_format")?,
            is_raw: req_bool(map, "is_raw")?,
            span: decode_span(map.get("span")?)?,
        }),
        _ => None,
    }
}

fn decode_language(s: &str) -> Option<Language> {
    match s {
        "rust" => Some(Language::Rust),
        "python" => Some(Language::Python),
        _ => None,
    }
}

fn decode_severity(s: &str) -> Option<Severity> {
    match s {
        "info" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn decode_scope_kind(s: &str) -> Option<ScopeKind> {
    match s {
        "module" => Some(ScopeKind::Module),
        "function" => Some(ScopeKind::Function),
        "class" => Some(ScopeKind::Class),
        "struct" => Some(ScopeKind::Struct),
        "impl" => Some(ScopeKind::Impl),
        "trait" => Some(ScopeKind::Trait),
        "block" => Some(ScopeKind::Block),
        "if" => Some(ScopeKind::If),
        "else" => Some(ScopeKind::Else),
        "loop" => Some(ScopeKind::Loop),
        "match" => Some(ScopeKind::Match),
        "try" => Some(ScopeKind::Try),
        "except" => Some(ScopeKind::Except),
        "finally" => Some(ScopeKind::Finally),
        "with" => Some(ScopeKind::With),
        "unsafe" => Some(ScopeKind::Unsafe),
        "closure" => Some(ScopeKind::Closure),
        _ => None,
    }
}

fn u32_to_json(v: u32) -> JsonValue {
    JsonValue::Int(i64::from(v))
}

fn usize_to_json(v: usize) -> Result<JsonValue, String> {
    i64::try_from(v)
        .map(JsonValue::Int)
        .map_err(|_| format!("integer value {v} exceeds RFC 8259 signed 64-bit cache range"))
}

fn encode_opt_str(opt: &Option<String>) -> JsonValue {
    match opt {
        Some(s) => JsonValue::Str(s.clone()),
        None => JsonValue::Null,
    }
}

fn encode_str_vec(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::Str).collect())
}

fn encode_vec<T>(
    items: &[T],
    f: impl Fn(&T) -> Result<JsonValue, String>,
) -> Result<JsonValue, String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(f(item)?);
    }
    Ok(JsonValue::Array(out))
}

fn req_str(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<String> {
    map.get(key)?.as_str().map(str::to_owned)
}

fn req_opt_str(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<Option<String>> {
    match map.get(key)? {
        JsonValue::Null => Some(None),
        JsonValue::Str(s) => Some(Some(s.clone())),
        _ => None,
    }
}

fn req_bool(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<bool> {
    map.get(key)?.as_bool()
}

fn req_u32(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<u32> {
    u32::try_from(map.get(key)?.as_u64()?).ok()
}

fn req_usize(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<usize> {
    usize::try_from(map.get(key)?.as_u64()?).ok()
}

fn req_str_vec(map: &BTreeMap<String, JsonValue>, key: &str) -> Option<Vec<String>> {
    let items = map.get(key)?.as_array()?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(item.as_str()?.to_owned());
    }
    Some(out)
}

fn req_vec<T>(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    f: impl Fn(&JsonValue) -> Option<T>,
) -> Option<Vec<T>> {
    let items = map.get(key)?.as_array()?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(f(item)?);
    }
    Some(out)
}
