//! Pure JSON-RPC 2.0 MCP protocol state machine for `undocy-review-mcp`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ur_core::{JsonValue, RedactionConfig, parse_json, to_json_string};
use ur_redact::redact_text;

use crate::CRATE_VERSION;
use crate::codec::obj;
use crate::tools::{CallOutcome, call_tool, list_tools_json};

/// Default MCP protocol version advertised by this server.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// Supported MCP protocol versions echoed during `initialize`.
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

/// MCP server identifier advertised in `initialize`.
pub const SERVER_NAME: &str = "undocy-review-mcp";

/// JSON-RPC 2.0 standard error codes.
pub const ERR_PARSE: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;

/// Pure-Rust, read-only MCP server handling JSON-RPC 2.0 messages.
#[derive(Clone, Debug)]
pub struct McpServer {
    default_workspace_home: Option<PathBuf>,
    redaction_cfg: RedactionConfig,
    initialized: bool,
}

impl McpServer {
    /// Creates a new server configured with an optional fallback workspace root.
    #[must_use]
    pub fn new(default_workspace_home: Option<PathBuf>) -> Self {
        Self {
            default_workspace_home,
            redaction_cfg: RedactionConfig::default(),
            initialized: false,
        }
    }

    /// Creates a new server reading `UNDOCY_WORKSPACE_HOME` from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        let home = std::env::var_os("UNDOCY_WORKSPACE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self::new(home)
    }

    /// Overrides the secret redaction configuration applied to all tool responses.
    #[must_use]
    pub fn with_redaction_config(mut self, cfg: RedactionConfig) -> Self {
        self.redaction_cfg = cfg;
        self
    }

    /// Returns whether an `initialize` request has been processed.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    fn err(&self, id: JsonValue, code: i64, message: &str) -> String {
        let safe_msg = redact_text(message, &self.redaction_cfg).text;
        jsonrpc_error(id, code, &safe_msg)
    }

    /// Processes a single raw JSON-RPC 2.0 message string.
    ///
    /// Returns `None` for notifications (messages without an `"id"` field) so the
    /// transport sends no reply. Returns `Some(json)` for every request or parse/validation error.
    pub fn handle_raw_message(&mut self, raw: &str) -> Option<String> {
        let parsed = match parse_json(raw) {
            Ok(val) => val,
            Err(err) => {
                return Some(self.err(JsonValue::Null, ERR_PARSE, &format!("Parse error: {err}")));
            }
        };

        let Some(map) = parsed.as_object() else {
            return Some(self.err(
                JsonValue::Null,
                ERR_INVALID_REQUEST,
                "Invalid Request: expected a JSON object",
            ));
        };

        let has_id = map.contains_key("id");
        let id = match map.get("id") {
            None => JsonValue::Null,
            Some(v @ (JsonValue::Str(_) | JsonValue::Int(_))) => v.clone(),
            Some(JsonValue::Null) => {
                return Some(self.err(
                    JsonValue::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: 'id' must not be null",
                ));
            }
            Some(_) => {
                return Some(self.err(
                    JsonValue::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: 'id' must be a string or integer",
                ));
            }
        };

        let jsonrpc_ok = matches!(map.get("jsonrpc"), Some(JsonValue::Str(v)) if v == "2.0");
        let method = match map.get("method") {
            Some(JsonValue::Str(m)) if !m.is_empty() => m.clone(),
            _ => {
                if !has_id {
                    return None;
                }
                return Some(self.err(
                    id,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: missing or invalid 'method'",
                ));
            }
        };

        if !jsonrpc_ok {
            if !has_id {
                return None;
            }
            return Some(self.err(
                id,
                ERR_INVALID_REQUEST,
                "Invalid Request: 'jsonrpc' must equal \"2.0\"",
            ));
        }

        // JSON-RPC 2.0 notifications omit "id" and must never receive a response.
        if !has_id {
            return None;
        }

        let params = map.get("params");
        let response = match method.as_str() {
            "initialize" => self.handle_initialize(id, params),
            "ping" => jsonrpc_result(id, JsonValue::Object(BTreeMap::new())),
            "tools/list" => self.handle_tools_list(id, params),
            "tools/call" => self.handle_tools_call(id, params),
            other => self.err(
                id,
                ERR_METHOD_NOT_FOUND,
                &format!("Method not found: '{other}'"),
            ),
        };

        Some(response)
    }

    fn handle_initialize(&mut self, id: JsonValue, params: Option<&JsonValue>) -> String {
        let requested_version = match params {
            None => None,
            Some(JsonValue::Object(map)) => match map.get("protocolVersion") {
                None => None,
                Some(JsonValue::Str(v)) => Some(v.as_str()),
                Some(_) => {
                    return self.err(
                        id,
                        ERR_INVALID_PARAMS,
                        "Invalid params: 'protocolVersion' must be a string",
                    );
                }
            },
            Some(_) => {
                return self.err(
                    id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'initialize' params must be an object",
                );
            }
        };

        let negotiated_version = requested_version
            .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
            .unwrap_or(DEFAULT_PROTOCOL_VERSION);

        self.initialized = true;

        let result = obj([
            (
                "protocolVersion",
                JsonValue::Str(negotiated_version.to_owned()),
            ),
            (
                "capabilities",
                obj([("tools", obj([("listChanged", JsonValue::Bool(false))]))]),
            ),
            (
                "serverInfo",
                obj([
                    ("name", JsonValue::Str(SERVER_NAME.to_owned())),
                    ("version", JsonValue::Str(CRATE_VERSION.to_owned())),
                ]),
            ),
        ]);
        jsonrpc_result(id, result)
    }

    fn handle_tools_list(&self, id: JsonValue, params: Option<&JsonValue>) -> String {
        if let Some(p) = params {
            let Some(map) = p.as_object() else {
                return self.err(
                    id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'tools/list' params must be an object",
                );
            };
            for key in map.keys() {
                if key != "cursor" {
                    return self.err(
                        id,
                        ERR_INVALID_PARAMS,
                        &format!("Invalid params: unexpected key '{key}' in tools/list"),
                    );
                }
            }
            if let Some(cursor) = map.get("cursor")
                && !matches!(cursor, JsonValue::Str(_) | JsonValue::Null)
            {
                return self.err(
                    id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'cursor' must be a string or null",
                );
            }
        }

        jsonrpc_result(id, obj([("tools", list_tools_json())]))
    }

    fn handle_tools_call(&self, id: JsonValue, params: Option<&JsonValue>) -> String {
        let Some(JsonValue::Object(map)) = params else {
            return self.err(
                id,
                ERR_INVALID_PARAMS,
                "Invalid params: 'tools/call' requires an object with 'name'",
            );
        };

        for key in map.keys() {
            if !matches!(key.as_str(), "name" | "arguments" | "_meta") {
                return self.err(
                    id,
                    ERR_INVALID_PARAMS,
                    &format!("Invalid params: unexpected key '{key}' in tools/call"),
                );
            }
        }

        let Some(JsonValue::Str(name)) = map.get("name") else {
            return self.err(
                id,
                ERR_INVALID_PARAMS,
                "Invalid params: missing string field 'name'",
            );
        };

        if let Some(meta) = map.get("_meta")
            && !matches!(meta, JsonValue::Object(_))
        {
            return self.err(
                id,
                ERR_INVALID_PARAMS,
                "Invalid params: '_meta' must be an object",
            );
        }

        let empty_args = BTreeMap::new();
        let args = match map.get("arguments") {
            None => &empty_args,
            Some(JsonValue::Object(arg_map)) => arg_map,
            Some(_) => {
                return self.err(
                    id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'arguments' must be an object",
                );
            }
        };

        match call_tool(
            name,
            args,
            self.default_workspace_home.as_deref(),
            &self.redaction_cfg,
        ) {
            CallOutcome::Content {
                redacted_json,
                is_error,
            } => {
                let result = obj([
                    (
                        "content",
                        JsonValue::Array(vec![obj([
                            ("type", JsonValue::Str("text".to_owned())),
                            ("text", JsonValue::Str(redacted_json)),
                        ])]),
                    ),
                    ("isError", JsonValue::Bool(is_error)),
                ]);
                jsonrpc_result(id, result)
            }
            CallOutcome::InvalidParams(msg) => self.err(id, ERR_INVALID_PARAMS, &msg),
        }
    }
}

/// Formats a JSON-RPC 2.0 success response.
pub(crate) fn jsonrpc_result(id: JsonValue, result: JsonValue) -> String {
    let payload = obj([
        ("jsonrpc", JsonValue::Str("2.0".to_owned())),
        ("id", id),
        ("result", result),
    ]);
    to_json_string(&payload)
}

/// Formats a JSON-RPC 2.0 error response.
pub(crate) fn jsonrpc_error(id: JsonValue, code: i64, message: &str) -> String {
    let err_obj = obj([
        ("code", JsonValue::Int(code)),
        ("message", JsonValue::Str(message.to_owned())),
    ]);
    let payload = obj([
        ("jsonrpc", JsonValue::Str("2.0".to_owned())),
        ("id", id),
        ("error", err_obj),
    ]);
    to_json_string(&payload)
}

/// Formats a JSON-RPC 2.0 error response with `"id": null` for framing-level errors.
pub(crate) fn jsonrpc_error_raw(code: i64, message: &str) -> String {
    jsonrpc_error(JsonValue::Null, code, message)
}
