//! Strict pure-Rust RFC 8259 JSON parser and deterministic serializer.
//!
//! Both parsing and serialization use explicit heap stacks rather than call-stack
//! recursion, and objects store entries in [`BTreeMap`] for reproducible output.

use std::collections::BTreeMap;
use std::fmt;

/// Maximum container nesting depth permitted by [`parse_json`].
pub const MAX_JSON_DEPTH: usize = 128;

/// Error returned when parsing invalid or unsupported JSON input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsonError {
    pub message: String,
    pub position: usize,
}

impl JsonError {
    fn new(message: impl Into<String>, position: usize) -> Self {
        Self {
            message: message.into(),
            position,
        }
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON error at byte {}: {}", self.position, self.message)
    }
}

impl std::error::Error for JsonError {}

/// Dynamically typed JSON value using deterministic [`BTreeMap`] objects.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Returns the inner string slice if this value is [`JsonValue::Str`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the inner integer if this value is [`JsonValue::Int`].
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the inner non-negative integer as `u64` if this value is [`JsonValue::Int`].
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) if *n >= 0 => Some(*n as u64),
            _ => None,
        }
    }

    /// Returns the value as `f64` for both [`JsonValue::Float`] and [`JsonValue::Int`].
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(f) => Some(*f),
            Self::Int(n) => Some(*n as f64),
            _ => None,
        }
    }

    /// Returns the inner boolean if this value is [`JsonValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the inner slice if this value is [`JsonValue::Array`].
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the inner ordered map if this value is [`JsonValue::Object`].
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Looks up `key` if this value is [`JsonValue::Object`].
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }
}

enum Container {
    Array(Vec<JsonValue>),
    Object {
        map: BTreeMap<String, JsonValue>,
        pending_key: Option<String>,
    },
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Expect {
    Value,
    ArrayFirstOrEnd,
    ArrayCommaOrEnd,
    ObjectFirstKeyOrEnd,
    ObjectKey,
    ObjectColon,
    ObjectCommaOrEnd,
    Done,
}

/// Parses a strict RFC 8259 JSON document using an explicit heap stack.
///
/// Enforces [`MAX_JSON_DEPTH`], strict UTF-16 surrogate-pair decoding, rejection
/// of raw control characters, strict number syntax (no leading zeros, finite
/// floats only), no trailing commas, and no trailing non-whitespace bytes.
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<Container> = Vec::new();
    let mut expect = Expect::Value;
    let mut root: Option<JsonValue> = None;

    loop {
        skip_ws(bytes, &mut pos);

        match expect {
            Expect::Done => {
                if pos != bytes.len() {
                    return Err(JsonError::new("trailing content after JSON value", pos));
                }
                return root.ok_or_else(|| JsonError::new("empty JSON input", pos));
            }
            Expect::ArrayCommaOrEnd => {
                let Some(&b) = bytes.get(pos) else {
                    return Err(JsonError::new("unterminated JSON array", pos));
                };
                match b {
                    b',' => {
                        pos += 1;
                        expect = Expect::Value;
                    }
                    b']' => {
                        pos += 1;
                        let val = pop_array(&mut stack, pos)?;
                        attach_value(val, &mut stack, &mut root, &mut expect, pos)?;
                    }
                    _ => return Err(JsonError::new("expected ',' or ']' in array", pos)),
                }
            }
            Expect::ObjectCommaOrEnd => {
                let Some(&b) = bytes.get(pos) else {
                    return Err(JsonError::new("unterminated JSON object", pos));
                };
                match b {
                    b',' => {
                        pos += 1;
                        expect = Expect::ObjectKey;
                    }
                    b'}' => {
                        pos += 1;
                        let val = pop_object(&mut stack, pos)?;
                        attach_value(val, &mut stack, &mut root, &mut expect, pos)?;
                    }
                    _ => return Err(JsonError::new("expected ',' or '}' in object", pos)),
                }
            }
            Expect::ObjectColon => {
                let Some(&b) = bytes.get(pos) else {
                    return Err(JsonError::new("expected ':' after object key", pos));
                };
                if b != b':' {
                    return Err(JsonError::new("expected ':' after object key", pos));
                }
                pos += 1;
                expect = Expect::Value;
            }
            Expect::ObjectFirstKeyOrEnd => {
                let Some(&b) = bytes.get(pos) else {
                    return Err(JsonError::new("unterminated JSON object", pos));
                };
                if b == b'}' {
                    pos += 1;
                    let val = pop_object(&mut stack, pos)?;
                    attach_value(val, &mut stack, &mut root, &mut expect, pos)?;
                } else if b == b'"' {
                    let key = parse_string(input, &mut pos)?;
                    set_pending_key(&mut stack, key, pos)?;
                    expect = Expect::ObjectColon;
                } else {
                    return Err(JsonError::new("expected string key or '}' in object", pos));
                }
            }
            Expect::ObjectKey => {
                let Some(&b) = bytes.get(pos) else {
                    return Err(JsonError::new("expected string key in object", pos));
                };
                if b != b'"' {
                    return Err(JsonError::new("expected string key in object", pos));
                }
                let key = parse_string(input, &mut pos)?;
                set_pending_key(&mut stack, key, pos)?;
                expect = Expect::ObjectColon;
            }
            Expect::ArrayFirstOrEnd => {
                let Some(&b) = bytes.get(pos) else {
                    return Err(JsonError::new("unterminated JSON array", pos));
                };
                if b == b']' {
                    pos += 1;
                    let val = pop_array(&mut stack, pos)?;
                    attach_value(val, &mut stack, &mut root, &mut expect, pos)?;
                } else {
                    parse_value_into(input, &mut pos, &mut stack, &mut root, &mut expect)?;
                }
            }
            Expect::Value => {
                parse_value_into(input, &mut pos, &mut stack, &mut root, &mut expect)?;
            }
        }
    }
}

fn parse_value_into(
    input: &str,
    pos: &mut usize,
    stack: &mut Vec<Container>,
    root: &mut Option<JsonValue>,
    expect: &mut Expect,
) -> Result<(), JsonError> {
    let bytes = input.as_bytes();
    let Some(&b) = bytes.get(*pos) else {
        return Err(JsonError::new("unexpected end of JSON input", *pos));
    };

    match b {
        b'[' => {
            if stack.len() >= MAX_JSON_DEPTH {
                return Err(JsonError::new(
                    format!("maximum JSON nesting depth ({MAX_JSON_DEPTH}) exceeded"),
                    *pos,
                ));
            }
            *pos += 1;
            stack.push(Container::Array(Vec::new()));
            *expect = Expect::ArrayFirstOrEnd;
            Ok(())
        }
        b'{' => {
            if stack.len() >= MAX_JSON_DEPTH {
                return Err(JsonError::new(
                    format!("maximum JSON nesting depth ({MAX_JSON_DEPTH}) exceeded"),
                    *pos,
                ));
            }
            *pos += 1;
            stack.push(Container::Object {
                map: BTreeMap::new(),
                pending_key: None,
            });
            *expect = Expect::ObjectFirstKeyOrEnd;
            Ok(())
        }
        b'"' => {
            let s = parse_string(input, pos)?;
            attach_value(JsonValue::Str(s), stack, root, expect, *pos)
        }
        b't' => {
            consume_literal(bytes, pos, b"true")?;
            attach_value(JsonValue::Bool(true), stack, root, expect, *pos)
        }
        b'f' => {
            consume_literal(bytes, pos, b"false")?;
            attach_value(JsonValue::Bool(false), stack, root, expect, *pos)
        }
        b'n' => {
            consume_literal(bytes, pos, b"null")?;
            attach_value(JsonValue::Null, stack, root, expect, *pos)
        }
        b'-' | b'0'..=b'9' => {
            let num = parse_number(input, pos)?;
            attach_value(num, stack, root, expect, *pos)
        }
        _ => Err(JsonError::new(
            format!(
                "unexpected character '{}'",
                input[*pos..].chars().next().unwrap_or('?')
            ),
            *pos,
        )),
    }
}

fn attach_value(
    value: JsonValue,
    stack: &mut [Container],
    root: &mut Option<JsonValue>,
    expect: &mut Expect,
    pos: usize,
) -> Result<(), JsonError> {
    match stack.last_mut() {
        Some(Container::Array(items)) => {
            items.push(value);
            *expect = Expect::ArrayCommaOrEnd;
            Ok(())
        }
        Some(Container::Object { map, pending_key }) => {
            let key = pending_key
                .take()
                .ok_or_else(|| JsonError::new("internal parser error: missing object key", pos))?;
            map.insert(key, value);
            *expect = Expect::ObjectCommaOrEnd;
            Ok(())
        }
        None => {
            *root = Some(value);
            *expect = Expect::Done;
            Ok(())
        }
    }
}

fn pop_array(stack: &mut Vec<Container>, pos: usize) -> Result<JsonValue, JsonError> {
    match stack.pop() {
        Some(Container::Array(items)) => Ok(JsonValue::Array(items)),
        _ => Err(JsonError::new("mismatched closing ']'", pos)),
    }
}

fn pop_object(stack: &mut Vec<Container>, pos: usize) -> Result<JsonValue, JsonError> {
    match stack.pop() {
        Some(Container::Object {
            map,
            pending_key: None,
        }) => Ok(JsonValue::Object(map)),
        _ => Err(JsonError::new("mismatched closing '}'", pos)),
    }
}

fn set_pending_key(stack: &mut [Container], key: String, pos: usize) -> Result<(), JsonError> {
    match stack.last_mut() {
        Some(Container::Object { pending_key, .. }) => {
            *pending_key = Some(key);
            Ok(())
        }
        _ => Err(JsonError::new("unexpected object key outside object", pos)),
    }
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while let Some(&b) = bytes.get(*pos) {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        } else {
            break;
        }
    }
}

fn consume_literal(bytes: &[u8], pos: &mut usize, lit: &[u8]) -> Result<(), JsonError> {
    let end = pos.saturating_add(lit.len());
    if bytes.get(*pos..end) == Some(lit) {
        *pos = end;
        Ok(())
    } else {
        Err(JsonError::new(
            format!("expected literal '{}'", String::from_utf8_lossy(lit)),
            *pos,
        ))
    }
}

fn parse_string(input: &str, pos: &mut usize) -> Result<String, JsonError> {
    let bytes = input.as_bytes();
    if bytes.get(*pos) != Some(&b'"') {
        return Err(JsonError::new("expected opening '\"'", *pos));
    }
    *pos += 1;

    let mut out = String::new();
    let mut chunk_start = *pos;

    while let Some(&b) = bytes.get(*pos) {
        if b == b'"' {
            out.push_str(&input[chunk_start..*pos]);
            *pos += 1;
            return Ok(out);
        }
        if b < 0x20 {
            return Err(JsonError::new(
                format!("unescaped control character 0x{b:02x} in string"),
                *pos,
            ));
        }
        if b == b'\\' {
            out.push_str(&input[chunk_start..*pos]);
            *pos += 1;
            let Some(&esc) = bytes.get(*pos) else {
                return Err(JsonError::new("unterminated escape sequence", *pos));
            };
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0C'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let esc_pos = *pos - 1;
                    *pos += 1;
                    let code_unit = parse_hex4(bytes, pos)?;
                    if (0xD800..=0xDBFF).contains(&code_unit) {
                        // High surrogate must be immediately followed by a \uXXXX low surrogate.
                        if bytes.get(*pos..pos.saturating_add(2)) != Some(b"\\u") {
                            return Err(JsonError::new(
                                "lone high surrogate without trailing low surrogate",
                                esc_pos,
                            ));
                        }
                        *pos += 2;
                        let low = parse_hex4(bytes, pos)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(JsonError::new(
                                "invalid low surrogate in UTF-16 surrogate pair",
                                esc_pos,
                            ));
                        }
                        let scalar = 0x10000
                            + (u32::from(code_unit - 0xD800) << 10)
                            + u32::from(low - 0xDC00);
                        let ch = char::from_u32(scalar)
                            .ok_or_else(|| JsonError::new("invalid Unicode scalar", esc_pos))?;
                        out.push(ch);
                    } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                        return Err(JsonError::new("unexpected lone low surrogate", esc_pos));
                    } else {
                        let ch = char::from_u32(u32::from(code_unit))
                            .ok_or_else(|| JsonError::new("invalid Unicode escape", esc_pos))?;
                        out.push(ch);
                    }
                    chunk_start = *pos;
                    continue;
                }
                _ => {
                    return Err(JsonError::new("invalid escape sequence in string", *pos));
                }
            }
            *pos += 1;
            chunk_start = *pos;
        } else {
            *pos += 1;
        }
    }

    Err(JsonError::new("unterminated JSON string", *pos))
}

fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, JsonError> {
    let start = *pos;
    let slice = bytes
        .get(start..start.saturating_add(4))
        .ok_or_else(|| JsonError::new("incomplete \\uXXXX escape", start))?;
    let mut val = 0u16;
    for (idx, &b) in slice.iter().enumerate() {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => {
                return Err(JsonError::new(
                    "invalid hex digit in \\uXXXX escape",
                    start + idx,
                ));
            }
        };
        val = (val << 4) | digit;
    }
    *pos = start + 4;
    Ok(val)
}

fn parse_number(input: &str, pos: &mut usize) -> Result<JsonValue, JsonError> {
    let bytes = input.as_bytes();
    let start = *pos;

    if bytes.get(*pos) == Some(&b'-') {
        *pos += 1;
    }

    match bytes.get(*pos) {
        Some(b'0') => {
            *pos += 1;
            if matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                return Err(JsonError::new(
                    "leading zeros are not allowed in JSON numbers",
                    start,
                ));
            }
        }
        Some(b'1'..=b'9') => {
            *pos += 1;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
        }
        _ => return Err(JsonError::new("invalid JSON number", start)),
    }

    let mut is_float = false;
    if bytes.get(*pos) == Some(&b'.') {
        is_float = true;
        *pos += 1;
        let frac_start = *pos;
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
        if *pos == frac_start {
            return Err(JsonError::new("expected digit after decimal point", start));
        }
    }

    if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
        is_float = true;
        *pos += 1;
        if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        let exp_start = *pos;
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
        if *pos == exp_start {
            return Err(JsonError::new("expected digit in exponent", start));
        }
    }

    let slice = &input[start..*pos];
    if !is_float {
        if let Ok(n) = slice.parse::<i64>() {
            return Ok(JsonValue::Int(n));
        }
    }

    let f = slice
        .parse::<f64>()
        .map_err(|_| JsonError::new("failed to parse JSON number", start))?;
    if !f.is_finite() {
        return Err(JsonError::new("non-finite JSON number overflow", start));
    }
    Ok(JsonValue::Float(f))
}

/// Escapes a string's contents for embedding inside JSON double quotes (without outer quotes).
///
/// When `html_safe` is `true`, `<`, `>`, `&`, `\u{2028}`, and `\u{2029}` are also escaped
/// so serialized JSON can be safely embedded inside HTML `<script>` blocks.
pub fn escape_json_string(s: &str, html_safe: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' if html_safe => out.push_str("\\u003c"),
            '>' if html_safe => out.push_str("\\u003e"),
            '&' if html_safe => out.push_str("\\u0026"),
            '\u{2028}' if html_safe => out.push_str("\\u2028"),
            '\u{2029}' if html_safe => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Serializes a [`JsonValue`] to compact deterministic JSON.
///
/// Non-finite floats (`NaN`, `±Inf`) serialize as `null` per RFC 8259.
pub fn to_json_string(value: &JsonValue) -> String {
    serialize_iterative(value, false, false)
}

/// Serializes a [`JsonValue`] to 2-space-indented deterministic JSON.
///
/// Non-finite floats (`NaN`, `±Inf`) serialize as `null` per RFC 8259.
pub fn to_json_pretty(value: &JsonValue) -> String {
    serialize_iterative(value, true, false)
}

/// Serializes a [`JsonValue`] to compact deterministic HTML-safe JSON.
///
/// Escapes `<`, `>`, `&`, `\u2028`, and `\u2029` inside strings.
pub fn to_json_html_safe(value: &JsonValue) -> String {
    serialize_iterative(value, false, true)
}

enum SerTask<'a> {
    Value(&'a JsonValue, usize),
    Raw(&'static str),
    Indent(usize),
    Key(&'a str),
}

fn serialize_iterative(root: &JsonValue, pretty: bool, html_safe: bool) -> String {
    let mut out = String::new();
    let mut stack: Vec<SerTask<'_>> = vec![SerTask::Value(root, 0)];

    while let Some(task) = stack.pop() {
        match task {
            SerTask::Raw(s) => out.push_str(s),
            SerTask::Indent(depth) => {
                for _ in 0..depth {
                    out.push_str("  ");
                }
            }
            SerTask::Key(k) => {
                out.push('"');
                out.push_str(&escape_json_string(k, html_safe));
                out.push('"');
            }
            SerTask::Value(val, depth) => match val {
                JsonValue::Null => out.push_str("null"),
                JsonValue::Bool(true) => out.push_str("true"),
                JsonValue::Bool(false) => out.push_str("false"),
                JsonValue::Int(n) => {
                    use std::fmt::Write;
                    let _ = write!(out, "{n}");
                }
                JsonValue::Float(f) => {
                    if !f.is_finite() {
                        out.push_str("null");
                    } else {
                        let formatted = format!("{f}");
                        out.push_str(&formatted);
                        if !formatted.contains('.') && !formatted.contains(['e', 'E']) {
                            out.push_str(".0");
                        }
                    }
                }
                JsonValue::Str(s) => {
                    out.push('"');
                    out.push_str(&escape_json_string(s, html_safe));
                    out.push('"');
                }
                JsonValue::Array(items) => {
                    if items.is_empty() {
                        out.push_str("[]");
                    } else {
                        out.push('[');
                        if pretty {
                            stack.push(SerTask::Raw("]"));
                            stack.push(SerTask::Indent(depth));
                            stack.push(SerTask::Raw("\n"));
                        } else {
                            stack.push(SerTask::Raw("]"));
                        }
                        for (idx, item) in items.iter().enumerate().rev() {
                            if idx + 1 < items.len() {
                                stack.push(SerTask::Raw(","));
                            }
                            stack.push(SerTask::Value(item, depth + 1));
                            if pretty {
                                stack.push(SerTask::Indent(depth + 1));
                                stack.push(SerTask::Raw("\n"));
                            }
                        }
                    }
                }
                JsonValue::Object(map) => {
                    if map.is_empty() {
                        out.push_str("{}");
                    } else {
                        out.push('{');
                        stack.push(SerTask::Raw("}"));
                        if pretty {
                            stack.push(SerTask::Indent(depth));
                            stack.push(SerTask::Raw("\n"));
                        }
                        let len = map.len();
                        for (idx, (k, v)) in map.iter().enumerate().rev() {
                            if idx + 1 < len {
                                stack.push(SerTask::Raw(","));
                            }
                            stack.push(SerTask::Value(v, depth + 1));
                            stack.push(if pretty {
                                SerTask::Raw(": ")
                            } else {
                                SerTask::Raw(":")
                            });
                            stack.push(SerTask::Key(k.as_str()));
                            if pretty {
                                stack.push(SerTask::Indent(depth + 1));
                                stack.push(SerTask::Raw("\n"));
                            }
                        }
                    }
                }
            },
        }
    }

    out
}
