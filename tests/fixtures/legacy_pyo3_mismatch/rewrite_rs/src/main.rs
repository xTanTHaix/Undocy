//! Standalone Rust rewrite fixture with an intentional 4-step behavioral bug.
//!
//! Speaks the stdio JSON-lines protocol (`reset`, `step`, `shutdown`) matching
//! `legacy_py.py`'s `SessionEngine` actions (`login_ok`, `refresh`, `logout`, `fetch`),
//! except `logout` forgets to clear `refreshed = false`. As a result, the sequence
//! `[login_ok, refresh, logout, fetch]` returns `"200_DATA"` instead of
//! `"401_UNAUTHORIZED"`.

use std::io::{self, BufRead, BufReader, Write};

const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionState {
    LoggedOut,
    Active,
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool,
    Number,
    String(String),
    Array,
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        if let Self::Object(entries) = self {
            for (k, v) in entries {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }

    fn as_str(&self) -> Option<&str> {
        if let Self::String(s) = self {
            Some(s.as_str())
        } else {
            None
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn parse(mut self) -> Option<JsonValue> {
        self.skip_ws();
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Some(value)
        } else {
            None
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Option<JsonValue> {
        if self.depth >= MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'"' => self.parse_string().map(JsonValue::String),
            b'{' => self.parse_object(),
            b'[' => self.skip_array(),
            b't' => self.parse_literal(b"true", JsonValue::Bool),
            b'f' => self.parse_literal(b"false", JsonValue::Bool),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => None,
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Option<JsonValue> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Some(value)
        } else {
            None
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        let text = std::str::from_utf8(slice).ok()?;
        let code = u16::from_str_radix(text, 16).ok()?;
        self.pos += 4;
        Some(code)
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek()? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let tail = std::str::from_utf8(&self.bytes[chunk_start..self.pos]).ok()?;
                out.push_str(tail);
                self.pos += 1;
                return Some(out);
            }
            if b < 0x20 {
                return None;
            }
            if b == b'\\' {
                let head = std::str::from_utf8(&self.bytes[chunk_start..self.pos]).ok()?;
                out.push_str(head);
                self.pos += 1;
                let esc = self.peek()?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let first = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&first) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return None;
                            }
                            self.pos += 2;
                            let second = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&second) {
                                return None;
                            }
                            let combined = 0x10000
                                + ((u32::from(first - 0xD800)) << 10)
                                + u32::from(second - 0xDC00);
                            out.push(char::from_u32(combined)?);
                        } else {
                            out.push(char::from_u32(u32::from(first))?);
                        }
                    }
                    _ => return None,
                }
                chunk_start = self.pos;
            } else {
                self.pos += 1;
            }
        }
        None
    }

    fn skip_number(&mut self) -> Option<JsonValue> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return None;
            }
        }
        Some(JsonValue::Number)
    }

    fn skip_array(&mut self) -> Option<JsonValue> {
        self.depth += 1;
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Some(JsonValue::Array);
        }
        loop {
            let _ = self.parse_value()?;
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Some(JsonValue::Array);
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self) -> Option<JsonValue> {
        self.depth += 1;
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Some(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek()? != b':' {
                return None;
            }
            self.pos += 1;
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Some(JsonValue::Object(entries));
                }
                _ => return None,
            }
        }
    }
}

fn parse_json(input: &str) -> Option<JsonValue> {
    JsonParser::new(input).parse()
}

fn format_response(ok: bool, output: &str) -> String {
    format!("{{\"ok\":{ok},\"output\":\"{output}\"}}")
}

struct SessionRewrite {
    state: SessionState,
    refreshed: bool,
}

impl SessionRewrite {
    fn new() -> Self {
        Self {
            state: SessionState::LoggedOut,
            refreshed: false,
        }
    }

    fn reset(&mut self) -> &'static str {
        self.state = SessionState::LoggedOut;
        self.refreshed = false;
        "RESET_OK"
    }

    fn step(&mut self, action: &str) -> &'static str {
        match action {
            "login_ok" => {
                self.state = SessionState::Active;
                "200_LOGIN"
            }
            "refresh" => {
                if self.state == SessionState::Active {
                    self.refreshed = true;
                    "200_REFRESH"
                } else {
                    "401_UNAUTHORIZED"
                }
            }
            "logout" => {
                // Intentional differential defect: forgets to clear `self.refreshed = false`.
                self.state = SessionState::LoggedOut;
                "200_LOGGED_OUT"
            }
            "fetch" => {
                if self.state == SessionState::Active || self.refreshed {
                    "200_DATA"
                } else {
                    "401_UNAUTHORIZED"
                }
            }
            _ => "404_UNKNOWN_ACTION",
        }
    }
}

fn run() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut engine = SessionRewrite::new();
    let mut line = String::new();

    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(req) = parse_json(trimmed) else {
            writeln!(writer, "{}", format_response(false, "ERR_INVALID_JSON"))?;
            writer.flush()?;
            continue;
        };
        let Some(cmd) = req.get("cmd").and_then(JsonValue::as_str) else {
            writeln!(writer, "{}", format_response(false, "ERR_MISSING_CMD"))?;
            writer.flush()?;
            continue;
        };

        match cmd {
            "reset" => {
                let out = engine.reset();
                writeln!(writer, "{}", format_response(true, out))?;
                writer.flush()?;
            }
            "step" => {
                let Some(action) = req.get("action").and_then(JsonValue::as_str) else {
                    writeln!(writer, "{}", format_response(false, "ERR_MISSING_ACTION"))?;
                    writer.flush()?;
                    continue;
                };
                let out = engine.step(action);
                writeln!(writer, "{}", format_response(true, out))?;
                writer.flush()?;
            }
            "shutdown" => {
                writeln!(writer, "{}", format_response(true, "BYE"))?;
                writer.flush()?;
                return Ok(());
            }
            _ => {
                writeln!(writer, "{}", format_response(false, "ERR_UNKNOWN_CMD"))?;
                writer.flush()?;
            }
        }
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("rewrite_rs I/O error: {err}");
        std::process::exit(1);
    }
}
