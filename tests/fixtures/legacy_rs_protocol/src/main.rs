//! Standalone stateful legacy Rust protocol fixture for Undocy integration tests.
//!
//! Supports two transports using only the Rust standard library:
//! 1. Stdio JSON-lines mode (default or `--stdio`):
//!    - `{"cmd":"reset"}` -> `{"ok":true,"output":"RESET_OK"}`
//!    - `{"cmd":"step","action":"<name>","params":[...]}` -> `{"ok":true,"output":"<label>"}`
//!    - `{"cmd":"shutdown"}` -> `{"ok":true,"output":"BYE"}` and exits 0
//! 2. Loopback HTTP/1.1 mode (`--http <port>`, including `--http 0` for an ephemeral port):
//!    - Prints `LISTENING 127.0.0.1:<port>` flushed to stdout upon binding.
//!    - Serves `POST /reset`, `POST /step/<action>`, and `GET /health` with `Content-Length`.
//!
//! When `UNDOCY_SHM_PATH` points to an existing 65,536-byte bitmap file, each executed
//! action branch writes `1u8` to a distinct bucket offset (`< 65536`) so callers can
//! verify cross-process SHM edge-coverage transfer while falling back cleanly to
//! black-box probing when the variable is unset.

use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::process;
use std::time::Duration;

const SHM_MAP_SIZE: u64 = 65_536;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const MAGIC_UNLOCK_CODE: i64 = 1337;

const EDGE_INIT_FROM_IDLE: u64 = 1_024;
const EDGE_INIT_REPEAT: u64 = 1_028;
const EDGE_PIN_OK: u64 = 2_048;
const EDGE_PIN_BAD_IDLE: u64 = 2_052;
const EDGE_PIN_BAD_UNLOCKED: u64 = 2_056;
const EDGE_MAGIC_SEQ_UNLOCK: u64 = 3_072;
const EDGE_MAGIC_PARAM_UNLOCK: u64 = 3_076;
const EDGE_MAGIC_ALREADY_UNLOCKED: u64 = 3_080;
const EDGE_MAGIC_LOCKED: u64 = 3_084;
const EDGE_CRASH_ME: u64 = 4_096;
const EDGE_UNKNOWN_BASE: u64 = 5_000;
const EDGE_UNKNOWN_SPAN: u64 = 60_000;

/// Run mode parsed from command-line arguments.
enum RunMode {
    Stdio,
    Http { port: u16 },
}

/// Internal protocol state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerState {
    Idle,
    Handshaked,
    Unlocked,
}

/// Minimal RFC 8259 JSON value representation (zero external dependencies).
#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool,
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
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

    fn as_array(&self) -> Option<&[JsonValue]> {
        if let Self::Array(items) = self {
            Some(items.as_slice())
        } else {
            None
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(raw) => raw.parse::<i64>().ok(),
            Self::String(raw) => raw.trim().parse::<i64>().ok(),
            _ => None,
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
            b'[' => self.parse_array(),
            b't' => self.parse_literal(b"true", JsonValue::Bool),
            b'f' => self.parse_literal(b"false", JsonValue::Bool),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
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

    fn parse_number(&mut self) -> Option<String> {
        let start = self.pos;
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
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .map(str::to_owned)
    }

    fn parse_array(&mut self) -> Option<JsonValue> {
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Some(JsonValue::Array(items));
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

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out
}

fn format_json_response(ok: bool, output: &str) -> String {
    format!("{{\"ok\":{ok},\"output\":\"{}\"}}", json_escape(output))
}

fn fnv1a_32(text: &str) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    for byte in text.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn param_matches_magic(params: &[JsonValue]) -> bool {
    for param in params {
        if param.as_i64() == Some(MAGIC_UNLOCK_CODE) {
            return true;
        }
        if let Some(sample) = param.get("sample_value").or_else(|| param.get("value"))
            && sample.as_i64() == Some(MAGIC_UNLOCK_CODE)
        {
            return true;
        }
    }
    false
}

/// Stateful protocol target with optional 64KB SHM bitmap instrumentation.
struct LegacyServer {
    state: ServerState,
    step_count: u32,
    pin_count: u32,
    shm: Option<File>,
}

impl LegacyServer {
    fn new() -> Self {
        Self {
            state: ServerState::Idle,
            step_count: 0,
            pin_count: 0,
            shm: open_shm_from_env(),
        }
    }

    fn reset(&mut self) -> &'static str {
        self.state = ServerState::Idle;
        self.step_count = 0;
        self.pin_count = 0;
        "RESET_OK"
    }

    fn record_edge(&mut self, offset: u64) {
        if offset >= SHM_MAP_SIZE {
            return;
        }
        if let Some(file) = self.shm.as_mut()
            && file.seek(SeekFrom::Start(offset)).is_ok()
        {
            let _ = file.write_all(&[1u8]);
        }
    }

    fn step(&mut self, action: &str, params: &[JsonValue]) -> &'static str {
        match action {
            "init_handshake" => {
                self.step_count = self.step_count.saturating_add(1);
                if self.state == ServerState::Idle {
                    self.state = ServerState::Handshaked;
                    self.record_edge(EDGE_INIT_FROM_IDLE);
                } else {
                    self.record_edge(EDGE_INIT_REPEAT);
                }
                "200_HANDSHAKE"
            }
            "submit_pin" => {
                self.pin_count = self.pin_count.saturating_add(1);
                match self.state {
                    ServerState::Handshaked => {
                        self.step_count = self.step_count.saturating_add(1);
                        self.record_edge(EDGE_PIN_OK);
                        "200_PIN_OK"
                    }
                    ServerState::Idle => {
                        self.record_edge(EDGE_PIN_BAD_IDLE);
                        "400_BAD_STATE"
                    }
                    ServerState::Unlocked => {
                        self.record_edge(EDGE_PIN_BAD_UNLOCKED);
                        "400_BAD_STATE"
                    }
                }
            }
            "magic_guard" => {
                // Hidden sequence unlock: init_handshake (1) -> submit_pin (2) -> magic_guard.
                let unlocked_by_seq = self.state == ServerState::Handshaked
                    && self.step_count == 2
                    && self.pin_count >= 1;
                let unlocked_by_param = param_matches_magic(params);
                self.step_count = self.step_count.saturating_add(1);
                if unlocked_by_seq {
                    self.state = ServerState::Unlocked;
                    self.record_edge(EDGE_MAGIC_SEQ_UNLOCK);
                    "200_MAGIC_UNLOCKED"
                } else if unlocked_by_param {
                    self.state = ServerState::Unlocked;
                    self.record_edge(EDGE_MAGIC_PARAM_UNLOCK);
                    "200_MAGIC_UNLOCKED"
                } else if self.state == ServerState::Unlocked {
                    self.record_edge(EDGE_MAGIC_ALREADY_UNLOCKED);
                    "200_MAGIC_UNLOCKED"
                } else {
                    self.record_edge(EDGE_MAGIC_LOCKED);
                    "403_LOCKED"
                }
            }
            "crash_me" => {
                self.record_edge(EDGE_CRASH_ME);
                process::exit(139);
            }
            other => {
                let bucket = EDGE_UNKNOWN_BASE + (u64::from(fnv1a_32(other)) % EDGE_UNKNOWN_SPAN);
                self.record_edge(bucket);
                "404_UNKNOWN_ACTION"
            }
        }
    }
}

/// Opens an existing pre-sized 64KB SHM coverage file when `UNDOCY_SHM_PATH` is configured.
/// Falls back silently to `None` (black-box mode) if unset or unavailable.
fn open_shm_from_env() -> Option<File> {
    let path = env::var_os("UNDOCY_SHM_PATH")?;
    if path.is_empty() {
        return None;
    }
    let file = OpenOptions::new().read(true).write(true).open(path).ok()?;
    let meta = file.metadata().ok()?;
    if meta.len() < SHM_MAP_SIZE {
        return None;
    }
    Some(file)
}

fn parse_args() -> Result<RunMode, String> {
    let mut args = env::args().skip(1);
    let Some(first) = args.next() else {
        return Ok(RunMode::Stdio);
    };
    if first == "--stdio" {
        if let Some(extra) = args.next() {
            return Err(format!("unexpected argument after --stdio: {extra}"));
        }
        return Ok(RunMode::Stdio);
    }
    if first == "--http" {
        let port_raw = args
            .next()
            .ok_or_else(|| "missing port argument after --http".to_owned())?;
        if let Some(extra) = args.next() {
            return Err(format!("unexpected argument after --http port: {extra}"));
        }
        let port = port_raw
            .parse::<u16>()
            .map_err(|e| format!("invalid --http port '{port_raw}': {e}"))?;
        return Ok(RunMode::Http { port });
    }
    if let Some(port_raw) = first.strip_prefix("--http=") {
        if let Some(extra) = args.next() {
            return Err(format!("unexpected argument after --http=: {extra}"));
        }
        let port = port_raw
            .parse::<u16>()
            .map_err(|e| format!("invalid --http= port '{port_raw}': {e}"))?;
        return Ok(RunMode::Http { port });
    }
    Err(format!("unknown argument: {first}"))
}

fn run_stdio(server: &mut LegacyServer) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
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
            writeln!(writer, "{}", format_json_response(false, "ERR_INVALID_JSON"))?;
            writer.flush()?;
            continue;
        };
        let Some(cmd) = req.get("cmd").and_then(JsonValue::as_str) else {
            writeln!(writer, "{}", format_json_response(false, "ERR_MISSING_CMD"))?;
            writer.flush()?;
            continue;
        };

        match cmd {
            "reset" => {
                let out = server.reset();
                writeln!(writer, "{}", format_json_response(true, out))?;
                writer.flush()?;
            }
            "step" => {
                let Some(action) = req.get("action").and_then(JsonValue::as_str) else {
                    writeln!(
                        writer,
                        "{}",
                        format_json_response(false, "ERR_MISSING_ACTION")
                    )?;
                    writer.flush()?;
                    continue;
                };
                let params = req.get("params").and_then(JsonValue::as_array).unwrap_or(&[]);
                let out = server.step(action, params);
                writeln!(writer, "{}", format_json_response(true, out))?;
                writer.flush()?;
            }
            "shutdown" => {
                writeln!(writer, "{}", format_json_response(true, "BYE"))?;
                writer.flush()?;
                return Ok(());
            }
            _ => {
                writeln!(writer, "{}", format_json_response(false, "ERR_UNKNOWN_CMD"))?;
                writer.flush()?;
            }
        }
    }
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(header_text: &str) -> Result<usize, ()> {
    for line in header_text.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed = val.trim().parse::<usize>().map_err(|_| ())?;
            if parsed > MAX_HTTP_BODY_BYTES {
                return Err(());
            }
            return Ok(parsed);
        }
    }
    Ok(0)
}

fn read_http_request(stream: &mut TcpStream) -> io::Result<Option<(String, String, String)>> {
    let timeout = Duration::from_secs(2);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];

    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                if buf.len() > MAX_HTTP_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP headers exceed limit",
                    ));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
    };

    let header_text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP headers"))?;
    let mut lines = header_text.lines();
    let Some(req_line) = lines.next() else {
        return Ok(None);
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(raw_target)) = (parts.next(), parts.next()) else {
        return Ok(None);
    };
    let path = raw_target
        .split_once('?')
        .map_or(raw_target, |(p, _)| p)
        .to_owned();
    let method = method.to_owned();

    let content_length = parse_content_length(header_text).map_err(|()| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid or oversized Content-Length")
    })?;

    let body_start = header_end + 4;
    let mut body_bytes = Vec::with_capacity(content_length);
    if buf.len() > body_start {
        let take = (buf.len() - body_start).min(content_length);
        body_bytes.extend_from_slice(&buf[body_start..body_start + take]);
    }
    while body_bytes.len() < content_length {
        let remaining = content_length - body_bytes.len();
        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read])?;
        if n == 0 {
            break;
        }
        body_bytes.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8(body_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP body"))?;
    Ok(Some((method, path, body)))
}

fn write_http_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    body: &str,
) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn run_http(server: &mut LegacyServer, port: u16) -> io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let bound_port = listener.local_addr()?.port();
    println!("LISTENING 127.0.0.1:{bound_port}");
    io::stdout().flush()?;

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let (method, path, body) = match read_http_request(&mut stream) {
            Ok(Some(req)) => req,
            Ok(None) | Err(_) => continue,
        };

        let (status, reason, payload) = match (method.as_str(), path.as_str()) {
            ("GET", "/health") => (200, "OK", format_json_response(true, "HEALTHY")),
            ("POST", "/reset") => {
                let out = server.reset();
                (200, "OK", format_json_response(true, out))
            }
            ("POST", p) if p.starts_with("/step/") => {
                let action = &p["/step/".len()..];
                let parsed = if body.trim().is_empty() {
                    None
                } else {
                    parse_json(&body)
                };
                let params = parsed
                    .as_ref()
                    .and_then(|v| v.get("params"))
                    .and_then(JsonValue::as_array)
                    .unwrap_or(&[]);
                let out = server.step(action, params);
                (200, "OK", format_json_response(true, out))
            }
            _ => (404, "Not Found", format_json_response(false, "NOT_FOUND")),
        };
        let _ = write_http_response(&mut stream, status, reason, &payload);
    }
    Ok(())
}

fn main() {
    let mode = match parse_args() {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("legacy_rs_protocol: {msg}");
            process::exit(2);
        }
    };
    let mut server = LegacyServer::new();
    let result = match mode {
        RunMode::Stdio => run_stdio(&mut server),
        RunMode::Http { port } => run_http(&mut server, port),
    };
    if let Err(err) = result {
        eprintln!("legacy_rs_protocol I/O error: {err}");
        process::exit(1);
    }
}
