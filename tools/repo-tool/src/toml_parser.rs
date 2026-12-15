//! Minimal TOML parser using only `std`, supporting the full TOML subset used by
//! `Cargo.toml` manifests and `deny.toml` configurations (tables, quoted/dotted keys,
//! array-of-tables, inline tables, multiline arrays, strings, booleans, and numbers).

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum TomlValue {
    String(String),
    Integer(i64),
    Float(f64),
    Bool(bool),
    Array(Vec<TomlValue>),
    Table(BTreeMap<String, TomlValue>),
}

impl TomlValue {
    pub fn as_table(&self) -> Option<&BTreeMap<String, TomlValue>> {
        match self {
            TomlValue::Table(t) => Some(t),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[TomlValue]> {
        match self {
            TomlValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            TomlValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            TomlValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&TomlValue> {
        self.as_table()?.get(key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlError {
    pub message: String,
    pub line: usize,
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TOML parse error at line {}: {}",
            self.line, self.message
        )
    }
}

pub fn parse_toml(input: &str) -> Result<TomlValue, TomlError> {
    let mut parser = TomlParser {
        bytes: input.as_bytes(),
        pos: 0,
        line: 1,
    };
    let mut root = BTreeMap::new();
    let mut current_path: Vec<String> = Vec::new();
    let mut current_is_array_elem = false;

    loop {
        parser.skip_ws_and_comments_and_newlines();
        if parser.is_eof() {
            break;
        }
        if parser.peek() == Some(b'[') {
            if parser.peek_n(1) == Some(b'[') {
                parser.pos += 2;
                parser.skip_inline_ws();
                let path = parser.parse_key_path()?;
                parser.skip_inline_ws();
                if parser.next_byte() != Some(b']') || parser.next_byte() != Some(b']') {
                    return Err(parser.err("expected ']]' closing array-of-tables header"));
                }
                parser.expect_line_end()?;
                push_array_table(&mut root, &path, parser.line)?;
                current_path = path;
                current_is_array_elem = true;
            } else {
                parser.pos += 1;
                parser.skip_inline_ws();
                let path = parser.parse_key_path()?;
                parser.skip_inline_ws();
                if parser.next_byte() != Some(b']') {
                    return Err(parser.err("expected ']' closing table header"));
                }
                parser.expect_line_end()?;
                ensure_table_path(&mut root, &path, parser.line)?;
                current_path = path;
                current_is_array_elem = false;
            }
        } else {
            let key_path = parser.parse_key_path()?;
            parser.skip_inline_ws();
            if parser.next_byte() != Some(b'=') {
                return Err(parser.err("expected '=' after key"));
            }
            parser.skip_inline_ws();
            let val = parser.parse_value()?;
            parser.expect_line_end()?;

            let target = resolve_current_table(
                &mut root,
                &current_path,
                current_is_array_elem,
                parser.line,
            )?;
            insert_dotted(target, &key_path, val, parser.line)?;
        }
    }

    Ok(TomlValue::Table(root))
}

fn ensure_table_path(
    root: &mut BTreeMap<String, TomlValue>,
    path: &[String],
    line: usize,
) -> Result<(), TomlError> {
    let mut cur = root;
    for key in path {
        let entry = cur
            .entry(key.clone())
            .or_insert_with(|| TomlValue::Table(BTreeMap::new()));
        match entry {
            TomlValue::Table(t) => cur = t,
            TomlValue::Array(arr) => {
                let last = arr.last_mut().ok_or(TomlError {
                    message: format!("empty array table for '{key}'"),
                    line,
                })?;
                match last {
                    TomlValue::Table(t) => cur = t,
                    _ => {
                        return Err(TomlError {
                            message: format!("expected table in array '{key}'"),
                            line,
                        });
                    }
                }
            }
            _ => {
                return Err(TomlError {
                    message: format!("key '{key}' is not a table"),
                    line,
                });
            }
        }
    }
    Ok(())
}

fn push_array_table(
    root: &mut BTreeMap<String, TomlValue>,
    path: &[String],
    line: usize,
) -> Result<(), TomlError> {
    if path.is_empty() {
        return Err(TomlError {
            message: "empty array-of-tables path".to_string(),
            line,
        });
    }
    let mut cur = root;
    for key in &path[..path.len() - 1] {
        let entry = cur
            .entry(key.clone())
            .or_insert_with(|| TomlValue::Table(BTreeMap::new()));
        match entry {
            TomlValue::Table(t) => cur = t,
            TomlValue::Array(arr) => {
                let last = arr.last_mut().ok_or(TomlError {
                    message: format!("empty array table for '{key}'"),
                    line,
                })?;
                match last {
                    TomlValue::Table(t) => cur = t,
                    _ => {
                        return Err(TomlError {
                            message: format!("expected table in array '{key}'"),
                            line,
                        });
                    }
                }
            }
            _ => {
                return Err(TomlError {
                    message: format!("key '{key}' is not a table"),
                    line,
                });
            }
        }
    }
    let last_key = &path[path.len() - 1];
    let entry = cur
        .entry(last_key.clone())
        .or_insert_with(|| TomlValue::Array(Vec::new()));
    match entry {
        TomlValue::Array(arr) => {
            arr.push(TomlValue::Table(BTreeMap::new()));
            Ok(())
        }
        _ => Err(TomlError {
            message: format!("key '{last_key}' is not an array of tables"),
            line,
        }),
    }
}

fn resolve_current_table<'a>(
    root: &'a mut BTreeMap<String, TomlValue>,
    path: &[String],
    is_array_elem: bool,
    line: usize,
) -> Result<&'a mut BTreeMap<String, TomlValue>, TomlError> {
    let mut cur = root;
    for (idx, key) in path.iter().enumerate() {
        let is_last = idx + 1 == path.len();
        let entry = cur.get_mut(key).ok_or(TomlError {
            message: format!("missing table '{key}'"),
            line,
        })?;
        match entry {
            TomlValue::Table(t) => cur = t,
            TomlValue::Array(arr) if !is_last || is_array_elem => {
                let last = arr.last_mut().ok_or(TomlError {
                    message: format!("empty array table for '{key}'"),
                    line,
                })?;
                match last {
                    TomlValue::Table(t) => cur = t,
                    _ => {
                        return Err(TomlError {
                            message: format!("expected table in array '{key}'"),
                            line,
                        });
                    }
                }
            }
            _ => {
                return Err(TomlError {
                    message: format!("key '{key}' is not a table"),
                    line,
                });
            }
        }
    }
    Ok(cur)
}

fn insert_dotted(
    table: &mut BTreeMap<String, TomlValue>,
    path: &[String],
    value: TomlValue,
    line: usize,
) -> Result<(), TomlError> {
    if path.is_empty() {
        return Err(TomlError {
            message: "empty key".to_string(),
            line,
        });
    }
    let mut cur = table;
    for key in &path[..path.len() - 1] {
        let entry = cur
            .entry(key.clone())
            .or_insert_with(|| TomlValue::Table(BTreeMap::new()));
        match entry {
            TomlValue::Table(t) => cur = t,
            _ => {
                return Err(TomlError {
                    message: format!("cannot traverse non-table key '{key}'"),
                    line,
                });
            }
        }
    }
    cur.insert(path[path.len() - 1].clone(), value);
    Ok(())
}

struct TomlParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> TomlParser<'a> {
    fn err(&self, msg: impl Into<String>) -> TomlError {
        TomlError {
            message: msg.into(),
            line: self.line,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_n(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments_and_newlines(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r') => self.pos += 1,
                Some(b'\n') => {
                    self.pos += 1;
                    self.line += 1;
                }
                Some(b'#') => {
                    while let Some(b) = self.peek() {
                        if b == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn expect_line_end(&mut self) -> Result<(), TomlError> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'#') => {
                while let Some(b) = self.peek() {
                    if b == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
                Ok(())
            }
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                    self.line += 1;
                }
                Ok(())
            }
            Some(b'\n') => {
                self.pos += 1;
                self.line += 1;
                Ok(())
            }
            Some(b) => Err(self.err(format!("unexpected trailing character '{}'", b as char))),
        }
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, TomlError> {
        let mut parts = Vec::new();
        loop {
            self.skip_inline_ws();
            parts.push(self.parse_single_key()?);
            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_single_key(&mut self) -> Result<String, TomlError> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            Some(b) if is_bare_key_byte(b) => {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if is_bare_key_byte(c) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| self.err("invalid UTF-8 in key"))?;
                Ok(s.to_string())
            }
            _ => Err(self.err("expected TOML key")),
        }
    }

    fn parse_value(&mut self) -> Result<TomlValue, TomlError> {
        self.skip_inline_ws();
        match self.peek() {
            Some(b'"') => {
                if self.bytes[self.pos..].starts_with(b"\"\"\"") {
                    self.parse_multiline_basic_string().map(TomlValue::String)
                } else {
                    self.parse_basic_string().map(TomlValue::String)
                }
            }
            Some(b'\'') => {
                if self.bytes[self.pos..].starts_with(b"'''") {
                    self.parse_multiline_literal_string().map(TomlValue::String)
                } else {
                    self.parse_literal_string().map(TomlValue::String)
                }
            }
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_inline_table(),
            Some(_) => self.parse_bare_value(),
            None => Err(self.err("unexpected EOF while parsing value")),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, TomlError> {
        if self.next_byte() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        let mut out = String::new();
        while let Some(b) = self.next_byte() {
            match b {
                b'"' => return Ok(out),
                b'\n' => return Err(self.err("unterminated basic string")),
                b'\\' => self.parse_escape(&mut out)?,
                _ => {
                    self.pos -= 1;
                    self.push_utf8_char(&mut out)?;
                }
            }
        }
        Err(self.err("unterminated basic string"))
    }

    fn parse_multiline_basic_string(&mut self) -> Result<String, TomlError> {
        self.pos += 3;
        if self.peek() == Some(b'\r') && self.peek_n(1) == Some(b'\n') {
            self.pos += 2;
            self.line += 1;
        } else if self.peek() == Some(b'\n') {
            self.pos += 1;
            self.line += 1;
        }
        let mut out = String::new();
        while !self.is_eof() {
            if self.bytes[self.pos..].starts_with(b"\"\"\"") {
                self.pos += 3;
                return Ok(out);
            }
            if self.peek() == Some(b'\\') {
                self.pos += 1;
                if matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                    while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                        let _ = self.next_byte();
                    }
                } else {
                    self.parse_escape(&mut out)?;
                }
            } else {
                self.push_utf8_char(&mut out)?;
            }
        }
        Err(self.err("unterminated multiline basic string"))
    }

    fn parse_literal_string(&mut self) -> Result<String, TomlError> {
        if self.next_byte() != Some(b'\'') {
            return Err(self.err("expected '''"));
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| self.err("invalid UTF-8 in literal string"))?;
                self.pos += 1;
                return Ok(s.to_string());
            }
            if b == b'\n' {
                return Err(self.err("unterminated literal string"));
            }
            self.pos += 1;
        }
        Err(self.err("unterminated literal string"))
    }

    fn parse_multiline_literal_string(&mut self) -> Result<String, TomlError> {
        self.pos += 3;
        if self.peek() == Some(b'\r') && self.peek_n(1) == Some(b'\n') {
            self.pos += 2;
            self.line += 1;
        } else if self.peek() == Some(b'\n') {
            self.pos += 1;
            self.line += 1;
        }
        let start = self.pos;
        while !self.is_eof() {
            if self.bytes[self.pos..].starts_with(b"'''") {
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| self.err("invalid UTF-8 in multiline literal string"))?;
                self.pos += 3;
                return Ok(s.to_string());
            }
            let _ = self.next_byte();
        }
        Err(self.err("unterminated multiline literal string"))
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), TomlError> {
        let esc = self
            .next_byte()
            .ok_or_else(|| self.err("unterminated escape"))?;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'b' => out.push('\x08'),
            b'f' => out.push('\x0c'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = self.parse_hex(4)?;
                let ch = char::from_u32(code).ok_or_else(|| self.err("invalid unicode scalar"))?;
                out.push(ch);
            }
            b'U' => {
                let code = self.parse_hex(8)?;
                let ch = char::from_u32(code).ok_or_else(|| self.err("invalid unicode scalar"))?;
                out.push(ch);
            }
            _ => return Err(self.err("invalid TOML escape sequence")),
        }
        Ok(())
    }

    fn parse_hex(&mut self, count: usize) -> Result<u32, TomlError> {
        if self.pos + count > self.bytes.len() {
            return Err(self.err("truncated unicode escape"));
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + count])
            .map_err(|_| self.err("invalid unicode escape"))?;
        let val = u32::from_str_radix(s, 16).map_err(|_| self.err("invalid hex escape"))?;
        self.pos += count;
        Ok(val)
    }

    fn push_utf8_char(&mut self, out: &mut String) -> Result<(), TomlError> {
        let first = self
            .peek()
            .ok_or_else(|| self.err("unexpected EOF in string"))?;
        let width = if first < 0x80 {
            1
        } else if (first & 0xE0) == 0xC0 {
            2
        } else if (first & 0xF0) == 0xE0 {
            3
        } else if (first & 0xF8) == 0xF0 {
            4
        } else {
            return Err(self.err("invalid UTF-8 lead byte"));
        };
        if self.pos + width > self.bytes.len() {
            return Err(self.err("truncated UTF-8 sequence"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + width])
            .map_err(|_| self.err("invalid UTF-8"))?;
        if first == b'\n' {
            self.line += 1;
        }
        out.push_str(slice);
        self.pos += width;
        Ok(())
    }

    fn parse_array(&mut self) -> Result<TomlValue, TomlError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments_and_newlines();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments_and_newlines();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<TomlValue, TomlError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_inline_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(TomlValue::Table(map));
        }
        loop {
            self.skip_inline_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(TomlValue::Table(map));
            }
            let key_path = self.parse_key_path()?;
            self.skip_inline_ws();
            if self.next_byte() != Some(b'=') {
                return Err(self.err("expected '=' in inline table"));
            }
            self.skip_inline_ws();
            let val = self.parse_value()?;
            insert_dotted(&mut map, &key_path, val, self.line)?;
            self.skip_inline_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(TomlValue::Table(map));
                }
                _ => return Err(self.err("expected ',' or '}' in inline table")),
            }
        }
    }

    fn parse_bare_value(&mut self) -> Result<TomlValue, TomlError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}' | b'#') {
                break;
            }
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in value"))?;
        match raw {
            "true" => Ok(TomlValue::Bool(true)),
            "false" => Ok(TomlValue::Bool(false)),
            _ => {
                let cleaned = raw.replace('_', "");
                if let Ok(i) = cleaned.parse::<i64>() {
                    return Ok(TomlValue::Integer(i));
                }
                if let Ok(f) = cleaned.parse::<f64>() {
                    return Ok(TomlValue::Float(f));
                }
                // Fallback for TOML datetimes or special tokens we don't need typed
                Ok(TomlValue::String(raw.to_string()))
            }
        }
    }
}

fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_and_deny_toml_constructs() {
        let src = r#"
[graph]
all-features = true
targets = [
    "x86_64-unknown-linux-gnu",
    { triple = "aarch64-apple-darwin" },
]

[licenses]
confidence-threshold = 0.8
exceptions = [
    { allow = ["MPL-2.0"], crate = "adblock" },
]

[target.'cfg(unix)'.dev-dependencies]
renamed-probe = { package = "actual-probe", version = "0.2" }
"#;
        let parsed = parse_toml(src).expect("valid toml");
        let targets = parsed
            .get("graph")
            .and_then(|g| g.get("targets"))
            .and_then(TomlValue::as_array)
            .expect("targets array");
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].as_str(), Some("x86_64-unknown-linux-gnu"));
        assert_eq!(
            targets[1].get("triple").and_then(TomlValue::as_str),
            Some("aarch64-apple-darwin")
        );

        let unix_dev = parsed
            .get("target")
            .and_then(|t| t.get("cfg(unix)"))
            .and_then(|c| c.get("dev-dependencies"))
            .and_then(|d| d.get("renamed-probe"))
            .and_then(|p| p.get("package"))
            .and_then(TomlValue::as_str);
        assert_eq!(unix_dev, Some("actual-probe"));
    }
}
