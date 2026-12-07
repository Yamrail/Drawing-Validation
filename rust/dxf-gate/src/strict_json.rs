//! Strict zero-panic JSON parser, duplicate-key detector, and blind-key leak scanner.
//!
//! Eliminates Python DEF-A02 / DEF-B03:
//! - Rejects duplicate keys at any depth WITHOUT echoing raw key names in errors.
//! - Rejects NaN, Infinity, -Infinity, and float overflow (e.g. `1e999`).
//! - Enforces max nesting depth (64) to prevent stack overflow.
//! - Scans raw bytes (UTF-8 / UTF-16LE / UTF-16BE), `\uXXXX`-unescaped text, and
//!   parsed JSON keys/values, redacting detected keys to 12-hex SHA-256 fingerprints.

use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

const MAX_DEPTH: usize = 64;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

pub fn redact_key_id(key: &str) -> String {
    let h = sha256_hex(key.as_bytes());
    format!("sha256:{}", &h[..12])
}

pub fn redact_reasons(reasons: &[String], forbidden_keys: &[String]) -> Vec<String> {
    reasons
        .iter()
        .map(|r| {
            let mut s = r.clone();
            for key in forbidden_keys {
                if !key.is_empty() && s.contains(key.as_str()) {
                    s = s.replace(key.as_str(), &redact_key_id(key));
                }
            }
            s
        })
        .collect()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn scan_bytes_for_leaks(data: &[u8], label: &str, forbidden_keys: &[String]) -> Vec<String> {
    let mut hits = Vec::new();
    for key in forbidden_keys {
        if key.is_empty() {
            continue;
        }
        // UTF-8
        if contains_subslice(data, key.as_bytes()) {
            hits.push(format!("{}[utf-8]:{}", label, redact_key_id(key)));
            continue;
        }
        // UTF-16LE
        let u16le: Vec<u8> = key.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        if contains_subslice(data, &u16le) {
            hits.push(format!("{}[utf-16-le]:{}", label, redact_key_id(key)));
            continue;
        }
        // UTF-16BE
        let u16be: Vec<u8> = key.encode_utf16().flat_map(|c| c.to_be_bytes()).collect();
        if contains_subslice(data, &u16be) {
            hits.push(format!("{}[utf-16-be]:{}", label, redact_key_id(key)));
        }
    }
    hits
}

pub fn decode_json_uescapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 6 <= bytes.len()
            && bytes[i] == b'\\'
            && bytes[i + 1] == b'u'
            && bytes[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit())
        {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 6]) {
                if let Ok(code) = u32::from_str_radix(hex_str, 16) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub fn scan_text_uescapes_for_leaks(
    text: &str,
    label: &str,
    forbidden_keys: &[String],
) -> Vec<String> {
    let decoded = decode_json_uescapes(text);
    let mut hits = Vec::new();
    for key in forbidden_keys {
        if !key.is_empty() && decoded.contains(key.as_str()) {
            hits.push(format!("{}[unescaped]:{}", label, redact_key_id(key)));
        }
    }
    hits
}

pub fn scan_json_value_for_leaks(
    val: &Value,
    forbidden_keys: &[String],
    depth: usize,
) -> Result<Vec<String>, String> {
    if depth > MAX_DEPTH {
        return Err("JSON nesting depth exceeded 64".to_string());
    }
    let mut hits = Vec::new();
    match val {
        Value::String(s) => {
            for key in forbidden_keys {
                if !key.is_empty() && s.contains(key.as_str()) {
                    hits.push(format!("json_str:{}", redact_key_id(key)));
                }
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                for key in forbidden_keys {
                    if !key.is_empty() && k.contains(key.as_str()) {
                        hits.push(format!("json_key:{}", redact_key_id(key)));
                    }
                }
                hits.extend(scan_json_value_for_leaks(v, forbidden_keys, depth + 1)?);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                hits.extend(scan_json_value_for_leaks(item, forbidden_keys, depth + 1)?);
            }
        }
        _ => {}
    }
    Ok(hits)
}

/// Strict recursive-descent JSON parser rejecting duplicate keys, NaN/Inf/1e999,
/// trailing garbage, and depth > 64 without panicking.
pub fn strict_parse_json(input: &str) -> Result<Value, String> {
    let mut parser = StrictParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("Trailing characters after JSON value".to_string());
    }
    Ok(val)
}

struct StrictParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting depth exceeded 64".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b't') => self.parse_literal(b"true", Value::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", Value::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", Value::Null),
            Some(b'N') if self.bytes.get(self.pos..self.pos + 3) == Some(b"NaN") => {
                Err("Non-finite float literal NaN rejected".to_string())
            }
            Some(b'I') if self.bytes.get(self.pos..self.pos + 8) == Some(b"Infinity") => {
                Err("Non-finite float literal Infinity rejected".to_string())
            }
            Some(b'-')
                if self.bytes.get(self.pos..self.pos + 9) == Some(b"-Infinity") =>
            {
                Err("Non-finite float literal -Infinity rejected".to_string())
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err("Unexpected token in JSON".to_string()),
            None => Err("Unexpected end of JSON input".to_string()),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: Value) -> Result<Value, String> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err("Invalid JSON literal".to_string())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = Map::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("Expected string key in JSON object".to_string());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("Expected ':' after JSON object key".to_string());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.contains_key(&key) {
                // DEF-B03: NEVER echo raw key name in error message!
                return Err("Duplicate JSON key rejected".to_string());
            }
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err("Expected ',' or '}' in JSON object".to_string()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(arr));
        }
        loop {
            let val = self.parse_value(depth)?;
            arr.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(arr));
                }
                _ => return Err("Expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        let start = self.pos;
        self.pos += 1; // '"'
        while let Some(b) = self.peek() {
            if b == b'\\' {
                self.pos += 2;
                if self.pos > self.bytes.len() {
                    return Err("Unterminated escape in JSON string".to_string());
                }
            } else if b == b'"' {
                self.pos += 1;
                let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                return serde_json::from_str::<String>(slice)
                    .map_err(|_| "Invalid JSON string escape".to_string());
            } else if b < 0x20 {
                return Err("Unescaped control character in JSON string".to_string());
            } else {
                self.pos += 1;
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("Invalid JSON number".to_string()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("Invalid fractional JSON number".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("Invalid exponent in JSON number".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "Invalid UTF-8 in JSON number".to_string())?;
        if !is_float {
            if let Ok(i) = slice.parse::<i64>() {
                return Ok(Value::Number(Number::from(i)));
            }
            if let Ok(u) = slice.parse::<u64>() {
                return Ok(Value::Number(Number::from(u)));
            }
        }
        let f = slice
            .parse::<f64>()
            .map_err(|_| "Invalid float in JSON number".to_string())?;
        if !f.is_finite() {
            return Err("Non-finite float overflow rejected".to_string());
        }
        Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| "Non-finite float rejected".to_string())
    }
}
