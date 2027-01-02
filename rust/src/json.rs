//! Strict JSON value, parser, and the two canonical forms the Python
//! kernel signs/hashes with:
//!   * RFC 8785 (JCS) — `categories.canonical_json`, all new material.
//!   * legacy `json.dumps(sort_keys=True, separators=(",", ":"))` —
//!     `categories.canonical_json_legacy`, verify-only for pre-ed.7
//!     artefacts (approvals, delegation links, audit entries, anchors).
//!
//! Numbers keep their wire kind (integer token vs float token) because
//! the legacy form prints `1` and `1.0` differently; JCS prints both
//! as the IEEE-754 double they denote. Integers beyond i64 are parsed
//! as the double they denote (JCS-identical; legacy printing of such
//! a value differs from Python's arbitrary-precision int — declared
//! in rust/PARITY.md, and no signed field carries such a value).
//!
//! The parser is fail-closed: duplicate keys, NaN/Infinity literals,
//! non-finite results (1e999), lone surrogates, raw control
//! characters, trailing data, and nesting deeper than 200 are all
//! rejected, mirroring `ipc.parse_request_json` + `_check_finite_tree`.

use std::fmt;

pub const MAX_DEPTH: usize = 200;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

#[derive(Clone, Debug)]
pub struct JsonError(pub String);

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for JsonError {}

fn err<T>(msg: &str) -> Result<T, JsonError> {
    Err(JsonError(msg.to_string()))
}

impl Value {
    pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
        Value::Obj(
            pairs
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }
    pub fn s(v: &str) -> Value {
        Value::Str(v.to_string())
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_obj(&self) -> Option<&Vec<(String, Value)>> {
        match self {
            Value::Obj(pairs) => Some(pairs),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Arr(items) => Some(items),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    /// Numeric value as f64; bool is never a number (Python parity).
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Int(i) => Some(*i as f64),
            Value::Float(f) if f.is_finite() => Some(*f),
            _ => None,
        }
    }
    pub fn is_number(&self) -> bool {
        matches!(self, Value::Int(_) | Value::Float(_))
    }
    /// Compact JSON for wire output (not a signed form).
    pub fn to_wire(&self) -> String {
        let mut out = String::new();
        self.write_wire(&mut out);
        out
    }
    fn write_wire(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Int(i) => out.push_str(&i.to_string()),
            Value::Float(f) => out.push_str(&py_float_repr(*f)),
            Value::Str(s) => write_json_string(s, out),
            Value::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_wire(out);
                }
                out.push(']');
            }
            Value::Obj(pairs) => {
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(k, out);
                    out.push(':');
                    v.write_wire(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------- parser

pub fn parse(raw: &[u8]) -> Result<Value, JsonError> {
    let text = std::str::from_utf8(raw).map_err(|_| JsonError("not UTF-8".into()))?;
    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let v = p.value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return err("trailing data after JSON value");
    }
    Ok(v)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, lit: &str) -> Result<(), JsonError> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(())
        } else {
            err("invalid literal")
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return err("nested too deeply");
        }
        match self.peek() {
            Some(b'n') => {
                self.expect("null")?;
                Ok(Value::Null)
            }
            Some(b't') => {
                self.expect("true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect("false")?;
                Ok(Value::Bool(false))
            }
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Value::Arr(items));
                }
                loop {
                    self.skip_ws();
                    items.push(self.value(depth + 1)?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Value::Arr(items));
                        }
                        _ => return err("expected ',' or ']' in array"),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut pairs: Vec<(String, Value)> = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Value::Obj(pairs));
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return err("object key must be a string");
                    }
                    let key = self.string()?;
                    if pairs.iter().any(|(k, _)| *k == key) {
                        return err("duplicate JSON key rejected");
                    }
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return err("expected ':' in object");
                    }
                    self.pos += 1;
                    self.skip_ws();
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Value::Obj(pairs));
                        }
                        _ => return err("expected ',' or '}' in object"),
                    }
                }
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => err("unexpected character in JSON"),
        }
    }
    fn hex4(&mut self) -> Result<u32, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return err("truncated \\u escape");
        }
        let mut v: u32 = 0;
        for i in 0..4 {
            let c = self.bytes[self.pos + i];
            let d = match c {
                b'0'..=b'9' => u32::from(c - b'0'),
                b'a'..=b'f' => u32::from(c - b'a') + 10,
                b'A'..=b'F' => u32::from(c - b'A') + 10,
                _ => return err("bad hex in \\u escape"),
            };
            v = v * 16 + d;
        }
        self.pos += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, JsonError> {
        // self.bytes[self.pos] == '"'
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or_else(|| JsonError("unterminated string".into()))?;
            match c {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let e = self.peek().ok_or_else(|| JsonError("unterminated escape".into()))?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                // High surrogate: a low one must follow.
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return err("lone surrogate in string");
                                    }
                                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    out.push(
                                        char::from_u32(cp)
                                            .ok_or_else(|| JsonError("bad code point".into()))?,
                                    );
                                } else {
                                    return err("lone surrogate in string");
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return err("lone surrogate in string");
                            } else {
                                out.push(
                                    char::from_u32(hi)
                                        .ok_or_else(|| JsonError("bad code point".into()))?,
                                );
                            }
                        }
                        _ => return err("invalid escape"),
                    }
                }
                0x00..=0x1f => return err("raw control character in string"),
                _ => {
                    // Copy one UTF-8 scalar (input already validated).
                    let start = self.pos;
                    let width = utf8_width(c);
                    self.pos += width;
                    let s = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| JsonError("invalid UTF-8 in string".into()))?;
                    out.push_str(s);
                }
            }
        }
    }
    fn number(&mut self) -> Result<Value, JsonError> {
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
            _ => return err("malformed number"),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return err("malformed number fraction");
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
                return err("malformed number exponent");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let token = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| JsonError("bad number token".into()))?;
        if !is_float {
            if let Ok(i) = token.parse::<i64>() {
                return Ok(Value::Int(i));
            }
            // Beyond i64: the double it denotes (JCS-identical).
        }
        let f: f64 = token
            .parse()
            .map_err(|_| JsonError("malformed number".into()))?;
        if !f.is_finite() {
            return err("non-finite JSON number rejected");
        }
        Ok(Value::Float(f))
    }
}

fn utf8_width(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

// ------------------------------------------------------------- JCS (RFC 8785)

/// Shortest round-trip decimal digits and exponent for a finite,
/// non-zero f64: value = digits * 10^(n - k) in ECMAScript terms,
/// where digits has k characters and no leading/trailing zero.
/// Rust's LowerExp formatting is shortest round-trip, like Python repr.
fn shortest_digits(v: f64) -> (String, i32) {
    // format!("{:e}") yields e.g. "1.2345e21", "5e-7", "1e2".
    let text = format!("{:e}", v.abs());
    let (mant, exp) = match text.split_once('e') {
        Some((m, e)) => (m.to_string(), e.parse::<i32>().unwrap_or(0)),
        None => (text, 0),
    };
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_start_matches('0').to_string();
    let trimmed = digits.trim_end_matches('0').to_string();
    // value = D.DDD * 10^exp, so n (decimal point position after the
    // first digit count) = exp + 1 regardless of trailing-zero trim.
    (trimmed, exp + 1)
}

/// ECMAScript Number::toString (RFC 8785 section 3.2.2.3), mirroring
/// `categories._jcs_number`.
pub fn jcs_number(v: f64) -> Result<String, JsonError> {
    if !v.is_finite() {
        return err("canonical_json: non-finite number (NaN/Inf rejected)");
    }
    if v == 0.0 {
        return Ok("0".to_string());
    }
    let sign = if v < 0.0 { "-" } else { "" };
    let (digits, n) = shortest_digits(v);
    let k = digits.len() as i32;
    let out = if k <= n && n <= 21 {
        let mut s = digits.clone();
        for _ in 0..(n - k) {
            s.push('0');
        }
        s
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        format!("{}.{}", &digits[..split], &digits[split..])
    } else if -6 < n && n <= 0 {
        let mut s = String::from("0.");
        for _ in 0..(-n) {
            s.push('0');
        }
        s.push_str(&digits);
        s
    } else {
        let mant = if k == 1 {
            digits.clone()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        let e = n - 1;
        format!("{}e{}{}", mant, if e >= 0 { "+" } else { "-" }, e.abs())
    };
    Ok(format!("{sign}{out}"))
}

fn jcs_string(s: &str, out: &mut String) {
    // Rust strings hold no lone surrogates, so the Python check for
    // them is structurally satisfied here.
    write_json_string(s, out);
}

fn jcs_into(v: &Value, depth: usize, out: &mut String) -> Result<(), JsonError> {
    if depth > MAX_DEPTH {
        return err("canonical_json: nested too deeply");
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(i) => {
            if i.unsigned_abs() <= 9_007_199_254_740_991 {
                out.push_str(&i.to_string());
            } else {
                out.push_str(&jcs_number(*i as f64)?);
            }
        }
        Value::Float(f) => out.push_str(&jcs_number(*f)?),
        Value::Str(s) => jcs_string(s, out),
        Value::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_into(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Obj(pairs) => {
            // RFC 8785 3.2.3: sort by UTF-16 code units.
            let mut sorted: Vec<&(String, Value)> = pairs.iter().collect();
            sorted.sort_by(|a, b| {
                a.0.encode_utf16()
                    .collect::<Vec<u16>>()
                    .cmp(&b.0.encode_utf16().collect::<Vec<u16>>())
            });
            out.push('{');
            for (i, (key, val)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_string(key, out);
                out.push(':');
                jcs_into(val, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 canonical JSON bytes (`categories.canonical_json`).
pub fn canonical_json(v: &Value) -> Result<Vec<u8>, JsonError> {
    let mut out = String::new();
    jcs_into(v, 0, &mut out)?;
    Ok(out.into_bytes())
}

// ------------------------------------------------- legacy canonical (verify)

/// Python `repr(float)` / `json.dumps` float formatting.
pub fn py_float_repr(v: f64) -> String {
    if v == 0.0 {
        return if v.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        };
    }
    if !v.is_finite() {
        // Never emitted for validated values; json.dumps(allow_nan=
        // False) would raise. Keep a non-JSON marker so any accidental
        // use fails verification instead of passing silently.
        return "NaN".to_string();
    }
    let sign = if v < 0.0 { "-" } else { "" };
    let (digits, n) = shortest_digits(v);
    let exp10 = n - 1; // value = D.DDD * 10^exp10
    let k = digits.len() as i32;
    if (-4..16).contains(&exp10) {
        // Fixed notation; integral results keep a trailing ".0".
        let body = if n >= k {
            let mut s = digits.clone();
            for _ in 0..(n - k) {
                s.push('0');
            }
            s.push_str(".0");
            s
        } else if n > 0 {
            let split = n as usize;
            format!("{}.{}", &digits[..split], &digits[split..])
        } else {
            let mut s = String::from("0.");
            for _ in 0..(-n) {
                s.push('0');
            }
            s.push_str(&digits);
            s
        };
        format!("{sign}{body}")
    } else {
        let mant = if k == 1 {
            digits.clone()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        format!(
            "{sign}{mant}e{}{:02}",
            if exp10 >= 0 { "+" } else { "-" },
            exp10.abs()
        )
    }
}

fn legacy_into(v: &Value, depth: usize, out: &mut String) -> Result<(), JsonError> {
    if depth > MAX_DEPTH {
        return err("canonical_json_legacy: nested too deeply");
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(i) => out.push_str(&i.to_string()),
        Value::Float(f) => {
            if !f.is_finite() {
                return err("canonical_json_legacy: non-finite number");
            }
            out.push_str(&py_float_repr(*f));
        }
        Value::Str(s) => write_json_string(s, out),
        Value::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                legacy_into(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Obj(pairs) => {
            // Python sort_keys: code-point order == UTF-8 byte order.
            let mut sorted: Vec<&(String, Value)> = pairs.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (i, (key, val)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                legacy_into(val, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Pre-ed.7 canonical bytes (`categories.canonical_json_legacy`),
/// for verifying artefacts signed/hashed before the JCS fix only.
pub fn canonical_json_legacy(v: &Value) -> Result<Vec<u8>, JsonError> {
    let mut out = String::new();
    legacy_into(v, 0, &mut out)?;
    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jcs_numbers_match_python() {
        // Expected values computed from categories._jcs_number rules.
        let cases = [
            (0.0, "0"),
            (-0.0, "0"),
            (1.0, "1"),
            (1.5, "1.5"),
            (100.0, "100"),
            (0.000001, "0.000001"),
            (0.0000001, "1e-7"),
            (1e21, "1e+21"),
            (1e20, "100000000000000000000"),
            (123456789.123456789, "123456789.12345679"),
            (-2.5e-8, "-2.5e-8"),
        ];
        for (v, want) in cases {
            assert_eq!(jcs_number(v).unwrap(), want, "jcs_number({v})");
        }
    }

    #[test]
    fn py_float_repr_matches_python() {
        let cases = [
            (0.0, "0.0"),
            (1.0, "1.0"),
            (1000.0, "1000.0"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5, "1.5"),
            (-0.0, "-0.0"),
        ];
        for (v, want) in cases {
            assert_eq!(py_float_repr(v), want, "py_float_repr({v})");
        }
    }

    #[test]
    fn parser_rejects_duplicates_and_non_finite() {
        assert!(parse(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse(b"1e999").is_err());
        assert!(parse(b"NaN").is_err());
        assert!(parse(br#""\ud800""#).is_err());
        assert!(parse(b"{} garbage").is_err());
        assert!(parse(br#"{"a":1}"#).is_ok());
    }

    #[test]
    fn canonical_sorts_utf16() {
        let v = parse("{\"b\":1,\"a\":2}".as_bytes()).unwrap();
        assert_eq!(canonical_json(&v).unwrap(), b"{\"a\":2,\"b\":1}");
        // Integral float: JCS "1", legacy "1.0".
        let v = parse(b"{\"x\":1.0}").unwrap();
        assert_eq!(canonical_json(&v).unwrap(), b"{\"x\":1}");
        assert_eq!(canonical_json_legacy(&v).unwrap(), b"{\"x\":1.0}");
    }
}
