//! String-aware, byte-bounded JSONC parser for Tier-1 AI tuning bundles.
//!
//! Guarantees:
//! - Strips `//` line comments and `/* ... */` block comments strictly outside
//!   JSON string literals while preserving newlines for accurate diagnostics.
//! - Rejects payloads exceeding `max_bytes`, NUL bytes, unterminated block
//!   comments, nesting deeper than 32, duplicate object keys at any level,
//!   unsafe integers outside `[-MAX_D1_SAFE_INTEGER, MAX_D1_SAFE_INTEGER]`,
//!   and decoded forbidden ASCII control characters inside string values.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use thiserror::Error;

use crate::dataset_policy::MAX_D1_SAFE_INTEGER;

/// Hard upper bound for one JSONC/JSON tuning apply or preview payload (32 KiB).
pub const MAX_TUNING_BUNDLE_JSONC_BYTES: usize = 32 * 1024;
/// Hard upper bound for one serialized per-scope JSON document (16 KiB, matching Migration 0112).
pub const MAX_TUNING_SCOPE_JSON_BYTES: usize = 16 * 1024;

const MAX_JSON_DEPTH: usize = 32;

/// Structured JSONC parsing error with 1-based line and column when available.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum JsoncError {
    /// Input exceeds the configured byte limit.
    #[error("JSONC payload exceeds maximum {limit} bytes (got {actual} bytes)")]
    PayloadTooLarge {
        /// Actual byte length.
        actual: usize,
        /// Hard limit.
        limit: usize,
    },
    /// Input contains a literal NUL byte.
    #[error("JSONC payload contains forbidden NUL byte at line {line}, column {column}")]
    NulByte {
        /// 1-based line number.
        line: usize,
        /// 1-based column number.
        column: usize,
    },
    /// Unterminated `/*` block comment.
    #[error("unterminated block comment starting at line {line}, column {column}")]
    UnterminatedBlockComment {
        /// 1-based start line.
        line: usize,
        /// 1-based start column.
        column: usize,
    },
    /// JSON syntax or strict-validation failure.
    #[error("JSONC parse error: {message}")]
    Parse {
        /// Human- and AI-readable error detail.
        message: String,
        /// Optional 1-based line number.
        line: Option<usize>,
        /// Optional 1-based column number.
        column: Option<usize>,
    },
}

/// Strips `//` and `/* ... */` comments outside JSON string literals while
/// preserving every `\n` so subsequent JSON diagnostics match original lines.
///
/// # Errors
///
/// Returns [`JsoncError`] if `input` exceeds `max_bytes`, contains a NUL byte,
/// or has an unterminated block comment.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass string-aware JSONC scanner preserving exact line/column numbers"
)]
pub fn strip_jsonc_comments(input: &str, max_bytes: usize) -> Result<String, JsoncError> {
    if input.len() > max_bytes {
        return Err(JsoncError::PayloadTooLarge {
            actual: input.len(),
            limit: max_bytes,
        });
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return Err(JsoncError::NulByte { line, column: col });
        }
        if in_string {
            let ch = input[i..].chars().next().ok_or_else(|| JsoncError::Parse {
                message: "unexpected end of UTF-8 string".to_owned(),
                line: Some(line),
                column: Some(col),
            })?;
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            i += ch.len_utf8();
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            col += 1;
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            // Line comment: terminate on CR or LF (handling CRLF as one line ending)
            // and emit spaces for every comment char so error columns stay exact.
            out.push(' ');
            out.push(' ');
            i += 2;
            col += 2;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                if bytes[i] == 0 {
                    return Err(JsoncError::NulByte { line, column: col });
                }
                let ch = input[i..].chars().next().ok_or_else(|| JsoncError::Parse {
                    message: "unexpected end of UTF-8 line comment".to_owned(),
                    line: Some(line),
                    column: Some(col),
                })?;
                out.push(' ');
                i += ch.len_utf8();
                col += 1;
            }
            // If terminated by bare CR (not followed by LF), replace CR with LF so
            // subsequent fields start on a new line and never hide behind the comment.
            if i < bytes.len()
                && bytes[i] == b'\r'
                && (i + 1 >= bytes.len() || bytes[i + 1] != b'\n')
            {
                out.push('\n');
                i += 1;
                line += 1;
                col = 1;
            }
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start_line = line;
            let start_col = col;
            out.push(' ');
            i += 2;
            col += 2;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == 0 {
                    return Err(JsoncError::NulByte { line, column: col });
                }
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push(' ');
                    i += 2;
                    col += 2;
                    closed = true;
                    break;
                }
                let ch = input[i..].chars().next().ok_or_else(|| JsoncError::Parse {
                    message: "unexpected end of UTF-8 block comment".to_owned(),
                    line: Some(line),
                    column: Some(col),
                })?;
                if ch == '\n' {
                    out.push('\n');
                    line += 1;
                    col = 1;
                } else {
                    out.push(' ');
                    col += 1;
                }
                i += ch.len_utf8();
            }
            if !closed {
                return Err(JsoncError::UnterminatedBlockComment {
                    line: start_line,
                    column: start_col,
                });
            }
            continue;
        }

        let ch = input[i..].chars().next().ok_or_else(|| JsoncError::Parse {
            message: "unexpected end of UTF-8 input".to_owned(),
            line: Some(line),
            column: Some(col),
        })?;
        out.push(ch);
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
        i += ch.len_utf8();
    }

    Ok(out)
}

/// Parses an already comment-stripped JSON string into a strict [`serde_json::Value`].
///
/// # Errors
///
/// Returns [`JsoncError`] on any syntax or strict-value violation.
pub fn parse_strict_json_stripped(stripped: &str) -> Result<Value, JsoncError> {
    let mut deserializer = serde_json::Deserializer::from_str(stripped);
    let value = StrictValueSeed { depth: 0 }
        .deserialize(&mut deserializer)
        .map_err(|err| JsoncError::Parse {
            message: err.to_string(),
            line: Some(err.line()),
            column: Some(err.column()),
        })?;
    deserializer.end().map_err(|err| JsoncError::Parse {
        message: format!("trailing characters after JSON value: {err}"),
        line: Some(err.line()),
        column: Some(err.column()),
    })?;
    Ok(value)
}

/// Parses a JSONC string into a strict [`serde_json::Value`], rejecting
/// duplicate object keys, unsafe integers, decoded control characters inside
/// strings, trailing tokens, and excessive nesting depth.
///
/// # Errors
///
/// Returns [`JsoncError`] on any lexical, syntax, or strict-value violation.
pub fn parse_strict_jsonc_value(input: &str, max_bytes: usize) -> Result<Value, JsoncError> {
    let stripped = strip_jsonc_comments(input, max_bytes)?;
    parse_strict_json_stripped(&stripped)
}

fn skip_ws_and_comments(bytes: &[u8], i: &mut usize) -> Option<()> {
    while *i < bytes.len() {
        match bytes[*i] {
            b' ' | b'\t' | b'\n' | b'\r' => *i += 1,
            b'/' if *i + 1 < bytes.len() && bytes[*i + 1] == b'/' => {
                *i += 2;
                while *i < bytes.len() && bytes[*i] != b'\n' && bytes[*i] != b'\r' {
                    *i += 1;
                }
            }
            b'/' if *i + 1 < bytes.len() && bytes[*i + 1] == b'*' => {
                *i += 2;
                let mut closed = false;
                while *i + 1 < bytes.len() {
                    if bytes[*i] == b'*' && bytes[*i + 1] == b'/' {
                        *i += 2;
                        closed = true;
                        break;
                    }
                    *i += 1;
                }
                if !closed {
                    return None;
                }
            }
            _ => break,
        }
    }
    Some(())
}

fn skip_json_string(bytes: &[u8], i: &mut usize) -> Option<(usize, usize)> {
    if bytes.get(*i) != Some(&b'"') {
        return None;
    }
    let start = *i;
    *i += 1;
    let mut escaped = false;
    while *i < bytes.len() {
        let b = bytes[*i];
        *i += 1;
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some((start, *i));
        }
    }
    None
}

fn skip_jsonc_value(bytes: &[u8], i: &mut usize, depth: usize) -> Option<(usize, usize)> {
    if depth > MAX_JSON_DEPTH {
        return None;
    }
    skip_ws_and_comments(bytes, i)?;
    let start = *i;
    match *bytes.get(*i)? {
        b'"' => skip_json_string(bytes, i),
        b'{' => {
            *i += 1;
            skip_ws_and_comments(bytes, i)?;
            if bytes.get(*i) == Some(&b'}') {
                *i += 1;
                return Some((start, *i));
            }
            loop {
                skip_ws_and_comments(bytes, i)?;
                skip_json_string(bytes, i)?;
                skip_ws_and_comments(bytes, i)?;
                if bytes.get(*i) != Some(&b':') {
                    return None;
                }
                *i += 1;
                skip_jsonc_value(bytes, i, depth + 1)?;
                skip_ws_and_comments(bytes, i)?;
                match *bytes.get(*i)? {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        return Some((start, *i));
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            *i += 1;
            skip_ws_and_comments(bytes, i)?;
            if bytes.get(*i) == Some(&b']') {
                *i += 1;
                return Some((start, *i));
            }
            loop {
                skip_jsonc_value(bytes, i, depth + 1)?;
                skip_ws_and_comments(bytes, i)?;
                match *bytes.get(*i)? {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        return Some((start, *i));
                    }
                    _ => return None,
                }
            }
        }
        _ => {
            while *i < bytes.len()
                && !matches!(
                    bytes[*i],
                    b' ' | b'\t' | b'\n' | b'\r' | b',' | b'}' | b']' | b'/'
                )
            {
                *i += 1;
            }
            (*i > start).then_some((start, *i))
        }
    }
}

/// Scans raw JSONC input and returns the original byte span length (including
/// whitespace, comments, and JSON escapes) of every element in the top-level
/// `"scopes"` array BEFORE materializing any `serde_json::Value` tree (R6-L1).
///
/// Returns `None` if the input is not a well-formed top-level object with a
/// single `"scopes"` array (allowing strict JSON parsing to report exact errors).
#[must_use]
pub fn measure_top_level_scopes_raw_byte_spans(input: &str) -> Option<Vec<usize>> {
    let bytes = input.as_bytes();
    let mut i = 0_usize;
    skip_ws_and_comments(bytes, &mut i)?;
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    skip_ws_and_comments(bytes, &mut i)?;
    if bytes.get(i) == Some(&b'}') {
        return None;
    }
    let mut found_spans: Option<Vec<usize>> = None;
    loop {
        skip_ws_and_comments(bytes, &mut i)?;
        let (ks, ke) = skip_json_string(bytes, &mut i)?;
        let key: String = serde_json::from_str(&input[ks..ke]).ok()?;
        skip_ws_and_comments(bytes, &mut i)?;
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        skip_ws_and_comments(bytes, &mut i)?;
        if key == "scopes" {
            if found_spans.is_some() {
                return None;
            }
            if bytes.get(i) != Some(&b'[') {
                return None;
            }
            i += 1;
            skip_ws_and_comments(bytes, &mut i)?;
            let mut spans = Vec::new();
            if bytes.get(i) == Some(&b']') {
                i += 1;
            } else {
                loop {
                    let (es, ee) = skip_jsonc_value(bytes, &mut i, 1)?;
                    spans.push(ee.saturating_sub(es));
                    skip_ws_and_comments(bytes, &mut i)?;
                    match *bytes.get(i)? {
                        b',' => i += 1,
                        b']' => {
                            i += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            found_spans = Some(spans);
        } else {
            skip_jsonc_value(bytes, &mut i, 1)?;
        }
        skip_ws_and_comments(bytes, &mut i)?;
        match *bytes.get(i)? {
            b',' => i += 1,
            b'}' => break,
            _ => return None,
        }
    }
    found_spans
}

struct StrictValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        if self.depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom(format!(
                "JSON nesting exceeds maximum depth {MAX_JSON_DEPTH}"
            )));
        }
        deserializer.deserialize_any(StrictValueVisitor { depth: self.depth })
    }
}

struct StrictValueVisitor {
    depth: usize,
}

fn validate_decoded_string<E: de::Error>(s: &str) -> Result<(), E> {
    if let Some(bad) = s
        .chars()
        .find(|&c| (c as u32) <= 0x1F || (c as u32) == 0x7F)
    {
        return Err(E::custom(format!(
            "forbidden control character U+{:04X} inside JSON string",
            bad as u32
        )));
    }
    Ok(())
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict JSON value without duplicate keys or unsafe integers")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        let limit = i64::try_from(MAX_D1_SAFE_INTEGER).unwrap_or(i64::MAX);
        if v < -limit || v > limit {
            return Err(E::custom(format!(
                "integer {v} exceeds D1 safe integer range [-{limit}, {limit}]"
            )));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if v > MAX_D1_SAFE_INTEGER {
            return Err(E::custom(format!(
                "integer {v} exceeds MAX_D1_SAFE_INTEGER ({MAX_D1_SAFE_INTEGER})"
            )));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(format!(
            "floating-point number {v} is forbidden in integer-only Tier-1 tuning payloads"
        )))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        validate_decoded_string(v)?;
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        validate_decoded_string(&v)?;
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictValueSeed {
            depth: self.depth + 1,
        })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = Map::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            validate_decoded_string(&key)?;
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON object key [{key}]"
                )));
            }
            let val = map.next_value_seed(StrictValueSeed {
                depth: self.depth + 1,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_comment_like_sequences_inside_strings_and_multiline_whitespace() {
        let input = r#"{
            // top-level comment
            "reason": "keep https://example.com/a/*b*/ intact",
            /* multi-line
               block comment */
            "value": 16777216
        }"#;
        let val = parse_strict_jsonc_value(input, MAX_TUNING_BUNDLE_JSONC_BYTES).expect("valid");
        assert_eq!(
            val["reason"].as_str(),
            Some("keep https://example.com/a/*b*/ intact")
        );
        assert_eq!(val["value"].as_u64(), Some(16_777_216));
    }

    #[test]
    fn rejects_duplicate_keys_unterminated_comments_floats_and_control_chars() {
        let dup = r#"{"a": 1, "a": 2}"#;
        let err = parse_strict_jsonc_value(dup, 1024).unwrap_err();
        assert!(err.to_string().contains("duplicate JSON object key"));

        let unterm = r#"{"a": 1} /* never closed"#;
        assert!(matches!(
            parse_strict_jsonc_value(unterm, 1024),
            Err(JsoncError::UnterminatedBlockComment { .. })
        ));

        let flt = r#"{"a": 1.5}"#;
        assert!(parse_strict_jsonc_value(flt, 1024).is_err());

        let ctrl = r#"{"a": "bad\u0007bell"}"#;
        assert!(parse_strict_jsonc_value(ctrl, 1024).is_err());

        let huge = format!("{{\"a\": {}}}", MAX_D1_SAFE_INTEGER + 1);
        assert!(parse_strict_jsonc_value(&huge, 1024).is_err());
    }

    #[test]
    fn bare_cr_terminates_line_comment_without_hiding_next_field() {
        let input = "{\n// comment ending in bare CR\r\"a\": 1,\n\"b\": 2\n}";
        let val = parse_strict_jsonc_value(input, 1024).expect("valid");
        assert_eq!(val["a"].as_u64(), Some(1));
        assert_eq!(val["b"].as_u64(), Some(2));
    }

    #[test]
    fn measures_raw_scope_byte_spans_including_comments_whitespace_and_escapes() {
        let s0 = r#"{ /* comment { not a brace } */ "scope_id": "a\u0062" }"#;
        let s1 = r#"{ "scope_id": "b" }"#;
        let input = format!(r#"{{ "schema": "v1", "sc\u006fpes": [ {s0}, {s1} ] }}"#);
        let spans = measure_top_level_scopes_raw_byte_spans(&input).expect("spans");
        assert_eq!(spans, vec![s0.len(), s1.len()]);
    }
}
