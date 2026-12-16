use std::cmp::Ordering;
use std::fmt::Write as _;

use serde_json::Value;

/// Returns `true` if object key `a` sorts strictly before `b` under `CryptPad`'s
/// `Sortify` ordering:
///
/// 1. Keys matching `^(0|[1-9]\d*)$` come first in ascending numeric order.
/// 2. All other keys follow in JavaScript UTF-16 code-unit lexicographical order.
#[must_use]
pub fn sortify_key_lt(a: &str, b: &str) -> bool {
    sortify_key_cmp(a, b) == Ordering::Less
}

/// Serializes a JSON value as compact canonical JSON using `CryptPad`'s `Sortify`
/// object key ordering.
#[must_use]
pub fn sortify_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn is_canonical_uint(s: &str) -> bool {
    if s == "0" {
        return true;
    }
    let Some(first) = s.as_bytes().first().copied() else {
        return false;
    };
    first.is_ascii_digit() && first != b'0' && s.bytes().all(|b| b.is_ascii_digit())
}

fn sortify_key_cmp(a: &str, b: &str) -> Ordering {
    match (is_canonical_uint(a), is_canonical_uint(b)) {
        (true, true) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.encode_utf16().cmp(b.encode_utf16()),
    }
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => out.push_str(&num.to_string()),
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(ka, _), (kb, _)| sortify_key_cmp(ka, kb));
            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                write_value(val, out);
            }
            out.push('}');
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        if ch == '"' {
            out.push_str("\\\"");
        } else if ch == '\\' {
            out.push_str("\\\\");
        } else if ch == '\u{0008}' {
            out.push_str("\\b");
        } else if ch == '\u{000C}' {
            out.push_str("\\f");
        } else if ch == '\n' {
            out.push_str("\\n");
        } else if ch == '\r' {
            out.push_str("\\r");
        } else if ch == '\t' {
            out.push_str("\\t");
        } else if ch < '\u{0020}' {
            let code = u32::from(ch);
            let _ = write!(out, "\\u{code:04x}");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}
