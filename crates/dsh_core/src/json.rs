//! Tolerant JSON readers shared by the parsers, ported from `json.dart`.
//!
//! The Host validates everything it receives but the client must never crash
//! on a newer Host that adds fields or event types, so every reader returns
//! `None` instead of throwing on a shape it does not expect.

use serde_json::Value;

pub type JsonMap = serde_json::Map<String, Value>;

pub fn as_map(value: &Value) -> Option<&JsonMap> {
    match value {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

pub fn as_map_owned(value: Value) -> Option<JsonMap> {
    match value {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

pub fn as_map_or_empty(value: Option<&Value>) -> &JsonMap {
    static EMPTY: std::sync::OnceLock<JsonMap> = std::sync::OnceLock::new();
    value.and_then(as_map).unwrap_or_else(|| EMPTY.get_or_init(JsonMap::new))
}

pub fn as_list(value: &Value) -> Option<&Vec<Value>> {
    match value {
        Value::Array(a) => Some(a),
        _ => None,
    }
}

pub fn as_list_or_empty(value: Option<&Value>) -> &[Value] {
    value.and_then(as_list).map(|v| v.as_slice()).unwrap_or(&[])
}

pub fn as_string(value: Option<&Value>) -> Option<&str> {
    match value {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

pub fn as_bool(value: Option<&Value>) -> Option<bool> {
    match value {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

pub fn as_int(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f.fract() == 0.0 {
                    Some(f as i64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn as_num(value: Option<&Value>) -> Option<f64> {
    match value {
        Some(Value::Number(n)) => n.as_f64(),
        _ => None,
    }
}

/// Milliseconds since the epoch; `None` when absent or not an integer.
pub fn as_epoch_ms(value: Option<&Value>) -> Option<i64> {
    as_int(value)
}

/// Reads a list of strings, dropping non-string members.
pub fn as_string_list(value: Option<&Value>) -> Vec<String> {
    as_list_or_empty(value)
        .iter()
        .filter_map(|v| match v {
            Value::String(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

/// Decodes JSON text; `None` when the text is not JSON.
pub fn try_decode_json(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok()
}

/// RFC 4122 version-4 UUID, used for rpc ids, stream ids and request ids.
pub fn uuid_v4() -> String {
    uuid::Uuid::new_v4().to_string()
}
