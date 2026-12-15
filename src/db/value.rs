use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;

/// Truncate a string by Unicode scalar values (chars) to `max_len`, incrementing `truncated_count` if cut.
pub fn truncate_string(s: String, max_len: usize, truncated_count: &mut usize) -> Value {
    let char_count = s.chars().count();
    if char_count <= max_len {
        Value::String(s)
    } else {
        *truncated_count += 1;
        let cut: String = s.chars().take(max_len).collect();
        Value::String(cut)
    }
}

/// Truncate raw bytes to `max_len` BEFORE Base64 encoding (matching dbeaver-mcp spec).
pub fn encode_bytes(bytes: &[u8], max_len: usize, truncated_count: &mut usize) -> Value {
    let slice = if bytes.len() > max_len {
        *truncated_count += 1;
        &bytes[..max_len]
    } else {
        bytes
    };
    Value::String(STANDARD.encode(slice))
}

/// Serialize a JSON value cleanly, truncating if its stringified form exceeds `max_len`.
pub fn limit_json_value(v: Value, max_len: usize, truncated_count: &mut usize) -> Value {
    match v {
        Value::String(s) => truncate_string(s, max_len, truncated_count),
        other => {
            let serialized = other.to_string();
            if serialized.chars().count() <= max_len {
                other
            } else {
                *truncated_count += 1;
                let cut: String = serialized.chars().take(max_len).collect();
                Value::String(cut)
            }
        }
    }
}

/// Convert a Decimal string into a compact JSON representation without precision loss.
pub fn decimal_to_json(dec: rust_decimal::Decimal) -> Value {
    let normalized = dec.normalize();
    if normalized.scale() == 0 {
        if let Ok(i) = normalized.to_string().parse::<i64>() {
            return Value::Number(i.into());
        }
    }
    let s = normalized.to_string();
    // Preserve exact precision as string if many significant digits; otherwise JSON number if exact.
    if s.len() <= 15 {
        if let Ok(f) = s.parse::<f64>() {
            if let Some(n) = serde_json::Number::from_f64(f) {
                if n.to_string() == s {
                    return Value::Number(n);
                }
            }
        }
    }
    Value::String(s)
}
