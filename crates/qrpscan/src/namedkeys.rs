//! qrp-mcp 0.60.0 `detectors.named_private_keys` (row 550): a private key as base64 or hex under a
//! name that says so, in JSON or YAML. The value is never quoted.

use crate::pyre;
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

macro_rules! re {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| pyre::compile($p, "").unwrap())
    }};
    ($p:expr, $f:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| pyre::compile($p, $f).unwrap())
    }};
}

fn hit(re: &Regex, text: &str) -> bool {
    re.is_match(text).unwrap_or(false)
}

fn private_key_name(name: &str) -> bool {
    hit(re!(r"(?:private[_-]?key|priv[_-]?key)(?:[_-]?(?:b64|base64|bytes|raw|der))?$", "i"), name)
}

const FAMILY_FIELDS: &[&str] = &["kem", "alg", "algorithm", "curve", "crv", "kty", "key_type", "keytype", "type"];

fn family_word(w: &str) -> Option<&'static str> {
    Some(match w {
        "x25519" => "X25519",
        "x448" => "X448",
        "ed25519" => "Ed25519",
        "ed448" => "Ed448",
        "secp256k1" => "ECDSA",
        "p-256" | "p256" | "secp256r1" | "prime256v1" | "p-384" | "secp384r1" | "p-521" | "secp521r1" | "ec" => "EC",
        "rsa" => "RSA",
        _ => return None,
    })
}

/// `_key_bytes`: hex where every character is a hex digit, base64 otherwise.
fn key_bytes(value: &str) -> (Option<Vec<u8>>, &'static str) {
    let text = if value.starts_with("0x") || value.starts_with("0X") { &value[2..] } else { value };
    if text.len() % 2 == 0 && !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect();
        return (Some(bytes), "hex");
    }
    let t = value.replace('-', "+").replace('_', "/");
    let pad = "=".repeat((4 - t.len() % 4) % 4);
    (crate::der::b64decode_strict(format!("{t}{pad}").as_bytes()), "base64")
}

/// `len(line) - len(line.lstrip(" -"))`
fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches([' ', '-']).len()
}

fn family_beside(lines: &[String], index: usize) -> Option<&'static str> {
    let beside = re!(r#"^\s*(?:-\s*)?["']?(\w+)["']?\s*:\s*["']?([\w-]+)"#);
    let own = indent(&lines[index]);
    for step in [-1i64, 1] {
        let mut n = index as i64 + step;
        while n >= 0 && (n as usize) < lines.len() {
            let other = &lines[n as usize];
            let s = crate::text::py_strip(other);
            if s.is_empty() || ["{", "}", "},", "[", "]", "],"].contains(&s) || indent(other) < own {
                break;
            }
            if indent(other) == own {
                if let Ok(Some(f)) = beside.captures(other.as_str()) {
                    if FAMILY_FIELDS.contains(&f[1].to_lowercase().as_str()) {
                        if let Some(fam) = family_word(&f[2].to_lowercase()) {
                            return Some(fam);
                        }
                    }
                }
            }
            n += step;
        }
    }
    None
}

fn named_key_row(number: usize, name: &str, raw: &[u8], beside: Option<&str>, encoding: &str) -> Option<Map<String, Value>> {
    let mut row = Map::new();
    row.insert("line".into(), json!(number));
    row.insert("type".into(), json!(format!("private key in {encoding} under a name")));
    row.insert("name".into(), json!(name.chars().take(60).collect::<String>()));
    let mut description = format!("private key material: a value in {encoding} under a private-key name (`name`); its value is not quoted");
    let fields = crate::certificates::der_private_key_fields(raw);
    const RAW_KEY_BYTES: &[usize] = &[32, 48, 56, 57, 64, 66];
    if fields.get("key_algorithm").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
        row.insert("description".into(), json!(description));
        for (k, v) in fields {
            row.insert(k, v);
        }
        return Some(row);
    }
    if beside.is_none() && !RAW_KEY_BYTES.contains(&raw.len()) {
        return None;
    }
    if let Some(b) = beside {
        row.insert("description".into(), json!(description));
        row.insert("key_algorithm".into(), json!(b));
        return Some(row);
    }
    description += &format!("; {} bytes and no field beside them naming a family{}", raw.len(), if raw.len() == 32 { " (X25519, Ed25519 and an EC scalar are all 32 bytes)" } else { "" });
    row.insert("description".into(), json!(description));
    row.insert("key_unread".into(), json!("family_not_named"));
    row.insert("key_bytes".into(), json!(raw.len()));
    Some(row)
}

/// Python's `json.dumps(key)` for a key (ASCII escapes, as the default ensure_ascii).
fn dumps(key: &str) -> String {
    let mut out = String::from("\"");
    for c in key.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_named_keys(lines: &[String]) -> Option<Vec<Map<String, Value>>> {
    let doc: Value = serde_json::from_str(&lines.join("\n")).ok()?;
    let mut out: Vec<Map<String, Value>> = vec![];
    fn walk(node: &Value, lines: &[String], out: &mut Vec<Map<String, Value>>) {
        if let Value::Array(items) = node {
            for item in items {
                walk(item, lines, out);
            }
        }
        let Value::Object(obj) = node else { return };
        let beside = obj.iter().find_map(|(k, v)| {
            let v = v.as_str()?;
            if FAMILY_FIELDS.contains(&k.to_lowercase().as_str()) { family_word(&v.to_lowercase()) } else { None }
        });
        let value_re = re!(r"^(?:0x)?[A-Za-z0-9+/_=-]{20,}$");
        for (key, value) in obj {
            if let Some(v) = value.as_str() {
                if private_key_name(key) && hit(value_re, v) {
                    let (raw, encoding) = key_bytes(v);
                    if let Some(raw) = raw.filter(|r| r.len() >= 16) {
                        let used: Vec<usize> = out.iter().filter_map(|r| r["line"].as_u64().map(|n| n as usize)).collect();
                        let k = dumps(key);
                        let number = lines.iter().enumerate().map(|(i, l)| (i + 1, l)).find(|(i, l)| l.contains(v) && l.contains(&k) && !used.contains(i)).map(|(i, _)| i)
                            .or_else(|| lines.iter().position(|l| l.contains(v)).map(|i| i + 1))
                            .unwrap_or(1);
                        if let Some(row) = named_key_row(number, key, &raw, beside, encoding) {
                            out.push(row);
                        }
                    }
                }
            }
            walk(value, lines, out);
        }
    }
    walk(&doc, lines, &mut out);
    out.sort_by_key(|r| r["line"].as_u64().unwrap());
    Some(out)
}

/// `named_private_keys(lines, json_file)`
pub fn named_private_keys(lines: &[String], json_file: bool) -> Vec<Map<String, Value>> {
    if json_file {
        if let Some(parsed) = json_named_keys(lines) {
            return parsed;
        }
    }
    let named = re!(r#"^\s*(?:-\s*)?["']?([\w.-]+)["']?\s*:\s*["']?((?:0x)?[A-Za-z0-9+/_=-]{20,})["']?\s*,?\s*$"#);
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        let Ok(Some(m)) = named.captures(line.as_str()) else { continue };
        if !private_key_name(&m[1]) {
            continue;
        }
        let (raw, encoding) = key_bytes(&m[2]);
        let Some(raw) = raw.filter(|r| r.len() >= 16) else { continue };
        if let Some(row) = named_key_row(i + 1, &m[1], &raw, family_beside(lines, i), encoding) {
            out.push(row);
        }
    }
    out
}
