//! `framework_keys.py` (qrp-mcp 0.58.0, row 795): a symmetric key or secret written literally in
//! a web framework's configuration (ASP.NET `<machineKey>`, Django/Flask `SECRET_KEY`, Rails
//! `secret_key_base`, Laravel `APP_KEY`) is an embedded key with `key_material: "shared secret"`.
//! The patterns are qrp-mcp's, compiled through `pyre`.

use crate::pyre;
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

pub const BYTES: &[&[u8]] = &[b"machineKey", b"SECRET_KEY", b"secret_key", b"secret_key_base", b"APP_KEY"];

const VALIDATION: &[(&str, &str)] = &[
    ("HMACSHA256", "HMAC-SHA256"),
    ("HMACSHA384", "HMAC-SHA384"),
    ("HMACSHA512", "HMAC-SHA512"),
    ("SHA1", "HMAC-SHA1"),
    ("MD5", "HMAC-MD5"),
    ("AES", "AES"),
    ("3DES", "3DES"),
];
const DECRYPTION: &[(&str, &str)] = &[("AES", "AES"), ("3DES", "3DES"), ("DES", "DES")];

struct P {
    machine_key: Regex,
    attr: Regex,
    hex: Regex,
    framework: Vec<(&'static str, Regex)>,
    from_elsewhere: Regex,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| {
        let c = |pat: &str, flags: &str| pyre::compile(pat, flags).unwrap();
        // `(?P=q)` is written `\k<q>` for fancy-regex.
        let literal = r#"(?P<q>["'])(?P<v>[^"'\n]{16,})\k<q>"#;
        P {
            machine_key: c(r"<machineKey\b([^>]*)>", "i"),
            attr: c(r#"\b(validationKey|decryptionKey|validation|decryption)\s*=\s*"([^"]*)""#, "i"),
            hex: c(r"^(?:[0-9A-Fa-f]{16,})$", ""),
            framework: vec![
                ("Django/Flask SECRET_KEY", c(&format!(r"^(?:\s*SECRET_KEY\s*=\s*{literal})"), "")),
                (
                    "Flask secret key",
                    c(&format!(r#"^(?:\s*\w+\.(?:secret_key\s*=|config\s*\[\s*["']SECRET_KEY["']\s*\]\s*=)\s*{literal})"#), ""),
                ),
                (
                    "Rails secret_key_base",
                    c(r#"^(?:\s*secret_key_base\s*:\s*(?:(?P<q>["'])(?P<v>[^"'\n]{16,})\k<q>|(?P<v2>[0-9A-Za-z+/=]{16,})\s*$))"#, ""),
                ),
                (
                    "Laravel APP_KEY",
                    c(r#"^(?:\s*APP_KEY\s*=\s*["']?(?P<v>base64:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/=]{16,})["']?\s*$)"#, ""),
                ),
            ],
            from_elsewhere: c(r"environ|getenv|ENV\[|<%=|\$\{|\{\{", ""),
        }
    })
}

/// `scan`: embedded-key rows for the framework secrets written in this file (no path).
pub fn scan(lines: &[String]) -> Vec<Map<String, Value>> {
    let p = p();
    let mut out = vec![];
    let text = lines.join("\n");
    for m in p.machine_key.captures_iter(&text).filter_map(Result::ok) {
        let number = memchr::memchr_iter(b'\n', &text.as_bytes()[..m.get(0).unwrap().start()]).count() + 1;
        let mut attrs: Vec<(String, String)> = vec![];
        for a in p.attr.captures_iter(m.get(1).unwrap().as_str()).filter_map(Result::ok) {
            let (k, v) = (a.get(1).unwrap().as_str().to_lowercase(), a.get(2).unwrap().as_str().to_string());
            match attrs.iter_mut().find(|(x, _)| *x == k) {
                Some(e) => e.1 = v,
                None => attrs.push((k, v)),
            }
        }
        let get = |k: &str| attrs.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
        for (name, alg_attr, table) in [("validationKey", "validation", VALIDATION), ("decryptionKey", "decryption", DECRYPTION)] {
            let value = get(&name.to_lowercase());
            if !p.hex.is_match(&value).unwrap_or(false) {
                continue;
            }
            let alg = get(alg_attr);
            let bits = value.chars().count() * 4;
            let mut row = Map::new();
            row.insert("line".into(), json!(number));
            row.insert("type".into(), json!(format!("ASP.NET machineKey {name}")));
            row.insert("key_material".into(), json!("shared secret"));
            row.insert("key_size".into(), json!(bits));
            if let Some((_, named)) = table.iter().find(|(k, _)| *k == alg.to_uppercase()) {
                row.insert("key_algorithm".into(), json!(named));
            }
            let with = if alg.is_empty() { String::new() } else { format!(", {alg_attr} {alg}") };
            row.insert(
                "description".into(),
                json!(format!(
                    "ASP.NET machineKey {name} written in the file ({bits} bits{with}): whoever reads the file can forge or decrypt what the key protects. Not a quantum finding; rotate it if the file was exposed."
                )),
            );
            out.push(row);
        }
    }
    for (i, line) in lines.iter().enumerate() {
        if p.from_elsewhere.is_match(line).unwrap_or(false) {
            continue;
        }
        for (kind, pattern) in &p.framework {
            let Ok(Some(m)) = pattern.captures(line) else { continue };
            let value = m
                .name("v")
                .map(|v| v.as_str())
                .filter(|v| !v.is_empty())
                .or_else(|| m.name("v2").map(|v| v.as_str()))
                .unwrap_or("");
            let mut row = Map::new();
            row.insert("line".into(), json!(i + 1));
            row.insert("type".into(), json!(kind));
            row.insert("key_material".into(), json!("shared secret"));
            row.insert(
                "description".into(),
                json!(format!(
                    "{kind} written in the file ({} characters): the framework's signing secret, held by whoever reads the file. Not a quantum finding; rotate it if the file was exposed.",
                    value.chars().count()
                )),
            );
            out.push(row);
            break;
        }
    }
    out
}
