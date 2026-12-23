//! Passes of `detectors._read_one`'s configuration branch over the rule loop's rows (qrp-mcp
//! 0.57.0), the ones ported so far: `_jwk_sizes` (a JWK `kid` label names nothing; an RSA
//! JWK's `kty` row takes the size of its `n`) and `_ssh_public_keys` (an `ssh-rsa` key's
//! modulus size; an `@revoked` key is a ban).

use crate::detect::Finding;
use num_bigint::BigUint;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

struct P {
    kid: regex::Regex,
    kty_rsa: regex::Regex,
    n: regex::Regex,
    ssh_rsa_blob: fancy_regex::Regex,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| P {
        kid: regex::Regex::new(r#"^\s*"kid"\s*:\s*"[^"]*"\s*,?\s*$"#).unwrap(),
        kty_rsa: regex::Regex::new(r#""kty"\s*:\s*"RSA""#).unwrap(),
        n: regex::Regex::new(r#""n"\s*:\s*"([A-Za-z0-9_-]{16,})""#).unwrap(),
        ssh_rsa_blob: crate::pyre::compile(r"(?<![\w-])ssh-rsa\s+(AAAAB3NzaC1yc2E[A-Za-z0-9+/]*={0,2})(?![A-Za-z0-9+/=])", "").unwrap(),
    })
}

/// `_jwk_sizes`
pub fn jwk_sizes(found: Vec<Finding>, lines: &[String]) -> Vec<Finding> {
    let p = p();
    let kid: BTreeSet<usize> = lines.iter().enumerate().filter(|(_, l)| p.kid.is_match(l)).map(|(i, _)| i + 1).collect();
    let mut found: Vec<Finding> = found.into_iter().filter(|f| !kid.contains(&f.line)).collect();
    let mut sizes: BTreeMap<usize, u64> = BTreeMap::new();
    let mut kty: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        if p.kty_rsa.is_match(line) {
            kty = Some(i + 1);
        }
        if let (Some(m), Some(k)) = (p.n.captures(line), kty) {
            let body = m[1].replace('-', "+").replace('_', "/");
            let padded = format!("{body}{}", "=".repeat((4 - body.len() % 4) % 4));
            let value = crate::der::b64decode(&padded).unwrap_or_default();
            if !value.is_empty() {
                sizes.insert(k, BigUint::from_bytes_be(&value).bits());
            }
            kty = None;
        }
        if crate::text::py_strip(line).starts_with('}') {
            kty = None;
        }
    }
    for f in found.iter_mut() {
        if let Some(s) = sizes.get(&f.line) {
            if f.algorithm == "RSA" {
                f.extra.insert("key_size".into(), json!(s));
            }
        }
    }
    found
}

fn ssh_rsa_bits(blob: &str) -> Option<u64> {
    let data = crate::der::b64decode_strict(blob.as_bytes())?;
    let mut fields: Vec<&[u8]> = vec![];
    let mut at = 0usize;
    while at + 4 <= data.len() && fields.len() < 3 {
        let size = u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]) as usize;
        let s = (at + 4).min(data.len());
        let e = (at + 4 + size).min(data.len());
        fields.push(&data[s..e]);
        at += 4 + size;
    }
    if fields.len() < 3 || fields[0] != b"ssh-rsa" || at > data.len() {
        return None;
    }
    let bits = BigUint::from_bytes_be(fields[2]).bits();
    (bits > 0).then_some(bits)
}

/// `_ssh_public_keys`
pub fn ssh_public_keys(found: &mut [Finding], lines: &[String]) {
    let mut sizes: BTreeMap<usize, u64> = BTreeMap::new();
    let mut revoked: BTreeSet<usize> = BTreeSet::new();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("ssh-") && !line.contains("ecdsa-") {
            continue;
        }
        if crate::text::py_lstrip(line).starts_with("@revoked") {
            revoked.insert(i + 1);
        }
        if let Ok(Some(c)) = p().ssh_rsa_blob.captures(line) {
            if let Some(bits) = ssh_rsa_bits(c.get(1).unwrap().as_str()) {
                sizes.insert(i + 1, bits);
            }
        }
    }
    for f in found.iter_mut() {
        if let Some(s) = sizes.get(&f.line) {
            if f.algorithm == "RSA" {
                f.extra.insert("key_size".into(), json!(s));
            }
        }
        if revoked.contains(&f.line) && f.evidence_kind != "comment" {
            f.evidence_kind = "ban".into();
            f.extra.insert("not_a_use_rule".into(), json!("ban list"));
        }
    }
}

fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '.' || c == '-'
}

/// `ike._secret_bits`
fn secret_bits(value: &str) -> Option<u64> {
    let head = value.get(..2).map(str::to_lowercase);
    match head.as_deref() {
        Some("0x") => {
            let d = &value[2..];
            (!d.is_empty() && d.chars().all(|c| c.is_ascii_hexdigit())).then(|| d.chars().count() as u64 * 4)
        }
        Some("0s") => crate::der::b64decode_strict(value[2..].as_bytes()).map(|b| b.len() as u64 * 8),
        _ => None,
    }
}

/// `ike.ppk_secrets`: the PPK secrets of a swanctl.conf `secrets` block, as embedded-key rows.
///
/// The same tokens as qrp-mcp's `_SWANCTL_TOKEN` (`([\w.-]+)\s*\{|\}|(?<![\w.-])secret\s*=\s*
/// ("[^"]*"|[^\s}]+)`), found in one pass: a name can only open a section from the start of its
/// run of name characters, so each run is looked at once. qrp-mcp's regex tries every position
/// of the run and is quadratic on a long one (OTCHET-M1R suspected bug 2: 94 s on one JSON).
pub fn ppk_secrets(lines: &[String]) -> Vec<serde_json::Map<String, serde_json::Value>> {
    let mut stack: Vec<String> = vec![];
    let mut out = vec![];
    for (n, line) in lines.iter().enumerate() {
        if crate::text::py_lstrip(line).starts_with('#') {
            continue;
        }
        let chars: Vec<(usize, char)> = line.char_indices().collect();
        let at = |k: usize| chars.get(k).map(|c| c.1);
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i].1;
            if c == '}' {
                stack.pop();
                i += 1;
                continue;
            }
            if !word(c) {
                i += 1;
                continue;
            }
            // A run of name characters, from its start (the previous one is not a name character).
            let mut j = i;
            while at(j).is_some_and(word) {
                j += 1;
            }
            let mut k = j;
            while at(k).is_some_and(crate::text::is_py_space) {
                k += 1;
            }
            if at(k) == Some('{') {
                let start = chars[i].0;
                let end = chars.get(j).map_or(line.len(), |c| c.0);
                stack.push(line[start..end].to_string());
                i = k + 1;
                continue;
            }
            // `secret\s*=\s*value` at the run's start.
            let rest: String = chars[i..].iter().map(|c| c.1).collect();
            if let Some(after) = rest.strip_prefix("secret") {
                let a: Vec<char> = after.chars().collect();
                let mut q = 0;
                while q < a.len() && crate::text::is_py_space(a[q]) {
                    q += 1;
                }
                if q < a.len() && a[q] == '=' {
                    q += 1;
                    while q < a.len() && crate::text::is_py_space(a[q]) {
                        q += 1;
                    }
                    let mut value: Option<(String, usize)> = None;
                    if q < a.len() && a[q] == '"' {
                        if let Some(close) = a[q + 1..].iter().position(|ch| *ch == '"') {
                            value = Some((a[q..q + close + 2].iter().collect(), q + close + 2));
                        }
                    }
                    if value.is_none() {
                        let mut e = q;
                        while e < a.len() && !crate::text::is_py_space(a[e]) && a[e] != '}' {
                            e += 1;
                        }
                        if e > q {
                            value = Some((a[q..e].iter().collect(), e));
                        }
                    }
                    if let Some((v, used)) = value {
                        if stack.len() == 2 && stack[0] == "secrets" && stack[1].starts_with("ppk") {
                            let mut row = serde_json::Map::new();
                            row.insert("line".into(), json!(n + 1));
                            row.insert("type".into(), json!("strongSwan PPK secret"));
                            row.insert("key_material".into(), json!("shared secret"));
                            row.insert(
                                "description".into(),
                                json!("secret key material: an RFC 8784 postquantum preshared key written in the file (a swanctl secrets ppk section); its value is not quoted"),
                            );
                            if let Some(bits) = secret_bits(v.trim_matches('"')).filter(|b| *b > 0) {
                                row.insert("key_size".into(), json!(bits));
                            }
                            out.push(row);
                        }
                        i += "secret".chars().count() + used;
                        continue;
                    }
                }
            }
            i = j;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn ppk_secrets_as_qrp_mcp() {
        let cases: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/ppk_secrets.json")).unwrap();
        for c in cases.as_array().unwrap() {
            let lines: Vec<String> = c["lines"].as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect();
            let got: Vec<serde_json::Value> = super::ppk_secrets(&lines).into_iter().map(serde_json::Value::Object).collect();
            assert_eq!(serde_json::Value::Array(got), c["rows"], "{:?}", &lines[..lines.len().min(3)]);
        }
    }
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = p();
}

/// `_schannel_disabled` (row 364): the names on a SCHANNEL key's header line are a ban when the
/// key sets Enabled to 0.
pub fn schannel_disabled(found: &mut [crate::detect::Finding], lines: &[String]) {
    static KEY: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static OFF: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| regex::Regex::new(r"(?i)^\s*\[-?HKEY_[^\]]*\\SCHANNEL\\(?:Ciphers|Hashes|KeyExchangeAlgorithms|Protocols)\\[^\]]+\]").unwrap());
    let off_re = OFF.get_or_init(|| regex::Regex::new(r#"(?i)^\s*"?Enabled"?\s*=\s*(?:dword:)?0+\s*$"#).unwrap());
    let mut off = std::collections::HashSet::new();
    let mut header: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        if crate::text::py_lstrip(line).starts_with('[') {
            header = key.is_match(line).then_some(i + 1);
        } else if let Some(h) = header {
            if off_re.is_match(line) {
                off.insert(h);
            }
        }
    }
    if off.is_empty() {
        return;
    }
    for f in found.iter_mut() {
        if off.contains(&f.line) && f.evidence_kind != "comment" {
            f.evidence_kind = "ban".into();
            f.extra.insert("not_a_use_rule".into(), serde_json::json!("switch off"));
        }
    }
}
