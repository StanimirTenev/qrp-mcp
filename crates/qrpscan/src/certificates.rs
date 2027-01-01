//! `certificates.py` of qrp-mcp 0.57.0: certificate, key and bundle files read by their
//! structure (`scan_certificate_file`, `_material`, `embedded_material`, `small_scalar_keys`,
//! `is_undecoded`, `unparsed_material`), PEM blocks in other files, OpenSSH and ssh.com keys,
//! SSH public keys and certificates, PKCS#12 wrappers. `cryptography`'s part is `pki.rs`.

use crate::der::{b64decode, b64decode_bytes, b64decode_strict, der_header, iter_oids};
use crate::pki::{self, KeyError, KeyInfo};
use crate::text::{decode_text, is_py_space, py_lstrip, py_strip, splitlines, take_chars};
use num_bigint::BigUint;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::OnceLock;

pub const PKI_JSON: &str = include_str!("../rules/pki.json");

pub fn pki_tables() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(PKI_JSON).expect("pki json"))
}

const CERTIFICATE_LABELS: [&str; 3] = ["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"];
const CERTIFICATE_SUFFIXES: [&str; 6] = [".der", ".crt", ".cer", ".cert", ".p7b", ".p7c"];
const SHA1_OID: &str = "1.3.14.3.2.26";
pub const BASE64_PEM_MARK: &[u8] = b"LS0tLS1CRUdJTi";

// -- Tables --------------------------------------------------------------------------------------

/// `classifier._find_oid_family`: (oid, family, status, role), longest arc first.
pub fn find_oid_family(raw: &str) -> Option<[&'static str; 4]> {
    let value = py_strip(raw);
    let mut parts = value.split('.');
    let looks = value.contains('.') && parts.all(|p| !p.is_empty() && p.chars().all(|c| c.is_numeric()));
    if !looks {
        return None;
    }
    let mut best: Option<[&'static str; 4]> = None;
    for e in pki_tables()["oid_families"].as_array().unwrap() {
        let e = e.as_array().unwrap();
        let oid = e[0].as_str().unwrap();
        if value == oid || (value.starts_with(oid) && value[oid.len()..].starts_with('.')) {
            if best.is_none_or(|b| oid.len() > b[0].len()) {
                best = Some([oid, e[1].as_str().unwrap(), e[2].as_str().unwrap(), e[3].as_str().unwrap()]);
            }
        }
    }
    best
}

fn oids_entry(oid: &str) -> Option<(Vec<String>, String)> {
    let e = pki_tables()["oids"].get(oid)?;
    Some((
        e["families"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_string()).collect(),
        e["name"].as_str().unwrap().to_string(),
    ))
}

fn composite(oid: &str) -> Option<&'static Value> {
    pki_tables()["composite_ml_dsa"].get(oid)
}

/// `_composite_fields`: {family: fields} for each half of a composite ML-DSA identifier.
fn composite_fields(oid: Option<&str>) -> Vec<(String, Map<String, Value>)> {
    let Some(entry) = oid.and_then(composite) else { return vec![] };
    let mut out: Vec<(String, Map<String, Value>)> = vec![];
    for h in entry["halves"].as_array().unwrap() {
        let family = h[0].as_str().unwrap().to_string();
        let param = h[1].as_str().unwrap_or("");
        let mut m = Map::new();
        if family == "ML-DSA" {
            m.insert("parameter_set".into(), json!(param));
        } else if family == "RSA" && !param.is_empty() {
            m.insert("key_size".into(), json!(param.parse::<i64>().unwrap_or(0)));
        } else if !param.is_empty() {
            m.insert("curve".into(), json!(param));
        }
        if let Some(e) = out.iter_mut().find(|(f, _)| *f == family) {
            e.1 = m;
        } else {
            out.push((family, m));
        }
    }
    out
}

/// `pqc_set`: (family, parameter set) a post-quantum identifier names.
pub fn pqc_set(oid: Option<&str>) -> Option<(String, String)> {
    static T: OnceLock<BTreeMap<String, (String, String)>> = OnceLock::new();
    let t = T.get_or_init(|| {
        let mut m = BTreeMap::new();
        let entries = pki_tables()["pqc_oid"].as_array().unwrap();
        for e in entries {
            let key = (e[0][0].as_str().unwrap().to_string(), e[0][1].as_str().unwrap().to_string());
            m.insert(e[1].as_str().unwrap().to_string(), key);
        }
        for e in entries {
            if e[0][0] == "SLH-DSA" {
                let dotted = e[1].as_str().unwrap();
                let last: u64 = dotted.rsplit('.').next().unwrap().parse().unwrap();
                let key = (e[0][0].as_str().unwrap().to_string(), e[0][1].as_str().unwrap().to_string());
                m.insert(format!("2.16.840.1.101.3.4.3.{}", last + 15), key);
            }
        }
        m
    });
    t.get(oid.unwrap_or("")).cloned()
}

fn ml_dsa_set(oid: &str) -> Option<&'static str> {
    match oid {
        "2.16.840.1.101.3.4.3.17" => Some("ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => Some("ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => Some("ML-DSA-87"),
        _ => None,
    }
}

pub fn curve_oid(oid: &str) -> Option<(&'static str, u64)> {
    let entry = pki_tables()["curve_oids"].get(oid)?;
    Some((entry[0].as_str()?, entry[1].as_u64()?))
}

/// `_oid_name`
fn oid_name(dotted: &str) -> String {
    if let Some(c) = composite(dotted) {
        return c["name"].as_str().unwrap().to_string();
    }
    if let Some(n) = pki_tables()["cryptography_oid_names"].get(dotted).and_then(Value::as_str) {
        if !n.is_empty() && n != "Unknown OID" {
            return n.to_string();
        }
    }
    oids_entry(dotted).map(|e| e.1).unwrap_or_else(|| dotted.to_string())
}

fn label_algorithm(label: &str) -> Option<&'static str> {
    pki_tables()["label_algorithms"].get(label).and_then(Value::as_str)
}

fn ssh_key_type(t: &str) -> Option<&'static str> {
    pki_tables()["ssh_key_types"].get(t).and_then(Value::as_str)
}

// -- Text helpers --------------------------------------------------------------------------------

pub struct PemMatch<'a> {
    pub start: usize,
    pub end: usize,
    pub label: &'a str,
    pub body: &'a str,
}

/// A PEM label at `at`: its end, where `-----` follows it.
fn pem_label(bytes: &[u8], at: usize) -> Option<usize> {
    let n = bytes[at..].iter().take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || **b == b' ' || **b == b'.').count();
    (n > 0 && bytes[at + n..].starts_with(b"-----")).then_some(at + n)
}

/// `_PEM_BLOCK.finditer`: `-----BEGIN ([A-Z0-9 .]+?)-----(.*?)-----END \1-----`, DOTALL.
pub fn pem_blocks(text: &str) -> Vec<PemMatch<'_>> {
    let mut out = vec![];
    let mut pos = 0;
    let bytes = text.as_bytes();
    // Where the last END of each label is: a BEGIN with none after it is not searched for one, or
    // a file of BEGIN lines costs their number times its size (row 1037).
    let mut last: std::collections::HashMap<&str, usize> = Default::default();
    if text.contains("-----BEGIN ") {
        for at in memchr::memmem::find_iter(bytes, "-----END ") {
            if let Some(end) = pem_label(bytes, at + 9) {
                last.insert(&text[at + 9..end], at);
            }
        }
    }
    while let Some(off) = text[pos..].find("-----BEGIN ") {
        let start = pos + off;
        let label_start = start + 11;
        // The label is the run up to the first character outside the class (`-` is outside
        // it), and the lazy `+?` can only end there.
        if let Some(i) = pem_label(bytes, label_start) {
            let label = &text[label_start..i];
            let body_start = i + 5;
            let end_marker = format!("-----END {label}-----");
            let closed = last.get(label).is_some_and(|at| *at >= body_start);
            if let Some(e) = closed.then(|| text[body_start..].find(&end_marker)).flatten() {
                let end = body_start + e + end_marker.len();
                out.push(PemMatch { start, end, label, body: &text[body_start..body_start + e] });
                pos = end;
                continue;
            }
        }
        pos = start + 1;
    }
    out
}

fn line_at_bytes(raw: &[u8], offset: usize) -> usize {
    memchr::memchr_iter(b'\n', &raw[..offset]).count() + 1
}

/// `_bare_body`: `re.sub(r"[\"']\s*\+?\s*[\"']|\\[nr]|\s", "", body)`.
pub fn bare_body(body: &str) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            let mut j = i + 1;
            while j < chars.len() && is_py_space(chars[j]) {
                j += 1;
            }
            if j < chars.len() && chars[j] == '+' {
                j += 1;
            }
            while j < chars.len() && is_py_space(chars[j]) {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '"' || chars[j] == '\'') {
                i = j + 1;
                continue;
            }
            // `\s*` and `\+?` backtrack: with no quote after the longest run, a shorter run
            // ends on a space or `+`, never a quote, so there is no match here.
        }
        if c == '\\' && i + 1 < chars.len() && (chars[i + 1] == 'n' || chars[i + 1] == 'r') {
            i += 2;
            continue;
        }
        if is_py_space(c) {
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// `_NOT_A_BODY.search`: a character outside base64, padding and RFC 1421 header text.
fn not_a_body(s: &str) -> bool {
    s.chars().any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | ':' | ',' | '-')))
}

fn is_private_key_label(label: &str) -> bool {
    label.ends_with("PRIVATE KEY")
}

// -- Key fields ----------------------------------------------------------------------------------

/// `_key_fields`
pub(crate) fn key_fields(info: Option<&KeyInfo>) -> Map<String, Value> {
    let mut m = Map::new();
    match info {
        None => {
            m.insert("key_unread".into(), json!("family_not_named"));
        }
        // `_key_info` gave {} (a key type it does not name): `_key_fields` says so.
        Some(i) if i.algorithm.is_empty() => {
            m.insert("key_unread".into(), json!("family_not_named"));
        }
        Some(i) => {
            m.insert("key_algorithm".into(), json!(i.algorithm));
            if let Some(s) = i.size.filter(|s| *s != 0) {
                m.insert("key_size".into(), json!(s));
            }
            if let Some(c) = i.curve.as_ref().filter(|c| !c.is_empty()) {
                m.insert("curve".into(), json!(c));
            }
            if let Some(p) = i.parameter_set.as_ref().filter(|p| !p.is_empty()) {
                m.insert("parameter_set".into(), json!(p));
            }
        }
    }
    m
}

fn unread(reason: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("key_unread".into(), json!(reason));
    m
}

/// `_der_element` (qrp-mcp 0.61.0): (start of contents, end) of the element at i with `tag`.
fn der_element(blob: &[u8], i: usize, tag: u8) -> Option<(usize, usize)> {
    let (len, start) = der_header(blob, i, tag)?;
    (start + len <= blob.len()).then_some((start, start + len))
}

/// `_pqc_key_fields` (qrp-mcp 0.61.0): an ML-KEM, ML-DSA or SLH-DSA key in a SubjectPublicKeyInfo
/// (public) or an unencrypted PKCS#8 PrivateKeyInfo, named from its AlgorithmIdentifier and the
/// size of its key field, never by a library (FIPS 203/204/205; RFC 9881, 9909, 9935 forms);
/// `body_not_a_key` when the size is none the standard gives; None for every other key.
pub fn pqc_key_fields(der: &[u8], public: bool) -> Option<Map<String, Value>> {
    let outer = der_element(der, 0, 0x30)?;
    let mut at = outer.0;
    if !public {
        at = der_element(der, at, 0x02)?.1;
    }
    let alg = der_element(der, at, 0x30)?;
    let oid = der_element(der, alg.0, 0x06)?;
    let (family, level) = pqc_set(Some(&crate::der::decode_oid(&der[oid.0..oid.1])))?;
    let Some(field) = der_element(der, alg.1, if public { 0x03 } else { 0x04 }) else {
        return Some(unread("body_not_a_key"));
    };
    let body = &der[field.0..field.1];
    let sizes = |f: &str, l: &str| -> Option<(usize, usize, usize)> {
        Some(match (f, l) {
            ("ML-KEM", "512") => (800, 64, 1632),
            ("ML-KEM", "768") => (1184, 64, 2400),
            ("ML-KEM", "1024") => (1568, 64, 3168),
            ("ML-DSA", "44") => (1312, 32, 2560),
            ("ML-DSA", "65") => (1952, 32, 4032),
            ("ML-DSA", "87") => (2592, 32, 4896),
            _ => return None,
        })
    };
    let ok = if family == "SLH-DSA" {
        let digits: String = level.split('-').nth(1).unwrap_or("").chars().take(3).collect();
        let n = match digits.as_str() { "128" => 16, "192" => 24, _ => 32 };
        if public { body.len() == 1 + 2 * n && body[0] == 0 } else { body.len() == 4 * n }
    } else {
        let (pk, seed, expanded) = sizes(&family, &level)?;
        if public {
            body.len() == 1 + pk && body[0] == 0
        } else {
            let seed_only = der_element(body, 0, 0x80);
            let alone = der_element(body, 0, 0x04);
            let both = der_element(body, 0, 0x30);
            let inner = both.and_then(|b| der_element(body, b.0, 0x04));
            let rest = inner.and_then(|i| der_element(body, i.1, 0x04));
            (seed_only == Some((2, body.len())) && body.len() == 2 + seed)
                || alone.is_some_and(|a| a.1 == body.len() && a.1 - a.0 == expanded)
                || matches!((both, inner, rest), (Some(b), Some(i), Some(r))
                    if b.1 == body.len() && r.1 == b.1 && i.1 - i.0 == seed && r.1 - r.0 == expanded)
        }
    };
    if !ok {
        return Some(unread("body_not_a_key"));
    }
    let mut m = Map::new();
    m.insert("key_algorithm".into(), json!(family));
    m.insert("parameter_set".into(), json!(format!("{family}-{level}")));
    Some(m)
}

/// `_pem_der` (qrp-mcp 0.61.0): the base64 between the armour lines, or nothing.
fn pem_der(pem: &str) -> Vec<u8> {
    // Each line stripped (bytes.strip): a block indented in YAML or with trailing spaces.
    let body: Vec<u8> = pem.as_bytes().split(|&c| c == b'\n' || c == b'\r')
        .map(|l| { let ws = |c: &u8| b" \t\n\r\x0b\x0c".contains(c); let a = l.iter().position(|c| !ws(c)).unwrap_or(l.len()); let b = l.iter().rposition(|c| !ws(c)).map_or(a, |i| i + 1); &l[a..b] }).filter(|l| !l.is_empty() && !l.starts_with(b"-----")).flatten().copied().collect();
    b64decode_strict(&body).unwrap_or_default()
}

/// `_load_der_private_key` (qrp-mcp 0.61.0: a post-quantum key by its structure first).
pub fn der_private_key_fields(raw: &[u8]) -> Map<String, Value> {
    if let Some(f) = pqc_key_fields(raw, false) {
        return if f.contains_key("key_algorithm") { f } else { Map::new() };
    }
    pki::load_der_private_key(raw).map(|k| key_fields(Some(&k))).unwrap_or_default()
}

/// `_load_private_key`
pub fn load_private_key(pem: &str) -> Map<String, Value> {
    if pem.starts_with("-----BEGIN PRIVATE KEY-----") {
        if let Some(f) = pqc_key_fields(&pem_der(pem), false) {
            return f;
        }
    }
    match pki::load_pem_private_key(pem) {
        Ok(info) => key_fields(Some(&info)),
        Err(KeyError::Password) => unread("password_protected"),
        Err(KeyError::NotAKey) => unread("body_not_a_key"),
    }
}

/// `_load_public_key`
fn load_public_key(pem: &str) -> Map<String, Value> {
    if pem.starts_with("-----BEGIN PUBLIC KEY-----") {
        if let Some(f) = pqc_key_fields(&pem_der(pem), true) {
            return if f.contains_key("key_algorithm") { f } else { Map::new() };
        }
    }
    match pki::load_pem_public_key(pem) {
        Some(info) => key_fields(Some(&info)),
        None => Map::new(),
    }
}

/// `_openssh_key_fields`
fn openssh_key_fields(body: &str) -> Map<String, Value> {
    let Some(blob) = b64decode(body) else { return unread("family_not_named") };
    let magic = b"openssh-key-v1\0";
    if !blob.starts_with(magic) {
        return unread("body_not_a_key");
    }
    fn read_u32(b: &[u8], at: usize) -> usize {
        let end = (at + 4).min(b.len());
        let start = at.min(end);
        b[start..end].iter().fold(0usize, |n, x| (n << 8) | *x as usize)
    }
    fn string<'a>(b: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
        let size = read_u32(b, *at);
        if *at + 4 + size > b.len() {
            return None;
        }
        *at += 4 + size;
        Some(&b[*at - size..*at])
    }
    let parsed = (|| -> Option<(&'static str, Option<u64>, Option<&'static str>)> {
        let mut at = magic.len();
        string(&blob, &mut at)?;
        string(&blob, &mut at)?;
        string(&blob, &mut at)?;
        at += 4;
        let public = string(&blob, &mut at)?;
        let mut at = 0;
        let kind = string(public, &mut at)?;
        if !kind.is_ascii() {
            return None;
        }
        let kind = std::str::from_utf8(kind).ok()?;
        let e = pki_tables()["openssh_key_types"].get(kind)?.as_array()?;
        let family = e[0].as_str()?;
        let mut size = e[1].as_u64();
        let curve = e[2].as_str();
        if family == "RSA" {
            string(public, &mut at)?;
            let n = string(public, &mut at)?;
            let first = n.iter().position(|b| *b != 0).unwrap_or(n.len());
            let n = &n[first..];
            size = if n.is_empty() { None } else { Some((n.len() * 8 - (8 - (8 - n[0].leading_zeros() as usize))) as u64) };
        }
        Some((family, size, curve))
    })();
    let Some((family, size, curve)) = parsed else { return unread("family_not_named") };
    let mut m = Map::new();
    m.insert("key_algorithm".into(), json!(family));
    if let Some(s) = size.filter(|s| *s != 0) {
        m.insert("key_size".into(), json!(s));
    }
    if let Some(c) = curve {
        m.insert("curve".into(), json!(c));
    }
    m
}

fn header_lines(body: &str) -> String {
    let mut lines = vec![];
    let mut continued = false;
    for line in splitlines(body) {
        let line = py_strip(&line).to_string();
        if continued || line.contains(':') {
            continued = line.ends_with('\\');
            continue;
        }
        lines.push(line);
    }
    lines.concat()
}

/// `_ssh2_public_key_fields`
fn ssh2_public_key_fields(body: &str) -> Map<String, Value> {
    let joined = header_lines(body);
    let Some(blob) = b64decode(&joined) else { return Map::new() };
    if blob.len() < 4 {
        return Map::new();
    }
    let size = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    let kt = &blob[4..(4 + size).min(blob.len())];
    if !kt.is_ascii() {
        return Map::new();
    }
    let key_type = String::from_utf8_lossy(kt).to_string();
    let Some(family) = ssh_key_type(&key_type) else { return Map::new() };
    let mut out = Map::new();
    out.insert("key_algorithm".into(), json!(family));
    out.insert("key_type".into(), json!(key_type));
    if family == "RSA" {
        let at = 4 + size;
        if at + 4 <= blob.len() {
            let e_len = u32::from_be_bytes([blob[at], blob[at + 1], blob[at + 2], blob[at + 3]]) as usize;
            let at = at + 4 + e_len;
            if at + 4 <= blob.len() {
                let n_len = u32::from_be_bytes([blob[at], blob[at + 1], blob[at + 2], blob[at + 3]]) as usize;
                let s = (at + 4).min(blob.len());
                let e = (at + 4 + n_len).min(blob.len());
                let n = BigUint::from_bytes_be(&blob[s..e]);
                if n.bits() > 0 {
                    out.insert("key_size".into(), json!(n.bits()));
                }
            }
        }
    }
    out
}

/// `_sshcom_key_fields`
fn sshcom_key_fields(body: &str) -> Map<String, Value> {
    let joined = header_lines(body);
    let Some(blob) = b64decode(&joined) else { return unread("body_not_a_key") };
    let u32_at = |d: &[u8], at: usize| -> Option<usize> {
        (at + 4 <= d.len()).then(|| u32::from_be_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]) as usize)
    };
    if u32_at(&blob, 0) != Some(0x3F6F_F9EB) {
        return unread("body_not_a_key");
    }
    let string = |d: &[u8], at: usize| -> Option<(Vec<u8>, usize)> {
        let size = u32_at(d, at)?;
        let s = (at + 4).min(d.len());
        let e = (at + 4 + size).min(d.len());
        Some((d[s..e].to_vec(), at + 4 + size))
    };
    let Some((key_type, at)) = string(&blob, 8) else { return unread("body_not_a_key") };
    let Some((cipher, at)) = string(&blob, at) else { return unread("body_not_a_key") };
    let Some((data, _)) = string(&blob, at) else { return unread("body_not_a_key") };
    let kt = String::from_utf8_lossy(&key_type).to_string();
    let family = match kt.split('{').next().unwrap_or("") {
        "if-modn" => "RSA",
        "dl-modp" => "DSA",
        _ => return unread("family_not_named"),
    };
    let mut out = Map::new();
    out.insert("key_algorithm".into(), json!(family));
    if cipher != b"none" {
        out.insert("key_unread".into(), json!("password_protected"));
    } else if family == "RSA" {
        let mut at = 4;
        let mut bits = 0usize;
        let mut ok = true;
        for _ in 0..3 {
            match u32_at(&data, at) {
                Some(b) => {
                    bits = b;
                    at += 4 + b.div_ceil(8);
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && at <= data.len() {
            out.insert("key_size".into(), json!(bits));
        }
    }
    out
}

// -- Certificates ----------------------------------------------------------------------------------

/// `_as_of`: SOURCE_DATE_EPOCH, else today at 00:00 UTC.
fn as_of() -> (i64, &'static str) {
    if let Ok(e) = std::env::var("SOURCE_DATE_EPOCH") {
        let e = py_strip(&e);
        if !e.is_empty() && e.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(n) = e.parse::<i64>() {
                return (n, "SOURCE_DATE_EPOCH");
            }
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    (now - now.rem_euclid(86400), "scan date")
}

pub struct Described {
    pub cert: Map<String, Value>,
    pub families: Vec<String>,
}

/// `describe_certificate`; None where it raises (the certificate is then left out).
fn describe(cert: &pki::Certificate, fmt: &str, index: usize) -> Option<Described> {
    // _public_key
    let oid = cert.spki_alg.clone();
    let (public_key, key_families) = if let Some(c) = composite(&oid) {
        let halves: Vec<String> = c["halves"].as_array().unwrap().iter().map(|h| h[0].as_str().unwrap().to_string()).collect();
        let mut m = Map::new();
        m.insert("algorithm".into(), c["name"].clone());
        m.insert("oid".into(), json!(oid));
        m.insert("composite".into(), json!(halves));
        (m, halves)
    } else {
        let info = pki::spki_key_info(cert.spki_raw);
        let mut m = Map::new();
        if let Some(set) = ml_dsa_set(&oid) {
            m.insert("algorithm".into(), json!("ML-DSA"));
            m.insert("parameter_set".into(), json!(set));
        } else if let Some(i) = info {
            m.insert("algorithm".into(), json!(i.algorithm));
            if let Some(s) = i.size {
                m.insert("size".into(), json!(s));
            }
            if let Some(c) = i.curve {
                m.insert("curve".into(), json!(c));
            }
            if let Some(p) = i.parameter_set {
                m.insert("parameter_set".into(), json!(p));
            }
        } else {
            m.insert("algorithm".into(), find_oid_family(&oid).map(|e| json!(e[1])).unwrap_or(Value::Null));
            // Row 1023: a named curve the key reader does not load.
            if let Some((curve, size)) = Some(()).filter(|_| m["algorithm"] == "EC").and_then(|_| crate::keydetails::curve_of(cert.raw)) {
                m.insert("size".into(), json!(size));
                m.insert("curve".into(), json!(curve));
            }
        }
        m.insert("oid".into(), json!(oid));
        let fam: Vec<String> = m["algorithm"].as_str().map(|s| vec![s.to_string()]).unwrap_or_default();
        (m, fam)
    };
    // _signature
    let dotted = cert.sig_alg.oid.clone();
    let sig_families: Vec<String> = if let Some(c) = composite(&dotted) {
        c["halves"].as_array().unwrap().iter().map(|h| h[0].as_str().unwrap().to_string()).collect()
    } else if let Some((f, _)) = oids_entry(&dotted) {
        f
    } else {
        find_oid_family(&dotted).map(|e| vec![e[1].to_string()]).unwrap_or_default()
    };
    let signature = json!({"name": oid_name(&dotted), "oid": dotted, "families": sig_families});
    let (self_signed, checked) = pki::self_signed(cert).ok()?;
    let (now, basis) = as_of();
    let (subject, issuer) = match (pki::rfc4514(&cert.subject), pki::rfc4514(&cert.issuer)) {
        (Ok(s), Ok(i)) => (s, i),
        _ => (String::new(), String::new()),
    };
    let mut families: Vec<String> = vec![];
    for f in key_families.iter().chain(sig_families.iter()) {
        if !families.contains(f) {
            families.push(f.clone());
        }
    }
    let mut m = Map::new();
    m.insert("format".into(), json!(fmt));
    m.insert("index".into(), json!(index));
    m.insert("sha256".into(), json!(pki::sha256_hex(cert.raw)));
    m.insert("subject".into(), json!(subject));
    m.insert("issuer".into(), json!(issuer));
    m.insert("subject_cn".into(), json!(pki::common_name(&cert.subject).ok().flatten()));
    m.insert("issuer_cn".into(), json!(pki::common_name(&cert.issuer).ok().flatten()));
    m.insert("serial".into(), json!(pki::serial_hex(&cert.serial)));
    m.insert("not_before".into(), json!(pki::iso(&cert.not_before)));
    m.insert("not_after".into(), json!(pki::iso(&cert.not_after)));
    m.insert("expired".into(), json!(now > pki::epoch_seconds(&cert.not_after)));
    m.insert("expired_as_of".into(), json!(pki::iso(&pki::from_epoch(now))));
    m.insert("expired_basis".into(), json!(basis));
    m.insert("self_signed".into(), json!(self_signed));
    m.insert("self_signature_verified".into(), json!(checked));
    // qrp-mcp 0.61.0: why a self-signature was not checked (composite, or an algorithm not verified here).
    if self_signed && checked.is_none() {
        m.insert("self_signature_not_checked".into(), json!(if composite(&dotted).is_some() { "composite_signature" } else { "algorithm_not_verifiable_here" }));
    }
    // Row 989 (qrp-mcp 0.61.0): basicConstraints, three states.
    match pki::basic_constraints(cert) {
        Ok(Some((ca, path))) => {
            m.insert("is_ca".into(), json!(ca));
            if let (true, Some(p)) = (ca, path) {
                m.insert("path_length".into(), json!(p));
            }
        }
        Ok(None) => {
            m.insert("is_ca".into(), Value::Null);
            m.insert("is_ca_not_stated".into(), json!("no_basic_constraints"));
        }
        Err(()) => {
            m.insert("is_ca".into(), Value::Null);
            m.insert("is_ca_not_stated".into(), json!("extensions_unreadable"));
        }
    }
    m.insert("public_key".into(), Value::Object(public_key));
    m.insert("signature_algorithm".into(), signature);
    Some(Described { cert: m, families })
}

/// A row of qrp-mcp's evidence, its keys in insertion order.
pub type Row = Map<String, Value>;

fn row(path: &str, line: usize, algorithm: &str, description: String, excerpt: &str, kind: &str) -> Row {
    let mut r = Map::new();
    r.insert("path".into(), json!(path));
    r.insert("line".into(), json!(line));
    r.insert("algorithm".into(), json!(algorithm));
    r.insert("description".into(), json!(description));
    r.insert("excerpt".into(), json!(take_chars(excerpt, 200)));
    r.insert("evidence_kind".into(), json!(kind));
    r
}

/// `_certificate_rows`
pub fn certificate_rows(rel_path: &str, line: usize, excerpt: &str, d: &Described) -> Vec<Row> {
    let cert = &d.cert;
    let key = cert["public_key"].as_object().unwrap();
    let key_families: Vec<String> = match key.get("composite") {
        Some(Value::Array(a)) if !a.is_empty() => a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
        _ => vec![key.get("algorithm").and_then(Value::as_str).unwrap_or("None").to_string()],
    };
    let subject = cert["subject"].as_str().unwrap();
    let shown = if subject.is_empty() { "an empty subject" } else { subject };
    let key_alg = match key.get("algorithm") {
        Some(Value::String(s)) => s.clone(),
        _ => "None".into(),
    };
    let size = key.get("size").filter(|v| !v.is_null() && v.as_u64() != Some(0));
    let curve = key.get("curve").filter(|v| v.as_str().is_some_and(|s| !s.is_empty()));
    let sig = cert["signature_algorithm"].as_object().unwrap();
    let sig_oid = sig.get("oid").and_then(Value::as_str);
    let key_oid = key.get("oid").and_then(Value::as_str);
    let is_composite = key.get("composite").is_some_and(|c| c.as_array().is_some_and(|a| !a.is_empty()));
    let mut rows: Vec<Row> = vec![];
    for family in &d.families {
        let role = if key_families.contains(family) { "subject_public_key" } else { "signature" };
        let description = format!(
            "{family} in certificate {} ({shown}): key {key_alg}{}{}, signed with {}, valid {} to {}",
            cert["index"],
            size.map(|s| format!(" {s}")).unwrap_or_default(),
            curve.map(|c| format!(" {}", c.as_str().unwrap())).unwrap_or_default(),
            sig["name"].as_str().unwrap(),
            cert["not_before"].as_str().unwrap(),
            cert["not_after"].as_str().unwrap(),
        );
        let mut r = row(rel_path, line, family, description, excerpt, "declaration");
        r.insert("certificate_role".into(), json!(role));
        r.insert("certificate".into(), Value::Object(cert.clone()));
        // The first family is the signature's, a second one its hash, which has no key (row 1024).
        let signs = cert["self_signature_verified"] == json!(true) && sig["families"][0] == json!(family);
        if !is_composite && (role == "subject_public_key" || signs) {
            if let Some(s) = size {
                r.insert("key_size".into(), s.clone());
            }
            if let Some(c) = curve {
                r.insert("curve".into(), c.clone());
            }
        }
        let said = pqc_set(if role == "subject_public_key" { key_oid } else { sig_oid });
        if let Some((f, set)) = said {
            if &f == family {
                r.insert("parameter_set".into(), json!(set));
            }
        }
        let halves = composite_fields(if role == "subject_public_key" { key_oid } else { sig_oid });
        if let Some((_, fields)) = halves.iter().find(|(f, _)| f == family) {
            for (k, v) in fields {
                r.entry(k.clone()).or_insert(v.clone());
            }
        }
        rows.push(r);
    }
    // Row 450: a signature with the subject key's family but another set.
    let said = pqc_set(sig_oid);
    let mut signed = composite_fields(sig_oid);
    if signed.is_empty() {
        if let Some((f, s)) = said {
            let mut m = Map::new();
            m.insert("parameter_set".into(), json!(s));
            signed.push((f, m));
        }
    }
    for (family, fields) in signed {
        let subject_row = rows.iter().find(|r| r["algorithm"] == json!(family) && r["certificate_role"] == json!("subject_public_key")).cloned();
        let Some(subject_row) = subject_row else { continue };
        if rows.iter().any(|r| r["algorithm"] == json!(family) && r["certificate_role"] == json!("signature")) {
            continue;
        }
        if fields.iter().all(|(k, v)| subject_row.get(k) == Some(v)) {
            continue;
        }
        let mut r: Row = subject_row.into_iter().filter(|(k, _)| !matches!(k.as_str(), "key_size" | "curve" | "parameter_set")).collect();
        r.insert("certificate_role".into(), json!("signature"));
        for (k, v) in fields {
            r.insert(k, v);
        }
        rows.push(r);
    }
    rows
}

// -- _material --------------------------------------------------------------------------------------

#[derive(Default)]
pub struct Material {
    pub certificates: Vec<(usize, String, Described)>,
    pub keys: BTreeMap<usize, Map<String, Value>>,
    pub public_keys: BTreeMap<usize, Map<String, Value>>,
    pub named_keys: BTreeMap<usize, Map<String, Value>>,
    pub problems: Vec<Value>,
    pub parsed_blocks: HashSet<usize>,
    pub pkcs12_key: Map<String, Value>,
}

/// `_C_ARRAY.finditer` over bytes, each match's DER (with its leading 0x30) and start.
fn c_arrays(raw: &[u8]) -> Vec<(Vec<u8>, usize)> {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::bytes::Regex::new(
            r"(?-u)\{[ \t\n\r\x0b\x0c]*0x30[ \t\n\r\x0b\x0c]*,((?:[ \t\n\r\x0b\x0c]*0x[0-9a-fA-F]{2}[ \t\n\r\x0b\x0c]*,){30,}[ \t\n\r\x0b\x0c]*0x[0-9a-fA-F]{2})[ \t\n\r\x0b\x0c]*,?[ \t\n\r\x0b\x0c]*\}",
        )
        .unwrap()
    });
    re.captures_iter(raw)
        .map(|c| {
            let g = c.get(1).unwrap().as_bytes();
            let mut der = vec![0x30u8];
            der.extend(hex_bytes(g).into_iter().map(|(b, _)| b));
            (der, c.get(0).unwrap().start())
        })
        .collect()
}

/// `_HEX_BYTE.finditer`: (byte, start) for each `0xHH` not followed by another hex digit.
fn hex_bytes(raw: &[u8]) -> Vec<(u8, usize)> {
    let mut out = vec![];
    let mut i = 0;
    while i + 4 <= raw.len() {
        if raw[i] == b'0' && raw[i + 1] == b'x' && raw[i + 2].is_ascii_hexdigit() && raw[i + 3].is_ascii_hexdigit()
            && !raw.get(i + 4).is_some_and(|c| c.is_ascii_hexdigit())
        {
            let v = u8::from_str_radix(std::str::from_utf8(&raw[i + 2..i + 4]).unwrap(), 16).unwrap();
            out.push((v, i));
            i += 4;
        } else {
            i += 1;
        }
    }
    out
}

/// `_BASE64_PEM.finditer`: (?<![A-Za-z0-9+/])LS0tLS1CRUdJTi[A-Za-z0-9+/]{16,}={0,2}
fn base64_pem_runs(text: &str) -> Vec<(usize, &str)> {
    let b = text.as_bytes();
    let is_b64 = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
    let mark = "LS0tLS1CRUdJTi";
    let mut out = vec![];
    let mut pos = 0;
    while let Some(off) = text[pos..].find(mark) {
        let start = pos + off;
        if start > 0 && is_b64(b[start - 1]) {
            pos = start + 1;
            continue;
        }
        let mut i = start + mark.len();
        let run_start = i;
        while i < b.len() && is_b64(b[i]) {
            i += 1;
        }
        if i - run_start < 16 {
            pos = start + 1;
            continue;
        }
        let mut pads = 0;
        while pads < 2 && i < b.len() && b[i] == b'=' {
            i += 1;
            pads += 1;
        }
        out.push((start, &text[start..i]));
        pos = i;
    }
    out
}

/// `_identified`: the algorithm of a SubjectPublicKeyInfo that does not load whole, by its AlgorithmIdentifier.
fn identified(body: &str) -> Map<String, Value> {
    let family = || {
        let der = b64decode_strict(body.get(..body.len().min(64) / 4 * 4)?.as_bytes())?;
        let outer = der_header(&der, 0, 0x30)?;
        let alg = der_header(&der, outer.1, 0x30)?;
        let oid = der_header(&der, alg.1, 0x06).filter(|o| o.1 + o.0 <= der.len())?;
        find_oid_family(&crate::der::decode_oid(&der[oid.1..oid.1 + oid.0])).map(|e| e[1])
    };
    family().map(|f| Map::from_iter([("key_algorithm".to_string(), json!(f))])).unwrap_or_default()
}

/// `_material`
pub fn material(rel_path: &str, raw: &[u8]) -> Material {
    let mut m = Material::default();
    let mut placed = 0usize;
    let mut add = |m: &mut Material, line: usize, excerpt: String, fmt: &str, found: Vec<pki::Certificate>| {
        for cert in found {
            placed += 1;
            if let Some(d) = describe(&cert, fmt, placed) {
                m.certificates.push((line, excerpt.clone(), d));
            }
        }
    };
    let problem = |m: &mut Material, line: usize, label: &str, reason: &str| {
        m.problems.push(json!({"path": rel_path, "line": line, "label": label, "reason": reason}));
    };
    let text = decode_text(raw);
    let blocks = pem_blocks(&text);
    let places = crate::text::Lines::new(text.as_bytes());
    for (n, b) in blocks.iter().enumerate() {
        let label = py_strip(b.label);
        let bare = bare_body(b.body);
        if not_a_body(&bare) {
            continue;
        }
        let line = places.at(b.start);
        if CERTIFICATE_LABELS.contains(&label) || label == "PKCS7" {
            let body = b64decode(&bare);
            let ber = body.as_ref().filter(|_| label == "PKCS7").and_then(|b| crate::der::ber_to_der(b));
            let found = body.as_ref().and_then(|body| {
                if label == "PKCS7" {
                    pki::load_pkcs7_certificates(body).or_else(|| pki::load_pkcs7_certificates(ber.as_ref()?))
                } else {
                    let der: &[u8] = if label == "TRUSTED CERTIFICATE" { first_tlv(body) } else { body };
                    pki::load_certificate(der).map(|c| vec![c])
                }
            });
            match found {
                None => problem(&mut m, line, label, if label == "PKCS7" { "not_parsed_as_pkcs7" } else { "not_parsed_as_certificate" }),
                Some(found) => {
                    m.parsed_blocks.insert(n);
                    add(&mut m, line, format!("-----BEGIN {label}-----"), if label == "PKCS7" { "PKCS#7" } else { "PEM" }, found);
                }
            }
        } else if label == "OPENSSH PRIVATE KEY" {
            m.keys.insert(line, openssh_key_fields(&bare));
        } else if label == "PUBLIC KEY" || label == "RSA PUBLIC KEY" {
            let fields = load_public_key(&format!("-----BEGIN {label}-----\n{bare}\n-----END {label}-----\n"));
            if fields.contains_key("key_algorithm") {
                m.public_keys.insert(line, fields);
            } else if label == "PUBLIC KEY" {
                m.named_keys.insert(line, identified(&bare));
            }
        } else if is_private_key_label(label) {
            let whole = &text[b.start..b.end];
            let mut fields = load_private_key(whole);
            if fields.get("key_unread") == Some(&json!("body_not_a_key")) {
                fields = load_private_key(&format!("-----BEGIN {label}-----\n{bare}\n-----END {label}-----\n"));
            }
            let u = fields.get("key_unread").and_then(Value::as_str).map(str::to_string);
            m.keys.insert(line, fields);
            match u.as_deref() {
                Some("password_protected") => problem(&mut m, line, label, "password_protected"),
                Some("body_not_a_key") => problem(&mut m, line, label, "not_parsed_as_key"),
                _ => {}
            }
        }
    }
    for (start, body) in base64_pem_runs(&text) {
        let padded = format!("{body}{}", "=".repeat((4 - body.len() % 4) % 4));
        let Some(inner) = b64decode_strict(padded.as_bytes()) else { continue };
        let line = places.at(start);
        let inner_text = decode_text(&inner);
        for b in pem_blocks(&inner_text) {
            let label = py_strip(b.label);
            if !CERTIFICATE_LABELS.contains(&label) {
                continue;
            }
            match b64decode(&bare_body(b.body)).as_deref().and_then(pki::load_certificate) {
                None => problem(&mut m, line, label, "not_parsed_as_certificate"),
                Some(c) => add(&mut m, line, format!("base64 of -----BEGIN {label}----- (decoded)"), "PEM", vec![c]),
            }
        }
    }
    if memchr::memmem::find(raw, b"0x30").is_some() {
        for (der, start) in c_arrays(raw) {
            let Some(head) = der_header(&der, 0, 0x30) else { continue };
            if head.1 + head.0 != der.len() {
                continue;
            }
            if let Some(c) = pki::load_certificate(&der) {
                add(&mut m, line_at_bytes(raw, start), "a certificate written as a C byte array (DER)".into(), "DER", vec![c]);
            }
        }
    }
    if blocks.is_empty() && !py_lstrip(&text).starts_with("-----BEGIN") {
        let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
        let suffix = splitext_lower(name);
        if raw.len() >= 4 && (raw[..4] == [0xfe, 0xed, 0xfe, 0xed] || raw[..4] == [0xce, 0xce, 0xce, 0xce]) {
            // Row 1023: the certificates of a Java keystore are in clear.
            let (ders, _, whole) = crate::keydetails::java_keystore(raw);
            for der in ders {
                match pki::load_certificate(der) {
                    Some(c) => add(&mut m, 1, "a certificate of a Java keystore".into(), "JKS", vec![c]),
                    None => problem(&mut m, 1, "JKS", "not_parsed_as_certificate"),
                }
            }
            if !whole {
                problem(&mut m, 1, "JKS", "format_not_parsed");
            }
        } else if raw.first() == Some(&0x30) {
            // An indefinite length, or a string in pieces: `cryptography` and OpenSSL read both as BER.
            let ber = crate::der::ber_to_der(raw).filter(|der| der != raw);
            if let Some(c) = pki::load_certificate(raw) {
                add(&mut m, 1, "DER certificate file".into(), "DER", vec![c]);
            } else if let Some(cs) = pki::load_pkcs7_certificates(raw) {
                add(&mut m, 1, "PKCS#7 certificate file".into(), "PKCS#7", cs);
            } else if let Some(cs) = ber.as_deref().and_then(pki::load_pkcs7_certificates) {
                add(&mut m, 1, "PKCS#7 certificate file".into(), "PKCS#7", cs);
            } else if let Some(k) = Some(der_private_key_fields(raw)).filter(|k| !k.is_empty()).or_else(|| {
                // Row 775(a) (qrp-mcp 0.60.0): a key the file starts with, other bytes after it.
                if CERTIFICATE_SUFFIXES.contains(&suffix.as_str()) {
                    return None;
                }
                crate::rows060::leading_der_length(raw, raw.len()).map(|n| der_private_key_fields(&raw[..n])).filter(|k| !k.is_empty())
            }) {
                m.keys.insert(1, k);
            } else if iter_oids(raw).iter().any(|o| pkcs12_marker(o)) {
                // Row 1024: pkcs12.load_pkcs12(raw, None), the bags in clear or under the empty password.
                let opened = crate::pkcs12::open(raw).or_else(|| ber.as_deref().and_then(crate::pkcs12::open));
                match opened.as_ref().and_then(|b| b.certificates.iter().map(|c| pki::load_certificate(c)).collect::<Option<Vec<_>>>()) {
                    None => problem(&mut m, 1, "PKCS#12", "password_protected"),
                    Some(found) => {
                        add(&mut m, 1, "PKCS#12 file".into(), "PKCS#12", found);
                        if let Some(key) = opened.as_ref().and_then(|b| b.key.as_ref()) {
                            m.pkcs12_key = der_private_key_fields(key);
                        }
                    }
                }
            } else if CERTIFICATE_SUFFIXES.contains(&suffix.as_str()) && !pki::is_csr_or_crl(raw) {
                problem(&mut m, 1, "DER", "not_parsed_as_certificate");
            }
        }
    }
    m
}

fn pkcs12_marker(oid: &str) -> bool {
    pki_tables()["pkcs12_markers"].as_array().unwrap().iter().any(|v| v == oid)
}

fn pkcs12_key_bag(oid: &str) -> bool {
    pki_tables()["pkcs12_key_bags"].as_array().unwrap().iter().any(|v| v == oid)
}

/// `os.path.splitext(name)[1].lower()` on a file name.
fn splitext_lower(name: &str) -> String {
    let stripped = name.trim_start_matches('.');
    match stripped.rfind('.') {
        Some(i) => name[name.len() - stripped.len() + i..].to_lowercase(),
        None => String::new(),
    }
}

/// `_first_tlv`
fn first_tlv(blob: &[u8]) -> &[u8] {
    match der_header(blob, 0, 0x30) {
        Some((len, start)) => &blob[..(start + len).min(blob.len())],
        None => blob,
    }
}

/// `embedded_material`: certificate rows, private keys' fields by line, blocks that did not parse.
pub const PUBLIC_KEY_IN_CODE: &str = " public key in a PEM block of the code";

pub fn embedded_material(rel_path: &str, raw: &[u8]) -> (Vec<Row>, BTreeMap<usize, Map<String, Value>>, Vec<Value>) {
    let m = material(rel_path, raw);
    let mut rows = vec![];
    for (line, excerpt, d) in &m.certificates {
        rows.extend(certificate_rows(rel_path, *line, excerpt, d));
    }
    if crate::unseen::code(&crate::preproc::suffix_lower(rel_path)) {
        // A public key a program carries in a string: read as in a file of its own.
        let mut keys = m.named_keys.clone();
        keys.extend(m.public_keys.clone());
        for (line, fields) in keys.iter().filter(|(_, f)| f.contains_key("key_algorithm")) {
            let mut row = Row::new();
            row.insert("path".into(), json!(rel_path));
            row.insert("line".into(), json!(line));
            row.insert("algorithm".into(), fields["key_algorithm"].clone());
            row.insert("description".into(), json!(format!("{}{PUBLIC_KEY_IN_CODE}", fields["key_algorithm"].as_str().unwrap_or(""))));
            row.insert("excerpt".into(), json!("-----BEGIN PUBLIC KEY-----"));
            row.insert("evidence_kind".into(), json!("reference"));
            for k in ["key_size", "curve", "parameter_set"] {
                if let Some(v) = fields.get(k) {
                    row.insert(k.into(), v.clone());
                }
            }
            rows.push(row);
        }
    }
    (rows, m.keys, m.problems)
}

// -- rsa_key_sizes ----------------------------------------------------------------------------------

const RSA_SPKI_ALGORITHM: [u8; 15] = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];

fn modulus_bits(blob: &[u8], i: usize) -> Option<u64> {
    let seq = der_header(blob, i, 0x30)?;
    let int = der_header(blob, seq.1, 0x02)?;
    if int.1 + int.0 > blob.len() {
        return None;
    }
    let bits = BigUint::from_bytes_be(&blob[int.1..int.1 + int.0]).bits();
    (512..=16384).contains(&bits).then_some(bits)
}

/// `rsa_key_sizes`
pub fn rsa_key_sizes(blob: &[u8], pkcs1_public: bool) -> BTreeSet<u64> {
    let mut sizes = BTreeSet::new();
    if pkcs1_public {
        if let Some(b) = modulus_bits(blob, 0) {
            sizes.insert(b);
        }
    }
    for at in memchr::memmem::find_iter(blob, &RSA_SPKI_ALGORITHM) {
        if let Some(bs) = der_header(blob, at + RSA_SPKI_ALGORITHM.len(), 0x03) {
            if blob.get(bs.1) == Some(&0) {
                if let Some(b) = modulus_bits(blob, bs.1 + 1) {
                    sizes.insert(b);
                }
            }
        }
    }
    sizes
}

// -- scan_certificate_file ----------------------------------------------------------------------------

fn ssh1_key(line: &str) -> Option<String> {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"^(\d{3,5})\s+\d{1,10}\s+\d{50,}(?:\s+\S.*)?$").unwrap());
    re.captures(line).map(|c| c[1].to_string())
}

struct Recorder<'a> {
    rel_path: &'a str,
    rows: Vec<Row>,
    seen: HashSet<String>,
}

impl Recorder<'_> {
    fn record(&mut self, algorithm: &str, description: String, line: usize, excerpt: &str, kind: &str) -> bool {
        if self.seen.contains(algorithm) {
            return false;
        }
        self.seen.insert(algorithm.to_string());
        self.rows.push(row(self.rel_path, line, algorithm, description, excerpt, kind));
        true
    }
    /// `ssh_halves` (row 1138): the parameter set a composite SSH key's type names, and its classical half as a row.
    fn ssh_halves(&mut self, named: &str, line: usize, excerpt: &str) {
        let (set, classical, curve) = match named {
            "ML-DSA-87-ECDSA-P384" => ("87", "ECDSA", Some("P-384")),
            "ML-DSA-44-Ed25519" => ("44", "Ed25519", None),
            _ => return,
        };
        if !self.last_is_at(named, line) {
            return;
        }
        self.rows.last_mut().unwrap().insert("parameter_set".into(), json!(set));
        if self.record(classical, format!("{classical} half of an ML-DSA composite"), line, excerpt, "declaration") {
            if let Some(curve) = curve {
                self.rows.last_mut().unwrap().insert("curve".into(), json!(curve));
            }
        }
    }
    fn last_is_at(&self, algorithm: &str, line: usize) -> bool {
        self.last_is(algorithm) && self.rows.last().is_some_and(|r| r["line"] == json!(line))
    }
    fn last_is(&self, algorithm: &str) -> bool {
        self.rows.last().is_some_and(|r| r["algorithm"] == json!(algorithm))
    }
}

fn append_description(r: &mut Row, more: &str) {
    let d = r["description"].as_str().unwrap().to_string() + more;
    r.insert("description".into(), json!(d));
}

/// `scan_certificate_file`: (algorithm rows, key rows).
pub fn scan_certificate_file(rel_path: &str, raw: &[u8]) -> (Vec<Row>, Vec<Row>) {
    let mut rec = Recorder { rel_path, rows: vec![], seen: HashSet::new() };
    let mut keys: Vec<Row> = vec![];
    let mut blobs: Vec<Vec<u8>> = vec![];
    let mut pkcs1_public: HashSet<usize> = HashSet::new();
    let mut parsed_key_blobs: BTreeMap<usize, usize> = BTreeMap::new();
    let mut parsed_public_blobs: BTreeMap<usize, usize> = BTreeMap::new();
    let text = decode_text(raw);
    let material = material(rel_path, raw);
    let mut found_blocks = false;

    let key_row = |line: usize, typ: &str, description: String, fields: Option<&Map<String, Value>>| -> Row {
        let mut r = Map::new();
        r.insert("path".into(), json!(rel_path));
        r.insert("line".into(), json!(line));
        r.insert("type".into(), json!(typ));
        r.insert("description".into(), json!(description));
        if let Some(f) = fields {
            for (k, v) in f {
                r.insert(k.clone(), v.clone());
            }
        }
        r
    };

    let places = crate::text::Lines::new(text.as_bytes());
    for (n, b) in pem_blocks(&text).iter().enumerate() {
        found_blocks = true;
        let label = py_strip(b.label);
        let line_no = places.at(b.start);
        if material.parsed_blocks.contains(&n) {
            continue;
        }
        let parsed = material.keys.get(&line_no);
        // Row 885: the two markers and no key between them.
        if is_private_key_label(label) && !crate::keybody::is_key_body(&crate::keybody::leading_base64(b.body).0) {
            continue;
        }
        if let Some(named) = label_algorithm(label) {
            let added = rec.record(named, format!("{named} in a {} block", label.to_lowercase()), line_no, &format!("-----BEGIN {label}-----"), "declaration");
            if added {
                if let Some(p) = parsed {
                    if p.get("key_algorithm") == Some(&json!(named)) && p.get("key_size").is_some_and(Value::is_u64) {
                        let s = p["key_size"].clone();
                        rec.rows.last_mut().unwrap().insert("key_size".into(), s);
                    }
                }
            }
        }
        if is_private_key_label(label) {
            keys.push(key_row(line_no, label, format!("private key material in a {} block", label.to_lowercase()), parsed));
            if label == "OPENSSH PRIVATE KEY" {
                if let Some(family) = parsed.and_then(|f| f.get("key_algorithm")).and_then(Value::as_str) {
                    rec.record(
                        family,
                        format!("{family} key in an openssh private key block (key type from its openssh-key-v1 header)"),
                        line_no,
                        &format!("-----BEGIN {label}-----"),
                        "declaration",
                    );
                    if rec.last_is(family) {
                        let f = parsed.unwrap();
                        let last = rec.rows.last_mut().unwrap();
                        for k in ["key_size", "curve"] {
                            if let Some(v) = f.get(k) {
                                last.insert(k.into(), v.clone());
                            }
                        }
                    }
                    rec.ssh_halves(family, line_no, &format!("-----BEGIN {label}-----"));
                }
            }
        }
        let Some(blob) = b64decode(&bare_body(b.body)) else { continue };
        blobs.push(blob);
        let idx = blobs.len() - 1;
        if parsed.is_some_and(|p| p.contains_key("key_algorithm")) {
            parsed_key_blobs.insert(idx, line_no);
        }
        if label == "RSA PUBLIC KEY" {
            pkcs1_public.insert(idx);
        }
        if material.public_keys.contains_key(&line_no) {
            parsed_public_blobs.insert(idx, line_no);
        }
    }

    for (start, body) in sshcom_blocks(&text) {
        found_blocks = true;
        let line_no = places.at(start);
        let fields = sshcom_key_fields(body);
        keys.push(key_row(line_no, "SSH2 ENCRYPTED PRIVATE KEY", "private key material in an ssh.com SSH2 private key block".into(), Some(&fields)));
        if let Some(family) = fields.get("key_algorithm").and_then(Value::as_str) {
            rec.record(
                family,
                format!("{family} key in an ssh.com SSH2 private key block (key type from its header)"),
                line_no,
                "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----",
                "declaration",
            );
            if fields.contains_key("key_size") && rec.last_is(family) {
                rec.rows.last_mut().unwrap().insert("key_size".into(), fields["key_size"].clone());
            }
        }
    }

    for (start, body) in ssh2_public_blocks(&text) {
        found_blocks = true;
        let line_no = places.at(start);
        let fields = ssh2_public_key_fields(body);
        if let Some(family) = fields.get("key_algorithm").and_then(Value::as_str) {
            rec.record(
                family,
                format!("{family} in an RFC 4716 SSH2 public key block of type {}", fields["key_type"].as_str().unwrap()),
                line_no,
                "---- BEGIN SSH2 PUBLIC KEY ----",
                "declaration",
            );
            if rec.last_is(family) {
                let last = rec.rows.last_mut().unwrap();
                last.insert("key_material".into(), json!("public key"));
                if let Some(s) = fields.get("key_size") {
                    last.insert("key_size".into(), s.clone());
                }
            }
            rec.ssh_halves(family, line_no, "---- BEGIN SSH2 PUBLIC KEY ----");
        }
    }

    if blobs.is_empty() && !found_blocks && material.certificates.is_empty() && material.pkcs12_key.is_empty() && !py_lstrip(&text).starts_with("-----BEGIN") {
        blobs.push(raw.to_vec());
        if material.keys.get(&1).is_some_and(|k| k.contains_key("key_algorithm")) {
            parsed_key_blobs.insert(0, 1);
            keys.push(key_row(1, "DER private key", "private key material in a DER private key file".into(), material.keys.get(&1)));
        }
    }

    for (idx, line) in splitlines(&text).iter().enumerate() {
        let line_no = idx + 1;
        if let Some(bits) = ssh1_key(line) {
            rec.record("RSA", format!("RSA in an SSH protocol 1 public key of {bits} bits"), line_no, &take_chars(line, 80), "declaration");
            if rec.last_is("RSA") {
                if let Ok(b) = bits.parse::<u64>() {
                    rec.rows.last_mut().unwrap().insert("key_size".into(), json!(b));
                }
            }
            continue;
        }
        let mut head = py_strip(line.split(' ').next().unwrap_or("")).to_string();
        let mut certified = head.ends_with("-cert-v01@openssh.com");
        if certified {
            head.truncate(head.len() - "-cert-v01@openssh.com".len());
            if head.starts_with("sk-") {
                head.push_str("@openssh.com");
            }
        } else if head.ends_with("-cert") && ssh_key_type(&head[..head.len() - 5]).is_some() {
            certified = true;
            head.truncate(head.len() - 5);
        }
        if let Some(named) = ssh_key_type(&head) {
            rec.record(named, format!("{named} in an SSH {} of type {head}", if certified { "certificate" } else { "key" }), line_no, line, "declaration");
            if named == "ML-DSA" && rec.last_is_at(named, line_no) {
                rec.rows.last_mut().unwrap().insert("parameter_set".into(), json!(head["ssh-mldsa".len()..][..2]));
            }
            rec.ssh_halves(named, line_no, line);
            let parts: Vec<&str> = line.split(is_py_space).filter(|s| !s.is_empty()).collect();
            let field = parts.get(1).copied().unwrap_or("");
            if named == "RSA" && !certified && rec.last_is("RSA") {
                let fields = ssh2_public_key_fields(field);
                if fields.get("key_type") == Some(&json!(head)) {
                    if let Some(s) = fields.get("key_size") {
                        rec.rows.last_mut().unwrap().insert("key_size".into(), s.clone());
                    }
                }
            }
        }
    }

    for (index, blob) in blobs.iter().enumerate() {
        if let Some(&line_at_key) = parsed_key_blobs.get(&index) {
            let fields = &material.keys[&line_at_key];
            for oid in iter_oids(blob) {
                if let Some(e) = find_oid_family(&oid) {
                    rec.record(e[1], format!("{} object identifier {oid} in a private key block that parsed as a key", e[1]), line_at_key, &oid, "reference");
                    if rec.last_is(fields["key_algorithm"].as_str().unwrap()) && fields.get("key_size").is_some_and(Value::is_u64) {
                        rec.rows.last_mut().unwrap().insert("key_size".into(), fields["key_size"].clone());
                    }
                }
            }
            continue;
        }
        if let Some(&line_at_key) = parsed_public_blobs.get(&index) {
            let fields = &material.public_keys[&line_at_key];
            for oid in iter_oids(blob) {
                if let Some(e) = find_oid_family(&oid) {
                    rec.record(e[1], format!("{} object identifier {oid} in a public key block that parsed as a key", e[1]), line_at_key, &oid, "reference");
                }
            }
            for item in rec.rows.iter_mut() {
                if item["line"] == json!(line_at_key) && item["algorithm"] == fields["key_algorithm"] && !item.contains_key("key_material") {
                    item.insert("key_material".into(), json!("public key"));
                    if !item["description"].as_str().unwrap().contains("parsed as a key") {
                        append_description(item, "; the public key block parsed as a key");
                    }
                    if fields.get("key_size").is_some_and(Value::is_u64) {
                        item.insert("key_size".into(), fields["key_size"].clone());
                    }
                    if fields.get("curve").is_some_and(|c| c.as_str().is_some_and(|s| !s.is_empty())) {
                        item.insert("curve".into(), fields["curve"].clone());
                    }
                }
            }
            continue;
        }
        for oid in iter_oids(blob) {
            let entry = find_oid_family(&oid);
            if entry.is_none() {
                if let Some(c) = composite(&oid) {
                    let name = c["name"].as_str().unwrap();
                    for (family, fields) in composite_fields(Some(&oid)) {
                        rec.record(
                            &family,
                            format!("{family} half of the composite {name}, object identifier {oid} observed in the file; the file was not decoded as a certificate"),
                            1,
                            &oid,
                            "reference",
                        );
                        for item in rec.rows.iter_mut() {
                            if item["algorithm"] == json!(family) && item["line"] == json!(1) {
                                for (k, v) in &fields {
                                    item.entry(k.clone()).or_insert(v.clone());
                                }
                            }
                        }
                    }
                    continue;
                }
            }
            if let Some(e) = entry {
                rec.record(
                    e[1],
                    format!("{} object identifier {oid} observed in the file; the file was not decoded as a certificate", e[1]),
                    1,
                    &oid,
                    "reference",
                );
            }
        }
    }

    // Curves from named-curve identifiers.
    let mut curves: Vec<(&str, u64)> = blobs.iter().flat_map(|b| iter_oids(b)).filter_map(|o| curve_oid(&o)).collect();
    curves.sort();
    curves.dedup();
    curves.sort_by_key(|c| c.1);
    if !curves.is_empty() {
        let joined = curves.iter().map(|c| c.0).collect::<Vec<_>>().join(", ");
        for item in rec.rows.iter_mut() {
            if item["algorithm"] == json!("EC") {
                item.insert("curve".into(), json!(joined));
                item.insert("key_size".into(), json!(curves[0].1));
                append_description(item, &format!("; curve {joined} from its object identifier"));
            }
        }
    }

    // Post-quantum parameter sets.
    let mut sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for blob in &blobs {
        for oid in iter_oids(blob) {
            if let Some((f, s)) = pqc_set(Some(&oid)) {
                sets.entry(f).or_default().insert(s);
            }
        }
    }
    for item in rec.rows.iter_mut() {
        let alg = item["algorithm"].as_str().unwrap().to_string();
        if let Some(found) = sets.get(&alg) {
            if found.len() == 1 && !item.contains_key("parameter_set") {
                let s = found.iter().next().unwrap().clone();
                item.insert("parameter_set".into(), json!(s));
                append_description(item, &format!("; parameter set {alg}-{s} from its object identifier"));
            }
        }
    }

    // RSA sizes from public keys.
    let mut sizes: BTreeSet<u64> = BTreeSet::new();
    for (n, blob) in blobs.iter().enumerate() {
        sizes.extend(rsa_key_sizes(blob, pkcs1_public.contains(&n)));
    }
    if let Some(&smallest) = sizes.iter().next() {
        let listed = sizes.iter().map(u64::to_string).collect::<Vec<_>>().join(", ");
        for item in rec.rows.iter_mut() {
            if item["algorithm"] == json!("RSA") && !item.contains_key("key_size") {
                item.insert("key_size".into(), json!(smallest));
                append_description(item, &format!("; modulus of {listed} bits from its public key"));
            }
        }
    }

    for (line, excerpt, d) in &material.certificates {
        rec.rows.extend(certificate_rows(rel_path, *line, excerpt, d));
    }

    // Row 1024: the private key of a PKCS#12 file that opened.
    if !material.pkcs12_key.is_empty() {
        let opened = &material.pkcs12_key;
        keys.push(key_row(1, "PKCS#12 private key", "private key material in a PKCS#12 file that opens without a password".into(), Some(opened)));
        if let Some(family) = opened.get("key_algorithm").and_then(Value::as_str) {
            rec.record(family, format!("{family} private key in a PKCS#12 file that opens without a password"), 1, "PKCS#12 file", "declaration");
            let last = rec.rows.last_mut().unwrap();
            if last["algorithm"] == json!(family) {
                for k in ["key_size", "curve", "parameter_set"] {
                    if let Some(v) = opened.get(k) {
                        last.insert(k.into(), v.clone());
                    }
                }
            }
        }
    }

    if rec.rows.is_empty() && keys.is_empty() && iter_oids(raw).iter().any(|o| pkcs12_key_bag(o)) {
        keys.push(key_row(
            1,
            "PKCS#12 shrouded key bag",
            "private key material in a PKCS#12 key bag; the bag is encrypted and was not decoded, so the algorithm is unknown".into(),
            None,
        ));
    }

    let wrapper = iter_oids(raw);
    if wrapper.iter().any(|o| pkcs12_marker(o)) {
        let pbe = &pki_tables()["pkcs12_pbe"];
        for oid in &wrapper {
            let Some(e) = pbe.get(oid) else { continue };
            let (family, name) = (e[0].as_str().unwrap(), e[1].as_str().unwrap());
            if rec.seen.contains(family) {
                continue;
            }
            rec.record(family, format!("{family}: PKCS#12 bags encrypted with {name} ({oid}), named in the file's unencrypted wrapper"), 1, oid, "reference");
            rec.rows.last_mut().unwrap().insert("pkcs12_wrapper".into(), json!(true));
        }
        if wrapper.contains(SHA1_OID) && !rec.seen.contains("SHA1") {
            rec.record(
                "SHA1",
                format!("SHA-1 object identifier {SHA1_OID} in the unencrypted wrapper of a PKCS#12 file, where the format names its MAC digest"),
                1,
                SHA1_OID,
                "reference",
            );
            rec.rows.last_mut().unwrap().insert("pkcs12_wrapper".into(), json!(true));
        }
    }
    (rec.rows, keys)
}

/// `_SSHCOM_BLOCK` / `_SSH2_PUBLIC_BLOCK`: `^---- BEGIN X ----[ \t\r]*\n(.*?)^---- END X ----`, M|S.
fn armour_blocks<'a>(text: &'a str, what: &str) -> Vec<(usize, &'a str)> {
    let begin = format!("---- BEGIN {what} ----");
    let end = format!("---- END {what} ----");
    let mut out = vec![];
    let mut pos = 0;
    let line_start = |at: usize| at == 0 || text.as_bytes()[at - 1] == b'\n';
    // The last END at the start of a line: no block opens after it (row 1037).
    let last = if text.contains(&begin) { text.match_indices(&end).map(|m| m.0).filter(|at| line_start(*at)).last() } else { None };
    let Some(last) = last else { return out };
    while pos < last {
        let Some(off) = text[pos..last].find(&begin) else { break };
        let start = pos + off;
        let at_line_start = line_start(start);
        let mut i = start + begin.len();
        while i < text.len() && matches!(text.as_bytes()[i], b' ' | b'\t' | b'\r') {
            i += 1;
        }
        if at_line_start && text.as_bytes().get(i) == Some(&b'\n') {
            let body_start = i + 1;
            // The first `---- END` at the start of a line.
            let mut search = body_start;
            let mut found = None;
            while let Some(e) = text[search..].find(&end) {
                let at = search + e;
                if line_start(at) {
                    found = Some(at);
                    break;
                }
                search = at + 1;
            }
            if let Some(at) = found {
                out.push((start, &text[body_start..at]));
                pos = at + end.len();
                continue;
            }
        }
        pos = start + 1;
    }
    out
}

fn sshcom_blocks(text: &str) -> Vec<(usize, &str)> {
    armour_blocks(text, "SSH2 ENCRYPTED PRIVATE KEY")
}

fn ssh2_public_blocks(text: &str) -> Vec<(usize, &str)> {
    armour_blocks(text, "SSH2 PUBLIC KEY")
}

/// `is_undecoded`
pub fn is_undecoded(algorithms: &[Row], keys: &[Row]) -> bool {
    let truthy = |v: Option<&Value>| v.is_some_and(|v| !(v.is_null() || v == &json!(false) || v == &json!(0) || v == &json!("")));
    !algorithms.iter().any(|a| !truthy(a.get("pkcs12_wrapper")))
        &&!keys.iter().any(|k| k.get("type") != Some(&json!("PKCS#12 shrouded key bag")))
}

// -- small_scalar_keys ----------------------------------------------------------------------------------

fn point_markers(c: &crate::ec::Curve) -> Vec<Vec<u8>> {
    let size = c.size();
    let len = 2 + 2 * size;
    let mut first = vec![0x03u8];
    if len < 0x80 {
        first.push(len as u8);
    } else {
        first.extend([0x81, len as u8]);
    }
    first.extend([0x00, 0x04]);
    let mut out = vec![first];
    let ssh: Option<&[u8]> = match c.name {
        "P-256" => Some(b"nistp256"),
        "P-384" => Some(b"nistp384"),
        "P-521" => Some(b"nistp521"),
        _ => None,
    };
    if let Some(s) = ssh {
        let mut m = (s.len() as u32).to_be_bytes().to_vec();
        m.extend_from_slice(s);
        m.extend(((1 + 2 * size) as u32).to_be_bytes());
        m.push(0x04);
        out.push(m);
    }
    out
}

/// `small_scalar_keys`: (rows, number of points compared).
pub fn small_scalar_keys(rel_path: &str, raw: &[u8]) -> (Vec<Row>, usize) {
    let text = decode_text(raw);
    let mut blobs: Vec<(Vec<u8>, usize)> = vec![];
    let places = crate::text::Lines::new(text.as_bytes());
    for b in pem_blocks(&text) {
        if let Some(blob) = b64decode(b.body) {
            blobs.push((blob, places.at(b.start)));
        }
    }
    for (i, line) in splitlines(&text).iter().enumerate() {
        let fields: Vec<&str> = line.split(is_py_space).filter(|s| !s.is_empty()).collect();
        if fields.len() >= 2 && fields[0].contains("ecdsa-sha2-nistp") {
            if let Some(blob) = b64decode(fields[1]) {
                blobs.push((blob, i + 1));
            }
        }
    }
    if blobs.is_empty() && !py_lstrip(&text).starts_with("-----BEGIN") {
        blobs.push((raw.to_vec(), 1));
    }
    let mut out = vec![];
    let mut checked = 0usize;
    let mut seen: HashSet<(&str, u32)> = HashSet::new();
    for (blob, line_no) in &blobs {
        for c in crate::ec::curves() {
            let size = c.size();
            for marker in point_markers(c) {
                for start in memchr::memmem::find_iter(blob, &marker) {
                    let from = start + marker.len();
                    if from + 2 * size > blob.len() {
                        continue;
                    }
                    let body = &blob[from..from + 2 * size];
                    let point = (BigUint::from_bytes_be(&body[..size]), BigUint::from_bytes_be(&body[size..]));
                    checked += 1;
                    if let Some(&k) = crate::ec::small_multiples(c).get(&point) {
                        if seen.insert((c.name, k)) {
                            let mut r = Map::new();
                            r.insert("path".into(), json!(rel_path));
                            r.insert("line".into(), json!(line_no));
                            r.insert("algorithm".into(), json!("EC"));
                            r.insert("curve".into(), json!(c.name));
                            r.insert("scalar".into(), json!(k));
                            r.insert("bound".into(), json!(crate::ec::SMALL_SCALAR_BOUND));
                            r.insert("basis".into(), json!("public_point_is_small_multiple"));
                            r.insert(
                                "description".into(),
                                json!(format!(
                                    "private key recoverable: the public point is {k}*G on {}, so the private scalar is {k}. Found from the public key alone, by comparing it with k*G for every k <= {}.",
                                    c.name,
                                    crate::ec::SMALL_SCALAR_BOUND
                                )),
                            );
                            out.push(r);
                        }
                    }
                }
            }
        }
    }
    (out, checked)
}

// -- key_in_source ---------------------------------------------------------------------------------------

/// `_LITERAL.findall`: the contents of each "..." or '...' string literal, escapes kept.
pub(crate) fn literals(line: &str) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = vec![];
    let mut i = 0;
    while i < chars.len() {
        let q = chars[i];
        if q == '"' || q == '\'' {
            let mut j = i + 1;
            let mut ok = false;
            while j < chars.len() {
                if chars[j] == '\\' && j + 1 < chars.len() {
                    j += 2;
                    continue;
                }
                if chars[j] == q {
                    ok = true;
                    break;
                }
                j += 1;
            }
            if ok {
                out.push(chars[i + 1..j].iter().collect());
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// `key_in_source`: family and size of the private key whose header is on lines[index].
pub fn key_in_source(lines: &[String], index: usize) -> Map<String, Value> {
    let mut pieces: Vec<String> = vec![];
    for line in lines.iter().skip(index).take(200) {
        let lits = literals(line);
        let piece = if lits.is_empty() { py_strip(line).to_string() } else { lits.concat() };
        pieces.push(piece.replace("\\r", "").replace("\\n", "\n"));
        if piece.contains("-----END") {
            break;
        }
    }
    let joined = pieces.join("\n");
    let Some(m) = pem_blocks(&joined).into_iter().next() else { return Map::new() };
    if !is_private_key_label(m.label) {
        return Map::new();
    }
    let body: String = m.body.chars().filter(|c| !is_py_space(*c)).collect();
    if py_strip(m.label) == "OPENSSH PRIVATE KEY" {
        return openssh_key_fields(&body);
    }
    load_private_key(&format!("-----BEGIN {}-----\n{body}\n-----END {}-----\n", m.label, m.label))
}

/// `byte_array_public_keys`
pub fn byte_array_public_keys(raw: &[u8]) -> Vec<(Map<String, Value>, usize)> {
    let found = hex_bytes(raw);
    let der: Vec<u8> = found.iter().map(|(b, _)| *b).collect();
    let mut out = vec![];
    let mut i = 0;
    while i < der.len() {
        let Some(head) = der_header(&der, i, 0x30) else { break };
        if head.1 + head.0 > der.len() {
            break;
        }
        let end = head.1 + head.0;
        let Some(info) = pki::load_der_public_key(&der[i..end]) else { break };
        let fields = key_fields(Some(&info));
        out.push((fields, line_at_bytes(raw, found[i].1)));
        i = end;
    }
    out
}

/// `vboot_private_key`: the fields of a Chromium vboot private key (.vbprivk), its DER after
/// an 8-byte header; None where it does not parse.
pub fn vboot_private_key(raw: &[u8]) -> Option<Map<String, Value>> {
    let info = pki::load_der_private_key(raw.get(8..)?).filter(|i| !i.algorithm.is_empty())?;
    Some(key_fields(Some(&info)))
}

/// `c_array_private_keys`
pub fn c_array_private_keys(raw: &[u8]) -> Vec<(Map<String, Value>, usize)> {
    let mut out = vec![];
    for (der, start) in c_arrays(raw) {
        let Some(head) = der_header(&der, 0, 0x30) else { continue };
        if head.1 + head.0 != der.len() {
            continue;
        }
        if let Some(info) = pki::load_der_private_key(&der).filter(|i| !i.algorithm.is_empty()) {
            out.push((key_fields(Some(&info)), line_at_bytes(raw, start)));
        }
    }
    out
}

#[allow(dead_code)]
fn unused(_: &[u8]) -> Option<Vec<u8>> {
    b64decode_bytes(b"")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pem_block_matching_as_the_pattern() {
        let t = "x -----BEGIN A B-----body-----END A B----- -----BEGIN C-----no end -----BEGIN D-----d-----END D-----";
        let b = pem_blocks(t);
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].label, "A B");
        assert_eq!(b[1].label, "D");
        assert_eq!(b[1].body, "d");
    }
    #[test]
    fn bare_body_drops_joins_escapes_and_space() {
        assert_eq!(bare_body("\"MIIB\" +\n \"AgIU\"\\n x y"), "\"MIIBAgIU\"xy");
        assert_eq!(bare_body("ab\"\"cd"), "abcd");
    }
}

/// `_is_embedded_key`: the PEM header on this line opens a key rather than naming one.
fn is_embedded_key(lines: &[String], index: usize) -> bool {
    static H: OnceLock<regex::Regex> = OnceLock::new();
    let header = H.get_or_init(|| regex::Regex::new(r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|ENCRYPTED)?\s*PRIVATE KEY-----").unwrap());
    header.find(&lines[index]).is_some_and(|m| crate::keybody::key_body_follows(lines, index, m.end()))
}

/// `scan_iac_file`'s embedded-key rows: path, line, description and excerpt of each PEM
/// private-key header that opens a key (`_is_embedded_key`); `_embedded_pem` adds the family.
pub fn iac_key_rows(rel_path: &str, lines: &[String]) -> Vec<Row> {
    (0..lines.len())
        .filter(|&i| is_embedded_key(lines, i))
        .map(|i| {
            let mut r = Map::new();
            r.insert("path".into(), json!(rel_path));
            r.insert("line".into(), json!(i + 1));
            r.insert("description".into(), json!("Embedded private key material"));
            r.insert("excerpt".into(), json!(take_chars(py_strip(&lines[i]), 200)));
            r
        })
        .collect()
}

/// `scan_embedded_keys`: PEM private-key headers in a source file, each with the family and
/// size of its key where the block, string literals and all, parses as a key.
pub fn scan_embedded_keys(rel_path: &str, lines: &[String]) -> Vec<Row> {
    // ("-----BEGIN" holds no line break, so the joined text holds it only where a line does.)
    if !lines.iter().any(|l| l.contains("-----BEGIN")) {
        return vec![];
    }
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        if !is_embedded_key(lines, i) {
            continue;
        }
        let mut r = Map::new();
        r.insert("path".into(), json!(rel_path));
        r.insert("line".into(), json!(i + 1));
        r.insert("description".into(), json!("Embedded private key material"));
        r.insert("excerpt".into(), json!(take_chars(py_strip(line), 200)));
        for (k, v) in key_in_source(lines, i) {
            r.insert(k, v);
        }
        out.push(r);
    }
    out
}
