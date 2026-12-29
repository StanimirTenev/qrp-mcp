//! `openpgp.py` of qrp-mcp 0.57.0: OpenPGP keys and signatures read from their packets
//! (RFC 9580 4.2, 5.2.3, 5.5.2, 9.1, 9.2, 9.5).

use crate::certificates::{Row, pki_tables};
use crate::der::b64decode_strict;
use serde_json::{Map, Value, json};

struct Packet<'a> {
    tag: u8,
    body: &'a [u8],
}

fn be(b: &[u8]) -> usize {
    b.iter().fold(0usize, |n, x| (n << 8) | *x as usize)
}

/// `_packets`: None when the bytes are not OpenPGP packets.
fn packets(data: &[u8]) -> Option<Vec<Packet<'_>>> {
    let mut out = vec![];
    let mut i = 0;
    while i < data.len() {
        let first = data[i];
        if first & 0x80 == 0 {
            return None;
        }
        let tag;
        let length;
        if first & 0x40 != 0 {
            tag = first & 0x3f;
            i += 1;
            if i >= data.len() {
                return None;
            }
            let o = data[i];
            if o < 192 {
                length = o as usize;
                i += 1;
            } else if o < 224 {
                if i + 1 >= data.len() {
                    return None;
                }
                length = (((o as usize) - 192) << 8) + data[i + 1] as usize + 192;
                i += 2;
            } else if o == 255 {
                length = be(&data[(i + 1).min(data.len())..(i + 5).min(data.len())]);
                i += 5;
            } else {
                return if out.is_empty() { None } else { Some(out) };
            }
        } else {
            tag = (first >> 2) & 0x0f;
            let kind = first & 0x03;
            i += 1;
            if kind == 3 {
                length = data.len().saturating_sub(i);
            } else {
                let size = [1, 2, 4][kind as usize];
                length = be(&data[i.min(data.len())..(i + size).min(data.len())]);
                i += size;
            }
        }
        if i + length > data.len() {
            return None;
        }
        out.push(Packet { tag, body: &data[i..i + length] });
        i += length;
    }
    Some(out)
}

struct Key {
    family: Option<String>,
    algorithm_id: u8,
    key_size: Option<u64>,
    curve: Option<String>,
    hash: Option<String>,
    packet: &'static str,
}

fn algorithm(id: u8) -> Option<String> {
    pki_tables()["openpgp"]["algorithms"].get(id.to_string()).and_then(Value::as_str).map(str::to_string)
}

/// `_key`
fn key(body: &[u8]) -> Option<Key> {
    if body.len() < 6 || !(body[0] == 4 || body[0] == 6) {
        return None;
    }
    let id = body[5];
    let mut k = Key { family: None, algorithm_id: id, key_size: None, curve: None, hash: None, packet: "" };
    let Some(alg) = algorithm(id) else { return Some(k) };
    let material = if body[0] == 6 { &body[10.min(body.len())..] } else { &body[6..] };
    k.family = Some(alg.clone());
    if matches!(alg.as_str(), "RSA" | "DSA" | "ElGamal") && material.len() >= 2 {
        k.key_size = Some(be(&material[..2]) as u64);
    } else if matches!(alg.as_str(), "ECDH" | "ECDSA" | "EdDSA") && !material.is_empty() {
        let n = material[0] as usize;
        let oid = &material[1.min(material.len())..(1 + n).min(material.len())];
        let hex: String = oid.iter().map(|b| format!("{b:02x}")).collect();
        if let Some(c) = pki_tables()["openpgp"]["curves"].get(&hex) {
            let name = c[0].as_str().unwrap().to_string();
            if let Some(s) = c[1].as_u64() {
                k.key_size = Some(s);
            }
            k.family = Some(match (alg.as_str(), name.as_str()) {
                ("EdDSA", "Ed25519") => "Ed25519".into(),
                ("ECDH", "Curve25519") => "X25519".into(),
                _ => alg.clone(),
            });
            k.curve = Some(name);
        }
    }
    Some(k)
}

/// The armour blocks: `-----BEGIN PGP (PUBLIC KEY BLOCK|PRIVATE KEY BLOCK|SIGNATURE)-----\r?\n(.*?)-----END PGP \1-----`.
fn armour(raw: &[u8]) -> Vec<&[u8]> {
    let mut out = vec![];
    let mut pos = 0;
    // The last END of each kind: a BEGIN after it is not searched for one (row 1037).
    let last = [&b"PUBLIC KEY BLOCK"[..], b"PRIVATE KEY BLOCK", b"SIGNATURE"]
        .map(|what| memchr::memmem::rfind(raw, &[b"-----END PGP ", what, b"-----"].concat()));
    while let Some(off) = memchr::memmem::find(&raw[pos..], b"-----BEGIN PGP ") {
        let start = pos + off;
        let rest = &raw[start + 15..];
        let mut matched = false;
        for (n, what) in [&b"PUBLIC KEY BLOCK"[..], b"PRIVATE KEY BLOCK", b"SIGNATURE"].into_iter().enumerate() {
            if rest.starts_with(what) && rest[what.len()..].starts_with(b"-----") {
                let mut i = start + 15 + what.len() + 5;
                if raw.get(i) == Some(&b'\r') {
                    i += 1;
                }
                if raw.get(i) != Some(&b'\n') {
                    continue;
                }
                i += 1;
                if last[n].is_none_or(|at| at < i) {
                    break;
                }
                let mut end = b"-----END PGP ".to_vec();
                end.extend_from_slice(what);
                end.extend_from_slice(b"-----");
                if let Some(e) = memchr::memmem::find(&raw[i..], &end) {
                    out.push(&raw[i..i + e]);
                    pos = i + e + end.len();
                    matched = true;
                }
                break;
            }
        }
        if !matched {
            pos = start + 1;
        }
    }
    out
}

/// bytes.splitlines()
fn byte_lines(b: &[u8]) -> Vec<&[u8]> {
    let mut out = vec![];
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\n' || b[i] == b'\r' {
            out.push(&b[start..i]);
            if b[i] == b'\r' && b.get(i + 1) == Some(&b'\n') {
                i += 1;
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < b.len() {
        out.push(&b[start..]);
    }
    out
}

fn strip(b: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let s = b.iter().position(|c| !ws(c)).unwrap_or(b.len());
    let e = b.iter().rposition(|c| !ws(c)).map(|e| e + 1).unwrap_or(s);
    &b[s..e.max(s)]
}

/// `re.split(rb"\r?\n[ \t]*\r?\n", body, maxsplit=1)[-1]`
fn after_headers(body: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < body.len() {
        let mut j = i;
        if body[j] == b'\r' {
            j += 1;
        }
        if body.get(j) == Some(&b'\n') {
            let mut k = j + 1;
            while k < body.len() && matches!(body[k], b' ' | b'\t') {
                k += 1;
            }
            if body.get(k) == Some(&b'\r') {
                k += 1;
            }
            if body.get(k) == Some(&b'\n') {
                return &body[k + 1..];
            }
        }
        i += 1;
    }
    body
}

/// `keys`: None when the file does not decode.
fn keys(raw: &[u8]) -> Option<Vec<Key>> {
    let mut blobs: Vec<Vec<u8>> = vec![];
    if memchr::memmem::find(raw, b"-----BEGIN PGP").is_some() {
        for block in armour(raw) {
            let text = after_headers(block);
            let mut body = vec![];
            for line in byte_lines(text) {
                if !strip(line).is_empty() && !line.starts_with(b"=") {
                    body.extend_from_slice(strip(line));
                }
            }
            blobs.push(b64decode_strict(&body)?);
        }
    } else {
        blobs.push(raw.to_vec());
    }
    let mut out = vec![];
    for blob in &blobs {
        for p in packets(blob)? {
            let packet = match p.tag {
                5 => "secret key",
                6 => "public key",
                7 => "secret subkey",
                14 => "public subkey",
                _ => "",
            };
            if !packet.is_empty() {
                let mut k = key(p.body)?;
                k.packet = packet;
                out.push(k);
            } else if p.tag == 2 && p.body.len() >= 4 && (p.body[0] == 4 || p.body[0] == 6) {
                let h = p.body[3];
                let hash = pki_tables()["openpgp"]["hashes"]
                    .get(h.to_string())
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("hash algorithm {h}"));
                out.push(Key { family: algorithm(p.body[2]), algorithm_id: p.body[2], key_size: None, curve: None, hash: Some(hash), packet: "signature" });
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// `scan`: (algorithm rows, secret key rows).
pub fn scan(rel_path: &str, raw: &[u8]) -> (Vec<Row>, Vec<Row>) {
    let mut found = keys(raw).unwrap_or_default();
    if found.iter().any(|k| k.packet != "signature") {
        found.retain(|k| k.packet != "signature");
    }
    let mut rows = vec![];
    let mut secrets = vec![];
    let base = |alg: &str, excerpt: String, description: String| -> Row {
        let mut r = Map::new();
        r.insert("path".into(), json!(rel_path));
        r.insert("line".into(), json!(1));
        r.insert("algorithm".into(), json!(alg));
        r.insert("evidence_kind".into(), json!("declaration"));
        r.insert("excerpt".into(), json!(excerpt));
        r.insert("description".into(), json!(description));
        r
    };
    for k in &found {
        let Some(family) = &k.family else { continue };
        let mut size = k.key_size.map(|s| format!(", {s} bits")).unwrap_or_default();
        let curve = k.curve.as_ref().map(|c| format!(", curve {c}")).unwrap_or_default();
        if k.packet == "signature" {
            let hash = k.hash.as_deref().unwrap();
            size = format!(", hash {hash}; the signer's key size is not in a signature");
            if hash == "MD5" || hash == "SHA1" {
                rows.push(base(hash, format!("OpenPGP signature packet, hash {hash}"), format!("{hash} as the hash of an OpenPGP signature")));
            }
        }
        let mut r = base(
            family,
            format!("OpenPGP {} packet, algorithm {}", k.packet, k.algorithm_id),
            format!("{family} in an OpenPGP {} (RFC 9580 algorithm {}{size}{curve})", k.packet, k.algorithm_id),
        );
        if let Some(s) = k.key_size {
            r.insert("key_size".into(), json!(s));
        }
        if let Some(c) = &k.curve {
            r.insert("curve".into(), json!(c));
        }
        rows.push(r);
        if k.packet.starts_with("secret") {
            let mut s = Map::new();
            s.insert("path".into(), json!(rel_path));
            s.insert("line".into(), json!(1));
            s.insert("type".into(), json!(format!("OpenPGP {}", k.packet)));
            s.insert("description".into(), json!(format!("private key material in an OpenPGP {}", k.packet)));
            s.insert("key_algorithm".into(), json!(family));
            if let Some(sz) = k.key_size {
                s.insert("key_size".into(), json!(sz));
            }
            secrets.push(s);
        }
    }
    (rows, secrets)
}

/// Row 865: an armored key says so in its first line, whatever the file is called.
pub fn armored(raw: &[u8]) -> bool {
    let start = raw.iter().position(|b| !b"\xef\xbb\xbf \t\r\n".contains(b)).unwrap_or(raw.len());
    raw[start..].starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----") || raw[start..].starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----")
}

/// `embedded` (row 865): `scan` of each armored key block written inside another file, on the
/// line it opens.
pub fn embedded(rel_path: &str, raw: &[u8]) -> (Vec<Map<String, Value>>, Vec<Map<String, Value>>) {
    use regex::bytes::Regex;
    use std::sync::OnceLock;
    static QUOTED: OnceLock<Regex> = OnceLock::new();
    let quoted = QUOTED.get_or_init(|| Regex::new(r#"(?s-u)^\s*["']([^\n]*?)["']\s*[+.,;\\]*\s*$"#).unwrap());
    let find = |from: usize, what: &[u8]| memchr::memmem::find(&raw[from..], what).map(|i| from + i);
    let (mut rows, mut secrets) = (vec![], vec![]);
    let mut pos = 0;
    let places = crate::text::Lines::new(raw);
    let kinds = [&b"PUBLIC"[..], b"PRIVATE"];
    // The last END of each kind (row 1037).
    let last = kinds.map(|what| memchr::memmem::rfind(raw, &[b"-----END PGP ", what, b" KEY BLOCK-----"].concat()));
    while let Some(start) = find(pos, b"-----BEGIN PGP ") {
        pos = start + 1;
        for (n, what) in kinds.into_iter().enumerate() {
            let open = [b"-----BEGIN PGP ", what, b" KEY BLOCK-----"].concat();
            let close = [b"-----END PGP ", what, b" KEY BLOCK-----"].concat();
            if !raw[start..].starts_with(&open) {
                continue;
            }
            if last[n].is_none_or(|at| at < start + open.len()) {
                continue;
            }
            let Some(end) = find(start + open.len(), &close) else { continue };
            pos = end + close.len();
            let mut body: Vec<u8> = vec![];
            let mut i = start + open.len();
            while i < end {
                // `\r` and `\n` written as escapes.
                if raw[i] == b'\\' && i + 1 < end && matches!(raw[i + 1], b'r' | b'n') {
                    if raw[i + 1] == b'n' {
                        body.push(b'\n');
                    }
                    i += 2;
                } else {
                    body.push(raw[i]);
                    i += 1;
                }
            }
            let lines: Vec<&[u8]> = body
                .split(|b| *b == b'\n')
                .map(|line| quoted.captures(line).map(|c| c.get(1).unwrap().as_bytes()).unwrap_or_else(|| strip(line)))
                .filter(|line| *line != b"\"" && *line != b"'")
                .collect();
            let mut text = [&open[..], b"\n", &lines[1.min(lines.len())..].join(&b'\n')].concat();
            while text.last().is_some_and(|b| b" \t\n\r\x0b\x0c".contains(b)) {
                text.pop();
            }
            text.push(b'\n');
            text.extend_from_slice(&close);
            text.push(b'\n');
            let line = places.at(start);
            let (found, keys) = scan(rel_path, &text);
            for (from, to) in [(found, &mut rows), (keys, &mut secrets)] {
                for mut item in from {
                    item.insert("line".into(), json!(line));
                    to.push(item);
                }
            }
            break;
        }
    }
    (rows, secrets)
}
