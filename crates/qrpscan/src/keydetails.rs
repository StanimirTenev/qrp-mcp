//! `keydetails.py` (row 1023): the cipher an encrypted private key is locked with, the size of an
//! ssh-dss key and of DH and DSA parameters, the certificates of a Java keystore. The sources are
//! quoted there; the tables come from pki.json.
use crate::certificates::{bare_body, pem_blocks, pki_tables};
use crate::der::{b64decode, decode_oid};
use crate::detect::Finding;
use crate::text::{Lines, decode_text, py_strip, take_chars};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::OnceLock;

type Row = Map<String, Value>;

const PBES2: &str = "1.2.840.113549.1.5.13";
const DEK_FAMILY: [(&str, &str); 4] = [("DES-EDE", "3DES"), ("DES-", "DES"), ("RC2-", "RC2"), ("RC4", "RC4")];
/// Every file with something to read here holds one of these.
const BYTES: [&[u8]; 3] = [b"PRIVATE KEY-----", b"AAAAB3NzaC1kc3M", b" PARAMETERS-----"];

pub type Lock = (Vec<String>, String);

fn lock(oid: &str) -> Option<Lock> {
    let entry = pki_tables()["key_locks"].get(oid)?;
    Some((entry[0].as_array()?.iter().map(|f| f.as_str().unwrap().to_string()).collect(), entry[1].as_str()?.to_string()))
}

/// (tag, where the contents start, where they end) of the DER element at `at`.
fn tlv(der: &[u8], at: usize) -> Option<(u8, usize, usize)> {
    let (tag, first) = (*der.get(at)?, *der.get(at + 1)? as usize);
    let (mut start, mut size) = (at + 2, first);
    if first & 0x80 != 0 {
        let count = first & 0x7f;
        if !(1..=3).contains(&count) || start + count > der.len() {
            return None;
        }
        size = der[start..start + count].iter().fold(0, |n, b| (n << 8) | *b as usize);
        start += count;
    }
    (start + size <= der.len()).then_some((tag, start, start + size))
}

/// The object identifier at `at`, and where what follows it starts.
fn oid_at(der: &[u8], at: usize) -> Option<(String, usize)> {
    let (_, start, end) = tlv(der, at).filter(|e| e.0 == 0x06)?;
    Some((decode_oid(&der[start..end]), end))
}

/// (families, name) of the scheme an EncryptedPrivateKeyInfo names, when it is a weak one.
fn lock_of(der: &[u8]) -> Option<Lock> {
    let outer = tlv(der, 0).filter(|e| e.0 == 0x30)?;
    let algorithm = tlv(der, outer.1).filter(|e| e.0 == 0x30)?;
    let (named, after) = oid_at(der, algorithm.1)?;
    if named != PBES2 {
        return ["1.2.840.113549.1.", "1.3.6.1.4.1.42."].iter().any(|p| named.starts_with(p)).then(|| lock(&named)).flatten();
    }
    let parameters = tlv(der, after)?;
    let derivation = tlv(der, parameters.1)?;
    let scheme = tlv(der, derivation.2)?;
    lock(&oid_at(der, scheme.1)?.0)
}

fn bits(number: &[u8]) -> Option<u64> {
    Some(num_bigint::BigUint::from_bytes_be(number).bits()).filter(|b| *b > 0)
}

fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    Some(b.get(at..at + 4)?.iter().fold(0, |n, x| (n << 8) | *x as usize))
}

/// Bits of p in an RFC 4253 ssh-dss key.
fn ssh_dss_bits(blob: &[u8]) -> Option<u64> {
    if !blob.starts_with(b"\0\0\0\x07ssh-dss") {
        return None;
    }
    let size = u32_at(blob, 11)?;
    bits(blob.get(15..15 + size)?)
}

/// (ciphername, bits of an ssh-dss key) of an openssh-key-v1 file.
fn openssh(blob: &[u8]) -> (String, Option<u64>) {
    let (mut fields, mut at): (Vec<&[u8]>, usize) = (vec![], 15);
    for n in 0..4 {
        at += if n == 3 { 4 } else { 0 }; // the number of keys, before the public key
        let Some(size) = u32_at(blob, at) else { return (String::new(), None) };
        let from = (at + 4).min(blob.len());
        fields.push(&blob[from..(at + 4 + size).min(blob.len())]);
        at += 4 + size;
    }
    (fields[0].iter().map(|b| *b as char).collect(), ssh_dss_bits(fields[3]))
}

/// The named curve that follows id-ecPublicKey, for a certificate whose key is not loaded. Not the four
/// every reader loads: such a key is malformed.
pub fn curve_of(der: &[u8]) -> Option<(&'static str, u64)> {
    let at = memchr::memmem::find(der, b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01")?;
    crate::certificates::curve_oid(&oid_at(der, at + 9)?.0).filter(|c| !["P-256", "P-384", "P-521", "secp256k1"].contains(&c.0))
}

/// (certificates, the protection of each private key, whether every entry was read).
pub fn java_keystore(raw: &[u8]) -> (Vec<&[u8]>, Vec<String>, bool) {
    let (mut certificates, mut locks) = (vec![], vec![]);
    let whole = entries(raw, &mut certificates, &mut locks).unwrap_or(false);
    (certificates, locks, whole)
}

fn entries<'a>(raw: &'a [u8], certificates: &mut Vec<&'a [u8]>, locks: &mut Vec<String>) -> Option<bool> {
    let (version, count) = (u32_at(raw, 4)?, u32_at(raw, 8)?);
    if version != 1 && version != 2 {
        return Some(false);
    }
    let mut at = 12;
    let mut take = |size: usize| {
        let part = raw.get(at..at + size);
        at += if part.is_some() { size } else { 0 };
        part
    };
    for _ in 0..count {
        let tag = u32_at(take(4)?, 0)?;
        let alias = take(2)?;
        take((alias[0] as usize) << 8 | alias[1] as usize)?;
        take(8)?; // the date
        let chain = match tag {
            1 => {
                let size = u32_at(take(4)?, 0)?;
                let key = take(size)?;
                let named = tlv(key, 0).and_then(|outer| tlv(key, outer.1)).and_then(|algorithm| oid_at(key, algorithm.1));
                locks.push(named.map(|n| n.0).unwrap_or_default());
                u32_at(take(4)?, 0)?
            }
            2 => 1,
            _ => return Some(false), // a sealed secret key: a serialized Java object, its length not stated
        };
        for _ in 0..chain {
            if version == 2 {
                let kind = take(2)?; // "X.509"
                take((kind[0] as usize) << 8 | kind[1] as usize)?;
            }
            let size = u32_at(take(4)?, 0)?;
            certificates.push(take(size)?);
        }
    }
    Some(raw.len() - at == 20) // the keyed SHA-1 at the end
}

struct Report<'a> {
    rel_path: &'a str,
    in_test: bool,
    findings: &'a mut Vec<Finding>,
    held: Option<HashMap<(usize, String), Vec<usize>>>,
}

impl Report<'_> {
    fn give(&mut self, line: usize, family: &str, said: String, excerpt: &str, size: Option<u64>) {
        let held = self.held.get_or_insert_with(|| {
            let mut held: HashMap<_, Vec<usize>> = HashMap::new();
            for (i, f) in self.findings.iter().enumerate().filter(|(_, f)| f.path == self.rel_path) {
                held.entry((f.line, f.algorithm.clone())).or_default().push(i);
            }
            held
        });
        let there = held.entry((line, family.to_string())).or_default();
        for i in there.iter() {
            let f = &mut self.findings[*i];
            if let Some(size) = size.filter(|_| f.extra.get("key_size").is_none_or(|v| v.is_null() || v == "undetermined")) {
                f.extra.insert("key_size".into(), json!(size));
            }
        }
        if there.is_empty() {
            let row = json!({"path": self.rel_path, "line": line, "algorithm": family, "description": said, "excerpt": take_chars(excerpt, 200),
                "evidence_kind": "declaration", "in_test_code": self.in_test});
            let mut row = row.as_object().unwrap().clone();
            if let Some(size) = size {
                row.insert("key_size".into(), json!(size));
            }
            there.push(self.findings.len());
            self.findings.push(crate::scan::finding(row, self.in_test));
        }
    }

    fn locked(&mut self, line: usize, lock: Option<Lock>) {
        let Some((families, name)) = lock else { return };
        for family in families {
            self.give(line, &family, format!("{family}: the private key is encrypted with {name}"), &name, None);
        }
    }
}

fn decoded(body: &str) -> Vec<u8> {
    b64decode(body).unwrap_or_default()
}

/// Adds the rows, and the sizes to the rows other readers gave on the same line.
pub fn report(rel_path: &str, in_test: bool, raw: &[u8], findings: &mut Vec<Finding>, keys: &mut Vec<Row>) {
    let mut out = Report { rel_path, in_test, findings, held: None };
    if raw.starts_with(b"\xfe\xed\xfe\xed") || raw.starts_with(b"\xce\xce\xce\xce") {
        for oid in java_keystore(raw).1 {
            let key = json!({"path": rel_path, "line": 1, "type": "Java keystore private key entry", "key_unread": "password_protected",
                "description": "private key material in a Java keystore entry, encrypted under a password"});
            keys.push(key.as_object().unwrap().clone());
            out.locked(1, lock(&oid));
        }
        return;
    }
    if raw.first() == Some(&0x30) {
        out.locked(1, lock_of(raw));
        return;
    }
    if !BYTES.iter().any(|b| memchr::memmem::find(raw, b).is_some()) {
        return;
    }
    static DSS: OnceLock<crate::pyre::Regex> = OnceLock::new();
    static DEK: OnceLock<regex::Regex> = OnceLock::new();
    let dss = DSS.get_or_init(|| crate::pyre::compile(r"(?<![\w-])ssh-dss\s+(AAAAB3NzaC1kc3M[A-Za-z0-9+/]+={0,2})", "").unwrap());
    let dek = DEK.get_or_init(|| regex::Regex::new(r"DEK-Info:\s*([A-Za-z0-9-]+)").unwrap());
    let text = decode_text(raw);
    let lines = Lines::new(text.as_bytes());
    if text.contains("AAAAB3NzaC1kc3M") {
        for c in dss.captures_iter(&text).filter_map(Result::ok) {
            if let Some(size) = ssh_dss_bits(&decoded(&c[1])) {
                out.give(lines.at(c.get(0).unwrap().start()), "DSA", format!("DSA key of {size} bits in an SSH key line of type ssh-dss"), "ssh-dss", Some(size));
            }
        }
    }
    for m in pem_blocks(&text) {
        let (label, line) = (py_strip(m.label), lines.at(m.start));
        let der = || decoded(&bare_body(m.body));
        match label {
            "DH PARAMETERS" | "X9.42 DH PARAMETERS" | "DSA PARAMETERS" => {
                let (family, der) = (if label == "DSA PARAMETERS" { "DSA" } else { "DH" }, der());
                let prime = tlv(&der, 0).filter(|e| e.0 == 0x30).and_then(|outer| tlv(&der, outer.1)).filter(|e| e.0 == 0x02);
                if let Some(size) = prime.and_then(|p| bits(&der[p.1..p.2])) {
                    out.give(line, family, format!("{family} parameters of {size} bits"), &format!("-----BEGIN {label}-----"), Some(size));
                }
            }
            "ENCRYPTED PRIVATE KEY" => out.locked(line, lock_of(&der())),
            "OPENSSH PRIVATE KEY" => {
                let (cipher, size) = openssh(&der());
                let family = if cipher == "3des-cbc" { Some("3DES") } else if cipher.starts_with("arcfour") { Some("RC4") } else { None };
                out.locked(line, family.map(|f| (vec![f.to_string()], format!("{cipher} (openssh-key-v1)"))));
                if let Some(size) = size {
                    out.give(line, "DSA", format!("DSA key of {size} bits in an openssh private key block"), &format!("-----BEGIN {label}-----"), Some(size));
                }
            }
            _ if label.ends_with("PRIVATE KEY") => {
                if let Some(c) = dek.captures(&take_chars(m.body, 400)) {
                    let name = c[1].to_uppercase();
                    let family = DEK_FAMILY.iter().find(|(start, _)| name.starts_with(start));
                    out.locked(line, family.map(|f| (vec![f.1.to_string()], format!("{name} (DEK-Info, its key derived with MD5)"))));
                }
            }
            _ => {}
        }
    }
}
