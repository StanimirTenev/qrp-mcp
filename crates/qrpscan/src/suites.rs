//! Cipher-suite names (`detectors.scan_cipher_suites` with `_cipher_string_parts` and
//! `_suite_table_entry`) and key-type values (`_key_type_values`).

use crate::components;
use crate::pyre;
use crate::pyre::Regex as FRegex;
use regex::Regex;
use std::sync::OnceLock;

struct S {
    token: pyre::Fancy,
    prefix: Regex,
    gnutls_priority: FRegex,
    cipher_entry: Regex,
    table_entry: FRegex,
    tls_cipher_setting: FRegex,
    haproxy_line: Regex,
    haproxy_ciphers: FRegex,
    key_type_named: Regex,
    key_type_value: pyre::Fancy,
    choices: FRegex,
    quoted_word: Regex,
}

fn s() -> &'static S {
    static X: OnceLock<S> = OnceLock::new();
    X.get_or_init(|| S {
        token: pyre::Fancy::new(
            r"(?<![A-Za-z0-9])(?:TLS_[A-Z0-9_]+(?:anon_[A-Z0-9_]+)?|(?:SSL3|TLS1(?:_[123])?)_(?:CK|TXT|RFC)_[A-Z0-9_]+|SSL_(?:[A-Z0-9]+_|anon_)+?WITH_[A-Z0-9_]+|[A-Za-z0-9]+(?:-[A-Za-z0-9]+){2,})(?![A-Za-z0-9])",
            "",
        ),
        prefix: Regex::new(r"^(?:TLS_|(?:SSL3|TLS1(?:_[123])?)_(?:CK|TXT|RFC)_|SSL_\w+_WITH_)").unwrap(),
        gnutls_priority: FRegex::new(r"(?i)--priority[= ]|\bgnutls_priority_\w+\s*\(|\bPRIORITY\s*=").unwrap(),
        cipher_entry: Regex::new(r#"[^:,;\s'"]+"#).unwrap(),
        table_entry: FRegex::new(r"\b\w+\(\s*0x[0-9A-Fa-f]{4}\s*,((?:\s*[A-Z0-9]*\s*,)+\s*[A-Z0-9]*)\s*\)").unwrap(),
        tls_cipher_setting: FRegex::new(concat!(
            r#"(?im)ssl_ciphers\b|SSL(?:Proxy)?CipherSuite\b|ssl-default-(?:bind|server)-ciphers(?:uites)?\b|(?:ssl_conf_command|SSLOpenSSLConfCmd)\s+(?:CipherString|Ciphersuites)\b|^\s*(?:CipherString|Ciphersuites)\s*=|\bset_cipher_list\b|\bset_ciphersuites\b|\bset_ciphers\b|\bcipher_suites\s*[:=]|\bCipherSuites\s*[:=]|\bsetEnabledCipherSuites\b|_set_(?:strict_)?cipher_list\b|\bsetCipherSuites\b|\bciphers\s*:\s*["'`]|\.ciphers\s*=[^=]|\.ciphers\s*=$|ssl-ciphers\s*:|^\s*ssl_cipher(?:_list)?\s*=|ssl\.cipher\.suites\s*=|\bSSL_CONF_cmd\s*\([^,\n]*,\s*"(?:-cipher|-ciphersuites|CipherString|Ciphersuites)""#
        ))
        .unwrap(),
        haproxy_line: Regex::new(r"^\s*(?:bind|server|default-server)\s").unwrap(),
        haproxy_ciphers: pyre::compile(r"(?<=\s)ciphers(?:uites)?(?=\s)", "").unwrap(),
        key_type_named: Regex::new(r"(?i:key[_-]?type)").unwrap(),
        key_type_value: pyre::Fancy::new(
            r#"(?i:key[_-]?type)\w*["']?\s*(?:[:=]=?|,|\s)\s*["']?(?i:(rsa|ecdsa|dsa|ec|ed25519|ed448))(?![A-Za-z0-9_-])"#,
            "",
        ),
        choices: FRegex::new(r"\bchoices\s*=\s*[\[(]([^\])]*)[\])]").unwrap(),
        quoted_word: Regex::new(r#"["']([A-Za-z0-9]+)["']"#).unwrap(),
    })
}

const SUITE_CIPHER: &[&str] = &["AES", "CAMELLIA", "CHACHA", "SEED", "IDEA", "RC4", "DES", "3DES", "NULL", "ARIA", "RC2", "SM4"];
/// The same as `names_none_of` takes them, in lower case.
const SUITE_CIPHER_LOW: &[&str] = &["aes", "camellia", "chacha", "seed", "idea", "rc4", "des", "3des", "null", "aria", "rc2", "sm4"];
const SUITE_MODE_OR_MAC: &[&str] = &["CBC", "GCM", "CCM", "POLY1305", "SHA", "MD5", "UMAC"];
const ARIA_RSA: &[&str] = &["ECDHE-ARIA256-GCM-SHA384", "ECDH-ARIA256-GCM-SHA384", "ECDHE-ARIA128-GCM-SHA256", "ECDH-ARIA128-GCM-SHA256"];
const GNUTLS_KEYWORD: &[&str] = &["SIGN-", "KX-", "GROUP-", "CURVE-"];
const COMMENT_START: &[&str] = &["#", ";", "//", "--", "/*", "*"];

fn component(p: &str) -> Option<&'static str> {
    Some(match p.to_uppercase().as_str() {
        "DHE" | "EDH" | "ADH" | "KDHE" | "DH" | "KEDH" | "KDHEPSK" => "DH",
        "ECDHE" | "ECDH" | "EECDH" | "AECDH" | "KEECDH" | "KECDHE" | "KECDHEPSK" => "ECDH",
        "RSA" | "ARSA" | "KRSA" | "KRSAPSK" => "RSA",
        "AGOST" | "AGOST01" | "AGOST12" | "KGOST" | "KGOST18" => "GOST R 34.10",
        "DSS" | "ADSS" | "DSA" => "DSA",
        "ECDSA" | "AECDSA" => "ECDSA",
        "3DES" | "CBC3" | "EDE3" => "3DES",
        "DES" | "DES40" => "DES",
        "RC4" => "RC4",
        "MD5" => "MD5",
        "SHA" => "SHA1",
        "RC2" => "RC2",
        "ECCPWD" => "EC",
        _ => return None,
    })
}

/// `assets.names_none_of`: the line holds none of the lower-case words in any case (not asked of a line with `text::lowers_plainly` false).
fn names_none_of(line: &str, words: &[&str]) -> bool {
    if !crate::text::lowers_plainly(line) {
        return false;
    }
    crate::text::with_low(line, |low| !words.iter().any(|w| low.contains(w)))
}

pub fn suite_families<S: AsRef<str>>(parts: &[S]) -> Vec<&'static str> {
    let fams: Vec<&'static str> = parts.iter().filter_map(|p| component(p.as_ref())).collect();
    if fams.contains(&"3DES") { fams.into_iter().filter(|f| *f != "DES").collect() } else { fams }
}

pub fn cipher_setting(line: &str) -> bool {
    if names_none_of(line, &["cipher"]) {
        return false;
    }
    let x = s();
    x.tls_cipher_setting.is_match(line).unwrap_or(false)
        || (x.haproxy_line.is_match(line) && x.haproxy_ciphers.is_match(line).unwrap_or(false))
}

fn cipher_string_parts(line: &str) -> Vec<(&'static str, usize)> {
    let x = s();
    let mut out = vec![];
    let gnutls = if names_none_of(line, &["priority"]) { None } else { x.gnutls_priority.find(line).ok().flatten() };
    if let Some(g) = gnutls {
        for entry in x.cipher_entry.find_iter(&line[g.end()..]) {
            let text = entry.as_str();
            if let Some(rest) = text.strip_prefix('+') {
                if GNUTLS_KEYWORD.iter().any(|k| rest.to_uppercase().starts_with(k)) {
                    let pos = g.end() + entry.start();
                    out.extend(suite_families(&components::components(rest)).into_iter().map(|f| (f, pos)));
                }
            }
        }
        return out;
    }
    let ls = crate::text::py_lstrip(line);
    if COMMENT_START.iter().any(|c| ls.starts_with(c)) || !cipher_setting(line) {
        return out;
    }
    for entry in x.cipher_entry.find_iter(line) {
        let raw = entry.as_str();
        let mut text = raw.trim_start_matches('+');
        // Row 961 (qrp-mcp 0.59.1): an entry struck out with `!` or `-` names the families it
        // bans; its position is the name's, after the mark, so the caller reads it as struck out.
        let mut at = entry.start();
        if raw.starts_with('!') || raw.starts_with('-') {
            text = &raw[1..];
            at += 1;
        }
        if text.contains('-') || text.is_empty() {
            continue;
        }
        if ["SUITEB128", "SUITEB128ONLY", "SUITEB128C2", "SUITEB192"].contains(&text) {
            out.extend([("ECDH", at), ("ECDSA", at)]);
        }
        let parts: Vec<&str> = text.split('+').collect();
        out.extend(suite_families(&parts).into_iter().filter(|f| *f != "SHA1").map(|f| (f, at)));
    }
    out
}

fn suite_table_entry(line: &str) -> Vec<(&'static str, usize)> {
    if !line.contains("0x") {
        return vec![];
    }
    let Some(c) = s().table_entry.captures(line).ok().flatten() else { return vec![] };
    let g = c.get(1).unwrap();
    let parts: Vec<&str> = g.as_str().split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
    if !parts.iter().any(|p| SUITE_CIPHER.iter().any(|c| p.starts_with(c))) {
        return vec![];
    }
    suite_families(&parts).into_iter().map(|f| (f, g.start())).collect()
}

/// `scan_cipher_suites`: families named inside cipher-suite tokens, with their positions.
pub fn scan_cipher_suites(line: &str) -> Vec<(&'static str, usize)> {
    let x = s();
    let mut out = vec![];
    let none = !line.contains("TLS")
        && !line.contains("SSL")
        && names_none_of(line, SUITE_CIPHER_LOW);
    if !none {
        for (pos, end) in x.token.spans(line) {
            let text = &line[pos..end];
            let parts: Vec<&str> = text.split(['-', '_', '+']).collect();
            let upper: Vec<String> = parts.iter().map(|p| p.to_uppercase()).collect();
            let looks = x.prefix.is_match(text)
                || (upper.iter().any(|p| SUITE_CIPHER.iter().any(|c| p.starts_with(c)))
                    && upper.iter().any(|p| SUITE_MODE_OR_MAC.iter().any(|c| p.starts_with(c))));
            if !looks {
                continue;
            }
            let mut fams: Vec<&'static str> = parts.iter().filter_map(|p| component(p)).collect();
            if fams.contains(&"3DES") {
                fams.retain(|f| *f != "DES");
            }
            if ARIA_RSA.contains(&text.to_uppercase().as_str()) {
                fams.push("RSA");
            }
            out.extend(fams.into_iter().map(|f| (f, pos)));
        }
    }
    out.extend(cipher_string_parts(line));
    out.extend(suite_table_entry(line));
    out
}

/// `_key_type_values`: a family given as the value of a key-type setting.
pub fn key_type_values(line: &str) -> Vec<(&'static str, usize)> {
    let x = s();
    if !x.key_type_named.is_match(line) {
        return vec![];
    }
    let fam = |w: &str| -> Option<&'static str> {
        Some(match w.to_lowercase().as_str() {
            "rsa" => "RSA",
            "ecdsa" => "ECDSA",
            "dsa" => "DSA",
            "ec" => "EC",
            "ed25519" => "Ed25519",
            "ed448" => "Ed448",
            _ => return None,
        })
    };
    let mut out = vec![];
    for g in x.key_type_value.groups(line) {
        let (gs, ge) = g[1].unwrap();
        if let Some(f) = fam(&line[gs..ge]) {
            out.push((f, gs));
        }
    }
    for c in x.choices.captures_iter(line).filter_map(Result::ok) {
        let g = c.get(1).unwrap();
        for w in x.quoted_word.captures_iter(g.as_str()) {
            let wg = w.get(1).unwrap();
            if let Some(f) = fam(wg.as_str()) {
                out.push((f, g.start() + wg.start()));
            }
        }
    }
    out
}

// --- JCA getInstance names (`scan_jca_names`) and PEM labels (`registry._pem`) ----------------

struct Named {
    jca_call: FRegex,
    jca_family: std::collections::HashMap<String, String>,
    pem: pyre::Fancy,
    pem_family: std::collections::HashMap<String, String>,
}

fn named() -> &'static Named {
    static X: OnceLock<Named> = OnceLock::new();
    X.get_or_init(|| {
        let t = crate::rules::tables();
        let call = &t["jca"]["call"];
        let map = |v: &serde_json::Value| -> std::collections::HashMap<String, String> {
            v.as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect()
        };
        let pem_family = map(&t["pem_labels"]);
        let mut labels: Vec<&String> = pem_family.keys().collect();
        // Python: sorted by length, descending (stable over the table's order).
        labels.sort();
        labels.sort_by(|a, b| b.len().cmp(&a.len()));
        let alt = labels.iter().map(|l| regex::escape(l)).collect::<Vec<_>>().join("|");
        Named {
            jca_call: pyre::compile(call["pattern"].as_str().unwrap(), call["flags"].as_str().unwrap()).unwrap(),
            jca_family: map(&t["jca"]["name_family"]),
            pem: pyre::Fancy::new(&format!(r#"(?<!-)(?:\bBEGIN |\bEND )({alt})(?![A-Z])(?!-)|["']({alt})["']"#), ""),
            pem_family,
        }
    })
}

/// `scan_jca_names`: (family, position, the name used).
/// A name of `_JCA_NAME_FAMILY`, in any case.
pub fn is_jca_name(name: &str) -> bool {
    named().jca_family.contains_key(&name.to_uppercase())
}

pub fn scan_jca_names(line: &str) -> Vec<(String, usize, String)> {
    let mut out = vec![];
    if !line.contains(".getInstance(") {
        return out;
    }
    let n = named();
    for c in n.jca_call.captures_iter(line).filter_map(Result::ok) {
        let m = c.get(0).unwrap();
        let name = c.get(1).unwrap().as_str();
        if let Some(f) = n.jca_family.get(&name.to_uppercase()) {
            out.push((f.clone(), m.start(), name.to_string()));
        }
        if name.to_uppercase() == "ECDSA" && line[m.start()..].starts_with("Signature.") {
            out.push(("SHA1".into(), m.start(), "ECDSA, which is SHA1withECDSA".into()));
        }
    }
    out
}

/// `registry._pem`: a PEM label named outside its armour line.
pub fn pem_labels(line: &str) -> Vec<(String, usize, String)> {
    if !(line.contains("KEY") || line.contains("PARAMETERS")) {
        return vec![];
    }
    let n = named();
    let mut out = vec![];
    for g in n.pem.groups(line) {
        let (gs, ge) = g[1].or(g[2]).unwrap();
        let label = &line[gs..ge];
        let family = n.pem_family[label].clone();
        out.push((family.clone(), gs, format!("{family} named by the PEM label {label}")));
    }
    out
}

/// `assets._cipher_setting_name`: the setting as written, `=` as a space, spaces collapsed.
pub fn cipher_setting_name(line: &str) -> String {
    let x = s();
    let found = x
        .tls_cipher_setting
        .find(line)
        .ok()
        .flatten()
        .map(|m| {
            // `\.ciphers\s*=(?!=)` is written `\.ciphers\s*=[^=]` here (no lookahead in this
            // engine): the character the lookahead only looks at is not part of the setting.
            let t = m.as_str();
            if t.starts_with('.') && !t.ends_with('=') {
                let mut c = t.chars();
                c.next_back();
                c.as_str().to_string()
            } else {
                t.to_string()
            }
        })
        .or_else(|| x.haproxy_ciphers.find(line).ok().flatten().map(|m| m.as_str().to_string()));
    found.map(|g| g.replace('=', " ").split_whitespace().collect::<Vec<_>>().join(" ")).unwrap_or_default()
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = s();
    let _ = named();
}
