//! The per-line names the CBOM reads beside the evidence: `detectors.scan_suite_names` (each
//! cipher-suite setting's suites, rows 465, 475, 647) and `detectors.scan_hybrid_names` (the
//! hybrids a line names with their two halves, rows 548, 608, 637).

use crate::pyre;
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::sync::OnceLock;

pub const TABLES_2C: &str = include_str!("../rules/qrp-mcp-0.57.0-2c.json");

/// The tables of phase 2c (tools/export_2c.py).
pub fn t2c() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(TABLES_2C).expect("2c json"))
}

struct P {
    iana_suite: regex::Regex,
    tls13: regex::Regex,
    entry: regex::Regex,
    integrity_only: regex::Regex,
    hybrid_name: pyre::Fancy,
    strongswan_ke: Regex,
    registry_hybrid: Regex,
    registry_pq_half: Vec<(Regex, String)>,
    strongswan_groups: HashSet<String>,
}

fn p() -> &'static P {
    static X: OnceLock<P> = OnceLock::new();
    X.get_or_init(|| {
        let t = t2c();
        P {
            iana_suite: regex::Regex::new(r"^(?:(?:TLS|SSL)_[A-Z0-9]+(?:_[A-Za-z0-9]+)*)$").unwrap(),
            tls13: regex::Regex::new(r"^TLS_(?:AES_\w+|CHACHA20_POLY1305_SHA256|SHA256_SHA256|SHA384_SHA384)$").unwrap(),
            entry: regex::Regex::new(r#"[^:,;|\s'"(){}\[\]]+"#).unwrap(),
            integrity_only: regex::Regex::new(r"^TLS_SHA(?:256|384)_SHA(?:256|384)$").unwrap(),
            hybrid_name: pyre::Fancy::new(t["hybrid_name"]["pattern"].as_str().unwrap(), t["hybrid_name"]["flags"].as_str().unwrap()),
            strongswan_ke: pyre::compile(r"(?<![A-Za-z0-9])ke[1-7]_mlkem(?:512|768|1024)(?![A-Za-z0-9])", "i").unwrap(),
            registry_hybrid: pyre::compile(t["registry_hybrid"]["pattern"].as_str().unwrap(), "").unwrap(),
            registry_pq_half: t["registry_pq_half"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| {
                    // fullmatch
                    let pat = format!(r"\A(?:{})\z", e[0].as_str().unwrap());
                    (pyre::compile(&pat, e[1].as_str().unwrap()).unwrap(), e[2].as_str().unwrap().to_string())
                })
                .collect(),
            strongswan_groups: t["strongswan_groups"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect(),
        }
    })
}

const COMMENT_START: &[&str] = &["#", ";", "//", "--", "/*", "*"];
const BULK_MODES: &[(&str, bool)] =
    &[("CHACHA20_POLY1305", true), ("CCM_8", true), ("CCM", true), ("GCM", true), ("CBC", false), ("RC4", false), ("NULL", false)];

/// `_bulk_mode`
fn bulk_mode(iana: &str, out: &mut Map<String, Value>) {
    if p().integrity_only.is_match(iana) {
        out.insert("aead".into(), json!(false));
        out.insert("bulk_mode".into(), json!("integrity_only"));
        return;
    }
    let bulk = iana.split_once("_WITH_").map(|(_, b)| b).unwrap_or(iana);
    for (mode, aead) in BULK_MODES {
        let hit = bulk.match_indices(mode).any(|(i, _)| {
            let before = i == 0 || bulk.as_bytes()[i - 1] == b'_';
            let e = i + mode.len();
            let after = e == bulk.len() || bulk.as_bytes()[e] == b'_';
            before && after
        });
        if hit {
            out.insert("aead".into(), json!(aead));
            out.insert("bulk_mode".into(), json!(mode));
            return;
        }
    }
}

/// `scan_suite_names`: each cipher suite a cipher-suite setting enables.
pub fn scan_suite_names(line: &str) -> Vec<Value> {
    let stripped = crate::text::py_lstrip(line);
    if COMMENT_START.iter().any(|c| stripped.starts_with(c)) || !crate::suites::cipher_setting(line) {
        return vec![];
    }
    let x = p();
    let table = t2c()["suite_table"].as_object().unwrap();
    let mut out: Vec<Value> = vec![];
    for m in x.entry.find_iter(line) {
        let mut text = m.as_str();
        if text.starts_with('!') || text.starts_with('-') {
            continue;
        }
        text = text.trim_start_matches('+');
        if text.starts_with("tls.TLS_") {
            text = &text[4..];
        }
        let mut iana = table.get(&text.to_uppercase()).and_then(Value::as_str).map(str::to_string);
        if iana.is_none() && ((x.iana_suite.is_match(text) && text.contains("_WITH_")) || x.tls13.is_match(text)) {
            iana = Some(text.to_string());
        }
        let Some(iana) = iana else { continue };
        if out.iter().any(|s| s["written"] == text) {
            continue;
        }
        let mut families: Vec<&str> = vec![];
        let parts: Vec<&str> = text.split(['-', '_', '+']).collect();
        for f in crate::suites::scan_cipher_suites(text).into_iter().map(|(f, _)| f).chain(crate::suites::suite_families(&parts)) {
            if !families.contains(&f) {
                families.push(f);
            }
        }
        if !families.contains(&"RSA") && !crate::assets::static_rsa_positions(&format!("ssl_ciphers {text}")).is_empty() {
            families.push("RSA");
        }
        let mut row = Map::new();
        row.insert("name".into(), json!(iana));
        row.insert("written".into(), json!(text));
        row.insert("families".into(), json!(families));
        row.insert("tls13".into(), json!(x.tls13.is_match(&iana)));
        bulk_mode(&iana, &mut row);
        out.push(Value::Object(row));
    }
    out
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

/// `_strongswan_proposals`
fn strongswan_proposals(line: &str) -> Vec<&str> {
    if !line.to_lowercase().contains("_mlkem") {
        return vec![];
    }
    let mut spans: Vec<(usize, usize)> = vec![];
    for m in p().strongswan_ke.find_iter(line).filter_map(Result::ok) {
        if spans.last().is_some_and(|s| m.start() < s.1) {
            continue;
        }
        let (mut start, mut end) = (m.start(), m.end());
        while let Some(c) = line[..start].chars().next_back().filter(|c| is_word_char(*c)) {
            start -= c.len_utf8();
        }
        while let Some(c) = line[end..].chars().next().filter(|c| is_word_char(*c)) {
            end += c.len_utf8();
        }
        spans.push((start, end));
    }
    spans.into_iter().map(|(a, b)| &line[a..b]).collect()
}

/// `registry_hybrid`: the two halves of a registry hybrid name, in the name's order.
pub fn registry_hybrid(name: &str) -> Option<Vec<(String, Option<String>)>> {
    for classical in ["X25519", "X448"] {
        let (pq, pq_first) = if let Some(rest) = name.strip_prefix(&format!("{classical}-")) {
            (rest, false)
        } else if let Some(rest) = name.strip_suffix(&format!("-{classical}")) {
            (rest, true)
        } else {
            continue;
        };
        for (re, family) in &p().registry_pq_half {
            let Ok(Some(c)) = re.captures(pq) else { continue };
            let g = |i: usize| c.get(i).map(|m| m.as_str()).unwrap_or("");
            let param = match family.as_str() {
                "FrodoKEM" => format!("{}-{}", g(1), g(2).to_uppercase()),
                "NTRU" | "Classic McEliece" => g(1).to_lowercase(),
                _ => g(1).to_string(),
            };
            let halves = vec![(family.clone(), Some(param)), (classical.to_string(), None)];
            return Some(if pq_first { halves } else { halves.into_iter().rev().collect() });
        }
    }
    None
}

/// `scan_hybrid_names`: the hybrids this line names, by their registered spelling.
pub fn scan_hybrid_names(line: &str) -> Vec<String> {
    let lowered = line.to_lowercase();
    if !["kem", "sntrup", "wing", "mldsa", "5.5.7.6.", "x25519", "x448"].iter().any(|w| lowered.contains(w)) {
        return vec![];
    }
    let x = p();
    let hybrids = t2c()["hybrids"].as_object().unwrap();
    let mut out: Vec<String> = vec![];
    for g in x.hybrid_name.groups(line) {
        let (s, e) = g[1].unwrap();
        let name = hybrids[&line[s..e].to_lowercase()][0].as_str().unwrap().to_string();
        if !out.contains(&name) {
            out.push(name);
        }
    }
    for proposal in strongswan_proposals(line) {
        let tokens: Vec<String> = proposal.to_lowercase().split('-').map(str::to_string).collect();
        let initial: Vec<&String> = tokens.iter().filter(|t| x.strongswan_groups.contains(*t)).collect();
        let extra: Vec<&String> = tokens
            .iter()
            .filter(|t| {
                let b = t.as_bytes();
                b.len() >= 10
                    && t.starts_with("ke")
                    && (b'1'..=b'7').contains(&b[2])
                    && matches!(&t[3..], "_mlkem512" | "_mlkem768" | "_mlkem1024")
            })
            .collect();
        for kw in &initial {
            for ke in &extra {
                let name = hybrids[&format!("{kw}-{ke}")][0].as_str().unwrap().to_string();
                if !out.contains(&name) {
                    out.push(name);
                }
            }
        }
    }
    for c in x.registry_hybrid.captures_iter(line).filter_map(Result::ok) {
        let name = c.get(1).unwrap().as_str();
        if !out.iter().any(|o| o == name) && registry_hybrid(name).is_some() {
            out.push(name.to_string());
        }
    }
    out
}

/// The `hybrid_names` row: path, line, name and the halves (HYBRIDS, else the registry's).
pub fn hybrid_row(path: &str, line: usize, name: &str) -> Value {
    let hybrids = t2c()["hybrids"].as_object().unwrap();
    let halves = match hybrids.get(&name.to_lowercase()) {
        Some(h) => h[1].clone(),
        None => json!(registry_hybrid(name).unwrap_or_default().into_iter().map(|(f, p)| json!([f, p])).collect::<Vec<_>>()),
    };
    json!({"path": path, "line": line, "name": name, "halves": halves})
}
