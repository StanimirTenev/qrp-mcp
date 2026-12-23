//! `oids.py` of qrp-mcp 0.58.0 (rows 132-135, 477): an algorithm OID written as a number in
//! code, dotted or comma-separated inside braces. Only the well-known OIDs of the exported
//! table (`rules/qrp-mcp-0.58.0-oids.json`, tools/export_oids.py); any other is left alone.

use fancy_regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

const OIDS_JSON: &str = include_str!("../rules/qrp-mcp-0.58.0-oids.json");

fn table() -> &'static HashMap<String, (Vec<String>, String)> {
    static T: OnceLock<HashMap<String, (Vec<String>, String)>> = OnceLock::new();
    T.get_or_init(|| {
        let j: Value = serde_json::from_str(OIDS_JSON).expect("qrp-mcp-0.58.0-oids.json");
        j["oids"].as_array().unwrap().iter().map(|e| {
            let fams = e[1].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_string()).collect();
            (e[0].as_str().unwrap().to_string(), (fams, e[2].as_str().unwrap().to_string()))
        }).collect()
    })
}

/// `oids.scan`: (family, byte position, description) for each family a well-known OID names.
pub fn scan(line: &str) -> Vec<(String, usize, String)> {
    if !line.contains("840") && !line.contains("1.3.1") && !line.contains("3, 1") && !line.contains("5.5.7.6.") {
        return vec![];
    }
    static DOTTED: OnceLock<Regex> = OnceLock::new();
    static BRACED: OnceLock<Regex> = OnceLock::new();
    static SEP: OnceLock<regex::Regex> = OnceLock::new();
    let dotted = DOTTED.get_or_init(|| Regex::new(r"(?<![\d.])[12]\.\d+(?:\.\d+){2,}").unwrap());
    let braced = BRACED.get_or_init(|| Regex::new(r"\{\s*([12](?:\s*,\s*\d+){3,})\s*\}").unwrap());
    let sep = SEP.get_or_init(|| regex::Regex::new(r"\s*,\s*").unwrap());
    let mut found: Vec<(String, usize)> = dotted.find_iter(line).filter_map(Result::ok).map(|m| (m.as_str().to_string(), m.start())).collect();
    for c in braced.captures_iter(line).filter_map(Result::ok) {
        let g = c.get(1).unwrap();
        found.push((sep.replace_all(g.as_str(), ".").into_owned(), g.start()));
    }
    let mut out = vec![];
    for (oid, pos) in found {
        if let Some((families, label)) = table().get(&oid) {
            for family in families {
                out.push((family.clone(), pos, format!("{family} named by the OID {oid} ({label})")));
            }
        }
    }
    out
}
