//! The rule tables exported from qrp-mcp (tools/export_rules.py; the version is the table's
//! `qrp_mcp_version` field).
use serde_json::Value;
use std::sync::OnceLock;

pub const RULES_JSON: &str = include_str!("../rules/rules.json");

pub fn tables() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(RULES_JSON).expect("rules json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_exported_pattern_compiles() {
        let mut bad = vec![];
        for (i, p) in tables()["patterns"].as_array().unwrap().iter().enumerate() {
            if let Err(e) = crate::pyre::compile(p["pattern"].as_str().unwrap(), p["flags"].as_str().unwrap()) {
                bad.push(format!("#{i} {}: {}", p["description"], e.lines().next().unwrap_or("")));
            }
        }
        assert!(bad.is_empty(), "{} of the patterns do not compile:\n{}", bad.len(), bad.join("\n"));
    }
}
