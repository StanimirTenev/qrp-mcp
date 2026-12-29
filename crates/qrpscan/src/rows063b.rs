//! Rows 1044, 1048, 1049, 1025, 1021 of batch 0.63.0 (Python: detectors.py, by the row numbers).
use crate::detect::Finding;
use fancy_regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

/// `_pairing_curve_or_signature` (row 1044): the curve BLS12-381 beside a BLS signature.
pub fn pairing_curve_or_signature(mut findings: Vec<Finding>) -> Vec<Finding> {
    const RULE: &str = "Pairing: the pairing-friendly curve BLS12-381";
    let is_curve = |f: &Finding| f.algorithm == "Pairing" && (f.description == RULE || f.description.contains("noble-curves' BLS12-381"));
    if !findings.iter().any(is_curve) {
        return findings;
    }
    let signs = findings.iter().any(|f| f.algorithm == "BLS" && f.evidence_kind == "call");
    let signed: Vec<(usize, usize)> = findings.iter().enumerate().filter(|(_, f)| f.algorithm == "BLS").map(|(i, f)| (f.line, i)).collect();
    let mut covered = vec![];
    for i in 0..findings.len() {
        if !is_curve(&findings[i]) {
            continue;
        }
        let line = findings[i].line;
        // The last BLS row of the line, as Python's dict keeps it.
        if let Some(held) = signed.iter().rev().find(|(l, _)| *l == line).map(|x| x.1) {
            findings[held].extra.entry("curve").or_insert(json!("BLS12-381"));
            covered.push(i);
        } else if signs && matches!(findings[i].evidence_kind.as_str(), "import" | "declaration" | "reference") {
            findings[i].algorithm = "BLS".into();
            findings[i].description = "BLS signature usage".into();
        }
    }
    let mut n = 0;
    findings.retain(|_| {
        n += 1;
        !covered.contains(&(n - 1))
    });
    findings
}

/// `_names_an_owner` (row 1048): the match is only (a part of) the name of a module's owner, a
/// namespace or a host. Group 1 of each pattern is the owner.
pub fn names_an_owner(line: &str, start: usize, end: usize) -> bool {
    static R: OnceLock<Vec<Regex>> = OnceLock::new();
    let patterns = R.get_or_init(|| {
        let table = crate::rules::tables()["owner_names"].as_array().unwrap();
        table.iter().map(|p| crate::pyre::compile(p["pattern"].as_str().unwrap(), p["flags"].as_str().unwrap()).unwrap()).collect()
    });
    patterns.iter().any(|p| p.captures_iter(line).filter_map(Result::ok).any(|c| c.get(1).is_some_and(|g| g.start() <= start && end <= g.end())))
}
