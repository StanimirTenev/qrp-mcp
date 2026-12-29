//! Rows 1044, 1048, 1049, 1025, 1021 of batch 0.63.0 (Python: detectors.py, by the row numbers).
use crate::detect::Finding;
use serde_json::json;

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
