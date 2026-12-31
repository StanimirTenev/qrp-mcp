//! W25: a public-key operation whose algorithm the file does not name, and a Noise protocol name handed to a call, against
//! Python's answers (`python tests/_cases_w25.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn the_same_summary_rows_and_findings_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/w25_unnamed.json")).unwrap();
        let trees = fixture.as_object().unwrap();
        assert!(trees.len() > 35);
        let mut wrong = vec![];
        for (name, case) in trees {
            let doc = crate::testtree::document_with(&case["files"], true);
            let summary = &doc["summary"];
            let head = json!({"pqc_readiness": summary["pqc_readiness"], "readiness_by_role": summary["readiness_by_role"],
                "readiness_not_established": summary["readiness_not_established"], "readiness_open": summary["readiness_open"], "by_role": summary["by_role"]});
            let rows: Vec<Value> = doc["evidence"]["source_code"].as_array().unwrap().iter()
                .map(|r| json!([r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"], r["description"]])).collect();
            let findings: Vec<Value> =
                doc["findings"].as_array().unwrap().iter().map(|f| json!([f["raw_value"], f["quantum_vulnerable"], f["weak_key"], f["reason"]])).collect();
            for (what, got) in [("head", head), ("rows", json!(rows)), ("findings", json!(findings))] {
                if got != case[what] {
                    wrong.push(format!("{name} {what}:\n  rust   {got}\n  python {}", case[what]));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn the_component_has_a_name_and_no_false() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/w25_unnamed.json")).unwrap();
        let doc = crate::testtree::document_with(&fixture["signs"]["files"], true);
        let cbom = crate::cbom::build_for(&doc, None, None);
        let c = cbom["components"].as_array().unwrap().iter().find(|c| c["bom-ref"] == "crypto:unknown").unwrap();
        assert_eq!(c["name"], crate::unnamed::NAME);
        assert_eq!(c["cryptoProperties"]["algorithmProperties"]["primitive"], "signature");
        assert!(c["properties"].as_array().unwrap().contains(&json!({"name": "qrp:quantum_vulnerable", "value": "not_established"})));
        assert!(c["properties"].as_array().unwrap().contains(&json!({"name": "qrp:operations", "value": "[\"signs or verifies\"]"})));
    }
}
