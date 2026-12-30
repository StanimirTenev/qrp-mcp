//! W17 (0.63.0): a list of defaults is a setting, a call that agrees on a key decides the role, test code decides no
//! headline: against Python's answers (`python tests/_cases_w17.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn the_same_answers_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/w17_offers.json")).unwrap();
        let cases = fixture.as_object().unwrap();
        assert!(cases.len() > 60);
        let mut wrong = vec![];
        for (name, case) in cases {
            let doc = crate::testtree::document_with(&case["files"], true);
            let rows: Vec<Value> = doc["evidence"]
                .as_object()
                .unwrap()
                .values()
                .flat_map(|g| g.as_array().into_iter().flatten())
                .filter(|r| r["path"] == case["path"] && r["line"] == case["line"] && r["algorithm"] == case["family"])
                .map(|r| json!([r["use"], r["use_reason"]]))
                .collect();
            let summary: serde_json::Map<String, Value> = case["summary"].as_object().unwrap().keys().map(|k| (k.clone(), doc["summary"].get(k).cloned().unwrap_or(Value::Null))).collect();
            if json!(rows) != case["rows"] || json!(summary) != case["summary"] {
                wrong.push(format!("{name}:\n  rust   {} {}\n  python {} {}", json!(rows), json!(summary), case["rows"], case["summary"]));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
