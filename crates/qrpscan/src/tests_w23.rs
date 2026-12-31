//! W23: declarations, refused calls, built values, settings with a public reference and deployed private keys, against
//! Python's answers (`python tests/_cases_w23.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn the_same_rows_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/w23_open.json")).unwrap();
        let trees = fixture["trees"].as_object().unwrap();
        assert!(trees.len() > 40);
        let mut wrong = vec![];
        for (name, case) in trees {
            let doc = crate::testtree::document_with(&case["files"], true);
            let mut rows: Vec<String> = doc["evidence"]
                .as_object()
                .unwrap()
                .iter()
                .flat_map(|(category, g)| g.as_array().into_iter().flatten().map(move |r| (category, r)))
                .filter(|(_, r)| r["path"].is_string() && r.get("use").is_some())
                .map(|(c, r)| json!([c, r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"], r["use_shown_by"], r["description"]]).to_string())
                .collect();
            let mut want: Vec<String> = case["rows"].as_array().unwrap().iter().map(Value::to_string).collect();
            rows.sort();
            want.sort();
            if rows != want {
                wrong.push(format!("{name}:\n  rust   {rows:?}\n  python {want:?}"));
            }
            if let Some(head) = fixture["heads"].get(name) {
                assert_eq!(&json!([doc["summary"]["pqc_readiness"], doc["summary"]["readiness_not_established"]]), head, "{name}");
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
