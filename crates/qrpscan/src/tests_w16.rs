//! W16 (0.63.0): what is no use of the algorithm it names (narrowed.rs), against Python's answers
//! (`python tests/_cases_w16.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    #[test]
    fn the_same_answers_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/w16_narrowed.json")).unwrap();
        let doc = crate::testtree::document_with(&fixture["files"], true);
        let mut rows: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for r in doc["evidence"].as_object().unwrap().values().chain([&doc["symmetric"]["places"]]).flat_map(|g| g.as_array().into_iter().flatten()).filter(|r| !r["algorithm"].is_null()) {
            if let Some(path) = r["path"].as_str() {
                rows.entry(path.to_string()).or_default().push(json!([r["line"], r["algorithm"], r["evidence_kind"], r["not_a_use_rule"], r["use"], r["use_reason"]]));
            }
        }
        let want = fixture["rows"].as_object().unwrap();
        assert!(want.len() > 30);
        let wrong: Vec<String> = want
            .iter()
            .filter(|(path, w)| json!(rows.get(*path).cloned().unwrap_or_default()) != **w)
            .map(|(path, w)| format!("{path}:\n  rust   {}\n  python {w}", json!(rows.get(path))))
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
