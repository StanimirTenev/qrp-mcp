//! W18 (0.63.0): calls that work with a key (keyuse.rs), against Python's answers
//! (`python tests/_cases_w18.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    #[test]
    fn the_same_answers_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/w18_keyuse.json")).unwrap();
        let doc = crate::testtree::document(&fixture["files"]);
        let mut rows: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for r in doc["evidence"].as_object().unwrap().values().flat_map(|g| g.as_array().into_iter().flatten()).filter(|r| !r["algorithm"].is_null()) {
            if let Some(path) = r["path"].as_str() {
                rows.entry(path.to_string()).or_default().push(json!([r["line"], r["algorithm"], r["description"], r["evidence_kind"], r["use"], r["use_reason"]]));
            }
        }
        let want = fixture["rows"].as_object().unwrap();
        assert!(want.len() > 90);
        let wrong: Vec<String> = want
            .iter()
            .filter(|(path, w)| json!(rows.get(*path).cloned().unwrap_or_default()) != **w)
            .map(|(path, w)| format!("{path}:\n  rust   {}\n  python {w}", json!(rows.get(path))))
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// sizes.rs: `fold_sizes` passes over plain numbers (`python tests/test_w18_one_line.py` writes the file).
    #[test]
    fn sizes_are_folded_as_in_python() {
        let lines: Vec<[String; 3]> = serde_json::from_str(include_str!("../tests/fixtures/w18_folds.json")).unwrap();
        assert!(lines.len() > 500);
        for [line, some, every] in &lines {
            assert_eq!((&*crate::sizes::fold_sizes(line, false), &*crate::sizes::fold_sizes(line, true)), (&**some, &**every), "{line}");
        }
    }
}
