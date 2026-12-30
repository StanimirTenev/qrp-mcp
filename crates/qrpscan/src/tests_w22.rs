//! W22: a public-key row says `use` only where the operation was seen, against Python's answers
//! (`python tests/_cases_w22.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/w22_proven.json")).unwrap()
    }

    #[test]
    fn the_same_rows_as_python() {
        let fixture = fixture();
        let trees = fixture["trees"].as_object().unwrap();
        assert!(trees.len() > 30);
        let mut wrong = vec![];
        for (name, case) in trees {
            let doc = crate::testtree::document_with(&case["files"], true);
            let rows: Vec<Value> = doc["evidence"]
                .as_object()
                .unwrap()
                .values()
                .flat_map(|g| g.as_array().into_iter().flatten())
                .filter(|r| r["algorithm"].as_str().is_some_and(|a| !a.is_empty()) && r["path"].is_string())
                .map(|r| json!([r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"], r["use_shown_by"], r["description"], r["used_at"]]))
                .collect();
            if json!(rows) != case["rows"] {
                wrong.push(format!("{name}:\n  rust   {}\n  python {}", json!(rows), case["rows"]));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn the_same_headline_and_roles_as_python() {
        for (name, case) in fixture()["heads"].as_object().unwrap() {
            let summary = &crate::testtree::document_with(&case["files"], true)["summary"];
            assert_eq!(json!([summary["pqc_readiness"], summary["readiness_open"], summary["by_role"]]), case["said"], "{name}");
        }
    }
}
