//! W20 (0.63.0): a public-key row that says "use" is one, against Python's answers
//! (`python tests/_cases_w20.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn the_same_answers_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/w20_places.json")).unwrap();
        let mut wrong = vec![];
        let trees = fixture["trees"].as_object().unwrap();
        assert!(trees.len() > 60);
        for (name, case) in trees {
            let doc = crate::testtree::document_with(&json!({case["file"].as_str().unwrap(): case["text"]}), true);
            let rows: Vec<Value> = doc["evidence"]
                .as_object()
                .unwrap()
                .values()
                .flat_map(|g| g.as_array().into_iter().flatten())
                .filter(|r| r["algorithm"].as_str().is_some_and(|a| !a.is_empty()))
                .map(|r| json!([r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"], r["description"]]))
                .collect();
            if json!(rows) != case["rows"] {
                wrong.push(format!("{name}:\n  rust   {}\n  python {}", json!(rows), case["rows"]));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        for (name, case) in fixture["heads"].as_object().unwrap() {
            let summary = &crate::testtree::document_with(&case["files"], false)["summary"];
            let role = &summary["by_role"]["key_establishment"];
            assert_eq!(json!([summary["pqc_readiness"], role["pqc_readiness"], role.get("because").cloned().unwrap_or(json!([]))]), case["said"], "{name}");
        }
        for case in fixture["lines"].as_array().unwrap() {
            let line = case[0].as_str().unwrap();
            let groups: Vec<Value> = crate::assets::scan_tls_groups(line).into_iter().map(|g| g["group"].clone()).collect();
            assert_eq!((json!(groups), json!(crate::assets::scan_hybrid_groups(line))), (case[1].clone(), case[2].clone()), "{line}");
        }
        for case in fixture["asked"].as_array().unwrap() {
            let tree = crate::bodies::Tree::new(&[], std::path::Path::new(""), crate::notuse::verb);
            let p = crate::notuse::Places::new(case[0].as_str().unwrap(), ".py", "a.py", &tree);
            p.by_name.set(true);
            let said = crate::kept::of_code(&p, &json!({"algorithm": case[2], "use": "use", "use_reason": case[3]}), case[1].as_u64().unwrap() as usize);
            assert_eq!(said.map_or(Value::Null, |s| json!([s.0, s.1])), case[4], "{case}");
        }
    }
}
