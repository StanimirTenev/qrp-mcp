//! Task F (0.63.0): the verdict rests on what is used, against Python's answers
//! (`python tests/_cases_063f.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    fn of(row: &Value, keys: &[&str]) -> Value {
        json!(keys.iter().map(|k| row[*k].clone()).collect::<Vec<_>>())
    }

    #[test]
    fn the_same_answers_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/f_trees.json")).unwrap();
        let mut wrong = vec![];
        for (name, tree) in fixture.as_object().unwrap() {
            let doc = crate::testtree::document_with(&tree["files"], true);
            let mut rows = Map::new();
            for (category, items) in doc["evidence"].as_object().unwrap() {
                let items = items.as_array().unwrap();
                if !items.is_empty() {
                    let kept: Vec<Value> = items.iter().filter(|r| r.get("path").is_some()).map(|r| of(r, &["path", "line", "algorithm", "evidence_kind", "not_a_use_rule", "use", "use_reason"])).collect();
                    rows.insert(category.clone(), json!(kept));
                }
            }
            let list = |v: &Value, keys: &[&str]| v.as_array().into_iter().flatten().map(|r| of(r, keys)).collect::<Vec<_>>();
            let got = json!({"summary": doc["summary"], "findings": list(&doc["findings"], &["algorithm_family", "use_counts"]), "rows": rows,
                "symmetric": list(&doc["symmetric"]["places"], &["path", "line", "algorithm", "use", "use_reason"]),
                "cut": crate::cbom::build(&doc)["components"].as_array().into_iter().flatten().flat_map(|c| c["properties"].as_array().into_iter().flatten()
                    .filter(|p| p["name"].as_str().is_some_and(|n| n.ends_with(":not_listed"))).map(|p| json!([c["name"], p["name"], p["value"]])).collect::<Vec<_>>()).collect::<Vec<_>>(),
                "random": list(&doc["randomness"]["calls"], &["path", "line"])});
            for key in ["summary", "findings", "rows", "symmetric", "cut", "random"] {
                if got[key] != tree["want"][key] {
                    wrong.push(format!("{name} {key}\n  rust   {}\n  python {}", got[key], tree["want"][key]));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
