//! Rows 1044, 1048, 1049, 1025 and 1021 against Python's answers (tests/_cases_063b.py writes them).

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    fn same(fixture: &str, at_least: usize) {
        let fixture: Value = serde_json::from_str(fixture).unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert!(cases.len() >= at_least);
        let mut wrong = vec![];
        for (n, case) in cases.iter().enumerate() {
            let name = case["name"].as_str().unwrap();
            let dir = std::env::temp_dir().join(format!("qrpscan-063b-{}-{name}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for (file, text) in case["files"].as_object().unwrap() {
                let path = dir.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text.as_str().unwrap()).unwrap();
            }
            let mut r = crate::scan::scan_repo(&dir);
            let mut doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
            crate::tail::at_level(&mut doc, "full");
            let _ = std::fs::remove_dir_all(&dir);
            let fields = [
                "path", "line", "algorithm", "evidence_kind", "description", "curve", "key_size", "parameter_set", "role", "operation",
                "not_a_use_rule", "possible_algorithms",
            ];
            let rows: Vec<Value> = doc["evidence"]["source_code"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| Value::Object(fields.iter().filter_map(|k| e.get(k).map(|v| (k.to_string(), v.clone()))).collect::<Map<_, _>>()))
                .collect();
            let got = json!({"rows": rows, "dependencies": doc["evidence"]["dependencies"], "not_decoded": doc["coverage"]["examined_partly"]["items"],
                "protocols": doc["evidence"]["protocols"].as_array().unwrap().iter()
                    .map(|p| json!({"line": p["line"], "protocol": p["protocol"], "version": p["version"], "setting": p["setting"], "deprecated": p["deprecated"]}))
                    .collect::<Vec<_>>()});
            for k in ["rows", "dependencies", "not_decoded", "protocols"] {
                if got[k] != case[k] {
                    wrong.push(format!("{name} {k}:\n  got  {}\n  want {}", got[k], case[k]));
                }
            }
        }
        assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong[..wrong.len().min(8)].join("\n"));
    }

    #[test]
    fn r1044_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/row1044b.json"), 38);
    }

    #[test]
    fn r1048_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/row1048b.json"), 24);
    }

    #[test]
    fn r1049_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/row1049b.json"), 38);
    }

    #[test]
    fn r1025_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/row1025b.json"), 17);
    }

    #[test]
    fn r1021_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/row1021b.json"), 28);
    }
}
