//! Rows 1015, 885 and the left-overs of 1018 against Python's answers (tests/_cases_1015.py writes
//! them), the new catalogue entries among them.

#[cfg(test)]
mod tests {
    use serde_json::{json, Map, Value};

    #[test]
    fn r1015_the_same_answers_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/row1015.json")).unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert!(cases.len() > 350);
        let mut wrong = vec![];
        for (n, case) in cases.iter().enumerate() {
            let name = case["name"].as_str().unwrap();
            let dir = std::env::temp_dir().join(format!("qrpscan-1015-{}-{n}", std::process::id()));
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
                "not_a_use_rule",
            ];
            let rows: Vec<Value> = doc["evidence"]["source_code"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| Value::Object(fields.iter().filter_map(|k| e.get(k).map(|v| (k.to_string(), v.clone()))).collect::<Map<_, _>>()))
                .collect();
            let list = |v: &Value| if v.is_array() { v.clone() } else { json!([]) };
            let got = json!({"rows": rows, "keys": list(&doc["evidence"]["embedded_keys"]), "static_rsa_kex": doc["evidence"]["static_rsa_kex"],
                "dependencies": doc["evidence"]["dependencies"], "chosen_outside_files": doc["chosen_outside_files"]["places"]});
            for k in ["rows", "keys", "static_rsa_kex", "dependencies", "chosen_outside_files"] {
                if got[k] != case[k] {
                    wrong.push(format!("{name} {k}:\n  got  {}\n  want {}", got[k], case[k]));
                }
            }
        }
        assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong[..wrong.len().min(8)].join("\n"));
    }
}
