//! Rows 1018, 1016, 865 and 894 against Python's answers (tests/_cases_1018.py writes them).

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value};

    #[test]
    fn r1018_the_same_rows_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/row1018.json")).unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert!(cases.len() > 45);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let dir = std::env::temp_dir().join(format!("qrpscan-1018-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            for (file, text) in case["files"].as_object().unwrap() {
                std::fs::write(dir.join(file), text.as_str().unwrap()).unwrap();
            }
            let mut r = crate::scan::scan_repo(&dir);
            let mut doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
            crate::tail::at_level(&mut doc, "full");
            let _ = std::fs::remove_dir_all(&dir);
            let fields = [
                "path", "line", "algorithm", "evidence_kind", "description", "curve", "key_size", "parameter_set", "role", "operation",
                "not_a_use_rule",
            ];
            let got: Vec<Value> = doc["evidence"]["source_code"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| Value::Object(fields.iter().filter_map(|k| e.get(k).map(|v| (k.to_string(), v.clone()))).collect::<Map<_, _>>()))
                .collect();
            assert_eq!(Value::Array(got), case["rows"], "{name}");
            let keys = doc["evidence"].get("embedded_keys").filter(|k| !k.is_null()).cloned().unwrap_or_else(|| Value::Array(vec![]));
            assert_eq!(keys, case["keys"], "{name}");
        }
    }

    #[test]
    fn r1016_statements_are_pythons() {
        let lines = |t: &str| t.split('\n').map(str::to_string).collect::<Vec<_>>();
        let go = lines("import (\n\t\"crypto/rsa\"\n)\nk := f(\n\ta,\n)\n");
        assert_eq!(crate::statements::groups(&go, ".go"), vec![(3, 5)]);
        let (whole, _) = crate::statements::whole_lines(&lines("x = f( // DSA\n  \"RSA\", /* DH */\n);"), ".js");
        assert_eq!(whole, vec!["x = f(\"RSA\",);", "", ""]);
    }
}
