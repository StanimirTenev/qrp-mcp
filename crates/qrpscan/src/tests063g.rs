//! Rows 1020, 1022 and 1023 against Python's answers (tests/_cases_063g.py writes them).

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    fn pick(items: &Value, fields: &[&str], missing_too: bool) -> Vec<Value> {
        let one = |e: &Value| {
            let kept = fields.iter().filter(|k| missing_too || e.get(**k).is_some());
            Value::Object(kept.map(|k| (k.to_string(), e[*k].clone())).collect::<Map<_, _>>())
        };
        items.as_array().unwrap().iter().map(one).collect()
    }

    fn bytes(content: &Value) -> Vec<u8> {
        match content.as_str() {
            Some(text) => text.as_bytes().to_vec(),
            None => crate::der::b64decode(content["base64"].as_str().unwrap()).unwrap(),
        }
    }

    fn same(fixture: &str, at_least: usize) {
        let fixture: Value = serde_json::from_str(fixture).unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert!(cases.len() >= at_least);
        let mut wrong = vec![];
        for (n, case) in cases.iter().enumerate() {
            let name = case["name"].as_str().unwrap();
            let dir = std::env::temp_dir().join(format!("qrpscan-063g-{}-{name}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for (file, content) in case["files"].as_object().unwrap() {
                let path = dir.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, bytes(content)).unwrap();
            }
            let mut r = crate::scan::scan_repo(&dir);
            let mut doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
            crate::tail::at_level(&mut doc, "full");
            let _ = std::fs::remove_dir_all(&dir);
            let fields = ["path", "line", "algorithm", "evidence_kind", "description", "excerpt", "curve", "key_size", "role", "operation"];
            let mut rows = pick(&doc["evidence"]["source_code"], &fields, false);
            rows.extend(pick(&doc["evidence"]["iac"], &fields, false));
            let shown = ["path", "line", "protocol", "version", "setting", "deprecated", "banned", "description", "excerpt"];
            let got = json!({"rows": rows, "keys": doc["evidence"]["embedded_keys"], "not_decoded": doc["coverage"]["examined_partly"]["items"],
                "protocols": pick(&doc["evidence"]["protocols"], &shown, true)});
            for k in ["rows", "keys", "not_decoded", "protocols"] {
                if got[k] != case[k] {
                    wrong.push(format!("{name} {k}:\n  got  {}\n  want {}", got[k], case[k]));
                }
            }
        }
        assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong[..wrong.len().min(8)].join("\n"));
    }

    #[test]
    fn r1020_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/row1020g.json"), 45);
    }

    #[test]
    fn r1022_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/row1022g.json"), 26);
    }

    #[test]
    fn r1023_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/row1023g.json"), 24);
    }
}
