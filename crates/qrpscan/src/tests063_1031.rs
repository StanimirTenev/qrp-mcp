//! Row 1031 (use or mention): the inputs of tests/_cases_1031.py with the Python engine's answers
//! on them (tests/fixtures/row1031.json, written by that file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn r1031_what_the_line_does_is_python_s_answer() {
        let cases: Value = serde_json::from_str(include_str!("../tests/fixtures/row1031.json")).unwrap();
        let cases = cases.as_object().unwrap();
        assert!(cases.len() > 100);
        let mut wrong = vec![];
        for (name, case) in cases {
            let dir = std::env::temp_dir().join(format!("qrpscan-1031-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(case["file"].as_str().unwrap()), case["text"].as_str().unwrap()).unwrap();
            let mut r = crate::scan::scan_repo(&dir);
            let doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
            let _ = std::fs::remove_dir_all(&dir);
            let rows: Vec<&Value> = doc["evidence"].as_object().unwrap().values().filter_map(Value::as_array).flatten().collect();
            let got: Vec<Value> = rows
                .iter()
                .filter(|x| x["path"] == case["file"] && x["line"] == case["line"] && x["algorithm"] == case["family"])
                .map(|x| json!([x["use"], x["use_reason"]]))
                .collect();
            if json!(got) != case["rows"] || got.iter().any(|g| g[0] != case["use"]) || got.is_empty() {
                wrong.push(format!("{name}: got {} want {}", json!(got), case["rows"]));
            }
            let counted: u64 = ["use", "mention", "not_established"].iter().map(|k| doc["use_counts"]["occurrences"][k].as_u64().unwrap()).sum();
            assert_eq!(counted as usize, rows.iter().filter(|x| x.get("path").is_some()).count(), "{name}");
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
