//! Row 1031, second set: the inputs of tests/_cases_1031b.py with the Python engine's answers on them
//! (tests/fixtures/row1031b.json, written by that file).

#[cfg(test)]
pub mod tests {
    use serde_json::{Value, json};

    pub fn scan(tag: &str, files: &[(&str, &str)]) -> Value {
        let dir = std::env::temp_dir().join(format!("qrpscan-063b-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (file, text) in files {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let mut r = crate::scan::scan_repo(&dir);
        let doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
        let _ = std::fs::remove_dir_all(&dir);
        doc
    }

    pub fn one(tag: &str, case: &Value) -> Value {
        scan(tag, &[(case["file"].as_str().unwrap(), case["text"].as_str().unwrap())])
    }

    #[test]
    fn r1031b_what_the_line_does_is_python_s_answer() {
        let cases: Value = serde_json::from_str(include_str!("../tests/fixtures/row1031b.json")).unwrap();
        let mut wrong = vec![];
        assert!(cases.as_object().unwrap().len() > 60);
        for (name, case) in cases.as_object().unwrap() {
            let doc = one(name, case);
            let rows = doc["evidence"].as_object().unwrap().values().filter_map(Value::as_array).flatten();
            let got: Vec<Value> = rows
                .filter(|x| x["path"] == case["file"] && x["line"] == case["line"] && x["algorithm"] == case["family"])
                .map(|x| json!([x["use"], x["use_reason"]]))
                .collect();
            if json!(got) != case["rows"] || got.iter().any(|g| g[0] != case["use"]) || got.is_empty() {
                wrong.push(format!("{name}: got {} want {}", json!(got), case["rows"]));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn r1031b_a_component_that_reads_the_constant() {
        for (read, want) in [("kemName", "not_established"), ("otherName", "mention")] {
            let app = format!("<script>\nimport {{ {read} }} from './names'\nstart({read})\n</script>\n");
            let doc = scan(read, &[("names.js", "export const kemName = 'ml-kem-768'\n"), ("App.vue", &app)]);
            let rows: Vec<&Value> = doc["evidence"]["source_code"].as_array().unwrap().iter().filter(|x| x["path"] == "names.js").collect();
            assert!(!rows.is_empty() && rows.iter().all(|x| x["use"] == want), "{read}: {rows:?}");
        }
    }
}
