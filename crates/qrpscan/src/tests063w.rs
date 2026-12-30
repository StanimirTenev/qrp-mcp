//! Task W8: the inputs of tests/_cases_063w.py with the Python engine's answers on them (tests/fixtures/row063w.json,
//! written by that file). A definition is not a call; a use is not a mention.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn r063w_what_each_line_is_is_python_s_answer() {
        let cases: Value = serde_json::from_str(include_str!("../tests/fixtures/row063w.json")).unwrap();
        let mut wrong = vec![];
        assert!(cases.as_object().unwrap().len() > 20);
        for (name, case) in cases.as_object().unwrap() {
            let doc = crate::testtree::document_with(&json!({case["file"].as_str().unwrap(): case["text"]}), true);
            let family = &case["family"];
            let rows: Vec<&Value> = if family == "" {
                doc["symmetric"]["places"].as_array().unwrap().iter().collect()
            } else {
                doc["evidence"].as_object().unwrap().values().filter_map(Value::as_array).flatten().filter(|x| x["algorithm"] == *family).collect()
            };
            let got: Vec<Value> = rows.iter()
                .map(|x| json!([x["line"], x["algorithm"], x["use"], x["use_reason"], x.get("defined_here").is_some()]))
                .collect();
            if json!(got) != case["rows"] {
                wrong.push(format!("{name}: got {} want {}", json!(got), case["rows"]));
            }
        }
        assert!(wrong.is_empty(), "{} of them\n{}", wrong.len(), wrong.join("\n"));
    }
}
