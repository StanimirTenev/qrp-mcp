//! Row 1031, third set: the inputs of tests/_cases_1031c.py with the Python engine's answers on them
//! (tests/fixtures/row1031c.json, written by that file). The body of the called function is read.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn r1031c_what_the_called_function_does_is_python_s_answer() {
        let cases: Value = serde_json::from_str(include_str!("../tests/fixtures/row1031c.json")).unwrap();
        let mut wrong = vec![];
        assert!(cases.as_object().unwrap().len() > 45);
        for (name, case) in cases.as_object().unwrap() {
            let files: Vec<(&str, &str)> = case["files"].as_object().unwrap().iter().map(|(f, t)| (f.as_str(), t.as_str().unwrap())).collect();
            let doc = crate::tests063b_1031::tests::scan(&format!("c-{name}"), &files);
            let rows = doc["evidence"].as_object().unwrap().values().filter_map(Value::as_array).flatten();
            let got: Vec<Value> = rows
                .filter(|x| x["path"] == case["file"] && x["line"] == case["line"] && x["algorithm"] == case["family"])
                .map(|x| json!([x["use"], x["use_reason"]]))
                .collect();
            if json!(got) != case["rows"] || got.iter().any(|g| g[0] != case["use"]) || got.is_empty() {
                wrong.push(format!("{name}: got {} want {}", json!(got), case["rows"]));
            }
        }
        assert!(wrong.is_empty(), "{} of them\n{}", wrong.len(), wrong.join("\n"));
    }
}
