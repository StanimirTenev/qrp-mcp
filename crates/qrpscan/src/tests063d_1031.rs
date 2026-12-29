//! Row 1031, fourth set: the inputs of tests/_cases_1031d.py with the Python engine's answers on them
//! (tests/fixtures/row1031d.json, written by that file). Bodies in
//! JavaScript, Python and Kotlin, named libraries, objects that hold a name, hashes and ciphers.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn r1031d_what_the_called_function_does_is_python_s_answer() {
        let cases: Value = serde_json::from_str(include_str!("../tests/fixtures/row1031d.json")).unwrap();
        let mut wrong = vec![];
        assert!(cases.as_object().unwrap().len() > 45);
        for (name, case) in cases.as_object().unwrap() {
            let doc = crate::testtree::document_with(&case["files"], true);
            let rows = doc["evidence"].as_object().unwrap().values().filter_map(Value::as_array).flatten().chain(doc["symmetric"]["places"].as_array().unwrap());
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
