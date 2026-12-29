//! Rows 1056 and 1057: the inputs of tests/_cases_1056.py with the Python engine's rows on them
//! (tests/fixtures/row1056.json, written by that file).

#[cfg(test)]
mod tests {
    use crate::tests063b_1031::tests::one;
    use serde_json::Value;

    #[test]
    fn r1056_r1057_ruby_hashes_and_commented_commands() {
        let cases: Value = serde_json::from_str(include_str!("../tests/fixtures/row1056.json")).unwrap();
        let mut wrong = vec![];
        for (name, case) in cases.as_object().unwrap() {
            let doc = one(name, case);
            for category in ["source_code", "ci_pipeline"] {
                if doc["evidence"][category] != case["rows"][category] {
                    wrong.push(format!("{name}\n got {}\nwant {}", doc["evidence"][category], case["rows"][category]));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
