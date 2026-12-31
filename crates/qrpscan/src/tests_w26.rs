//! W26: 3DES beside DES, an empty structure and a context, a command in a message, a finished hash handed on and PHP's
//! opening tag, against Python's answers (`python tests/_cases_w26.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn the_same_rows_and_counts_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/w26_small.json")).unwrap();
        let cases = fixture.as_object().unwrap();
        assert!(cases.len() > 50);
        let mut wrong = vec![];
        for (name, case) in cases {
            let doc = crate::testtree::document_with(&case["files"], true);
            let of = |rows: &Value, keys: &[&str]| json!(rows.as_array().unwrap().iter().map(|r| keys.iter().map(|k| r[*k].clone()).collect::<Vec<_>>()).collect::<Vec<_>>());
            let rows = of(&doc["evidence"]["source_code"], &["path", "line", "algorithm", "use", "use_reason", "use_shown_by", "description"]);
            let places = of(&doc["symmetric"]["places"], &["path", "line", "algorithm", "use", "use_reason"]);
            for (what, got) in [("rows", rows), ("places", places), ("counts", json!([doc["use_counts"], doc["symmetric"]["use_counts"]]))] {
                if got != case[what] {
                    wrong.push(format!("{name} {what}:\n  rust   {got}\n  python {}", case[what]));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
