//! Row 1169 (a name that holds an algorithm's name) and the members of a JSON Web Key, against Python's answers
//! (`python tests/_cases_0640.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn the_same_rows_and_counts_as_python() {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/names0640.json")).unwrap();
        let cases = all["cases"].as_object().unwrap();
        assert!(cases.len() > 15);
        let mut wrong = vec![];
        for (name, case) in cases {
            let doc = crate::testtree::document_with(&case["files"], true);
            let mut rows: Vec<Value> = ["source_code", "iac"].iter().flat_map(|c| doc["evidence"][*c].as_array().unwrap())
                .map(|r| json!([r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"]])).collect();
            rows.sort_by_key(|r| (r[1].as_u64(), r[2].to_string()));
            let got = json!([[rows, doc["use_counts"]], doc["summary"]["pqc_readiness"]]);
            let want = json!([case["evidence"], case["readiness"]]);
            if got != want {
                wrong.push(format!("{name}\n  rust   {got}\n  python {want}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn the_same_coverage_fingerprint_as_python() {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/w28_chosen.json")).unwrap();
        let doc = crate::testtree::document_with(&all["unread"]["files"], true);
        assert_eq!(doc["coverage_fingerprint"]["sha256"], "b6b1656c5bca7ea02a35e60481c4886b2b7f42d4f26bb0b4e562a630d4358743"); // tests/test_coverage_fingerprint.py
    }
}
