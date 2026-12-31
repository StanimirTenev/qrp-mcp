//! W29: data given to a method, a line seen for what it says itself, code that cannot run and names bound again, against
//! Python's answers (`python tests/_cases_w29.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn cases() -> serde_json::Map<String, Value> {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/w29.json")).unwrap();
        all["cases"].as_object().unwrap().clone()
    }

    #[test]
    fn the_same_rows_places_and_counts_as_python() {
        let cases = cases();
        assert!(cases.len() > 60);
        let mut wrong = vec![];
        for (name, case) in &cases {
            let doc = crate::testtree::document_with(&case["files"], true);
            let of = |rows: &Value, keys: &[&str]| json!(rows.as_array().unwrap().iter().map(|r| keys.iter().map(|k| r[*k].clone()).collect::<Vec<_>>()).collect::<Vec<_>>());
            let rows = of(&doc["evidence"]["source_code"], &["path", "line", "algorithm", "use", "use_reason", "description"]);
            let places = of(&doc["symmetric"]["places"], &["path", "line", "algorithm", "digest", "bits", "mode", "symbol", "use"]);
            let counts = json!([doc["use_counts"], doc["symmetric"]["use_counts"]]);
            for (what, got) in [("rows", rows), ("places", places), ("open", doc["symmetric"]["algorithm_not_established"].clone()), ("counts", counts)] {
                if got != case[what] {
                    wrong.push(format!("{name} {what}:\n  rust   {got}\n  python {}", case[what]));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Every row at or before `end`, as text.
    fn above(doc: &Value, end: u64) -> Vec<String> {
        let mut out: Vec<String> = doc["evidence"].as_object().unwrap().values().filter_map(Value::as_array).flatten()
            .chain(["places", "algorithm_not_established"].iter().flat_map(|k| doc["symmetric"][*k].as_array().unwrap()))
            .filter(|r| r["line"].as_u64().is_some_and(|n| n <= end)).map(Value::to_string).collect();
        out.sort();
        out
    }

    #[test]
    fn what_stands_below_changes_no_row_above() {
        let mut wrong = vec![];
        for (name, case) in &cases() {
            let (path, text) = case["files"].as_object().unwrap().iter().next().unwrap();
            let text = text.as_str().unwrap();
            let end = text.matches('\n').count() as u64;
            let start = above(&crate::testtree::document_with(&case["files"], true), end);
            for (what, tail) in case["tails"].as_object().unwrap() {
                let longer = json!({ path.as_str(): format!("{text}{}", tail.as_str().unwrap()) });
                if above(&crate::testtree::document_with(&longer, true), end) != start {
                    wrong.push(format!("{name} {what}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Row 1160: tests/_cases_w29_curves.py `answers`.
    #[test]
    fn a_curve_spelled_out_has_its_name() {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/w29_curves.json")).unwrap();
        let doc = crate::testtree::document_with(&all["files"], true);
        let of = |what: &str, path: &str, keys: &[&str]| -> Value {
            doc["evidence"][what].as_array().unwrap().iter().filter(|r| r["path"] == path).map(|r| keys.iter().map(|k| r[*k].clone()).collect::<Value>()).collect()
        };
        let mut wrong = vec![];
        for (path, want) in all["answers"].as_object().unwrap() {
            let signed: Value = doc["evidence"]["source_code"].as_array().unwrap().iter().filter(|r| r["path"] == *path && r["certificate"].is_object())
                .map(|r| r["certificate"]["self_signature_verified"].clone()).collect();
            let got = json!([of("embedded_keys", path, &["key_algorithm", "key_size", "curve"]), of("source_code", path, &["algorithm", "key_size", "curve", "key_material"]), signed]);
            if got != *want {
                wrong.push(format!("{path}\n  rust   {got}\n  python {want}"));
            }
        }
        assert!(all["answers"].as_object().unwrap().len() > 95);
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
