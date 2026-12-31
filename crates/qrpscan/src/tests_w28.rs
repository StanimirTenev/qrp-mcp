//! W28: the argument that chooses the algorithm, joined literals, the names of Windows and .NET, and the files that were not
//! read, against Python's answers (`python tests/_cases_w28.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/w28_chosen.json")).unwrap()
    }

    #[test]
    fn the_same_rows_places_and_counts_as_python() {
        let fixture = fixture();
        let cases = fixture["cases"].as_object().unwrap();
        assert!(cases.len() > 60);
        let mut wrong = vec![];
        for (name, case) in cases {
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

    /// `_cases_w28.not_read`: every file the scan names as not read, or not wholly, with the reason.
    fn not_read(doc: &Value) -> Vec<Value> {
        let c = &doc["coverage"];
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        let mut out: Vec<Value> = vec![];
        for r in list(&c["not_examined"]) {
            let paths = list(&r["paths"]);
            if paths.is_empty() && r["count"] != 0 {
                out.push(json!([r["reason"], format!("{} not named", r["count"])]));
            }
            out.extend(paths.iter().map(|p| json!([r["reason"], p])));
        }
        out.extend(list(&c["directories_not_entered"]["paths"]).iter().map(|p| json!(["directory_not_entered", p])));
        for of in [&c["symlinks_not_followed"], &c["examined_without_result"]] {
            out.extend(list(&of["paths"]).iter().map(|p| json!([of["reason"], p])));
        }
        out.extend(list(&c["examined_partly"]["items"]).iter().map(|i| {
            json!([format!("{}: {}, line {}", i["label"].as_str().unwrap_or("None"), i["reason"].as_str().unwrap(), i["line"]), i["path"]])
        }));
        for d in list(&c["scope"]["files_excluded_before_counting"]["directories"]) {
            let paths = list(&d["paths"]);
            out.extend(if paths.is_empty() { vec![d["directory"].clone()] } else { paths }.iter().map(|p| json!(["excluded directory", p])));
        }
        out.sort_by_key(Value::to_string);
        out
    }

    #[test]
    fn the_same_files_not_read_with_the_same_reasons_as_python() {
        let unread = &fixture()["unread"];
        let mut stored = unread["not_read"].as_array().unwrap().clone();
        stored.sort_by_key(Value::to_string);
        assert!(stored.len() > 5);
        assert_eq!(not_read(&crate::testtree::document_with(&unread["files"], true)), stored);
    }
}
