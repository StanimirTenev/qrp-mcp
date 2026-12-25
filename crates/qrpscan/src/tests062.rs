//! Batch 0.62.0, rows 1017 and 892: the inputs of qrp-mcp's tests/test_batch062_1017.py with
//! Python's answers on them (tests/fixtures/row1017.json, written by tests/_cases_1017.py).

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    #[test]
    fn r1017_a_name_only_declared_or_shown_is_not_ready() {
        let cases: Vec<Value> = serde_json::from_str(include_str!("../tests/fixtures/row1017.json")).unwrap();
        assert!(cases.len() > 100);
        let mut wrong = vec![];
        for case in &cases {
            let name = case["name"].as_str().unwrap();
            let dir = std::env::temp_dir().join(format!("qrpscan-062-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            for (file, text) in case["files"].as_object().unwrap() {
                let text = text.as_str().unwrap();
                let raw = match text.strip_prefix("utf16:") {
                    Some(t) => std::iter::once(0xfeff).chain(t.encode_utf16()).flat_map(u16::to_le_bytes).collect(),
                    None => text.as_bytes().to_vec(),
                };
                std::fs::write(dir.join(file), raw).unwrap();
            }
            let mut r = crate::scan::scan_repo(&dir);
            let mut doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
            crate::tail::at_level(&mut doc, "full");
            let _ = std::fs::remove_dir_all(&dir);
            let notes: serde_json::Map<String, Value> = doc["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f.get("available_not_ready").is_some_and(|v| !v.is_null()))
                .map(|f| (f["algorithm_family"].as_str().unwrap().to_string(), f["available_not_ready"].clone()))
                .collect();
            let ready = doc["summary"]["pqc_ready_count"].as_i64().unwrap() > 0;
            let got = json!([ready, doc["summary"], doc["evidence"]["source_code"], notes]);
            let want = json!([case["ready"], case["summary"], case["source_code"], case["available_not_ready"]]);
            if got != want {
                wrong.push(format!("{name}\n got {got}\nwant {want}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
