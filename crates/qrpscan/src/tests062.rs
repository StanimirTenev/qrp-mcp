//! Batch 0.62.0, rows 1017 and 892: the inputs of qrp-mcp's tests/test_batch062_1017.py with
//! Python's answers on them (tests/fixtures/row1017.json, written by tests/_cases_1017.py).

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    // Row 1031: ML-KEM-768 as the text of a label or a help is named and not used, so 13 answers are low (were medium or high).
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

/// Rows 1012-1014: the trees and subjects of tests/_cases_1012.py with Python's answers
/// (tests/fixtures/row1012.json).
#[cfg(test)]
mod tests_1012 {
    use serde_json::Value;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/row1012.json")).unwrap()
    }

    fn document(name: &str, files: &Value) -> Value {
        let dir = std::env::temp_dir().join(format!("qrpscan-1012-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, text) in files.as_object().unwrap() {
            std::fs::write(dir.join(file), text.as_str().unwrap()).unwrap();
        }
        let mut r = crate::scan::scan_repo(&dir);
        let mut doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
        crate::tail::at_level(&mut doc, "full");
        let _ = std::fs::remove_dir_all(&dir);
        doc
    }

    #[test]
    fn r1012_r1013_protocols_and_implied_algorithms_are_pythons() {
        for case in fixture()["trees"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let doc = crate::cbom::build(&document(name, &case["files"]));
            let got: Vec<&Value> = doc["components"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|c| c.pointer("/cryptoProperties/assetType").is_some_and(|t| t == "protocol") || c["bom-ref"].as_str().unwrap().starts_with("implied:"))
                .collect();
            let want: Vec<&Value> = case["components"].as_array().unwrap().iter().collect();
            assert_eq!(got, want, "{name}");
            assert_eq!(doc["compositions"], case["compositions"], "{name}");
            assert_eq!(doc["metadata"]["lifecycles"], case["lifecycles"], "{name}");
        }
    }

    #[test]
    fn r1014_the_same_pairs_are_accepted_and_refused() {
        let fixture = fixture();
        let scan = document("subject", &fixture["trees"][9]["files"]);
        let cases = fixture["subjects"].as_array().unwrap();
        assert!(cases.len() > 40);
        for case in cases {
            let (kind, id) = (case["type"].as_str(), case["identifier"].as_str());
            let refused = crate::subject::problem(kind, id);
            // Python quotes with repr(): the reason is compared up to the quoted value.
            let head = |s: &str| s.split("; not one").next().unwrap().to_string();
            assert_eq!(refused.as_deref().map(head), case["problem"].as_str().map(head), "{kind:?} {id:?}");
            if refused.is_none() {
                assert_eq!(Value::Object(crate::subject::fields(kind, id)), case["fields"]);
                let doc = crate::cbom::build_for(&scan, kind, id);
                for (key, value) in case["fields"].as_object().unwrap() {
                    assert_eq!(&doc["metadata"]["component"][key], value);
                }
            }
        }
    }
}
