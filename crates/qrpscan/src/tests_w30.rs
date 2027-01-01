//! W30, rows 1136 and 1137: code behind a closed block comment, and an assignment through a pointer, against Python's
//! answers (`python tests/_cases_w30.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    #[test]
    fn every_form_reads_as_in_python() {
        let cases: Map<String, Value> = serde_json::from_str(include_str!("../tests/fixtures/w30_opened.json")).unwrap();
        assert!(cases.len() > 500);
        let mut wrong = vec![];
        for (name, case) in &cases {
            let doc = crate::testtree::document_with(&case["files"], true);
            let mut got = vec![];
            for (section, rows) in doc["evidence"].as_object().unwrap() {
                for r in rows.as_array().unwrap() {
                    let named = ["algorithm", "group", "version", "suites"].iter().map(|k| &r[*k]).find(|v| !v.is_null()).unwrap_or(&Value::Null);
                    got.push(json!([section, r["line"], named, r["evidence_kind"], r["use"], r["use_reason"], r["curve"], r["key_size"], r["description"], r["excerpt"]]));
                }
            }
            for r in doc["symmetric"]["places"].as_array().unwrap() {
                got.push(json!(["symmetric", r["line"], r["algorithm"], r["digest"], r["use"], r["symbol"], null, null, null, null]));
            }
            got.push(json!(["summary", null, doc["summary"]["pqc_readiness"], null, null, null, null, null, null, null]));
            if json!(got) != case["said"] {
                wrong.push(format!("{name}:\n  rust   {}\n  python {}", json!(got), case["said"]));
            }
        }
        assert!(wrong.is_empty(), "{} of {}\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    }

    /// Row 1138: the SSH keys whose type names an ML-DSA set or a composite (`python tests/_cases_w30k.py fixture`).
    #[test]
    fn the_ssh_keys_as_in_python() {
        let cases: Map<String, Value> = serde_json::from_str(include_str!("../tests/fixtures/w30_ssh_keys.json")).unwrap();
        for (name, case) in &cases {
            let doc = crate::testtree::document_with(&case["files"], true);
            assert_eq!(doc["evidence"]["source_code"].to_string(), case["rows"].to_string(), "{name}");
            assert_eq!(doc["summary"].to_string(), case["summary"].to_string(), "{name}");
            let bom = crate::cbom::build(&doc);
            let refs: Vec<&str> = bom["components"].as_array().unwrap().iter().filter_map(|c| c["bom-ref"].as_str()).filter(|r| r.starts_with("crypto:")).collect();
            assert_eq!(json!(refs), case["components"], "{name}");
        }
    }

    /// Rows 1106, 1107 (`python tests/_cases_w30n.py fixture`).
    #[test]
    fn the_names_as_in_python() {
        let cases: Map<String, Value> = serde_json::from_str(include_str!("../tests/fixtures/w30_names.json")).unwrap();
        for (name, case) in &cases {
            let doc = crate::testtree::document_with(&case["files"], true);
            assert_eq!(doc["evidence"]["source_code"].to_string(), case["rows"].to_string(), "{name}");
            assert_eq!(doc["summary"].to_string(), case["summary"].to_string(), "{name}");
        }
    }
}
