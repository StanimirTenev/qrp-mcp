//! W31, the review of 0.64.0: literals that look like a comment, what stands behind a jump, names bound again, against Python's
//! answers (`python tests/_cases_w31.py fixture` writes the file).

#[cfg(test)]
pub(crate) fn said(doc: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    let mut got = vec![];
    for (section, rows) in doc["evidence"].as_object().unwrap() {
        for r in rows.as_array().unwrap() {
            got.push(json!([section, r["line"], r["algorithm"], r["evidence_kind"], r["use"], r["use_reason"], r["key_size"]]));
        }
    }
    for r in doc["symmetric"]["places"].as_array().unwrap() {
        got.push(json!(["symmetric", r["line"], r["algorithm"], r["digest"], r["use"], r["use_reason"], r["symbol"]]));
    }
    got.push(json!(["summary", null, doc["summary"]["pqc_readiness"], null, null, null, null]));
    json!(got)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn a_file_left_out_and_not_listed_counts() {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/w31.json")).unwrap();
        let doc = crate::testtree::document_with(&all["long"]["files"], true);
        assert_eq!(doc["coverage_fingerprint"], all["long"]["fingerprint"]);
    }

    #[test]
    fn a_line_of_a_megabyte() {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/w31.json")).unwrap();
        let of = &all["line"]["made_of"];
        let text = format!("{}{}{}", of[0].as_str().unwrap(), of[1].as_str().unwrap().repeat(of[2].as_u64().unwrap() as usize), of[3].as_str().unwrap());
        let doc = crate::testtree::document_with(&json!({"a.js": text}), true);
        assert_eq!(json!([doc["verdict"], doc["coverage_fingerprint"], doc["coverage"]["passes_not_finished"]]), all["line"]["said"]);
    }

    #[test]
    fn one_table_of_official_names() {
        let ours = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/qrp_mcp/data/official_names.json");
        assert_eq!(std::fs::read_to_string(ours).unwrap().replace("\r\n", "\n"), include_str!("../rules/official_names.json").replace("\r\n", "\n"));
    }

    #[test]
    fn every_document_reads_as_in_python() {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/w31.json")).unwrap();
        let cases = all["documents"].as_object().unwrap();
        assert!(cases.len() > 400);
        let mut wrong = vec![];
        for (name, case) in cases {
            let doc = crate::testtree::document_with(&case["files"], true);
            let got = super::said(&doc);
            if got != case["said"] {
                wrong.push(format!("{name}:\n  rust   {}\n  python {}", got, case["said"]));
            }
        }
        assert!(wrong.is_empty(), "{} of {}\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    }
}
