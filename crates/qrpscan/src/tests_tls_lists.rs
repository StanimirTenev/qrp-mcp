//! Rows 1172, 1173: lists of TLS groups, against Python's answers (`python tests/_cases_tls_lists.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    fn every_list_reads_as_in_python() {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/tls_lists.json")).unwrap();
        for (name, case) in all.as_object().unwrap() {
            let doc = crate::testtree::document_with(&case["files"], true);
            let mut rows = vec![];
            for (section, items) in doc["evidence"].as_object().unwrap() {
                for r in items.as_array().unwrap() {
                    let family = if r["algorithm"].is_null() { &r["family"] } else { &r["algorithm"] };
                    rows.push(json!([section, r["line"], family, r["curve"], r["group"], r["setting"], r["use"], r["use_reason"]]));
                }
            }
            let got = json!({"rows": rows, "readiness": doc["summary"]["pqc_readiness"], "termination": !doc["tls_termination"].is_null()});
            assert_eq!(got, case["said"], "{name}");
        }
    }
}
