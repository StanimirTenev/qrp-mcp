//! Batch 0.63.0, task Z: the CBOM and the summary of each tree are Python's, without the module of
//! hashes and ciphers and with it (tests/_cases_063z.py writes them).

#[cfg(test)]
mod tests {
    use serde_json::Value;

    #[test]
    fn z_the_same_cbom_and_summary_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/cbom063z.json")).unwrap();
        let mut wrong = vec![];
        for case in fixture["trees"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            for symmetric in [false, true] {
                let Some(want) = case.get(if symmetric { "symmetric" } else { "core" }) else { continue };
                let scan = crate::testtree::document_with(&case["files"], symmetric);
                let doc = crate::cbom::build(&scan);
                let empty = vec![];
                let (got, wanted) = (doc["components"].as_array().unwrap(), want["components"].as_array().unwrap_or(&empty));
                for (g, w) in got.iter().zip(wanted) {
                    if g != w {
                        wrong.push(format!("{name}, symmetric {symmetric}:\n  got  {g}\n  want {w}"));
                    }
                }
                for (key, same) in [
                    ("components", got.len() == wanted.len()),
                    ("dependencies", doc.get("dependencies").unwrap_or(&Value::Null) == &want["dependencies"]),
                    ("compositions", doc["compositions"] == want["compositions"]),
                    ("summary", scan["summary"] == want["summary"]),
                    ("key_exchange", scan["tls_termination"]["key_exchange"] == want["key_exchange"]),
                ] {
                    if !same {
                        wrong.push(format!("{name}, symmetric {symmetric}: {key} differ"));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong[..wrong.len().min(6)].join("\n"));
    }
}
