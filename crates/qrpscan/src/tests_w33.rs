//! W33, the third round of fixes of 0.64.0, against Python's answers (`python tests/_cases_w33.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::Value;

    #[test]
    fn every_document_reads_as_in_python() {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/w33.json")).unwrap();
        let cases = all.as_object().unwrap();
        assert!(cases.len() > 400);
        let wrong: Vec<String> = cases.iter().filter_map(|(name, case)| {
            let read = || crate::tests_w31::said(&crate::testtree::document_with(&case["files"], true));
            let got = std::panic::catch_unwind(read).unwrap_or(Value::Null); // Null: the scan stopped
            let (rust, python) = (got.as_array().cloned().unwrap_or_default(), case["said"].as_array().unwrap());
            let only = |a: &[Value], b: &[Value]| a.iter().filter(|r| !b.contains(r)).map(Value::to_string).collect::<Vec<_>>().join(" ");
            (got != case["said"]).then(|| format!("{name}:{}\n  rust   {}\n  python {}", if got.is_null() { " stopped" } else { "" }, only(&rust, python), only(python, &rust)))
        }).collect();
        assert!(wrong.is_empty(), "{} of {}\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    }
}
