//! W32, the second review of 0.64.0, against Python's answers (`python tests/_cases_w32.py fixture` writes the file).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn stored() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/w32.json")).unwrap()
    }

    fn document(files: &Value) -> Value {
        let mut doc = crate::testtree::document_with(files, true);
        for row in doc["evidence"].as_object_mut().unwrap().values_mut().filter_map(Value::as_array_mut).flatten().filter_map(Value::as_object_mut) {
            row.remove("certificate"); // it has the day of the scan
        }
        json!({"evidence": doc["evidence"], "summary": doc["summary"], "lines": doc["named_but_not_used_lines"], "verdict": doc["verdict"],
            "fingerprint": doc["coverage_fingerprint"], "partly": doc["coverage"]["examined_partly"], "passes": doc["coverage"]["passes_not_finished"]})
    }

    #[test]
    fn every_document_reads_as_in_python() {
        let all = stored();
        let cases = all["documents"].as_object().unwrap();
        assert!(cases.len() > 180);
        let wrong: Vec<String> = cases.iter().filter_map(|(name, case)| {
            let got = crate::tests_w31::said(&crate::testtree::document_with(&case["files"], true));
            (got != case["said"]).then(|| format!("{name}:\n  rust   {got}\n  python {}", case["said"]))
        }).collect();
        assert!(wrong.is_empty(), "{} of {}\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    }

    #[test]
    fn a_comment_a_table_and_a_call_of_no_proven_family() {
        for (name, case) in stored()["trees"].as_object().unwrap() {
            let got = document(&case["files"]);
            for (part, said) in case["said"].as_object().unwrap() {
                assert_eq!(&got[part], said, "{name} {part}");
            }
        }
    }

    /// Finding 5: no input is known to do it, so `literals::read` is made to fail on the text of this file.
    #[test]
    fn a_reader_that_fails_costs_the_file_its_literals_only() {
        let all = stored();
        let got = document(&all["failed"]["files"]);
        for (part, said) in all["failed"]["said"].as_object().unwrap() {
            assert_eq!(&got[part], said, "{part}");
        }
        assert_eq!(got["passes"], crate::literals::GAVE_UP);
        let after = document(&json!({"b.py": "import hashlib\nhashlib.md5(b'a')\n"}));
        assert!(after["passes"].is_null(), "taken once");
    }

    /// Third review, 5: 66 KB took 27 seconds, a macro was looked for in each body again.
    #[test]
    fn many_bodies_in_one_another_are_read_quickly() {
        let text = format!("void f(void) {{\n{}EVP_md5();\n{}}}\n", "if (0) {\n".repeat(6000), "}\n".repeat(6000));
        let began = std::time::Instant::now();
        document(&json!({"a.c": text}));
        assert!(began.elapsed().as_secs() < 10);
    }
}
