//! Task R, point 1: one algorithm, one component: the CBOM of each tree is Python's (tests/_cases_063r.py writes
//! them with every component).

#[cfg(test)]
mod tests {
    use serde_json::Value;

    #[test]
    fn r1_the_same_components_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/cbom063r.json")).unwrap();
        let mut wrong = vec![];
        for case in fixture["trees"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let dir = std::env::temp_dir().join(format!("qrpscan-063r-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for (file, text) in case["files"].as_object().unwrap() {
                let path = dir.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text.as_str().unwrap()).unwrap();
            }
            let mut r = crate::scan::scan_repo(&dir);
            let mut scan = crate::coverage::document_with(&dir.to_string_lossy(), &mut r, 0.0, true);
            crate::tail::at_level(&mut scan, "full");
            let _ = std::fs::remove_dir_all(&dir);
            let doc = crate::cbom::build(&scan);
            let (got, want) = (doc["components"].as_array().unwrap(), case["components"].as_array().unwrap());
            for (g, w) in got.iter().zip(want) {
                if g != w {
                    wrong.push(format!("{name}:\n  got  {g}\n  want {w}"));
                }
            }
            for (key, same) in [
                ("components", got.len() == want.len()),
                ("dependencies", doc.get("dependencies").unwrap_or(&Value::Null) == &case["dependencies"]),
                ("compositions", doc["compositions"] == case["compositions"]),
            ] {
                if !same {
                    wrong.push(format!("{name}: {key} differ"));
                }
            }
        }
        assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong[..wrong.len().min(6)].join("\n"));
    }
}
