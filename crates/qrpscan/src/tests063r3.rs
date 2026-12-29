//! Task R, point 3: a declared library `provides` the algorithms the code takes from it, as Python says
//! (tests/_cases_063r3.py writes the answers).

#[cfg(test)]
mod tests {
    use serde_json::Value;

    #[test]
    fn r3_the_same_links_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/links063r.json")).unwrap();
        for case in fixture["trees"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let dir = std::env::temp_dir().join(format!("qrpscan-063r3-{}-{name}", std::process::id()));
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
            assert_eq!(doc.get("dependencies").unwrap_or(&Value::Null), &case["dependencies"], "{name}");
        }
    }
}
