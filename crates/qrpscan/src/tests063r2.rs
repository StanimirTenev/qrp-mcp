//! Task R, point 2: the version a lockfile or a pinning line states, and the package URL: the rows and
//! the library components are Python's (tests/_cases_063r2.py writes them).

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    /// The answers were written on Linux. Windows sorts paths without regard to case, as Python does there (WindowsPath):
    /// `a.gemspec` comes before `A.podspec`, so only there the rows and their places are compared without their order.
    fn in_order(rows: &Value) -> Vec<String> {
        let mut rows = rows.as_array().unwrap().clone();
        if cfg!(windows) {
            for places in rows.iter_mut().filter_map(|r| r.pointer_mut("/evidence/occurrences")?.as_array_mut()) {
                places.sort_by_key(Value::to_string);
            }
            rows.sort_by_key(Value::to_string);
        }
        rows.iter().map(Value::to_string).collect()
    }

    #[test]
    fn r2_the_same_versions_and_package_urls_as_python() {
        let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/versions063r.json")).unwrap();
        let mut wrong = vec![];
        for case in fixture["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let dir = std::env::temp_dir().join(format!("qrpscan-063r2-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for (file, text) in case["files"].as_object().unwrap() {
                let path = dir.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text.as_str().unwrap()).unwrap();
            }
            let mut r = crate::scan::scan_repo(&dir);
            let mut scan = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
            crate::tail::at_level(&mut scan, "full");
            let _ = std::fs::remove_dir_all(&dir);
            let doc = crate::cbom::build(&scan);
            let libraries: Vec<&Value> = doc["components"].as_array().unwrap().iter().filter(|c| c["type"] == "library").collect();
            for (what, got) in [("rows", scan["evidence"]["dependencies"].clone()), ("libraries", json!(libraries))] {
                if in_order(&got) != in_order(&case[what]) {
                    wrong.push(format!("{name}: {what}\n  got  {got}\n  want {}", case[what]));
                }
            }
        }
        assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong[..wrong.len().min(6)].join("\n"));
    }
}
