//! 0.63.0, rows 1035-1037: what the scan says about what it read.

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};
    use std::path::{Path, PathBuf};

    fn tree(name: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qrpscan-063a-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (file, text) in files {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        dir
    }

    fn scan(dir: &Path) -> Value {
        let mut r = crate::scan::scan_repo(dir);
        crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0)
    }

    #[cfg(unix)]
    #[test]
    fn r1035_a_folder_not_entered_leaves_no_percentage() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        for (name, shut) in [("shut", "secret"), ("root", ".")] {
            let dir = tree(name, &[("ok.py", "print(1)\n"), ("secret/k.py", "x = 1\n")]);
            mode(&dir.join(shut), 0o300);
            let opens = std::fs::read_dir(dir.join(shut)).is_ok(); // root opens every folder
            let doc = (!opens).then(|| scan(&dir));
            mode(&dir.join(shut), 0o755);
            let _ = std::fs::remove_dir_all(&dir);
            let Some(doc) = doc else { return };
            assert_eq!(doc["coverage"]["accounts_for_every_file"], json!(false), "{name}");
            assert_eq!(doc["unreadable_directories"], json!([format!("{shut}/")]));
            let scope = &doc["coverage"]["scope"];
            assert_eq!((&scope["coverage_pct"], &scope["read_in_full_pct"]), (&Value::Null, &Value::Null), "{name}");
            assert_eq!(
                scope["coverage_pct_not_established"],
                "how many files there are is not known: 1 directory could not be entered (coverage.directories_not_entered)"
            );
        }
    }

    #[test]
    fn r1035_control_a_tree_read_whole_has_its_percentage() {
        let dir = tree("whole", &[("ok.py", "print(1)\n"), ("open/a.py", "print(2)\n")]);
        let doc = scan(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(doc["coverage"]["scope"]["coverage_pct"], json!(100.0));
        assert!(doc["coverage"]["scope"].get("coverage_pct_not_established").is_none());
    }
}
