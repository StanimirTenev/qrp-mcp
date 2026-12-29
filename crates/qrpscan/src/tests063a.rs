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

    #[test]
    fn r1036_a_search_goes_on_past_the_old_limit_and_says_when_it_gives_up() {
        use crate::pyre::{take_gave_up, Regex};
        // A step back at every position: 0.62.0 ended at 1 000 000 of them and read "no match".
        let re = Regex::new(r"(?<!y)x+(?=\()").unwrap();
        let text = format!("{}x(", "x ".repeat(3_000_000));
        take_gave_up();
        assert_eq!(re.find(&text).unwrap().map(|m| m.start()), Some(6_000_000));
        assert!(!take_gave_up());
        // fancy-regex holds at most 1 000 000 open choices, and has no setting for it.
        let deep = Regex::new(r"(?:(a)|b)*(?=c)\1c").unwrap();
        assert!(deep.is_match(&"a".repeat(1_500_000)).is_err());
        assert_eq!(deep.replace_all(&"a".repeat(1_500_000), "").len(), 1_500_000);
        assert!(take_gave_up());
        assert!(!take_gave_up(), "taken once");
    }

    #[test]
    fn r1036_a_file_a_search_gave_up_on_is_read_in_part() {
        let dir = tree("gave-up", &[("a.py", "x = 1\nlonger = 2\n")]);
        // A line that long takes minutes here: the search gives up first, the file is read after.
        let deep = crate::pyre::Regex::new(r"(?:(a)|b)*(?=c)\1c").unwrap();
        assert!(deep.is_match(&"a".repeat(1_500_000)).is_err());
        let doc = scan(&dir);
        let again = scan(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        let partly = &doc["coverage"]["examined_partly"];
        assert_eq!(partly["items"], json!([{"path": "a.py", "line": 2, "label": "a line of 10 characters", "reason": "line_not_searched_whole"}]));
        assert!(partly["reasons"]["line_not_searched_whole"].as_str().unwrap().contains("gave up"));
        assert!(doc["verdict"].as_str().unwrap().contains("read only in part"));
        assert_eq!(again["coverage"]["scope"]["read_in_part"], json!(0));
    }

    #[test]
    fn r1036_a_finding_far_into_a_line() {
        let line = "crypto.generateKeyPairSync(\"rsa\",{modulusLength:1024});\n";
        let dir = tree("long", &[("x.js", &format!("{}{line}", "x=1;".repeat(40_000)))]);
        let doc = scan(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        let rows = doc["evidence"]["source_code"].as_array().unwrap();
        assert_eq!(rows.iter().map(|r| (&r["line"], &r["algorithm"])).collect::<Vec<_>>(), [(&json!(1), &json!("RSA"))]);
        assert_eq!(doc["coverage"]["scope"]["read_in_part"], json!(0));
    }

    #[test]
    fn r1037_a_block_with_no_end_is_not_searched_for_one_each_time() {
        // Growth, not speed: four times the input under eight times the time (quadratic is 16).
        type Reader = fn(&str) -> usize;
        let pem: Reader = |t| crate::certificates::pem_blocks(t).len();
        let pgp: Reader = |t| crate::openpgp::embedded("a.c", t.as_bytes()).0.len();
        for (unit, read) in [
            ("-----BEGIN CERTIFICATE-----\nMIIB\n", pem),
            ("-----BEGIN CERTIFICATE-----\nMIIB\n-----END OTHER-----\n", pem),
            ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQEN\n", pgp),
        ] {
            let time = |n: usize| {
                let text = unit.repeat(n);
                let t = std::time::Instant::now();
                assert_eq!(read(&text), 0);
                t.elapsed().as_secs_f64()
            };
            let (small, large) = (time(20_000), time(80_000));
            assert!(large < 8.0 * small.max(0.05), "{unit:?}: {small} {large}");
        }
        let closed = "-----BEGIN A-----\nx\n".repeat(3) + "-----BEGIN B-----\ny\n-----END B-----\n-----END A-----\n-----BEGIN B-----";
        assert_eq!(crate::certificates::pem_blocks(&closed).iter().map(|b| b.label).collect::<Vec<_>>(), ["A"]);
    }
}
