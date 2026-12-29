//! The twins of tests/test_long_lines_linear.py and of the tests of batch W6 (0.63.0).

use serde_json::Value;

fn tree(name: &str, files: &[(&str, Vec<u8>)]) -> Value {
    let dir = std::env::temp_dir().join(format!("qrpscan-w6-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, bytes) in files {
        std::fs::write(dir.join(file), bytes).unwrap();
    }
    let mut r = crate::scan::scan_repo(&dir);
    let mut doc = crate::coverage::document_with(&dir.to_string_lossy(), &mut r, 0.0, true);
    crate::tail::at_level(&mut doc, "full");
    let _ = std::fs::remove_dir_all(&dir);
    doc
}

/// B1 S6: every name of a long cipher list is still weighed, and a name inside an owner is held by it.
#[test]
fn a_long_cipher_list_and_an_owner() {
    let line = format!("  ssl_ciphers {};", "RC4-SHA:".repeat(2000));
    let doc = tree("ciphers", &[("nginx.conf", format!("server {{\n{line}\n}}\n").into_bytes())]);
    assert!(doc["detected_algorithms"].to_string().contains("RC4"), "{}", doc["detected_algorithms"]);
    let url = "x = 'https://github.com/rsa/rsa-tools' RSA";
    let old = |s: usize, e: usize| {
        crate::rules::tables()["owner_names"].as_array().unwrap().iter().any(|p| {
            let p = crate::pyre::compile(p["pattern"].as_str().unwrap(), p["flags"].as_str().unwrap()).unwrap();
            p.captures_iter(url).filter_map(Result::ok).any(|c| c.get(1).is_some_and(|g| g.start() <= s && e <= g.end()))
        })
    };
    for start in 0..url.len() {
        for end in start + 1..=url.len() {
            assert_eq!(crate::rows063b::names_an_owner(url, start, end), old(start, end), "{start} {end}");
        }
    }
}
