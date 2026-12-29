//! The shorter ways through a file change no answer.

#[cfg(test)]
mod tests {
    use serde_json::Value;

    fn scan(name: &str, file: &str, text: &str) -> Vec<(String, u64)> {
        let dir = std::env::temp_dir().join(format!("qrpscan-speed-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(file), text).unwrap();
        let mut r = crate::scan::scan_repo(&dir);
        let doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(doc["coverage"]["scope"]["read_in_part"], serde_json::json!(0));
        let row = |r: &Value| (r["algorithm"].as_str().unwrap().to_string(), r["line"].as_u64().unwrap());
        doc["evidence"]["source_code"].as_array().unwrap().iter().map(row).collect()
    }

    /// The literals choose the rules on a line that is not ASCII too, and not on one with a letter
    /// that is an `s` or a `k` in another case.
    #[test]
    fn a_line_that_is_not_ascii_gives_the_same_rows() {
        let call = "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });";
        for (n, before) in ["", "/* \u{e9}\u{4e2d} */ ", "/* \u{17f} */ ", "/* \u{212a} */ "].iter().enumerate() {
            assert_eq!(scan(&format!("ascii{n}"), "a.js", &format!("{before}{call}\n")), [("RSA".to_string(), 1)], "{before}");
        }
        assert_eq!(scan("kelvin", "b.py", "x = 'r\u{17f}a-pss'\ny = '\u{e9}'\n"), scan("kelvin2", "b.py", "x = 'r\u{17f}a-pss'\n"));
    }

    #[test]
    fn a_ruby_call_after_a_long_run() {
        let rows = scan("ruby", "a.rb", &format!("require 'openssl'\n{}\nk = OpenSSL::PKey::RSA.new(2048)\nk.sign_pss('SHA256', d)\n", "a".repeat(200_000)));
        assert!(rows.contains(&("RSA".to_string(), 4)), "{rows:?}");
    }
}
