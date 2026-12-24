//! 0.61.1: two trees the 0.61.0 core failed on. Each fixture is scanned where it lies and its
//! findings fingerprint compared with Python's (qrp-mcp 0.61.0, `QRP_ENGINE=python`) on it.

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use std::path::PathBuf;

    fn scan(name: &str) -> Value {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
        let mut r = crate::scan::scan_repo(&dir);
        crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0)
    }

    /// Row 1009: a window of N bytes before a match started inside a multi-byte character and
    /// the scan panicked (keycloak's Turkish messages, wolfSSL's Japanese doc comments).
    #[test]
    fn r1009_a_window_before_a_match_does_not_split_a_character() {
        let doc = scan("row1009");
        assert_eq!(doc["findings_fingerprint"]["sha256"], "a009246293cde39742b19cb3daa05e17f668e5117f6b4fc705749b391d051ea6");
    }

    #[test]
    fn r1009_the_windows_are_characters_as_in_python() {
        assert_eq!(crate::detect::chars_before("ab\u{131}cd", 6, 3), "\u{131}cd");
        assert_eq!(crate::detect::chars_before("ab\u{131}cd", 6, 9), "ab\u{131}cd");
        assert_eq!(crate::detect::chars_before("\u{131}", 2, 1), "\u{131}");
    }

    /// Row 1008: Brainpool and Ed448 self-signatures are checked, as `cryptography` checks them,
    /// so a certificate's ECDSA signature row has the size and curve of its key.
    #[test]
    fn r1008_brainpool_and_ed448_self_signatures_are_checked() {
        let doc = scan("row1008");
        let rows: Vec<&Value> = doc["evidence"]["source_code"].as_array().unwrap().iter().filter(|r| r.get("certificate").is_some()).collect();
        assert_eq!(rows.len(), 5, "{rows:?}");
        for r in &rows {
            assert_eq!(r["certificate"]["self_signature_verified"], true, "{r}");
            assert!(r["certificate"].get("self_signature_not_checked").is_none(), "{r}");
        }
        let sizes: Vec<(&str, &Value, &Value)> = rows.iter().filter(|r| r["algorithm"] == "ECDSA").map(|r| (r["algorithm"].as_str().unwrap(), &r["key_size"], &r["curve"])).collect();
        assert_eq!(sizes, vec![("ECDSA", &Value::from(256), &Value::from("brainpoolP256r1")), ("ECDSA", &Value::from(384), &Value::from("brainpoolP384r1"))]);
        assert_eq!(doc["findings_fingerprint"]["sha256"], "4427cbea51ba9e1b707f99f4fb3e8c86724bb8081b846e20b53a85b875a86f5e");
    }
}
