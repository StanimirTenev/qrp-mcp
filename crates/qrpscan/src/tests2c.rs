//! Unit tests of the phase-2c ports; every expected value was printed by qrp-mcp 0.57.0 itself
//! (posixpath.normpath, fnmatch.fnmatchcase, detectors.scan_hybrid_names, scan_suite_names,
//! scan._group_entry) on the same inputs.

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn normpath_as_posixpath() {
        for (p, want) in [("a/./b/../c", "a/c"), ("../x", "../x"), ("/a/../..", "/"), ("", "."), ("//a//b/", "//a/b"), ("a/../../b", "../b")] {
            assert_eq!(crate::signkeys::normpath(p), want, "{p}");
        }
    }

    #[test]
    fn fnmatchcase_as_python() {
        assert!(crate::adaptive::fnmatchcase("a/b.conf", "*.conf"));
        assert!(crate::adaptive::fnmatchcase("x.pem", "[!a]*.pem"));
        assert!(!crate::adaptive::fnmatchcase("a.pem", "[!a]*.pem"));
    }

    #[test]
    fn hybrid_names_and_strongswan_proposals() {
        assert_eq!(crate::tlsnames::scan_hybrid_names("kex = \"mlkem768x25519-sha256\""), vec!["mlkem768x25519-sha256"]);
        assert_eq!(crate::tlsnames::scan_hybrid_names("proposals = aes256-sha256-x25519-ke1_mlkem768"), vec!["x25519-ke1_mlkem768"]);
    }

    #[test]
    fn suite_names_with_static_rsa() {
        let got = crate::tlsnames::scan_suite_names("ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:!aNULL:AES256-SHA;");
        assert_eq!(
            json!(got),
            json!([
                {"name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "written": "ECDHE-RSA-AES128-GCM-SHA256", "families": ["ECDH", "RSA"], "tls13": false, "aead": true, "bulk_mode": "GCM"},
                {"name": "TLS_RSA_WITH_AES_256_CBC_SHA", "written": "AES256-SHA", "families": ["SHA1", "RSA"], "tls13": false, "aead": false, "bulk_mode": "CBC"}
            ])
        );
    }

    #[test]
    fn group_entries() {
        assert_eq!(crate::tlsplaces::group_entry("X25519MLKEM768"), json!({"name": "X25519MLKEM768", "families": ["X25519", "ML-KEM-768"], "post_quantum": true}));
        assert_eq!(crate::tlsplaces::group_entry("secp384r1"), json!({"name": "secp384r1", "families": ["ECDH"], "post_quantum": false}));
    }

    #[test]
    fn nginx_statements_split_as_nginx_reads_them() {
        assert_eq!(crate::tlsplaces::nginx_statements("server { listen 443 ssl; } # x"), vec!["server {", " listen 443 ssl;", " ", "}"].into_iter().filter(|s| !s.trim().is_empty()).collect::<Vec<_>>());
        assert_eq!(crate::tlsplaces::nginx_statements("ssl_certificate a.pem;"), vec!["ssl_certificate a.pem;"]);
    }
}
