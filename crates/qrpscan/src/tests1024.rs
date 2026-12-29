//! Row 1024 against Python's answers (tests/_cases_1024.py writes them).

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn same(kind: &str, fixture: &str, at_least: usize) {
        let fixture: Value = serde_json::from_str(fixture).unwrap();
        let dir = std::env::temp_dir().join(format!("qrpscan-1024-{kind}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, content) in fixture["files"].as_object().unwrap() {
            std::fs::write(dir.join(name), crate::der::b64decode(content.as_str().unwrap()).unwrap()).unwrap();
        }
        let mut r = crate::scan::scan_repo(&dir);
        let mut doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
        crate::tail::at_level(&mut doc, "full");
        let _ = std::fs::remove_dir_all(&dir);
        let mut rows = doc["evidence"]["source_code"].clone();
        for row in rows.as_array_mut().unwrap() {
            if let Some(cert) = row.get_mut("certificate") {
                cert.as_object_mut().unwrap().retain(|k, _| !k.starts_with("expired"));
            }
        }
        let got = json!({"rows": rows, "keys": doc["evidence"]["embedded_keys"], "partly": doc["coverage"]["examined_partly"]["items"]});
        for part in ["rows", "keys", "partly"] {
            let (got, want) = (got[part].as_array().unwrap(), fixture[part].as_array().unwrap());
            for (g, w) in got.iter().zip(want) {
                assert_eq!(g, w);
            }
            assert_eq!(got.len(), want.len(), "{part}");
        }
        assert!(fixture["rows"].as_array().unwrap().len() >= at_least);
    }

    #[test]
    fn r1024_the_same_signatures_as_python() {
        same("signatures", include_str!("../tests/fixtures/row1024_signatures.json"), 29);
    }

    #[test]
    fn r1024_the_same_ec_as_python() {
        same("ec", include_str!("../tests/fixtures/row1024_ec.json"), 17);
    }

    #[test]
    fn r1024_the_same_pkcs12_as_python() {
        same("pkcs12", include_str!("../tests/fixtures/row1024_pkcs12.json"), 36);
    }

    #[test]
    fn r1024_the_same_certificates_as_python() {
        same("certificates", include_str!("../tests/fixtures/row1024_certificates.json"), 14);
    }

    #[test]
    fn r1024_the_same_rsa_as_python() {
        same("rsa", include_str!("../tests/fixtures/row1024_rsa.json"), 5);
    }

    /// RC2's table is a permutation, and the DES of FIPS 46-3's well-known example.
    #[test]
    fn r1024_the_tables_of_the_old_ciphers() {
        let mut seen = crate::pkcs12::RC2_PI.to_vec();
        seen.sort();
        assert!(seen.iter().enumerate().all(|(n, v)| n == *v as usize));
        let keys = crate::pkcs12::des_schedule(&0x133457799BBCDFF1u64.to_be_bytes());
        assert_eq!(crate::pkcs12::des(0x0123456789ABCDEF, &keys, false), 0x85E813540F0AB405);
        assert_eq!(crate::pkcs12::des(0x85E813540F0AB405, &keys, true), 0x0123456789ABCDEF);
    }

    #[test]
    fn r1024_the_hashes() {
        let hex = |name: &str| crate::pki::hex(&crate::sigcheck::hash(name, b"abc"));
        assert_eq!(hex("MD5"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex("SHA3-256"), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    }
}
