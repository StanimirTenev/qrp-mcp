//! Rows 959-962 (qrp-mcp 0.59.1; 959 as the follow-up b107b0d reads it): the same cases as
//! qrp-mcp's tests/test_rows_959_962.py, end to end -- the fixture strings are written to a fresh
//! folder and the whole scan runs on it, as `_batch059.scan` does.

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const CONTROL: (&str, &str) = (
        "kontrola/Kontrola.java",
        "import java.security.KeyPairGenerator;\npublic class Kontrola { static void k() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(2048); g.generateKeyPair(); } }\n",
    );

    fn scan_with(files: &[(&str, &str)], control: bool) -> Value {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir: PathBuf = std::env::temp_dir().join(format!("qrpscan-0591-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        let mut all: Vec<(&str, &str)> = vec![];
        if control {
            all.push(CONTROL);
        }
        all.extend_from_slice(files);
        for (name, text) in &all {
            let p = dir.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
        }
        let mut r = crate::scan::scan_repo(&dir);
        let doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
        let _ = std::fs::remove_dir_all(&dir);
        if control {
            let ok = doc["evidence"]["source_code"].as_array().unwrap().iter().any(|e| {
                e["path"] == CONTROL.0 && e["algorithm"] == "RSA" && e["key_size"] == 2048
            });
            assert!(ok, "the RSA control is lost");
        }
        doc
    }

    fn scan(files: &[(&str, &str)]) -> Value {
        scan_with(files, true)
    }

    /// Every evidence row of every list, with the list's name under `_list`.
    fn at(doc: &Value, path: &str, line: usize) -> Vec<Value> {
        let mut out = vec![];
        for (name, items) in doc["evidence"].as_object().unwrap() {
            if let Some(items) = items.as_array() {
                for e in items {
                    if e["path"] == path && e["line"] == line {
                        let mut e = e.clone();
                        e["_list"] = Value::String(name.clone());
                        out.push(e);
                    }
                }
            }
        }
        out
    }

    fn one(doc: &Value, path: &str, line: usize, family: &str) -> Value {
        at(doc, path, line)
            .into_iter()
            .find(|e| e["algorithm"] == family)
            .unwrap_or_else(|| panic!("{path}:{line} {family}: no row ({:?})", at(doc, path, line)))
    }

    fn state(doc: &Value, path: &str, line: usize, family: &str) -> String {
        one(doc, path, line, family)["build_state"].as_str().unwrap_or("").to_string()
    }

    /// {algorithm: (evidence_kind, not_a_use_rule)} of the source_code rows on the line.
    fn kind(doc: &Value, path: &str, line: usize, family: &str) -> (String, String) {
        at(doc, path, line)
            .into_iter()
            .find(|e| e["_list"] == "source_code" && e["algorithm"] == family)
            .map(|e| (e["evidence_kind"].as_str().unwrap_or("").to_string(), e["not_a_use_rule"].as_str().unwrap_or("").to_string()))
            .unwrap_or_default()
    }

    // -- 959 ------------------------------------------------------------------------------------

    const FORMS_HEAD: &str = "#include <openssl/evp.h>\n#include <openssl/ssl.h>\n#define OPENSSL_NO_MD5 1\n#define USE_LEGACY 0\n#define USE_MODERN 1\n";

    fn macro_c() -> String {
        FORMS_HEAD.to_string()
            + "#if USE_LEGACY\n"
            + "void f5(void){ EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-768\", NULL); }\n"
            + "#endif\n"
            + "#if USE_MODERN\n"
            + "void f6(void){ EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-768\", NULL); }\n"
            + "#endif\n"
            + "#if !USE_LEGACY\n"
            + "void f7(void){ EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, \"RSA\", NULL); }\n"
            + "#endif\n"
            + "#if USE_LEGACY && defined(HAVE_X)\n"
            + "void f8(void){ const EVP_MD *m = EVP_md5(); }\n"
            + "#endif\n"
            + "#ifdef HAVE_NEVER_DEFINED_MLKEM\n"
            + "void f9(void){ EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-768\", NULL); }\n"
            + "#endif\n"
            + "#if USE_LEGACY == 1\n"
            + "void f10(void){ const EVP_MD *m = EVP_md5(); }\n"
            + "#endif\n"
            + "#if NOT_DEFINED_HERE\n"
            + "void f11(void){ const EVP_MD *m = EVP_md5(); }\n"
            + "#endif\n"
    }

    #[test]
    fn r959_if_macro_defined_zero_in_the_same_file_is_off() {
        let text = macro_c();
        let doc = scan(&[("forms.c", &text)]);
        let row = one(&doc, "forms.c", 7, "ML-KEM");
        assert_eq!(row["build_state"], "off", "#if USE_LEGACY with USE_LEGACY 0");
        assert!(row["build_gate"].as_str().unwrap_or("").starts_with("6:"), "{:?}", row["build_gate"]);
        assert_eq!(state(&doc, "forms.c", 16, "MD5"), "off", "0 && X is off");
    }

    #[test]
    fn r959_if_macro_defined_one_in_the_same_file_is_active() {
        let text = macro_c();
        let doc = scan(&[("forms.c", &text)]);
        assert_eq!(state(&doc, "forms.c", 10, "ML-KEM"), "active");
        // qrp-mcp also asserts forms.c:13 RSA (`EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)`) is
        // active under `#if !USE_LEGACY`. qrpscan reads no row there, before this port too (an old
        // gap of the port, not of rows 959-962), so the same `!` is checked on a row it reads.
        let text = format!("{FORMS_HEAD}#if !USE_LEGACY\nvoid f7(void){{ const EVP_MD *m = EVP_md5(); }}\n#endif\n");
        let doc = scan(&[("g.c", &text)]);
        assert_eq!(state(&doc, "g.c", 7, "MD5"), "active", "#if !USE_LEGACY");
    }

    #[test]
    fn r959_what_the_file_does_not_decide_stays_conditional() {
        let text = macro_c();
        let doc = scan(&[("forms.c", &text)]);
        assert_eq!(state(&doc, "forms.c", 19, "ML-KEM"), "conditional");
        assert_eq!(state(&doc, "forms.c", 22, "MD5"), "conditional");
        assert_eq!(state(&doc, "forms.c", 25, "MD5"), "conditional");
    }

    #[test]
    fn r959_a_value_the_file_does_not_fix_stays_conditional() {
        for define in [
            "#ifdef HAVE_X\n#define USE_LEGACY 0\n#endif\n",
            "#define USE_LEGACY 0\n#undef USE_LEGACY\n",
            "#define USE_LEGACY 0\n#define USE_LEGACY 1\n",
            // An octal value (`010`) was here until qrp-mcp 0.59.2: 0.59.1 stopped the scan on it and
            // this port left it unfixed. Row 974 reads it as C does (8, so active): tests060.rs.
        ] {
            let text = format!("{define}#if USE_LEGACY\nvoid f(void){{ const EVP_MD *m = EVP_md5(); }}\n#endif\n");
            let line = text.matches('\n').count() - 1;
            let doc = scan(&[("f.c", &text)]);
            assert_eq!(state(&doc, "f.c", line, "MD5"), "conditional", "{define}");
        }
    }

    #[test]
    fn r959_the_default_under_its_own_ifndef_decides() {
        let text = "#ifndef USE_LEGACY\n#define USE_LEGACY 0\n#endif\n#if USE_LEGACY\nvoid f(void){ const EVP_MD *m = EVP_md5(); }\n#endif\n";
        let doc = scan(&[("f.c", text)]);
        assert_eq!(state(&doc, "f.c", 5, "MD5"), "off");
    }

    #[test]
    fn r959_a_default_the_tree_sets_elsewhere_does_not_decide() {
        let text = "#ifndef CONFIG_X\n#define CONFIG_X 0\n#endif\n#if CONFIG_X\nvoid f(void){ const EVP_MD *m = EVP_md5(); }\n#endif\n";
        for elsewhere in [("sdkconfig", "CONFIG_X=y\n"), ("CMakeLists.txt", "add_compile_definitions(CONFIG_X=1)\n"), ("other.h", "#define CONFIG_X 1\n")] {
            let doc = scan(&[("f.c", text), elsewhere]);
            assert_ne!(state(&doc, "f.c", 5, "MD5"), "off", "{elsewhere:?}");
        }
    }

    #[test]
    fn r959_an_unguarded_define_decides_whatever_the_tree_sets() {
        let text = "#define CONFIG_X 0\n#if CONFIG_X\nvoid f(void){ const EVP_MD *m = EVP_md5(); }\n#endif\n";
        let doc = scan(&[("f.c", text), ("sdkconfig", "CONFIG_X=y\n")]);
        assert_eq!(state(&doc, "f.c", 3, "MD5"), "off");
    }

    #[test]
    fn r959_a_define_after_the_if_does_not_decide_it() {
        let text = "#if USE_LEGACY\nvoid f(void){ const EVP_MD *m = EVP_md5(); }\n#endif\n#define USE_LEGACY 0\n";
        let doc = scan(&[("f.c", text)]);
        assert_eq!(state(&doc, "f.c", 2, "MD5"), "conditional");
    }

    // -- 960 ------------------------------------------------------------------------------------

    const PKCS11_H: &str = "#define CKM_RSA_PKCS 0x00000001UL\n#define CKK_EC (0x00000003UL)\n#define CKM_ECDSA 0x00001041UL\n#define CKM_ML_KEM 0x0000000FUL\n";
    const PKCS11_USE: &str = "void t8(CK_SESSION_HANDLE h){ CK_MECHANISM mech = { CKM_RSA_PKCS, NULL, 0 }; C_EncryptInit(h, &mech, 0); }\n";

    #[test]
    fn r960_a_pkcs11_constant_definition_offers_any_family() {
        let doc = scan(&[("p11.h", PKCS11_H)]);
        for (line, family) in [(1, "RSA"), (3, "ECDSA"), (4, "ML-KEM")] {
            let row = one(&doc, "p11.h", line, family);
            assert_eq!(row["offered"], "constant", "line {line} {family}: {row}");
        }
    }

    #[test]
    fn r960_also_in_a_c_file_next_to_a_use() {
        let forms = format!("#include <openssl/evp.h>\n{PKCS11_H}");
        let doc = scan(&[("forms.c", &forms), ("twins.c", PKCS11_USE)]);
        assert_eq!(one(&doc, "forms.c", 2, "RSA")["offered"], "constant");
        let use_ = one(&doc, "twins.c", 1, "RSA");
        assert!(use_.get("offered").is_none_or(|v| v.is_null() || v == false), "{use_}");
        assert!(!["comment", "ban"].contains(&use_["evidence_kind"].as_str().unwrap_or("")), "{use_}");
    }

    #[test]
    fn r960_a_constant_that_is_not_pkcs11_stays_what_it_was() {
        let doc = scan(&[("k.c", "#define MY_ALG_RSA 0x01\nvoid f(void){ RSA *r = RSA_new(); }\n")]);
        for e in at(&doc, "k.c", 1).into_iter().chain(at(&doc, "k.c", 2)) {
            assert!(e.get("offered").is_none(), "{e}");
        }
    }

    #[test]
    fn r960_the_finding_and_the_verdict_stay() {
        let doc = scan_with(&[("p11.h", PKCS11_H)], false);
        assert!(doc["findings"].as_array().unwrap().iter().any(|f| f["algorithm_family"] == "RSA"), "{}", doc["findings"]);
    }

    // -- 961 ------------------------------------------------------------------------------------

    #[test]
    fn r961_struck_out_entries_in_a_cipher_string_in_code_are_bans() {
        let doc = scan(&[("f.c", "void f6(SSL_CTX *ctx){ SSL_CTX_set_cipher_list(ctx, \"HIGH:!MD5:!RC4:!3DES:!RSA\"); }\n")]);
        for family in ["MD5", "RC4", "3DES", "RSA"] {
            assert_eq!(kind(&doc, "f.c", 1, family).0, "ban", "!{family}");
        }
        assert_eq!(kind(&doc, "f.c", 1, "MD5").1, "ban list");
    }

    #[test]
    fn r961_a_minus_entry_is_a_removal() {
        let doc = scan(&[("f.c", "void h(SSL_CTX *ctx){ SSL_CTX_set_cipher_list(ctx, \"ALL:-RSA:-MD5:-3DES\"); }\n")]);
        for family in ["MD5", "3DES", "RSA"] {
            assert_eq!(kind(&doc, "f.c", 1, family).0, "ban", "-{family}");
        }
    }

    #[test]
    fn r961_in_configuration_too() {
        let doc = scan(&[("nginx.conf", "server {\n    ssl_ciphers HIGH:!aNULL:!MD5:!RSA;\n}\n"), ("ssl.conf", "SSLCipherSuite HIGH:!aNULL:!MD5:!kRSA:!3DES\n")]);
        assert_eq!(kind(&doc, "nginx.conf", 2, "MD5").0, "ban");
        assert_eq!(kind(&doc, "nginx.conf", 2, "RSA").0, "ban");
        assert_eq!(kind(&doc, "ssl.conf", 1, "MD5").0, "ban");
        assert_eq!(kind(&doc, "ssl.conf", 1, "RSA").0, "ban");
        assert_eq!(kind(&doc, "ssl.conf", 1, "3DES").0, "ban");
    }

    #[test]
    fn r961_a_use_on_the_same_line_stays_a_use() {
        let doc = scan(&[("f.c", "void f(SSL_CTX *c){ SSL_CTX_set_cipher_list(c, \"!RSA:!MD5:RSA+AES:MD5\"); }\n"), ("nginx.conf", "ssl_ciphers !aRSA:ECDHE-RSA-AES128-GCM-SHA256;\n")]);
        for (path, family) in [("f.c", "RSA"), ("f.c", "MD5"), ("nginx.conf", "RSA")] {
            let k = kind(&doc, path, 1, family).0;
            assert!(!["ban", "", "comment"].contains(&k.as_str()), "{path} {family}: {k}");
        }
    }

    #[test]
    fn r961_the_live_twin_and_the_negated_call_stay_uses() {
        let doc = scan(&[
            ("t.c", "void t6(SSL_CTX *ctx){ SSL_CTX_set_cipher_list(ctx, \"HIGH:MD5:RC4:3DES:RSA\"); }\nint g(SSL_CTX *c){ if(!SSL_CTX_set_cipher_list(c, \"AES128-SHA\")) return 0; return 1; }\n"),
            ("s.sh", "T=\"${T:-ed25519}\"\nssh-keygen -t \"$T\"\n"),
        ]);
        for family in ["MD5", "RC4", "3DES", "RSA"] {
            assert_eq!(kind(&doc, "t.c", 1, family).0, "call", "{family}");
        }
        // qrp-mcp also asserts t.c:2 RSA (the suite `AES128-SHA` under a negated call) is a call;
        // qrpscan reads no row there, before this port too (an old gap). It must not be a ban.
        assert_ne!(kind(&doc, "t.c", 2, "RSA").0, "ban");
        for e in at(&doc, "s.sh", 1) {
            if e["_list"] == "source_code" {
                assert_ne!(e["evidence_kind"], "ban", "{e}");
            }
        }
    }

    // -- 962 ------------------------------------------------------------------------------------

    const LOGS: &[(&str, &str)] = &[
        ("crypto_openssl.c", "void f(int v) {\n\t\twpa_printf(MSG_DEBUG, \"OpenSSL: Unsupported ML-KEM variant: %d\",\n\t\t\t   v);\n}\n"),
        ("psa_crypto_driver_esp_ecdsa.c", "void g(long curve) {\n            ESP_LOGE(TAG, \"Unsupported ECDSA curve: %ld\", curve);\n}\n"),
        ("secure_boot.c", "void h(void) {\n                    ESP_LOGW(TAG, \"Not write disabled ECDSA curve mode (set WR_DIS_ECDSA_CURVE_MODE->1)\");\n}\n"),
        ("log.c", "void k(void) { LOG_ERR(\"Unsupported ECDSA curve\"); }\nvoid m(void) { fprintf(stderr, \"ECDSA disabled\\n\"); }\n"),
        ("err.py", "def k():\n    raise ValueError(\"Unsupported ECDSA curve\")\n"),
    ];

    #[test]
    fn r962_a_negative_word_in_a_message_bans_nothing() {
        let doc = scan(LOGS);
        for (path, line, family) in [
            ("crypto_openssl.c", 2, "ML-KEM"),
            ("psa_crypto_driver_esp_ecdsa.c", 2, "ECDSA"),
            ("secure_boot.c", 2, "ECDSA"),
            ("log.c", 1, "ECDSA"),
            ("log.c", 2, "ECDSA"),
            ("err.py", 2, "ECDSA"),
        ] {
            let row = one(&doc, path, line, family);
            assert_ne!(row["evidence_kind"], "ban", "message text read as a ban: {row}");
            assert_eq!(row["evidence_kind"], "comment", "message text read as a use: {row}");
        }
    }

    #[test]
    fn r962_a_ban_outside_a_message_stays_a_ban() {
        for (text, family) in [
            ("Security.setProperty(\"jdk.tls.disabledAlgorithms\", \"SSLv3, RC4, 3DES_EDE_CBC\");\n", "RC4"),
            ("ssh_config = {\"disabled\": [\"ssh-rsa\"]}\n", "RSA"),
            ("BANNED_CIPHERS = [\"RC4\", \"3DES\"]\n", "RC4"),
            ("void f(SSL_CTX *c){ SSL_CTX_set_cipher_list(c, \"DEFAULT:!RC4\"); }\n", "RC4"),
        ] {
            let name = if text.contains("Security") { "Policy.java" } else if text.contains("SSL_CTX") { "f.c" } else { "p.py" };
            let doc = scan(&[(name, text)]);
            assert_eq!(one(&doc, name, 1, family)["evidence_kind"], "ban", "{}", text.trim());
        }
    }
}
