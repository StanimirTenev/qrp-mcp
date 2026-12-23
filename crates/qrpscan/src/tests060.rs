//! qrp-mcp 0.59.2 (row 974) and 0.60.0 (rows 976-987 and 772-782): the cases of qrp-mcp's
//! tests/test_row_*.py of that release, end to end -- the fixture strings are written to a fresh
//! folder and the whole scan (and the CBOM) runs on it. Assertions on rows qrpscan never had
//! (`operation` from `_pq_operations`, the MCP tool, the `cbom` subprocess) are left out and named.

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use std::collections::{BTreeSet, HashMap};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn scan_bytes(files: &[(&str, &[u8])]) -> Value {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir: PathBuf = std::env::temp_dir().join(format!("qrpscan-060-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        for (name, data) in files {
            let p = dir.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, data).unwrap();
        }
        let mut r = crate::scan::scan_repo(&dir);
        let doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
        let _ = std::fs::remove_dir_all(&dir);
        doc
    }

    fn scan(files: &[(&str, &str)]) -> Value {
        let b: Vec<(&str, &[u8])> = files.iter().map(|(n, t)| (*n, t.as_bytes())).collect();
        scan_bytes(&b)
    }

    fn source(doc: &Value) -> Vec<Value> {
        doc["evidence"]["source_code"].as_array().cloned().unwrap_or_default()
    }

    fn kind(e: &Value) -> &str {
        e["evidence_kind"].as_str().unwrap_or("")
    }

    fn uses(rows: &[Value]) -> Vec<Value> {
        rows.iter().filter(|e| !matches!(kind(e), "comment" | "ban" | "identifier")).cloned().collect()
    }

    fn families(doc: &Value, skip: &[&str]) -> BTreeSet<String> {
        source(doc).iter().filter(|e| !skip.contains(&kind(e))).map(|e| e["algorithm"].as_str().unwrap_or("").to_string()).collect()
    }

    fn role_families(doc: &Value, role: &str) -> Vec<String> {
        doc["summary"]["by_role"][role]["families"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
    }

    // -- 974 (0.59.2): a C integer literal as the compiler reads it ----------------------------

    #[test]
    fn r974_octal_hex_and_binary_values_decide() {
        for (define, state) in [
            ("#define USE_LEGACY 0644\n", "active"),
            ("#define USE_LEGACY 00\n", "off"),
            ("#define USE_LEGACY 0x0\n", "off"),
            ("#define USE_LEGACY 0b1\n", "active"),
            ("#define USE_LEGACY (1UL)\n", "active"),
        ] {
            let text = format!("{define}#if USE_LEGACY\nvoid f(void){{ const EVP_MD *m = EVP_md5(); }}\n#endif\n");
            let doc = scan(&[("f.c", &text)]);
            let row = source(&doc).into_iter().find(|e| e["line"] == 3 && e["algorithm"] == "MD5").unwrap();
            assert_eq!(row["build_state"], state, "{define}");
        }
    }

    #[test]
    fn r974_not_a_c_literal_stays_conditional() {
        for define in ["#define USE_LEGACY 08\n", "#define USE_LEGACY 0x\n", "#define USE_LEGACY 1+1\n"] {
            let text = format!("{define}#if USE_LEGACY\nvoid f(void){{ const EVP_MD *m = EVP_md5(); }}\n#endif\n");
            let doc = scan(&[("f.c", &text)]);
            let row = source(&doc).into_iter().find(|e| e["line"] == 3 && e["algorithm"] == "MD5").unwrap();
            assert_eq!(row["build_state"], "conditional", "{define}");
        }
    }

    // -- 982 ------------------------------------------------------------------------------------

    const NAMES_982: [&str; 9] = ["seed_keypair", "detached", "verify_detached", "init", "update", "final_create", "final_verify", "state", "statebytes"];

    fn ed25519(doc: &Value) -> Vec<Value> {
        source(doc).into_iter().filter(|e| e["algorithm"] == "Ed25519" && !matches!(kind(e), "comment" | "identifier")).collect()
    }

    const SIGN_C: &str = "#include \"nistapi.h\"\n#include \"params.h\"\nint crypto_sign_seed_keypair(uint8_t *pk, uint8_t *sk,\n                             const uint8_t *seed) {\n    memcpy(sk, seed, CRYPTO_SEEDBYTES);\n    return 0;\n}\nint crypto_sign_keypair(uint8_t *pk, uint8_t *sk) {\n    uint8_t seed[CRYPTO_SEEDBYTES];\n    randombytes(seed, CRYPTO_SEEDBYTES);\n    crypto_sign_seed_keypair(pk, sk, seed);\n    return 0;\n}\n";
    const NISTAPI_H: &str = "#define crypto_sign_seed_keypair SPX_NAMESPACE(crypto_sign_seed_keypair)\nint crypto_sign_seed_keypair(uint8_t *pk, uint8_t *sk,\n                             const uint8_t *seed);\n";

    #[test]
    fn r982_sphincs_sign_c_and_nistapi_h_are_not_ed25519() {
        let doc = scan(&[("crypto_sign/sphincs-sha2-128f-simple/clean/sign.c", SIGN_C), ("crypto_sign/sphincs-sha2-128f-simple/clean/nistapi.h", NISTAPI_H)]);
        assert_eq!(ed25519(&doc), Vec::<Value>::new());
        assert!(!role_families(&doc, "signature").contains(&"Ed25519".to_string()));
    }

    #[test]
    fn r982_definition_spellings() {
        for head in [
            "int\ncrypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *seed)\n{",
            "static int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *s) {",
            "int *crypto_sign_state(void) {",
            "#define crypto_sign_seed_keypair PQCLEAN_NAMESPACE(crypto_sign_seed_keypair)",
        ] {
            let text = format!("{head}\n    return 0;\n}}\nvoid g(void) {{ crypto_sign_seed_keypair(0, 0, 0); }}\n");
            assert_eq!(ed25519(&scan(&[("impl.c", &text)])), Vec::<Value>::new(), "{head}");
        }
    }

    #[test]
    fn r982_the_minimal_repro() {
        let text = "#include <stdint.h>\n/* SPHINCS+ (SLH-DSA) reference: NIST API */\nint crypto_sign_seed_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);\n";
        assert_eq!(ed25519(&scan(&[("sign.c", text)])), Vec::<Value>::new());
    }

    #[test]
    fn r982_a_file_defining_the_name_implements_it() {
        for name in NAMES_982 {
            let text = format!("int crypto_sign_{name}(unsigned char *a, unsigned long long b) {{\n    return 0;\n}}\nint g(void) {{ return crypto_sign_{name}(0, 0); }}\n");
            assert_eq!(ed25519(&scan(&[("impl.c", &text)])), Vec::<Value>::new(), "{name}");
        }
    }

    #[test]
    fn r982_control_a_caller_is_still_ed25519() {
        for name in NAMES_982 {
            let text = format!("#include <sodium.h>\nint g(unsigned char *a) {{\n    return crypto_sign_{name}(a, 0);\n}}\n");
            assert!(!ed25519(&scan(&[("caller.c", &text)])).is_empty(), "{name}");
        }
    }

    #[test]
    fn r982_control_other_spellings_stay() {
        for files in [
            vec![("a.php", "<?php\n$kp = sodium_crypto_sign_seed_keypair($seed);\n")],
            vec![("a.py", "from nacl.bindings import crypto_sign_seed_keypair\npk, sk = nacl.bindings.crypto_sign_seed_keypair(seed)\n")],
            vec![("crypto_sign.c", "int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,\n                             const unsigned char *seed) {\n    return crypto_sign_ed25519_seed_keypair(pk, sk, seed);\n}\n")],
        ] {
            assert!(!ed25519(&scan(&files)).is_empty(), "{files:?}");
        }
    }

    // -- 987 ------------------------------------------------------------------------------------

    const PARAMS_H: &str = "#ifndef PQCLEAN_MLKEM768_CLEAN_PARAMS_H\n#define PQCLEAN_MLKEM768_CLEAN_PARAMS_H\n#define KYBER_N 256\n#define KYBER_Q 3329\n#define KYBER_SYMBYTES 32\n#endif\n";
    const KEM_C: &str = "#include \"params.h\"\n#include \"kem.h\"\nint crypto_kem_keypair(uint8_t *pk, uint8_t *sk) {\n    uint8_t coins[2 * KYBER_SYMBYTES];\n    randombytes(coins, 2 * KYBER_SYMBYTES);\n    crypto_kem_keypair_derand(pk, sk, coins);\n    return 0;\n}\nint crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {\n    uint8_t coins[KYBER_SYMBYTES];\n    crypto_kem_enc_derand(ct, ss, pk, coins);\n    return 0;\n}\n";

    // Not ported from qrp-mcp's test: the `operation` rows (`_pq_operations`, which qrpscan never had).
    #[test]
    fn r987_kyber_names_under_an_ml_kem_directory_are_ml_kem() {
        for directory in ["crypto_kem/ml-kem-768/clean", "crypto_kem/ml-kem-768/aarch64", "src/kem/ml_kem/ref", "mlkem768/src"] {
            let params = PARAMS_H.replace("PQCLEAN_MLKEM768_CLEAN_", "X_");
            let doc = scan(&[(&format!("{directory}/params.h"), &params), (&format!("{directory}/kem.c"), KEM_C)]);
            let fam = families(&doc, &["comment"]);
            assert!(!fam.contains("Kyber") && fam.contains("ML-KEM"), "{directory}: {fam:?}");
            assert!(!role_families(&doc, "key_establishment").contains(&"Kyber".to_string()), "{directory}");
        }
    }

    #[test]
    fn r987_pqclean_ml_kem_namespace_alone() {
        let doc = scan(&[("params.h", PARAMS_H)]);
        assert_eq!(families(&doc, &["comment"]), BTreeSet::from(["ML-KEM".to_string()]));
    }

    #[test]
    fn r987_control_round3_identifiers_stay_kyber() {
        for line in [
            "pqcrystals_kyber768_ref_keypair(pk, sk);",
            "PQCLEAN_KYBER768_CLEAN_crypto_kem_keypair(pk, sk);",
            "OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_kyber_768);",
            "const char *g = \"X25519Kyber768Draft00\";",
        ] {
            let doc = scan(&[("crypto_kem/ml-kem-768/clean/x.c", &format!("void f(void) {{\n    {line}\n}}\n"))]);
            assert!(families(&doc, &["comment"]).contains("Kyber"), "{line}");
        }
    }

    #[test]
    fn r987_control_kyber_n_outside_ml_kem_code_stays_kyber() {
        let doc = scan(&[("kyber/ref/params.h", "#define KYBER_N 256\n#define KYBER_Q 3329\n")]);
        let fam = families(&doc, &["comment"]);
        assert!(fam.contains("Kyber") && !fam.contains("ML-KEM"), "{fam:?}");
    }

    // -- 983 ------------------------------------------------------------------------------------

    const TYPES_983: [&str; 7] = ["PROV_RSA_FULL", "PROV_RSA_AES", "PROV_RSA_SIG", "PROV_RSA_SCHANNEL", "PROV_DSS", "PROV_DSS_DH", "PROV_DH_SCHANNEL"];

    fn randombytes(prov: &str) -> String {
        format!("#include <windows.h>\n#include <wincrypt.h>\n#include \"fips202.h\"\nstatic int randombytes_win32_randombytes(void *buf, const size_t n) {{\n    HCRYPTPROV ctx;\n    BOOL tmp;\n    tmp = CryptAcquireContext(&ctx, NULL, NULL, {prov},\n                              CRYPT_VERIFYCONTEXT);\n    if (tmp == FALSE) {{\n        return -1;\n    }}\n    tmp = CryptGenRandom(ctx, (DWORD)n, (BYTE *)buf);\n    CryptReleaseContext(ctx, 0);\n    return 0;\n}}\nvoid seed(void) {{ shake256(out, 32, in, 32); EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL); }}\n")
    }

    fn from_provider_type(doc: &Value) -> Vec<Value> {
        source(doc).into_iter().filter(|e| e["description"].as_str().unwrap_or("").contains("PROV_")).collect()
    }

    #[test]
    fn r983_provider_type_for_random_bytes_is_not_a_use() {
        for prov in TYPES_983 {
            let doc = scan(&[("common/randombytes.c", &randombytes(prov))]);
            assert_eq!(from_provider_type(&doc), Vec::<Value>::new(), "{prov}");
            let und = role_families(&doc, "undetermined");
            assert!(und.is_empty() || und == ["EdDSA"] || und == ["Ed25519"], "{prov}: {und:?}");
        }
    }

    #[test]
    fn r983_other_languages() {
        for files in [
            ("rand.go", "package r\nimport \"syscall\"\nfunc f() {\n\tvar h syscall.Handle\n\tsyscall.CryptAcquireContext(&h, nil, nil, syscall.PROV_RSA_FULL, syscall.CRYPT_VERIFYCONTEXT)\n\tsyscall.CryptGenRandom(h, 32, &b[0])\n}\n// crypto/sha256\n"),
            ("Rand.cs", "using System.Security.Cryptography;\nclass N {\n  const uint PROV_RSA_FULL = 1;\n  static void F() { CryptAcquireContext(out h, null, null, PROV_RSA_FULL, 0xF0000000); CryptGenRandom(h, 32, buf); var s = SHA256.Create(); }\n}\n"),
            ("rand.py", "import ctypes, hashlib\nPROV_RSA_FULL = 1\nadvapi32.CryptAcquireContextW(ctypes.byref(h), None, None, PROV_RSA_FULL, 0xF0000000)\nadvapi32.CryptGenRandom(h, 32, buf)\nhashlib.sha256(b'')\n"),
        ] {
            assert_eq!(from_provider_type(&scan(&[files])), Vec::<Value>::new(), "{}", files.0);
        }
    }

    #[test]
    fn r983_control_with_a_key_operation_it_stays() {
        for op in ["CryptGenKey(ctx, AT_SIGNATURE, 0, &key);", "CryptImportKey(ctx, blob, len, 0, 0, &key);", "CryptGetUserKey(ctx, AT_KEYEXCHANGE, &key);", "CryptSignHash(hash, AT_SIGNATURE, NULL, 0, sig, &len);", "CryptEncrypt(key, 0, TRUE, 0, buf, &len, sizeof buf);"] {
            let text = randombytes("PROV_RSA_FULL").replace("CryptReleaseContext(ctx, 0);", &format!("{op}\n    CryptReleaseContext(ctx, 0);"));
            assert!(!from_provider_type(&scan(&[("capi.c", &text)])).is_empty(), "{op}");
        }
    }

    #[test]
    fn r983_control_row_373_cryptgenkey_rsa() {
        let text = "#include <wincrypt.h>\nvoid f(HCRYPTPROV p) {\n    HCRYPTKEY k;\n    CryptGenKey(p, CALG_RSA_SIGN, 2048 << 16, &k);\n}\n";
        assert!(source(&scan(&[("k.c", text)])).iter().any(|e| e["algorithm"] == "RSA"));
    }

    // -- 984 ------------------------------------------------------------------------------------

    fn ec_uses(files: &[(&str, &str)]) -> Vec<Value> {
        source(&scan(files)).into_iter().filter(|e| e["algorithm"] == "EC" && matches!(kind(e), "call" | "reference" | "declaration")).collect()
    }

    #[test]
    fn r984_sqisign_ec_h_is_not_classical_ec() {
        let text = "/* SQIsign: arithmetic on supersingular curves over GF(p^2), used for isogenies */\ntypedef struct { int x[2]; int z[2]; } ec_point_t;\ntypedef struct { ec_point_t P; ec_point_t Q; } ec_basis_t;\nvoid ec_dbl(ec_point_t *res, const ec_point_t *P);\n";
        let doc = scan(&[("src/ec/ec.h", text)]);
        assert!(source(&doc).iter().all(|e| !(e["algorithm"] == "EC" && matches!(kind(e), "call" | "reference" | "declaration"))));
        assert!(!role_families(&doc, "signature").contains(&"EC".to_string()));
    }

    #[test]
    fn r984_lower_case_is_not_openssl() {
        for line in ["ec_point_t P;", "void ec_point_init(ec_point_t *p);", "x = ec_key_new();", "ec_key_new_by_curve_name(1);", "ec_key_generate_key(k);", "g = ec_group_new(m);", "g = ec_group_new_by_curve_name(n);", "int t = evp_pkey_ec;", "#define EC_POINT_ENCODED_BYTES 82"] {
            assert_eq!(ec_uses(&[("f.c", &format!("void f(void) {{\n    {line}\n}}\n"))]), Vec::<Value>::new(), "{line}");
        }
    }

    #[test]
    fn r984_control_openssl_names_still_read() {
        for line in ["EC_POINT_mul(group, r, NULL, p, k, ctx);", "EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", "EC_KEY_generate_key(k);", "EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_secp384r1);", "EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);"] {
            assert!(!ec_uses(&[("f.c", &format!("#include <openssl/ec.h>\nvoid f(void) {{\n    {line}\n}}\n"))]).is_empty(), "{line}");
        }
    }

    #[test]
    fn r984_sage_elliptic_curve_in_python_is_not_the_java_class() {
        assert_eq!(ec_uses(&[("scripts/precomp/torsion_basis.py", "from sage.all import *\nE = EllipticCurve(Fp2, [1, 0])\n")]), Vec::<Value>::new());
    }

    #[test]
    fn r984_control_java_elliptic_curve_class() {
        let text = "import java.security.spec.EllipticCurve;\nclass A {\n    EllipticCurve c = new EllipticCurve(field, a, b);\n}\n";
        assert!(!ec_uses(&[("A.java", text)]).is_empty());
    }

    #[test]
    fn r984_own_ec_names_without_other_ec_are_not_ec() {
        let text = "/* SQIsign verification */\n#include <sqisign_namespace.h>\n#include \"ec.h\"\nvoid f(ec_curve_t *E, ec_point_t *P) {\n    ec_curve_t E2;\n    ec_copy_point(P, P);\n    ec_curve_normalize_A(E);\n}\n";
        let doc = scan(&[("verify.c", text)]);
        assert!(source(&doc).iter().all(|e| e["algorithm"] != "EC"));
        assert!(role_families(&doc, "undetermined").is_empty());
    }

    #[test]
    fn r984_control_own_ec_names_beside_an_openssl_call_stay() {
        let text = "#include <openssl/ec.h>\nint ec_key_helper(EC_KEY *k);\nvoid f(void) {\n    EC_KEY *k = EC_KEY_new_by_curve_name(NID_secp384r1);\n    ec_key_helper(k);\n}\n";
        assert!(source(&scan(&[("e.c", text)])).iter().any(|e| e["algorithm"] == "EC"));
    }

    #[test]
    fn r984_control_pyca_elliptic_curve_in_python_stays() {
        let text = "from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurve\n\ndef assert_elliptic_key(key_path: str, curve: type[EllipticCurve]) -> None:\n    pass\n";
        assert!(ec_uses(&[("assertions.py", text)]).iter().any(|e| e["line"] == 3));
    }

    // -- 980 ------------------------------------------------------------------------------------

    const GO_3DES: &str = "package main\n\nimport (\n\t\"crypto/cipher\"\n\t\"crypto/des\"\n)\n\nfunc main() {\n\tblock, _ := des.NewTripleDESCipher(make([]byte, 24))\n\tmode := cipher.NewCBCEncrypter(block, make([]byte, des.BlockSize))\n\tct := make([]byte, des.BlockSize)\n\tmode.CryptBlocks(ct, make([]byte, des.BlockSize))\n\tvar _ des.KeySizeError\n}\n";

    fn rows_of(files: &[(&str, &str)], family: &str) -> Vec<Value> {
        source(&scan(files)).into_iter().filter(|e| e["algorithm"] == family && !matches!(kind(e), "comment" | "identifier")).collect()
    }

    #[test]
    fn r980_go_triple_des_is_not_single_des() {
        assert_eq!(rows_of(&[("main.go", GO_3DES)], "DES"), Vec::<Value>::new());
        assert!(!rows_of(&[("main.go", GO_3DES)], "3DES").is_empty());
    }

    #[test]
    fn r980_rust_tdes_weak_key_error_is_not_single_des() {
        let text = "use des::{TdesEde3, WeakKeyError};\nfn f() -> Result<(), des::WeakKeyError> {\n    let c = des::TdesEde3::new_from_slice(&k);\n    Ok(())\n}\n";
        assert_eq!(rows_of(&[("lib.rs", text)], "DES"), Vec::<Value>::new());
    }

    #[test]
    fn r980_control_single_des_stays() {
        let single = GO_3DES.replace("des.NewTripleDESCipher(make([]byte, 24))", "des.NewCipher(make([]byte, 8))");
        assert!(!rows_of(&[("main.go", &single)], "DES").is_empty());
        assert!(!rows_of(&[("lib.rs", "fn f() { let c = des::Des::new_from_slice(&k); let e: des::WeakKeyError; }\n")], "DES").is_empty());
    }

    // -- 978 ------------------------------------------------------------------------------------

    #[test]
    fn r978_a_file_name_in_a_string_is_named_not_used() {
        for (name, text) in [
            ("Demo.java", "class Demo {\n    void b() {\n        String certPath = \"config/certs/ca_ecdsa.pem\";\n    }\n}\n"),
            ("demo.py", "CERT_PATH = \"config/certs/ca_ecdsa.pem\"\n"),
            ("main.go", "package main\n\nfunc b() {\n\tcertPath := \"config/certs/ca_ecdsa.pem\"\n\t_ = certPath\n}\n"),
            ("demo.js", "const keyFile = 'keys/rsa_private.key';\n"),
            ("demo.cs", "class D { string p = @\"C:\\\\certs\\\\server-ecdsa.pfx\"; }\n"),
            ("demo.rb", "store = 'certs/ecdsa_root.crt'\n"),
            ("demo.c", "static const char *path = \"/etc/ssl/ed25519.pub\";\n"),
        ] {
            let rows = source(&scan(&[(name, text)]));
            assert_eq!(uses(&rows), Vec::<Value>::new(), "{name}");
            assert!(rows.iter().all(|e| e["not_a_use_rule"] == "file_name_in_a_string"), "{name}: {rows:?}");
        }
    }

    #[test]
    fn r978_every_key_and_certificate_extension() {
        for ext in ["pem", "crt", "cer", "der", "key", "p12", "pfx", "jks", "pub", "csr", "p8", "pk8"] {
            let rows = source(&scan(&[("a.py", &format!("P = \"certs/ca_ecdsa.{ext}\"\n"))]));
            assert_eq!(uses(&rows), Vec::<Value>::new(), "{ext}");
        }
    }

    #[test]
    fn r978_controls_stay() {
        assert!(!uses(&source(&scan(&[("a.py", "subprocess.run(\"openssl ecparam -name prime256v1 -out ec.pem\", shell=True)\n")]))).is_empty());
        let text = "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\nopen(\"ec_key.pem\", \"wb\").write(b\"\")\n";
        assert!(uses(&source(&scan(&[("a.py", text)]))).iter().any(|e| e["line"] == 2));
        for (name, text) in [
            ("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_certificate /etc/nginx/certs/ecdsa_p256.crt;\n}\n"),
            ("prj.conf", "CONFIG_BOOT_SIGNATURE_KEY_FILE=\"root-ec-p256.pem\"\n"),
        ] {
            assert!(!uses(&source(&scan(&[(name, text)]))).is_empty(), "{name}");
        }
    }

    // -- 985, 778 -------------------------------------------------------------------------------

    const ADAPTER: &str = "spec: example\nnotes: >\n  Names follow the registry (RSA-PKCS1-1.5-SHA-256,\n  ECDSA-secp521r1, HKDF-SHA-256, AES-128-GCM) or JCA spellings (DESede, NATIVEPRNG, HMACSHA2).\n";

    #[test]
    fn r985_prose_in_yaml_is_not_a_use() {
        for text in [
            ADAPTER.to_string(),
            ADAPTER.replace("notes: >", "notes: >-"),
            ADAPTER.replace("notes: >", "description: |"),
            "id: x\ndescription: Detects the ECDSA signatures that the service uses for its tokens\n".to_string(),
            "items:\n  - note: >\n      The old ECDSA keys are rotated by the platform team every night.\n".to_string(),
        ] {
            let rows = source(&scan(&[("adapter.yaml", &text)]));
            assert_eq!(uses(&rows), Vec::<Value>::new(), "{text}");
        }
    }

    const CIPHERSIFT: &str = "id: go.asym.ed25519\nkind: source\nlanguage: go\nname: Ed25519 signatures in Go\ndescription: >-\n  Detects Ed25519 via crypto/ed25519.\nasset:\n  type: algorithm\n  primitive: signature\n  family: Ed25519\nmatch:\n- call: crypto/ed25519.GenerateKey\n- call: crypto/ed25519.Sign\n- ref: crypto/x509.Ed25519\n";
    const SEMGREP: &str = "rules:\n  - id: weak-rsa\n    languages: [python]\n    severity: WARNING\n    message: RSA key under 2048 bits\n    pattern: rsa.generate_private_key(public_exponent=65537, key_size=1024)\n  - id: ecdsa\n    patterns:\n      - pattern-either:\n          - pattern: ec.generate_private_key(ec.SECP256R1())\n";
    const GITLEAKS: &str = "title = \"gitleaks config\"\n[[rules]]\nid = \"private-key\"\nregex = '''(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY'''\nkeywords = [\"-----begin\"]\n[allowlist]\nstopwords = [\n    \"ecdsa\",\n    \"rsa\",\n]\n";
    const TRUFFLEHOG: &str = "detectors:\n  - name: ecdsa-key\n    keywords:\n      - ecdsa\n    regex:\n      key: 'ECDSA_[A-Z0-9]{32}'\n";

    #[test]
    fn r985_778_detection_rule_files_name_and_do_not_use() {
        for (name, text) in [
            ("rules/go/go.asym.ed25519.yaml", CIPHERSIFT),
            ("anywhere/ed.yml", CIPHERSIFT),
            ("semgrep/crypto.yaml", SEMGREP),
            ("security/gitleaks/gitleaks.toml", GITLEAKS),
            (".gitleaks.toml", GITLEAKS),
            ("trufflehog.yaml", TRUFFLEHOG),
        ] {
            let rows = source(&scan(&[(name, text)]));
            assert_eq!(uses(&rows), Vec::<Value>::new(), "{name}");
            for e in &rows {
                if kind(e) != "comment" || e["not_a_use_rule"] == "detection_rule" {
                    assert_eq!(e["not_a_use_rule"], "detection_rule", "{name}: {e}");
                }
            }
        }
    }

    #[test]
    fn r985_778_controls_stay() {
        for (name, text) in [
            (".github/workflows/sign.yml", "jobs:\n  s:\n    steps:\n      - run: |\n          openssl ecparam -name prime256v1 -genkey -out key.pem\n          openssl dgst -sha256 -sign key.pem the.tar\n"),
            ("rules/tls.yaml", "tls:\n  ecdh_curves: secp384r1\n  cipher_suites: ECDHE-ECDSA-AES256-GCM-SHA384\n"),
            ("config.yaml", "signing:\n  algorithm: ECDSA\n  curve: secp384r1\n"),
        ] {
            assert!(!uses(&source(&scan(&[(name, text)]))).is_empty(), "{name}");
        }
    }

    // -- 781 ------------------------------------------------------------------------------------

    const OWN_781: &str = "{\n  \"name\": \"bitcoinjs-lib\",\n  \"version\": \"7.0.5\",\n  \"repository\": {\n    \"type\": \"git\",\n    \"url\": \"https://github.com/bitcoinjs/bitcoinjs-lib.git\"\n  },\n  \"homepage\": \"https://github.com/bitcoinjs/bitcoinjs-lib\",\n  \"devDependencies\": {\n    \"bitcoinjs-lib\": \".\",\n    \"tiny-secp256k1\": \"^2.2.0\"\n  }\n}";

    fn uses_naming(rows: &[Value], word: &str) -> Vec<Value> {
        uses(rows).into_iter().filter(|e| e["excerpt"].as_str().unwrap_or("").contains(word)).collect()
    }

    #[test]
    fn r781_own_name_is_not_a_use() {
        let rows = source(&scan(&[("package.json", OWN_781), ("typedoc.json", "{\n  \"name\": \"bitcoinjs-lib\",\n  \"out\": \"docs\"\n}")]));
        assert_eq!(uses_naming(&rows, "bitcoinjs-lib"), Vec::<Value>::new());
        for e in rows.iter().filter(|e| e["excerpt"].as_str().unwrap_or("").contains("bitcoinjs-lib")) {
            assert_eq!(e["not_a_use_rule"], "own_package_name", "{e}");
        }
    }

    #[test]
    fn r781_control_a_dependent_still_declares_it() {
        let other = "{\n  \"name\": \"my-wallet\",\n  \"dependencies\": {\n    \"bitcoinjs-lib\": \"^7.0.0\"\n  }\n}";
        assert!(!uses_naming(&source(&scan(&[("package.json", other)])), "bitcoinjs-lib").is_empty());
    }

    // -- 782 ------------------------------------------------------------------------------------

    fn ecdsa_kinds(name: &str, text: &str) -> HashMap<i64, String> {
        source(&scan(&[(name, text)])).iter().filter(|e| e["algorithm"] == "ECDSA").map(|e| (e["line"].as_i64().unwrap(), kind(e).to_string())).collect()
    }

    #[test]
    fn r782_error_text_is_not_a_call() {
        let text = "import * as ecc from 'tiny-secp256k1';\nexport function f(x) {\n  if (!x) throw new Error(`Cannot sign a Taproot input with ${x}`);\n}\n";
        let rows: HashMap<i64, String> = source(&scan(&[("a.ts", text)])).iter().map(|e| (e["line"].as_i64().unwrap(), kind(e).to_string())).collect();
        assert!(rows.get(&3).is_none_or(|k| k == "comment"), "{rows:?}");
    }

    #[test]
    fn r782_definitions_and_declarations() {
        for (name, line) in [
            ("src/cjs/ecc_lib.d.ts", "export declare function initEccLib(eccLib: TinySecp256k1Interface | undefined): void;"),
            ("src/cjs/ecc_lib.d.ts", "export declare function getEccLib(): TinySecp256k1Interface;"),
            ("src/ecc.ts", "export function initEccLib(eccLib: TinySecp256k1Interface | undefined): void {"),
            ("src/ecc.ts", "function verifyEcc(ecc: TinySecp256k1Interface): void {"),
            ("src/ecc.js", "async function load(secp256k1) {"),
            ("src/ecc.mjs", "export default function* keys(secp256k1) {"),
        ] {
            let text = format!("import {{ TinySecp256k1Interface }} from './types.js';\n{line}\n");
            assert_eq!(ecdsa_kinds(name, &text).get(&2).map(String::as_str), Some("declaration"), "{name}: {line}");
        }
    }

    #[test]
    fn r782_control_a_call_stays() {
        let text = "import { TinySecp256k1Interface } from './types.js';\nlet x = 1;\nconst sig = secp256k1.sign(hash, key);\n";
        assert_eq!(ecdsa_kinds("a.ts", text).get(&3).map(String::as_str), Some("call"));
    }

    // -- 776(1) ---------------------------------------------------------------------------------

    #[test]
    fn r776_each_sized_line_has_its_own_status() {
        let kem = "import oqs\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n\ndef legacy_kem():\n    return oqs.KeyEncapsulation(\"SIKE-p434\")\n\ndef current_kem():\n    return oqs.KeyEncapsulation(\"ML-KEM-768\")\n\ndef old_device_key():\n    return rsa.generate_private_key(public_exponent=65537, key_size=1024)\n\ndef server_key():\n    return rsa.generate_private_key(public_exponent=65537, key_size=3072)\n";
        let doc = scan(&[("kem.py", kem)]);
        let rows: HashMap<i64, Value> = source(&doc).into_iter().filter(|e| e["algorithm"] == "RSA").map(|e| (e["line"].as_i64().unwrap(), e)).collect();
        assert_eq!(rows[&11]["key_size"], 1024);
        assert_eq!(rows[&11]["weak_key"], true);
        assert_eq!(rows[&11]["key_size_status"], "disallowed");
        assert_eq!(rows[&14]["key_size"], 3072);
        assert!(rows[&14].get("weak_key").is_none_or(|w| w == false));
        assert!(matches!(rows[&14]["key_size_status"].as_str(), Some("acceptable" | "meets_minimum_length")), "{}", rows[&14]);
        assert_eq!(doc["evidence"]["weak_keys"], serde_json::json!([]));
    }

    #[test]
    fn r776_dh_and_ec_sizes_too() {
        let doc = scan(&[("a.py", "from cryptography.hazmat.primitives.asymmetric import dh, ec\np = dh.generate_parameters(generator=2, key_size=1024)\nk = ec.generate_private_key(ec.SECP192R1())\n")]);
        let dh = source(&doc).into_iter().find(|e| e["algorithm"] == "DH" && e["key_size"] == 1024).expect("DH 1024 row");
        assert_eq!(dh["weak_key"], true);
    }

    // -- 780 ------------------------------------------------------------------------------------

    const SRC_780: &str = "import { schnorr } from '@noble/curves/secp256k1';\nexport const s = schnorr.sign(m, k);\n";

    fn tree_780() -> Value {
        scan(&[
            ("tsconfig.json", "{\n  \"compilerOptions\": {\n    \"outDir\": \"./src\",\n    \"rootDir\": \"./ts_src\", // comment\n  }\n}\n"),
            ("tsconfig.cjs.json", "{ \"extends\": \"./tsconfig.json\", \"compilerOptions\": { \"outDir\": \"src/cjs\" } }\n"),
            ("ts_src/sign.ts", SRC_780),
            ("src/cjs/sign.cjs", SRC_780),
            ("src/esm/sign.js", SRC_780),
        ])
    }

    #[test]
    fn r780_compiled_copies_are_marked() {
        let doc = tree_780();
        let rows: Vec<Value> = source(&doc).into_iter().filter(|e| e["algorithm"] == "Schnorr").collect();
        let by_dir: HashMap<String, Value> = rows.iter().map(|e| (e["path"].as_str().unwrap().split('/').next().unwrap().to_string(), e.get("in_build_output").cloned().unwrap_or(Value::Null))).collect();
        assert_eq!(by_dir["ts_src"], Value::Null);
        assert_eq!(by_dir["src"], "tsconfig.json");
        let dirs: BTreeSet<&str> = doc["build_output"]["directories"].as_array().unwrap().iter().filter_map(|d| d["path"].as_str()).collect();
        assert!(dirs.contains("src"), "{dirs:?}");
    }

    #[test]
    fn r780_cbom_tag() {
        let bom = crate::cbom::build(&tree_780());
        let mut contexts: HashMap<String, String> = HashMap::new();
        for c in bom["components"].as_array().unwrap() {
            for o in c["evidence"]["occurrences"].as_array().into_iter().flatten() {
                contexts.insert(o["location"].as_str().unwrap().to_string(), o["additionalContext"].as_str().unwrap_or("").to_string());
            }
        }
        assert!(contexts["src/cjs/sign.cjs"].contains("[build output]"), "{contexts:?}");
        assert!(!contexts["ts_src/sign.ts"].contains("[build output]"));
    }

    #[test]
    fn r780_control_without_root_dir_nothing_is_marked() {
        let doc = scan(&[("tsconfig.json", "{\"compilerOptions\": {\"outDir\": \"dist\"}}"), ("dist/sign.js", SRC_780)]);
        assert!(source(&doc).iter().all(|e| e.get("in_build_output").is_none()));
    }

    // -- 772 ------------------------------------------------------------------------------------

    fn tls13_off(doc: &Value) -> BTreeSet<(String, i64)> {
        let rows: BTreeSet<(String, i64)> = doc["evidence"]["protocols"].as_array().into_iter().flatten().filter(|p| p["post_quantum_key_exchange"] == "not_negotiable").map(|p| (p["path"].as_str().unwrap().to_string(), p["line"].as_i64().unwrap())).collect();
        let said: BTreeSet<(String, i64)> = doc["summary"]["tls13_off"].as_array().into_iter().flatten().map(|p| (p["path"].as_str().unwrap().to_string(), p["line"].as_i64().unwrap())).collect();
        assert_eq!(rows, said);
        rows
    }

    #[test]
    fn r772_tls13_off_is_said() {
        for (name, text, line) in [
            ("nginx/site.conf", "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n}\n", 3),
            ("nginx/site.conf", "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.1 TLSv1.2;\n}\n", 3),
            ("postfix/main.cf", "smtpd_tls_security_level = may\nsmtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1.3\n", 2),
            ("apache/ssl.conf", "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol all -TLSv1.3\n</VirtualHost>\n", 3),
            ("apache/ssl.conf", "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol TLSv1.2\n</VirtualHost>\n", 3),
            ("haproxy/haproxy.cfg", "frontend f\n  bind :443 ssl crt /x.pem ssl-max-ver TLSv1.2\n", 2),
        ] {
            assert!(tls13_off(&scan(&[(name, text)])).contains(&(name.to_string(), line)), "{name}: {text}");
        }
    }

    #[test]
    fn r772_control_tls13_on() {
        for (name, text) in [
            ("nginx/site.conf", "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2 TLSv1.3;\n}\n"),
            ("apache/ssl.conf", "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol all -SSLv3\n</VirtualHost>\n"),
        ] {
            assert!(tls13_off(&scan(&[(name, text)])).is_empty(), "{name}");
        }
    }

    // -- 773 ------------------------------------------------------------------------------------

    fn alone(doc: &Value) -> BTreeSet<String> {
        doc["evidence"]["tls_groups"].as_array().into_iter().flatten().filter(|g| g["offered"] == "alone").map(|g| g["group"].as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn r773_postfix_groups_offered_alone() {
        for (line, groups) in [
            ("tls_eecdh_auto_curves = X25519 prime256v1", vec!["X25519", "prime256v1"]),
            ("tls_eecdh_auto_curves = x25519, secp384r1", vec!["x25519", "secp384r1"]),
            ("tls_eecdh_auto_curves = X25519MLKEM768 X25519", vec!["X25519"]),
            ("tls_ffdhe_auto_groups = ffdhe2048 ffdhe3072", vec!["ffdhe2048", "ffdhe3072"]),
        ] {
            let doc = scan(&[("postfix/main.cf", &format!("smtpd_tls_security_level = may\n{line}\n"))]);
            assert_eq!(alone(&doc), groups.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>(), "{line}");
        }
    }

    #[test]
    fn r773_postfix_is_an_ecosystem() {
        let doc = scan(&[("etc/main.cf", "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = X25519 prime256v1\n")]);
        let paths = doc["ecosystems"]["not_attributed"]["paths"].as_array().cloned().unwrap_or_default();
        assert!(!paths.contains(&Value::String("etc/main.cf".into())), "{paths:?}");
    }

    // -- 775(a) ---------------------------------------------------------------------------------

    const RSA1024: &[u8] = include_bytes!("../tests/fixtures/row775/rsa1024-trad.der");
    const RSA2048: &[u8] = include_bytes!("../tests/fixtures/row775/rsa2048-pkcs8.der");
    const P256: &[u8] = include_bytes!("../tests/fixtures/row775/p256-pkcs8.der");
    const P384: &[u8] = include_bytes!("../tests/fixtures/row775/p384-trad.der");

    fn keys_in(doc: &Value, path: &str) -> Vec<Value> {
        doc["evidence"]["embedded_keys"].as_array().into_iter().flatten().filter(|k| k["path"] == path).cloned().collect()
    }

    fn read(doc: &Value, path: &str) -> bool {
        doc["files_read"].as_array().unwrap().contains(&Value::String(path.into()))
    }

    #[test]
    fn r775_der_private_key_in_an_unclaimed_file() {
        for (der, family) in [(RSA1024, "RSA"), (RSA2048, "RSA"), (P256, "EC"), (P384, "EC")] {
            let doc = scan_bytes(&[("fw/blob.dat", der)]);
            assert!(read(&doc, "fw/blob.dat"), "{family}");
            let keys = keys_in(&doc, "fw/blob.dat");
            let alg = keys.first().map(|k| k["key_algorithm"].as_str().unwrap_or("").to_string()).unwrap_or_default();
            assert!(if family == "RSA" { alg == "RSA" } else { alg == "EC" || alg == "ECDSA" }, "{family}: {keys:?}");
        }
    }

    #[test]
    fn r775_the_probe_shape_key_then_other_bytes() {
        let mut blob = RSA1024.to_vec();
        for _ in 0..4 {
            blob.extend(0u8..250);
        }
        let doc = scan_bytes(&[("blob.dat", &blob)]);
        let keys: Vec<(String, i64)> = doc["evidence"]["embedded_keys"].as_array().unwrap().iter().map(|k| (k["key_algorithm"].as_str().unwrap_or("").to_string(), k["key_size"].as_i64().unwrap_or(0))).collect();
        assert_eq!(keys, vec![("RSA".to_string(), 1024)]);
    }

    #[test]
    fn r775_controls_stay_unclaimed() {
        let mut noise = b"\x30\x82\x02\x00".to_vec();
        for _ in 0..2 {
            noise.extend(0u8..=255);
        }
        assert!(!read(&scan_bytes(&[("noise.bin", &noise)]), "noise.bin"));
        let mut img = vec![0u8; 1024];
        img.extend_from_slice(RSA1024);
        img.extend(vec![0xffu8; 1024]);
        assert!(!read(&scan_bytes(&[("fw.img", &img)]), "fw.img"));
    }

    // -- 779(1,2) -------------------------------------------------------------------------------

    fn pom(bc: &str) -> String {
        format!("<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <dependencies>\n    <dependency>\n      <groupId>org.jpos</groupId>\n      <artifactId>jpos</artifactId>\n      <version>3.0.0</version>\n    </dependency>\n    <dependency>\n      <groupId>org.bouncycastle</groupId>\n      <artifactId>bcprov-jdk18on</artifactId>\n      <version>{bc}</version>\n    </dependency>\n  </dependencies>\n</project>\n")
    }

    fn deps(name: &str, text: &str) -> (HashMap<String, Value>, BTreeSet<String>) {
        let doc = scan(&[(name, text)]);
        let d = doc["evidence"]["dependencies"].as_array().unwrap().iter().map(|d| (d["package"].as_str().unwrap().to_string(), d.clone())).collect();
        let unknown = doc["dependencies_not_in_table"]["packages"].as_array().unwrap().iter().map(|p| p["package"].as_str().unwrap().to_string()).collect();
        (d, unknown)
    }

    #[test]
    fn r779_maven_version_and_jpos() {
        let (d, unknown) = deps("pom.xml", &pom("1.78.1"));
        assert_eq!(d["bcprov-jdk18on"]["version"], "1.78.1");
        assert!(unknown.contains("jpos"), "{unknown:?}");
    }

    #[test]
    fn r779_maven_property_is_requested_not_a_version() {
        let (d, _) = deps("pom.xml", &pom("${bc.version}"));
        assert!(d["bcprov-jdk18on"].get("version").is_none());
        assert_eq!(d["bcprov-jdk18on"]["requested"], "${bc.version}");
    }

    #[test]
    fn r779_gradle() {
        for name in ["build.gradle", "build.gradle.kts"] {
            let (d, unknown) = deps(name, "dependencies {\n    implementation(\"org.bouncycastle:bcprov-jdk18on:1.78.1\")\n    implementation(\"org.jpos:jpos:3.0.0\")\n}\n");
            assert_eq!(d["bcprov-jdk18on"]["version"], "1.78.1", "{name}");
            assert!(unknown.contains("jpos"), "{name}: {unknown:?}");
        }
    }

    #[test]
    fn r779_npm() {
        let (d, _) = deps("package.json", "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"node-forge\": \"1.3.1\",\n    \"jsonwebtoken\": \"^9.0.2\"\n  }\n}");
        assert_eq!(d["node-forge"]["version"], "1.3.1");
        assert!(d["jsonwebtoken"].get("version").is_none());
        assert_eq!(d["jsonwebtoken"]["requested"], "^9.0.2");
    }

    #[test]
    fn r779_the_project_and_its_plugins_are_not_dependencies() {
        let p = pom("1.78.1");
        let text = format!("<project>\n  <artifactId>switch</artifactId>\n  <build><plugins><plugin>\n    <artifactId>maven-compiler-plugin</artifactId>\n  </plugin></plugins></build>\n{}", p.split_once('\n').unwrap().1);
        let (_, unknown) = deps("pom.xml", &text);
        assert_eq!(unknown, BTreeSet::from(["jpos".to_string()]));
    }

    // -- CBOM: 976, 977, 981 --------------------------------------------------------------------

    fn meta(bom: &Value) -> HashMap<String, String> {
        bom["metadata"]["properties"].as_array().into_iter().flatten().map(|p| (p["name"].as_str().unwrap().to_string(), p["value"].as_str().unwrap().to_string())).collect()
    }

    // Not ported: test_row_976_every_exit (the `cbom` subprocess and the MCP tool are qrp-mcp's).
    #[test]
    fn r976_the_cbom_carries_the_headline_and_the_roles() {
        let head = "#include \"wolfssl/wolfcrypt/curve25519.h\"\n#include \"wolfssl/wolfcrypt/mlkem.h\"\n";
        let kx = "int kx(void){ wc_curve25519_make_key(&rng, 32, &k); wc_MlKemKey_MakeKey(&mk, &rng); return 0; }\n";
        let ed = "#include \"wolfssl/wolfcrypt/ed25519.h\"\nint sig(void){ return wc_ed25519_sign_msg(m, ml, s, &sl, &ek); }\n";
        let ml = "#include \"wolfssl/wolfcrypt/dilithium.h\"\nint sig(void){ return wc_dilithium_sign_msg(m, ml, s, &sl, &dk, &rng); }\n";
        for signer in [ed, ml] {
            let doc = scan(&[("boot.c", &format!("{head}{kx}{signer}"))]);
            let m = meta(&crate::cbom::build(&doc));
            assert_eq!(m.get("qrp:summary:pqc_readiness").map(String::as_str), doc["summary"]["pqc_readiness"].as_str());
            let by_role: Value = serde_json::from_str(m.get("qrp:summary:by_role").expect("by_role")).unwrap();
            assert_eq!(by_role, doc["summary"]["by_role"]);
        }
    }

    const DEMO_977: &str = "import java.security.*;\nclass Demo {\n    void a() {\n        System.out.println(\"RSA and ECDSA keys are rotated nightly\");\n    }\n    void b() throws Exception {\n        String certPath = \"config/certs/ca_ecdsa.pem\";\n        Signature s = Signature.getInstance(\"SHA256withECDSA\");\n    }\n}\n";

    fn occurrence_lines(bom: &Value) -> BTreeSet<(String, i64)> {
        bom["components"].as_array().unwrap().iter().flat_map(|c| c["evidence"]["occurrences"].as_array().cloned().unwrap_or_default()).map(|o| (o["location"].as_str().unwrap().to_string(), o["line"].as_i64().unwrap())).collect()
    }

    fn named_not_used(bom: &Value) -> Vec<Value> {
        let mut out = vec![];
        for c in bom["components"].as_array().unwrap() {
            for p in c["properties"].as_array().into_iter().flatten() {
                if p["name"] == "qrp:named_not_used" {
                    out.extend(serde_json::from_str::<Vec<Value>>(p["value"].as_str().unwrap()).unwrap());
                }
            }
        }
        out
    }

    #[test]
    fn r977_build() {
        let bom = crate::cbom::build(&scan(&[("Demo.java", DEMO_977)]));
        let lines = occurrence_lines(&bom);
        assert!(lines.contains(&("Demo.java".into(), 8)), "{lines:?}");
        assert!(!lines.contains(&("Demo.java".into(), 4)) && !lines.contains(&("Demo.java".into(), 7)), "{lines:?}");
        let kept: BTreeSet<(String, i64)> = named_not_used(&bom).iter().map(|x| (x["location"].as_str().unwrap().to_string(), x["line"].as_i64().unwrap())).collect();
        assert!(kept.contains(&("Demo.java".into(), 4)) && kept.contains(&("Demo.java".into(), 7)), "{kept:?}");
        for c in bom["components"].as_array().unwrap() {
            for o in c["evidence"]["occurrences"].as_array().into_iter().flatten() {
                assert!(!o["additionalContext"].as_str().unwrap_or("").starts_with("[comment]"), "{o}");
            }
        }
    }

    #[test]
    fn r977_masked_by_default() {
        let mut doc = scan(&[("Demo.java", DEMO_977)]);
        crate::tail::at_level(&mut doc, "masked");
        let named = named_not_used(&crate::cbom::build(&doc));
        assert!(!named.is_empty());
        assert!(named.iter().all(|x| !x["context"].as_str().unwrap().contains("rotated") && !x["context"].as_str().unwrap().contains("config/certs")), "{named:?}");
    }

    #[test]
    fn r977_a_family_named_only_keeps_its_name() {
        let bom = crate::cbom::build(&scan(&[("a.py", "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n# RSA keys were retired in 2024\n")]));
        assert!(!occurrence_lines(&bom).contains(&("a.py".into(), 3)));
    }

    fn by_line(bom: &Value) -> HashMap<i64, BTreeSet<String>> {
        let mut out: HashMap<i64, BTreeSet<String>> = HashMap::new();
        for c in bom["components"].as_array().unwrap() {
            for o in c["evidence"]["occurrences"].as_array().into_iter().flatten() {
                out.entry(o["line"].as_i64().unwrap()).or_default().insert(c["name"].as_str().unwrap().to_string());
            }
        }
        out
    }

    #[test]
    fn r981_one_component_for_one_go_call() {
        let go = "package main\n\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n\t\"crypto/rand\"\n)\n\nfunc a() {\n\tkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n\t_ = key\n}\n";
        let doc = scan(&[("main.go", go)]);
        let bom = crate::cbom::build(&doc);
        assert_eq!(by_line(&bom)[&10], BTreeSet::from(["ECDSA-P-256".to_string()]));
        assert!(bom["components"].as_array().unwrap().iter().all(|c| { let n = c["name"].as_str().unwrap(); !(n == "EC" || n.starts_with("EC-")) }));
        let on10: BTreeSet<&str> = doc["evidence"]["source_code"].as_array().unwrap().iter().filter(|e| e["line"] == 10).filter_map(|e| e["algorithm"].as_str()).collect();
        assert!(on10.contains("EC") && on10.contains("ECDSA"), "{on10:?}");
    }

    #[test]
    fn r981_ecdh_too() {
        let go = "package main\n\nimport (\n\t\"crypto/ecdh\"\n\t\"crypto/elliptic\"\n)\n\nfunc a() {\n\tk, _ := ecdh.P256().GenerateKey(nil) // elliptic.P256()\n\t_ = k\n}\n";
        let bom = crate::cbom::build(&scan(&[("main.go", go)]));
        assert!(by_line(&bom).get(&9).into_iter().flatten().all(|n| !(n == "EC" || n.starts_with("EC-"))));
    }

    #[test]
    fn r981_control_ec_alone_stays() {
        let bom = crate::cbom::build(&scan(&[("a.py", "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n")]));
        assert!(by_line(&bom).get(&2).into_iter().flatten().any(|n| n.starts_with("EC") && !n.starts_with("ECDSA") && !n.starts_with("ECDH")));
    }

    #[test]
    fn r981_control_a_certificates_key_and_signature_stay_two() {
        let bom = crate::cbom::build(&scan_bytes(&[("ec.crt", include_bytes!("../tests/fixtures/row981/ec.crt"))]));
        let names: BTreeSet<&str> = bom["components"].as_array().unwrap().iter().filter_map(|c| c["name"].as_str()).collect();
        assert!(names.contains("EC-P-384") && names.contains("ECDSA-P-384"), "{names:?}");
    }
}
