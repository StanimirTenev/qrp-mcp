"""Second set of inputs of row 1031 (use or mention), shared with the Rust twin (crates/qrpscan/tests/fixtures/row1031b.json).

The classes that four rounds of blind judging found wrong. As in `_cases_1031.py` each case is one file:
name -> (file name, text, the line looked at, the family, what `use` must be), and each shape that is no use has a twin
where the same word, or its nearest neighbour, is a real use.
A case named `..._unreadable` calls a function that the file neither imports from a library the scanner names nor
defines: a function that nobody can read proves nothing, so it is `not_established` whatever its name says.
Run as a script this writes the fixture, with the Python engine's answers."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/row1031b.json"
M, U, N = "mention", "use", "not_established"


# Other code of the family in the file: a name alone is a row only beside it.
RSA_C = "void g(void) {\n    RSA_generate_key_ex(r, 2048, e, 0);\n    EVP_DigestInit_ex(c, EVP_md5(), 0);\n}\n"
EC_C = "void g(void) {\n    EC_KEY *k = EC_KEY_new_by_curve_name(NID_secp256k1);\n    EC_KEY_generate_key(k);\n}\n"


def _c(body: str, more: str = RSA_C) -> str:
    return "int f(void *a, void *b) {\n    " + body + "\n    return 0;\n}\n" + more


def _go(body: str) -> str:
    return "package a\n\nfunc f() {\n\t" + body + "\n}\n\nfunc g() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n"


def _java(body: str) -> str:
    return "class A {\n  void f() throws Exception {\n    " + body + "\n  }\n  void g() throws Exception {\n    KeyPairGenerator.getInstance(\"RSA\").generateKeyPair();\n  }\n}\n"


CASES = {
    # -- a call whose name holds an operation's word and does none --------------------------------
    "log_c": ("a.c", _c('log_build_warn_hmac(log, WINPR_MD_MD5);'), 2, "MD5", M),
    "log_c_twin_unreadable": ("a.c", _c('winpr_HMAC_Init(ctx, WINPR_MD_MD5, key, len);'), 2, "MD5", N),
    "export_c": ("a.c", _c('blob = ed25519_export_private_key(key);'), 2, "Ed25519", M),
    "export_c_twin_unreadable": ("a.c", _c('blob = ed25519_import_private_key(key);'), 2, "Ed25519", N),
    "to_blob_c": ("a.c", _c('rc = pki_ed25519_signature_to_blob(sig);'), 2, "Ed25519", M),
    "to_blob_c_twin_unreadable": ("a.c", _c('rc = pki_ed25519_sign(key, sig, hash);'), 2, "Ed25519", N),
    "number_c": ("a.c", _c('secp256k1_scalar_from_u64(&r, v);', EC_C), 2, "ECDSA", M),
    "number_c_twin_unreadable": ("a.c", _c('secp256k1_ecdsa_sign(ctx, &r, m, k, 0, 0);'), 2, "ECDSA", N),
    "convert_c": ("a.c", _c('secp256k1_ecdsa_signature_convert(&sig, in);'), 2, "ECDSA", M),
    "convert_c_twin_unreadable": ("a.c", _c('secp256k1_ecdsa_verify(ctx, &sig, m, pk);'), 2, "ECDSA", N),
    "neighbour_c": ("a.c", _c('secp256k1_xonly_pubkey_from_pubkey(ctx, &x, &p, pk);', EC_C), 2, "Schnorr", N),
    "neighbour_c_twin_unreadable": ("a.c", _c('secp256k1_ec_pubkey_create(ctx, pk, sk);', EC_C), 2, "ECDSA", N),
    "one_argument_verify_c": ("a.c", _c('SECP256K1_FE_VERIFY(r);', EC_C), 2, "ECDSA", N),
    "one_argument_verify_c_twin": ("a.c", _c('RSA_VERIFY(sig, digest, key);'), 2, "RSA", U),
    "bits_c": ("a.c", _c('n = rsa_keygen_min_bits(alg);'), 2, "RSA", M),
    "bits_c_twin_unreadable": ("a.c", _c('n = rsa_keygen(alg, bits);'), 2, "RSA", N),
    "padding_c": ("a.c", _c('p = parse_rsa_padding(arg);'), 2, "RSA", N),
    "padding_c_twin_unreadable": ("a.c", _c('p = parse_rsa_private_key(arg);'), 2, "RSA", N),
    "identifier_c": ("a.c", _c('o = rsa_hash_alg_oid(h);'), 2, "RSA", N),
    "identifier_c_twin_unreadable": ("a.c", _c('o = rsa_sign_oid(h, k);'), 2, "RSA", N),
    "wrap_envelope_java": ("A.java", _java("byte[] b = wrapRsaPrivateKey(asn1);"), 3, "RSA", M),
    "wrap_envelope_java_twin_unreadable": ("A.java", _java("byte[] b = rsaWrap(contentKey, wrappingKey);"), 3, "RSA", N),
    "jwk_go": ("a.go", _go("jwk, err := fromRsaPublicKey(key)"), 4, "RSA", M),
    "jwk_go_twin": ("a.go", _go("k, err := x509.ParsePKCS1PrivateKey(der) // RSA\n\t_, _ = rsa.SignPSS(rand.Reader, k, h, d, nil)"), 5, "RSA", U),
    "own_table_go": ("a.go", _go('a := jwa.NewSignatureAlgorithm("ES256")'), 4, "ECDSA", N),
    "own_table_go_twin": ("a.go", _go('a := jwt.New(jwt.SigningMethodES256)'), 4, "ECDSA", U),
    "seckey_check_c": ("a.c", _c('ok = secp256k1_ec_seckey_verify(ctx, k);', EC_C), 2, "ECDSA", N),
    "seckey_check_c_twin": ("a.c", _c('ok = EC_KEY_generate_key(k);', EC_C), 2, "EC", U),
    "opens_a_list_c": ("a.c", "RSA_LIST_BEGIN(names)\n" + RSA_C, 1, "RSA", N),
    "opens_a_list_c_twin": ("a.c", _c("RSA_SIGN(ctx, digest, sig, key);"), 2, "RSA", U),
    "close_c": ("a.c", _c('rsa_key_close(k);'), 2, "RSA", M),
    "close_c_twin_unreadable": ("a.c", _c('rsa_key_generate(k);'), 2, "RSA", N),
    # -- a name for a call, a record, a table of names --------------------------------------------
    "macro_renames_c": ("a.h", "#define rsa_new(a, b) lib_rsa_new(a, b)\n", 1, "RSA", M),
    "macro_renames_c_twin_unreadable": ("a.h", "#define rsa_new(a) lib_rsa_generate(a, 2048, 65537)\n", 1, "RSA", N),
    "enum_table_c": ("a.c", 'ENUM_BEGIN(auth_names, AUTH_RSA, AUTH_DSS, "RSA signature", "DSS signature");\n' + RSA_C, 1, "RSA", M),
    "enum_table_c_twin": ("a.c", _c('k = EVP_PKEY_CTX_new_from_name(0, "RSA", 0);'), 2, "RSA", U),
    "record_c": ("a.c", "static const struct suite suites[] = {\n    { TLS_RSA_WITH_RC4_128_SHA, 16, 20, 1 },\n    { TLS_NULL, 0, 0, 0 },\n};\n", 2, "RSA", N),
    "record_c_twin": ("a.c", 'int f(void) {\n    return SSL_CTX_set_cipher_list(ctx, "RC4-SHA");\n}\n', 2, "RC4", U),
    "member_of_a_table_c": ("a.c", _c('n = el[KEYEL_RSA_N].len;'), 2, "RSA", M),
    "member_of_a_table_c_twin": ("a.c", _c('n = RSA_private_encrypt(l, d, s, r, RSA_PKCS1_PADDING);'), 2, "RSA", U),
    "message_number_c": ("a.c", _c('packet_send(SSH2_MSG_KEX_ECDH_INIT);'), 2, "ECDH", M),
    "message_number_c_twin_unreadable": ("a.c", _c('ssh_ecdh_init(session);'), 2, "ECDH", N),
    "size_c": ("a.c", "static unsigned char k[crypto_sign_ed25519_BYTES];\n", 1, "Ed25519", M),
    "size_c_twin": ("a.c", _c("crypto_sign_ed25519_detached(s, 0, m, n, sk);"), 2, "Ed25519", U),
    # -- the type of an object, a cast, an import --------------------------------------------------
    "cast_cpp": ("a.cpp", _c("auto *m = dynamic_cast<const RsaMaterial *>(sig);"), 2, "RSA", M),
    "cast_cpp_twin": ("a.cpp", _c("auto m = std::make_unique<RsaPrivateKey>(sig);"), 2, "RSA", U),
    "made_part_cpp": ("a.cpp", _c("auto m = std::make_unique<RsaMessage>(sig);"), 2, "RSA", N),
    "new_part_java": ("A.java", _java("Object o = new RsaKeyRequest(x);"), 3, "RSA", N),
    "new_part_java_twin": ("A.java", _java("Object o = new RSAPrivateKeySpec(n, d);"), 3, "RSA", U),
    "new_go": ("a.go", _go("k := new(dsa.PrivateKey)"), 4, "DSA", N),
    "new_go_twin": ("a.go", _go("err := dsa.GenerateKey(k, rand.Reader)"), 4, "DSA", U),
    # The import whose call is read has no row of its own (0.63.0, W9): the function is handed on here.
    "import_go": ("a.go", 'package a\n\nimport ec "crypto/ecdsa"\n\nfunc f() { g(ec.SignASN1) }\n', 3, "ECDSA", M),
    "import_go_twin": ("a.go", 'package a\n\nimport ec "crypto/ecdsa"\n\nfunc f() { ec.SignASN1(rand.Reader, k, ecdsa.Hash(h)) }\n\nvar k, _ = ecdsa.GenerateKey(c, r)\n', 7, "ECDSA", U),
    "turbofish_rs_unreadable": ("a.rs", "fn f() {\n    let p = Groth16::<Bls12_381>::prove(&pk, c, rng);\n}\n", 2, "Pairing", N),
    "turbofish_rs_twin": ("a.rs", "fn f(p: Proof<Bls12_381>) -> u8 {\n    0\n}\n", 1, "Pairing", M),
    "carried_c": ("a.c", _c("loc = crypto->curve25519_pubkey;"), 2, "X25519", N),
    "carried_c_twin": ("a.c", _c("rc = crypto_scalarmult_curve25519(q, n, crypto->curve25519_pubkey);"), 2, "X25519", U),
    "ruby_no_brackets": ("a.rb", "def f(b)\n  d = OpenSSL::Digest::SHA1.new\nend\n", 2, "SHA1", U),
    "digest_by_name_c": ("a.c", _c('EVP_DigestInit(ctx, EVP_get_digestbyname("sha1"));'), 2, "SHA1", U),
    "digest_by_name_c_twin": ("a.c", _c('EVP_PKEY_get0_RSA(k);'), 2, "RSA", M),
    # -- a constant and who reads it -----------------------------------------------------------------
    "only_compared_c": ("a.c", '#define KEX_NAME "ecdh-sha2-nistp256"\nint f(const char *n) {\n    if (!strcmp(n, KEX_NAME)) return g(n);\n}\n' + RSA_C, 1, "ECDH", N),
    "only_answered_c": ("a.c", '#define KEX_NAME "ecdh-sha2-nistp256"\nint f(const char *n) {\n    return strcmp(n, KEX_NAME) == 0;\n}\n' + RSA_C, 1, "ECDH", N),
    "only_compared_c_twin": ("a.c", '#define SIGN_HASH "md5"\nint f(void) {\n    return EVP_get_digestbyname(SIGN_HASH) != 0;\n}\n' + RSA_C, 1, "MD5", U),
    "preferred_py": ("a.py", '_preferred_kex = ("ecdh-sha2-nistp256",)\n', 1, "ECDH", N),
    "preferred_py_twin": ("a.py", 'import asyncssh\nconn = connect(host, kex=["ecdh-sha2-nistp256"])\n', 2, "ECDH", U),
    # -- a setting ------------------------------------------------------------------------------------
    "zone_signature": ("example.zone", "example.com. 3600 IN RRSIG A RSASHA1 2 3600 20300101000000 20200101000000 1 example.com. AbCdEf==\n", 1, "RSA", U),
    "proposals_conf": ("swanctl.conf", "connections {\n  a {\n    proposals = aes128-sha256-modp2048\n  }\n}\n", 3, "DH", U),
    "ruby_no_brackets_twin": ("a.rb", "def f(b)\n  b.is_a?(OpenSSL::Digest::SHA1)\nend\n", 2, "SHA1", N),
    "zone_signature_twin": ("example.zone", "example.com. 3600 IN DS 6109 8 2 CF017A68F34CCC1A4F72FB998385A5E9EEB60CFD9FF8043AB6E6B4F9495A4A6F\n", 1, "RSA", N),
    "proposals_conf_twin": ("swanctl.conf", "connections {\n  a {\n    comment = aes128-sha256-modp2048\n  }\n}\n", 3, "DH", M),
    "case_brackets_php": ("a.php", "<?php\nswitch ($t) {\n    case ('ssh-rsa'):\n        return 1;\n}\n", 3, "RSA", M),
    "case_brackets_php_twin": ("a.php", "<?php\nuse phpseclib3\\Crypt\\RSA;\n$k = RSA::createKey(2048);\n", 3, "RSA", U),
}


def write(root: Path) -> None:
    for name, (file, text, *_) in CASES.items():
        path = root / name / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def rows(root: Path) -> dict[str, list[dict]]:
    """name -> the rows of the line and family looked at, each case scanned alone."""
    from qrp_mcp.scan import scan_directory
    out = {}
    for name, (file, _, line, family, _) in CASES.items():
        evidence = scan_directory(root / name)["evidence"]
        out[name] = [r for rs in evidence.values() for r in rs
                     if r.get("path") == file and r.get("line") == line and r.get("algorithm") == family]
    return out


def answers(root: Path) -> dict[str, dict]:
    """The fixture: each case with the Python engine's answers, for the Rust twin."""
    write(root)
    got = rows(root)
    return {name: {"file": file, "text": text, "line": line, "family": family, "use": want,
                   "rows": [[r["use"], r["use_reason"]] for r in got[name]]}
            for name, (file, text, line, family, want) in CASES.items()}


if __name__ == "__main__":
    import sys
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        FIXTURE.write_text(json.dumps(answers(Path(folder)), indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
