"""W23: what W22 left open on the public-key rows. CASES: item/name -> (file, text, the line by a piece of it, family or `key` for
the row of embedded_keys, [use, reason]). Every shape stands beside a twin (`..._twin`) that keeps its label. The shapes are those of the
languages' grammars and of the products' documentation; no text is copied from a project that was measured.
`python tests/_cases_w23.py` prints what this checkout answers; `... fixture` writes the Rust twin's fixture."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import _cases_w22 as w22

FIXTURE = w22.ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w23_open.json"
DECLARED, REFUSED, BUILT, OPEN = (["mention", "declaration"], ["not_established", "expected_to_be_refused"], ["not_established", "only_built"],
                                  ["not_established", "no_operation_seen"])
CALL, KEPT, ARG, OPT = ["use", "operation"], ["use", "key_material"], ["use", "argument_of_an_operation"], ["use", "option"]
_KEY = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgevZzL1gdAFr88hb2
OF/2NxApJCzGCEDdfSp6VQO30hyhRANCAAQRWz+jn65BtOMvdyHKcvjBeBSDZH2r
1RTwjmYSi9R/zpBnuQ4EiMnCqfMPWiZqB4QdbAd0E7oH50VpuZ1P087G
-----END PRIVATE KEY-----"""
_IN = _KEY.replace("\n", "\\n")
_RNG = "int (*f_rng)(void *, unsigned char *, size_t), void *p_rng"
_PY = "import jwt\nimport pytest\n\n\ndef test_it():\n"
_JS = "const { generateKeyPairSync } = require('crypto');\n"
_WG = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nListenPort = 51820\n"

CASES: dict[str, tuple[str, str, str, str, list[str]]] = {
    "1/c_one_line": ("a.h", f"int mbedtls_ecp_gen_key(mbedtls_ecp_group_id grp_id, mbedtls_ecp_keypair *key, {_RNG});\n", "gen_key", "EC", DECLARED),
    "1/c_lines": ("b.h", f"int mbedtls_ecp_gen_key(mbedtls_ecp_group_id grp_id,\n                        mbedtls_ecp_keypair *key,\n                        {_RNG});\n", "gen_key", "EC", DECLARED),
    "1/c_attribute": ("c.h", f"extern \"C\" {{\nint mbedtls_ecp_gen_key(mbedtls_ecp_group_id g, mbedtls_ecp_keypair *key,\n    {_RNG}) __attribute__((nonnull(2)));\n}}\n", "gen_key", "EC", DECLARED),
    "1/c_second_line": ("d.h", "int RSA_sign(int type, const unsigned char *m, unsigned int m_len,\n             unsigned char *sigret, unsigned int *siglen, RSA *rsa);\n", "sigret", "RSA", DECLARED),
    "1/swift_protocol": ("P.swift", "import CryptoKit\nprotocol P {\n    init(p256Key: P256.Signing.PrivateKey)\n}\n", "init(", "ECDSA", DECLARED),
    "1/c_call_twin": ("e.c", "int f(void)\n{\n    mbedtls_ecp_gen_key(grp_id,\n                        key,\n                        f_rng, p_rng);\n    return 0;\n}\n", "gen_key", "EC", CALL),
    "1/c_returned_twin": ("f.c", f"int gen(mbedtls_ecp_keypair *key, {_RNG})\n{{\n    return mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, key,\n                               f_rng, p_rng);\n}}\n", "return", "EC", ARG),
    "1/swift_call_twin": ("Q.swift", "import CryptoKit\nstruct P {\n    func f() { let k = P256.Signing.PrivateKey() }\n}\n", "func f", "ECDSA", CALL),
    "2/asn1_encoded": ("a.py", "import asn1tools\nx509 = asn1tools.compile_files('x509.asn')\nder = x509.encode('PublicKeyInfo', {'algorithm': {'algorithm': '1.2.840.113549.1.1.1'}, 'publicKey': (rsa_key, len(rsa_key) * 8)})\n", "x509.encode", "RSA", BUILT),
    "2/asn1_twin": ("c.py", "import asn1tools\nx509 = asn1tools.compile_files('x509.asn')\nder = x509.encode('PublicKeyInfo', {'publicKey': rsa.generate_private_key(65537, 2048)})\n", "x509.encode", "RSA", ["not_established", "unknown_function"]),
    "2/other_encoder_twin": ("d.py", "import tokens\nt = tokens.encode('Header', {'alg': jwt.encode({'a': 1}, key, algorithm='RS256')})\n", "tokens.encode", "RSA", OPT),
    "2/other_library_twin": ("f.py", "import josekit\nt = josekit.encode('header', {'alg': 'RS256'}, key)\n", "josekit.encode", "RSA", OPT),
    "2/jwt_twin": ("b.py", "import jwt\n\nt = jwt.encode({'a': 1}, key, algorithm='RS256')\n", "jwt.encode", "RSA", OPT),
    "2/frost_package": ("a.rs", "use frost_ed25519 as frost;\n\nfn f() {\n    let p = frost_ed25519::SigningPackage::new(commitments, message);\n}\n", "SigningPackage", "Ed25519", BUILT),
    "3/py_raises": ("test_a.py", _PY + "    with pytest.raises(ValueError):\n        jwt.encode({}, None, algorithm='RS256')\n    assert True\n", "jwt.encode", "RSA", REFUSED),
    "3/py_two_statements_twin": ("test_b.py", _PY + "    with pytest.raises(ValueError):\n        token = jwt.encode({}, key, algorithm='RS256')\n        use(token)\n", "jwt.encode", "RSA", OPT),
    "3/py_behind_twin": ("test_c.py", _PY + "    with pytest.raises(ValueError):\n        f()\n    jwt.encode({}, key, algorithm='RS256')\n", "jwt.encode", "RSA", OPT),
    "3/py_among_the_arguments_twin": ("test_d.py", _PY + "    with pytest.raises(ValueError):\n        store(jwt.encode({}, key, algorithm='RS256'))\n", "jwt.encode", "RSA", OPT),
    "3/py_verified_twin": ("test_e.py", "import jwt\nimport pytest\n\n\ndef test_it():\n    with pytest.raises(jwt.InvalidSignatureError):\n        jwt.decode(token, key, algorithms=['RS256'])\n", "jwt.decode", "RSA", OPT),
    "3/py_wrong_algorithm": ("test_f.py", "import jwt\nimport pytest\n\n\ndef test_it():\n    with pytest.raises(jwt.InvalidAlgorithmError):\n        jwt.decode(token, key, algorithms=['RS256'])\n", "jwt.decode", "RSA", REFUSED),
    "3/py_unittest": ("test_g.py", "import jwt\n\n\nclass T(TestCase):\n    def test_it(self):\n        self.assertRaises(TypeError, lambda: jwt.encode({}, None, algorithm='RS256'))\n", "jwt.encode", "RSA", REFUSED),
    "3/js_throws": ("a.test.js", _JS + "test('x', () => {\n  expect(() => generateKeyPairSync('rsa', { modulusLength: 1 })).toThrow();\n});\n", "expect(", "RSA", REFUSED),
    "3/js_does_not_throw_twin": ("b.test.js", _JS + "test('x', () => {\n  expect(() => generateKeyPairSync('rsa', { modulusLength: 2048 })).not.toThrow();\n});\n", "expect(", "RSA", ARG),
    "3/js_block": ("d.test.js", _JS + "test('x', () => {\n  expect(() => {\n    generateKeyPairSync('rsa', { modulusLength: 1 });\n  }).toThrow();\n});\n", "generateKeyPairSync('rsa'", "RSA", REFUSED),
    "3/js_block_of_two_twin": ("e.test.js", _JS + "test('x', () => {\n  expect(() => {\n    const k = generateKeyPairSync('rsa', { modulusLength: 2048 });\n    use(k);\n  }).toThrow();\n});\n", "generateKeyPairSync('rsa'", "RSA", ARG),
    "3/js_rejects": ("c.test.js", "const jwt = require('jsonwebtoken');\ntest('x', async () => {\n  await expect(jwt.sign({}, null, { algorithm: 'RS256' })).rejects.toThrow('no key');\n});\n", "expect(", "RSA", REFUSED),
    "3/java_throws": ("ATest.java", "class ATest {\n  void t() {\n    assertThrows(NoSuchAlgorithmException.class, () -> KeyPairGenerator.getInstance(\"RSA\"));\n  }\n}\n", "assertThrows", "RSA", REFUSED),
    "3/java_twin": ("BTest.java", "class BTest {\n  void t() {\n    assertNotNull(KeyPairGenerator.getInstance(\"RSA\"));\n  }\n}\n", "assertNotNull", "RSA", ARG),
    "3/cs_throws": ("ATests.cs", "class ATests {\n  void T() {\n    Assert.Throws<CryptographicException>(() => RSA.Create(1));\n  }\n}\n", "Assert.Throws", "RSA", REFUSED),
    "3/swift_throws": ("ATests.swift", "import CryptoKit\nfunc testX() {\n    XCTAssertThrowsError(try P256.Signing.PrivateKey(rawRepresentation: Data()))\n}\n", "XCTAssert", "ECDSA", REFUSED),
    "3/rs_should_panic": ("a.rs", "use rsa::RsaPrivateKey;\n\n#[test]\n#[should_panic]\nfn t() {\n    let mut rng = rng();\n    RsaPrivateKey::new(&mut rng, 1).unwrap();\n}\n", "RsaPrivateKey::new", "RSA", REFUSED),
    "3/rs_twin": ("b.rs", "use rsa::RsaPrivateKey;\n\n#[test]\nfn t() {\n    let mut rng = rng();\n    RsaPrivateKey::new(&mut rng, 2048).unwrap();\n}\n", "RsaPrivateKey::new", "RSA", CALL),
    "4/frost_taproot": ("bench.rs", "fn b(c: &mut C) {\n    frost_core::benches::bench_sign::<Secp256K1Sha256TR, _>(c, \"secp256k1\", &mut rng);\n}\n", "bench_sign", "Schnorr", ["not_established", "argument"]),
    "4/schnorr_bytes": ("a.rs", "fn w() {\n    let sig = secp256k1::schnorr::Signature::from_byte_array(bytes);\n}\n", "schnorr::Signature", "Schnorr", ["not_established", "library_bytes"]),
    "4/xonly_twin": ("a.c", "int work(void)\n{\n    ok = secp256k1_xonly_pubkey_from_pubkey(ctx, &x, &p, pk);\n    return 1;\n}\n", "xonly_pubkey", "Schnorr", ["not_established", "not_settled"]),
    "4/noble": ("a.js", "import { secp256k1 } from '@noble/secp256k1';\nconst ok = secp256k1.schnorr.verify(sig, msg, pub);\n", "schnorr.verify", "ECDSA", ["mention", "wrong_family"]),
    "4/noble_twin": ("b.js", "import { secp256k1 } from '@noble/secp256k1';\nconst ok = secp256k1.verify(sig, msg, pub);\n", "secp256k1.verify", "ECDSA", CALL),
    "5a/saml_json": ("advanced_settings.json", '{\n  "security": {\n    "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"\n  }\n}\n', "signatureAlgorithm", "RSA", ["use", "setting"]),
    "5a/saml_json_twin": ("record.json", '{\n  "answer": {\n    "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"\n  }\n}\n', "signatureAlgorithm", "RSA", OPEN),
    "5a/saml_php": ("advanced_settings.php", "<?php\n$advancedSettings = array(\n    'security' => array(\n        'signatureAlgorithm' => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',\n    ),\n);\n", "signatureAlgorithm", "RSA", OPT),
    "5a/mp_jwt": ("META-INF/microprofile-config.properties", "mp.jwt.verify.issuer=a\nmp.jwt.verify.publickey.algorithm=ES256\n", "publickey.algorithm", "ECDSA", ["use", "setting"]),
    "5a/mp_jwt_twin": ("META-INF/other.properties", "a.b.algorithm=ES256\n", "algorithm", "ECDSA", OPEN),
    "5a/elasticsearch": ("elasticsearch.yml", "xpack.security.authc.realms.jwt.jwt1:\n  order: 1\n  allowed_signature_algorithms: [RS256]\n", "allowed_sig", "RSA", ["use", "setting"]),
    "5a/authelia": ("configuration.yml", "identity_providers:\n  oidc:\n    jwks:\n      - key_id: a\n        algorithm: 'RS256'\n", "algorithm", "RSA", ["use", "setting"]),
    "5b/wireguard": ("wg0.conf", _WG, "PrivateKey", "key", KEPT),
    "5b/wireguard_twin": ("tests/wg0.conf", _WG, "PrivateKey", "key", OPEN),
    "5b/env": (".env.production", f'SIGNING_KEY="{_IN}"\n', "SIGNING_KEY", "key", KEPT),
    "5b/example_twin": ("examples/a.json", '{\n  "signingKey": "' + _IN + '"\n}\n', "signingKey", "key", OPEN),
    "5b/config": ("config/application.json", '{\n  "signingKey": "' + _IN + '"\n}\n', "signingKey", "key", KEPT),
    "5b/secret": ("deploy/secret.yaml", "apiVersion: v1\nkind: Secret\nstringData:\n  tls.key: |\n    " + _KEY.replace("\n", "\n    ") + "\n", "BEGIN", "key", KEPT),
    "5b/source": ("lib/default.rb", "SECRET_KEY = <<EOS\n" + _KEY + "\nEOS\n", "BEGIN", "key", KEPT),
    "5b/data_twin": ("plans/a.json", '{\n  "client": {"key": "' + _IN + '"}\n}\n', "client", "key", OPEN),
    "5b/certificate_twin": ("config/a.json", '{\n  "x5c": "' + w22._PEM.replace("\n", "\\n") + '"\n}\n', "x5c", "RSA", OPEN),
    "5b/test_data_twin": ("tests/a.json", '{\n  "signingKey": "' + _IN + '"\n}\n', "signingKey", "key", OPEN),
}
OTHERS = {                                                                # the same shapes with a hash or a cipher: nothing is asked
    "hash": ("test_h.py", "import hashlib\nimport pytest\n\n\ndef test_it():\n    with pytest.raises(TypeError):\n        hashlib.md5(1)\n", "md5", "MD5"),
}
# A tree whose only public-key row loses its `use` to doubt must not read as free of classical algorithms.
HEADS = {name: CASES[name] for name in ("2/asn1_encoded", "3/py_raises")}


def answers(root: Path) -> dict:
    from qrp_mcp.scan import scan_directory
    out: dict = {"trees": {}, "heads": {}}
    for n, (name, (path, text, *_)) in enumerate({**CASES, **{f"others/{k}": v for k, v in OTHERS.items()}}.items()):
        doc = scan_directory(w22._tree(root / str(n), {path: text}), symmetric=True)
        rows = [[category, r["path"], r["line"], r.get("algorithm"), r["use"], r["use_reason"], r.get("use_shown_by"), r.get("description")]
                for category, items in doc["evidence"].items() for r in items if r.get("path") and "use" in r]
        out["trees"][name] = {"files": {path: text}, "rows": sorted(rows, key=str)}
        if name in HEADS:
            out["heads"][name] = [doc["summary"]["pqc_readiness"], doc["summary"].get("readiness_not_established")]
    return json.loads(json.dumps(out))


def said(got: dict, name: str) -> list[list[str]]:
    """[use, reason] of the case's rows on its line."""
    path, text, piece, family = (CASES.get(name) or OTHERS[name.split("/")[-1]])[:4]
    line = next(n for n, x in enumerate(text.split("\n"), 1) if piece in x)
    return [r[4:6] for r in got["trees"][name]["rows"] if r[1:3] == [path, line] and (r[0] == "embedded_keys" if family == "key" else r[3] == family and r[0] != "embedded_keys")]


if __name__ == "__main__":
    import tempfile
    os.environ["QRP_ENGINE"] = "python"
    sys.path.insert(0, str(w22.ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        got = answers(Path(folder))
    if sys.argv[1:] == ["fixture"]:
        FIXTURE.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    for name, case in CASES.items():
        rows = said(got, name)
        if not rows or any(r != case[4] for r in rows):
            print("WRONG", name, "want", case[4], "got", rows, [r[:6] for r in got["trees"][name]["rows"]])
    print(got["heads"])
