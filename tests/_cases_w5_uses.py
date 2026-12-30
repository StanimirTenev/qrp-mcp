"""Uses that name no algorithm on their own line, and uses once taken for a mention: `handed.py`, `libcalls.py`.

name -> (files, path, line, family, what): "use" for a row that is a use and an occurrence, "none" for no row of
that family on that line, "not_use" for a mention,
"open" for one whose use is not established. `python tests/_cases_w5_uses.py` writes the fixture
of the Rust twin with the Python engine's answers."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w5_uses.json"
U, O, X, N = "use", "none", "not_use", "open"


def _one(file, text, line, family, what):
    return ({file: text}, file, line, family, what)


ED = "use ed25519_dalek::{Signature, Signer, SigningKey};\n\npub fn f(m: &[u8]) {\n    %s;\n}\n"
P256 = "use p256::%s;\n\npub fn f(m: &[u8], q: &Q) {\n    %s;\n}\n"
X255 = "use x25519_dalek::{EphemeralSecret, PublicKey};\n\npub fn f(peer: &PublicKey) {\n    let a = %s;\n    let s = a.diffie_hellman(peer);\n}\n"
X448 = "use x448::Secret;\n\npub fn f(q: &Q) {\n    let b = Secret::new(&mut rng);\n    let t = b.as_diffie_hellman(q);\n}\n"
RSA_RS = "use rsa::pkcs1v15::{SigningKey, VerifyingKey};\n\npub fn f(m: &[u8]) {\n    let k = SigningKey::<H>::new(key);\n    let s = k.sign(m);\n}\n"
NACL = "from nacl.signing import SigningKey as SK\n\ndef f(m):\n    return %s\n"
GO = "package a\n\nimport (\n\t%s\n)\n\nfunc f() {\n\t%s\n}\n"
C = "#include <openssl/evp.h>\n\n%s\n\nint f(void) {\n    %s;\n}\n"
MD = "return EVP_Digest(m, n, out, &len, %s, NULL)"
JDIS = ("import java.security.MessageDigest;\n\npublic class A {\n    enum Algo {\n        FAST(\"MD5\");\n        final String jca;\n"
        "        Algo(String jca) { this.jca = jca; }\n    }\n    byte[] f(Algo a) throws Exception {\n        return MessageDigest.getInstance(%s).digest(m);\n"
        "    }\n    void g() { f(%s); }\n}\n")
AUTH0 = "%simport x.Algorithm;\n\npublic class A {\n    void f() {\n        Algorithm a = Algorithm.ECDSA256(pub, priv);\n    }\n}\n"

KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo"
PRIME = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"

STEP2 = {
    "dalek_generate": _one("a.rs", ED % "let k = SigningKey::generate(&mut rng)", 4, "Ed25519", U),
    "dalek_from_bytes": _one("a.rs", ED % "let k = SigningKey::from_bytes(&seed)", 4, "Ed25519", U),
    "dalek_another_type": _one("a.rs", (ED % "let k = SigningKey::generate(&mut rng)").replace("ed25519_dalek", "mycrate"), 4, "Ed25519", O),
    "p256_random": _one("a.rs", P256 % ("ecdsa::{signature::Signer, Signature, SigningKey}", "let k = SigningKey::random(&mut rng)"), 4, "ECDSA", U),
    "p256_nested": _one("a.rs", P256 % ("{ecdsa::{SigningKey as Key}, ecdh}", "let k = Key::random(&mut rng)"), 4, "ECDSA", U),
    "p256_nested_other": _one("a.rs", P256 % ("{elliptic_curve::{SigningKey as Key}, ecdh}", "let k = Key::random(&mut rng)"), 4, "ECDSA", U),
    "p256_ecdh": _one("a.rs", P256 % ("ecdh::EphemeralSecret", "let k = EphemeralSecret::random(&mut rng)"), 4, "ECDH", U),
    "x25519_random": _one("a.rs", X255 % "EphemeralSecret::random_from_rng(OsRng)", 4, "X25519", U),
    "x25519_agree": _one("a.rs", X255 % "EphemeralSecret::random_from_rng(OsRng)", 5, "X25519", U),
    "x25519_not_its": _one("a.rs", X255 % "other()", 5, "X25519", O),
    "x448_new": _one("a.rs", X448, 4, "X448", U),
    "x448_agree": _one("a.rs", X448, 5, "X448", U),
    "rsa_rs_new": _one("a.rs", RSA_RS, 4, "RSA", U),
    "rsa_rs_sign": _one("a.rs", RSA_RS, 5, "RSA", U),
    "nacl_alias": _one("a.py", NACL % "SK.generate().sign(m)", 4, "Ed25519", U),
    "nacl_alias_other": _one("a.py", (NACL % "SK.generate().sign(m)").replace("nacl.signing", "mylib"), 4, "Ed25519", O),
    "nacl_key_from_bytes": _one("a.py", "from nacl.public import PrivateKey\n\nk1 = PrivateKey(b'0' * crypto_box_SECRETKEYBYTES)\n", 3, "X25519", U),
    "nacl_box": _one("a.py", "from nacl.public import PrivateKey as PK, Box\n\nk = PK.generate()\n", 3, "X25519", U),
    "go_dot": _one("a.go", GO % ('. "crypto/md5"', 'x := Sum([]byte("a"))'), 8, "MD5", U),
    "go_dot_method": _one("a.go", GO % ('. "crypto/md5"', 'x := h.Sum(nil)'), 8, "MD5", O),
    "go_dot_other": _one("a.go", GO % ('. "example.org/sum"', 'x := Sum([]byte("a"))'), 8, "MD5", O),
    "go_box": _one("a.go", GO % ('"golang.org/x/crypto/nacl/box"', "out := box.Seal(nil, m, &n, pub, priv)"), 8, "X25519", U),
    "go_dcrec": _one("a.go", GO % ('"github.com/decred/dcrd/dcrec/secp256k1/v4"', "k, _ := secp256k1.GeneratePrivateKey()"), 8, "ECDSA", U),
}

STEP3 = {
    "a_row_has_its_owner": ({"a.c": C % ("#define DIGEST EVP_sha1()", MD % "DIGEST"), "CODEOWNERS": "* @someone\n"}, "a.c", 6, "SHA1", U),
    "c_macro": _one("a.c", C % ("#define DIGEST EVP_sha1()", MD % "DIGEST"), 6, "SHA1", U),
    "c_macro_not_handed": _one("a.c", C % ("#define DIGEST EVP_sha1()", "log_it(DIGEST)"), 6, "SHA1", O),
    "c_macro_given_twice": _one("a.c", C % ("#define DIGEST EVP_sha1()\n#define DIGEST EVP_sha256()", MD % "DIGEST"), 7, "SHA1", O),
    "c_macro_to_a_helper": _one("a.c", C % ("#define DIGEST EVP_sha1()", MD % "pick(DIGEST)"), 6, "SHA1", O),
    "c_string": _one("a.c", C % ('static const char *KEM_NAME = "ML-KEM-768";', "OQS_KEM *k = OQS_KEM_new(KEM_NAME)"), 6, "ML-KEM", U),
    "c_string_other": _one("a.c", C % ('static const char *KEM_NAME = "ML-KEM-768";', "OQS_KEM *k = OQS_KEM_new(OTHER_NAME)"), 6, "ML-KEM", O),
    "c_byname": _one("a.c", C % ('static const char NAME[] = "MD5";', "md = EVP_get_digestbyname(NAME)"), 6, "MD5", U),
    "c_pointer": _one("a.c", C % ("static const md_fn pick = EVP_md5;", "return EVP_DigestInit_ex(c, pick(), NULL)"), 6, "MD5", U),
    "c_pointer_printed": _one("a.c", C % ("static const md_fn pick = EVP_md5;", "return describe(c, pick(), NULL)"), 6, "MD5", O),
    "c_field": _one("a.c", C % ("static struct conf conf = {\n    .cipher = EVP_des_ede3_cbc,\n};", "return EVP_EncryptInit_ex(c, conf.cipher(), NULL, k, iv)"), 8, "3DES", U),
    "c_field_set_again": _one("a.c", C % ("static struct conf conf = {\n    .cipher = EVP_des_ede3_cbc,\n};", "conf.cipher = x; return EVP_EncryptInit_ex(c, conf.cipher(), NULL, k, iv)"), 8, "3DES", O),
    "c_mbed": _one("a.c", C % ("#define HASH_ALG MBEDTLS_MD_SHA1", "i = mbedtls_md_info_from_type(HASH_ALG)"), 6, "SHA1", U),
    "c_keytype": _one("a.c", C % ("#define KEX EVP_PKEY_X448", "c = EVP_PKEY_CTX_new_id(KEX, NULL)"), 6, "X448", U),
    "c_length_macro": _one("a.c", C % ('#define ML_KEM_NAME_LEN sizeof("ML-KEM-768")', "OQS_KEM *k = OQS_KEM_new(ML_KEM_NAME_LEN)"), 6, "ML-KEM", N),
    "c_other_file": ({"a.h": "#define FILE_DIGEST EVP_sha1()\n", "b.c": '#include "a.h"\nint f(void) {\n    ' + MD % "FILE_DIGEST" + ";\n}\n"}, "b.c", 3, "SHA1", U),
    "c_other_file_two": ({"a.h": "#define FILE_DIGEST EVP_sha1()\n", "c.h": "#define FILE_DIGEST EVP_sha256()\n", "b.c": '#include "a.h"\nint f(void) {\n    ' + MD % "FILE_DIGEST" + ";\n}\n"}, "b.c", 3, "SHA1", O),
    "java_enum": _one("A.java", JDIS % ("a.jca", "Algo.FAST"), 10, "MD5", U),
    "java_enum_unnamed": _one("A.java", JDIS % ("a.jca", "null"), 10, "MD5", O),
    "java_enum_other_field": _one("A.java", JDIS % ("a.label", "Algo.FAST"), 10, "MD5", O),
    "java_constant": _one("A.java", 'class A {\n    static final String NAME = "MD5";\n    void f() {\n        MessageDigest.getInstance(NAME);\n    }\n}\n', 4, "MD5", U),
    "java_constant_printed": _one("A.java", 'class A {\n    static final String NAME = "MD5";\n    void f() {\n        log.info(NAME);\n    }\n}\n', 4, "MD5", O),
    "jwt_py": _one("a.py", 'import jwt\n\nALG = "RS256"\n\ndef f(c, k):\n    return jwt.encode(c, k, algorithm=ALG)\n', 6, "RSA", U),
    "jwt_py_list": _one("a.py", 'import jwt\n\nALG = "ES256"\n\ndef f(c, k):\n    return jwt.decode(c, k, algorithms=[ALG])\n', 6, "ECDSA", U),
    "jwt_py_other_scope": _one("a.py", 'import jwt\n\ndef g():\n    alg = "ES256"\n\ndef f(c, k, alg):\n    return jwt.decode(c, k, algorithms=[alg])\n', 7, "ECDSA", O),
    "jwt_py_other_object": _one("a.py", 'import jwt\n\nALG = "RS256"\n\ndef f(c, k):\n    return codec.encode(c, k, algorithm=ALG)\n', 6, "RSA", U),  # what took the constant (W20)
    "jwt_rb": _one("a.rb", "require 'jwt'\n\nclass B\n  ALGORITHM = 'ES256'.freeze\n\n  def f(c, k)\n    JWT.encode(c, k, ALGORITHM)\n  end\nend\n", 7, "ECDSA", U),
    "jwt_rb_other": _one("a.rb", "require 'jwt'\n\nclass B\n  ALGORITHM = 'ES256'.freeze\n\n  def f(c, k)\n    puts(ALGORITHM)\n  end\nend\n", 7, "ECDSA", O),
    "jwt_rs": _one("a.rs", "use jsonwebtoken::{Algorithm, Validation};\n\nconst POLICY: Algorithm = Algorithm::RS256;\n\nfn f() {\n    let v = Validation::new(POLICY);\n}\n", 6, "RSA", U),
    "jwt_rs_other_crate": _one("a.rs", "use mycrate::{Algorithm, Validation};\n\nconst POLICY: Algorithm = Algorithm::RS256;\n\nfn f() {\n    let v = Validation::new(POLICY);\n}\n", 6, "RSA", O),
}

STEP4 = {
    "auth0": _one("A.java", AUTH0 % "import com.auth0.jwt.JWT;\n", 6, "ECDSA", U),
    "nid": _one("a.c", C % ("", "md = EVP_get_digestbynid(NID_sha1)"), 6, "SHA1", U),
    "nid_compared": _one("a.c", C % ("", "if (type == NID_sha1) return 1"), 6, "SHA1", X),
    "nid_printed": _one("a.c", C % ("", "s = OBJ_nid2ln(NID_sha1)"), 6, "SHA1", N),
    "wolf_mlkem": _one("a.c", C % ("", "return wolfSSL_UseKeyShare(ssl, WOLFSSL_X25519MLKEM768)"), 6, "ML-KEM", U),
    "wolf_x25519": _one("a.c", C % ("", "return wolfSSL_UseKeyShare(ssl, WOLFSSL_X25519MLKEM768)"), 6, "X25519", U),
    "wolf_groups_list": _one("a.c", C % ("", 'return wolfSSL_CTX_set1_groups_list(ctx, "X25519MLKEM768")'), 6, "ML-KEM", U),
    "wolf_group_by_int": _one("a.c", C % ("", "return wolfSSL_CTX_UseSupportedCurve(ctx, WOLFSSL_X25519MLKEM768)"), 6, "ML-KEM", U),
    "key_pem_in_a_string": _one("a.h", "static const char PIN[] =\n    \"-----BEGIN PUBLIC KEY-----\\n\"\n    \"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt\\n\"\n    \"6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==\\n\"\n    \"-----END PUBLIC KEY-----\\n\";\n", 2, "EC", N),
    "key_pem_shortened": _one("a.py", 'PIN = """-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----"""\n' % KEY, 1, "RSA", N),
    "key_pem_no_key": _one("a.py", 'PIN = """-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----"""\n' % ("QUJD" * 16), 1, "RSA", O),
    "key_ssh_in_a_string": _one("a.h", 'static const char *const PIN =\n    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7u1SU1LfVLPHCozMxH2Mo";\n', 2, "RSA", N),
    "key_ssh_only_said": _one("a.h", 'static const char *const PIN =\n    "uses the ssh-rsa host key";\n', 2, "RSA", X),
    "number_in_a_message": _one("a.js", "const e = 'the ssh-rsa key 48c264cdd57d3c24d79990b0f865674eb62a0f9018277a95011b41bfc193b831 is not known';\n", 1, "RSA", X),
    "key_in_a_comment": _one("a.h", "/* ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7u1SU1LfVLPHCozMxH2Mo */\nint f(void);\n", 1, "RSA", X),
    "prime_in_a_string": _one("a.go", 'package a\n\nconst modp2048Prime = "%s"\n' % PRIME, 3, "DH", N),
    "prime_in_a_string_short": _one("a.go", 'package a\n\nconst modp2048Prime = "a prime"\n', 3, "DH", X),
    "wolf_named": _one("a.c", C % ("", "return group_name(WOLFSSL_X25519MLKEM768)"), 6, "ML-KEM", X),
}
CASES = {**STEP2, **STEP3, **STEP4}


def write(root: Path) -> None:
    for name, (files, *_) in CASES.items():
        for file, text in files.items():
            path = root / name / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")


def rows(root: Path) -> dict[str, list[dict]]:
    from qrp_mcp.scan import scan_directory
    out = {}
    for name, (_, file, line, family, _) in CASES.items():
        evidence = scan_directory(root / name)["evidence"]
        out[name] = [r for rs in evidence.values() for r in rs
                     if r.get("path") == file and r.get("line") == line and r.get("algorithm") == family]
    return out


def said(rows: list[dict]) -> str:
    uses = {r["use"] for r in rows}
    return U if U in uses else N if "not_established" in uses else X if rows else O


if __name__ == "__main__":
    import sys
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        write(Path(folder))
        got = rows(Path(folder))
    FIXTURE.write_text(json.dumps({n: {"files": c[0], "path": c[1], "line": c[2], "family": c[3],
                                       "rows": [[r["use"], r["use_reason"]] for r in got[n]]} for n, c in CASES.items()},
                                  indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
