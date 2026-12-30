"""W18: calls that work with a key where the key decides the algorithm, and documented calls of a known family.

USES and TWINS: name -> (file, text, the line by a piece of it, family; None = not settled by the file). A twin has no
use of a public-key algorithm on that line. `python tests/_cases_w18.py` prints what this checkout answers and differs;
`... fixture` writes the Rust twin's fixture."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w18_keyuse.json"
OPEN = "public-key algorithm not settled by the file"


def php(call: str) -> tuple[str, str]:
    return "a.php", f"<?php\nfunction f($d, $k) {{\n    {call}\n}}\n"


def c(call: str, more: str = "") -> tuple[str, str]:
    return "a.c", f"#include <openssl/evp.h>\n#include <openssl/ssl.h>\n{more}\nint f(void) {{\n  {call}\n  return 1;\n}}\n"


def go(imports: str, call: str, head: str = "func f(b []byte) {") -> tuple[str, str]:
    return "a.go", "package a\n\nimport (\n" + "".join(f"\t{i}\n" for i in imports.split("|")) + f")\n\n{head}\n\t{call}\n}}\n"


def at(case: tuple[str, str], piece: str, family: str | None = None) -> tuple[str, str, str, str]:
    return (*case, piece, family or OPEN)


TLS, JWT = '"crypto/tls"', '"github.com/golang-jwt/jwt/v5"'
JWX = '"github.com/lestrrat-go/jwx/v3/'
USES = {
    # 1. the key decides
    "php_sign": at(php("openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);"), "openssl_sign"),
    "php_sign_root": at(php("return \\openssl_sign($d, $s, $k);"), "openssl_sign"),
    "php_sign_sha1": at(php("openssl_sign($d, $s, load($k), OPENSSL_ALGO_SHA1);"), "openssl_sign"),
    "php_verify": at(php("if (1 !== openssl_verify($d, base64_decode($s), $k, OPENSSL_ALGO_SHA256)) { return; }"), "openssl_verify"),
    "php_encrypt_oaep": at(php("openssl_public_encrypt($d, $e, $k, OPENSSL_PKCS1_OAEP_PADDING);"), "public_encrypt", "RSA"),
    "php_encrypt_default": at(php("openssl_public_encrypt(pack($d, 1), $e, $k);"), "public_encrypt", "RSA"),
    "php_encrypt_variable": at(php("openssl_public_encrypt($d, $e, $k, $padding);"), "public_encrypt"),
    "php_decrypt": at(php("openssl_private_decrypt($d, $o, $k, OPENSSL_PKCS1_PADDING);"), "private_decrypt", "RSA"),
    "php_derive": at(php("$z = openssl_pkey_derive($d, $k, 32);"), "pkey_derive"),
    "php_seal": at(php("openssl_seal($d, $o, $keys, [$k], 'aes-256-cbc', $iv);"), "openssl_seal"),
    "php_lines": at(php("$ok = openssl_sign(\n        $d,\n        $s,\n        $k,\n        OPENSSL_ALGO_SHA256\n    );"), "openssl_sign"),
    "php_load": at(php("$k = openssl_pkey_get_private(file_get_contents($d));"), "get_private"),
    "c_digest_sign": at(c("if (EVP_DigestSign(m, s, &n, d, l) != 1) return 0;"), "EVP_DigestSign("),
    "c_digest_init": at(c("EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, k);"), "SignInit"),
    "c_digest_verify": at(c("return EVP_DigestVerifyFinal(m, s, n);"), "VerifyFinal"),
    "c_derive": at(c("EVP_PKEY_derive(x, o, &n);"), "PKEY_derive"),
    "c_keygen": at(c("EVP_PKEY_keygen(x, &k);"), "PKEY_keygen"),
    "go_signer": at(go('"crypto"|"crypto/rand"', "return s.Sign(rand.Reader, b, crypto.SHA256)", "func f(s crypto.Signer, b []byte) ([]byte, error) {"), "s.Sign"),
    "go_signer_field": at(go('"crypto"|"crypto/rand"', "return t.key.Sign(rand.Reader, b, crypto.SHA256)", "type T struct {\n\tkey crypto.Signer\n}\n\nfunc (t *T) f(b []byte) ([]byte, error) {"), "t.key.Sign"),
    "go_signer_asserted": at(go('"crypto"', "s, ok := k.(crypto.Signer)\n\tsig, err := s.Sign(r, b, crypto.SHA256)", "func f(k any, b []byte) {"), "s.Sign"),
    "node_sign": at(("a.js", "const crypto = require('crypto');\nconst s = crypto.sign(null, data, key);\n"), "crypto.sign"),
    "node_named": at(("a.ts", "import { verify as check, createHash } from 'node:crypto';\nexport const ok = check('sha256', data, key, sig);\n"), "= check("),
    "node_create": at(("a.js", "import crypto from 'crypto';\nconst s = crypto.createSign('SHA256').update(d).sign(key);\n"), "createSign"),
    "node_generate": at(("a.js", "const { generateKeyPairSync } = require('crypto');\nexport const f = (kind) => generateKeyPairSync(kind);\n"), "Sync(kind"),
    "node_load": at(("a.js", "const { createPrivateKey } = require('crypto');\nconst k = createPrivateKey(fs.readFileSync(path));\n"), "createPrivateKey(fs"),
    "ssh2_key": at(("a.js", "const { utils } = require('ssh2');\nconst key = utils.parseKey(data);\nconst s = key.sign(blob);\n"), "key.sign"),
    "ssh2_nested": at(("a.js", "const { Client, utils: { parseKey } } = require('ssh2');\nconst key = parseKey(data);\n"), "= parseKey("),
    "ssh2_fork": at(("a.js", "const { utils } = require('@shop/ssh2');\nconst k = utils.generateKeyPairSync('ed25519');\n"), "Sync", "Ed25519"),
    "ssh2_type": at(("a.js", "const { utils } = require('ssh2');\nutils.generateKeyPair(type, opts, done);\n"), "generateKeyPair"),
    "forge_cert": at(("a.js", "const forge = require('node-forge');\nconst cert = forge.pki.createCertificate();\ncert.sign(keys.privateKey, md);\n"), "cert.sign"),
    "forge_cert_rsa": at(("a.js", "const forge = require('node-forge');\nconst keys = forge.pki.rsa.generateKeyPair(2048);\nconst cert = forge.pki.createCertificate();\ncert.sign(keys.privateKey, md);\n"), "cert.sign", "RSA"),
    "py_sign": at(("a.py", "from cryptography.hazmat.primitives.serialization import load_pem_private_key\n\nkey = load_pem_private_key(data, None)\nsig = key.sign(data)\n"), "key.sign"),
    "py_chain": at(("a.py", "import ssl\n\nctx = ssl.create_default_context()\nctx.load_cert_chain(cert, key)\n"), "load_cert_chain"),
    "py_ecdsa": at(("a.py", "from ecdsa import SigningKey, NIST256p\n\nkey = SigningKey.from_secret_exponent(n, NIST256p)\n"), "from_secret", "ECDSA"),
    "py_ecdsa_file": at(("a.py", "from ecdsa import SigningKey\n\nkey = SigningKey.from_pem(open(path).read())\n"), "from_pem", "ECDSA"),
    "cs_factory": at(("A.cs", "using Org.BouncyCastle.Crypto.Operators;\nclass A {\n  object F(string alg) {\n    return new Asn1SignatureFactory(alg, key);\n  }\n}\n"), "Asn1SignatureFactory("),
    "cs_signer": at(("A.cs", "using Org.BouncyCastle.Security;\nclass A {\n  object F(string alg) {\n    return SignerUtilities.GetSigner(alg);\n  }\n}\n"), "GetSigner"),
    "rb_sign": at(("a.rb", "require 'openssl'\nkey = OpenSSL::PKey.read(File.read(path))\nsig = key.sign(digest, data)\n"), "key.sign"),
    "rb_generate": at(("a.rb", "require 'openssl'\nk = OpenSSL::PKey.generate_key(params)\n"), "generate_key"),
    "swift_sign": at(("a.swift", "import Security\nfunc f(k: SecKey, d: CFData) {\n  let s = SecKeyCreateSignature(k, algorithm, d, &error)\n}\n"), "SecKeyCreateSignature"),
    "swift_agree": at(("a.swift", "import Security\nfunc f(k: SecKey) {\n  let s = SecKeyCopyKeyExchangeResult(k, algorithm, p, q, &error)\n}\n"), "ExchangeResult"),
    "swift_kit": at(("a.swift", "import CryptoKit\nfunc f(s: Data, m: Data) throws -> Data {\n  let key = try Curve25519.Signing.PrivateKey(rawRepresentation: s)\n  return try key.signature(for: m)\n}\n"), "signature(for", "Ed25519"),
    # 2. a key loaded
    "go_pair": at(go(TLS, "c, err := tls.LoadX509KeyPair(cert, key)"), "LoadX509KeyPair"),
    "go_pair_alias": at(go('stls "crypto/tls"', "c, err := stls.LoadX509KeyPair(cert, key)"), "LoadX509KeyPair"),
    "go_pkcs8": at(go('"crypto/x509"', "k, err := x509.ParsePKCS8PrivateKey(b)"), "ParsePKCS8"),
    "c_pem": at(c("k = PEM_read_PrivateKey(fp, NULL, NULL, NULL);"), "PEM_read"),
    "c_tls_file": at(c("SSL_CTX_use_PrivateKey_file(ctx, path, SSL_FILETYPE_PEM);"), "use_PrivateKey"),
    "nginx": at(("site.conf", "server {\n  listen 443 ssl;\n  ssl_certificate /etc/a.crt;\n  ssl_certificate_key /etc/a.key;\n}\n"), "certificate_key"),
    "java_load": at(("A.java", "class A {\n  Object f(String p) {\n    return PemUtil.loadPrivateKey(p);\n  }\n}\n"), "loadPrivateKey"),
    # 3. a token or a JWK, the key decides
    "go_jwt": at(go(JWT, "t, err := jwt.Parse(raw, keys.Find)"), "jwt.Parse"),
    "go_jwx": at(go(JWX + 'jwt"', "t, err := jwt.ParseString(raw, opts...)"), "ParseString"),
    "go_jwx_set": at(go(JWX + 'jwt"', "o := jwt.WithKeySet(set)"), "WithKeySet"),
    "go_jwk": at(go(JWX + 'jwk"', "s, err := jwk.Parse(b)"), "jwk.Parse"),
    # 4. known calls
    "c_uecc": at(c("int ok = uECC_make_key(pub, priv, uECC_secp256r1());"), "uECC_make_key", "EC"),
    "c_groups": at(c("SSL_CTX_set1_groups(ctx, groups, n);"), "set1_groups"),
    "c_dh_auto": at(c("SSL_CTX_set_dh_auto(ctx, 1);"), "set_dh_auto", "DH"),
    "c_ecdh_auto": at(c("SSL_CTX_set_ecdh_auto(ctx, 1);"), "set_ecdh_auto", "ECDH"),
    "rs_frost": at(("a.rs", "use frost_ed25519 as frost;\nfn f() {\n    let (a, b) = frost::keys::dkg::part1(id, 3, 2, rng)?;\n}\n"), "part1", "Ed25519"),
    "rs_rcgen": at(("a.rs", "fn f() {\n    let c = rcgen::generate_simple_self_signed(names)?;\n}\n"), "rcgen"),
    "rs_rcgen_pair": at(("a.rs", "use rcgen::{CertificateParams, KeyPair};\nfn f() {\n    let k = KeyPair::generate()?;\n}\n"), "generate()", "ECDSA"),
    "go_jwa": at(go(JWX + 'jwt"|' + JWX + 'jwa"', "b, err := jwt.Sign(t, jwt.WithKey(jwa.ES384(), key))"), "jwt.Sign", "ECDSA"),
    "cs_cert_key": at(("A.cs", "using System.Security.Cryptography.X509Certificates;\nclass A {\n  void F(X509Certificate2 cert) {\n    var k = cert.GetRSAPrivateKey();\n  }\n}\n"), "GetRSA", "RSA"),
    "cs_cipher": at(("A.cs", "using Org.BouncyCastle.Security;\nclass A {\n  void F() {\n    var x = CipherUtilities.GetCipher(\"RSA/None/PKCS1Padding\");\n  }\n}\n"), "GetCipher", "RSA"),
    "py_ngu": at(("a.py", "import ngu\n\ndef f(k, d):\n    return ngu.secp256k1.sign(k, d, 0)\n"), "ngu.secp256k1", "ECDSA"),
}
TWINS = {
    "php_exists": at(php("if (!function_exists('openssl_sign')) { return; }"), "openssl_sign"),
    "php_comment": at(php("// openssl_sign($d, $s, $k);"), "openssl_sign"),
    "php_string": at(php("log('openssl_sign($d) failed');"), "openssl_sign"),
    "php_own": at(("a.php", "<?php\nnamespace A;\nfunction openssl_sign($d, $s) {\n    return 1;\n}\n"), "openssl_sign"),
    "php_method": at(php("$this->openssl_sign($d);"), "openssl_sign"),
    "php_symmetric": at(php("openssl_encrypt($d, 'aes-256-gcm', $k);"), "openssl_encrypt"),
    "php_free": at(php("openssl_pkey_free($k);"), "pkey_free"),
    "c_prototype": at(("a.h", "int EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sig, size_t *len,\n                   const unsigned char *tbs, size_t n);\n"), "EVP_DigestSign"),
    "c_definition": at(("a.c", "int\nEVP_PKEY_derive(EVP_PKEY_CTX *ctx, unsigned char *key, size_t *n)\n{\n  return 0;\n}\n"), "PKEY_derive"),
    "c_hmac": at(c("EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, k);", "EVP_PKEY *g(void) { return EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, b, n); }"), "SignInit"),
    "c_length": at(c("EVP_DigestSign(m, NULL, &n, d, l);"), "EVP_DigestSign("),
    "c_hkdf": at(c("EVP_PKEY_derive(x, o, &n);", "void g(void) { x = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL); }"), "PKEY_derive"),
    "c_dh_auto_off": at(c("SSL_CTX_set_dh_auto(ctx, 0);"), "set_dh_auto", "DH"),
    "c_write": at(c("PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL);"), "PEM_write"),
    "go_other_tls": at(go('"example.com/shop/tls"', "c, err := tls.LoadX509KeyPair(cert, key)"), "LoadX509KeyPair"),
    "go_request_signer": at(go('v4 "github.com/aws/aws-sdk-go/aws/signer/v4"', "s := v4.NewSigner(creds)\n\ts.Sign(req, body, name, region, now)"), "s.Sign"),
    "go_big": at(go('"math/big"', "return k.D.Sign()", "func f(k *Key) int {"), "Sign()"),
    "go_jwt_hmac": at(go(JWT, "t, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {\n\t\tif _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {\n\t\t\treturn nil, errAlg\n\t\t}\n\t\treturn key, nil\n\t})"), "jwt.Parse"),
    "go_jwt_secret": at(go(JWT, "t, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) { return []byte(conf.Key), nil })"), "jwt.Parse"),
    "go_jwx_unverified": at(go(JWX + 'jwt"', "t, err := jwt.Parse(b, jwt.WithVerify(false))"), "jwt.Parse"),
    "go_own_jwk": at(go('"example.com/shop/jwk"', "s, err := jwk.Parse(b)"), "jwk.Parse"),
    "node_own": at(("a.js", "const crypto = require('./crypto');\nconst s = crypto.sign(data, key);\n"), "crypto.sign"),
    "node_hash": at(("a.js", "const crypto = require('crypto');\nconst s = crypto.createHash('sha256').update(d).digest();\n"), "createHash"),
    "js_document": at(("a.js", "const { utils } = require('ssh2');\nconst key = form.parse(data);\nkey.sign(blob);\n"), "key.sign"),
    "js_key_name": at(("a.js", "import { parseKey } from './keyboard';\nconst key = parseKey(e);\n"), "= parseKey("),
    "py_other": at(("a.py", "def f(petition, name):\n    return petition.sign(name)\n"), "petition.sign"),
    "py_ecdsa_parsed": at(("a.py", "from ecdsa import SigningKey\n\nkey = SigningKey.from_pem(text)\nkey.to_pem()\n"), "from_pem", "ECDSA"),
    "py_def": at(("a.py", "import ssl\n\nclass A:\n    def load_cert_chain(self, a):\n        pass\n"), "load_cert_chain"),
    "cs_aes": at(("A.cs", "using Org.BouncyCastle.Security;\nclass A {\n  void F() {\n    var x = CipherUtilities.GetCipher(\"AES/CBC/PKCS7Padding\");\n  }\n}\n"), "GetCipher"),
    "rb_other": at(("a.rb", "require 'openssl'\ndoc = Document.read(path)\ndoc.sign(user)\n"), "doc.sign"),
    "nginx_comment": at(("site.conf", "server {\n  listen 80;\n  # ssl_certificate_key /etc/a.key;\n}\n"), "certificate_key"),
    "nginx_certificate": at(("site.conf", "server {\n  listen 443 ssl;\n  ssl_certificate /etc/a.crt;\n}\n"), "ssl_certificate "),
    "rs_own": at(("a.rs", "use crate::keys::KeyPair;\nfn f() {\n    let k = KeyPair::generate()?;\n}\n"), "generate()"),
    "swift_own": at(("a.swift", "import Foundation\nfunc f() {\n  let s = page.signature(for: user)\n}\n"), "signature(for"),
}


# Another pass reads the family of the call: the row that says it is not settled gives way.
SETTLED = {
    "c_groups_in_an_array": ("a.c", "#include <openssl/ssl.h>\nvoid f(SSL_CTX *ctx) {\n  static const int nids[] = { NID_X25519 };\n"
                                    "  SSL_CTX_set1_groups(ctx, nids, 1);\n}\n", "set1_groups(", "X25519"),
}


def files() -> dict[str, tuple[str, int, str]]:
    """path -> (text, line, family)."""
    out = {}
    for kind, table in (("uses", USES), ("twins", TWINS), ("settled", SETTLED)):
        for name, (file, text, piece, family) in table.items():
            out[f"{kind}/{name}/{file}"] = (text, next(n for n, x in enumerate(text.split("\n"), 1) if piece in x), family)
    return out


def answers(root: Path) -> dict:
    from qrp_mcp.scan import scan_directory
    for path, (text, *_) in files().items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8", newline="\n")
    result = scan_directory(root)
    by_path: dict = {}
    for rows in result["evidence"].values():
        for r in rows:
            if "algorithm" in r:
                by_path.setdefault(r.get("path"), []).append(r)
    out: dict = {"said": {}, "rows": {}, "result": result}
    for path, (_, line, family) in files().items():
        rows = by_path.get(path, [])
        # A twin has no use of any public-key family there; a use has the family it is given.
        here = {r["use"] for r in rows if r["line"] == line and (r["algorithm"] == family or path.startswith("twins"))
                and r["algorithm"] not in ("SHA1", "MD5")}
        out["said"][path] = next((u for u in ("use", "not_established", "mention") if u in here), "none")
        out["rows"][path] = [[r["line"], r["algorithm"], r["description"], r["evidence_kind"], r["use"], r["use_reason"]] for r in rows]
    return out


if __name__ == "__main__":
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        got = answers(Path(folder))
    if sys.argv[1:] == ["fixture"]:
        FIXTURE.write_text(json.dumps({"files": {p: t[0] for p, t in files().items()}, "rows": got["rows"]}, indent=1, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    else:
        wrong = [p for p, said in got["said"].items() if (said == "use") == p.startswith("twins")]
        for path in wrong:
            print(path, got["said"][path], got["rows"][path])
        print(len(wrong), "of", len(got["said"]), "differ")
