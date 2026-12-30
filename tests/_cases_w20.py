"""W20: a row of a public-key family that says "use" is one. LOWERED and TWINS: class -> name -> (file, text, the line by a
piece of it, family). A row of LOWERED is no use, with the reason of its class; a twin keeps the answer it had, `use/` a real
use, `mention/` or `not_established/` none. MOVED: a constant whose use stands at another line: (file, text, the constant, the
line of the use, family). The formats are those of RFC 7517, RFC 7591, RFC 8446, VCR's cassettes, TAP's Test::More and the languages; no text
is copied from a project that was measured. `python tests/_cases_w20.py` prints what this checkout answers; `... fixture`
writes the Rust twin's fixture."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w20_places.json"
Case = tuple[str, str, str, str]

_PEM = (ROOT / "tests/fixtures/row-200/certs/site.crt").read_text(encoding="utf-8").strip()
_PEM = _PEM[_PEM.index("-----BEGIN"):]
_ONE = _PEM.replace("\n", "\\n")
_SSH = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV"
_JWK = '"n": "rJ7D6q", "e": "AQAB"'

_DER = ", ".join(f"0x{b:02x}" for b in __import__("base64").b64decode("".join(_PEM.split("\n")[1:-1])))
_URI = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
_OAEP = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"

LOWERED: dict[str, dict[str, Case]] = {
    # A certificate or a public key written into the source under a name: who loads it stands at another line.
    "key_material": {
        "go_const": ("a.go", f"package a\n\nconst root = `{_PEM}`\n", "const root", "RSA"),
        "go_next_line": ("b.go", f"package a\n\nvar root = `\n{_PEM}`\n", "-----BEGIN", "RSA"),
        "java": ("A.java", 'class A {\n  private static final String ROOT =\n      "' + _PEM.replace("\n", '\\n" +\n      "') + '";\n}\n', "-----BEGIN", "RSA"),
        "py_name": ("a.py", f'ROOT = """{_PEM}"""\n', "ROOT", "RSA"),
        "py_local": ("b.py", f'def test_it():\n    pem = """{_PEM}"""\n    check(pem)\n', "pem =", "RSA"),
        "py_own_call": ("c.py", f'def test_it():\n    _wrapper("""{_PEM}""", 3)\n', "_wrapper", "RSA"),
        "py_written": ("d.py", f'def test_it(out):\n    out.write("""{_PEM}""")\n', "out.write", "RSA"),
        "rs_string": ("a.rs", f'fn f() {{\n    let good = String::from("{_ONE}");\n    assert_eq!(good.len(), 3);\n}}\n', "let good", "RSA"),
        "rs_ssh": ("b.rs", f'fn f() {{\n    let plain = "{_SSH}";\n    assert!(plain.len() > 3);\n}}\n', "let plain", "Ed25519"),
        "rb_text": ("a.rb", "CHAIN = <<~EOF\n  " + _PEM.replace("\n", "\n  ") + "\nEOF\n", "-----BEGIN", "RSA"),
        "py_file": ("e.py", f'ROOT = """{_PEM}"""\n\n\ndef test_it(folder):\n    path = make_cert_file(ROOT, folder)\n    assert path\n', "ROOT =", "RSA"),
        "cs_verbatim": ("H.cs", 'class A\n{\n    void F()\n    {\n        var cert = @"' + _PEM + '";\n        var r = new Answer(cert, "x");\n        Check(r);\n    }\n}\n', "var cert", "RSA"),
        "cs_returned": ("I.cs", 'class A\n{\n    static string Text()\n    {\n        return @"' + _PEM + '";\n    }\n}\n', "return @", "RSA"),
        "h_bytes": ("certs.h", "unsigned char CERT_0[] = {\n  " + _DER + "\n};\n", "CERT_0", "RSA"),
        "java_base64": ("J.java", 'class A {\n    static final String CERT = "' + __import__("base64").b64encode((_PEM + "\n").encode()).decode() + '";\n}\n', "CERT", "RSA"),
        "json_vector": ("testdata/answers.json", '{\n  "answers": [\n    {\n      "certificate": "' + _ONE + '"\n    }\n  ]\n}\n', "certificate", "RSA"),
        "js_other_member": ("h.js", "const forge = require('node-forge');\nconst data = {\n  root: '" + _ONE + "',\n  key: read('a.key')\n};\nexports.key = () => forge.pki.privateKeyFromPem(data.key);\n", "root:", "RSA"),
        "js": ("a.js", f"const cert = `{_PEM}`;\nmodule.exports = {{ cert }};\n", "const cert", "RSA"),
    },
    # A key described as a JWK (RFC 7517) or in a record of the program's own: nothing is done with it here.
    "field": {
        "cs_jwk": ("A.cs", 'class A\n{\n    object Get(P p)\n    {\n        return new Jwk\n        {\n            KeyType = "EC",\n            X = Encode(p.X)\n        };\n    }\n}\n', "KeyType", "EC"),
        "cs_jwk_alg": ("C.cs", 'class A\n{\n    string Get(P p)\n    {\n        var k = new JsonWebKey\n        {\n            Kty = p.Kty,\n            Alg = "RS256"\n        };\n        return Write(k);\n    }\n}\n', "Alg =", "RSA"),
        "py_jwks": ("a.py", "def test_it(answer):\n    answer.return_value = {\n        'keys': [\n            {\n                'alg': 'RS256',\n                'e': 'AQAB',\n                'kid': 'one',\n                'kty': 'RSA',\n            }\n        ]\n    }\n", "'alg'", "RSA"),
        "rs_public": ("b.rs", "impl Jwk {\n    fn new(x: String, y: String) -> Self {\n        Self {\n            alg: \"ES256\",\n            crv: \"P-256\",\n            kty: \"EC\",\n            x,\n            y,\n        }\n    }\n}\n", "alg:", "ECDSA"),
        "php_message": ("e.php", "<?php\n$_GET = array(\n    'SAMLRequest' => 'fZJNa',\n    'SigAlg' => '" + _URI + "',\n    'Signature' => 'L2Yr'\n);\n", "'SigAlg'", "RSA"),
        "json_message": ("testdata/message.json", '{\n  "SAMLRequest": "fZJNa",\n  "SigAlg": "' + _URI + '",\n  "Signature": "L2Yr"\n}\n', "SigAlg", "RSA"),
        "php_element": ("f.php", "<?php\nfunction f() {\n    return new EncryptedKey(\n        method: new EncryptionMethod(\n            Uri::fromString('" + _OAEP + "'),\n        ),\n    );\n}\n", "Uri::", "RSA"),
        "go_answer": ("a_test.go", "package a\n\nfunc (m *mock) DescribeCertificateAuthority() (*acmpca.DescribeCertificateAuthorityOutput, error) {\n\treturn &acmpca.DescribeCertificateAuthorityOutput{\n\t\tCertificateAuthority: &types.CertificateAuthority{\n\t\t\tConfiguration: &types.Configuration{\n\t\t\t\tSigningAlgorithm: types.SigningAlgorithmSha256withecdsa,\n\t\t\t},\n\t\t},\n\t}, nil\n}\n", "SigningAlgorithm:", "ECDSA"),
        "json_alg": ("testdata/answers.json", '{\n  "answers": [\n    {\n      "alg": "ES256",\n      "token": "eyJhbGciOiJFUzI1NiJ9.e30.AAAA"\n    }\n  ]\n}\n', "alg", "ECDSA"),
        "php_header": ("a.php", "<?php\nclass A {\n  function f($url) {\n    return [\n      'alg' => 'RS256',\n      'kid' => $this->id,\n      'url' => $url\n    ];\n  }\n}\n", "'alg'", "RSA"),
        "php_jwk": ("b.php", "<?php\nfunction f($more) {\n  return array_merge([\n    'kty' => 'RSA',\n    'alg' => 'RS256',\n    'e' => 'AQAB',\n    'n' => 'rJ7D6q'\n  ], $more);\n}\n", "'alg'", "RSA"),
        "cs_policy": ("D.cs", 'class A\n{\n    Item Get()\n    {\n        return new PolicyItem\n        {\n            KeyType = "RSA",\n            Size = 2048\n        };\n    }\n}\n', "KeyType", "RSA"),
        "cs_new_jwk": ("E.cs", "class A\n{\n    object Get(P p)\n    {\n        return new RsaJsonWebKey\n        {\n            Exponent = Encode(p.E)\n        };\n    }\n}\n", "new RsaJsonWebKey", "RSA"),
        "cs_point": ("F.cs", "class A\n{\n    void Get(P p)\n    {\n        var q = new ECPoint\n        {\n            X = p.X\n        };\n    }\n}\n", "new ECPoint", "EC"),
        "cs_empty_jwk": ("G.cs", "class A\n{\n    void F()\n    {\n        var key = new RsaJsonWebKey();\n        Check(key.Kid);\n    }\n}\n", "new RsaJsonWebKey", "RSA"),
        "rs_jwk": ("a.rs", "fn f() {\n    let jwk = Jwk {\n        alg: SigningAlgorithm::Ed25519,\n        key: k,\n    };\n    assert_eq!(text(&jwk), \"x\");\n}\n", "alg:", "Ed25519"),
        "js_label": ("b.js", "const { sign } = require('crypto');\nfunction f(data, key, id) {\n  const signature = sign('sha256', data, key).toString('base64');\n  return JSON.stringify({ algorithm: 'ecdsa-p256-sha256', key: id, signature });\n}\n", "algorithm:", "ECDSA"),
    },
    # A key handed to a store is kept, not used.
    "stored": {
        "rs": ("a.rs", "async fn f(repository: R, secret: S) -> Result<()> {\n    repository\n        .save_x25519_secret(&handle, secret)\n        .await?;\n    Ok(())\n}\n", "save_x25519", "X25519"),
    },
    # A table that maps names to classes: which one is taken is said elsewhere.
    "table": {
        "py": ("a.py", "import paramiko\n\ndef load(path):\n    kinds = {'rsa': paramiko.RSAKey,\n             'ecdsa': paramiko.ECDSAKey}\n    keys = []\n    for name in kinds:\n        keys.append(kinds[name].from_private_key_file(path))\n    return keys\n", "'rsa'", "RSA"),
    },
    # A text for a person, in a file of translations or in a line of a log.
    "text": {
        "json": ("locales/fr.json", '{\n  "plugin.signature.unreadable": "Le fichier de signature est illisible : il contient l\'algorithme \'ecdsa-p256-sha256\' et une empreinte."\n}\n', "ecdsa", "ECDSA"),
        "json_zh": ("locales/zh.json", '{\n  "plugin.signature.unreadable": "签名文件无法读取：算法必须是 ecdsa-p256-sha256。"\n}\n', "ecdsa", "ECDSA"),
        "properties": ("messages.properties", "signature.algorithm.unknown=The file must be signed with ecdsa and its key must be known to the server.\n", "ecdsa", "ECDSA"),
        "php_log": ("a.php", "<?php\nclass A {\n  function f() {\n    $this->updateHistory('NET_MSG_KEXDH_INIT', 'NET_MSG_KEX_ECDH_INIT');\n  }\n}\n", "updateHist", "ECDH"),
    },
    # A message that was recorded, and what a test expects a program to write.
    "recorded_message": {
        "vcr": ("spec/cassettes/account.yml", "---\nhttp_interactions:\n- request:\n    method: post\n  response:\n    body:\n      string: |-\n        {\n          \"key\": {\n            \"kty\": \"RSA\",\n            \"n\": \"rJ7D\"\n          }\n        }\nrecorded_with: VCR 6.1.0\n", "kty", "RSA"),
        "expected": ("test/expected_results/server.json", '{\n  "kex": [\n    {\n      "algorithm": "diffie-hellman-group14-sha256",\n      "notes": {}\n    }\n  ]\n}\n', "algorithm", "DH"),
        "snapshot": ("tests/snapshots/keys.json", '{\n  "signature": "ssh-rsa"\n}\n', "signature", "RSA"),
        "metadata": ("tests/documents/discovery.json", '{\n  "issuer": "https://a.example",\n  "id_token_signing_alg_values_supported": ["RS256"]\n}\n', "id_token", "RSA"),
        "registered": ("tests/documents/client.json", '{\n  "client_id": "s6",\n  "userinfo_encrypted_response_alg": "RSA1_5"\n}\n', "userinfo", "RSA"),
    },
    "test_document": {
        "jwks": ("tests/data/jwks.json", '{\n  "keys": [\n    {\n      "kty": "RSA",\n      "kid": "a",\n      ' + _JWK + "\n    }\n  ]\n}\n", "kty", "RSA"),
        "jwks_alg": ("tests/data/jwks2.json", '{\n  "keys": [\n    {\n      "kty": "AKP",\n      "alg": "ML-DSA-65",\n      "pub": "SGg9"\n    }\n  ]\n}\n', "alg", "ML-DSA"),
    },
    # A name of another algorithm of the same curve.
    "wrong_family": {
        "dh": ("a.cpp", "#include \"curve.hpp\"\n\nstatic const unsigned char curve25519_base[32] = { 9 };\n\nvoid curve_makePubDH(Pair &kp)\n{\n    crypto_scalarmult_curve25519(kp.pub, kp.priv, curve25519_base);\n}\n\nPair make()\n{\n    Pair kp;\n    curve_makePubDH(kp);\n    return kp;\n}\n", "    curve_makePubDH", "DH"),
    },
    # The header of a class and what a test expects.
    "type": {
        "kt_header": ("A.kt", "package a\n\nclass ECDH private constructor(val curve: EllipticCurve) : KeyType {\n    override val name = \"x\"\n}\n", "class ECDH", "EC"),
        "kt_data": ("C.kt", "package a\n\ndata class Request(val curve: EllipticCurve, val size: Int)\n", "data class", "EC"),
    },
    "names": {
        "c_case": ("a.c", "int f(int code, key_t key)\n{\n    int algorithm;\n    switch (code) {\n    case 0x0401: algorithm = GNUTLS_SIGN_RSA_SHA256; break;\n    default: return -1;\n    }\n    return gnutls_privkey_sign_data2(key, algorithm, 0, 0, 0);\n}\n", "case 0x", "RSA"),
    },
    "message": {
        "sh_die": ("test/a.sh", "#!/bin/sh\nout=$(\"$TOOL\" list 2>/dev/null) || die \"tool (ML-DSA) failed\"\n", "out=", "ML-DSA"),
    },
    "comparison": {
        "go_refused": ("a_test.go", "package a\n\nvar _ = Describe(\"server\", func() {\n\trun(\"unknown suite\", &input{\n\t\topts: Opts{\n\t\t\tTLS: &options.TLS{\n\t\t\t\tCipherSuites: []string{\n\t\t\t\t\t\"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA\",\n\t\t\t\t},\n\t\t\t},\n\t\t},\n\t\texpectedErr: errors.New(\"unknown suite\"),\n\t})\n})\n", "TLS_ECDHE", "RSA"),
        "go_want": ("b_test.go", "package a\n\nfunc TestA(t *testing.T) {\n\twant := Options{\n\t\tCipherSuites: []string{\n\t\t\t\"TLS_RSA_WITH_AES_128_GCM_SHA256\",\n\t\t},\n\t}\n\tequal(t, want, read())\n}\n", "TLS_RSA", "RSA"),
        "perl_like": ("ssl.t", "like(http_get('/curve', SSL => 1), qr/^prime256v1 /m, 'ssl curve');\n", "like(", "EC"),
    },
    "declaration": {
        "swift_init": ("a.swift", "import Crypto\n\nstruct Key {\n    let backing: Curve25519.Signing.PrivateKey\n\n    public init(backing: Curve25519.Signing.PrivateKey) {\n        self.backing = backing\n    }\n}\n", "init(", "Ed25519"),
        "cs_nullable": ("A.cs", "using System.Security.Cryptography;\npublic class A\n{\n    public static string? ReadDSASignature(string file, string key)\n    {\n        using var dsa = DSA.Create();\n        dsa.ImportFromPem(key);\n        return System.Convert.ToBase64String(dsa.SignData(Read(file), HashAlgorithmName.SHA256));\n    }\n}\n", "string? Read", "DSA"),
    },
    # The bytes of a signature read into its two numbers.
    "library_bytes": {
        "rs_sig": ("b.rs", "use openssl::ecdsa::EcdsaSig;\n\nfn f(r: BigNum, s: BigNum) -> Result<Vec<u8>> {\n    Ok(EcdsaSig::from_private_components(r, s)?.to_der()?)\n}\n", "Ok(EcdsaSig", "ECDSA"),
        "rs_signature": ("a.rs", "use p256::ecdsa::Signature;\n\nfn f(raw: &[u8]) -> Result<Signature> {\n    let sig = p256::ecdsa::Signature::from_der(raw)?;\n    Ok(sig)\n}\n", "from_der", "ECDSA"),
    },
}
# What the file leaves open is `not_established`; what does nothing with the algorithm is a `mention`.
OPEN = {"key_material", "table", "names", "test_document"}
OPEN_NAMES = {("field", "cs_policy"), ("field", "py_jwks"), ("field", "rs_public"), ("field", "php_message"), ("field", "json_message"), ("field", "php_element"), ("field", "go_answer"), ("field", "json_alg"), ("field", "php_header"), ("field", "php_jwk"), ("field", "js_label"), ("library_bytes", "rs_signature"), ("library_bytes", "rs_sig")}  # the last two: no other row of the family
REASON = {"names": "table", "message": "text", "test_document": "key_material"}

MOVED: dict[str, tuple[str, str, str, str, str]] = {
    "go_key": ("b.go", f"package a\n\nconst root = `{_PEM}`\n\nfunc f() {{\n\tpool.AppendCertsFromPEM([]byte(root))\n}}\n", "const root", "AppendCerts", "RSA"),
    "js_from_pem": ("a.js", "const forge = require('node-forge');\n\nfunction f(data) {\n  var text =\n    '" + _PEM.replace("\n", "\\r\\n' +\n    '") + "';\n  var cert = forge.pki.certificateFromPem(text);\n  return cert;\n}\n", "-----BEGIN", "certificateFromPem", "RSA"),
    "js_member": ("b.js", "const forge = require('node-forge');\nconst data = {\n  root: '" + _ONE + "',\n  key: read('a.key')\n};\nexports.root = () => forge.pki.certificateFromPem(data.root);\n", "root:", "certificateFromPem", "RSA"),
    "cs_verbatim": ("A.cs", 'using System.Security.Cryptography.X509Certificates;\nclass A\n{\n    X509Certificate2 F()\n    {\n        var text = @"' + _PEM + '";\n        return X509Certificate2.CreateFromPem(text);\n    }\n}\n', "var text", "CreateFromPem", "RSA"),
    "rb_key": ("a.rb", f"require 'openssl'\n\nTEXT = <<~KEY\n{_PEM}\nKEY\nCERT = OpenSSL::X509::Certificate.new(TEXT)\n", "-----BEGIN", "Certificate.new", "RSA"),
    "java": ("A.java", 'class A {\n  private static final String SIGNATURE_ALG = "SHA256withRSA";\n\n  byte[] f(PrivateKey key) throws Exception {\n    Signature s = Signature.getInstance(SIGNATURE_ALG);\n    s.initSign(key);\n    return s.sign();\n  }\n}\n', "SIGNATURE_ALG =", "getInstance", "RSA"),
    "py": ("a.py", 'import jwt\n\nALGORITHM = "RS256"\n\n\ndef token(key):\n    return jwt.encode({}, key, algorithm=ALGORITHM)\n', "ALGORITHM =", "jwt.encode", "RSA"),
    "go": ("a.go", 'package a\n\nimport "github.com/go-jose/go-jose/v4"\n\nconst algorithm = jose.RS256\n\nfunc f(key any) (jose.Signer, error) {\n\treturn jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: key}, nil)\n}\n', "const algorithm", "NewSigner", "RSA"),
}

# What a row says is asked of the line itself: these three were uses only in a tree whose other files operate under the same
# method names. (text, piece of the line, family, the reason the row had, the answer or None)
ASKED: list[tuple[str, str, str, str, list[str] | None]] = [
    ("def f(self, message):\n    ecdhYc = message.ecdh_Yc\n    return self.kex.shared(ecdhYc)\n", "ecdhYc = ", "ECDH", "constant_of_an_operation", ["mention", "field"]),
    ("def f(group, y):\n    serverKeyExchange.createECDH(ECCurveType.named_curve,\n                                 point=y)\n", "serverKeyExchange", "ECDH", "operation", ["mention", "field"]),
    ("def f(cert, include):\n    include.update(CipherSuite.dheDsaSuites)\n", "include.update", "DSA", "argument_of_an_operation", ["not_established", "table"]),
    ("def f(key):\n    shared = key.exchange_ecdh(peer)\n", "shared", "ECDH", "operation", None),
    ("def f(key):\n    include.update(sign_dsa(key))\n", "include.update", "DSA", "argument_of_an_operation", None),
]

# A line of nginx, the groups and the hybrids that it offers.
GROUP_LINES: list[tuple[str, list[str], list[str]]] = [
    ("ssl_ecdh_curve X25519;    # (options: X25519|X448|secp384r1|X25519MLKEM768)", ["X25519"], []),
    ("ssl_ecdh_curve X25519MLKEM768:X25519; # X448 is slow", ["X25519"], ["X25519MLKEM768"]),
    ("ssl_ecdh_curve X25519:X448;", ["X25519", "X448"], []),
]

TWINS: dict[str, dict[str, Case]] = {
    "key_material": {
        "use/go_parse": ("a.go", f"package a\n\nfunc f() {{\n\tpool.AppendCertsFromPEM([]byte(`{_PEM}`))\n}}\n", "pool.", "RSA"),
        "use/py_load": ("a.py", f'from cryptography import x509\n\ncert = x509.load_pem_x509_certificate(b"""{_PEM}""")\n', "load_pem", "RSA"),
        "not_established/json": ("config/tls.json", '{\n  "tls": {\n    "certificate": "' + _ONE + '"\n  }\n}\n', "certificate", "RSA"),
        "use/file": ("site.crt", _PEM + "\n", "BEGIN", "RSA"),
        "not_established/yaml": ("deploy.yml", "tls:\n  certificate: |\n    " + _PEM.replace("\n", "\n    ") + "\n", "-----BEGIN", "RSA"),
        "use/authorized": ("authorized_keys", _SSH + "\n", "ssh-ed", "Ed25519"),
    },
    "field": {
        "use/js_generate": ("a.js", "const key = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: 'rJ7D', e: 'AQAB' }, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']);\n", "kty", "RSA"),
        "not_established/json_config": ("config/token.json", '{\n  "token": {\n    "alg": "ES256"\n  }\n}\n', "alg", "ECDSA"),
        "use/php_jwk": ("d.php", "<?php\nfunction f() {\n  return JWK::parseKey([\n    'kty' => 'RSA',\n    'alg' => 'RS256',\n    'e' => 'AQAB',\n    'n' => 'rJ7D6q'\n  ]);\n}\n", "'alg'", "RSA"),
        "use/php_given": ("c.php", "<?php\nfunction f($jws, $key, $p) {\n  return $jws->sign($p, $key, ['alg' => 'RS256', 'kid' => '1']);\n}\n", "'alg'", "RSA"),
        "use/py_key_given": ("b.py", "import jwt\n\n\ndef f(t):\n    return jwt.decode(t, jwt.PyJWK({'kty': 'RSA', 'alg': 'RS256', 'n': 'rJ7D6q', 'e': 'AQAB'}).key, algorithms=['RS256'])\n", "jwt.decode", "RSA"),
        "use/swift_made": ("a.swift", "import Crypto\n\nstruct Key {\n    let backing: Curve25519.Signing.PrivateKey\n\n    init(raw: Data) throws {\n        self.backing = try Curve25519.Signing.PrivateKey(rawRepresentation: raw)\n    }\n}\n", "self.backing", "Ed25519"),
        "use/rs_import": ("c.rs", "use pqcrypto_dilithium::dilithium5::{\n    detached_sign, keypair,\n};\n\nfn f(m: &[u8]) {\n    let (_, key) = keypair();\n    detached_sign(m, &key);\n}\n", "use pqcrypto", "ML-DSA"),
        "use/sh_continued": ("b.sh", "#!/bin/sh\n\"$OPENSSL\" ecparam -name secp384r1 -genkey -noout -out a.key \\\n  >/dev/null 2>&1 || die \"openssl ecparam (secp384r1) failed\"\n", "die", "EC"),
        "not_established/sh_tool": ("c.sh", "#!/bin/sh\n\"$KEYGEN\" -k ed -q ED25519 -i a \\\n  sign=true >/dev/null 2>&1 \\\n  || die \"keygen (Ed25519) failed\"\n", "die", "Ed25519"),
        "use/sh_command": ("a.sh", "#!/bin/sh\nopenssl genrsa -out ca.key 2048 || die \"rsa key failed\"\n", "genrsa", "RSA"),
        "use/js_header": ("b.js", "const { SignJWT } = require('jose');\nmodule.exports = (key) => new SignJWT({}).setProtectedHeader({ alg: 'ES256' }).sign(key);\n", "alg:", "ECDSA"),
        "use/go_signing_key": ("a.go", 'package a\n\nimport "github.com/go-jose/go-jose/v4"\n\nfunc f(key any) (jose.Signer, error) {\n\treturn jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)\n}\n', "NewSigner", "ECDSA"),
        "use/py_generate": ("a.py", "from jwcrypto import jwk\n\nkey = jwk.JWK.generate(kty='EC', crv='P-256')\n", "generate", "EC"),
        "not_established/js_private_akp": ("e.js", "module.exports = {\n  jwks: {\n    keys: [\n      { kty: 'AKP', pub: 'rJ7D', priv: 'c2Vj', alg: 'ML-DSA-65' },\n    ],\n  },\n};\n", "kty", "ML-DSA"),
        "not_established/js_private": ("c.js", "module.exports = {\n  jwks: {\n    keys: [\n      { kty: 'RSA', n: 'rJ7D', e: 'AQAB', d: 'c2Vj', alg: 'RSA-OAEP' },\n    ],\n  },\n};\n", "kty", "RSA"),
        "use/cs_key": ("A.cs", "using System.Security.Cryptography;\nclass A\n{\n    void F()\n    {\n        var rsa = RSA.Create(2048);\n        var key = new RsaSecurityKey(rsa) { KeyId = \"1\" };\n    }\n}\n", "new RsaSecurityKey", "RSA"),
    },
    "stored": {
        "use/generate": ("a.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n\ndef f(vault):\n    vault.store(rsa.generate_private_key(65537, 2048))\n", "generate", "RSA"),
    },
    "table": {
        "use/list": ("a.py", "import jwt\n\ndef f(t, k):\n    return jwt.decode(t, k, algorithms=['RS256'])\n", "algorithms", "RSA"),
        "use/one": ("b.py", "import paramiko\n\ndef f(path):\n    key = paramiko.RSAKey.from_private_key_file(path)\n    return key\n", "paramiko.RSAKey", "RSA"),
    },
    "text": {
        "not_established/json": ("config/app.json", '{\n  "signature": "ecdsa-p256-sha256"\n}\n', "signature", "ECDSA"),
        "use/ciphers": ("a.conf", "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;  # strong ones\n", "ssl_ciphers", "RSA"),
        "use/curve": ("nginx.conf", "server {\n    ssl_ecdh_curve X25519;    # the key exchange\n}\n", "ssl_ecdh", "X25519"),
        "use/yaml_run": ("ci.yml", "jobs:\n  a:\n    steps:\n      - run: openssl genrsa -out the key of this server and that one 2048\n", "genrsa", "RSA"),
    },
    "recorded_message": {
        "not_established/config": ("test/server-config.json", '{\n  "server": {\n    "keyAlgorithm": "ecdsa"\n  }\n}\n', "keyAlgorithm", "ECDSA"),
        "use/compose": ("tests/compose.yml", "services:\n  a:\n    command: openssl genrsa -out ca.key 4096\n", "genrsa", "RSA"),
        "not_established/product_jwk": ("config/keys.json", '{\n  "kty": "RSA",\n  ' + _JWK + "\n}\n", "kty", "RSA"),
    },
    "wrong_family": {
        "use/js_sign": ("b.js", "const crypto = require('crypto');\nexports.f = (m, k) => crypto.createSign('RSA-SHA1').update(m).sign(k);\n", "createSign", "RSA"),
        "use/x25519": ("a.rs", "use x25519_dalek::{EphemeralSecret, PublicKey};\n\nfn f(peer: &PublicKey) {\n    let s = EphemeralSecret::random();\n    let shared = s.diffie_hellman(peer);\n}\n", "diffie_hellman", "X25519"),
        "use/dh": ("a.c", "#include <openssl/dh.h>\n\nint f(DH *dh)\n{\n    return DH_generate_key(dh);\n}\n", "DH_generate", "DH"),
    },
    "declaration": {
        "use/cs_ternary": ("A.cs", "using System.Security.Cryptography;\npublic class A\n{\n    AsymmetricAlgorithm F(bool dsa)\n    {\n        return dsa ? DSA.Create() : RSA.Create(2048);\n    }\n}\n", "DSA.Create", "DSA"),
    },
    "type": {
        "use/kt_made": ("A.kt", "package a\n\nfun f(): KeyPair {\n    val g = KeyPairGenerator.getInstance(\"EC\")\n    return g.generateKeyPair()\n}\n", "getInstance", "EC"),
    },
    "comparison": {
        "not_established/go_accepted": ("a_test.go", "package a\n\nvar _ = Describe(\"server\", func() {\n\trun(\"known suite\", &input{\n\t\topts: Opts{\n\t\t\tTLS: &options.TLS{\n\t\t\t\tCipherSuites: []string{\n\t\t\t\t\t\"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA\",\n\t\t\t\t},\n\t\t\t},\n\t\t},\n\t\texpectedErr: nil,\n\t})\n})\n", "TLS_ECDHE", "RSA"),
        "use/perl_run": ("ssl.t", "system(\"openssl genrsa -out $d/a.key 2048 >>$d/openssl.out 2>&1\") == 0 or die;\n", "genrsa", "RSA"),
    },
    "library_bytes": {
        "use/rs_verify": ("a.rs", "use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};\n\nfn f(raw: &[u8], key: &[u8], m: &[u8]) -> bool {\n    VerifyingKey::from_sec1_bytes(key).unwrap().verify(m, &Signature::from_der(raw).unwrap()).is_ok()\n}\n", "from_sec1", "ECDSA"),
    },
}


# name -> (files, the readiness of the key establishment, a piece of its reason)
_SIGNS = "import jwt\n\n\ndef f(key):\n    return jwt.encode({'sub': '1'}, key, algorithm='RS256')\n"
_AGREES = "from cryptography.hazmat.primitives.asymmetric import ec\n\n\ndef f(k, p):\n    return k.exchange(ec.ECDH(), p)\n"
_TLS = 'package a\n\nimport "crypto/tls"\n\nfunc f(cert tls.Certificate) *tls.Config {\n\treturn &tls.Config{\n\t\tCertificates: []tls.Certificate{cert},\n\t}\n}\n'
_ECDH = 'package a\n\nimport (\n\t"crypto/ecdh"\n\t"crypto/rand"\n)\n\nfunc g() (*ecdh.PrivateKey, error) {\n\treturn ecdh.P256().GenerateKey(rand.Reader)\n}\n'
_MOD = "module example.org/a\n\ngo 1.24.2\n"
HEADS: dict[str, tuple[dict[str, str], str, str]] = {
    "role_only_in_a_test": ({"a.py": _SIGNS, "tests/test_k.py": _AGREES}, "not_established", "only test code uses ECDH here"),
    "same_role_in_the_code": ({"a.py": _SIGNS, "b.py": _AGREES}, "classical_only", ""),
    "same_only_tests": ({"tests/test_k.py": _AGREES}, "classical_only", ""),
    "go_default": ({"go.mod": _MOD, "a.go": _TLS, "b.go": _ECDH}, "not_established", "go.mod:3 says Go 1.24 and a.go:6 uses crypto/tls with no CurvePreferences"),
    "go_highest_is_13": ({"go.mod": _MOD, "a.go": _TLS.replace("\t\tCert", "\t\tMaxVersion: tls.VersionTLS13,\n\t\tCert", 1), "b.go": _ECDH}, "not_established", "Go 1.24"),
    "same_go_highest_is_12": ({"go.mod": _MOD, "a.go": _TLS.replace("\t\tCert", "\t\tMaxVersion: tls.VersionTLS12,\n\t\tCert", 1), "b.go": _ECDH}, "classical_only", ""),
    "same_go_older": ({"go.mod": _MOD.replace("1.24.2", "1.23"), "a.go": _TLS, "b.go": _ECDH}, "classical_only", ""),
    "same_go_groups_set": ({"go.mod": _MOD, "a.go": _TLS.replace("\t\tCert", "\t\tCurvePreferences: []tls.CurveID{tls.CurveP256},\n\t\tCert", 1), "b.go": _ECDH}, "classical_only", ""),
    "same_go_switched_off": ({"go.mod": _MOD + "\ngodebug tlsmlkem=0\n", "a.go": _TLS, "b.go": _ECDH}, "classical_only", ""),
    "same_go_only_a_test": ({"go.mod": _MOD, "a_test.go": _TLS, "b.go": _ECDH}, "classical_only", ""),
    "same_go_other_module": ({"go.mod": _MOD.replace("1.24.2", "1.21"), "a.go": _TLS, "b.go": _ECDH, "tools/go.mod": _MOD, "tools/c.go": "package main\n"}, "classical_only", ""),
}


def heads(root: Path) -> dict:
    from qrp_mcp.scan import scan_directory
    out = {}
    for name, (files_, *_) in HEADS.items():
        for path, text in files_.items():
            (root / name / path).parent.mkdir(parents=True, exist_ok=True)
            (root / name / path).write_text(text, encoding="utf-8", newline="\n")
        summary = scan_directory(root / name)["summary"]
        role = summary["by_role"]["key_establishment"]
        out[name] = [summary["pqc_readiness"], role["pqc_readiness"], role.get("because", [])]
    return out


def _line(text: str, piece: str) -> int:
    return text.count("\n", 0, text.index(piece)) + 1


def files() -> dict[str, tuple[str, int, str]]:
    """path -> (text, line, family)"""
    out = {}
    for kind, classes in (("lowered", LOWERED), ("twins", TWINS)):
        for name_of_class, named in classes.items():
            for name, (file, text, piece, family) in named.items():
                out[f"{kind}/{name_of_class}/{name}/{file}"] = text, _line(text, piece), family
    for name, (file, text, constant, _, family) in MOVED.items():
        out[f"moved/constant/{name}/{file}"] = text, _line(text, constant), family
    return out


def want(path: str) -> str:
    kind, name_of_class, name = path.split("/")[:3]
    if kind == "twins":
        return name
    if kind == "moved":
        return "mention"
    return "not_established" if name_of_class in OPEN or (name_of_class, name) in OPEN_NAMES else "mention"


def answers(root: Path) -> dict:
    """Each file is a tree of its own: what one says is not read for another."""
    from qrp_mcp.scan import scan_directory
    out: dict = {"said": {}, "rows": {}}
    for n, (path, (text, line, family)) in enumerate(files().items()):
        kept = path.split("/", 4 if path.startswith("twins") else 3)[-1]
        folder = root / str(n)
        (folder / kept).parent.mkdir(parents=True, exist_ok=True)
        (folder / kept).write_text(text, encoding="utf-8", newline="\n")
        result = scan_directory(folder, symmetric=True)
        rows = [r for rows in result["evidence"].values() for r in rows if r.get("algorithm")]
        here = {r["use"]: r["use_reason"] for r in rows if r["line"] == line and r["algorithm"] == family}
        out["said"][path] = next(([u, here[u]] for u in ("use", "not_established", "mention") if u in here), ["none", ""])
        out["rows"][path] = [[r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"], r.get("description")] for r in rows]
    return out


if __name__ == "__main__":
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        got = answers(Path(folder))
        read = heads(Path(folder) / "heads")
    if sys.argv[1:] == ["fixture"]:
        trees = {path: {"file": path.split("/", 4 if path.startswith("twins") else 3)[-1], "text": text, "rows": got["rows"][path]}
                 for path, (text, *_) in files().items()}
        asked = [[text, _line(text, piece) - 1, family, reason, said] for text, piece, family, reason, said in ASKED]
        FIXTURE.write_text(json.dumps({"trees": trees, "asked": asked, "lines": GROUP_LINES, "heads": {k: {"files": HEADS[k][0], "said": v} for k, v in read.items()}}, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    else:
        for name, said in read.items():
            if said[1] != HEADS[name][1] or HEADS[name][2] not in " ".join(said[2]):
                print("NO ", name, said)
        for path, said in got["said"].items():
            right = said[0] == want(path) or path.startswith("twins") and path.split("/")[2] == said[0]
            if not right or "-a" in sys.argv:
                print("ok " if right else "NO ", path, said)
