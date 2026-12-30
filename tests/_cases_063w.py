"""Batch 0.63.0, weak uses that passed unseen (findings S2, S4, M7, M10, M13): the inputs, shared by
test_batch063w.py and the Rust twin (crates/qrpscan/src/tests063w.rs).

`python tests/_cases_063w.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row<STEP>w.json: the
files with Python's answers. A case is (files, rows that must be there, (line, family) pairs that must
not be a use). A row is (line, family, the fields it must carry); "sym" as its family's prefix asks the
symmetric section instead."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

FIXTURES = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures"
FIELDS = ("path", "line", "algorithm", "evidence_kind", "description", "curve", "key_size", "use", "use_reason")
KEY = ("path", "line", "type", "name", "algorithm", "key_algorithm", "key_size", "curve", "description")
PLACE = ("path", "line", "algorithm", "symbol", "mode", "bits", "construction", "purpose")
STEPS: dict[str, dict[str, tuple]] = {}
USE = {"use": "use"}


def _size(bits) -> dict:
    return {"use": "use", "key_size": bits}


def _one(file: str, text: str, *rows, never=()) -> tuple:
    return {file: text}, rows, never


# ---- S2: one spelling never switches another off --------------------------------------------------
_PY = "from Crypto.PublicKey import RSA as Keys\nd = Keys.generate(1024)\n"
_PYCA = "from cryptography.hazmat.primitives.asymmetric import rsa"
STEPS["s2"] = {
    "alias_then_plain": _one("a.py", _PY + "from Crypto.PublicKey import RSA\ne = RSA.generate(2048)\n",
                             (2, "RSA", _size(1024)), (4, "RSA", _size(2048))),
    "alias_then_import_by_name": _one("a.py", _PY + 'import importlib\ne = importlib.import_module("Crypto.PublicKey.RSA").generate(2048)\n',
                                      (2, "RSA", _size(1024))),
    "pyca_both": _one("a.py", _PYCA + " as r\n" + _PYCA + "\nk = r.generate_private_key(public_exponent=65537, key_size=1024)\n"
                      "j = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
                      (3, "RSA", _size(1024)), (4, "RSA", _size(2048))),
    "md5_both": _one("a.py", "import hashlib\nfrom hashlib import md5 as m\na = m(x)\nb = hashlib.md5(y)\n", (3, "MD5", USE), (4, "MD5", USE)),
    "go_alias_des": _one("a.go", 'package a\nimport (\n\td "crypto/des"\n\t"crypto/des"\n)\nfunc f() {\n\tc, _ := d.NewTripleDESCipher(k)\n'
                         "\te, _ := d.NewCipher(k)\n\tg, _ := des.NewTripleDESCipher(k)\n}\n", (7, "3DES", USE), (8, "DES", USE), (9, "3DES", USE)),
    "rust_use_as": _one("a.rs", "use rsa::RsaPrivateKey as Priv;\nuse rsa::{RsaPrivateKey as P2, pkcs8::DecodePrivateKey as _};\nuse sha1::{\n    Digest,\n"
                        "    Sha1 as H,\n};\nuse rsa::RsaPrivateKey;\nfn main() {\n    let a = Priv::new(&mut rng, 1024).unwrap();\n"
                        "    let b = P2::new(&mut rng, 1024).unwrap();\n    let h = H::new();\n    let c = RsaPrivateKey::new(&mut rng, 2048).unwrap();\n}\n",
                        (9, "RSA", _size(1024)), (10, "RSA", _size(1024)), (11, "SHA1", USE), (12, "RSA", _size(2048))),
    "comment_on_the_alias_call": _one("a.py", "from Crypto.PublicKey import RSA as Keys\nd = Keys.generate(1024)  # an RSA key\n", (2, "RSA", _size(1024))),
    "comment_beside_a_later_rule": _one("a.py", "import ecdsa\nk = SigningKey.generate(curve=SECP256k1)  # ECDSA key\n", (2, "ECDSA", USE)),
    "a_name_with_the_family": _one("a.py", "from Crypto.PublicKey import RSA as Keys\nrsa_key = Keys.generate(1024)\n", (2, "RSA", _size(1024))),
    "comment_names_dilithium": _one("a.c", "#include <sodium.h>\n// Dilithium would be better here\nvoid f(void) { crypto_sign_keypair(pk, sk); }\n",
                                    (3, "Ed25519", USE)),
    "two_sizes_on_a_line": _one("a.py", "from Crypto.PublicKey import RSA\na = RSA.generate(2048); b = RSA.generate(1024)\n", (2, "RSA", _size(1024))),
    "a_note_on_slh_dsa": _one("a.py", "import pyspx.shake_128f as sphincs\n# not slh-dsa\npk, sk = sphincs.generate_keypair(seed)\n"),
    # Twins: what was right stays.
    "alias_alone": _one("a.py", _PY, (2, "RSA", _size(1024))),
    "alias_of_something_else": _one("a.py", "from tools import RSAish as Keys\nd = Keys.generate(1024)\nfrom Crypto.PublicKey import RSA\n", never=((2, "RSA"),)),
    "comment_alone": _one("a.py", "x = 1  # an RSA key\n", never=((1, "RSA"),)),
    "rust_cast": _one("a.rs", "use rsa::RsaPrivateKey;\nfn main() { let z = x as u32; let n = z::new(1024); }\n", never=((2, "RSA"),)),
    "a_comment_where_the_language_is_unknown": _one("authorized_keys", "#   `ssh-ed25519`, `ssh-dss` or `ssh-rsa`\n", (1, "RSA", {"use": "mention"}), (1, "DSA", {"use": "mention"})),
    "sodium_and_oqs": _one("a.c", "#include <sodium.h>\n#include <oqs/oqs.h>\nvoid f(void) { OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65); }\n",
                           never=((3, "Ed25519"),)),
}


# ---- S4: operations of the languages the pattern table did not know, and sizes written as a sum ----
_SHA1, _MD5 = "sym SHA1", "sym MD5"
STEPS["s4"] = {
    "perl_digest": _one("a.pl", "use Digest::SHA qw(sha1_hex sha256_hex);\nuse Digest::SHA1;\nuse Digest::MD5;\nuse Digest;\nmy $a = sha1_hex($x);\n"
                        "my $c = Digest::SHA1->new;\nmy $d = Digest::MD5->new;\nmy $e = Digest::MD5::md5_hex($x);\nmy $f = Digest::SHA->new(1);\n"
                        'my $g = Digest->new("MD5");\nmy $h = Digest::SHA->new("sha256");\n',
                        (5, "SHA1", USE), (6, "SHA1", USE), (7, "MD5", USE), (8, "MD5", USE), (9, "SHA1", USE), (10, "MD5", USE),
                        (5, _SHA1, {}), (6, _SHA1, {}), (7, _MD5, {}), (8, _MD5, {}), (9, _SHA1, {}), (10, _MD5, {}), (11, "sym SHA-256", {}),
                        never=((1, "SHA1"), (2, "SHA1"), (3, "MD5"), (11, "SHA1"))),
    "perl_import_over_lines": _one("a.pm", "use Digest::MD5 qw(\n    md5\n    md5_hex\n);\nsub sum { return md5_hex shift }\n", never=((2, "MD5"), (3, "MD5"))),
    "perl_openssl_rsa": _one("a.pl", "use Crypt::OpenSSL::RSA;\nmy $rsa = Crypt::OpenSSL::RSA->generate_key(1024);\n"
                             "my $pub = Crypt::OpenSSL::RSA->new_public_key($s);\nmy $t = $rsa->sign($m);\n$rsa->use_sha1_hash();\n$rsa->use_md5_hash();\n",
                             (2, "RSA", _size(1024)), (3, "RSA", USE), (4, "RSA", USE), (5, "SHA1", USE), (6, "MD5", USE)),
    "perl_cryptx": _one("a.pl", "use Crypt::PK::RSA;\nuse Crypt::PK::DSA;\nuse Crypt::PK::DH;\nuse Crypt::PK::ECC;\nmy $pk = Crypt::PK::RSA->new();\n"
                        "$pk->generate_key(128, 65537);\nmy $d = Crypt::PK::DSA->new();\n$d->generate_key(20, 128);\nmy $h = Crypt::PK::DH->new();\n"
                        "$h->generate_key(128);\nmy $e = Crypt::PK::ECC->new();\n$e->generate_key('secp256r1');\n",
                        (6, "RSA", _size(1024)), (8, "DSA", _size(1024)), (10, "DH", _size(1024)), (12, "EC", USE)),
    "swift_cryptokit": _one("a.swift", "import CryptoKit\nlet a = Insecure.MD5.hash(data: d)\nlet b = Insecure.SHA1.hash(data: d)\nvar h = Insecure.MD5()\n"
                            "let c = SHA256.hash(data: d)\nlet m = HMAC<Insecure.SHA1>.authenticationCode(for: d, using: k)\nlet e = SHA512()\n",
                            (2, "MD5", USE), (3, "SHA1", USE), (4, "MD5", USE), (6, "SHA1", USE), (2, _MD5, {}), (3, _SHA1, {}), (5, "sym SHA-256", {}),
                            (6, "sym HMAC", {}), (7, "sym SHA-512", {})),
    "powershell_create": _one("a.ps1", "$r = [System.Security.Cryptography.RSA]::Create(1024)\n$m = [System.Security.Cryptography.MD5]::Create()\n"
                              "$c = New-Object System.Security.Cryptography.RSACryptoServiceProvider(1024)\n$d = [Security.Cryptography.RSA]::Create(2048)\n"
                              "$h = [System.Security.Cryptography.SHA1]::HashData($b)\n$t = [System.Security.Cryptography.TripleDES]::Create()\n"
                              "$g = [System.Security.Cryptography.DSA]::Create(1024)\n"
                              "$n = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList 1024\n"
                              "Write-Host 'New-Object RSA'\n",
                              (8, "RSA", _size(1024)), (1, "RSA", _size(1024)), (2, "MD5", USE), (3, "RSA", _size(1024)), (4, "RSA", _size(2048)), (5, "SHA1", USE), (6, "3DES", USE),
                              (7, "DSA", _size(1024))),
    "openssl_enc": _one("a.sh", "openssl enc -des3 -in a -out b\nopenssl enc -des-ede3-cbc -in a -out b\nopenssl enc -des-cbc -in a -out b\n"
                        "openssl enc -d -des -in a -out b\nopenssl des3 -in a -out b\nopenssl enc -rc2-cbc -in a\nopenssl enc -aes-256-cbc -in a\n"
                        "openssl enc -aes-128-ecb -in a\nopenssl enc -rc4 -in a\nopenssl enc -e -salt -desx3 -in a\n",
                        (1, "3DES", USE), (2, "3DES", USE), (3, "DES", USE), (4, "DES", USE), (5, "3DES", USE), (6, "RC2", USE), (8, "AES-ECB", USE), (9, "RC4", USE),
                        never=((7, "AES-ECB"), (7, "DES"), (10, "3DES"), (10, "DES"))),
    "powershell_a_holder_of_numbers": _one("a.ps1", "$p = [Security.Cryptography.RSAParameters]::new()\n$q = New-Object System.Security.Cryptography.RSAParameters\n",
                                           (1, "RSA", {"use": "not_established", "use_reason": "creates"}), (2, "RSA", {"use": "not_established", "use_reason": "creates"})),
    "python_rsa_itself": _one("key.py", "import rsa.prime\ndef newkeys(nbits):\n    pass\n__all__ = ['newkeys']\nif __name__ == '__main__':\n    print(1)\n", never=((2, "RSA"), (4, "RSA"))),
    "python_rsa_by_its_module": _one("a.py", "import rsa.key\np, q = rsa.key.newkeys(1024)\n", (2, "RSA", _size(1024))),
    "python_rsa": _one("a.py", "import rsa\n(pub, priv) = rsa.newkeys(512)\n(pub, priv) = rsa.newkeys(nbits=1024)\nrsa.sign(m, priv, 'SHA-1')\nrsa.encrypt(m, pub)\n",
                       (2, "RSA", _size(512)), (3, "RSA", _size(1024)), (4, "RSA", USE), (5, "RSA", USE)),
    "sizes_python": _one("a.py", "from Crypto.PublicKey import RSA\na = RSA.generate(1 << 10)\nb = RSA.generate(0x400)\nB = 2 * 1024\nc = RSA.generate(B)\n",
                         (2, "RSA", _size(1024)), (3, "RSA", _size(1024)), (5, "RSA", _size(2048))),
    "sizes_go": _one("a.go", 'package a\nimport "crypto/rsa"\nconst bits = 1 << 10\nfunc f() {\n\tk, _ := rsa.GenerateKey(rand.Reader, 1<<10)\n'
                     "\tj, _ := rsa.GenerateKey(rand.Reader, bits)\n\tl, _ := rsa.GenerateKey(rand.Reader, 0x400)\n}\n",
                     (5, "RSA", _size(1024)), (6, "RSA", _size(1024)), (7, "RSA", _size(1024))),
    "sizes_java": _one("A.java", 'import java.security.*;\nclass A { void f() {\n  KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
                       "  g.initialize(2 * 512);\n}}\n", (3, "RSA", _size(1024))),
    "sizes_c": _one("a.c", "#define BITS (1 << 10)\nvoid f() {\n  RSA_generate_key_ex(r, 0x400, e, 0);\n  RSA_generate_key_ex(r, BITS, e, 0);\n"
                    "  RSA_generate_key_ex(r, 2 * 512, e, 0);\n}\n", (3, "RSA", _size(1024)), (4, "RSA", _size(1024)), (5, "RSA", _size(1024))),
    "sizes_js": _one("a.js", "const { generateKeyPairSync } = require('crypto');\nconst k = generateKeyPairSync('rsa', { modulusLength: 1 << 10 });\n"
                     "const j = generateKeyPairSync('rsa', { modulusLength: 0x400 });\n", (2, "RSA", _size(1024)), (3, "RSA", _size(1024))),
    # Twins.
    "sizes_plain": _one("a.py", "from Crypto.PublicKey import RSA\na = RSA.generate(2048)\nb = RSA.generate(n << 10)\n",
                        (2, "RSA", _size(2048)), (3, "RSA", _size("undetermined"))),
    "perl_not_called": _one("a.pl", "use Digest::SHA;\n# Digest::SHA->new(1)\nmy $s = \"Digest::SHA->new(1)\";\nmy %h = (md5_hex => 1);\n"
                            "\n=pod\n\nDigest::MD5->new\n\n=cut\n\nmy $z = Digest::SHA->new(256);\n__END__\nDigest::MD5->new\n",
                            (12, "sym SHA-256", {}), never=((2, "SHA1"), (4, "MD5"), (8, "MD5"), (12, "SHA1"), (14, "MD5"), (2, _SHA1), (3, _SHA1), (14, _MD5))),
    "swift_own_type": _one("a.swift", "struct SHA256 { static func hash(data: Data) -> Int { 1 } }\nlet c = SHA256.hash(data: d)\n", never=((2, "sym SHA-256"),)),
}

# ---- M7: the keys in a Kubernetes Secret -----------------------------------------------------------
# @KEY@ and @PEM@ are filled in when the test runs, so no key is stored: P-256 with the scalar 1,
# whose public point is the curve's own generator.
_SECRET = "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.key: "
STEPS["m7"] = {
    "tls_key": ({"a.yaml": _SECRET + "@PEM@\n  password: cGFzc3dvcmQ=\n"}, (), ()),
    "der_under_any_name": ({"a.yaml": "kind: Secret\ndata:\n  any: \"@KEY@\" # x\n"}, (), ()),
    "json_list": ({"a.json": '{"kind": "List", "items": [\n {"kind": "Secret", "data": {\n  "k": "@PEM@"}},\n {"kind": "ConfigMap", "data": {"k": "@PEM@"}}]}\n'}, (), ()),
    "list_item": ({"a.yaml": "kind: List\nitems:\n- data:\n    k: @PEM@\n  kind: Secret\n- kind: ConfigMap\n  data:\n    k: @PEM@\n"}, (), ()),
    "not_a_secret": ({"a.yaml": "kind: ConfigMap\ndata:\n  k: @PEM@\n---\nkind: SealedSecret\ndata:\n  k: @KEY@\n"}, (), ()),
    "an_empty_frame": ({"a.yaml": "kind: Secret\ndata:\n  tls.key: LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCi0tLS0tRU5EIFBSSVZBVEUgS0VZLS0tLS0=\n"}, (), ()),
    "not_a_key": ({"a.yaml": "kind: Secret\ndata:\n  a: YSBwbGFpbiBsb25nIHZhbHVlIHRoYXQgaXMgbm9ib2R5J3Mga2V5IGF0IGFsbA==\n"}, (), ()),
}
# The line of each key that must be there; the rest of the file must give none.
KEY_LINES = {"tls_key": [5], "der_under_any_name": [3], "json_list": [3], "list_item": [4], "not_a_secret": [], "an_empty_frame": [], "not_a_key": []}

# ---- M10: a function of the project with an algorithm's name -------------------------------------
_OWN = {"use": "mention", "use_reason": "own_function"}
STEPS["m10"] = {
    "python": _one("a.py", "import hashlib\ndef md5(x):\n    return x\nmd5('a')\nh = hashlib.md5(b)\n", (4, "MD5", _OWN), (5, "MD5", USE), never=((2, "MD5"), (4, "MD5"))),
    "wrapper": _one("a.py", "import hashlib\ndef md5(x):\n    return hashlib.md5(x).hexdigest()\ny = md5('a')\n", (3, "MD5", USE), (4, "MD5", _OWN)),
    "go": _one("a.go", "package a\nfunc md5(x string) string { return x }\nfunc g() { y := md5(\"a\"); _ = y }\n", (3, "MD5", _OWN)),
    "js": _one("a.js", "function md5(s) { return s; }\nconst sha1 = (s) => s;\nmd5(q);\nsha1(q);\n", (3, "MD5", _OWN), (4, "SHA1", _OWN)),
    "c": _one("a.c", "static int sha1(const char *p) { return 0; }\nint f(void) { return sha1(\"x\"); }\n", (2, "SHA1", _OWN)),
    "rust": _one("a.rs", "fn md5(x: &[u8]) -> u8 { 0 }\nfn b() { let y = md5(b\"a\"); }\n", (2, "MD5", _OWN)),
    "ruby": _one("a.rb", "def md5(x)\n  x\nend\nmd5('a')\n", (4, "MD5", _OWN)),
    "java": _one("A.java", "class A {\n  static String md5(String s) { return s; }\n  void f() { md5(\"a\"); }\n}\n", (3, "MD5", _OWN)),
    "method_on_self": _one("a.py", "class A:\n    def md5(self, x):\n        return x\n    def go(self, x):\n        return self.md5(x)\n", (5, "MD5", _OWN)),
    # Twins: another function of the name is the one called.
    "imported": _one("a.py", "from hashlib import md5\ny = md5(b'a')\n", (2, "MD5", USE)),
    "imported_or_own": _one("a.py", "try:\n    from hashlib import md5\nexcept ImportError:\n    def md5(x):\n        return x\nmd5(b'')\n", (6, "MD5", USE)),
    "a_method_is_not_the_bare_name": _one("a.php", "<?php\nclass A { function md5($x) { return $x; }\n function go() { return md5(2); } }\n", (3, "MD5", USE)),
    "a_method_in_python": _one("a.py", "from hashlib import *\nclass A:\n    def sha1(self, x):\n        return x\n    def go(self, x):\n        return sha1(x)\n",
                               (6, "SHA1", USE)),
    "a_prototype": _one("a.c", "unsigned char *MD5(const unsigned char *d, size_t n, unsigned char *md);\nint f(void) { MD5(a, b, c); }\n", (2, "MD5", USE)),
    "defined_elsewhere": _one("a.js", "md5(q);\n", (1, "MD5", {"use": "not_established"})),
}

# ---- M13: @noble/curves and @noble/ed25519 through the import ------------------------------------
def _on(curve: str) -> dict:
    return {"use": "use", "curve": curve}


STEPS["m13"] = {
    "curves_2": _one("a.ts", "import { p256, p384 as big } from '@noble/curves/nist.js';\nimport { ed25519, x25519 } from '@noble/curves/ed25519.js';\n"
                     "import { ed448, x448 } from '@noble/curves/ed448.js';\nimport * as nist from '@noble/curves/nist.js';\nconst { secretKey } = p256.keygen();\n"
                     "const sig = p256.sign(msg, secretKey);\nconst s2 = big.verify(msg, key);\nconst sh = p256.getSharedSecret(a, b);\nconst e = ed25519.sign(msg, k);\n"
                     "const x = x25519.getSharedSecret(a, b);\nconst f = ed448.verify(s, m, p);\nconst y = x448.scalarMult(a, b);\nconst q = nist.p521.verify(s, m, p);\n",
                     (5, "ECDSA", _on("P-256")), (6, "ECDSA", _on("P-256")), (7, "ECDSA", _on("P-384")), (8, "ECDH", _on("P-256")), (9, "Ed25519", USE),
                     (10, "X25519", USE), (11, "Ed448", USE), (12, "X448", USE), (13, "ECDSA", _on("P-521"))),
    "curves_1": _one("a.js", "const { p256 } = require('@noble/curves/p256');\nconst k = p256.utils.randomPrivateKey();\nconst s = p256.sign(m, k);\nconst n = p256.CURVE.n;\n",
                     (2, "ECDSA", _on("P-256")), (3, "ECDSA", _on("P-256")), never=((4, "ECDSA"),)),
    "ed25519": _one("a.ts", "import * as ed from '@noble/ed25519';\nimport { signAsync as go, verify } from '@noble/ed25519';\nconst pub = await ed.getPublicKeyAsync(k);\n"
                    "const s = ed.sign(m, k);\nconst t = await go(m, k);\nconst v = verify(s, m, pub);\n",
                    (3, "Ed25519", USE), (4, "Ed25519", USE), (5, "Ed25519", USE), (6, "Ed25519", USE)),
    # Twins.
    "another_module": _one("a.ts", "import { p256 } from './mine';\nconst s = p256.sign(m, k);\nconst t = ed.sign(m, k);\n", never=((2, "ECDSA"), (3, "Ed25519"))),
    "a_comment": _one("a.ts", "import { p256 } from '@noble/curves/nist.js';\n// p256.sign(m, k)\n", never=((2, "ECDSA"),)),
}


def _key() -> tuple[str, str]:
    """(DER, PEM) of that key, each in base64."""
    import base64
    import textwrap
    der = bytes.fromhex("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420" + "00" * 31 + "01" + "a14403420004"
                        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    body = "\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64))
    pem = f"-----BEGIN {'PRIVATE'} KEY-----\n{body}\n-----END {'PRIVATE'} KEY-----\n"
    return base64.b64encode(der).decode(), base64.b64encode(pem.encode()).decode()


def write(directory: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        if "@KEY@" in text or "@PEM@" in text:
            der, pem = _key()
            text = text.replace("@KEY@", der).replace("@PEM@", pem)
        (directory / name).write_text(text, encoding="utf-8", newline="\n")


def said(result: dict) -> dict:
    """What the Rust twin is compared on."""
    section = result.get("symmetric") or {}
    evidence = result["evidence"]
    return {"rows": [{k: e[k] for k in FIELDS if k in e} for e in evidence["source_code"]],
            "keys": [{k: e[k] for k in KEY if k in e} for e in evidence["embedded_keys"]],
            "places": [{k: e[k] for k in PLACE if k in e} for e in section.get("places", [])]}


def answers(step: str) -> dict:
    from qrp_mcp.scan import scan_directory
    out = []
    for name, (files, _, _) in STEPS[step].items():
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), files)
            out.append({"name": name, "files": files, **said(scan_directory(d, symmetric=True))})
    return {"cases": out}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    for step in STEPS:
        (FIXTURES / f"row{step}w.json").write_text(json.dumps(answers(step), separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
