"""Task F (0.63.0): the verdict rests on what is used. Each case is a small tree of its own, because the headline is said
of a tree: its files and what must be said of them (`expect`). `python tests/_cases_063f.py fixture` writes Python's
answers, in full, to crates/qrpscan/tests/fixtures/f_trees.json for the Rust twin; without an argument it prints them."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/f_trees.json"

_TOWNS = """AAA AAB AAC AAE AAF BGO BGR BGS BGT CDG CIA DEN DTW EWR FCO GVA HAM IST JFK KZB KZC KZD KZF KZH KZI KZN LAX MUC NRT ORD
PRG SOF VAR VIE WAW ZRH""".split()
_SUITES = "AES DES RC2 RC5 RC6 MD5 SHA CBC GCM CCM CTR CFB OFB PSK SRP DSS RSA DSA ECC KEM MAC PRF KDF XTS".split()


def _rows(form: str, codes: list[str]) -> str:
    return "".join(form.format(c) + "\n" for c in codes)


def _at(codes: list[str], *more: str) -> list[str]:
    return sorted([*codes, *more])


def opens() -> dict:
    """`readiness_open`: the headline, what it could read (None: nothing is open), the families it names."""
    rsa = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
    returned = "export function nameOf(alg) {\n  if (alg === -48) {\n    return 'ML-DSA-44';\n  }\n}\n"
    sha = "DIGEST = 'md5'\nregister(DIGEST, 'the old one')\n"
    return {
        "open/a_returned_name.ts": ({"a.py": rsa, "m.ts": returned}, "classical_only", "hybrid_partial", {"ML-DSA"}),
        "open/two_in_doubt.py": ({"a.py": rsa, "m.ts": returned, "b.py": _MLKEM_IN_DOUBT}, "classical_only", "hybrid_partial", {"ML-DSA", "ML-KEM"}),
        "open/only_a_mention.ts": ({"a.py": rsa, "m.ts": "if (alg === 'ML-DSA-44') {\n  skip();\n}\n"}, "classical_only", None, set()),
        "open/one_is_used.ts": ({"a.py": rsa, "m.ts": returned, "b.py": _MLKEM}, "hybrid_partial", None, set()),
        "open/no_doubt.py": ({"a.py": rsa}, "classical_only", None, set()),
        "open/a_classical_doubt.py": ({"a.py": rsa, "vpn/choices.py": _CHOICES}, "classical_only", None, set()),
        "open/a_hash_in_doubt.py": ({"a.py": rsa, "b.py": sha}, "classical_only", None, set()),
        "open/nothing_decided.ts": ({"m.ts": returned}, "not_established", None, set()),
    }


def codes() -> dict:
    """Point 1: place codes, and the same words where they choose an algorithm."""
    pair = "    ('{0}', '{0} (Town, DE)'),"
    return {
        "codes/airports.py": ({"iata.py": "IATA = [\n" + _rows(pair, _at(_TOWNS, "KZG", "RC4", "MD5", "RS1", "DSA", "DES")) + "]\n"}, {}),
        "codes/after_a_country.py": ({"un.py": "PLACES = [\n" + _rows("    ('FR-{0}', 'FR-{0} (Ville, France)'),", _at(_TOWNS, "KZG", "RC4", "DH")) + "]\n"}, {}),
        "codes/with_a_space.py": ({"un.py": "PLACES = [\n" + _rows("    ('FR {0}', 'FR {0} (Ville, France)'),", _at(_TOWNS, "KZG", "RC4")) + "]\n"}, {}),
        "codes/map.json": ({"towns.json": "{\n" + _rows('  "{0}": "Town",', _at(_TOWNS, "KZG", "RC4")) + '  "ZZZ": "Town"\n}\n'}, {}),
        "codes/objects.ts": ({"towns.ts": "export const TOWNS = [\n" + _rows('  {{ code: "{0}", name: "Town" }},', _at(_TOWNS, "KZG", "RC4")) + "];\n"}, {}),
        "codes/objects_over_lines.json": ({"towns.json": "[\n" + _rows('  {{\n    "iata": "{0}",\n    "name": "Town"\n  }},', _at(_TOWNS, "KZG", "RC4")) + '  {}\n]\n'}, {}),
        "codes/one_line.js": ({"towns.js": "const TOWNS = [" + ", ".join(f'"{c}"' for c in _at(_TOWNS, "KZG", "RC4")) + "];\n"}, {}),
        "codes/items.yaml": ({"towns.yaml": "towns:\n" + _rows('  - "{0}"', _at(_TOWNS, "KZG", "RC4"))}, {}),
        # The word chooses: it stays.
        "words/a_list.py": ({"tls.py": 'ciphers = ["RC4", "DES"]\n'}, {"RC4"}),
        "words/a_suite.py": ({"tls.py": 'ctx.set_ciphers("ECDHE-RSA-RC4-SHA")\n'}, {"RC4", "RSA"}),
        "words/a_long_list.py": ({"tls.py": "ALGORITHMS = [\n" + _rows("    '{0}',", _at(_SUITES, "RC4")) + "]\n"}, {"RC4"}),
        "words/few_neighbours.py": ({"t.py": "X = [\n" + _rows(pair, ["AAA", "AAB", "KZG", "RC4"]) + "]\n"}, {"RC4", "Pairing"}),
        "words/a_choice_among_commands.go": ({"c.go": "package c\n\nfunc f(s string) {\n\tswitch s {\n" + _rows('\tcase "{0}":\n\t\tg()', _at(_TOWNS, "RC4")) + "\t}\n}\n"}, {"RC4"}),
        "words/beside_the_table.py": ({"iata.py": "from Crypto.Cipher import ARC4\nIATA = [\n" + _rows(pair, _at(_TOWNS, "RC4")) + "]\nc = ARC4.new(key)\n"}, {"RC4"}),
        "words/on_the_line_too.py": ({"iata.py": "IATA = [\n" + _rows("    ('{0}', 'Town'),", _TOWNS) + "    ('RC4', ARC4.new(key)),\n]\n"}, {"RC4"}),
    }


_CHOICES = "class Method:\n    RSA_SIGNATURES = 'rsa-signatures'\n    DSA_SIGNATURES = 'dsa-signatures'\n    CHOICES = (Choice(RSA_SIGNATURES, 'RSA'), Choice(DSA_SIGNATURES, 'DSA'))\n    X25519_GROUP = 'x25519'\n    G = Choice(X25519_GROUP, 'X')\n"
_WORKFLOW = "on: push\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps:\n      - run: scp -i ~/.ssh/id_rsa app.apk host:/srv\n"
_RSA = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n"
_MLKEM = "import oqs\nkem = oqs.KeyEncapsulation('ML-KEM-768')\npublic = kem.generate_keypair()\n"
_MLKEM_IN_DOUBT = "PREFERRED_KEM = 'ML-KEM-768'\nregister(PREFERRED_KEM, 'the new one')\n"
_COMPARED = "def kind(alg):\n    return 1 if alg == 'RSA' else 0\n"
# A throwaway key, certificate and OpenPGP key, made for this file with openssl and gpg.
_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDTYCngf14lE6TR
t2rjmIclL7Gi20/z9ysXIJ8Weul+lrCLTXFU0H84261aWVPO/806lCDql6aYK7U5
K/f0EpN/MC+mYGbggRBeFzZzId78JLCf4YH+dGjYYiOILXfgAdim19nXygFnd0w/
toBTw/WAJQ2+3oyE96Ji4OzypCaKYHD6txSuJRFelEGV6ayOqaFwBLIfelxkRZvW
qYXrCCrxj39+ib4BBY1Bvkb0UwMIFSnW6PfX+VdjKjZd6CGtIz7dR0AxzVmJJ25/
y7UzC62cTndhCS7XGqE3QoE9D881y/mFaCGIPJL4xQB5aJ60TbT2BwSuj0gxQie4
uQQIkcypAgMBAAECggEAHZyCIVYWfUE0PMDiM4IhpJ761qK8n6PHoJTMVJzhav93
OfyeXNBckj2MGnUbHYuOV596wQJ/rx+oYpr7QHD9wrqgYkFtCBRsk5HS6ewbzdzh
9XPk/x2VtoKBEcm02mfHzw+8D9PXwIPg5agOcC2qjcojE9Mfgl0inZF/ADrov0ek
PLYZlvvkNZwB2OttScAlzjMgAyUmMSnAyle63HPvuiet1P5/Lrg+HveZQGI3nkDl
Z5wqWMaqKOURF59JpfJnnfvgr2NvCfwGsIoZokI3WozD5syM/k5gFve++7+7fUbd
UL42ETW0TtkwMMDxXCuB7nSliXgi5FLAV8fWoCHBNQKBgQDsm2pFnCt3ko5I/Svx
3Vr0CjNr5q8ogiJXOCKE5NUiKhoYVIm3sqZ+IHbKKg55PUF2yOvTdg7Bwpaw7Nf4
+dQ+qZrLr0KmqxMz3/Hxy0CHXzwASnpBe28UfTJh08ZjpGNxT42yOquc7diTH0yg
sl+A9KettTEcNJ5N2w74265MkwKBgQDks1T/jr2zhQaEGcd0ct0XdSCnOLvGCnWG
s2z0eLIC8ur9Ia58460xj3u8QPu74tksleDB+44Ym/D1tcIFeg/bPsHvTV1Dp98Q
XWjipy1k9Jlhtqdb67waAPnKC6lONMv6A7tLQ/sLRk1LQHsEQBY9xAMg7qttasM6
vy6syjnDUwKBgBboQRS2NvsfpEjqwftrq+eeqTXUIrcwSjTZiXYGVaA2JUqfvKmd
UUM6z2VpRvdz98eRUkupzWny9fXxKEPBpEvgzczUjgZm37gRAXKgdAHnNX7ttwJp
+eoo6NzRzQ5OlxYcVqKfzYem+2XbDOct/dMVXLqTpUqOyZjOEZgEZM6jAoGAEiAM
WnyrmDCwxYNthVMdJqDHx7j9WMK3cceCmRV/tjAeY5VpyMgaj9T5T4Au80MVRy1R
tM4FAvpI7JBNIjX8T7n3kMmm3JfPW/KrP1tUg63HAjGBrg1OyRjOsy6dam9Qwy3M
iDiJCum1coNXvIx/tsF0JgYEXBWcB2njfxo/3bUCgYAjETFS0BM/c492s7azW5MA
QLWm+eVp1Z4WAXHZZZqUxSW10r4NxUmTMzunykJZldMi1j4q5sWtPVWcG/Ww0n8g
BSWwTRert7lA42mDdjHmdWr/CFYeb4kbxnLy/VPefy8m4J7PP2ZG++gV5kEHlwcE
B8JyGcOpwiohp6NlFoIRvA==
-----END PRIVATE KEY-----
"""
_CERTIFICATE = """-----BEGIN CERTIFICATE-----
MIIDCzCCAfOgAwIBAgIUQ01CUpomLSVJjoW7gWd5pLoYG30wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJZi5leGFtcGxlMCAXDTI2MTIzMDA3NTIxOVoYDzIxMjYx
MjA2MDc1MjE5WjAUMRIwEAYDVQQDDAlmLmV4YW1wbGUwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQDcR3EBsbKzSypnVMIs6w8rR5/Nnu/wzqno9LFq5v0k
d+3E6REkwXE0EEOwzI+hVCqv4XYzYdnsUcYXKWV2IG4jUJIkPv+T8Mz+LIdy0Fi8
KXJRYidQat0viFfUMcxWHpDYwzrH4nG6e9gXl5UJV4vQwxYEZ/NkunfO97XceR+v
/Q0xEJTT2le72Yk8gGA7B0Lf0HNOjsPgTYEciFKIjIGifXjzXE1oRQs7YM+O+ShT
hrzXmknUtDzUHnHcfqmREyHg65jJGpqFrFf+TalFp7V9XKxLZeSZQEL3xf42Dtxv
pkXRZz59fA88zYMCcrfMZ8Bbciap+fPSWeEIDP02F949AgMBAAGjUzBRMB0GA1Ud
DgQWBBSzEbTWzr1Mb3rOxeVHc9ynxPSg9zAfBgNVHSMEGDAWgBSzEbTWzr1Mb3rO
xeVHc9ynxPSg9zAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAA
AoJQ27DhCyiyVdW13jWgKPXN4oWWJw9fUuPTld1NCeb9cfj2BF1KSp5ZeVQh9bl1
NrzYl+APapVvc7b1zlj/7EuTRcvvjGILcMPYzMmS04aicJvBiHAFCAFiyC2RuupF
GNzgWx9vPMrdJmNcp3iPyiM0snsqYZUEJg+kke5I18tmJDip7yN5Exx5Uocb6DM2
1+2ckvkNJVTAOMnTR0gsxjHLkHsOj1469rjVaC/rakT7ZHEOkMTzH9/rHBkkvMIF
ZDFcyNLMUZVS74btXB+dqsvxB/iUAdNOJ+BN3vZu1w0Cb1KPr434x4YKNASe1MN/
D/Vl/UkGHxpx7P5RwQHj
-----END CERTIFICATE-----
"""


_ARMOR = """-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEazS9KhYJKwYBBAHaRw8BAQdA5G5BAhV/J7uCocpPFCeLdcmNNw9DAU8wt6Q5
YZvB2vO0GWYgZXhhbXBsZSA8ZkBleGFtcGxlLm9yZz6IkwQTFgoAOxYhBCp5GMgM
KTXTi1wLYJmvLnqYhjNzBQJrNL0qAhsDBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4H
AheAAAoJEJmvLnqYhjNz7JIA/1ouA95LmAbod3T1aeUg9N2SgstXRzXKH4JacCWh
fwrZAP9u4EMO+a4bM41KPxZTuUXcqNyWWXbc1WjwGWYbrdQ5BA==
=CKgD
-----END PGP PUBLIC KEY BLOCK-----
"""


def headlines() -> dict:
    """Point 2: files, the headline, and the families that `because` names."""
    doubt = "not_established"
    return {
        # Named and never seen used: no verdict on the tree.
        "head/choices.py": ({"vpn/choices.py": _CHOICES}, doubt, {"RSA", "DSA", "X25519"}),
        "head/a_key_file_in_a_workflow.yml": ({".github/workflows/release.yml": _WORKFLOW}, doubt, {"RSA"}),
        "head/codes_and_choices.py": ({"vpn/choices.py": _CHOICES, "iata.py": codes()["codes/airports.py"][0]["iata.py"]}, doubt, {"RSA", "DSA", "X25519"}),
        "head/the_new_one_in_doubt.py": ({"a.py": _MLKEM_IN_DOUBT}, doubt, {"ML-KEM"}),
        # In use beside it: that decides, and a doubt adds nothing to it.
        "head/used.py": ({"a.py": _RSA}, "classical_only", set()),
        "head/used_and_a_workflow.py": ({"a.py": _RSA, ".github/workflows/release.yml": _WORKFLOW}, "classical_only", set()),
        "head/used_and_the_new_one_in_doubt.py": ({"a.py": _RSA, "b.py": _MLKEM_IN_DOUBT}, "classical_only", set()),
        "head/both_used.py": ({"a.py": _RSA, "b.py": _MLKEM}, "hybrid_partial", set()),
        "head/used_and_suppressed.py": ({"a.py": _RSA.replace("(2048)", "(2048)  # qrp:ignore[RSA] reason=\"a test\"")}, "classical_only", set()),
        "head/one_use_among_many_names.py": ({"vpn/choices.py": _CHOICES, "a.py": _RSA}, "classical_only", set()),
        # Reassuring only until the doubt is settled.
        "head/the_new_one_used_and_rsa_in_doubt.py": ({"a.py": _MLKEM, "vpn/choices.py": _CHOICES}, doubt, {"RSA", "DSA", "X25519"}),
        # A mention says nothing of the tree.
        "head/compared.py": ({"a.py": _COMPARED}, "unknown", set()),
        "head/compared_beside_the_new_one.py": ({"a.py": _MLKEM, "b.py": _COMPARED}, "pqc_ready", set()),
        # A hash in doubt is no doubt of the public-key question.
        "head/a_hash_in_doubt.py": ({"a.py": "DIGEST = 'md5'\nregister(DIGEST, 'the old one')\n"}, "no_quantum_vulnerable_detected", set()),
        # The import names the algorithm, the call its operation.
        "head/an_operation_of_its_module.py": ({"kem.py": "from pqcrypto.kem.ml_kem_768 import generate_keypair\npk, sk = generate_keypair()\n"}, "pqc_ready", set()),
        "head/an_operation_of_its_module.rs": ({"src/main.rs": "use pqcrypto_mlkem::mlkem768::{\n    keypair,\n};\nfn main() { let (pk, sk) = keypair(); }\n"}, "pqc_ready", set()),
        "head/an_operation_not_called.py": ({"kem.py": "from pqcrypto.kem.ml_kem_768 import generate_keypair\nregister(generate_keypair)\n"}, doubt, {"ML-KEM"}),
        "head/an_operation_of_another.py": ({"kem.py": "from pqcrypto.kem.ml_kem_768 import generate_keypair\npk = other.generate_keypair()\n\ndef generate_keypair():\n    pass\n"}, doubt, {"ML-KEM"}),
        # Always a use: a key, a certificate, a group of TLS.
        "head/a_key_in_the_tree.pem": ({"k.pem": _KEY}, "classical_only", set()),
        "head/a_certificate.crt": ({"c.crt": _CERTIFICATE}, "classical_only", set()),
        "head/a_tls_group.conf": ({"nginx.conf": "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519;\n}\n"}, "classical_only", set()),
        "head/a_server_without_a_group_and_a_name.conf": ({"nginx.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n}\n", "vpn/choices.py": _CHOICES},
                                                          doubt, {"RSA", "DSA", "X25519"}),
    }


def uses() -> dict:
    """What the reading of 185 public trees found in use and labelled as a doubt, each with its twin."""
    java = "import software.amazon.awssdk.services.kms.model.*;\nclass K {\n  void f(KmsClient kms) {\n    %s\n  }\n}\n"
    net = "using Amazon.KeyManagementService;\nclass K {\n  async Task F() {\n    %s\n  }\n}\n"
    web = "const RSA = {\n  name: 'RSASSA-PKCS1-v1_5',\n  modulusLength: 2048,\n  hash: 'SHA-256',\n};\nexport function pick(x) {\n  return %s;\n}\n"
    go = ('package a\n\nimport "github.com/ProtonMail/go-crypto/openpgp/packet"\n\nfunc alg() packet.PublicKeyAlgorithm {\n'
          "\treturn packet.PubKeyAlgoRSA\n}\n%s")
    own = "class Api {\n  string Get(string t) {\n    return RSAEncode(t);\n  }\n  static string RSAEncode(string text) {\n    %s\n  }\n}\n"
    return {
        "uses/kms.java": ({"K.java": java % "kms.createKey(CreateKeyRequest.builder().keySpec(KeySpec.RSA_2048).build());"}, "RSA", "use"),
        "uses/kms.cs": ({"K.cs": net % "await kms.EncryptAsync(new EncryptRequest { KeyId = id, EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256 });"}, "RSA", "use"),
        "uses/kms.py": ({"k.py": "import boto3\nkms = boto3.client('kms')\nkms.create_key(KeySpec='RSA_2048', KeyUsage='SIGN_VERIFY')\n"}, "RSA", "use"),
        "twins/kms_compared.cs": ({"K.cs": net % "if (key.KeySpec == KeySpec.RSA_2048) return;"}, "RSA", "other"),
        "uses/web_crypto.js": ({"a.js": web % "crypto.subtle.generateKey(x, true, ['sign'])"}, "RSA", "not_established"),
        "twins/no_web_crypto.js": ({"a.js": web % "names[x]"}, "RSA", "other"),
        "uses/openpgp_config.go": ({"a.go": go % '\nfunc f() {\n\tcfg := &packet.Config{Algorithm: alg()}\n\topenpgp.NewEntity("a", "", "b", cfg)\n}\n'}, "RSA", "use"),
        "twins/openpgp_name.go": ({"a.go": go % ""}, "RSA", "other"),
        "uses/the_login_hash.rs": ({"a.rs": "async fn f(s: &mut Handle) -> Result<()> {\n    let hash = s.best_supported_rsa_hash().await?.flatten();\n    Ok(())\n}\n"}, "RSA", "use"),
        "uses/own_power.cs": ({"Api.cs": own % 'return BigInteger.ModPow(N(text), N(KEY), N(MODULUS)).ToString("x");'}, "RSA", "use"),
        "twins/own_text.cs": ({"Api.cs": own % 'return text.Replace("+", "-");'}, "RSA", "other"),
        "uses/wireguard.conf": ({"wg0.conf": "[Interface]\nAddress = 10.0.0.1/24\nListenPort = 51820\n\n[Peer]\nPublicKey = CGgIv+Ava2kpGUsLfu1UEbP7mMQSCYL5ByPvBWfAPws=\nAllowedIPs = 10.0.0.2/32\n"}, "X25519", "use"),
        "open/a_key_block_in_a_text.py": ({"t.py": "KEY = '''" + _ARMOR + "'''\n"}, "Ed25519", "not_established"),
        "uses/php_const.php": ({"php_const.php": "<?php\nuse Firebase\\JWT\\JWT;\nclass A {\n  const ALG = 'RS256';\n  function f($p, $k) {\n    return JWT::encode($p, $k, self::ALG);\n  }\n}\n"}, "RSA", "use"),
        "uses/php_prop.php": ({"php_prop.php": "<?php\nuse Firebase\\JWT\\JWT;\nclass A {\n  private $alg = 'RS256';\n  function f($p, $k) {\n    return JWT::encode($p, $k, $this->alg);\n  }\n}\n"}, "RSA", "use"),
        "uses/php_openssl.php": ({"php_openssl.php": "<?php\n$k = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n"}, "RSA", "use"),
        "uses/java_const.java": ({"java_const.java": 'import io.jsonwebtoken.*;\nclass A {\n  private static final SignatureAlgorithm ALG = SignatureAlgorithm.RS256;\n  String f() {\n    return Jwts.builder().signWith(key, ALG).compact();\n  }\n}\n'}, "RSA", "use"),
        "uses/cs_const.cs": ({"cs_const.cs": 'class A {\n  private const string Alg = SecurityAlgorithms.RsaSha256;\n  void F() {\n    var c = new SigningCredentials(key, Alg);\n  }\n}\n'}, "RSA", "use"),
        "uses/ts_opts.ts": ({"ts_opts.ts": "import * as jwt from 'jsonwebtoken';\nconst options: jwt.SignOptions = { algorithm: 'RS256', expiresIn: '1h' };\nexport const s = (p, k) => jwt.sign(p, k, options);\n"}, "RSA", "use"),
        "uses/rs_jwt.rs": ({"rs_jwt.rs": 'use jsonwebtoken::{encode, Header, Algorithm, EncodingKey};\nfn f() { let t = encode(&Header::new(Algorithm::RS256), &c, &EncodingKey::from_rsa_pem(k)?); }\n'}, "RSA", "use"),
        "uses/py_settings.py": ({"py_settings.py": "SIMPLE_JWT = {\n    'ALGORITHM': 'RS256',\n    'SIGNING_KEY': key,\n}\n"}, "RSA", "use"),
        "uses/rs_ssh.rs": ({"rs_ssh.rs": 'use russh::keys::ssh_key::Algorithm;\nfn f() {\n    let k = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();\n}\n'}, "Ed25519", "use"),
        "uses/stellar.ts": ({"stellar.ts": "import { Keypair } from '@stellar/stellar-sdk';\nconst k = Keypair.fromSecret(s);\nk.sign(d);\n"}, "Ed25519", "use"),
        "twins/php_const_shown.php": ({"php_const_shown.php": "<?php\nuse Firebase\\JWT\\JWT;\nclass A {\n  const ALG = 'RS256';\n  function f() {\n    return show(self::ALG);\n  }\n}\n"}, "RSA", "other"),
        "twins/cs_const_compared.cs": ({"cs_const_compared.cs": 'class A {\n  private const string Alg = SecurityAlgorithms.RsaSha256;\n  bool F(string a, SigningCredentials c) {\n    return a == Alg;\n  }\n}\n'}, "RSA", "other"),
        "twins/py_other_dictionary.py": ({"py_other_dictionary.py": "CHOICES = {\n    'ALGORITHM': 'RS256',\n}\n"}, "RSA", "other"),
        "uses/the_order_of_a_handshake.rs": ({"a.rs": "fn f() -> Preferred {\n    Preferred {\n        kex: Cow::Borrowed(&[\n            kex::MLKEM768X25519_SHA256,\n            kex::CURVE25519,\n        ]),\n        ..Default::default()\n    }\n}\n"}, "ML-KEM", "use"),
        "uses/a_list_of_envoy.yaml": ({"envoy.yaml": "tls_params:\n  cipher_suites:\n    - ECDHE-RSA-AES128-GCM-SHA256\n  ecdh_curves:\n    # the hybrid first\n    - X25519MLKEM768\n    - X25519\n"}, "ML-KEM", "use"),
        "twins/a_list_of_words.yaml": ({"a.yaml": "seen:\n  - X25519MLKEM768\n  - X25519\n"}, "ML-KEM", "not_established"),
        "uses/asked_of_an_authenticator.ts": ({"r.ts": "export const options = {\n  pubKeyCredParams: [\n    { type: 'public-key', alg: -257 },\n  ],\n};\n"}, "RSA", "use"),
        "twins/asserted_over_lines.ts": ({"r.test.ts": "Deno.test('a', () => {\n  assertEquals(\n    options.pubKeyCredParams,\n    [\n      { alg: -48, type: 'public-key' },\n      { alg: -257, type: 'public-key' },\n    ],\n  );\n});\n"}, "RSA", "other"),
        # A service's SDK is no library of one algorithm: its import names none.
        "twins/an_sdk_error.ts": ({"a.ts": "import { NotFoundError } from '@stellar/stellar-sdk';\nthrow new NotFoundError('x');\n"}, "Ed25519", "none"),
        "twins/an_sdk_type.ts": ({"a.ts": "import type { HorizonApi } from '@stellar/stellar-sdk/lib/esm/horizon/horizon_api';\nexport type A = HorizonApi.Root;\n"}, "Ed25519", "none"),
        "twins/an_sdk_server.ts": ({"a.ts": "import { Horizon } from '@stellar/stellar-sdk';\nexport const s = new Horizon.Server(url);\n"}, "Ed25519", "none"),
        "uses/an_sdk_key_that_signs.ts": ({"a.ts": "import { Keypair } from '@stellar/stellar-sdk';\nexport function f(s, d) {\n  const k = Keypair.fromSecret(s);\n  return k.sign(d);\n}\n"}, "Ed25519", "use"),
        "twins/a_library_of_one_algorithm.ts": ({"a.ts": "import nacl from 'tweetnacl';\nregister(nacl);\n"}, "Ed25519", "not_established"),
        "twins/another_of_one_algorithm.ts": ({"a.ts": "import * as ed from '@noble/ed25519';\nregister(ed);\n"}, "Ed25519", "not_established"),
        "uses/a_listener.tf": ({"main.tf": 'resource "aws_lb_listener" "a" {\n  port     = 443\n  protocol = "HTTPS"\n  certificate_arn = aws_acm_certificate.site.arn\n}\n'}, "ECDH", "use"),
        "uses/a_contract.sol": ({"C.sol": 'pragma solidity ^0.8.24;\nimport {RSA} from "@openzeppelin/contracts/utils/cryptography/RSA.sol";\ncontract C {\n    function f() external view {\n        bool ok = RSA.pkcs1Sha256(message, signature, exponent, modulus);\n    }\n}\n'}, "RSA", "use"),
        "uses/star_import.py": ({"k.py": "from pqcrypto.kem.ml_kem_768 import *\npk, sk = generate_keypair()\n"}, "ML-KEM", "use"),
        "twins/star_import.py": ({"k.py": "from pqcrypto.kem.ml_kem_768 import *\n"}, "ML-KEM", "other"),
        "twins/built_in.cfg": ({"u-boot.cfg": "CONFIG_ECDSA=y\nCONFIG_RSA=y\n"}, "RSA", "not_established"),
        "twins/left_out.cfg": ({"u-boot.cfg": "CONFIG_ECDSA=n\nCONFIG_RSA=n\n"}, "RSA", "other"),
        "twins/a_constant_that_is_read.php": ({"J.php": "<?php\nclass J {\n    const RS256 = 'RS256';\n    function f($t) {\n        switch ($this->a) {\n            case self::RS256:\n                return $this->g($t);\n        }\n    }\n}\n"}, "RSA", "not_established"),
    }


def judges() -> dict:
    """Point 4: what the two judges found. Files, then by family what must be said of it: `use`, `other` or `none`."""
    docstring = ('import secrets\n\n\ndef test_generate():\n    """\n    Token.generate() must use secrets.choice (CSPRNG), not random.choice\n'
                 "    (Mersenne Twister).\n    \"\"\"\n    %s\n")
    offer = ("import { createHash } from 'node:crypto';\nexport const readme = (links) => `The %s of ${links ? `\nQt's address` : `the archive`} is\n`;\n"
             "export async function sum(url) {\n  const r = await fetch(url);\n  if (!r.ok) throw new Error(`HTTP ${r.status}`);\n"
             "  const hash = createHash('sha256');\n  return hash.digest('hex');\n}\n")
    parent = ("package a;\nimport javax.crypto.SecretKeyFactory;\npublic class Base {\n  private final String mAlgorithm;\n"
              "  public Base(final StringBuilder pass, final String algorithm) {\n    %s\n  }\n"
              "  void init() throws Exception {\n    SecretKeyFactory.getInstance(mAlgorithm).generateSecret(spec);\n  }\n}\n")
    child = 'package a;\npublic class Single extends Base {\n  public Single(final StringBuilder pass) {\n    super(pass, "PBEWithMD5AndDES");\n  }\n}\n'
    return {
        "judges/docstring.py": ({"test_models.py": docstring % "assert generate()"}, {"CSPRNG": "none"}),
        "judges/docstring_twin.py": ({"test_models.py": docstring % "return secrets.choice('ab')"}, {"CSPRNG": "use"}),
        "judges/long_text_on_one_line.py": ({"a.py": 'import secrets\nA = """secrets.choice(x)"""\nB = \'"""\'\nC = secrets.choice(B)  # """\nD = secrets.token_hex(8)\n'}, {"CSPRNG": "use"}),
        "judges/files_by_their_ending.ps1": ({"publish.ps1": "foreach ($sha in Get-ChildItem $Dir -Recurse -Filter *.sha1) {\n  Get-Content $sha\n}\n"}, {"SHA1": "other"}),
        "judges/files_by_their_ending.sh": ({"check.sh": "for f in *.sha1; do cat $f; done\n"}, {"SHA1": "other"}),
        "judges/a_member_of_a_class.groovy": ({"T.groovy": "def t = service.create(DATA, TSPAlgorithms.SHA1, policy)\n"}, {"SHA1": "not_established"}),
        "judges/files_and_a_hash.ps1": ({"publish.ps1": "Get-FileHash -Algorithm SHA1 a.zip > a.zip.sha1\n"}, {"SHA1": "use"}),
        "judges/a_template_in_a_template.mjs": ({"offer.mjs": offer % "source"}, {"SHA-256": "use"}),
        "judges/a_template_twin.mjs": ({"offer.mjs": "export const t = (x) => `a ${x ? `createHash('sha256')` : ''} b`;\nimport { createHash } from 'node:crypto';\n"}, {"SHA-256": "none"}),
        "judges/a_call_in_a_template_in_a_template.mjs": ({"offer.mjs": "import { createHash } from 'node:crypto';\nexport const t = (x) => `a ${x.map((y) => `- ${createHash('sha256').update(y).digest('hex')}\n`)} b`;\n"}, {"SHA-256": "use"}),
        "judges/to_the_class_above.java": ({"a/Base.java": parent % "mAlgorithm = algorithm;", "a/Single.java": child}, {"DES": "use", "MD5": "use"}),
        "judges/to_a_class_above_that_shows_it.java": ({"a/Base.java": parent % "log(algorithm);", "a/Single.java": child}, {"DES": "not_established", "MD5": "not_established"}),
        "judges/to_a_class_that_is_not_here.java": ({"a/Single.java": child}, {"DES": "not_established", "MD5": "not_established"}),
        "judges/a_long_list.py": ({"names.py": "".join(f"register('md5', {n})\n" for n in range(56))}, {"MD5": "not_established"}),
    }


def trees() -> dict:
    return {**codes(), **headlines(), **opens(), **uses(), **judges()}


def answer(root: Path) -> dict:
    from qrp_mcp import cyclonedx
    from qrp_mcp.scan import scan_directory
    r = scan_directory(root, symmetric=True)
    line = ("path", "line", "algorithm", "evidence_kind", "not_a_use_rule", "use", "use_reason")
    return {"summary": r["summary"],
            "findings": [[f["algorithm_family"], f.get("use_counts")] for f in r["findings"]],
            "rows": {c: [[x.get(k) for k in line] for x in rows if "path" in x] for c, rows in r["evidence"].items() if rows},
            "symmetric": [[x.get(k) for k in ("path", "line", "algorithm", "use", "use_reason")] for x in r["symmetric"]["places"]],
            "cut": [[c["name"], p["name"], p["value"]] for c in cyclonedx.build(r)["components"] for p in c.get("properties") or []
                    if p["name"].endswith(":not_listed")],
            "random": [[x.get("path"), x.get("line")] for x in (r["randomness"] or {}).get("calls") or []]}


def answers(root: Path) -> dict:
    out = {}
    for n, (name, (files, *_)) in enumerate(trees().items()):
        folder = root / f"t{n}"
        for path, text in files.items():
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_text(text, encoding="utf-8", newline="\n")
        out[name] = answer(folder)
    return json.loads(json.dumps(out))


if __name__ == "__main__":
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        got = answers(Path(folder))
    if sys.argv[1:] == ["fixture"]:
        FIXTURE.write_text(json.dumps({n: {"files": t[0], "want": got[n]} for n, t in trees().items()}, indent=1) + "\n",
                           encoding="utf-8", newline="\n")
    else:
        for name, said in got.items():
            s = said["summary"]
            print(name, s["pqc_readiness"], {k: v for k, v in s["readiness_by_role"].items() if v not in ("none_found", False, True)}, said["findings"])
            if "-v" in sys.argv:
                print("   ", s["readiness_not_established"], said["rows"], said["symmetric"], said["random"])
