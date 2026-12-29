"""One CBOM component per variant (W4): `AES-256-GCM`, `3DES-CBC`, `HMAC-SHA-256`, as `RSA-2048` and
`ML-KEM-768` have been, with the size, mode, padding, functions, identifier and levels in the
schema's own fields. Until then the component was `AES`, and what was known of a place stood only in
the text of its occurrence. Each program has a twin the rules must leave general."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from qrp_mcp import cyclonedx, symuse
from qrp_mcp.scan import scan_directory

ROOT = Path(__file__).resolve().parent.parent


def build(tmp_path, files: dict[str, str]) -> dict:
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    return cyclonedx.build(scan_directory(tmp_path, symmetric=True))


def algorithms(bom: dict) -> dict[str, dict]:
    return {c["name"]: c for c in bom["components"]
            if (c.get("cryptoProperties") or {}).get("assetType") == "algorithm"}


def places(c: dict) -> set:
    return {(o["location"], o["line"]) for o in (c.get("evidence") or {}).get("occurrences", [])}


def said(name: str, text: str) -> dict[int, str]:
    """line -> the variant, from the section's own fields."""
    from qrp_mcp import standards
    return {r["line"]: standards.variant(r) for r in symuse.section([name], lambda _: text)["places"]
            if r["algorithm"] != "CSPRNG"}


# --- 1. One component per variant ---------------------------------------------------------------------

JS = ("const c = require('crypto');\nc.createCipheriv('aes-256-gcm', k, i);\nc.createCipheriv('aes-128-cbc', k, i);\n"
      "c.createCipheriv(name, k, i);\nc.createCipheriv('des-ede3-cbc', k, i);\nc.createHmac('sha256', k);\n"
      "c.pbkdf2Sync(p, s, 9, 32, 'sha256');\nc.createHmac(d, k);\n")


def test_a_component_per_variant_with_the_schemas_fields(tmp_path):
    got = algorithms(build(tmp_path, {"a.js": JS}))
    fields = {n: c["cryptoProperties"]["algorithmProperties"] for n, c in got.items()}
    assert fields["AES-256-GCM"] == {"primitive": "ae", "parameterSetIdentifier": "256", "mode": "gcm",
                                     "cryptoFunctions": ["encrypt", "decrypt"], "classicalSecurityLevel": 256,
                                     "nistQuantumSecurityLevel": 5}
    assert fields["AES-128-CBC"]["mode"] == "cbc" and fields["AES-128-CBC"]["primitive"] == "block-cipher"
    assert fields["3DES-CBC"]["mode"] == "cbc" and "3DES" not in got
    assert fields["HMAC-SHA-256"]["cryptoFunctions"] == ["tag"]
    assert "PBKDF2-HMAC-SHA-256" in got and "AES" not in got
    assert places(got["HMAC"]) == {("a.js", 8)}                  # no digest said: the general one, beside it
    assert places(got["HMAC-SHA-256"]) == {("a.js", 6)}


def test_the_same_places_in_a_file_with_every_spelling(tmp_path):
    """No place comes or goes with the variants: the places are those of the scan itself."""
    text = JS + "const kk = crypto.randomBytes(32);\nc.createCipheriv('aes-256-ecb', kk, null);\n"
    (tmp_path / "a.js").write_text(text, encoding="utf-8")
    doc = scan_directory(tmp_path, symmetric=True)
    want = {(r["path"], r["line"]) for r in doc["symmetric"]["places"] if r["algorithm"] != "CSPRNG"}
    got = set().union(*(places(c) for c in algorithms(cyclonedx.build(doc)).values()))
    assert want and want <= got
    assert {line for _, line in got} >= {2, 3, 4, 5, 6, 7, 8, 10}


def test_a_row_of_the_core_goes_to_the_variant_with_all_it_says(tmp_path):
    c = algorithms(build(tmp_path, {"a.js": JS}))["3DES-CBC"]
    own = {p["name"]: p["value"] for p in c["properties"]}
    assert own["qrp:family"] == "3DES" and own["qrp:classification"] == "deprecated_weak"
    assert len(json.loads(own["qrp:confidence"])) == len(c["evidence"]["occurrences"]) == 1


def test_no_place_is_in_two_components_of_a_family(tmp_path):
    files = {"a.js": JS, "sshd_config": "Ciphers aes256-ctr,aes128-ctr,aes256-ctr\nMACs hmac-sha2-256\n",
             "A.java": 'import javax.crypto.*;\nclass A { void f() {\nCipher.getInstance("DESede/CBC/PKCS5Padding");\n'
                       'Cipher.getInstance("DESede");\nCipher.getInstance("AES/ECB/NoPadding");\n'
                       'Cipher.getInstance("AES_256/ECB/NoPadding");\nCipher.getInstance("DES/CBC/PKCS5Padding");\n} }\n'}
    got = algorithms(build(tmp_path, files))
    for family in ("AES", "3DES", "DES", "HMAC"):
        parts = [places(c) for n, c in got.items() if n == family or n.startswith(family + "-")]
        assert parts and len(set().union(*parts)) == sum(map(len, parts)), family
    # Two sizes on one line: what they agree on, and both said.
    ctr = got["AES-CTR"]
    assert ("sshd_config", 1) in places(ctr) and "AES-256-CTR" not in got
    assert "[variants: AES-128-CTR, AES-256-CTR]" in ctr["evidence"]["occurrences"][0]["additionalContext"]
    three = got["3DES-CBC"]["cryptoProperties"]["algorithmProperties"]
    assert "3DES" in got and "padding" not in three              # a.js does not say it, A.java does
    des = got["DES-CBC"]["cryptoProperties"]["algorithmProperties"]
    assert des["padding"] == "pkcs5"
    assert des["parameterSetIdentifier"] == "56"


# --- 2. Identifiers and levels ------------------------------------------------------------------------

def test_the_identifiers_and_levels_are_the_standards(tmp_path):
    from qrp_mcp import standards
    text = "import hashlib\n" + "".join(f"hashlib.{h}(b'')\n" for h in (
        "sha256", "sha384", "sha512", "sha3_256", "md5", "sha1"))
    got = algorithms(build(tmp_path, {"a.py": text, "a.js": JS}))
    level = lambda n, k: got[n]["cryptoProperties"]["algorithmProperties"].get(k)  # noqa: E731
    assert [(got[n]["cryptoProperties"]["oid"], level(n, "classicalSecurityLevel"), level(n, "nistQuantumSecurityLevel"))
            for n in ("SHA-256", "SHA-384", "SHA-512", "SHA3-256")] == [
        ("2.16.840.1.101.3.4.2.1", 128, 2), ("2.16.840.1.101.3.4.2.2", 192, 4),
        ("2.16.840.1.101.3.4.2.3", 256, None), ("2.16.840.1.101.3.4.2.8", 128, 2)]
    assert got["AES-256-GCM"]["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.1.46"
    assert got["HMAC-SHA-256"]["cryptoProperties"]["oid"] == "1.2.840.113549.2.9"
    for name in ("MD5", "SHA1", "3DES-CBC"):                     # no number in the standard: none here, and why
        assert level(name, "classicalSecurityLevel") is level(name, "nistQuantumSecurityLevel") is None
        why = json.loads(next(p["value"] for p in got[name]["properties"] if p["name"] == "qrp:standard"))
        assert "SP 800-57" in why["not_stated"]
    t = standards.table()
    for part in ("oid", "classical", "quantum"):
        assert all(source in t["sources"] and re.compile(k) for k, (_, source) in t[part].items())


def test_the_public_key_components_that_had_none(tmp_path):
    """A group or a key exchange offered alone, and what a policy fixes, by the same table; a hybrid
    has no number of its own in a standard, and says so."""
    from qrp_mcp import standards
    alone = " (TLS group offered alone)"
    want = {"secp384r1" + alone: ("1.3.132.1.12", 192, 0), "X25519" + alone: ("1.3.101.110", 128, 0),
            "ffdhe2048" + alone: (None, 112, 0), "ffdhe4096" + alone: (None, None, 0),
            "diffie-hellman-group14-sha256 (SSH key exchange offered alone)": (None, 112, 0),
            "ECDHE-brainpoolP256r1": ("1.3.132.1.12", 128, 0), "ECDSA-SHA-256": ("1.2.840.10045.4.3.2", None, 0),
            "ECDSA": (None, None, 0), "ECDSA-secp384r1-SHA-256": ("1.2.840.10045.4.3.2", None, 0),
            "ML-KEM": (None, None, None),
            "ChaCha20-Poly1305": (None, None, None),    # also the name of OpenSSH's own construction
            "X25519MLKEM768": (None, None, None), "RSAES": (None, None, None)}
    made = [{"name": n, "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {}}} for n in want]
    standards.describe(made)
    for c in made:
        own = c["cryptoProperties"]["algorithmProperties"]
        assert (c["cryptoProperties"].get("oid"), own.get("classicalSecurityLevel"),
                own.get("nistQuantumSecurityLevel")) == want[c["name"]], c["name"]
    assert "a hybrid" in json.dumps(made[-2]["properties"]) and "properties" not in made[-1]


def test_a_name_and_its_identifier_agree_with_the_core_and_the_policies():
    from qrp_mcp import implied, standards
    for family, oid in cyclonedx._OID_BY_FAMILY.items():
        assert (standards._of("oid", family) or [oid])[0] == oid
    for name, fields in implied.ALGORITHMS.items():              # one name for a thing seen and a thing implied
        m = re.fullmatch(r"AES-(\d+)-(\w+)", name)
        if m:
            row = {"algorithm": "AES", "bits": m[1], "mode": {"KW": "wrap"}.get(m[2], m[2].lower())}
            assert standards.variant(row) == name
            own = standards.fields(name, "block-cipher", [row])
            assert {k: own.get(k) for k in fields} == fields


def test_one_table_of_standards_for_both_engines():
    from qrp_mcp import standards
    ours = Path(standards.__file__).parent / "data" / "standards.json"
    assert ours.read_text(encoding="utf-8") == (ROOT / "crates/qrpscan/rules/standards.json").read_text(encoding="utf-8")


# --- 3. The key size from the key ---------------------------------------------------------------------

PY = "import os, secrets\nfrom cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
GO = 'package a\nimport (\n"crypto/aes"\n"crypto/cipher"\n"crypto/des"\n)\n'
JAVA = "import javax.crypto.*;\nimport javax.crypto.spec.*;\nclass A { void f(byte[] p, boolean q) {\n"
CS = "using System.Security.Cryptography;\nclass A { void F(byte[] p) {\n"
SIZES = [
    ("a.py", PY + "def f(iv):\n    k = os.urandom(32)\n    Cipher(algorithms.AES(k), modes.CBC(iv))\n", 5, "AES-256-CBC"),
    ("a.py", PY + "N = 256 // 8\nK = secrets.token_bytes(N)\ndef f(iv):\n    Cipher(algorithms.AES(K), modes.CBC(iv))\n", 6, "AES-256-CBC"),
    ("a.py", PY + "def f(iv):\n    k = os.urandom(64)\n    Cipher(algorithms.AES(k), modes.XTS(iv))\n", 5, "AES-256-XTS"),
    ("a.go", GO + "func f() {\n\tk := make([]byte, 32)\n\tb, err := aes.NewCipher(k)\n\tg, err := cipher.NewGCM(b)\n}\n", 9, "AES-256-GCM"),
    ("a.go", GO + "func f() {\n\tvar k [16]byte\n\tb, err := aes.NewCipher(k[:])\n\tg, err := cipher.NewGCM(b)\n}\n", 10, "AES-128-GCM"),
    ("a.go", GO + "func f(k []byte) {\n\tb, _ := des.NewTripleDESCipher(k)\n\tcipher.NewCBCEncrypter(b, iv)\n}\n", 8, "3DES-CBC"),
    ("A.java", JAVA + 'byte[] k = new byte[32];\nnew SecretKeySpec(k, "AES");\n} }\n', 5, "AES-256"),
    ("A.java", JAVA + 'KeyGenerator g = KeyGenerator.getInstance("AES");\ng.init(256);\nSecretKey k = g.generateKey();\n'
                      'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\nc.init(Cipher.ENCRYPT_MODE, k);\n} }\n', 7, "AES-256-GCM"),
    ("a.js", "const crypto = require('crypto');\nfunction f() {\n const k = crypto.randomBytes(32);\n"
             " return crypto.subtle.importKey('raw', k, 'AES-GCM', true, []);\n}\n", 4, "AES-256-GCM"),
    ("A.cs", CS + "using var a = Aes.Create();\na.KeySize = 256;\na.Mode = CipherMode.CBC;\n} }\n", 3, "AES-256-CBC"),
    ("A.cs", CS + "var k = RandomNumberGenerator.GetBytes(32);\nvar a = new AesGcm(k);\n} }\n", 4, "AES-256-GCM"),
]
NOT_CERTAIN = [
    ("a.py", PY + "k = os.urandom(32)\ndef f(k, iv):\n    Cipher(algorithms.AES(k), modes.CBC(iv))\n", 5, "AES-CBC"),
    ("a.py", PY + "def f(iv, q):\n    k = os.urandom(32)\n    if q:\n        k = os.urandom(16)\n    Cipher(algorithms.AES(k), modes.CBC(iv))\n", 7, "AES-CBC"),
    ("a.py", PY + "def f(iv):\n    k = load()\n    Cipher(algorithms.AES(k), modes.CBC(iv))\ndef g():\n    k = os.urandom(32)\n", 5, "AES-CBC"),
    ("a.py", PY + "def f(iv):\n    k = os.urandom(20)\n    Cipher(algorithms.AES(k), modes.CBC(iv))\n", 5, "AES-CBC"),
    ("a.go", GO + "func f(n int) {\n\tk := make([]byte, n)\n\tb, err := aes.NewCipher(k)\n\tg, err := cipher.NewGCM(b)\n}\n", 9, "AES-GCM"),
    ("a.go", GO + "func f() {\n\tk := make([]byte, 32)\n\tk = k[:n]\n\tb, err := aes.NewCipher(k)\n\treturn b\n}\n", 10, "AES"),
    ("a.go", GO + "func f(k []byte) {\n\tb, _ := des.NewTripleDESCipher(k)\n\tcipher.NewCBCEncrypter(b, iv)\n\tuse(b)\n}\n", 8, "3DES"),
    ("A.java", JAVA + 'new SecretKeySpec(p, "AES");\n} }\n', 4, "AES"),
    ("A.java", JAVA + 'KeyGenerator g = KeyGenerator.getInstance("AES");\ng.init(q ? 128 : 256);\n} }\n', 4, "AES"),
    ("A.cs", CS + "using var a = Aes.Create();\na.KeySize = 256;\na.Key = p;\n} }\n", 3, "AES"),
]


@pytest.mark.parametrize("name,text,line,wanted", SIZES)
def test_the_key_says_its_size(name, text, line, wanted):
    assert said(name, text)[line] == wanted


@pytest.mark.parametrize("name,text,line,wanted", NOT_CERTAIN)
def test_a_key_that_is_not_certain_says_none(name, text, line, wanted):
    assert said(name, text)[line] == wanted


def test_what_gives_the_size_is_no_place_of_its_own():
    for name, text, *_ in SIZES + NOT_CERTAIN:
        rows = symuse.section([name], lambda _, t=text: t)["places"]
        assert {r["symbol"].rpartition(".")[2] for r in rows}.isdisjoint({"init", "KeySize", "make", "generateKey"})


# --- 4. The digest by a name ---------------------------------------------------------------------------

DIGESTS = [
    ("a.py", "import hashlib, hmac\nD = hashlib.sha256\ndef f(k, m):\n    return hmac.new(k, m, D)\n", 4, "HMAC-SHA-256"),
    ("a.py", "import hashlib, hmac\ndef f(k, m):\n    d = 'sha512'\n    return hmac.new(k, m, d)\ndef g(k):\n    d = 'md5'\n", 4, "HMAC-SHA-512"),
    ("a.go", 'package a\nimport (\n"crypto/hmac"\n"crypto/sha256"\n)\nfunc f(k []byte) {\n\th := sha256.New\n\thmac.New(h, k)\n}\n', 8, "HMAC-SHA-256"),
    ("a.c", "void f(void) {\n  const EVP_MD *md = EVP_sha256();\n  PKCS5_PBKDF2_HMAC(p, n, s, l, 9, md, 32, o);\n}\n", 3, "PBKDF2-HMAC-SHA-256"),
    ("a.js", "const crypto = require('crypto');\nconst h = 'sha512';\ncrypto.createHmac(h, k);\n", 3, "HMAC-SHA-512"),
    ("a.php", "<?php\n$a = 'sha384';\nhash_hmac($a, $d, $k);\n", 3, "HMAC-SHA-384"),
    ("a.rb", "d = OpenSSL::Digest.new('sha256')\nOpenSSL::HMAC.hexdigest(d, k, x)\n", 2, "HMAC-SHA-256"),
    # The twins: a parameter, two values, a key that is itself a digest.
    ("a.py", "import hashlib, hmac\nD = hashlib.sha256\ndef f(k, m, D):\n    return hmac.new(k, m, D)\n", 4, "HMAC"),
    ("a.py", "import hashlib, hmac\ndef f(k, m, q):\n    d = hashlib.sha1 if q else hashlib.sha256\n    return hmac.new(k, m, d)\n", 4, "HMAC"),
    ("a.py", "import hashlib, hmac\ndef f(p, m, d):\n    k = hashlib.sha256(p).digest()\n    return hmac.new(k, m, d)\n", 4, "HMAC"),
]


@pytest.mark.parametrize("name,text,line,wanted", DIGESTS)
def test_the_digest_through_a_name(name, text, line, wanted):
    assert said(name, text)[line] == wanted


# The same programs for the Rust engine: `python tests/test_variants_in_cbom.py` (PYTHONPATH=src) writes them.
ANSWERS = ROOT / "crates/qrpscan/tests/fixtures/symuse_variants.json"


def answers() -> list:
    return [[name, text, symuse.section([name], lambda _, t=text: t)] for name, text, *_ in
            [*SIZES, *NOT_CERTAIN, *DIGESTS, ("a.js", JS), ("sshd_config", "Ciphers aes256-ctr,aes128-ctr\nMACs hmac-sha2-256\n")]]


def test_the_rust_fixture_holds_todays_answers():
    assert json.loads(ANSWERS.read_text(encoding="utf-8")) == answers()


# --- 5. Named and not used -------------------------------------------------------------------------------

def test_an_asset_that_is_only_named_does_not_look_used(tmp_path):
    bom = build(tmp_path, {"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa, x25519\n"
                                   "k = rsa.generate_private_key(65537, 2048)\n"})
    got = {c["name"]: c for c in bom["components"] if c["type"] == "cryptographic-asset"}
    assert got["RSA-2048"].get("scope") is None and "description" not in got["RSA-2048"]
    named = got["X25519"]
    assert not places(named) and named["scope"] == "excluded" and "no place that uses it" in named["description"]
    assert any(p["name"] == "qrp:named_not_used" for p in named["properties"])


def test_an_asset_that_a_used_one_points_to_is_not_excluded():
    named = {"bom-ref": "crypto:a", "name": "A", "_named": [{}], "cryptoProperties": {"assetType": "algorithm"}}
    other = {**named, "bom-ref": "crypto:b"}
    used = {"bom-ref": "protocol:p", "name": "P", "evidence": {"occurrences": [{}]}, "cryptoProperties": {
        "protocolProperties": {"cipherSuites": [{"name": "s", "algorithms": ["crypto:a"]}]}}}
    cyclonedx._named_only([named, other, used], [])
    assert "scope" not in named and other["scope"] == "excluded"


if __name__ == "__main__":
    ANSWERS.write_text(json.dumps(answers(), indent=1) + "\n", encoding="utf-8", newline="\n")
