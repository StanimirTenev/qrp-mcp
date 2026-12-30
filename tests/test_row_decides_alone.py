"""W11 and W12 (30.12.2026): whether a place is an occurrence is decided by its own row, not by what another
file of the tree holds; a call into a library the scan did not know, and a setting of a configuration file,
were doubts; and what the hash section calls a use is one."""
from __future__ import annotations

import json

import pytest

from qrp_mcp import cyclonedx
from qrp_mcp.scan import scan_directory

INDIRECT = 'import hashlib\n\ndef f(data):\n    return getattr(hashlib, "sha1")(data)\n'
DIRECT = 'import hashlib\nh = hashlib.sha1(b"x")\n'


def _build(root, files):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    result = scan_directory(root, symmetric=True)
    return result, {c["name"]: c for c in cyclonedx.build(result)["components"]}


def _apart(component):
    said = {p["name"]: p["value"] for p in component["properties"]}
    return {(p["location"], p["line"]) for p in json.loads(said.get("qrp:not_established", "[]"))}


def _places(component):
    return {(o["location"], o["line"]) for o in (component.get("evidence") or {}).get("occurrences", [])}


def test_the_same_line_says_the_same_beside_another_file(tmp_path):
    _, alone = _build(tmp_path / "a", {"main.py": INDIRECT})
    _, beside = _build(tmp_path / "b", {"main.py": INDIRECT, "other.py": DIRECT})
    place = ("main.py", 4)
    assert (place in _places(alone["SHA1"])) == (place in _places(beside["SHA1"]))
    assert (place in _apart(alone["SHA1"])) == (place in _apart(beside["SHA1"]))
    assert ("other.py", 2) in _places(beside["SHA1"])


C = "#include <openssl/{}>\nvoid f(void) {{\n  {};\n}}\n"
CALLS = {
    "a.c": (C.format("mlkem.h", "MLKEM768_generate_key(pub, seed, &priv)"), 3, "ML-KEM"),
    "b.c": (C.format("mldsa.h", "MLDSA65_generate_key(pub, seed, &priv)"), 3, "ML-DSA"),
    "c.c": (C.format("curve25519.h", "X25519_keypair(pub, priv)"), 3, "X25519"),
    "d.c": (C.format("curve25519.h", "X25519(shared, priv, peer)"), 3, "X25519"),
    "e.c": (C.format("curve25519.h", "ED25519_sign(sig, m, n, priv)"), 3, "Ed25519"),
    "f.c": (C.format("ecdh.h", "ECDH_compute_key(out, 32, point, key, NULL)"), 3, "ECDH"),
    "g.c": (C.format("evp.h", 'show("legacy", EVP_md5(), payload)'), 3, "MD5"),
    "a.js": ("const crypto = require('crypto');\nconst a = crypto.getDiffieHellman('modp14');\n", 2, "DH"),
    "a.go": ('package a\nimport "golang.org/x/crypto/ssh"\nvar a = ssh.FingerprintLegacyMD5(k)\n', 3, "MD5"),
    "openssl.cnf": ("[req]\ndefault_md = sha1\n", 2, "SHA1"),
    "ipsec.conf": ("conn a\n  ike=3des-sha1-modp1024!\n", 2, "3DES"),
    "kms.tf": ('resource "aws_kms_key" "a" {\n  customer_master_key_spec = "RSA_2048"\n}\n', 2, "RSA"),
    "appsettings.json": ('{\n  "signing": "ECDSA-P256"\n}\n', 2, "ECDSA"),
    "haproxy.cfg": ("frontend f\n  bind :443 ssl crt a.pem curves X25519MLKEM768:X25519\n", 2, "ML-KEM"),
    "router.cfg": ("crypto ikev2 proposal P\n encryption aes-cbc-128 3des\n integrity sha1\n", 2, "3DES"),
    "srx.conf": ("set security ike proposal P1 dh-group group2\n", 1, "DH"),
    "a.swift": ("import CryptoKit\nlet k = P256.Signing.PrivateKey()\n", 2, "ECDSA"),
    "a.sol": ("contract A {\n  function f() public {\n    address s = ECDSA.recover(h, sig);\n  }\n}\n", 3, "ECDSA"),
    "nginx.conf": ("server {\n  proxy_ssl_conf_command Groups X25519MLKEM768;\n}\n", 2, "ML-KEM"),
    "server.json5": ('{ policies: [\n  { policy: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256" },\n] }\n', 2, "RSA"),
}


@pytest.mark.parametrize("name", CALLS)
def test_an_operation_and_a_setting_are_uses(tmp_path, name):
    text, line, family = CALLS[name]
    result, _ = _build(tmp_path, {name: text})
    rows = [r for items in result["evidence"].values() for r in items if r.get("line") == line and r.get("algorithm") == family]
    assert rows and {r["use"] for r in rows} == {"use"}, rows


TWINS = {
    "a.c": ("void X25519(int a);\n", 1, "X25519"),
    "kms.tf": ('resource "aws_kms_key" "a" {\n  description = "signing key, RSA 2048"\n}\n', 2, "RSA"),
    "profile.json": ('{\n  "description": "ECDSA-P256 is planned"\n}\n', 2, "ECDSA"),
    "a.sol": ("contract A {\n  error ECDSAInvalidSignature();\n}\n", 2, "ECDSA"),
    "a.groovy": ("def VALID_SIGN_2004_RSA = () -> load('certs/a.p12')\n", 1, "RSA"),
    "haproxy.cfg": ("frontend f\n  # curves X25519MLKEM768 one day\n", 2, "ML-KEM"),
    "p.yaml": ("on: push\njobs:\n  a:\n    steps:\n      - run: chmod 600 ~/.ssh/id_rsa\n", 5, "RSA"),
}


@pytest.mark.parametrize("name", TWINS)
def test_what_does_neither_is_no_use(tmp_path, name):
    text, line, family = TWINS[name]
    result, _ = _build(tmp_path, {name: text})
    assert "use" not in {r["use"] for items in result["evidence"].values() for r in items if r.get("line") == line and r.get("algorithm") == family}


def test_a_name_that_holds_the_word_hands_no_family_on(tmp_path):
    text = ("#include <openssl/evp.h>\n#include <openssl/rsa.h>\nvoid f(void) {\n  RSA *k = RSA_new();\n"
            "  QByteArray chachaKey = decode(rsaPlain);\n  EVP_DecryptInit_ex(ctx, cipher, NULL, chachaKey.data(), nonce);\n}\n")
    result, _ = _build(tmp_path, {"a.cpp": text})
    assert [r["algorithm"] for r in result["evidence"]["source_code"] if r["line"] == 6 and r["algorithm"] == "RSA"] == []
