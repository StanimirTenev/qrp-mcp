"""Row 1036: the Rust engine lost a finding about 131 KB into a line. Its regular expressions gave
up after a fixed number of steps back, the error was read as "no match", and the scan said it had
read every file. One line per rule family here, 160 KB in; the two engines must give the same rows.

The whole operation catalogue was compared the same way for the report; it takes minutes."""
import json

import pytest

from qrp_mcp.scan import scan_directory

FILL = "x=1;" * 40000

LINES = {
    "node.js": 'crypto.generateKeyPairSync("rsa",{modulusLength:1024});',
    "ecdh.js": 'crypto.createECDH("secp256k1");',
    "jose.js": 'jwt.sign(a, k, {algorithm: "ES256"});',
    "pyca.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
    "openssl.c": "RSA_generate_key_ex(r, 1024, e, NULL);",
    "evp.c": "EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);",
    "Keys.java": 'KeyPairGenerator g = KeyPairGenerator.getInstance("EC");',
    "Sign.java": 'Signature.getInstance("SHA256withDSA");',
    "net.cs": "var r = RSA.Create(2048);",
    "keys.go": "k, _ := rsa.GenerateKey(rand.Reader, 1024)",
    "hybrid.go": "c := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}",
}


def _tree(root, prefix):
    for name, line in LINES.items():
        # The short line beneath is the control: it is found whatever happens on the long one.
        (root / name).write_text(f"{prefix}{line}\n\n{line}\n")
    return root


def _rows(result):
    return sorted((category, json.dumps({k: v for k, v in row.items()}, sort_keys=True))
                  for category, rows in result["evidence"].items() for row in rows)


def test_the_two_engines_give_the_same_rows_far_into_a_line(tmp_path):
    pytest.importorskip("qrpscan")
    tree = _tree(tmp_path, FILL)
    rust = scan_directory(tree, rust=True)
    if not rust["coverage"]["instrument"]["engine"].startswith("qrpscan"):
        pytest.skip("the qrpscan installed is a port of another release")
    python = scan_directory(tree)
    assert _rows(rust) == _rows(python)
    assert rust["findings_fingerprint"]["sha256"] == python["findings_fingerprint"]["sha256"]
    assert {row["path"] for row in rust["evidence"]["source_code"] if row["line"] == 1} == set(LINES)
    assert rust["coverage"]["scope"]["read_in_part"] == 0


def test_the_default_engine_finds_it(tmp_path):
    (tmp_path / "x.js").write_text(FILL + LINES["node.js"] + "\n")
    rows = scan_directory(tmp_path, rust=True)["evidence"]["source_code"]
    assert [(r["line"], r["algorithm"]) for r in rows] == [(1, "RSA")]


def test_control_a_long_line_naming_nothing_gives_nothing(tmp_path):
    (tmp_path / "x.js").write_text(FILL + "\n")
    r = scan_directory(tmp_path, rust=True)
    assert r["evidence"]["source_code"] == [] and r["coverage"]["scope"]["read_in_part"] == 0
