"""Row 1036: the Rust engine lost a finding about 131 KB into a line. Its regular expressions gave
up after a fixed number of steps back, the error was read as "no match", and the scan said it had
read every file. One line per rule family here, 160 KB in; the two engines must give the same rows.

The whole operation catalogue was compared the same way for the report; it takes minutes."""
import json
import random
import re
import time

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


@pytest.mark.parametrize("rust", [False, True], ids=["python", "default"])
def test_a_hex_blob_costs_its_size(tmp_path, rust):
    """`\\w*algorithms` was tried from every digit of the blob: with the Rust engine's old limit
    gone, both engines paid the square of its length."""
    def seconds(n):
        d = tmp_path / str(n)
        d.mkdir()
        (d / "a.js").write_text("0f" * n + " " + LINES["node.js"] + "\n")
        t = time.perf_counter()
        rows = scan_directory(d, rust=rust)["evidence"]["source_code"]
        assert [r["algorithm"] for r in rows] == ["RSA"]
        return time.perf_counter() - t
    seconds(10)                                          # the rules compiled
    small, large = seconds(15000), seconds(60000)
    assert large < 9 * max(small, 0.25), (small, large)


def test_an_algorithm_list_line_is_told_as_before():
    from qrp_mcp import detectors
    before = re.compile(
        r"(?<![A-Za-z])(?:HostKeyAlgorithms|KexAlgorithms|PubkeyAcceptedAlgorithms|"
        r"PubkeyAcceptedKeyTypes|HostbasedAcceptedAlgorithms|CASignatureAlgorithms|"
        r"Ciphers|MACs|SSLCipherSuite|SSLProtocol|ssl_ciphers|ssl_protocols|"
        r"cipher[-_]?(?:list|suites?)|\w*[Aa]lgorithms)\s*[:=]?\s", re.IGNORECASE)
    pieces = ["algorithms", "Algorithms", "Host", "KexAlgorithms", "Ciphers", "MACs", "0f", "a", "9",
              "é", "ſ", "K", "_", "-", ".", ":", "=", " ", "\t", "cipher_suites"]
    rng, hits = random.Random(1036), 0
    for _ in range(40000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 8)))
        want = bool(before.search(text))
        assert bool(detectors._ALGORITHM_LIST_LINE.search(text)) == want, text
        hits += want
    assert hits > 1000
