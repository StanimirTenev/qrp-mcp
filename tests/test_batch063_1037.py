"""Row 1037: a damaged PEM stalled the Python engine (165 KB of `-----BEGIN CERTIFICATE-----` lines
with no END took 21 s, 660 KB over 300 s): each BEGIN was read to the end of the file. The class is
every reader of a block between a BEGIN and an END marker: PEM, an armored OpenPGP key or signature,
one inside another file, ssh.com's private key and RFC 4716's public key, a key in source code, and
the <pin-set> of an Android configuration."""
import random
import time

import pytest

from qrp_mcp.scan import scan_directory

BODY = "MIIBCgKCAQEA" + "0" * 52

SHAPES = {
    "certificate.pem": "-----BEGIN CERTIFICATE-----\nMIIB\n",
    "key.pem": f"-----BEGIN RSA PRIVATE KEY-----\n{BODY}\n",
    "revocation.crl": "-----BEGIN X509 CRL-----\nMIIB\n",
    "closed.pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    "other_end.pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END NOTHING-----\n",
    "key.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQEN\n",
    "signature.asc": "-----BEGIN PGP SIGNATURE-----\n\nmQEN\n",
    "embedded.c": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQEN\n",
    "sshcom.pem": "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nP2/5\n",
    "rfc4716.pub": "---- BEGIN SSH2 PUBLIC KEY ----\nAAAA\n",
    "source.py": f"-----BEGIN RSA PRIVATE KEY-----\n{BODY}\n",
    "values.yaml": f"k: |\n  -----BEGIN RSA PRIVATE KEY-----\n  {BODY}\n",
    "network.xml": "<network-security-config><pin-set>\n<!--\n",
}


def _seconds(tmp_path, name, text, rust):
    d = tmp_path / f"{len(text)}-{rust}"
    d.mkdir()
    (d / name).write_text(text)
    t = time.perf_counter()
    scan_directory(d, rust=rust)
    return time.perf_counter() - t


@pytest.fixture(scope="module", autouse=True)
def warm(tmp_path_factory):
    d = tmp_path_factory.mktemp("warm")
    (d / "a.py").write_text("import rsa\n")
    for rust in (False, True):
        scan_directory(d, rust=rust)


@pytest.mark.parametrize("rust", [False, True], ids=["python", "default"])
@pytest.mark.parametrize("name", SHAPES)
def test_damaged_blocks_cost_their_size(tmp_path, name, rust):
    """Four times the input is under eight times the time (quadratic is sixteen)."""
    n = 1500
    small = _seconds(tmp_path, name, SHAPES[name] * n, rust)
    large = _seconds(tmp_path, name, SHAPES[name] * (4 * n), rust)
    assert large < 60
    assert large < 8 * max(small, 0.25), (small, large)


def test_a_different_label_each_time(tmp_path):
    text = "".join(f"-----BEGIN A{i}-----\nMIIB\n" for i in range(12000))
    assert _seconds(tmp_path, "labels.pem", text, False) < 20


def _spans(found):
    return [(m.span(), m.groups()) for m in found]


def test_the_blocks_are_those_the_patterns_give():
    """The one pass against `finditer` of the same pattern, on 4000 shuffled runs of markers."""
    from qrp_mcp import blocks, certificates, openpgp
    pieces = ["-----BEGIN A-----", "-----END A-----", "-----BEGIN B C-----", "-----END B C-----",
              "BEGIN A-----", "END A-----", "-----", "-", "\n", "x\n", "-----BEGIN -----", " ",
              "---- BEGIN SSH2 PUBLIC KEY ----", "---- END SSH2 PUBLIC KEY ----", " \t\r\n", "\r\n",
              "\n---- BEGIN SSH2 PUBLIC KEY ----\n", "\n---- END SSH2 PUBLIC KEY ----",
              "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----",
              "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----"]
    rng = random.Random(1037)
    seen = [0, 0, 0, 0]
    for _ in range(4000):
        i = rng.randrange(0, len(pieces), 2)       # one BEGIN/END pair, and a few of the rest
        pool = [*pieces[i:i + 2], "\n", *rng.sample(pieces, 3)]
        text = "".join(rng.choice(pool) for _ in range(rng.randint(2, 14)))
        raw = text.encode()
        for i, (got, want) in enumerate((
            (certificates.pem_blocks(text), certificates._PEM_BLOCK.finditer(text)),
            (blocks.closed(certificates._SSH2_PUBLIC_BLOCK, certificates._SSH2_PUBLIC_BEGIN,
                           certificates._SSH2_PUBLIC_END, text),
             certificates._SSH2_PUBLIC_BLOCK.finditer(text)),
            (blocks.closed(openpgp._ARMOR, openpgp._ARMOR_BEGIN, openpgp._ARMOR_END, raw),
             openpgp._ARMOR.finditer(raw)),
            (blocks.closed(openpgp._KEY_BLOCK, openpgp._KEY_BEGIN, openpgp._KEY_END, raw),
             openpgp._KEY_BLOCK.finditer(raw)),
        )):
            want = _spans(want)
            assert _spans(got) == want, text
            seen[i] += len(want)
        line = blocks.line_finder(text)
        for at in range(0, len(text), 7):
            assert line(at) == text.count("\n", 0, at) + 1
    assert min(seen) > 50, seen


@pytest.mark.parametrize("rust", [False, True], ids=["python", "default"])
def test_control_a_whole_block_after_the_damaged_ones_is_read(tmp_path, rust):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    (tmp_path / "k.pem").write_text("-----BEGIN CERTIFICATE-----\nMIIB\n" * 300 + pem)
    r = scan_directory(tmp_path, rust=rust)
    keys = r["evidence"]["embedded_keys"]
    assert [(k["line"], k["key_algorithm"], k["key_size"]) for k in keys] == [(601, "RSA", 2048)]


@pytest.mark.parametrize("rust", [False, True], ids=["python", "default"])
def test_control_pins_outside_comments_only(tmp_path, rust):
    pin = '<pin-set>\n<pin digest="SHA-256">AAAA</pin>\n</pin-set >\n'
    (tmp_path / "network_security_config.xml").write_text(
        f"<network-security-config>\n{pin}<!--\n{pin}-->\n{pin}<!-- <pin-set>\n")
    rows = scan_directory(tmp_path, rust=rust)["evidence"]["protocols"]
    assert [p["line"] for p in rows if p.get("basis") == "configured_pin"] == [2, 10]
