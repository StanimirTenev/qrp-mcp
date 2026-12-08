"""Row 729 (07.12.2026; probe `razuznavane-net/novini/2026-12-06/proba/sshkey-testdata`, 0.56.0):
the key files of OpenSSH's new types were read and not decoded. `ssh-mldsa87-p384` (+ `-cert`),
`sk-ecdsa-sha2-nistp384@openssh.com` (+ `-cert-v01@openssh.com`) and the certificate of
`ssh-mldsa44-ed25519` (`-cert`) were in claimed_but_not_decoded; their private keys gave only
"private key material in a openssh private key block", with no family. So P-384, the new default
of ssh-keygen (commit 5b63da24), did not appear among the keys observed.

The class: every key type in openssh-portable 0b7ebf7749 (sshkey.c's key types and the two
ssh-mldsa-*.c files), as public key line, certificate line and openssh-key-v1 private key. The
private key blob is built here as PROTOCOL.key lays it out: "openssh-key-v1\\0", string
ciphername, string kdfname, string kdfoptions, uint32 number of keys, string public key, whose
first string is the key type.
"""

from __future__ import annotations

import base64
import struct

import pytest

from qrp_mcp.scan import scan_directory


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _private(key_type: str) -> str:
    public = _s(key_type.encode()) + _s(b"\x04" + b"\x01" * 96)
    blob = (b"openssh-key-v1\0" + _s(b"none") + _s(b"none") + _s(b"") + struct.pack(">I", 1)
            + _s(public) + _s(b"\0" * 16))
    body = base64.b64encode(blob).decode()
    lines = [body[i:i + 70] for i in range(0, len(body), 70)]
    return ("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines)
            + "\n-----END OPENSSH PRIVATE KEY-----\n")


def _public(key_type: str) -> str:
    return f"{key_type} {base64.b64encode(_s(key_type.encode()) + b'x' * 40).decode()} u@h\n"


def _rows(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    result = scan_directory(tmp_path)
    return result, [r for r in result["evidence"]["source_code"] if r["path"] == name]


PUBLIC = [
    # (file, key type on the line, families expected on its row(s), curve)
    ("ecdsa384_sk1.pub", "sk-ecdsa-sha2-nistp384@openssh.com", {"ECDSA"}, "P-384"),
    ("ecdsa384_sk1-cert.pub", "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com", {"ECDSA"}, "P-384"),
    ("mldsa87_p384_1.pub", "ssh-mldsa87-p384", {"ML-DSA", "ECDSA"}, None),
    ("mldsa87_p384_1-cert.pub", "ssh-mldsa87-p384-cert", {"ML-DSA", "ECDSA"}, None),
    ("mldsa44_ed25519_1-cert.pub", "ssh-mldsa44-ed25519-cert", {"ML-DSA", "Ed25519"}, None),
]


@pytest.mark.parametrize("name, key_type, families, curve", PUBLIC, ids=[p[1] for p in PUBLIC])
def test_the_public_key_and_certificate_lines_decode(tmp_path, name, key_type, families, curve):
    result, rows = _rows(tmp_path, name, _public(key_type))
    assert name not in result["claimed_but_not_decoded"], result["claimed_but_not_decoded"]
    named = {f["algorithm_family"] for f in result["findings"]} | {
        p for f in result["findings"] for p in f["also_present"]}
    assert families <= named, (rows, result["findings"])
    if curve:
        assert curve in {r.get("curve") for r in rows}, rows


PRIVATE = [
    ("ecdsa384_sk1", "sk-ecdsa-sha2-nistp384@openssh.com", "EC", "P-384"),
    ("mldsa87_p384_1", "ssh-mldsa87-p384", "ML-DSA-87-ECDSA-P384", None),
    ("mldsa44_ed25519_1", "ssh-mldsa44-ed25519", "ML-DSA-44-Ed25519", None),
]


@pytest.mark.parametrize("name, key_type, family, curve", PRIVATE, ids=[p[1] for p in PRIVATE])
def test_the_private_key_names_its_type(tmp_path, name, key_type, family, curve):
    result, rows = _rows(tmp_path, name, _private(key_type))
    got = [r for r in rows if r["algorithm"] == family]
    assert got, rows
    if curve:
        assert got[0].get("curve") == curve, got


def test_an_ordinary_p384_key_still_reads(tmp_path):
    result, rows = _rows(tmp_path, "id_ecdsa", _private("ecdsa-sha2-nistp384"))
    assert [r for r in rows if r["algorithm"] == "EC" and r.get("curve") == "P-384"], rows
