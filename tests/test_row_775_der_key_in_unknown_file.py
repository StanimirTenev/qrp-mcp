"""Row 775(a) (0.60.0; Xusheng Li / Binary Ninja on HDCP keys in firmware, probe
linkedin-postove/2026-12-11/xusheng/proba): `fw/blob.dat`, a DER RSA-1024 private key from its first
byte, was not read -- `looks_like_key_file` (certificates.py) looked only for a PEM header, so a DER
key in a file of no claimed type was `type_not_claimed` by name.

Now an unclaimed file of at most 64 KiB that starts with a DER SEQUENCE which parses as a private key
(PKCS#8 or the traditional RSA/EC form, unencrypted; other bytes may follow it, as in blob.dat) is
read as the key it is. Not changed: a key in
the middle of a larger image (monitor_v1.2.bin, scaler_fw.img) -- 775(b), a mode that searches whole
firmware images, is a decision.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from qrp_mcp.scan import scan_directory


def _der(key, fmt) -> bytes:
    return key.private_bytes(serialization.Encoding.DER, fmt, serialization.NoEncryption())


@pytest.mark.parametrize("make,fmt,family", [
    (lambda: rsa.generate_private_key(public_exponent=65537, key_size=1024),
     serialization.PrivateFormat.TraditionalOpenSSL, "RSA"),
    (lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
     serialization.PrivateFormat.PKCS8, "RSA"),
    (lambda: ec.generate_private_key(ec.SECP256R1()), serialization.PrivateFormat.PKCS8, "EC"),
    (lambda: ec.generate_private_key(ec.SECP384R1()),
     serialization.PrivateFormat.TraditionalOpenSSL, "EC"),
])
def test_row_775_der_private_key_in_an_unclaimed_file(tmp_path, make, fmt, family):
    (tmp_path / "fw").mkdir()
    (tmp_path / "fw/blob.dat").write_bytes(_der(make(), fmt))
    result = scan_directory(tmp_path)
    assert "fw/blob.dat" in result["files_read"]
    keys = [k for k in result["evidence"]["embedded_keys"] if k["path"] == "fw/blob.dat"]
    assert keys and keys[0]["key_algorithm"] in ({family} if family == "RSA" else {"EC", "ECDSA"}), keys


def test_row_775_the_probe_shape_key_then_other_bytes(tmp_path):
    key = _der(rsa.generate_private_key(public_exponent=65537, key_size=1024),
               serialization.PrivateFormat.TraditionalOpenSSL)
    (tmp_path / "blob.dat").write_bytes(key + bytes(range(250)) * 4)
    keys = scan_directory(tmp_path)["evidence"]["embedded_keys"]
    assert [(k["key_algorithm"], k["key_size"]) for k in keys] == [("RSA", 1024)]


def test_row_775_control_random_bytes_stay_unclaimed(tmp_path):
    (tmp_path / "noise.bin").write_bytes(b"\x30\x82\x02\x00" + bytes(range(256)) * 2)
    result = scan_directory(tmp_path)
    assert "noise.bin" not in result["files_read"]


def test_row_775_control_key_inside_a_larger_image_is_not_claimed(tmp_path):
    key = _der(rsa.generate_private_key(public_exponent=65537, key_size=1024),
               serialization.PrivateFormat.TraditionalOpenSSL)
    (tmp_path / "fw.img").write_bytes(b"\x00" * 1024 + key + b"\xff" * 1024)
    assert "fw.img" not in scan_directory(tmp_path)["files_read"]
