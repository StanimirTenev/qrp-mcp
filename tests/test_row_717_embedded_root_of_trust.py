"""Row 717 (06.12.2026; probe `linkedin-postove/2026-12-06/iot-ecc/proba/src/main`, 0.56.0): an IoT
root of trust compiled into the firmware was silent -- (1) a P-256 certificate as a PEM written in a
C header, one `"...\\n"` literal per line (C joins adjacent literals with no `+`); (2) the same as a
DER byte array (`xxd -i`). The same PEM as a file of its own was read. The certificate is made here."""

from __future__ import annotations

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from qrp_mcp.scan import scan_directory


def _cert() -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Device Root")])
    now = datetime.datetime(2026, 12, 6, tzinfo=datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))


def _header(cert) -> str:
    pem = cert.public_bytes(serialization.Encoding.PEM).decode().splitlines()
    return "static const char root_ca_pem[] =\n" + "".join(f'"{l}\\n"\n' for l in pem) + ";\n"


def _array(cert) -> str:
    der = cert.public_bytes(serialization.Encoding.DER)
    rows = [", ".join(f"0x{b:02x}" for b in der[i:i + 12]) for i in range(0, len(der), 12)]
    return "const unsigned char root_der[] = {\n  " + ",\n  ".join(rows) + "\n};\n"


@pytest.mark.parametrize("name, make", [("root_ca.h", _header), ("root_der.c", _array)],
                         ids=["pem-in-c-literals", "der-byte-array"])
def test_the_root_certificate_is_read(tmp_path, name, make):
    (tmp_path / name).write_text(make(_cert()))
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    got = [r for r in rows if r["algorithm"] == "ECDSA" and "certificate" in r["description"]]
    assert got and got[0].get("curve") == "P-256", rows


def test_a_table_of_bytes_is_not_a_certificate(tmp_path):
    table = ", ".join(f"0x{(i * 7) % 256:02x}" for i in range(64))
    (tmp_path / "t.c").write_text("const unsigned char t[] = { 0x30, " + table + " };\n")
    assert not [r for r in scan_directory(tmp_path)["evidence"]["source_code"]
                if "certificate" in r["description"]]
