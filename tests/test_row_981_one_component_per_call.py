"""Row 981 (0.60.0): `ecdsa.GenerateKey(elliptic.P256(), rand.Reader)` (BF-CBOM micro go/main.go:32,50)
became two CBOM components on the same lines, `EC-P-256` and `ECDSA-P-256`, both signature. The
scan has an EC row (the curve, `elliptic.P256`) and an ECDSA row (the call) on the line; for a
consumer that counts components or occurrences it was one key counted twice.

Changed default (CBOM only): an EC row on a line where ECDSA or ECDH is used is that key's curve,
already on the ECDSA/ECDH component; it is not an occurrence of a component of its own, and an EC
component left with nothing is not written. The scan result keeps both rows, as before. Control:
EC on a line of its own (`ec.generate_private_key(ec.SECP256R1())`, `elliptic.P384()` alone)
stays an EC component.
"""

from __future__ import annotations

from pathlib import Path

from qrp_mcp.cyclonedx import build
from qrp_mcp.scan import scan_directory

GO = ('package main\n\nimport (\n\t"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/rand"\n)\n\n'
      "func a() {\n\tkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n\t_ = key\n}\n")


def _by_line(bom: dict) -> dict[int, set[str]]:
    out: dict[int, set[str]] = {}
    for c in bom["components"]:
        for o in (c.get("evidence") or {}).get("occurrences", []):
            out.setdefault(o["line"], set()).add(c["name"])
    return out


def _cbom(tmp_path: Path, name: str, text: str) -> tuple[dict, dict]:
    (tmp_path / name).write_text(text)
    result = scan_directory(tmp_path)
    return result, build(result)


def test_row_981_one_component_for_one_go_call(tmp_path):
    result, bom = _cbom(tmp_path, "main.go", GO)
    assert _by_line(bom)[10] == {"ECDSA-P-256"}
    assert not any(c["name"].startswith("EC-") or c["name"] == "EC" for c in bom["components"])
    # The scan itself is not changed.
    assert {e["algorithm"] for e in result["evidence"]["source_code"] if e["line"] == 10} >= {"EC", "ECDSA"}


def test_row_981_ecdh_too(tmp_path):
    text = ('package main\n\nimport (\n\t"crypto/ecdh"\n\t"crypto/elliptic"\n)\n\n'
            "func a() {\n\tk, _ := ecdh.P256().GenerateKey(nil) // elliptic.P256()\n\t_ = k\n}\n")
    _, bom = _cbom(tmp_path, "main.go", text)
    names = _by_line(bom).get(9, set())
    assert not any(n == "EC" or n.startswith("EC-") for n in names)


def test_row_981_control_ec_alone_stays(tmp_path):
    text = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
            "k = ec.generate_private_key(ec.SECP256R1())\n")
    _, bom = _cbom(tmp_path, "a.py", text)
    assert any(n.startswith("EC") and not n.startswith(("ECDSA", "ECDH")) for n in _by_line(bom).get(2, set()))


def test_row_981_control_a_certificates_key_and_signature_stay_two(tmp_path):
    # tests/test_key_length_in_cbom.py: a self-signed P-384 certificate is EC-P-384 (its key) and
    # ECDSA-P-384 (its signature); both are assets of the certificate, not one key counted twice.
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime(2026, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA384()))
    (tmp_path / "ec.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    names = {c["name"] for c in build(scan_directory(tmp_path))["components"]}
    assert {"EC-P-384", "ECDSA-P-384"} <= names
