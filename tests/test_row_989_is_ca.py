"""Row 989 (Greg Pitz, LinkedIn 23.12.2026; probe `linkedin-postove/2026-12-23/pitz/proba/`): a
certificate did not say whether it is a CA. A P-256 CA (self-signed, CA:TRUE) and a P-384 leaf it
issued read alike but for self_signed; an intermediate CA with a P-256 key, not self-signed, read as
any certificate.

RFC 5280 section 4.2.1.9: "The cA boolean indicates whether the certified public key may be used to
verify certificate signatures. If the cA boolean is not asserted, then the keyCertSign bit in the
key usage extension MUST NOT be asserted." pathLenConstraint "gives the maximum number of non-self-
issued intermediate certificates that may follow this certificate in a valid certification path".

Three states, not two: CA:TRUE, CA:FALSE, and no basicConstraints at all (a v1 certificate, or a
v3 one without the extension), which says nothing. A certificate whose extensions do not parse
(the same extension twice) says so. In the scan's certificate record (`is_ca`, `path_length`,
`is_ca_not_stated`) and in the CBOM (`qrp:isCA`, `qrp:pathLenConstraint`). No trust-programme dates
are attached: the programmes' own announcements were not read (row 989).
"""
import datetime
import json

from qrp_mcp.scan import scan_directory

from _pqc_material import _alg, _der, _name, _oid, _spki


def _cert(path, ca, path_length=None, extension=True, issuer_key=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, path.stem)])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(7).not_valid_before(start)
               .not_valid_after(start + datetime.timedelta(days=365)))
    if extension:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=path_length),
                                        critical=True)
    path.write_bytes(builder.sign(issuer_key or key, hashes.SHA256())
                     .public_bytes(serialization.Encoding.PEM))


def _twice(path):
    """A certificate with basicConstraints twice: it parses, its extensions do not."""
    import base64
    import os
    bc = _der(0x30, _oid("2.5.29.19") + _der(0x04, _der(0x30, _der(0x01, b"\xff"))))
    validity = _der(0x30, _der(0x17, b"260101000000Z") + _der(0x17, b"360101000000Z"))
    tbs = _der(0x30, _der(0xA0, _der(0x02, b"\x02")) + _der(0x02, b"\x05")
               + _alg("1.2.840.10045.4.3.2") + _name("twice") + validity + _name("twice")
               + _der(0x30, _der(0x30, _oid("1.2.840.10045.2.1") + _oid("1.2.840.10045.3.1.7"))
                      + _der(0x03, b"\x00\x04" + os.urandom(64)))
               + _der(0xA3, _der(0x30, bc + bc)))
    der = _der(0x30, tbs + _alg("1.2.840.10045.4.3.2") + _der(0x03, b"\x00" + _der(
        0x30, _der(0x02, b"\x01") + _der(0x02, b"\x01"))))
    body = base64.b64encode(der).decode()
    path.write_text("-----BEGIN CERTIFICATE-----\n" + "\n".join(
        body[i:i + 64] for i in range(0, len(body), 64)) + "\n-----END CERTIFICATE-----\n")
    assert _spki  # the material's DER helpers, as the closure catalogue builds them


def _said(result):
    out = {}
    for row in result["evidence"]["source_code"]:
        c = row.get("certificate")
        if c:
            out[row["path"]] = (c.get("is_ca"), c.get("path_length"), c.get("is_ca_not_stated"))
    return out


def _cbom_said(tmp_path):
    from qrp_mcp.cyclonedx import build
    bom = build(scan_directory(tmp_path))
    out = {}
    for c in bom["components"]:
        if c.get("cryptoProperties", {}).get("assetType") == "certificate":
            props = {p["name"]: p["value"] for p in c.get("properties", [])}
            out[c["name"]] = (props.get("qrp:isCA"), props.get("qrp:pathLenConstraint"))
    return out


def test_ca_leaf_and_no_extension(tmp_path):
    _cert(tmp_path / "ca.crt", True, 0)
    _cert(tmp_path / "inter.crt", True)
    _cert(tmp_path / "leaf.crt", False)
    _cert(tmp_path / "v3bare.crt", None, extension=False)
    _twice(tmp_path / "twice.crt")
    assert _said(scan_directory(tmp_path)) == {
        "ca.crt": (True, 0, None), "inter.crt": (True, None, None),
        "leaf.crt": (False, None, None), "v3bare.crt": (None, None, "no_basic_constraints"),
        "twice.crt": (None, None, "extensions_unreadable")}


def test_it_reaches_the_cbom(tmp_path):
    _cert(tmp_path / "ca.crt", True, 1)
    _cert(tmp_path / "leaf.crt", False)
    _cert(tmp_path / "v3bare.crt", None, extension=False)
    assert _cbom_said(tmp_path) == {"CN=ca": ("true", "1"), "CN=leaf": ("false", None),
                                    "CN=v3bare": ("not stated: no basicConstraints", None)}


def test_it_reaches_the_cli_output(tmp_path):
    import subprocess
    import sys
    _cert(tmp_path / "ca.crt", True, 0)
    out = tmp_path / "scan.json"
    subprocess.run([sys.executable, "-c", "import sys; from qrp_mcp.server import main; "
                    "sys.argv[0] = 'qrp-mcp'; sys.exit(main())", "scan", str(tmp_path),
                    "--no-config", "--out", str(out)], check=True, capture_output=True)
    rows = [r for r in json.loads(out.read_text())["evidence"]["source_code"] if r.get("certificate")]
    assert {r["certificate"]["is_ca"] for r in rows} == {True}
