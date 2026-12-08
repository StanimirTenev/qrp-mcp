"""Row 718 (06.12.2026; probe `linkedin-postove/2026-12-06/jubur/proba/src/dns`, 0.56.0): DKIM was
silent in all three places -- a BIND zone's `sel1._domainkey IN TXT "v=DKIM1; k=rsa; p=..."`, the
same record in Terraform (aws_route53_record), and opendkim.conf `SignatureAlgorithm rsa-sha256`.
The class: the key record (RFC 6376 3.6.1; k= rsa by default, ed25519 by RFC 8463) wherever it is
written, its RSA size from p=, and the signer's algorithm setting. The key is made here."""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from qrp_mcp.scan import scan_directory


def _p(bits=2048) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    return base64.b64encode(key.public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def _rows(tmp_path, name, body):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    ev = scan_directory(tmp_path)["evidence"]
    return [r for r in ev["source_code"] + ev["iac"] if "DKIM" in r.get("description", "")]


@pytest.mark.parametrize("name, template", [
    ("example.org.zone", 'sel1._domainkey 3600 IN TXT "v=DKIM1; k=rsa; p={p}"\n'),
    ("dkim.tf", 'resource "aws_route53_record" "dkim" {{\n  type    = "TXT"\n'
                '  records = ["v=DKIM1; k=rsa; p={p}"]\n}}\n'),
    ("split.zone", 'sel._domainkey IN TXT "v=DKIM1; p={a}" "{b}"\n'),     # no k=, split strings
], ids=["bind-zone", "terraform", "split-no-k"])
def test_the_key_record_is_rsa_with_its_size(tmp_path, name, template):
    p = _p(2048)
    rows = _rows(tmp_path, name, template.format(p=p, a=p[:200], b=p[200:]))
    assert rows and rows[0]["algorithm"] == "RSA" and rows[0].get("key_size") == 2048, rows


def test_ed25519_record(tmp_path):
    raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    rows = _rows(tmp_path, "z.zone", f'ed._domainkey IN TXT "v=DKIM1; k=ed25519; p={base64.b64encode(raw).decode()}"\n')
    assert [r["algorithm"] for r in rows] == ["Ed25519"], rows


@pytest.mark.parametrize("line, family", [
    ("SignatureAlgorithm rsa-sha256", "RSA"), ("SignatureAlgorithm ed25519-sha256", "Ed25519")])
def test_the_signer_setting(tmp_path, line, family):
    rows = _rows(tmp_path, "opendkim.conf", "Domain example.org\n" + line + "\n")
    assert [r["algorithm"] for r in rows] == [family], rows


def test_a_revoked_key_is_no_key(tmp_path):
    assert not _rows(tmp_path, "z.zone", 'old._domainkey IN TXT "v=DKIM1; k=rsa; p="\n')
