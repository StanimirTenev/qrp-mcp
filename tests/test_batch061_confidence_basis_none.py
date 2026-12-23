"""Batch 0.61.0, item 5 (Python suspect of the Rust port, rounds 2 and 3): `confidence_basis: "None"`.

Rows made without an `evidence_kind` -- a key algorithm declared in IaC (`algorithm = "RSA"` in
a Terraform `tls_private_key`), the RFC 8784 `ppk =` row of a configuration -- reached
`confidence.assess`'s last branch, which wrote `str(None)`: the basis read "None". The level
(medium) stays; the basis says that how the row was found is not recorded.
"""
from qrp_mcp.scan import scan_directory

TF = ('resource "tls_private_key" "k" {\n  algorithm = "RSA"\n  rsa_bits  = 4096\n}\n\n'
      'resource "aws_kms_key" "s" {\n  customer_master_key_spec = "RSA_2048"\n}\n')
PPK = "conn home\n  ike=aes256-sha256-modp2048!\n  ppk = home-ppk\n"


def _rows(result):
    return [i for items in result["evidence"].values() for i in items
            if isinstance(i, dict) and "confidence_basis" in i]


def test_iac_key_rows_have_a_basis(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    rows = [r for r in _rows(scan_directory(tmp_path)) if r["path"] == "main.tf"]
    assert {(r["line"], r["algorithm"]) for r in rows if r.get("algorithm") == "RSA"} >= {(2, "RSA"), (7, "RSA")}
    assert [r for r in rows if r["confidence_basis"] == "None"] == []
    iac = [r for r in rows if r["description"] == "RSA key algorithm declared in IaC"]
    assert {(r["confidence"], r["confidence_basis"]) for r in iac} == {
        ("medium", "how the row was found is not recorded")}


def test_ppk_row_has_a_basis(tmp_path):
    (tmp_path / "ipsec.conf").write_text(PPK)
    [ppk] = [r for r in _rows(scan_directory(tmp_path)) if r.get("algorithm") == "PPK"]
    assert (ppk["confidence"], ppk["confidence_basis"]) == (
        "medium", "how the row was found is not recorded")
