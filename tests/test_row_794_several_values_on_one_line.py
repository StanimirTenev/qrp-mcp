"""Row 794 (12.12.2026, a fixture from the LinkedIn thread with Vincent K.): `ACCEPTED_CURVES =
{"secp384r1": ec.SECP384R1, "secp256r1": ec.SECP256R1}` on one line gave EC P-384 alone -- P-256,
the weaker curve the verifier accepts, was dropped; the same dictionary over two lines gave both.

The operation: several curves or parameter sets of one family named on one line (a dictionary, a
list, a set, a delimited string) are one row each, in every ecosystem. RSA sizes are not split:
a line naming two keeps the smallest, as before.
"""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory


def _values(tmp_path, name, text, field):
    (tmp_path / name).write_text(text)
    return sorted(str(f.get(field)) for f in scan_directory(tmp_path)["evidence"]["source_code"]
                  if f["line"] == text.count("\n") and f.get(field))


@pytest.mark.parametrize("name, text, expected", [
    ("verify.py", 'from cryptography.hazmat.primitives.asymmetric import ec\n'
                  'ACCEPTED_CURVES = {"secp384r1": ec.SECP384R1, "secp256r1": ec.SECP256R1}\n',
     ["P-256", "P-384"]),
    ("curves.go", 'package x\nimport "crypto/elliptic"\nvar ok = []elliptic.Curve{elliptic.P256(), elliptic.P384()}\n',
     ["P-256", "P-384"]),
    ("Curves.java", 'import java.security.spec.ECGenParameterSpec;\n'
                    'String[] ok = {"secp256r1", "secp521r1"}; new ECGenParameterSpec(ok[0]);\n',
     ["P-256", "P-521"]),
    ("brain.cs", 'using System.Security.Cryptography;\n'
                 'var c = new[] { ECCurve.NamedCurves.brainpoolP256r1, ECCurve.NamedCurves.nistP384 };\n',
     ["P-384", "brainpoolP256r1"]),
], ids=lambda v: str(v)[:12])
def test_row_794_every_curve_on_the_line_is_a_row(tmp_path, name, text, expected):
    assert _values(tmp_path, name, text, "curve") == expected


@pytest.mark.parametrize("name, text, expected", [
    ("kem.py", 'from pqcrypto import kem\nKEMS = {"ML-KEM-512": kem.a, "ML-KEM-1024": kem.b}\n', ["1024", "512"]),
    ("sig.py", 'from pqcrypto import sign\nSIGS = ["ML-DSA-44", "ML-DSA-87"]\n', ["44", "87"]),
], ids=lambda v: str(v)[:10])
def test_row_794_every_parameter_set_on_the_line_is_a_row(tmp_path, name, text, expected):
    assert _values(tmp_path, name, text, "parameter_set") == expected


def test_row_794_the_weaker_curve_sets_the_family_size(tmp_path):
    (tmp_path / "verify.py").write_text(
        'from cryptography.hazmat.primitives.asymmetric import ec\n'
        'ACCEPTED_CURVES = {"secp384r1": ec.SECP384R1, "secp256r1": ec.SECP256R1}\n')
    assert scan_directory(tmp_path)["algorithm_key_sizes"]["EC"] == 256


def test_row_794_one_curve_is_one_row(tmp_path):
    assert _values(tmp_path, "one.py", 'from cryptography.hazmat.primitives.asymmetric import ec\n'
                   'k = ec.generate_private_key(ec.SECP384R1())\n', "curve") == ["P-384"]
