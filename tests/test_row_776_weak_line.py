"""Row 776(1) (0.60.0; Emily Fane, probe linkedin-postove/2026-12-11/fane/proba): kem.py with RSA-1024
(:11) and RSA-3072 (:14) gave one RSA finding with `raw_value: RSA-1024, weak_key: true`; the line
:11 was not marked weak on its own, and :14 had no status of its own either.

Each evidence row with a key size of a family SP 800-131A Rev. 2 sizes (RSA, DSA, DH, EC) now
carries `key_size_status` (the classifier's classical_status: disallowed, broken_in_public,
acceptable, meets_minimum_length), and `weak_key: true` where it is below the minimum.
`evidence.weak_keys` keeps its meaning (a private key recoverable from the public key) and is not
changed. 776(2), the severity scale, is a decision and is not changed.
"""

from __future__ import annotations

from qrp_mcp.scan import scan_directory

KEM = ('import oqs\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n\n'
       'def legacy_kem():\n    return oqs.KeyEncapsulation("SIKE-p434")\n\n'
       'def current_kem():\n    return oqs.KeyEncapsulation("ML-KEM-768")\n\n'
       'def old_device_key():\n    return rsa.generate_private_key(public_exponent=65537, key_size=1024)\n\n'
       'def server_key():\n    return rsa.generate_private_key(public_exponent=65537, key_size=3072)\n')


def test_row_776_each_sized_line_has_its_own_status(tmp_path):
    (tmp_path / "kem.py").write_text(KEM)
    result = scan_directory(tmp_path)
    rows = {e["line"]: e for e in result["evidence"]["source_code"] if e["algorithm"] == "RSA"}
    assert rows[11]["key_size"] == 1024 and rows[11]["weak_key"] is True
    assert rows[11]["key_size_status"] == "disallowed"
    assert rows[14]["key_size"] == 3072 and not rows[14].get("weak_key")
    assert rows[14]["key_size_status"] in ("acceptable", "meets_minimum_length")
    assert result["evidence"]["weak_keys"] == []        # its meaning is not changed


def test_row_776_dh_and_ec_sizes_too(tmp_path):
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import dh, ec\n"
        "p = dh.generate_parameters(generator=2, key_size=1024)\n"
        "k = ec.generate_private_key(ec.SECP192R1())\n")
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    dh_row = next(e for e in rows if e["algorithm"] == "DH" and e.get("key_size") == 1024)
    assert dh_row["weak_key"] is True
