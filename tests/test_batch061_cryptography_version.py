"""Batch 0.61.0, item 2: the output does not follow the installed `cryptography` where it need not.

Measured on 0.60.0 over the 7281 pytest-dirs trees of the Rust port's harness (Python 3.12):
cryptography 51.0.1 gave the same output as the reference 50.0.1 on every tree, and 45.0.4 a
different one on 16, all ML-DSA: a key block read as `body_not_a_key` (45.0.4 has no ML-DSA), a
certificate's signature named `id-ml-dsa-87` instead of `ML-DSA-87` (`oid._name` follows the
installed table), `self_signature_verified` None instead of True. And on 50.0.1 itself an ML-KEM-512
key was `body_not_a_key` while ML-KEM-768/1024 were `family_not_named`: 50.0.1 loads only those two.

Now: a certificate's signature name comes from qrp-mcp's copy of 50.0.1's table; an ML-KEM, ML-DSA
or SLH-DSA key is named by its AlgorithmIdentifier and the size of its key field (FIPS 203/204/205,
RFC 9881, 9909, 9935); and a self-signature that cannot be checked here says why. Verifying a
signature needs the algorithm, so that one stays the library's; the reason makes it visible.
"""
import pytest

from qrp_mcp import certificates
from qrp_mcp.scan import scan_directory

from _pqc_material import (MLDSA_EXPANDED, MLKEM_EXPANDED, NIST_KEM, NIST_SIG, _der, _pem,
                           _pkcs8, _spki, make)

_M = {}


def material():
    if not _M:
        _M.update(make())
    return _M


def _keys(result, name):
    return [k for k in result["evidence"]["embedded_keys"] if k["path"] == name]


def test_the_signature_name_does_not_follow_the_installed_table(tmp_path, monkeypatch):
    from cryptography.hazmat import _oid
    (tmp_path / "c.pem").write_bytes(material()["CERT_MLDSA65_PEM"])
    before = scan_directory(tmp_path)
    # cryptography 45.0.4's table: no ML-DSA names. In place: the library holds this dict.
    for o in [o for o in _oid._OID_NAMES if o.dotted_string.startswith(NIST_SIG)]:
        monkeypatch.delitem(_oid._OID_NAMES, o)
    from cryptography import x509
    if x509.ObjectIdentifier(NIST_SIG + "18")._name != "Unknown OID":
        pytest.skip("this version of cryptography does not read the names from the table")      # 51
    after = scan_directory(tmp_path)
    names = [[r["certificate"]["signature_algorithm"]["name"]
              for r in x["evidence"]["source_code"] if r.get("certificate")] for x in (before, after)]
    assert names[0] == names[1] and names[0] and set(names[0]) == {"ML-DSA-65"}


KEYS = [(f"MLKEM{l}_PKCS8_{f}_PEM", "ML-KEM", f"ML-KEM-{l}") for l in ("512", "768", "1024")
        for f in ("SEED", "EXPANDED", "BOTH")] + [
        (f"MLDSA{l}_PKCS8_{f}_PEM", "ML-DSA", f"ML-DSA-{l}") for l in ("44", "65", "87")
        for f in ("SEED", "EXPANDED", "BOTH")]


@pytest.mark.parametrize("name,family,parameter_set", KEYS)
def test_a_pqc_private_key_is_named_whatever_the_library_loads(tmp_path, monkeypatch, name,
                                                               family, parameter_set):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    (tmp_path / "key.pem").write_bytes(material()[name])
    here = _keys(scan_directory(tmp_path), "key.pem")

    def refuse(*args, **kwargs):
        raise UnsupportedAlgorithm("as an older cryptography")
    for loader in ("load_pem_private_key", "load_der_private_key", "load_pem_public_key",
                   "load_der_public_key"):
        monkeypatch.setattr(serialization, loader, refuse)
    there = _keys(scan_directory(tmp_path), "key.pem")
    assert [(k.get("key_algorithm"), k.get("parameter_set"), k.get("key_unread")) for k in here] \
        == [(family, parameter_set, None)]
    assert here == there


@pytest.mark.parametrize("dotted,size,parameter_set", [
    (NIST_KEM + "1", 800, "ML-KEM-512"), (NIST_SIG + "18", 1952, "ML-DSA-65"),
    (NIST_SIG + "20", 32, "SLH-DSA-SHA2-128s")])
def test_a_pqc_public_key_is_named_by_its_identifier(tmp_path, dotted, size, parameter_set):
    import os
    assert certificates._pqc_key_fields(_spki(dotted, os.urandom(size)), public=True) == {
        "key_algorithm": parameter_set.rsplit("-", 1)[0] if "SLH" not in parameter_set
        else "SLH-DSA", "parameter_set": parameter_set}


def test_a_key_field_of_no_standard_size_is_not_a_key(tmp_path):
    import os
    (tmp_path / "key.pem").write_bytes(_pem("PRIVATE KEY", _pkcs8(NIST_KEM + "2", _der(
        0x04, os.urandom(MLKEM_EXPANDED["768"] - 1)))))
    (tmp_path / "dsa.pem").write_bytes(_pem("PRIVATE KEY", _pkcs8(NIST_SIG + "17", _der(
        0x80, os.urandom(31)))))
    r = scan_directory(tmp_path)
    assert [k.get("key_unread") for k in _keys(r, "key.pem") + _keys(r, "dsa.pem")] == [
        "body_not_a_key", "body_not_a_key"]
    assert MLDSA_EXPANDED  # the sizes are the material's, written down once


def test_a_self_signature_not_checked_says_why(tmp_path):
    m = material()
    (tmp_path / "composite.pem").write_bytes(m["CERT_COMPOSITE_45_PEM"])
    (tmp_path / "slh.pem").write_bytes(m["CERT_SLHDSA_SHA2_128S_PEM"])
    (tmp_path / "mldsa.pem").write_bytes(m["CERT_MLDSA65_PEM"])
    r = scan_directory(tmp_path)
    said = {row["path"]: (row["certificate"]["self_signature_verified"],
                          row["certificate"].get("self_signature_not_checked"))
            for row in r["evidence"]["source_code"] if row.get("certificate")}
    assert said == {"composite.pem": (None, "composite_signature"),
                    "slh.pem": (None, "algorithm_not_verifiable_here"),
                    "mldsa.pem": (True, None)}


@pytest.mark.parametrize("shape", ["yaml", "trailing"])
def test_an_indented_pem_key_is_named_too(tmp_path, monkeypatch, shape):
    """The advisor's check after the first round: a block indented in a YAML scalar or with
    trailing spaces went to the library first (`family_not_named` on 50.0.1, ML-KEM-768 on 45.0.4)."""
    pem = material()["MLKEM768_PKCS8_SEED_PEM"].decode()
    if shape == "yaml":
        (tmp_path / "k8s.yaml").write_text("data:\n  key: |\n" + "".join(f"    {l}\n" for l in pem.splitlines()))
    else:
        (tmp_path / "k8s.yaml").write_text("".join(f"{l}  \n" for l in pem.splitlines()))
    keys = _keys(scan_directory(tmp_path), "k8s.yaml")
    assert [(k.get("key_algorithm"), k.get("parameter_set")) for k in keys] == [("ML-KEM", "ML-KEM-768")]


def test_the_reason_reaches_the_cbom(tmp_path):
    from qrp_mcp.cyclonedx import build
    m = material()
    (tmp_path / "composite.pem").write_bytes(m["CERT_COMPOSITE_45_PEM"])
    (tmp_path / "mldsa.pem").write_bytes(m["CERT_MLDSA65_PEM"])
    said = {}
    for c in build(scan_directory(tmp_path))["components"]:
        if c.get("cryptoProperties", {}).get("assetType") == "certificate":
            props = {p["name"]: p["value"] for p in c["properties"]}
            said[props["qrp:selfSigned"], props.get("qrp:selfSignatureNotChecked")] = True
    assert set(said) == {("true", "composite_signature"), ("true", None)}
