"""Row 1024, self-signatures: what verifies is said to, and a hash has no key size."""

from __future__ import annotations

import pytest

import _cases_1024 as cases
from _cases_1024 import rows_of


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    return cases.scanned("signatures", tmp_path_factory.mktemp("row1024"))


def test_the_rust_fixture_holds_todays_answers(scan):
    assert cases.stored("signatures") == {"files": cases.files("signatures"), **scan}


@pytest.mark.parametrize("name", ["sha1_rsa", "sha1_ecdsa", "sha1_dsa", "md5_rsa", "sha224_rsa", "pss_sha1", "pss_sha256",
                                  "pss_sha512", "sha3_rsa", "sha3_ecdsa", "prime192v1", "secp224r1"])
def test_a_self_signature_that_verifies_is_said_to(scan, name):
    for row in rows_of(scan, f"{name}.pem"):
        assert row["certificate"]["self_signature_verified"] is True, row
        assert "self_signature_not_checked" not in row["certificate"]


def test_a_self_signature_nobody_checks_is_said_not_checked(scan):
    cert = rows_of(scan, "md4_rsa.pem")[0]["certificate"]
    assert (cert["self_signature_verified"], cert["self_signature_not_checked"]) == (None, "algorithm_not_verifiable_here")


@pytest.mark.parametrize("name", ["sha1_altered", "pss_altered"])
def test_an_altered_signature_does_not_verify(scan, name):
    cert = rows_of(scan, f"{name}.pem")[0]["certificate"]
    assert (cert["self_signed"], cert["self_signature_verified"]) == (False, False)


def test_an_issued_certificate_is_not_a_self_signature(scan):
    rows = {r["algorithm"]: r for r in rows_of(scan, "sha1_issued.pem")}
    assert rows["RSA"]["certificate"]["self_signature_verified"] is None
    assert "key_size" not in rows["SHA1"] and rows["RSA"]["key_size"] == "undetermined"


@pytest.mark.parametrize("name,signature,hash_name,size", [
    ("sha1_rsa", "RSA", "SHA1", 1024), ("md5_rsa", "RSA", "MD5", 1024), ("sha224_rsa", "RSA", "SHA224", 1024),
    ("sha1_ecdsa", "ECDSA", "SHA1", 256), ("sha1_dsa", "DSA", "SHA1", 1024)])
def test_a_hash_has_no_key_and_the_signature_has(scan, name, signature, hash_name, size):
    rows = {r["algorithm"]: r for r in rows_of(scan, f"{name}.pem")}
    assert "key_size" not in rows[hash_name] and "curve" not in rows[hash_name]
    assert rows[signature]["key_size"] == size
