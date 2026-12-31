"""Row 1024, EC keys the installed library refuses."""

from __future__ import annotations

import cryptography
import pytest

import _cases_1024 as cases
from _cases_1024 import key_of, partly, rows_of


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    return cases.scanned("ec", tmp_path_factory.mktemp("row1024"))


# cryptography 51 names a Brainpool curve that a key spells out by its parameters; 50 does not.
NAMES_BRAINPOOL = int(cryptography.__version__.split(".")[0]) >= 51


@pytest.mark.skipif(NAMES_BRAINPOOL, reason="the stored answers are those of cryptography 50")
def test_the_rust_fixture_holds_todays_answers(scan):
    assert cases.stored("ec") == {"files": cases.files("ec"), **scan}


@pytest.mark.parametrize("name,size,curve", [
    ("short_value.pem", 521, "P-521"), ("short_value_p8.pem", 521, "P-521"), ("sect163k1.pem", 163, "sect163k1"),
    ("sect163k1.der", 163, "sect163k1"), ("secp160r1.pem", 160, "secp160r1"), ("secp160r1.der", 160, "secp160r1"),
    ("explicit_prime256v1.pem", 256, "P-256"), ("explicit_secp256k1.pem", 256, "secp256k1"), ("explicit_brainpoolP256r1.pem", 256, "brainpoolP256r1" if NAMES_BRAINPOOL else None)])
def test_an_ec_private_key_is_read(scan, name, size, curve):
    key = key_of(scan, name)
    assert (key["key_algorithm"], key["key_size"], key.get("curve"), key["confidence"]) == ("EC", size, curve, "high")
    assert not partly(scan, name)


def test_a_private_value_with_another_keys_point_is_not_akey_of(scan):
    assert key_of(scan, "other_point.pem")["key_unread"] == "body_not_a_key"
    assert partly(scan, "other_point.pem") == ["not_parsed_as_key"]


@pytest.mark.parametrize("name,read", [
    ("sect163k1_public", True), ("secp160r1_public", True), ("explicit_prime256v1_public", True), ("explicit_secp256k1_public", True),
    ("explicit_brainpoolP256r1_public", True), ("sect163k1_cut_point", False), ("secp160r1_cut_point", False)])
def test_an_ec_public_key_is_read_when_its_point_is_whole(scan, name, read):
    row, = [r for r in rows_of(scan, f"{name}.pem") if r["algorithm"] == "EC"]
    assert (row.get("key_material") == "public key") is read
