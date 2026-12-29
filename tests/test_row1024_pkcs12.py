"""Row 1024, PKCS#12 files that open without a password."""

from __future__ import annotations

import pytest

import _cases_1024 as cases
from _cases_1024 import key_of, partly, rows_of


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    return cases.scanned("pkcs12", tmp_path_factory.mktemp("row1024"))


def test_the_rust_fixture_holds_todays_answers(scan):
    assert cases.stored("pkcs12") == {"files": cases.files("pkcs12"), **scan}


@pytest.mark.parametrize("name", ["rc2_40", "rc2_128", "rc4", "aes", "aes192", "des", "clear"])
def test_a_pkcs12_that_opens_without_a_password_gives_its_certificate_and_its_key(scan, name):
    assert any(r.get("certificate", {}).get("format") == "PKCS#12" for r in rows_of(scan, f"{name}.p12"))
    key = key_of(scan, f"{name}.p12")
    assert (key["type"], key["key_algorithm"], key["key_size"]) == ("PKCS#12 private key", "RSA", 1024)
    assert not partly(scan, f"{name}.p12")


def test_a_pkcs12_with_only_a_key(scan):
    row = next(r for r in rows_of(scan, "no_cert.p12") if r["algorithm"] == "RSA")
    assert row["key_size"] == 1024 and "certificate" not in row


def test_a_pkcs12_under_a_password_stays_closed(scan):
    assert key_of(scan, "password.p12")["type"] == "PKCS#12 shrouded key bag"
    assert partly(scan, "password.p12") == ["password_protected"]


@pytest.mark.parametrize("name", ["rounds_over", "rounds_over_no_mac"])
def test_a_file_that_asks_for_too_many_rounds_is_not_derived(scan, name):
    """2 KB could ask for minutes of the scan."""
    assert partly(scan, f"{name}.p12") == ["password_protected"]


def test_the_rounds_of_files_in_use_are_derived(scan):
    assert key_of(scan, "rounds_usual.p12")["type"] == "PKCS#12 private key"
