"""Row 1024, certificates the installed library refuses."""

from __future__ import annotations

import pytest

import _cases_1024 as cases
from _cases_1024 import partly, rows_of


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    return cases.scanned("certificates", tmp_path_factory.mktemp("row1024"))


def test_the_rust_fixture_holds_todays_answers(scan):
    assert cases.stored("certificates") == {"files": cases.files("certificates"), **scan}


def test_certificates_the_library_refuses_are_read(scan):
    cert = rows_of(scan, "set_order.pem")[0]["certificate"]
    assert cert["subject"] == "CN=Vendor Root+O=A Very Long Organisation+C=TW"
    assert cert["subject_cn"] == "Vendor Root"
    for name in ("set_order.pem", "ecdsa_null.pem"):
        assert all(r["certificate"]["self_signature_verified"] is True for r in rows_of(scan, name))
    assert rows_of(scan, "year0.pem")[0]["certificate"]["not_before"] == "0000-01-01T00:00:00Z"
    dsa = rows_of(scan, "dsa_inherited.pem")[0]
    assert (dsa["algorithm"], dsa["key_size"], dsa["certificate_role"]) == ("DSA", "undetermined", "subject_public_key")
    for name in ("digested.p7b", "indefinite.p7b"):
        assert rows_of(scan, name)[0]["certificate"]["format"] == "PKCS#7"


def test_a_truncated_certificate_is_not(scan):
    assert partly(scan, "truncated.pem") == ["not_parsed_as_certificate"]
    assert not [r for r in rows_of(scan, "truncated.pem") if "certificate" in r]


def test_as_of_with_a_certificate_from_the_year_zero(tmp_path, monkeypatch):
    from datetime import date
    from qrp_mcp.certificates import pin_expiry
    from qrp_mcp.scan import scan_directory
    monkeypatch.setenv("QRP_ENGINE", "python")
    cases.write(tmp_path, {"year0.pem": cases.files("certificates")["year0.pem"]})
    result = scan_directory(str(tmp_path))
    result["evidence"]["source_code"][0]["certificate"]["not_after"] = "0000-01-02T00:00:00Z"
    pin_expiry(result, date(2027, 1, 1))
    assert result["evidence"]["source_code"][0]["certificate"]["expired"] is True
