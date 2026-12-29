"""Row 1024, RSA public keys: RFC 8017 3.1 has the exponent between 3 and the modulus, and odd (it is
prime to p - 1): a block that says otherwise is not one
that parsed as a key."""

from __future__ import annotations

import pytest

import _cases_1024 as cases
from _cases_1024 import rows_of


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    return cases.scanned("rsa", tmp_path_factory.mktemp("row1024"))


def test_the_rust_fixture_holds_todays_answers(scan):
    assert cases.stored("rsa") == {"files": cases.files("rsa"), **scan}


@pytest.mark.parametrize("name,size", [("three", 1024), ("small", 16), ("even", None), ("one", None), ("too_large", None)])
def test_an_exponent_that_is_none_makes_no_key(scan, name, size):
    row, = rows_of(scan, f"{name}.pem")
    assert (row["algorithm"], row.get("key_material")) == ("RSA", "public key" if size else None)
    assert size is None or row["key_size"] == size
