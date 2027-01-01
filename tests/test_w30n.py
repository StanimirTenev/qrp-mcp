"""Rows 1106, 1107, 1114: ElGamal over secp256k1, a product of a point and ECDH are no signature; a struct `EcPair` is no cryptography."""

from __future__ import annotations

import json

import pytest
from _cases_w30n import CASES, FIXTURE, answers


@pytest.fixture(scope="module")
def stored(tmp_path_factory):
    return answers(tmp_path_factory.mktemp("w30n"))


@pytest.mark.parametrize("name", CASES)
def test_the_name_of_the_algorithm(name, stored):
    assert [(r["line"], r["algorithm"], r.get("curve")) for r in stored[name]["rows"]] == CASES[name][2]


def test_a_signature_is_still_a_use(stored):
    assert [r["use"] for r in stored["ecpair"]["rows"]][1:] == ["use", "use"]


def test_the_words_name_no_library_that_is_not_there(stored):
    assert "openpgp" not in stored["issuer_key"]["rows"][0]["description"]


def test_the_stored_answers_are_these(stored):
    """The Rust twin (tests_w30.rs) is held to this file."""
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == stored
