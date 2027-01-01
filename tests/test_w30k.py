"""Row 1138: a composite SSH key gives its parameter set and its classical half, in the scan and in the CBOM."""

from __future__ import annotations

import json

import pytest
from _cases_w30k import CASES, FIXTURE, answers


@pytest.fixture(scope="module")
def stored(tmp_path_factory):
    return answers(tmp_path_factory.mktemp("w30k"))


@pytest.mark.parametrize("name", CASES)
def test_the_components(name, stored):
    assert stored[name]["components"] == CASES[name][1]


@pytest.mark.parametrize("name", ["pub_87", "cert_87", "private_87"])
def test_the_rows(name, stored):
    rows = [(r["algorithm"], r.get("parameter_set"), r.get("curve"), r["use"]) for r in stored[name]["rows"]]
    assert rows == [("ML-DSA-87-ECDSA-P384", "87", None, "use"), ("ECDSA", None, "P-384", "use")]


def test_the_same_key_reads_the_same_in_both_files(stored):
    assert stored["pub_44"]["summary"]["pqc_readiness"] == stored["authorized_keys"]["summary"]["pqc_readiness"]


def test_the_stored_answers_are_these(stored):
    """The Rust twin (tests_w30.rs) is held to this file."""
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == stored
