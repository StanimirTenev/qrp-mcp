"""W23: declarations, refused calls, built values, the wrong family, settings with a public reference and deployed private keys. The
shapes and their twins are in _cases_w23.py; the Rust twin reads crates/qrpscan/tests/fixtures/w23_open.json."""

from __future__ import annotations

import json

import pytest

import _cases_w23 as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.answers(tmp_path_factory.mktemp("w23"))


@pytest.mark.parametrize("name", cases.CASES)
def test_the_row_says_what_was_read(got, name):
    rows = cases.said(got, name)
    assert rows and all(r == cases.CASES[name][4] for r in rows), got["trees"][name]["rows"]


@pytest.mark.parametrize("name", cases.OTHERS)
def test_hashes_are_not_asked(got, name):
    rows = cases.said(got, f"others/{name}")
    assert rows and all(r[0] == "use" for r in rows), got["trees"][f"others/{name}"]["rows"]


@pytest.mark.parametrize("name", cases.HEADS)
def test_the_headline_is_not_calmer(got, name):
    said, open_at = got["heads"][name]
    assert said == "not_established" and open_at["would_read"] == "classical_only"


def test_the_rust_fixture_is_todays_answer(got):
    """`python tests/_cases_w23.py fixture` writes it."""
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == got
