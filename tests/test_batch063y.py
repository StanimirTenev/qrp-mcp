"""Task W8 (`_cases_063y.py`, shared with the Rust twin): a definition is not a call, a use is not a mention."""

from __future__ import annotations

import json
import os

import pytest

import _cases_063y as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    os.environ.setdefault("QRP_ENGINE", "python")
    root = tmp_path_factory.mktemp("w8")
    cases.write(root)
    return cases.rows(root)


@pytest.mark.parametrize("name", sorted(cases.CASES))
def test_063y_what_each_line_is(name, got):
    assert not cases.wrong(name, got[name])


def test_063y_the_rust_fixture_is_these_answers(got):
    fixture = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert got == {n: c["rows"] for n, c in fixture.items()}
