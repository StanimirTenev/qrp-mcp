"""Rows 1056 and 1057: Ruby's `Digest::MD5.hexdigest(body)` is a hash row; a commented-out command in a workflow is
no command. Each with its control (`_cases_1056.py`, shared with the Rust twin)."""

from __future__ import annotations

import json
import os

import pytest

import _cases_1056 as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    os.environ.setdefault("QRP_ENGINE", "python")
    root = tmp_path_factory.mktemp("row1056")
    cases.write(root)
    return cases.evidence(root)


@pytest.mark.parametrize("name", sorted(cases.CASES))
def test_1056_1057_the_rows(name, got):
    assert cases.said(got[name]) == cases.CASES[name][2]


def test_1056_1057_the_rust_fixture_is_these_answers(got):
    fixture = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert got == {n: c["rows"] for n, c in fixture.items()}
