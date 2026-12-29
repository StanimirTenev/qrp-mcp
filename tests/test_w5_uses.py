"""An operation that is handed its algorithm by a name, or made from an imported type, is a use.

Each shape has a twin that must not change (`_cases_w5_uses.py`, shared with the Rust twin)."""

from __future__ import annotations

import json
import os

import pytest

import _cases_w5_uses as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    os.environ.setdefault("QRP_ENGINE", "python")
    root = tmp_path_factory.mktemp("w5uses")
    cases.write(root)
    return cases.rows(root)


@pytest.mark.parametrize("name", sorted(cases.CASES))
def test_uses(name, got):
    assert cases.said(got[name]) == cases.CASES[name][-1], [(r["use"], r["use_reason"], r["description"]) for r in got[name]]


@pytest.mark.parametrize("name, where", [("c_macro", "the macro DIGEST (line 3)"), ("c_other_file", "the macro FILE_DIGEST (a.h:1)"),
                                         ("java_enum", "the entry FAST of the enum Algo (line 5)"),
                                         ("c_field", "the field conf.cipher (line 4)")])
def test_the_row_says_where_the_value_came_from(name, where, got):
    if name in got:
        assert any(r["description"].endswith("; read through " + where) for r in got[name])


def test_the_rust_fixture_is_these_answers(got):
    fixture = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert {n: [[r["use"], r["use_reason"]] for r in rows] for n, rows in got.items()} == {n: c["rows"] for n, c in fixture.items()}
