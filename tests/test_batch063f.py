"""Task F (0.63.0): the verdict rests on what is used, not on a word that looks like an algorithm. The trees are in
_cases_063f.py; the Rust twin reads the same trees and Python's answers from crates/qrpscan/tests/fixtures/f_trees.json."""

from __future__ import annotations

import json

import pytest

import _cases_063f as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.answers(tmp_path_factory.mktemp("f"))


@pytest.mark.parametrize("name", cases.codes())
def test_a_code_of_a_place_is_no_algorithm_and_a_choice_is_one(got, name):
    found = {family for family, _ in got[name]["findings"]}
    want = cases.trees()[name][1]
    assert want <= found if want else not found, got[name]["rows"]


def test_the_rust_fixture_holds_todays_answers(got):
    want = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert {n: t["files"] for n, t in want.items()} == {n: t[0] for n, t in cases.trees().items()}
    assert {n: t["want"] for n, t in want.items()} == got
