"""Row 1031, fourth set: bodies in JavaScript, Python and Kotlin, named libraries, objects that hold a name, hashes and ciphers (`_cases_1031d.py`,
shared with the Rust twin)."""

from __future__ import annotations

import json
import os

import pytest

import _cases_1031d as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    os.environ.setdefault("QRP_ENGINE", "python")
    root = tmp_path_factory.mktemp("row1031d")
    cases.write(root)
    return cases.rows(root)


@pytest.mark.parametrize("name", sorted(cases.CASES))
def test_1031d_what_the_line_does(name, got):
    assert got[name], "the row itself must stay in the output"
    assert {r["use"] for r in got[name]} == {cases.CASES[name][4]}
    assert all(r["use_reason"] for r in got[name])


def test_1031d_the_rust_fixture_is_these_answers(got):
    fixture = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert {n: [[r["use"], r["use_reason"]] for r in rows] for n, rows in got.items()} == {n: c["rows"] for n, c in fixture.items()}




def test_1031d_one_table_of_libraries_for_both_engines():
    data = cases.ROOT / "src/qrp_mcp/data/operation_roots.json"
    assert data.read_bytes() == (cases.ROOT / "crates/qrpscan/rules/operation_roots.json").read_bytes()
