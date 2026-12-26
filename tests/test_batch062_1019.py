"""Rows 1019, 778: an algorithm's word in a list, a description or a name is not a use."""

from __future__ import annotations

import json

import pytest

import _cases_1019 as cases

RULES = {"display_text", "word_list", "name_of_a_text"}


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _scan(tmp_path, files):
    from qrp_mcp.scan import scan_directory
    cases.write(tmp_path, files)
    result = scan_directory(tmp_path)
    return result, result["evidence"]["source_code"] + result["evidence"]["iac"]


@pytest.mark.parametrize("name", cases.NOT_USED)
def test_a_word_that_is_only_said_is_not_a_use(tmp_path, name):
    result, rows = _scan(tmp_path, cases.NOT_USED[name])
    assert not result["findings"]
    assert all(r["evidence_kind"] == "comment" and r["confidence"] == "low" for r in rows)


@pytest.mark.parametrize("name", cases.USED)
def test_a_word_that_chooses_stays_a_use(tmp_path, name):
    result, rows = _scan(tmp_path, cases.USED[name])
    assert result["findings"]
    assert not [r for r in rows if r.get("not_a_use_rule") in RULES]


def test_the_four_external_files_carry_no_algorithm_component(tmp_path):
    from qrp_mcp.cyclonedx import build
    for name, files in cases.EXTERNAL.items():
        root = tmp_path / name
        root.mkdir()
        result, _ = _scan(root, files)
        assert result["summary"]["pqc_readiness"] == "unknown", name
        assert not [c for c in build(result)["components"] if c["type"] == "cryptographic-asset"], name


def test_the_row_says_why(tmp_path):
    _, [row] = _scan(tmp_path, cases.NOT_USED["py_words"])
    assert row["not_a_use_rule"] == "word_list"
    assert row["confidence_basis"] == "list of words: named, not used"


def test_the_rust_twin_reads_these_inputs_and_answers():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(
        json.dumps(cases.answers())), "run `python tests/_cases_1019.py`"
