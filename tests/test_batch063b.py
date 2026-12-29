"""Batch 0.63.0: rules that invent (rows 1044, 1048, 1049), a choice reported without one (1025)
and settings that are recognised (1021). The inputs are in _cases_063b.py."""

from __future__ import annotations

import json

import pytest

import _cases_063b as cases
from qrp_mcp.scan import scan_directory

NOT_A_USE = ("comment", "ban", "identifier")
ALL = [(row, name) for row, named in cases.ROWS.items() for name in named]


@pytest.fixture(autouse=True)
def _python(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


@pytest.mark.parametrize("row,name", ALL, ids=[f"{r}-{n}" for r, n in ALL])
def test_the_case(tmp_path, row, name):
    files, expected, absent = cases.ROWS[row][name]
    cases.write(tmp_path, files)
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    for path, line, family, fields in expected:
        assert any(r["path"] == path and r["line"] == line and r["algorithm"] == family
                   and all(r.get(k) == v for k, v in fields.items()) for r in rows), (path, line, family, fields, rows)
    used = {r["algorithm"] for r in rows if r["evidence_kind"] not in NOT_A_USE}
    assert not used & set(absent), rows


@pytest.mark.parametrize("row", cases.ROWS)
def test_the_rust_fixture_holds_todays_answers(row):
    path = cases.FIXTURES / f"row{row}b.json"
    assert json.loads(path.read_text(encoding="utf-8")) == json.loads(json.dumps(cases.answers(row)))


@pytest.mark.parametrize("name", getattr(cases, "NEVER_PICKED", ()))
def test_none_of_several_algorithms_is_picked(tmp_path, name):
    files, ((_, line, _, _),), _ = cases.ROWS[1025][name]
    cases.write(tmp_path, files)
    result = scan_directory(tmp_path)
    assert [r["algorithm"] for r in result["evidence"]["source_code"] if r["line"] == line] == [cases._NS]
    assert "unknown" in {f["classification"] for f in result["findings"]}
