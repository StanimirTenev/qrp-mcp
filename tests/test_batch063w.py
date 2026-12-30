"""Batch 0.63.0: weak uses that passed unseen (S2, S4, M7, M10, M13). The inputs are in _cases_063w.py."""

from __future__ import annotations

import json

import pytest

import _cases_063w as cases
from qrp_mcp.scan import scan_directory

ALL = [(step, name) for step, named in cases.STEPS.items() for name in named]


@pytest.fixture(autouse=True)
def _python(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


@pytest.mark.parametrize("step,name", ALL, ids=[f"{s}-{n}" for s, n in ALL])
def test_the_case(tmp_path, step, name):
    files, expected, never = cases.STEPS[step][name]
    cases.write(tmp_path, files)
    result = scan_directory(tmp_path, symmetric=True)
    rows = result["evidence"]["source_code"]
    places = result["symmetric"]["places"]
    for line, family, fields in expected:
        found, name = (places, family[4:]) if family.startswith("sym ") else (rows, family)
        assert any(r["line"] == line and r["algorithm"] == name
                   and all(r.get(k) == v for k, v in fields.items()) for r in found), (line, family, fields, found)
    used = {(r["line"], r["algorithm"]) for r in rows if r.get("use") == "use"} | {(p["line"], "sym " + p["algorithm"]) for p in places}
    assert not used & set(never), rows


@pytest.mark.parametrize("step", cases.STEPS)
def test_the_rust_fixture_holds_todays_answers(step):
    path = cases.FIXTURES / f"row{step}w.json"
    assert json.loads(path.read_text(encoding="utf-8")) == json.loads(json.dumps(cases.answers(step)))
