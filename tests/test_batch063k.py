"""Row 1015: the pairs protover/C, protover/services and keysize/JS join the catalogue. Their
spellings run in test_operation_closure.py and in the layouts of test_batch062_1016.py; here is what
beside them must stay silent, and that the Rust twin has the same files and answers."""

from __future__ import annotations

import json

import pytest

import _cases_063k as cases
from qrp_mcp import operations
from qrp_mcp.scan import scan_directory

NOT_A_USE = ("comment", "ban", "identifier", "import", "reference", "declaration")


@pytest.fixture(autouse=True)
def _python(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


@pytest.mark.parametrize("name", cases.PROTOCOLS)
def test_the_versions_of_the_file_and_no_other(tmp_path, name):
    files, expected = cases.PROTOCOLS[name]
    cases.write(tmp_path, files)
    got = {(p["path"], p["line"], p["version"], p["banned"]) for p in scan_directory(tmp_path)["evidence"]["protocols"] if p.get("version")}
    assert got == {e if len(e) == 4 else (next(iter(files)), *e) for e in expected}


@pytest.mark.parametrize("name", cases.KEYS)
def test_the_size_of_the_call_and_no_other(tmp_path, name):
    files, expected = cases.KEYS[name]
    cases.write(tmp_path, files)
    rows = [r for r in scan_directory(tmp_path)["evidence"]["source_code"] if r["evidence_kind"] not in NOT_A_USE]
    got = {(r["line"], r["algorithm"]): r.get("key_size") if isinstance(r.get("key_size"), int) else None for r in rows}
    assert got == expected, rows


def test_the_pairs_are_in_the_catalogue_and_say_what_they_leave_out():
    held = {(doc["operation"], eco["ecosystem"]): eco for doc in operations.catalogue() for eco in doc["ecosystems"]}
    for pair in cases.PAIRS:
        assert pair in held, pair
        assert "Not covered:" in held[pair]["scope"] and all(s["source"] != "none" for s in held[pair]["spellings"]), pair


def test_the_rust_twin_reads_these_inputs_and_answers():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == cases.answers(), "run `python tests/_cases_063k.py`"


def test_the_rust_twin_has_the_same_catalogue():
    table = json.loads((cases.FIXTURE.parents[2] / "rules" / "2c.json").read_text(encoding="utf-8"))["adaptive"]
    assert table["operation_closure"] == operations.closure_section()
