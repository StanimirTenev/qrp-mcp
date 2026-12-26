"""Rows 1018 (Ruby's OpenSSL gem as an operation; C, C#, Go and Java beside it), 865 (OpenPGP armor
by its content), 894 (ethers v5 through `utils`) and the calls of row 1016 over several lines."""

from __future__ import annotations

import json

import pytest

import _cases_1018 as cases
from qrp_mcp.scan import scan_directory

NOT_A_USE = ("comment", "ban", "identifier")


@pytest.mark.parametrize("name", cases.CASES)
def test_the_case(tmp_path, monkeypatch, name):
    monkeypatch.setenv("QRP_ENGINE", "python")
    files, expected, absent = cases.CASES[name]
    cases.write(tmp_path, files)
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    for line, family, fields in expected:
        assert any(r["line"] == line and r["algorithm"] == family and r["evidence_kind"] not in NOT_A_USE
                   and all(r.get(k) == v for k, v in fields.items()) for r in rows), (line, family, fields, rows)
    used = {r["algorithm"] for r in rows if r["evidence_kind"] not in NOT_A_USE}
    assert not used & set(absent), rows


def test_a_key_file_is_read_whatever_it_is_called(tmp_path, monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")
    cases.write(tmp_path, cases.CASES["pgp_key_file"][0])
    result = scan_directory(tmp_path)
    assert {r["path"] for r in result["evidence"]["source_code"]} == {"server.key", "a.pub", "b.pem"}
    assert "claimed_but_not_decoded" not in {r["reason"] for r in result["coverage"]["not_examined"]}


def test_the_rust_twin_reads_these_inputs_and_answers():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == cases.answers(), "run `python tests/_cases_1018.py`"


def test_the_rust_twin_has_the_same_library_tables():
    from qrp_mcp import libcalls
    table = json.loads((cases.FIXTURE.parents[2] / "rules" / "rules.json").read_text(encoding="utf-8"))["libraries"]
    assert [tuple(row.get("namespaces", ())) for row in table] == [lib.namespaces for lib in libcalls.LIBRARIES]
