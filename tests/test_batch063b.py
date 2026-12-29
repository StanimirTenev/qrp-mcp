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


@pytest.mark.parametrize("name", [n for n in cases.ROWS.get(1021, ()) if n.startswith("partly_")])
def test_a_recognised_setting_that_is_not_decoded_is_said(tmp_path, name):
    cases.write(tmp_path, cases.ROWS[1021][name][0])
    result = scan_directory(tmp_path)
    items = result["coverage"]["examined_partly"]["items"]
    assert items and {i["reason"] for i in items} == {"setting_not_decoded"}
    assert "read only in part" in result["verdict"]


@pytest.mark.parametrize("name", [n for n in cases.ROWS.get(1021, ()) if not n.startswith("partly_")])
def test_a_decoded_setting_is_read_in_full(tmp_path, name):
    cases.write(tmp_path, cases.ROWS[1021][name][0])
    assert scan_directory(tmp_path)["coverage"]["examined_partly"]["items"] == []


@pytest.mark.parametrize("name,protocol", [("smb_nt1", ("smb", "SMB 1")), ("mq_3des", ("tls", "SSLv3"))])
def test_the_old_protocol_is_a_row(tmp_path, name, protocol):
    cases.write(tmp_path, cases.ROWS[1021][name][0])
    assert protocol in {(p["protocol"], p["version"]) for p in scan_directory(tmp_path)["evidence"]["protocols"] if p["deprecated"]}


def test_a_passphrase_does_not_reach_the_evidence(tmp_path):
    cases.write(tmp_path, {**cases.ROWS[1021]["wpa_wep"][0], **cases.ROWS[1021]["snmp_user"][0]})
    evidence = json.dumps(scan_directory(tmp_path)["evidence"])
    assert "RC4" in evidence and "abcde" not in evidence and "pass one" not in evidence and "pass two" not in evidence
