"""Batch 0.63.0: old protocol versions in service settings (row 1020), XML settings of servers and
firewalls (row 1022) and the details of keys at rest (row 1023). The inputs are in _cases_063g.py."""

from __future__ import annotations

import json

import pytest

import _cases_063g as cases
from qrp_mcp.scan import scan_directory


@pytest.fixture(autouse=True)
def _python(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _versions(result: dict, banned: bool) -> dict[int, set]:
    out: dict[int, set] = {}
    for p in result["evidence"]["protocols"]:
        if p.get("version") and bool(p.get("banned")) == banned:
            out.setdefault(p["line"], set()).add(p["version"])
    return out


@pytest.mark.parametrize("row", cases.ROWS)
def test_the_rust_fixture_holds_todays_answers(row):
    path = cases.FIXTURES / f"row{row}g.json"
    assert json.loads(path.read_text(encoding="utf-8")) == json.loads(json.dumps(cases.answers(row)))


@pytest.mark.parametrize("name", cases.ROWS[1020])
def test_the_versions_a_setting_enables_and_forbids(tmp_path, name):
    files, on, off, unread = cases.ROWS[1020][name]
    cases.write(tmp_path, files)
    result = scan_directory(tmp_path)
    assert _versions(result, False) == {n: set(v) for n, v in on.items()}
    assert _versions(result, True) == {n: set(v) for n, v in off.items()}
    assert [(i["line"], i["label"]) for i in result["coverage"]["examined_partly"]["items"]] == list(unread)


def test_a_utf16_registry_export_is_read(tmp_path):
    text = cases.ROWS[1020]["schannel"][0]["s.reg"].replace("\n", "\r\n")
    (tmp_path / "s.reg").write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    assert _versions(scan_directory(tmp_path), False) == {3: {"SSLv3"}}


@pytest.mark.parametrize("name", ["squid_only", "slapd"])
def test_a_password_on_the_line_is_not_in_the_output(tmp_path, name):
    cases.write(tmp_path, cases.ROWS[1020][name][0])
    assert "sesame" not in json.dumps(scan_directory(tmp_path))


@pytest.mark.parametrize("name", cases.ROWS[1022])
def test_the_settings_of_a_server_xml(tmp_path, name):
    files, rows, on, off, unread = cases.ROWS[1022][name]
    cases.write(tmp_path, files)
    result = scan_directory(tmp_path)
    assert {(r["line"], r["algorithm"], r.get("key_size")) for r in result["evidence"]["source_code"] if r["evidence_kind"] != "ban"} == rows
    assert _versions(result, False) == {n: set(v) for n, v in on.items()}
    assert _versions(result, True) == {n: set(v) for n, v in off.items()}
    assert [(i["line"], i["label"]) for i in result["coverage"]["examined_partly"]["items"]] == list(unread)
    output = json.dumps(result)
    assert "sesame" not in output and "root:" not in output


@pytest.mark.parametrize("name", cases.NOT_CLAIMED)
def test_any_other_xml_is_not_claimed(tmp_path, name):
    cases.write(tmp_path, {name: cases.NOT_CLAIMED[name]})
    result = scan_directory(tmp_path)
    assert result["evidence"]["source_code"] == []
    assert "type_not_claimed" in json.dumps(result["coverage"]["not_examined"])


def test_a_marker_in_the_xml_still_suppresses(tmp_path):
    text = cases.ROWS[1022]["pfsense"][0]["config.xml"].replace("<hash-algorithm>md5", "<!-- qrp:ignore MD5 legacy peer --><hash-algorithm>md5")
    (tmp_path / "config.xml").write_text(text)
    assert "legacy peer" in json.dumps(scan_directory(tmp_path)["coverage"]["suppressed"])


def test_a_private_key_in_the_xml_is_a_key_and_is_not_shown(tmp_path):
    cases.write(tmp_path, cases.ROWS[1022]["pfsense_material"][0])
    result = scan_directory(tmp_path)
    assert [k["line"] for k in result["evidence"]["embedded_keys"]] == [3]
    output = json.dumps(result)
    for body in (cases.KEY.split("\n")[1], cases.base64.b64encode(cases.KEY.encode()).decode()):
        assert body[4:24] not in output


@pytest.mark.parametrize("name", cases.ROWS[1023])
def test_the_details_of_a_key(tmp_path, name):
    files, rows, absent = cases.ROWS[1023][name]
    cases.write(tmp_path, files)
    result = scan_directory(tmp_path)
    found = [(r["line"], r["algorithm"], r.get("key_size"), r.get("curve")) for r in result["evidence"]["source_code"]]
    assert not set(rows) - set(found), found
    assert not set(absent) & {f[1] for f in found}, found
    assert "sesame" not in json.dumps(result)


@pytest.mark.parametrize("name,partly", [("jks", []), ("jceks", []), ("jceks_secret", ["format_not_parsed"]), ("jks_cut", ["format_not_parsed"])])
def test_a_keystore_read_in_part_is_said(tmp_path, name, partly):
    cases.write(tmp_path, cases.ROWS[1023][name][0])
    result = scan_directory(tmp_path)
    assert [i["reason"] for i in result["coverage"]["examined_partly"]["items"]] == partly
    assert [k["type"] for k in result["evidence"]["embedded_keys"]] == ["Java keystore private key entry"]


def test_a_real_keystore_with_a_secret_first_is_named(tmp_path):
    (tmp_path / "a.jceks").write_bytes(b"\xce\xce\xce\xce\0\0\0\x02\0\0\0\x01\0\0\0\x03\0\x01z" + b"\0" * 60)
    result = scan_directory(tmp_path)
    assert result["evidence"]["source_code"] == []
    assert "format_not_parsed" in json.dumps(result["coverage"])
