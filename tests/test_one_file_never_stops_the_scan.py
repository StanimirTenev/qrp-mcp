"""B1 S5 and M3: one file nested a thousand deep ended the run with no result and the exit code of
a failed gate. Now that file is named as not decoded and the others are read; a run that does
break exits 2 and says why, on the command line and over MCP."""

from __future__ import annotations

import asyncio
import json

import pytest

from qrp_mcp import detectors, server
from qrp_mcp.scan import scan_directory

MD5 = "import hashlib\nh = hashlib.md5(p)\n"
PLIST = '<?xml version="1.0"?>\n<plist version="1.0">{}</plist>\n'


def _deep(opener, closer, n):
    return opener * n + closer * n


DEEP = {
    "a.json": _deep("[", "]", 50_000),
    "b.json": _deep('{"a":', "}", 30_000).replace('{"a":}', '{"a":1}'),
    "a.plist": PLIST.format(_deep("<array>", "</array>", 1_000)),
    "b.plist": PLIST.format(_deep("<dict><key>k</key>", "</dict>", 50_000)),
}


def _md5(result):
    return [r["path"] for r in result["evidence"]["source_code"]]


@pytest.mark.parametrize("name", DEEP)
def test_a_deep_file_is_named_and_the_rest_is_read(tmp_path, name):
    (tmp_path / name).write_text(DEEP[name])
    (tmp_path / "z.py").write_text(MD5)
    result = scan_directory(tmp_path, settings=None)
    assert _md5(result) == ["z.py"]
    assert result["claimed_but_not_decoded"] == [name]


@pytest.mark.parametrize("name,text", [
    ("a.json", '{"a": [[[[1]]]]}\n'),
    ("a.json", _deep("[", "]", 100)),
    ("a.plist", PLIST.format(_deep("<array>", "</array>", 60))),
    # Read by their lines, never by their structure: nothing in them is left undecoded.
    ("a.yaml", "a: " + _deep("[", "]", 50_000) + "\n"),
    ("a.toml", "a = " + _deep("[", "]", 50_000) + "\n"),
    # Brackets in a string nest nothing.
    ("a.json", json.dumps({"a": "[" * 500})),
])
def test_a_file_of_an_ordinary_depth_is_decoded(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    (tmp_path / "z.py").write_text(MD5)
    result = scan_directory(tmp_path, settings=None)
    assert _md5(result) == ["z.py"]
    assert result["claimed_but_not_decoded"] == []


def test_any_error_in_one_file_costs_that_file_alone(tmp_path, monkeypatch, capsys):
    for name in ("a.py", "bad.py", "z.py"):
        (tmp_path / name).write_text(MD5)
    real = detectors.decode_text

    def breaks(raw, *args, **kwargs):
        if raw.startswith(b"# bad"):
            raise KeyError("a secret of the line")
        return real(raw, *args, **kwargs)

    (tmp_path / "bad.py").write_text("# bad\n" + MD5)
    monkeypatch.setattr(detectors, "decode_text", breaks)
    result = scan_directory(tmp_path, settings=None)
    assert sorted(_md5(result)) == ["a.py", "z.py"]
    assert result["claimed_but_not_decoded"] == ["bad.py"]
    assert result["files_present"] == 3
    said = capsys.readouterr().err
    assert "bad.py" in said and "KeyError" in said and "secret" not in said


def _main(argv, capsys):
    with pytest.raises(SystemExit) as stop:
        server.main(argv)
    return stop.value.code, capsys.readouterr().err


def test_a_run_that_breaks_exits_2_and_not_as_a_failed_gate(tmp_path, monkeypatch, capsys):
    (tmp_path / "z.py").write_text(MD5)

    def breaks(*args, **kwargs):
        raise RuntimeError("k = 'a secret of the line'")

    monkeypatch.setattr(server, "scan_directory", breaks)
    for command in ("scan", "cbom"):
        code, said = _main([command, str(tmp_path)], capsys)
        assert code == 2
        assert "did not finish" in said and "RuntimeError" in said and "secret" not in said


def test_a_result_that_cannot_be_written_exits_2(tmp_path, capsys):
    (tmp_path / "z.py").write_text(MD5)
    for flag in ("--out", "--write-baseline"):
        assert _main(["scan", str(tmp_path), flag, str(tmp_path)], capsys)[0] == 2


def test_a_gate_that_fails_still_exits_1(tmp_path, capsys):
    (tmp_path / "z.py").write_text(MD5)
    assert _main(["scan", str(tmp_path), "--fail-on", "weak"], capsys)[0] == 1


def _call(name, arguments):
    async def ask():
        try:
            await server.mcp.call_tool(name, arguments)
        except Exception as exc:  # noqa: BLE001
            return str(exc)
        return ""
    return asyncio.run(ask())


def test_mcp_says_the_reason(tmp_path, monkeypatch):
    (tmp_path / "z.py").write_text(MD5)
    missing = str(tmp_path / "nothing")
    for tool, args in (("scan_repo", {}), ("export_cbom", {}), ("run_self_seeded_control", {})):
        assert "not a directory" in _call(tool, {"path": missing, **args}), tool
        assert "not a directory" in _call(tool, {"path": str(tmp_path / "z.py"), **args}), tool
    assert "no scan result at" in _call("prove_closure", {"before": missing, "after": missing})
    assert "not a JSON scan result" in _call(
        "prove_closure", {"before": str(tmp_path / "z.py"), "after": missing})
    assert "tag URI" in _call("export_cbom", {"path": str(tmp_path), "subject_type": "service",
                                              "subject_identifier": "x"})
    (tmp_path / ".qrp.toml").write_text("profile = 7\n")
    assert "`profile` must be one of" in _call("scan_repo", {"path": str(tmp_path)})
    (tmp_path / ".qrp.toml").write_text('baseline = "none.json"\n')
    assert "no baseline file" in _call("scan_repo", {"path": str(tmp_path)})
    (tmp_path / ".qrp.toml").unlink()

    def breaks(*args, **kwargs):
        raise ValueError("a secret of the line")

    monkeypatch.setattr(server, "scan_directory", breaks)
    said = _call("scan_repo", {"path": str(tmp_path)})
    assert "internal error, ValueError" in said and "secret" not in said


@pytest.mark.parametrize("begins,json_text", [
    ("[[", True), ('\ufeff {"a": ', True), ("[section]\na = ", False), ("[[bin]]\na = ", False),
    ("{{ .Values.a }} ", False)])
def test_what_begins_as_no_json_is_none(begins, json_text):
    from qrp_mcp import nesting
    assert nesting.json_too_deep(begins + "[" * 200 + "1") is json_text
