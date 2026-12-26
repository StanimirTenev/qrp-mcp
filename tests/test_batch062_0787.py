"""Row 787: Rust's inline tests (`#[cfg(test)] mod tests`, `#[test]`) are test code."""

from __future__ import annotations

import json

import pytest

import _cases_0787 as cases


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


@pytest.mark.parametrize("name", cases.CASES)
def test_each_line_is_test_code_or_not(tmp_path, name):
    from qrp_mcp.scan import scan_directory
    files = cases.CASES[name]
    cases.write(tmp_path, files)
    result = scan_directory(tmp_path)
    rows = {}
    for row in result["evidence"]["source_code"]:
        rows.setdefault(row["in_test_code"], set()).add((row["path"], row["line"]))
    # Every marked line has a row, and the rows say what the mark says.
    test, product = cases.marked(files, "T"), cases.marked(files, "P")
    assert test <= rows.get(True, set()) and not test & rows.get(False, set())
    assert product <= rows.get(False, set()) and not product & rows.get(True, set())


def test_the_rule_says_it(tmp_path):
    from qrp_mcp.scan import scan_directory
    (tmp_path / "a.py").write_text("x = 1\n")
    assert "#[cfg(test)]" in scan_directory(tmp_path)["test_code"]["rule"]


def test_the_rust_twin_reads_these_inputs_and_answers():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(
        json.dumps(cases.answers())), "run `python tests/_cases_0787.py`"
