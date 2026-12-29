"""Row 1031, second set: the classes four rounds of blind judging found wrong, each with a twin (`_cases_1031b.py`,
shared with the Rust twin), and a constant that only a component file reads."""

from __future__ import annotations

import json
import os

import pytest

import _cases_1031b as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    os.environ.setdefault("QRP_ENGINE", "python")
    root = tmp_path_factory.mktemp("row1031b")
    cases.write(root)
    return cases.rows(root)


@pytest.mark.parametrize("name", sorted(cases.CASES))
def test_1031b_what_the_line_does(name, got):
    assert got[name], "the row itself must stay in the output"
    assert {r["use"] for r in got[name]} == {cases.CASES[name][4]}
    assert all(r["use_reason"] for r in got[name])


def test_1031b_the_rust_fixture_is_these_answers(got):
    fixture = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert {n: [[r["use"], r["use_reason"]] for r in rows] for n, rows in got.items()} == {n: c["rows"] for n, c in fixture.items()}


@pytest.mark.parametrize("name, text, use", [
    ("App.vue", "<script>\nimport { kemName } from './names'\nstart(kemName)\n</script>\n", "not_established"),
    ("App.vue", "<script>\nimport { otherName } from './names'\nstart(otherName)\n</script>\n", "mention"),
])
def test_1031b_a_component_that_reads_the_constant(tmp_path, monkeypatch, name, text, use):
    from qrp_mcp.scan import scan_directory
    monkeypatch.setenv("QRP_ENGINE", "python")
    (tmp_path / "names.js").write_text("export const kemName = 'ml-kem-768'\n", encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    assert {r["use"] for r in rows if r["path"] == "names.js"} == {use}
