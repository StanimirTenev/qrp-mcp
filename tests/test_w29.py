"""W29: data given to a method, a line seen for what it says itself, code that cannot run, names bound again."""

from __future__ import annotations

import json

import pytest
from _cases_w29 import FAULTS, FIXTURE, TWINS, answers, places, rows, scan, tails, write

from qrp_mcp import failon

CASES = {**FAULTS, **TWINS}


@pytest.mark.parametrize("name", CASES)
def test_the_line_says_its_use(name, tmp_path):
    path, text, line, core, section = CASES[name]
    result = scan(write(tmp_path, {path: text}))
    assert sorted(r[2:5] for r in rows(result) if r[1] == line) == sorted(map(list, core))
    assert sorted(([r[2], r[5]] for r in places(result) if r[1] == line), key=str) == sorted(map(list, section), key=str)


def test_what_stands_below_changes_no_row_above(tmp_path):
    """1163: a comment, a list of names or a label at the end of a file decides nothing about the lines before it. One tree per
    addition, a folder per case; the Rust twin scans each case by itself."""
    ends = {f"{name}/{c[0]}": c[1].count("\n") for name, c in CASES.items()}

    def above(what):
        result = scan(write(tmp_path / what, {f"{n}/{c[0]}": c[1] + tails(c[0]).get(what, "") for n, c in CASES.items()}))
        listed = [r for c in result["evidence"].values() if isinstance(c, list) for r in c if isinstance(r, dict)]
        section = result["symmetric"]["places"] + result["symmetric"]["algorithm_not_established"]
        return sorted(json.dumps(r, sort_keys=True) for r in listed + section if isinstance(r.get("line"), int) and r["line"] <= ends[r["path"]])

    start = above("start")
    assert len(start) > 60
    for what in tails("a.py"):
        assert above(what) == start, what


@pytest.mark.parametrize("symmetric", [True, False])
@pytest.mark.parametrize("body, stops", [
    ("hashlib.md5(d)", True), ("return d\n    hashlib.md5(d)", False), ("if False:\n        hashlib.md5(d)", False),
    ("if DEBUG:\n        hashlib.md5(d)", True), ('hashlib.sha256(b"md5")', False), ('h = hashlib.sha256()\n    h.update(b"md5")', False),
    ("if d:\n        return d\n    hashlib.md5(d)", True)])
def test_the_gate_follows_the_code_that_runs(body, stops, symmetric, tmp_path):
    result = scan(write(tmp_path, {"a.py": f"import hashlib\n\n\ndef f(d):\n    {body}\n"}), symmetric)
    assert failon.apply(result, ["weak"]) is stops


def test_a_row_that_cannot_run_is_still_listed(tmp_path):
    result = scan(write(tmp_path, {"a.py": "import hashlib\nif False:\n    hashlib.md5(b'a')\n"}))
    assert [r[2:5] for r in rows(result) if r[1] == 3] == [["MD5", "mention", "cannot_run"]]


def test_the_stored_answers_are_these(tmp_path):
    """The Rust twin (tests_w29.rs) is held to the same file."""
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == json.loads(json.dumps(answers(tmp_path)))
