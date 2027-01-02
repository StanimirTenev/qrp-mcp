"""W32, the second review of 0.64.0: the rules made smaller, and what no input may do."""

from __future__ import annotations

import json
import random
import time

import pytest
from _cases_w28 import scan, write
from _cases_w32 import CURVES, FAILED, FAILS, FIXTURE, JUMPS, LOADED, TABLES, UNPROVEN, answers, document, failing, read, scanned

from qrp_mcp import detectors, literals, scan as _scan, unrun  # noqa: F401 -- scan first: its modules import each other


@pytest.fixture(scope="module")
def jumps(tmp_path_factory):
    return answers(tmp_path_factory.mktemp("jumps"), JUMPS)


@pytest.fixture(scope="module")
def trees(tmp_path_factory):
    return scanned(tmp_path_factory.mktemp("trees"))


@pytest.mark.parametrize("name", JUMPS)
def test_what_runs_is_a_use(name, jumps):
    """RUNS: every MD5 of the line is a use. DEAD: a mention, cannot_run. OPEN: not established."""
    asked = 0
    for n, line in enumerate(JUMPS[name][1].split("\n"), 1):
        want = "cannot_run" if "DEAD" in line else "use" if "RUNS" in line else "not_established" if "OPEN" in line else None
        rows = [r for r in jumps[name]["said"] if r[1] == n and r[2] == "MD5"]
        if want:
            asked += 1
            assert rows and all((r[5] == "cannot_run") if want == "cannot_run" else r[4] == want for r in rows), (n, rows)
    assert asked


@pytest.mark.parametrize("name", CURVES)
def test_a_curve_in_a_comment_is_no_offer(name, trees):
    evidence = trees[f"curve/{name}"]["said"]["evidence"]
    assert {(c, r.get("algorithm") or r.get("family"), r.get("curve") or r.get("group"), r["use"]) for c in ("source_code", "tls_groups") for r in evidence[c]} == CURVES[name][2]


@pytest.mark.parametrize("name", TABLES)
def test_a_table_of_groups_is_no_offer(name, trees):
    _, _, section, lines = TABLES[name]
    rows = [r for r in trees[f"table/{name}"]["said"]["evidence"][section] if r["line"] in lines]
    assert {r["line"]: r["use"] for r in rows} == lines and all(lines[r["line"]] == r["use"] for r in rows)


@pytest.mark.parametrize("name", UNPROVEN)
def test_a_call_of_an_unproven_family_is_said(name, trees):
    files, readiness, open_ = UNPROVEN[name]
    said = trees[f"unproven/{name}"]["said"]
    assert said["summary"]["pqc_readiness"] == readiness
    assert said["summary"]["readiness_open"] == (None if open_ is None else dict(zip(("could_read", "places", "because"), open_)))
    text = next(iter(files.values())).split("\n")
    assert {(r["line"], r["rule"]) for r in said["lines"]} == {(1, "comment")} | {(n, "call_of_unproven_family") for n, line in enumerate(text, 1) if "crypto_" in line}


@pytest.mark.parametrize("name", LOADED)
def test_a_certificate_in_the_call_that_loads_it_is_a_use(name, trees):
    rows = trees[f"loaded/{name}"]["said"]["evidence"]["source_code"]
    assert [(r["line"], r["algorithm"], r["use"], r["use_reason"]) for r in rows] == [(LOADED[name][2], "RSA", "use", "key_material")]


def test_a_reader_that_fails_costs_the_file_its_literals_only(tmp_path, monkeypatch):
    monkeypatch.setattr(literals, "_read", failing(literals._read))
    result = scan(write(tmp_path, FAILED))
    assert {(r["path"], r["line"], r["use"]) for r in result["evidence"]["source_code"] if r["use"] == "use"} == {("a.go", 7, "use"), ("b.py", 2, "use")}
    partly = result["coverage"]["examined_partly"]
    assert [(p["path"], p["reason"]) for p in partly["items"]] == [("a.go", "literals_not_read")]
    assert result["coverage"]["passes_not_finished"] == literals.GAVE_UP and result["verdict"].endswith(literals.GAVE_UP)
    again = tmp_path / "again"
    monkeypatch.undo()
    fine = scan(write(again, {k: v.replace(FAILS, "x") for k, v in FAILED.items()}))
    assert "passes_not_finished" not in fine["coverage"] and not literals.take_gave_up()
    assert fine["coverage_fingerprint"] != result["coverage_fingerprint"]


def test_a_file_that_ends_in_an_error_leaves_nothing_to_the_next(tmp_path, monkeypatch):
    """Third review, 10: the reader fails on a file, and another error then ends the same file."""
    def ends(*args):
        literals.spans.cache_clear()
        whole(*args)
        raise ValueError("another")
    whole = detectors._read_whole
    monkeypatch.setattr(literals, "_read", failing(literals._read))
    monkeypatch.setattr(detectors, "_read_whole", ends)
    detectors._read_one(detectors._new_reading(), write(tmp_path, {"a.go": FAILED["a.go"]}) / "a.go", tmp_path, set(), None)
    assert not literals.take_gave_up()


def test_many_bodies_in_one_another_are_read_quickly():
    """Third review, 5: 66 KB of `if (0) {` in one another took 27 seconds in Rust: a macro was looked for in each body again."""
    n = 12000
    text = "void f(void) {\n" + "if (0) {\n" * n + "EVP_md5();\n" + "}\n" * n + "}\n"
    began = time.perf_counter()
    dead = unrun._never_braces(unrun._File(text, ".c"), ".c")
    assert len(dead) == 1 and time.perf_counter() - began < 10


PARTS = ["#", "'''", "#'''a\n", '"', "'", "`", "r#\"", "#\"", "\"#", "\\", "/", "/*", "*/", "//", "\n", "{", "}", "(", ")", "${", "{$", "@\"", "$@\"", "\"\"\"", "<<<A\n", "\nA;", "<?php ", "?>", "!", "a", " ",
         "return ", "if (false) {", ";", "md5(x)", "é", "\r\n", "=>", ":", "</p>", "<script>"]


@pytest.mark.parametrize("ext", sorted(literals._LANG))
def test_no_text_makes_the_reader_fail(ext, monkeypatch):
    """Without the fallback: what fails here is an error."""
    rng = random.Random(ext)
    for _ in range(250):
        text = "".join(rng.choice(PARTS) for _ in range(rng.randint(1, 30)))
        read(ext, text)
        literals.tokens(text, ext, unrun._NAME)
        literals.bare(text, ext)
        if ext in unrun._LABEL_CODE:
            unrun._Reader(text, ext)
        assert not literals.take_gave_up(), text


def test_the_stored_answers_are_these(jumps, trees, tmp_path, monkeypatch):
    """The Rust twin (tests_w32.rs) is held to the same file."""
    stored = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert stored["documents"] == json.loads(json.dumps(jumps)) and stored["trees"] == json.loads(json.dumps(trees))
    assert stored["literals"] == json.loads(json.dumps([read(*case[:2]) for case in stored["literals"]]))
    monkeypatch.setattr(literals, "_read", failing(literals._read))
    assert stored["failed"]["said"] == json.loads(json.dumps(document(scan(write(tmp_path, FAILED)))))
