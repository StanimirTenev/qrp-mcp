"""W30, rows 1136 and 1137: a use behind a closed comment or through a pointer is the use it is without them."""

from __future__ import annotations

import json

import pytest
from _cases_w28 import scan, write
from _cases_w30 import BLOCK, FIXTURE, OTHER, POINTER, answers, comments, same


@pytest.fixture(scope="module")
def stored(tmp_path_factory):
    return {name: case["said"] for name, case in answers(tmp_path_factory.mktemp("w30")).items()}


ALL = {**POINTER, **BLOCK}
# Comments that were read as code before W30 and still are: a comment without stars inside it (not `crypto_kem_keypair`, W31), a nested comment in Rust (the
# passes over calls do not count the levels), and a comment whose opener a stray quote hides.
AS_BEFORE = {("go_unsigned", "no_stars"), ("js_rsa", "quote_hides_the_opener"), ("php_sha1", "quote_hides_the_opener"),
             *((name, form) for name in ("rust_rsa", "rust_sha1") for form in ("nested_line", "nested_lines", "nested_deeper"))}


@pytest.mark.parametrize("name", ALL)
def test_the_operation_reads_as_written_plainly(name, stored):
    at = ALL[name][1].count("\n") + 1       # the operation's line
    want = [r[:9] for r in stored[f"{name}/plain"]]
    assert len(want) > 1        # a row, and the summary
    for form, (_, added, _) in same(name).items():
        got = [[r[0], r[1] - added if r[1] and r[1] > at else r[1], *r[2:9]] for r in stored[f"{name}/{form}"]]
        assert got == want, form


@pytest.mark.parametrize("name", ALL)
def test_the_row_shows_the_line_as_written(name, stored):
    for form, (text, *_) in same(name).items():
        lines = [" ".join(line.split()) for line in text.split("\n")]
        for r in stored[f"{name}/{form}"]:
            if r[9] and "written over several lines" not in r[8]:       # that row shows the statement, without comments
                assert " ".join(r[9].split()).startswith(lines[r[1] - 1][:150]), form


@pytest.mark.parametrize("name", ALL)
def test_a_comment_stays_a_comment(name, stored):
    at = ALL[name][1].count("\n") + 1
    for form in comments(name):
        rows = [r for r in stored[f"{name}/comment_{form}"] if r[1] and r[1] >= at]
        assert bool([r for r in rows if r[4] != "mention"]) == ((name, form) in AS_BEFORE), form


def test_stars_that_assign_nothing(stored):
    assert [r[3:5] for r in stored["other/product"] if r[1] == 4] == [["comment", "mention"]]
    for name in ("compared", "bullets", "yaml_alias"):
        assert [r for r in stored[f"other/{name}"] if r[4] == "use" and r[3] != "declaration"] == [], name
    assert [r[4] for r in stored["other/string_with_the_end"] if r[2] == "MD5"][:1] == ["use"]


def test_the_default_branch_of_a_shell_case(stored):
    assert [(r[1], r[4], r[7]) for r in stored["other/shell_case"] if r[2] == "RSA"] == [(2, "use", 2048), (3, "use", 1024)]
    assert [r for r in stored["other/shell_glob"] if r[4] == "use"] == []


def test_a_long_line_of_stars_is_read_quickly(tmp_path):
    import time
    began = time.perf_counter()
    scan(write(tmp_path, {"a.c": "*a" + "<>" * 60000 + "\n" + "*a!" * 60000 + "\n" + "/* x */ " * 20000 + "\n" + "/* a\n b */ x;\n" * 20000}))
    assert time.perf_counter() - began < 30


def test_the_stored_answers_are_these(stored):
    """The Rust twin (tests_w30.rs) is held to this file."""
    assert {k: v["said"] for k, v in json.loads(FIXTURE.read_text(encoding="utf-8")).items()} == stored
