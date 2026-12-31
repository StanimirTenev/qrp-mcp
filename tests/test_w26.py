"""W26: 3DES beside DES, an empty structure and a context, a command in a message, a finished hash handed on, the opening tag of PHP."""

from __future__ import annotations

import pytest
from _cases_w26 import FAULTS, TWINS, rows, scan, write


@pytest.mark.parametrize("name", [*FAULTS, *TWINS])
def test_the_row_says_what_the_line_does(name, tmp_path):
    path, text, expected = {**FAULTS, **TWINS}[name]
    found = rows(scan(write(tmp_path, {path: text})))
    if not expected:
        assert not [r for r in found if r[3] == "use"], found
    for line, algorithm, use, reason in expected:
        assert [r[3:5] for r in found if r[1:3] == [line, algorithm]] == [[use, reason]], found


@pytest.mark.parametrize("name", FAULTS)
def test_the_counts_follow_the_rows(name, tmp_path):
    path, text, _ = FAULTS[name]
    result = scan(write(tmp_path, {path: text}))
    said = [r["use"] for v in result["evidence"].values() for r in v if isinstance(r, dict) and "path" in r]
    assert result["use_counts"]["occurrences"] == {u: said.count(u) for u in ("use", "mention", "not_established")}
