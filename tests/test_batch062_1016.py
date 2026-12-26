"""Row 1016: each spelling of the catalogue in the layouts of tests/_layouts.py, asked for all that
it says in the catalogue's own layout. The layouts are made from the catalogue, so a new spelling is
in this test when it is added."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import _layouts
from qrp_mcp import operations
from qrp_mcp.scan import scan_directory


@pytest.fixture(scope="module")
def outcome():
    with pytest.MonkeyPatch.context() as env:
        env.setenv("QRP_ENGINE", "python")
        return _layouts.lost(lambda d: scan_directory(Path(d)))


def test_no_layout_loses_what_the_spelling_says(outcome):
    gaps, _, tried = outcome
    assert tried > 5000
    new = {k: v for k, v in gaps.items() if k not in _layouts.KNOWN}
    assert not new, json.dumps(new, indent=1)[:4000]


def test_a_known_loss_is_still_one(outcome):
    assert set(_layouts.KNOWN) <= set(outcome[0]), "closed: take it out of _layouts.KNOWN"


def test_a_layout_that_does_not_apply_says_why(outcome):
    _, why, _ = outcome
    assert all(why.values())
    spellings = {case for case, *_ in _layouts.cases()}
    assert {k.rsplit("/", 1)[0] for k in why if k not in spellings} <= spellings
    assert len(spellings) >= sum(f["spellings_count"] for f in operations.closure_section()["families"])


def test_the_hybrid_name_is_asked_for_and_not_only_its_halves(tmp_path):
    """`x25519-ke1_mlkem768` (row 558) gave its halves and no name on 0.50.0 to 0.54.0."""
    trees = {"a": {"swanctl.conf": "connections {\n  c {\n    proposals = aes256-sha384-x25519-ke1_mlkem768\n  }\n}\n"}}
    said = _layouts.scan_all(trees, lambda d: scan_directory(Path(d)))["a"]
    assert any(f[0] == "hybrid_names" for f in said), said


def test_a_statement_is_a_call_and_not_a_block():
    from qrp_mcp import statements
    go = "import (\n\t\"crypto/rsa\"\n)\nk := f(\n\ta,\n)\n".split("\n")
    assert statements.groups(go, ".go") == [(3, 5)]
    long = ["f("] + ["  a,"] * 20 + [");"]
    assert statements.groups(long, ".js") == []
    assert statements.groups(["a(", "  b", ")"], ".yaml") == []
    assert statements.joined(["x = f( // DSA", '  "RSA", /* DH */', ");"], (0, 2), ".js") == 'x = f("RSA",);'
