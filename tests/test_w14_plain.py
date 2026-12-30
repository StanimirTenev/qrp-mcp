"""W14 (0.63.0): the algorithm stands in the brackets of a documented call. The shapes and the twins, by the
points of the task, are in _cases_w14.py; the Rust twin reads the same files and Python's answers from
crates/qrpscan/tests/fixtures/w14_plain.json."""

from __future__ import annotations

import json

import pytest

import _cases_w14 as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.answers(tmp_path_factory.mktemp("w14"))


@pytest.mark.parametrize("path", [p for p in cases.files() if p.startswith("uses/")])
def test_the_documented_call_is_a_use(got, path):
    assert got["said"][path] == "use", got["rows"][path]


@pytest.mark.parametrize("path", [p for p in cases.files() if p.startswith("twins/")])
def test_the_twin_is_no_use(got, path):
    assert got["said"][path] != "use", got["rows"][path]


def test_the_rust_fixture_holds_todays_answers(got):
    want = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert want["files"] == {p: t[0] for p, t in cases.files().items()}
    assert want["rows"] == json.loads(json.dumps(got["rows"]))


def test_both_engines_read_one_table():
    assert (cases.ROOT / "src/qrp_mcp/data/plain_calls.json").read_bytes() == (cases.ROOT / "crates/qrpscan/rules/plain_calls.json").read_bytes()


@pytest.mark.parametrize("text, ext", [("JWT.encode(", ".rb"), ("JWT.encode {a, [", ".rb"), ("using R = System.Security.Cryptography.RSA;\nnew R(", ".cs"),
                                       ("import io.jsonwebtoken\nx.signWith(a, (", ".java"), ("use Firebase\\JWT\\Key;\nnew Key(", ".php"), ("", ".kt")])
def test_a_broken_file_ends(text, ext):
    from qrp_mcp import plain
    assert not plain.Uses(text, ext).holds(1, "RSA")
