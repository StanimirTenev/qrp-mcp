"""W18 (0.63.0): a call that works with a key is a use, whether or not the file settles the algorithm (keyuse.py).
The shapes and the twins are in _cases_w18.py; the Rust twin reads the same files and Python's answers from
crates/qrpscan/tests/fixtures/w18_keyuse.json."""

from __future__ import annotations

import json

import pytest

import _cases_w18 as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.answers(tmp_path_factory.mktemp("w18"))


@pytest.mark.parametrize("path", [p for p in cases.files() if p.startswith("uses/")])
def test_the_call_is_a_use(got, path):
    assert got["said"][path] == "use", got["rows"][path]


@pytest.mark.parametrize("path", [p for p in cases.files() if p.startswith("twins/")])
def test_the_twin_is_no_use(got, path):
    assert got["said"][path] != "use", got["rows"][path]


@pytest.mark.parametrize("path", [p for p in cases.files() if p.startswith("settled/")])
def test_a_call_whose_family_is_read_elsewhere_has_one_row(got, path):
    _, line, family = cases.files()[path]
    assert [(r[1], r[4]) for r in got["rows"][path] if r[0] == line] == [(family, "use")]


def test_the_rust_fixture_holds_todays_answers(got):
    want = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert want["files"] == {p: t[0] for p, t in cases.files().items()}
    assert want["rows"] == json.loads(json.dumps(got["rows"]))


def test_both_engines_read_one_table():
    ours, twin = (cases.ROOT / "src/qrp_mcp/data/key_calls.json"), (cases.ROOT / "crates/qrpscan/rules/key_calls.json")
    assert ours.read_bytes().replace(b"\r\n", b"\n") == twin.read_bytes().replace(b"\r\n", b"\n")      # a checkout may write either


def test_a_row_that_is_not_settled_is_not_weak(got):
    from qrp_mcp import failon
    families = failon.Families(got["result"])
    rows = [r for r in got["result"]["evidence"]["source_code"] if r["algorithm"] == cases.OPEN]
    assert len(rows) > 40
    assert not any(failon.why_weak("source_code", r, families) or failon.why_counts_as_new("source_code", r, families) for r in rows)


@pytest.mark.parametrize("text, ext", [("openssl_sign(", ".php"), ("<?php openssl_sign($a, '", ".php"), ("EVP_DigestSign(", ".c"), ("/* EVP_", ".c"),
                                       ("k = OpenSSL::PKey.read", ".rb"), ("import 'crypto'; crypto.sign(`", ".js"), ("", ".go"), ("\"", ".swift")])
def test_a_broken_file_ends(text, ext):
    from qrp_mcp import keyuse
    keyuse.calls([], text.split("\n"), "a" + ext, ext, lambda path: False)
