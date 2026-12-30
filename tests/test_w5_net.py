"""A family only imported, defined or passed on in a file is not "named, not used" without proof.

Each shape has a twin that must not change (`_cases_w5_net.py`, shared with the Rust twin)."""

from __future__ import annotations

import json
import os

import pytest

import _cases_w5_net as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    os.environ.setdefault("QRP_ENGINE", "python")
    root = tmp_path_factory.mktemp("w5net")
    cases.write(root)
    return cases.rows(root)


@pytest.mark.parametrize("name", sorted(cases.CASES))
def test_net(name, got):
    *_, use, reason = cases.CASES[name]
    assert got[name], "the row itself must stay in the output"
    assert {r["use"] for r in got[name]} == {use}
    assert all((r["use_reason"] == reason) if reason else (r["use_reason"] != cases.R) for r in got[name])


def test_the_rust_fixture_is_these_answers(got):
    fixture = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert {n: [[r["use"], r["use_reason"]] for r in rows] for n, rows in got.items()} == {n: c["rows"] for n, c in fixture.items()}


MACRO = "#define MY_DIGEST EVP_sha1()\nint f(void) {\n    return run(MY_DIGEST);\n}\n"


def test_the_counts_are_of_the_rows(tmp_path):
    from qrp_mcp.scan import scan_directory
    (tmp_path / "a.c").write_text(MACRO, encoding="utf-8")
    result = scan_directory(tmp_path)
    said = [r["use"] for items in result["evidence"].values() for r in items if "path" in r]
    counts = result["use_counts"]
    assert counts["occurrences"] == {k: said.count(k) for k in ("use", "mention", "not_established")}
    assert counts["reasons"]["not_established"][cases.R] == 1


def test_the_cbom_keeps_the_place_among_the_doubts(tmp_path):
    from qrp_mcp.cyclonedx import build
    from qrp_mcp.scan import scan_directory
    (tmp_path / "a.c").write_text(MACRO, encoding="utf-8")
    bom = build(scan_directory(tmp_path))
    places = [o for c in bom["components"] for p in c.get("properties", ()) if p["name"] == "qrp:not_established"
              for o in json.loads(p["value"])]
    assert [(o["location"], o["line"]) for o in places if "MY_DIGEST" in o["context"]] == [("a.c", 1)]
