"""Row 1031: a use is a use, a mention is a mention.

Every located row says `use` (use, mention, not_established) and `use_reason`. Per shape a case that
is a mention and a twin where the same word is a real use (`_cases_1031.py`, shared with the Rust twin)."""

from __future__ import annotations

import json
import os

import pytest

import _cases_1031 as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    os.environ.setdefault("QRP_ENGINE", "python")
    root = tmp_path_factory.mktemp("row1031")
    cases.write(root)
    return cases.rows(root)


@pytest.mark.parametrize("name", sorted(cases.CASES))
def test_1031_what_the_line_does(name, got):
    want = cases.CASES[name][4]
    assert got[name], "the row itself must stay in the output"
    assert {r.get("use") for r in got[name]} == {want}
    assert all(r.get("use_reason") for r in got[name])


def test_1031_the_rust_fixture_is_these_answers(got):
    fixture = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert {n: [[r["use"], r["use_reason"]] for r in rows] for n, rows in got.items()} == {n: c["rows"] for n, c in fixture.items()}


def _scan(root, text):
    from qrp_mcp.scan import scan_directory
    (root / "a.py").write_text(text, encoding="utf-8")
    return scan_directory(root)


CODE = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "print('uses the ssh-rsa host key')\nk = rsa.generate_private_key(65537, 2048)\nif kind == 'ssh-rsa':\n    pass\n")


def test_1031_the_counts_are_of_the_rows(tmp_path):
    result = _scan(tmp_path, CODE)
    rows = [r for items in result["evidence"].values() for r in items if "path" in r]
    said = [r["use"] for r in rows]
    counts = result["use_counts"]["occurrences"]
    assert counts == {k: said.count(k) for k in ("use", "mention", "not_established")}
    assert counts["use"] and counts["mention"]
    for k, reasons in result["use_counts"]["reasons"].items():
        assert sum(reasons.values()) == counts[k]


def test_1031_a_mention_changes_no_summary(tmp_path):
    """Beside a use. The label decides the headline since task F (tests/test_batch063f.py)."""
    after = _scan(tmp_path, CODE)
    before = _scan(tmp_path, CODE.replace("'uses the ssh-rsa host key'", "'a'").replace("'ssh-rsa'", "'b'"))
    assert after["summary"]["pqc_readiness"] == before["summary"]["pqc_readiness"] == "classical_only"
    assert after["summary"]["quantum_vulnerable_count"] == before["summary"]["quantum_vulnerable_count"] == 1
    counts = [f["use_counts"] for r in (after, before) for f in r["findings"]]
    assert counts[0]["mention"] == counts[1]["mention"] + 2 and counts[0]["use"] == counts[1]["use"]


def test_1031_text_in_quotes_is_low_confidence_and_the_call_is_not(tmp_path):
    rows = [r for r in _scan(tmp_path, CODE)["evidence"]["source_code"] if r["algorithm"] == "RSA"]
    of = {r["line"]: r for r in rows}
    assert of[2]["use_reason"] == "text" and of[2]["confidence"] == "low"
    assert of[3]["use"] == "use" and of[3]["confidence"] != "low"
