"""Rows 1017 and 892: a name that is only declared or shown does not make a tree ready.

`display_label = "ML-KEM-768"` alone gave `pqc_ready`, and beside a real RSA key turned
`classical_only` into `hybrid_partial` (measured on 0.61.1 by an outside test, 25.12.2026). The row
stays in the inventory, says `offered`, and is left out of readiness, overall and by role. A use, or
a case the text cannot decide, stays a use: `_cases_1017.READY`."""

from __future__ import annotations

import json
import re

import pytest

import _cases_1017 as cases
from qrp_mcp.scan import scan_directory

RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _scan(tmp_path, files):
    cases.write(tmp_path, files)
    return scan_directory(tmp_path)


def _post_quantum_rows(result):
    return [e for e in result["evidence"]["source_code"]
            if e["algorithm"] in ("ML-KEM", "ML-DSA") and e["evidence_kind"] not in ("comment", "ban")]


@pytest.mark.parametrize("name", cases.NOT_READY)
def test_a_name_only_declared_or_shown_is_not_ready(tmp_path, name):
    result = _scan(tmp_path, cases.NOT_READY[name])
    summary = result["summary"]
    assert summary["pqc_ready_count"] == 0, _post_quantum_rows(result)
    assert summary["pqc_readiness"] not in ("pqc_ready", "hybrid_partial"), summary
    assert "pqc_ready" not in json.dumps(summary["by_role"]), summary["by_role"]
    if name == "annotated_type":      # row 690 sets it aside: a type annotation, not a string
        assert any(f.get("named_without_a_call") for f in result["findings"])
        return
    # Still in the inventory: every row of it says what it is.
    for row in _post_quantum_rows(result):
        assert row["offered"] in ("declared_only", "display_text", "word_list", "constant"), row
    if not name.startswith("zip_") or name == "zip_label":
        assert _post_quantum_rows(result), "the row left the inventory"
        assert any(f.get("available_not_ready") for f in result["findings"])


@pytest.mark.parametrize("name", cases.READY)
def test_a_use_stays_a_use(tmp_path, name):
    result = _scan(tmp_path, cases.READY[name])
    assert result["summary"]["pqc_ready_count"] >= 1, result["evidence"]["source_code"]
    assert any(not e.get("offered") for e in _post_quantum_rows(result))


def test_a_label_beside_an_rsa_key_leaves_it_classical(tmp_path):
    result = _scan(tmp_path, {"a.py": RSA + 'display_label = "ML-KEM-768"\n'})
    summary = result["summary"]
    assert summary["pqc_readiness"] == "classical_only"
    assert summary["pqc_ready_count"] == 0
    assert "pqc_ready" not in json.dumps(summary["by_role"])


def test_a_classical_name_only_declared_is_listed_and_decides_nothing(tmp_path):
    result = _scan(tmp_path, {"a.py": 'display_label = "RSA-2048"\n'})
    assert not any(e.get("offered") for e in result["evidence"]["source_code"])
    # Task F (0.63.0): a text nobody reads is a mention, and the headline is of what is used.
    assert [f["algorithm_family"] for f in result["findings"]] == ["RSA"]
    assert result["summary"]["quantum_vulnerable_count"] == 1
    assert result["summary"]["pqc_readiness"] == "unknown"


def test_the_shapes_are_documented():
    from qrp_mcp.preproc import OFFERED_SHAPES
    text = (cases.FIXTURE.parents[4] / "docs/what-it-reads.md").read_text(encoding="utf-8")
    assert all(f"`{shape}`" in text for shape in OFFERED_SHAPES)


def test_the_rust_twin_reads_these_inputs_and_answers():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == cases.answers(), (
        "run `python tests/_cases_1017.py`")


def test_the_rust_twin_has_the_same_expressions():
    """Both engines read by the same regular expressions, word for word."""
    from qrp_mcp import declared
    rust = (cases.FIXTURE.parents[2] / "src/declared.rs").read_text(encoding="utf-8")
    ours = [p for v in vars(declared).values()
            for p in (v.values() if isinstance(v, dict) else [v]) if isinstance(p, re.Pattern)]
    assert len(ours) == 48
    for p in ours:
        assert p.pattern.replace(r"\Z", r"\z") in rust, p.pattern
