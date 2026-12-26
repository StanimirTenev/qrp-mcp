"""Row 885: a private-key header without a body is not a key.

`placeholder="-----BEGIN RSA PRIVATE KEY-----..."` was embedded key material, high, "key material
parsed". A key keeps its row in every spelling; one cut short says it is not whole."""

from __future__ import annotations

import json

import pytest

import _cases_0885 as cases


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _scan(tmp_path, files):
    from qrp_mcp.scan import scan_directory
    cases.write(tmp_path, files)
    return scan_directory(tmp_path)


@pytest.mark.parametrize("name", cases.NOT_A_KEY)
def test_a_header_without_a_body_is_not_a_key(tmp_path, name):
    result = _scan(tmp_path, cases.NOT_A_KEY[name])
    assert not result["evidence"]["embedded_keys"]
    assert not result["findings"]


@pytest.mark.parametrize("name", cases.a_key())
def test_a_key_is_a_key_and_says_what_was_read(tmp_path, name):
    result = _scan(tmp_path, cases.a_key()[name])
    [row] = result["evidence"]["embedded_keys"]
    assert "private_key" in {f["algorithm_family"] for f in result["findings"]}
    if name in cases.CUT:
        assert row["key_unread"] in ("block_not_whole", "body_not_a_key")
        assert row["confidence"] == "medium" and "parsed" not in row["confidence_basis"]
    elif "encrypted" in name:
        assert row["key_unread"] == "password_protected"
    else:
        assert row["key_algorithm"] in ("RSA", "EC")
        assert row["confidence_basis"] == "key material parsed"


def test_the_rust_twin_reads_these_inputs_and_answers():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(
        json.dumps(cases.answers())), "run `python tests/_cases_0885.py`"
