"""Row 1074: in code, a protocol version that is compared, a label, in a table of names or logged is
no setting; the twins of _cases_1074.py that set one stay."""

from __future__ import annotations

import json

import pytest

import _cases_1074 as cases
from qrp_mcp.scan import scan_directory


@pytest.fixture(autouse=True)
def _python(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


@pytest.mark.parametrize("name", cases.CASES)
def test_only_the_lines_that_set_a_version_are_rows(tmp_path, name):
    texts, expected = cases.files(name)
    cases.write(tmp_path, texts)
    text = next(iter(texts.values())).split("\n")
    got = {(p["line"], p["version"]) for p in scan_directory(tmp_path)["evidence"]["protocols"] if p.get("version")}
    assert {(text[n - 1], v) for n, v in got} == {(text[n - 1], v) for n, v in expected}


def test_a_comparison_leaves_the_summary_and_the_cbom_alone(tmp_path):
    from qrp_mcp import cyclonedx
    (tmp_path / "a.c").write_text("int f(int v) { return v == TLS1_VERSION; }\n")
    result = scan_directory(tmp_path)
    assert result["summary"]["deprecated_protocols"] == []
    assert not [c for c in cyclonedx.build(result)["components"]
                if c.get("cryptoProperties", {}).get("assetType") == "protocol"]


def test_the_ban_beside_a_comparison_stays(tmp_path):
    (tmp_path / "a.c").write_text("void f(SSL_CTX *c, int v) { if (v == TLS1_VERSION) SSL_CTX_set_options(c, SSL_OP_NO_TLSv1); }\n")
    assert [(p["version"], p["banned"]) for p in scan_directory(tmp_path)["evidence"]["protocols"]] == [("TLSv1.0", True)]


def test_a_settings_file_is_read_as_before(tmp_path):
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.2;\n")
    assert {p["version"] for p in scan_directory(tmp_path)["evidence"]["protocols"]} == {"TLSv1.0", "TLSv1.2"}


def test_the_rust_twin_has_these_files_and_answers():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(json.dumps(cases.answers()))
