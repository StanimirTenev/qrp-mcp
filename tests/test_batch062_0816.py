"""Row 816: `pjsip.conf.sample` is read as `pjsip.conf` and never counted as what runs."""

from __future__ import annotations

import json

import pytest

import _cases_0816 as cases


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _scan(tmp_path, files):
    from qrp_mcp.scan import scan_directory
    cases.write(tmp_path, files)
    return scan_directory(tmp_path)


def _uses(result):
    return [e for part in ("source_code", "iac") for e in result["evidence"].get(part) or []
            if e["evidence_kind"] not in ("comment", "ban")]


@pytest.mark.parametrize("name", cases.TEMPLATES)
def test_a_template_is_read_and_is_not_what_runs(tmp_path, name):
    result = _scan(tmp_path, cases.TEMPLATES[name])
    [path] = cases.TEMPLATES[name]
    assert result["files_read"] == [path] and not result["files_skipped_by_type"]
    assert sum(result["files_scanned"].values()) == result["files_present"] == 1
    [template] = result["templates"]["files"]
    assert template["path"] == path and (template["algorithms"] or template["settings"])
    # Nothing of it is a finding, a use, a setting that runs or a readiness.
    assert not result["findings"] and not _uses(result)
    assert result["summary"]["pqc_readiness"] == "unknown"
    assert not [k for k, v in result["evidence"].items()
                if v and isinstance(v, list) and k not in ("source_code", "iac")]
    assert not result["tls_listeners"] and not result["cipher_suites"]
    for row in result["evidence"]["source_code"]:
        assert row["not_a_use_rule"] in ("template", "comment")


@pytest.mark.parametrize("name", cases.CONTROLS)
def test_the_file_itself_still_counts(tmp_path, name):
    result = _scan(tmp_path, cases.CONTROLS[name])
    assert "templates" not in result
    assert result["summary"]["pqc_readiness"] == "classical_only" and _uses(result)


@pytest.mark.parametrize("name", cases.NOT_READ)
def test_a_template_of_no_type_the_scan_reads_stays_unread(tmp_path, name):
    result = _scan(tmp_path, cases.NOT_READ[name])
    assert "templates" not in result and not result["files_read"]


def test_a_template_moves_no_readiness(tmp_path):
    want = {"pqc_and_empty": "pqc_ready", "pqc_and_classical": "not_established",
            "rsa_and_pqc": "classical_only", "both": "classical_only"}
    for name, readiness in want.items():
        root = tmp_path / name
        root.mkdir()
        result = _scan(root, cases.BESIDE[name])
        assert result["summary"]["pqc_readiness"] == readiness, name
        assert result["templates"]["count"] == 1
    assert "template" in _scan(tmp_path / "pqc_and_classical", {})["summary"][
        "readiness_not_established"]["because"][0]


def test_a_real_key_in_a_template_is_still_a_key(tmp_path):
    result = _scan(tmp_path, cases.BESIDE["key"])
    [key] = result["evidence"]["embedded_keys"]
    assert key["key_algorithm"] == "RSA" and key["in_a_template"] is True


def test_the_rust_twin_reads_these_inputs_and_answers():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(
        json.dumps(cases.answers())), "run `python tests/_cases_0816.py`"
