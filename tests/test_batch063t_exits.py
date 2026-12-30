"""Batch 0.63.0, task T: `--fail-on`, the Markdown page, SARIF and the baseline count a place whose use is
not established as before, and say it apart."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _write(root, files):
    from _cases_063t import write
    return write(root, files)


WEAK = {"a.py": "import hashlib\nh = hashlib.md5(b'')\n",
        "c.py": "import hashlib\ndef f(h=hashlib.md5):\n    return h(b'')\n"}


def test_fail_on_counts_as_before_and_says_the_doubt(tmp_path):
    from qrp_mcp import failon
    from qrp_mcp.scan import scan_directory
    result = scan_directory(_write(tmp_path / "w", WEAK))
    assert failon.apply(result, ["weak"])
    block = result["fail_on"]["weak"]
    assert block["count"] == 2 and block["use_not_established"] == 1
    assert {p["path"]: p.get("use") for p in block["places"]} == {
        "a.py": None, "c.py": "not_established"}
    [said] = failon.messages(result)
    assert "1 place(s) in use, and 1 whose use is not established" in said
    # Control: with uses only, nothing is said of a doubt.
    sure = scan_directory(_write(tmp_path / "s", {"a.py": WEAK["a.py"]}))
    assert failon.apply(sure, ["weak"]) and sure["fail_on"]["weak"]["use_not_established"] == 0
    assert "not established" not in failon.messages(sure)[0]


def test_the_page_names_the_doubt(tmp_path):
    from qrp_mcp import whatfirst
    from qrp_mcp.scan import scan_directory
    page = whatfirst.build(scan_directory(_write(tmp_path / "w", WEAK)))
    weak = page.split("## Weak now")[1].split("\n## ")[0]
    assert "| Weak now | 1 | 1 |" in page and "1 place(s) in use, and 1 whose use is not established" in weak
    assert [line.endswith("(use not established)") for line in weak.splitlines()
            if line.startswith("- `")] == [False, True]
    sure = whatfirst.build(scan_directory(_write(tmp_path / "s", {"a.py": WEAK["a.py"]})))
    assert "use not established" not in sure and "| Weak now | 1 | 0 |" in sure and "whose use is not established" not in sure


def test_sarif_and_the_baseline_carry_the_label(tmp_path):
    from qrp_mcp import baseline, sarif
    from qrp_mcp.scan import scan_directory
    result = scan_directory(_write(tmp_path / "w", WEAK))
    block = baseline.apply(result, {"entries": []}, "b.json")
    assert (block["new"], block["use_not_established"]) == (
        sum(1 for _ in baseline._occurrences(result["evidence"])), {"new": 1, "baselined": 0})
    keys = {id(i): baseline.key(c, i) for c, i in baseline._occurrences(result["evidence"])}
    run = sarif.build(result, keys)["runs"][0]
    said = {(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
             r["locations"][0]["physicalLocation"]["region"]["startLine"]):
            (r["level"], r["properties"]["use"]) for r in run["results"]}
    assert said[("a.py", 2)] == ("warning", "use")
    assert said[("c.py", 2)] == ("note", "not_established")
