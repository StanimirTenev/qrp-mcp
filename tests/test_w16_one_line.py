"""W16 (0.63.0): a line is not an occurrence of a family and undecided for the same family in one document."""

from __future__ import annotations

import json


def scan(tmp_path, monkeypatch, files):
    from qrp_mcp.scan import scan_directory
    monkeypatch.setenv("QRP_ENGINE", "python")
    for path, text in files.items():
        (tmp_path / path).write_text(text, encoding="utf-8", newline="\n")
    return scan_directory(tmp_path, symmetric=True)


def places(document, family):
    """(the occurrences, what is listed as not established) of all components of the family."""
    used, open_, held = [], [], 0
    for c in document["components"]:
        said = {p["name"]: p["value"] for p in c.get("properties", [])}
        if said.get("qrp:family", c["name"]) == family:
            used += [(o["location"], o["line"]) for o in c.get("evidence", {}).get("occurrences", [])]
            open_ += [(o["location"], o["line"]) for o in json.loads(said.get("qrp:not_established", "[]"))]
            held += int(said.get("qrp:used_on_the_same_line:count", 0))
    return used, open_, held


ONE_LINE = {"a.js": "const tls = require('tls');\nconst options = {\n  ciphers: 'AES256-GCM-SHA384:AES128-GCM-SHA256:AES128-SHA'\n};\ntls.createServer(options);\n"}


def test_one_line_has_one_answer(tmp_path, monkeypatch):
    from qrp_mcp import cyclonedx
    used, open_, held = places(cyclonedx.build(scan(tmp_path, monkeypatch, ONE_LINE)), "RSA")
    assert ("a.js", 3) in used and ("a.js", 3) not in open_ and held == 1


def test_another_line_stays_listed(tmp_path, monkeypatch):
    from qrp_mcp import cyclonedx
    files = {**ONE_LINE, "b.c": "void f(void)\n{\n    unknown_helper(rsa_blob_of(x));\n}\n"}
    result = scan(tmp_path, monkeypatch, files)
    _, open_, held = places(cyclonedx.build(result), "RSA")
    wanted = {(r["path"], r["line"]) for r in result["evidence"]["source_code"] if r["algorithm"] == "RSA" and r["use"] == "not_established"}
    assert set(open_) == wanted - {("a.js", 3)} and held == 1
