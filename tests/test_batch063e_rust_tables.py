"""The tables the Rust core is built with (crates/qrpscan/rules) are what this package's modules say.

`protover` of C joined the catalogue of operations (row 1015) and 2c.json was not written again:
with the extension installed the scan called it open and the Python scan closed. Nothing compared
the two without a Rust build. Each table is written afresh here by its own exporter and compared."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

CRATE = Path(__file__).resolve().parent.parent / "crates" / "qrpscan"
SRC = CRATE.parent.parent / "src"


def _plain(table: dict) -> dict:
    """Without what follows the release, the machine or the installed cryptography, and with
    alternatives written from a set sorted."""
    table.pop("qrp_mcp_version", None)
    table.pop("cryptography_oid_names", None)
    if "hybrid_name" in table:
        table["hybrid_name"]["pattern"] = sorted(re.split(r"[|()]", table["hybrid_name"]["pattern"]))
    if "coverage_text" in table:
        table["coverage_text"]["disarmed"] = [re.sub(r"=(?:nul|/dev/null)$", "=", t) for t in table["coverage_text"]["disarmed"]]
    return table


@pytest.mark.parametrize("name", ["2c", "deps", "implied", "oids", "pki", "rules"])
def test_the_rust_table_is_written_from_these_modules(tmp_path, monkeypatch, name):
    from qrp_mcp.scan import scan_directory
    monkeypatch.setenv("QRP_ENGINE", "python")
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    if name == "2c":                                   # one text of it is taken from a scan result
        (tmp_path / "tree").mkdir()
        (tmp_path / "tree" / "a.py").write_text("x = 1\n")
        env["QRP_REF_SCAN"] = str(tmp_path / "ref.json")
        (tmp_path / "ref.json").write_text(json.dumps(scan_directory(tmp_path / "tree")), encoding="utf-8")
    subprocess.run([sys.executable, str(CRATE / "tools" / f"export_{name}.py"), str(tmp_path / "out.json")],
                   check=True, env=env, capture_output=True)
    now = json.loads((CRATE / "rules" / f"{name}.json").read_text(encoding="utf-8"))
    assert _plain(now) == _plain(json.loads((tmp_path / "out.json").read_text(encoding="utf-8")))
