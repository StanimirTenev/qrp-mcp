"""Row 529 (17.11.2026, Meir Goldman's reply to the row 524 fix): an unchanged hash is not "in force".

`document_changed` sees only whether the same file changed, and `stale` only how old our reading is.
Neither sees a later letter that supersedes the document read, nor a new reading of the same text.
The scan's mandate block (`document_check`), `qrp-mcp mandate-check` (`limits`) and the docs now
say so: `document_changed: false` or `stale: false` does not mean the document is still in force.
Not done: how automation could see a superseding document without a person re-reading (the open
question to Meir).
"""

import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

from qrp_mcp import mandates
from qrp_mcp.scan import scan_directory

ROOT = Path(__file__).resolve().parents[1]
SAID = "not that it is still in force"


def test_the_scan_block_says_it(tmp_path):
    (tmp_path / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n")
    result = scan_directory(tmp_path)
    mandates.apply(result, ["de-bsi", "uk-ncsc"], date(2026, 11, 17))
    for name in ("de-bsi", "uk-ncsc"):
        assert SAID in result["mandates"][name]["document_check"], result["mandates"][name]


def test_mandate_check_says_it():
    r = subprocess.run([sys.executable, "-c", "from qrp_mcp.server import main; main()",
                        "mandate-check", "de-bsi"], capture_output=True, text=True,
                       env=dict(os.environ))
    assert r.returncode == 0, r.stderr
    limits = json.loads(r.stdout)["limits"]
    assert SAID in limits and "supersede" in limits


def test_the_docs_say_it():
    for doc in ("README.md", "docs/gate-and-suppression.md"):
        text = " ".join((ROOT / doc).read_text().split())
        assert "not that it is still in force" in text, doc
