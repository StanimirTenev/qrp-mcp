"""Row 1024: keys and certificates on which the two engines differed. The files are in
_keys_1024_<kind>.json (throwaway keys made for this), shared by the tests test_row1024_<kind>.py and
the Rust twin (crates/qrpscan/src/tests1024.rs).

`python tests/_cases_1024.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row1024_<kind>.json:
the files with Python's answers, all but what depends on the date of the scan."""

from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
FIXTURES = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures"


def files(kind: str) -> dict[str, str]:
    return json.loads((HERE / f"_keys_1024_{kind}.json").read_text(encoding="utf-8"))


def stored(kind: str) -> dict:
    return json.loads((FIXTURES / f"row1024_{kind}.json").read_text(encoding="utf-8"))


def write(folder: Path, content: dict[str, str]) -> None:
    for name, body in content.items():
        (folder / name).write_bytes(base64.b64decode(body))


def scanned(kind: str, folder: Path) -> dict:
    """Python's answers, whatever engine the run has."""
    from qrp_mcp.scan import scan_directory
    write(folder, files(kind))
    before = os.environ.get("QRP_ENGINE")
    os.environ["QRP_ENGINE"] = "python"
    try:
        result = scan_directory(str(folder))
    finally:
        if before is None:
            del os.environ["QRP_ENGINE"]
        else:
            os.environ["QRP_ENGINE"] = before
    said = [dict(r) for r in result["evidence"]["source_code"]]
    for row in said:
        if "certificate" in row:
            row["certificate"] = {k: v for k, v in row["certificate"].items() if not k.startswith("expired")}
    return {"rows": said, "keys": result["evidence"]["embedded_keys"],
            "partly": result["coverage"]["examined_partly"]["items"]}


def rows_of(scan: dict, name: str) -> list[dict]:
    return [r for r in scan["rows"] if r["path"] == name]


def key_of(scan: dict, name: str) -> dict:
    return next(k for k in scan["keys"] if k["path"] == name)


def partly(scan: dict, name: str) -> list[str]:
    return [p["reason"] for p in scan["partly"] if p["path"] == name]


if __name__ == "__main__":
    for path in sorted(HERE.glob("_keys_1024_*.json")):
        kind = path.stem.removeprefix("_keys_1024_")
        with tempfile.TemporaryDirectory() as d:
            answers = {"files": files(kind), **scanned(kind, Path(d))}
        (FIXTURES / f"row1024_{kind}.json").write_text(json.dumps(answers, separators=(",", ":")) + "\n", encoding="utf-8")
