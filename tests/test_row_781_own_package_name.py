"""Row 781 (0.60.0; evening news 10.12, Q7, probe of bitcoinjs-lib 213563f): the package's own name was
read as its use -- package.json `"name": "bitcoinjs-lib"` (:2), `repository.url` (:60), the self-link
`"bitcoinjs-lib": "."` (:75) and typedoc.json `"name"` gave "ECDSA usage", declaration, high.

In a package's own manifest (package.json, package-lock.json, typedoc.json, jsr.json, bower.json),
a line that names the package itself -- its `name`, its `repository`/`homepage`/`bugs` URL, a
dependency on itself (`"<own name>": "."` or `file:.`) -- names and does not use
(`not_a_use_rule: own_package_name`). Control: another package declaring bitcoinjs-lib as a
dependency still does.
"""

from __future__ import annotations

import json
from pathlib import Path

from qrp_mcp.scan import scan_directory

OWN = {"name": "bitcoinjs-lib", "version": "7.0.5",
       "repository": {"type": "git", "url": "https://github.com/bitcoinjs/bitcoinjs-lib.git"},
       "homepage": "https://github.com/bitcoinjs/bitcoinjs-lib",
       "devDependencies": {"bitcoinjs-lib": ".", "tiny-secp256k1": "^2.2.0"}}


def _rows(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)["evidence"]["source_code"]


def _uses_naming(rows: list[dict], word: str) -> list[dict]:
    return [e for e in rows if word in (e.get("excerpt") or "")
            and e.get("evidence_kind") not in ("comment", "ban", "identifier")]


def test_row_781_own_name_is_not_a_use(tmp_path):
    rows = _rows(tmp_path, {"package.json": json.dumps(OWN, indent=2),
                            "typedoc.json": json.dumps({"name": "bitcoinjs-lib", "out": "docs"}, indent=2)})
    assert _uses_naming(rows, "bitcoinjs-lib") == []
    assert {e.get("not_a_use_rule") for e in rows if "bitcoinjs-lib" in (e.get("excerpt") or "")} <= {
        "own_package_name"}


def test_row_781_control_a_dependent_still_declares_it(tmp_path):
    other = {"name": "my-wallet", "dependencies": {"bitcoinjs-lib": "^7.0.0"}}
    assert _uses_naming(_rows(tmp_path, {"package.json": json.dumps(other, indent=2)}), "bitcoinjs-lib")
