"""Row 780 (0.60.0; evening news 10.12, Q6, probe of bitcoinjs-lib 213563f): the compiled copies of
TypeScript sources were counted as places of their own -- tsconfig.json `rootDir: ./ts_src`,
`outDir: ./src` (and tsconfig.cjs.json `outDir: src/cjs`), so every open place for Schnorr came
out three times.

Now a row under the `outDir` of a tsconfig*.json that also sets `rootDir` carries
`in_build_output: "<tsconfig path>"` (beside `in_test_code`), the CBOM occurrence is tagged
`[build output]`, and the result names the directories under `build_output`. Nothing is removed
and no count changes: the field says which places are copies; whether to count them is the reader's.
"""

from __future__ import annotations

import json
from pathlib import Path

from qrp_mcp.cyclonedx import build
from qrp_mcp.scan import scan_directory

SRC = "import { schnorr } from '@noble/curves/secp256k1';\nexport const s = schnorr.sign(m, k);\n"


def _tree(tmp_path: Path) -> dict:
    files = {
        "tsconfig.json": '{\n  "compilerOptions": {\n    "outDir": "./src",\n    "rootDir": "./ts_src", // comment\n  }\n}\n',
        "tsconfig.cjs.json": '{ "extends": "./tsconfig.json", "compilerOptions": { "outDir": "src/cjs" } }\n',
        "ts_src/sign.ts": SRC,
        "src/cjs/sign.cjs": SRC,
        "src/esm/sign.js": SRC,
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def test_row_780_compiled_copies_are_marked(tmp_path):
    result = _tree(tmp_path)
    rows = [e for e in result["evidence"]["source_code"] if e["algorithm"] == "Schnorr"]
    by_dir = {e["path"].split("/")[0]: e.get("in_build_output") for e in rows}
    assert by_dir["ts_src"] is None
    assert by_dir["src"] == "tsconfig.json"
    assert {d["path"] for d in result["build_output"]["directories"]} >= {"src"}


def test_row_780_cbom_tag(tmp_path):
    bom = build(_tree(tmp_path))
    contexts = {o["location"]: o["additionalContext"] for c in bom["components"]
                for o in (c.get("evidence") or {}).get("occurrences", [])}
    assert "[build output]" in contexts["src/cjs/sign.cjs"]
    assert "[build output]" not in contexts["ts_src/sign.ts"]


def test_row_780_control_without_root_dir_nothing_is_marked(tmp_path):
    (tmp_path / "tsconfig.json").write_text(json.dumps({"compilerOptions": {"outDir": "dist"}}))
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist/sign.js").write_text(SRC)
    result = scan_directory(tmp_path)
    assert not any(e.get("in_build_output") for e in result["evidence"]["source_code"])
