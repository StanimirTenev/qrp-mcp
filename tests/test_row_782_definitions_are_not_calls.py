"""Row 782 (0.60.0; evening news 10.12, Q8, probe of bitcoinjs-lib 213563f): `evidence_kind: call` for
the text of an error (`throw new Error(`...Taproot...`)`) and for a function's definition or a
declaration in a `.d.ts` (`export declare function initEccLib(eccLib: TinySecp256k1Interface ...`).

The first half already holds on 0.59.2 (an error's message is a message since row 962, 0.59.1); it
is pinned here. Now a JavaScript/TypeScript function definition (`function x(...)`, `export
declare function`, `async function*`) and any line of a `.d.ts` (a declaration file holds no code
that runs) are `declaration`, not `call`. Control: the call `initEccLib(ecc)` stays a call.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory


def _kinds(tmp_path: Path, name: str, text: str) -> dict[int, str]:
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text)
    return {e["line"]: e["evidence_kind"] for e in scan_directory(tmp_path)["evidence"]["source_code"]
            if e["algorithm"] == "ECDSA"}


def test_row_782_error_text_is_not_a_call(tmp_path):
    text = ("import * as ecc from 'tiny-secp256k1';\n"
            "export function f(x) {\n  if (!x) throw new Error(`Cannot sign a Taproot input with ${x}`);\n}\n")
    rows = {e["line"]: e["evidence_kind"] for e in scan_directory(tmp_path)["evidence"]["source_code"]} \
        if (tmp_path / "a.ts").write_text(text) else {}
    assert rows.get(3) in (None, "comment")


@pytest.mark.parametrize("name,line", [
    ("src/cjs/ecc_lib.d.ts", "export declare function initEccLib(eccLib: TinySecp256k1Interface | undefined): void;"),
    ("src/cjs/ecc_lib.d.ts", "export declare function getEccLib(): TinySecp256k1Interface;"),
    ("src/ecc.ts", "export function initEccLib(eccLib: TinySecp256k1Interface | undefined): void {"),
    ("src/ecc.ts", "function verifyEcc(ecc: TinySecp256k1Interface): void {"),
    ("src/ecc.js", "async function load(secp256k1) {"),
    ("src/ecc.mjs", "export default function* keys(secp256k1) {"),
])
def test_row_782_definitions_and_declarations(tmp_path, name, line):
    text = "import { TinySecp256k1Interface } from './types.js';\n" + line + "\n"
    assert _kinds(tmp_path, name, text).get(2) == "declaration"


def test_row_782_control_a_call_stays(tmp_path):
    text = "import { TinySecp256k1Interface } from './types.js';\nlet x = 1;\nconst sig = secp256k1.sign(hash, key);\n"
    assert _kinds(tmp_path, "a.ts", text).get(3) == "call"
