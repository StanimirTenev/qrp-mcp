"""Row 596 (decision of 25.11.2026, promised for the next release in CHANGELOG 0.54.0): Solidity,
Vyper and circom have an ecosystem, and so does Swift.

On 0.54.0 a `.sol`, `.vy` or `.swift` file was read and its rows were reported, but
`ecosystems.present` had no entry for it: the file stood in `ecosystems.not_attributed` ("here we
may miss"), and the spellings of rows 564-567 were tested outside the closure catalogue
(tests/test_rows_564_566_solidity.py, tests/test_row_567_vyper.py). `.circom` was not read at all
(row 590, tests/test_row_590_circom.py).

Now each has an ecosystem by its suffix. Solidity's and Vyper's signature checks are in the
catalogue (data/operations/sign_contracts.toml), with quotes cut from OpenZeppelin's sources,
RIP-7212 and Vyper's built-ins page; circom's EdDSA verifiers from circomlib's circuits. Swift has
no catalogue entry and says so (`not_closed`, `may_miss`).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from qrp_mcp import operations
from qrp_mcp.scan import scan_directory

SRC = str(Path(__file__).resolve().parents[1] / "src")

TREE = {
    "contracts/Account.sol": (
        'pragma solidity ^0.8.24;\n'
        'import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";\n'
        'contract A {\n'
        '    function f(bytes32 h, bytes memory sig) external pure returns (address) {\n'
        '        return ECDSA.recover(h, sig);\n'
        '    }\n'
        '}\n'),
    "vy/verify.vy": ("@external\n@view\ndef r(h: bytes32, v: uint8, r: bytes32, s: bytes32) -> address:\n"
                     "    return ecrecover(h, v, r, s)\n"),
    "circuits/auth.circom": ('pragma circom 2.0.0;\n'
                             'include "circomlib/circuits/eddsaposeidon.circom";\n'
                             'template Main() {\n    component v = EdDSAPoseidonVerifier();\n}\n'
                             'component main = Main();\n'),
    "ios/DeviceBinding.swift": (
        'import Security\n'
        'let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom]\n'),
}


def _write(root: Path) -> Path:
    for rel, text in TREE.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _eco(result: dict, name: str) -> dict:
    return next(e for e in result["ecosystems"]["present"] if e["ecosystem"] == name)


@pytest.mark.parametrize("name, rel", [
    ("Solidity", "contracts/Account.sol"), ("Vyper", "vy/verify.vy"),
    ("circom", "circuits/auth.circom"), ("Swift", "ios/DeviceBinding.swift"),
])
def test_each_suffix_has_an_ecosystem(tmp_path, name, rel):
    result = scan_directory(_write(tmp_path))
    entry = _eco(result, name)
    assert entry["basis"] == {"code_suffix": 1} and entry["example"] == rel
    assert rel not in result["ecosystems"]["not_attributed"]["paths"]


@pytest.mark.parametrize("name", ["Solidity", "Vyper", "circom"])
def test_the_contract_ecosystems_are_in_the_catalogue(tmp_path, name):
    pairs = {(doc["operation"], e["ecosystem"]) for doc in operations.catalogue()
             for e in doc["ecosystems"]}
    assert ("sign", name) in pairs
    entry = _eco(scan_directory(_write(tmp_path)), name)
    assert "sign" in entry["closed_operations"]
    assert entry["closed_scope"]["sign"], entry


def test_swift_is_closed_for_its_hashes_only_and_says_so(tmp_path):
    entry = _eco(scan_directory(_write(tmp_path)), "Swift")
    assert entry["status"] == "partially_closed" and entry["closed_operations"] == ["symhash"]  # S4, 0.63.0
    assert entry["may_miss"].startswith("here we may miss")


def test_the_cli_writes_the_same(tmp_path):
    out = tmp_path / "scan.json"
    tree = _write(tmp_path / "tree")
    subprocess.run([sys.executable, "-m", "qrp_mcp.server", "scan", str(tree), "--no-config",
                    "--out", str(out)], env={"PYTHONPATH": SRC, "QRP_MCP_CACHE": "0", "PATH": ""},
                   check=False, capture_output=True)
    names = {e["ecosystem"] for e in json.loads(out.read_text())["ecosystems"]["present"]}
    assert {"Solidity", "Vyper", "circom", "Swift"} <= names
