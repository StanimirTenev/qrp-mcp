"""Row 784 (11.12.2026, bitcoinjs-lib 213563f): `tiny-secp256k1` and `bip32` in package.json were
`dependencies_not_in_table` ("not determined") although both are secp256k1 libraries. They join
the table: tiny-secp256k1 v2 signs ECDSA and Schnorr (its README: sign, verify, signSchnorr,
verifySchnorr); bip32 derives secp256k1 keys that sign ECDSA. Not done here: naming an injected
implementation (`initEccLib(eccLib)`) in where_to_look."""

from __future__ import annotations

from qrp_mcp.scan import scan_directory


def test_row_784_secp256k1_packages_are_in_the_table(tmp_path):
    (tmp_path / "package.json").write_text(
        '{\n  "name": "w",\n  "dependencies": {\n    "bip32": "^5.0.0",\n'
        '    "tiny-secp256k1": "^2.2.0"\n  }\n}\n')
    result = scan_directory(tmp_path)
    found = {(d["package"], f) for d in result["evidence"]["dependencies"] for f in d["families"]}
    assert {("tiny-secp256k1", "ECDSA"), ("tiny-secp256k1", "Schnorr"), ("bip32", "ECDSA")} <= found
    assert not result["dependencies_not_in_table"]["packages"]
