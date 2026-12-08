"""Row 721 (07.12.2026; probe `qrp-kachestvo/bn254-2026-12-07/proba/zk.js`, 0.56.0), second gap:
`const curve = await buildBn128();` (ffjavascript, as snarkjs builds its curve) gave Pairing with
no curve -- the row came from `snarkjs` on another line, or from nothing without it."""

from __future__ import annotations

from qrp_mcp.scan import scan_directory


def test_buildbn128_is_the_bn254_pairing(tmp_path):
    (tmp_path / "zk.js").write_text('const { buildBn128 } = require("ffjavascript");\n'
                                    "const curve = await buildBn128();\n")
    rows = [r for r in scan_directory(tmp_path)["evidence"]["source_code"] if r["line"] == 2]
    assert [(r["algorithm"], r.get("curve")) for r in rows] == [("Pairing", "BN254")], rows


def test_a_longer_name_is_not_it(tmp_path):
    (tmp_path / "x.js").write_text("const y = rebuildBn128Cache;\n")
    assert not scan_directory(tmp_path)["evidence"]["source_code"]
