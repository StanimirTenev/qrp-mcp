"""Row 597 (decision of 25.11.2026, promised for the next release in CHANGELOG 0.54.0): the word
`kzg` in names gives one finding per file.

On 0.54.0 every line naming `kzg` -- a struct field `kzg_commitment`, its reads `b.kzg_proof`, a
type `KzgSettings` -- was a Pairing row of its own: right, and hundreds of them in lighthouse. Now
the rows of that word rule are one finding per file, on the first line, and the finding keeps the
other lines (`same_name_lines`) and their number (`same_name_count`). The calls of c-kzg-4844 and
rust_eth_kzg (`verify_blob_kzg_proof`, `blob_to_kzg_commitment`, ...) are not grouped: each stays a
row on its line, with the curve BLS12-381.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from qrp_mcp.scan import scan_directory

SRC = str(Path(__file__).resolve().parents[1] / "src")
WORD = "Pairing: a KZG polynomial commitment (pairing-checked)"

BEACON = ("use c_kzg::KzgSettings;\n"
          "pub struct Blob { pub kzg_commitment: [u8;48], pub kzg_proof: [u8;48] }\n"
          "fn a(b:&Blob){ let x = b.kzg_commitment; let y = b.kzg_proof; let z = b.kzg_commitment; }\n"
          "fn v(s:&KzgSettings){ c_kzg::KzgProof::verify_blob_kzg_proof(&blob, &c, &p, s); }\n")
GO = ("package types\n\ntype Sidecar struct {\n\tKzgCommitments []KZGCommitment\n"
      "\tKzgProofs []KZGProof\n}\n\nfunc (s *Sidecar) First() KZGCommitment { return s.KzgCommitments[0] }\n")


def _pairing(result, path):
    return [r for r in result["evidence"]["source_code"]
            if r["path"] == path and r["algorithm"] == "Pairing"]


def test_the_word_rows_of_a_file_are_one_finding(tmp_path):
    (tmp_path / "beacon.rs").write_text(BEACON)
    (tmp_path / "sidecar.go").write_text(GO)
    result = scan_directory(tmp_path)
    for path, lines in (("beacon.rs", [2, 3]), ("sidecar.go", [4, 5, 8])):
        word = [r for r in _pairing(result, path) if r["description"].startswith(WORD)]
        assert len(word) == 1, word
        assert word[0]["line"] == lines[0]
        assert word[0]["same_name_lines"] == lines and word[0]["same_name_count"] == len(lines)


def test_a_library_call_keeps_its_own_row(tmp_path):
    (tmp_path / "beacon.rs").write_text(BEACON)
    rows = _pairing(scan_directory(tmp_path), "beacon.rs")
    call = [r for r in rows if r["line"] == 4]
    assert call and call[0]["curve"] == "BLS12-381" and call[0]["evidence_kind"] == "call", rows


def test_a_single_line_is_unchanged(tmp_path):
    (tmp_path / "one.rs").write_text("pub struct B { pub kzg_proof: [u8;48] }\n")
    word = _pairing(scan_directory(tmp_path), "one.rs")
    assert len(word) == 1 and "same_name_lines" not in word[0], word


def test_the_cli_and_the_cbom_carry_one_occurrence_per_file(tmp_path):
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "sidecar.go").write_text(GO)
    out = tmp_path / "scan.json"
    env = {"PYTHONPATH": SRC, "QRP_MCP_CACHE": "0", "PATH": ""}
    subprocess.run([sys.executable, "-m", "qrp_mcp.server", "scan", str(tree), "--no-config",
                    "--out", str(out)], env=env, check=False, capture_output=True)
    rows = [r for r in json.loads(out.read_text())["evidence"]["source_code"]
            if r["algorithm"] == "Pairing"]
    assert [r["line"] for r in rows] == [4], rows
