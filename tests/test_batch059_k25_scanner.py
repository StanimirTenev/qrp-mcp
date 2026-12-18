"""Batch 0.59.0, class K25 (rows 752, 753, 754, 755, 749): the scanner itself.

752: `ike.ppk_secrets` ran its swanctl tokenizer over every configuration file, a .json too, and
the section-name group had no left boundary: a long hex run with no `{` after it was tried from
every position (bitcoinjs-lib test/fixtures/block.json: 94 s of a 100 s scan). The PPK rows of row
526 must not change (PARTIDA §6 item 7).
"""

from __future__ import annotations

import time

import pytest

from qrp_mcp import ike
from qrp_mcp.scan import scan_directory

pytestmark = pytest.mark.batch059

HEX = "ab" * 35_000            # 70 000 hex characters, no `{` after them


def test_752_a_long_hex_run_is_read_in_under_a_second():
    start = time.perf_counter()
    assert ike.ppk_secrets([f'"hex": "{HEX}",']) == []
    assert time.perf_counter() - start < 1.0


def test_752_a_json_file_with_a_long_hex_run_scans_quickly(tmp_path):
    (tmp_path / "block.json").write_text('{\n  "hex": "' + HEX + '"\n}\n')
    start = time.perf_counter()
    scan_directory(tmp_path)
    assert time.perf_counter() - start < 5.0


def test_752_the_ppk_secret_is_still_read(tmp_path):
    (tmp_path / "swanctl.conf").write_text(
        "secrets {\n    ppk1 {\n        secret = 0x" + "00" * 32 + "\n        id = a\n    }\n}\n")
    rows = scan_directory(tmp_path)["evidence"]["embedded_keys"]
    assert [(r["line"], r["type"], r.get("key_size")) for r in rows] == \
        [(3, "strongSwan PPK secret", 256)]


def test_752_the_gate_needs_both_words():
    assert ike.may_hold_ppk(["secrets {", "  ppk1 {"])
    assert not ike.may_hold_ppk(["secret = x", "ppk1 {"])
    assert not ike.may_hold_ppk(["secrets {", "  eap1 {"])
