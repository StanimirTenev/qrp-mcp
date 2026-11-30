"""Rows 617 and 630 (0.55.0 review, 30.11.2026): a PQ verifier called through an interface
(`IMLDSA44Verifier.verify`) and an optional PQ signature (`pqSig.length == 0 ||`) give no row on
0.55.0. Both are gaps in Solidity's post-quantum operation, not in its classical `sign`, so
Solidity may not read `closed`: `pqc` is a known operation of it with no catalogue entry, and the
status is `partially_closed` with a `may_miss` that names it."""
from qrp_mcp.scan import scan_directory

from test_row_596_contract_ecosystems import _eco, _write


def test_solidity_reads_partially_closed_with_pqc_open(tmp_path):
    entry = _eco(scan_directory(_write(tmp_path)), "Solidity")
    assert "pqc" in entry["known_operations"]
    assert "pqc" in entry["open_operations"]
    assert entry["status"] == "partially_closed"
    assert "pqc of Solidity" in entry["may_miss"]
    assert "sign" in entry["closed_operations"]
