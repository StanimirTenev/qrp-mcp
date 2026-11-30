"""Rows 637 and 608 (Gagan Suie and Herrera rooms, 25-27.11.2026; probes linkedin-postove/2026-11-25/
stai-2/proba/gagan and gagan-ecp, 0.54.0): an RFC 9370 additional key exchange is a hybrid for every
initial key exchange strongSwan has, not for one spelling.

On 0.54.0 `ecp256-ke1_mlkem768` was in `hybrid_names` (row 345) but `x25519-ke1_mlkem768` was not:
X25519 and ML-KEM were two rows, X25519 `hndl_exposed: true`, and `--mandate nist-ir-8547` counted
4 exposed (2 for X25519 on two proposal lines, beside a real modp2048 line) where the hybrid lines
expose nothing. The table held one spelling, not the operation.

strongSwan's proposals page (docs.strongswan.org/docs/latest/config/proposals.html, saved
30.11.2026): "They can be configured by prefixing the algorithm keyword with keX_ (where X is a
number between 1 and 7)", "For example, x25519-ke1_mlkem768 adds ML-KEM-768 as additional key
exchange method after the initial key exchange with X25519", "there can be gaps, so it's technically
fine to negotiate e.g. x25519-ke7_mlkem768". Initial methods: modp768 ... modp8192, modp1024s160,
modp2048s224, modp2048s256, ecp192 ... ecp521, ecp224bp ... ecp512bp, curve25519 or x25519,
curve448 or x448; post-quantum: mlkem512, mlkem768, mlkem1024. "The order of algorithms of
different kinds doesn't matter", so the initial and the additional method need not be adjacent.
"""

from __future__ import annotations

import itertools
from datetime import date

import pytest

from qrp_mcp import ike, mandates
from qrp_mcp.scan import scan_directory

CLASSICAL = sorted(ike.STRONGSWAN_GROUPS)
PQ = ("mlkem512", "mlkem768", "mlkem1024")
CASES = [(c, n, p) for c, p in itertools.product(CLASSICAL, PQ) for n in (1, 7)]


def _scan(tmp_path, proposal):
    (tmp_path / "swanctl.conf").write_text(
        "connections {\n  gw {\n    proposals = " + proposal + "\n  }\n}\n")
    return scan_directory(tmp_path)


@pytest.mark.parametrize("classical, n, pq", CASES, ids=[f"{c}-ke{n}_{p}" for c, n, p in CASES])
def test_each_initial_method_with_each_ml_kem_is_a_hybrid(tmp_path, classical, n, pq):
    result = _scan(tmp_path, f"aes256gcm16-prfsha384-{classical}-ke{n}_{pq}")
    names = [h["name"] for h in result["hybrid_names"] if h["line"] == 3]
    assert names == [f"{classical}-ke{n}_{pq}"], result["hybrid_names"]


def test_the_order_of_kinds_does_not_matter(tmp_path):
    result = _scan(tmp_path, "x25519-aes256gcm16-ecp384-prfsha384-ke1_mlkem768-ke2_mlkem1024")
    names = sorted(h["name"] for h in result["hybrid_names"])
    assert names == ["ecp384-ke1_mlkem768", "ecp384-ke2_mlkem1024", "x25519-ke1_mlkem768",
                     "x25519-ke2_mlkem1024"], names


def test_no_additional_ml_kem_is_no_hybrid(tmp_path):
    for proposal in ("aes256-sha256-modp2048", "aes256gcm16-x25519-ke1_none",
                     "aes256gcm16-mlkem768"):
        assert _scan(tmp_path, proposal)["hybrid_names"] == [], proposal


TREE = ("connections {{\n  ra {{\n    proposals = aes256gcm16-prfsha384-{kw}-ke1_mlkem768\n"
        "    children {{ net {{ esp_proposals = aes256gcm16-{kw}-ke1_mlkem768 }} }}\n  }}\n"
        "  legacy {{\n    proposals = aes256-sha256-modp2048\n  }}\n}}\n")


def _block(tmp_path, kw):
    d = tmp_path / kw
    d.mkdir()
    (d / "swanctl.conf").write_text(TREE.format(kw=kw))
    result = scan_directory(d)
    mandates.apply(result, ["nist-ir-8547"], date(2026, 11, 30))
    return result


def test_the_hybrid_lines_are_not_counted_as_exposed(tmp_path):
    result = _block(tmp_path, "x25519")
    exposed = sorted((r["line"], r["algorithm"]) for r in result["evidence"]["source_code"]
                     if r.get("hndl_exposed"))
    assert exposed == [(7, "DH")], exposed
    block = result["mandates"]["nist-ir-8547"]
    assert block["by_status"]["composite_allowed"] == 2
    # The same count as the spelling that was already a hybrid (the control of row 608). What is
    # left above 1 is the modp2048 line counted once per view (row 609, for decision).
    control = _block(tmp_path, "ecp256")["mandates"]["nist-ir-8547"]
    assert block["hndl_exposed"] == control["hndl_exposed"]


def test_a_long_minified_line_is_read_in_time(tmp_path):
    # The first pattern widened from every position and took quadratic time on a long line of
    # word characters (MasterKale/SimpleWebAuthn, corpus run of 30.11.2026).
    import time
    (tmp_path / "bundle.min.js").write_text("var a=\"" + "x25519" + "a" * 200000 + "\";\n")
    start = time.monotonic()
    scan_directory(tmp_path)
    assert time.monotonic() - start < 30
