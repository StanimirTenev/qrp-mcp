"""Rows 692 and 676: the EC row of a strongSwan proposal line.

keech probe (0.55.0, `--mandate nist-ir-8547`): `proposals = aes256gcm16-prfsha384-ecp521-
ke1_mlkem768` is in `hybrid_names` (P-521 + ML-KEM-768), yet the EC row on the same line got
the plain "ECDSA or ECDH (role not determined)" clause, not the "classical half of a
composite" one nginx `X25519MLKEM768` gets: the hybrid's half is named ECDH, the line's row
EC. The EC row of any proposal line was `role: undetermined`, `hndl_exposed: "not
determined"` -- a group in an IKE or ESP proposal is a key exchange (strongSwan proposals
page: the DH groups are key exchange methods; an ESP proposal's group is the PFS exchange of
a CHILD_SA rekey). And `esp_proposals` written after `net {` on the same line (swanctl's
usual one-line form) was not read as a proposal at all, so the classical
`aes256gcm16-ecp521` was not in `ike_proposals`.
"""
from datetime import date

import pytest

from qrp_mcp import mandates
from qrp_mcp.scan import scan_directory

KEECH = """connections {
  site-hq {
    version = 2
    proposals = aes256gcm16-prfsha384-ecp521-ke1_mlkem768
    children {
      net { esp_proposals = aes256gcm16-ecp521-ke1_mlkem768 }
    }
  }
  site-branch {
    version = 2
    proposals = aes256gcm16-prfsha384-ecp521
    children {
      net { esp_proposals = aes256gcm16-ecp521 }
    }
  }
}
"""


@pytest.fixture
def scanned(tmp_path):
    (tmp_path / "swanctl.conf").write_text(KEECH)
    r = scan_directory(tmp_path)
    mandates.apply(r, ["nist-ir-8547"], date(2026, 12, 6))
    return r


def _ec(r, line):
    (e,) = [e for e in r["evidence"]["source_code"] if e["line"] == line and e["algorithm"] == "EC"]
    return e


@pytest.mark.parametrize("line", [4, 6])
def test_the_ec_half_of_a_hybrid_proposal_gets_the_composite_clause(scanned, line):
    clause = _ec(scanned, line)["mandates"]["nist-ir-8547"]
    assert clause["status"] == "composite_allowed"
    assert "classical half of a composite" in clause["clause"] and "ML-KEM" in clause["clause"]


@pytest.mark.parametrize("line", [4, 6, 11, 13])
def test_a_group_in_a_proposal_is_key_establishment(scanned, line):
    assert _ec(scanned, line)["role"] == "key_establishment"


@pytest.mark.parametrize("line", [11, 13])
def test_the_classical_proposal_is_hndl_exposed(scanned, line):
    assert _ec(scanned, line)["hndl_exposed"] is True


def test_esp_proposals_after_a_brace_are_read(scanned):
    rows = {(p["setting"], p["proposal"]) for p in scanned["evidence"]["ike_proposals"]}
    assert ("esp_proposals", "aes256gcm16-ecp521") in rows
    assert ("proposals", "aes256gcm16-prfsha384-ecp521") in rows
    assert not any("mlkem" in p for _, p in rows)


def test_the_network_probe_line(tmp_path):
    (tmp_path / "swanctl.conf").write_text(
        "connections {\n  site-b {\n    version = 2\n    proposals = aes256gcm16-prfsha384-ecp384\n"
        "    local { auth = pubkey  certs = gw-a.crt }\n    remote { auth = pubkey }\n"
        "    children { net { esp_proposals = aes256gcm16-ecp384 } }\n  }\n}\n")
    r = scan_directory(tmp_path)
    assert ("esp_proposals", "aes256gcm16-ecp384") in {
        (p["setting"], p["proposal"]) for p in r["evidence"]["ike_proposals"]}
    assert _ec(r, 7)["role"] == "key_establishment"


def test_an_x25519_hybrid_does_not_make_another_curve_its_half(tmp_path):
    # Review: EC was added wherever ECDH was, and ECDH is synthesised for an X25519 hybrid; so
    # secp384r1 offered beside X25519MLKEM768 would have read as that hybrid's classical half.
    (tmp_path / "nginx.conf").write_text("http {\n  server {\n    listen 443 ssl;\n"
                                         "    ssl_ecdh_curve X25519MLKEM768:secp384r1;\n  }\n}\n")
    r = scan_directory(tmp_path)
    mandates.apply(r, ["nist-ir-8547"], date(2026, 12, 6))
    ec = [e for e in r["evidence"]["source_code"] if e["line"] == 4 and e["algorithm"] == "EC"]
    assert ec, r["evidence"]["source_code"]
    for e in ec:
        assert e["mandates"]["nist-ir-8547"].get("status") != "composite_allowed", e["mandates"]


def test_an_openssh_nist_hybrid_keeps_its_ec_half(tmp_path):
    # mlkem768nistp256-sha256 lists ECDH P-256 as its half: its EC row is the composite's half.
    (tmp_path / "kex.h").write_text('#define KEX_MLKEM768NISTP256_SHA256 "mlkem768nistp256-sha256"\n')
    r = scan_directory(tmp_path)
    mandates.apply(r, ["nist-ir-8547"], date(2026, 12, 6))
    ec = [e for e in r["evidence"]["source_code"] if e["algorithm"] == "EC"]
    assert ec and all(e["mandates"]["nist-ir-8547"]["status"] == "composite_allowed" for e in ec)
