"""Row 688: `--mandate uk-ncsc` dated the highest-priority milestone 2031-12-31, reading
"By 2031" in the guidance of 20.03.2025 as the end of the year. NCSC's statement of
2 December 2026 dates the same milestone itself: "completing the highest priority actions
by 1st January 2031" (ncsc.gov.uk/news/ncsc-advises-urgent-action-on-migration-to-post-
quantum-cryptography, П, saved under triazh-0.56/izpalnenie/izvori/688-ncsc). The date now
follows the issuer's own words and the source names the statement. 2028 and 2035 are not
moved: the statement does not date them (И in the row, not acted on).
"""
from datetime import date

from qrp_mcp import mandates, profiles
from qrp_mcp.scan import scan_directory

STATEMENT = "https://www.ncsc.gov.uk/news/ncsc-advises-urgent-action-on-migration-to-post-quantum-cryptography"


def test_the_highest_priority_milestone_is_1_january_2031_with_its_source():
    block = profiles.DATED_MANDATES["uk-ncsc"]
    (c,) = block["conditional"]
    assert c["date"] == "2031-01-01"
    assert STATEMENT in c["source"] and "1st January 2031" in c["source"]
    assert [r["deadline"] for r in block["rules"]] == ["2035-12-31"]
    assert [m["date"] for m in block["milestones"]] == ["2028-12-31"]


def test_a_scanned_row_carries_the_new_date(tmp_path):
    (tmp_path / "k.py").write_text("from cryptography.hazmat.primitives.asymmetric import ed25519\n"
                                   "key = ed25519.Ed25519PrivateKey.generate()\n")
    r = scan_directory(tmp_path)
    mandates.apply(r, ["uk-ncsc"], date(2026, 12, 6))
    rows = [e for e in r["evidence"]["source_code"] if (e.get("mandates") or {}).get("uk-ncsc")]
    assert rows
    for e in rows:
        assert [x["date"] for x in e["mandates"]["uk-ncsc"]["earlier_if"]] == ["2031-01-01"]
