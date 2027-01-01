"""ZA-OPRAVYANE row 493: the federal dates by role that NIST IR 8547 (final) restates from
EO 14412 / OMB M-26-15, beside the general dates and without moving them.

Probe `linkedin-postove/2026-11-15/ir8547-proba/` (0.46.0, `--mandate nist-ir-8547`): an RSA-3072
signature and a P-256 ECDH exchange both read "deprecated after 2030-12-31", which the final
text says (section 4.1.1, Table 2; section 4.1.2, Table 4). The same text, section 4, says
federal high value assets and high impact systems "must adopt post-quantum cryptography for key
establishment by December 31, 2030, and for digital signatures by December 31, 2031": a date by
role that was not in the result. It applies only to such systems, which a scan cannot see, so
it is said as a condition and the gate does not count it.

Row 1171: NIST's Transition Timelines of 30.12.2026 supersedes IR 8547's 2030 and 2035; the
page does not mention high value assets, so the federal dates stand and the general ones moved.
"""

import copy
import json
from datetime import date

from qrp_mcp import mandates, server
from qrp_mcp.scan import scan_directory

PROBE = ("from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding\n"
         "from cryptography.hazmat.primitives import hashes\n"
         "signing_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"
         "sig = signing_key.sign(b\"doc\", padding.PSS(mgf=padding.MGF1(hashes.SHA256()), "
         "salt_length=32), hashes.SHA256())\n"
         "kex = ec.generate_private_key(ec.SECP256R1())\n"
         "shared = kex.exchange(ec.ECDH(), ec.generate_private_key(ec.SECP256R1()).public_key())\n")
AS_OF = "2026-11-15"


def _tree(tmp_path):
    t = tmp_path / "repo"
    t.mkdir()
    (t / "app.py").write_text(PROBE)
    return t


def _clauses(r):
    return {(e["line"], e.get("role")): e["mandates"]["nist-ir-8547"]
            for kind in r["evidence"].values() for e in kind
            if isinstance(e, dict) and "nist-ir-8547" in (e.get("mandates") or {})}


def test_federal_date_by_role_through_the_cli(tmp_path):
    out = tmp_path / "r.json"
    assert server.scan_to_file([str(_tree(tmp_path)), "--mandate", "nist-ir-8547",
                                "--as-of", AS_OF, "--out", str(out)]) == 0
    r = json.loads(out.read_text())
    clauses = _clauses(r)
    sign = next(c for (line, role), c in clauses.items() if line == 4 and role == "signature")
    kex = next(c for (line, role), c in clauses.items()
               if line == 6 and role == "key_establishment")
    for clause, by in ((sign, "2031-12-31"), (kex, "2030-12-31")):
        fed = clause["federal_high_value_assets"]
        assert fed["pqc_by"] == by
        assert "only if" in fed["applies"] and "high impact" in fed["applies"]
        assert "OMB M-26-15" in fed["source"] and "section 4" in fed["source"]
    # The general dates are NIST's own: P-256, and RSA whose size line 4 does not show.
    assert (kex["deprecated_after"], kex["disallowed_after"]) == ("2026-12-30", "2027-12-31")
    assert "deadline" not in sign
    assert sign["at_the_latest"]["deprecated_after"] == "2028-12-31"
    assert sign["at_the_latest"]["disallowed_after"] == "2032-12-31"
    block = r["mandates"]["nist-ir-8547"]["federal_high_value_assets"]
    assert block["key_establishment"] == "2030-12-31"
    assert block["signature"] == "2031-12-31"
    assert block["counted_by_gate"] is False


def test_role_not_determined_gives_both_dates(tmp_path):
    t = _tree(tmp_path)
    (t / "keys.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                               "k = rsa.generate_private_key(public_exponent=65537, "
                               "key_size=3072)\n")
    r = scan_directory(t)
    mandates.apply(r, ["nist-ir-8547"], date.fromisoformat(AS_OF))
    und = [c for (line, role), c in _clauses(r).items() if role == "undetermined"]
    assert und
    for clause in und:
        fed = clause["federal_high_value_assets"]
        assert "pqc_by" not in fed
        assert fed["pqc_by_role"] == {"key_establishment": "2030-12-31",
                                      "signature": "2031-12-31"}


def test_the_gate_does_not_count_the_federal_dates(tmp_path):
    t = _tree(tmp_path)
    day = date.fromisoformat(AS_OF)
    for lead in (0, 1, 2, 200):
        r = scan_directory(t)
        failed = mandates.apply(r, ["nist-ir-8547"], day, lead_months=lead)
        block = copy.deepcopy(r["mandates"]["nist-ir-8547"])
        block.pop("federal_high_value_assets")
        assert block["next_gate_deadline"] == "2026-12-30"
        assert block["next_deadline"] == "2026-12-30"
        # 2026-12-30 is within 2 months of 2026-11-15: the gate trips on the deprecation only.
        assert failed is (lead >= 2), (lead, block["within_lead"])


def test_in_sarif_and_not_on_a_composite(tmp_path):
    t = _tree(tmp_path)
    (t / "nginx.conf").write_text("server {\n    listen 443 ssl;\n"
                                  "    ssl_ecdh_curve X25519MLKEM768;\n}\n")
    out = tmp_path / "r.sarif"
    assert server.scan_to_file([str(t), "--mandate", "nist-ir-8547", "--as-of", AS_OF,
                                "--format", "sarif", "--out", str(out)]) == 0
    results = [res for run in json.loads(out.read_text())["runs"] for res in run["results"]]
    feds = [res["properties"]["mandates"]["nist-ir-8547"].get("federal_high_value_assets")
            for res in results if "nist-ir-8547" in res["properties"].get("mandates", {})]
    assert any(f and f.get("pqc_by") == "2031-12-31" for f in feds)
    assert any(f and f.get("pqc_by") == "2030-12-31" for f in feds)
    r = scan_directory(t)
    mandates.apply(r, ["nist-ir-8547"], date.fromisoformat(AS_OF))
    composites = [e["mandates"]["nist-ir-8547"] for e in r["evidence"]["source_code"]
                  if e["path"] == "nginx.conf"
                  and e.get("mandates", {}).get("nist-ir-8547", {}).get("status")
                  == "composite_allowed"]
    assert composites and all("federal_high_value_assets" not in c for c in composites)
