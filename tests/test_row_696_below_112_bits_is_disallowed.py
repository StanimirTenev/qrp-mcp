"""Row 696: under `--mandate nist-ir-8547`, `RSA_generate_key(1024, ...)` was "due" by
2035-12-31 with the note "the 112-bit row's dates are the latest that can apply", and a DSA
1024 key (`KeyPairGenerator.getInstance("DSA")` + `initialize(1024)`) had no clause at all
(scott probe, 0.55.0).

IR 8547's tables start at 112 bits; for the approval status it names SP 800-131A (section
4.1: "SP 800-131A describes the transitions ... The terms acceptable, deprecated, disallowed,
and legacy use are used throughout SP 800-131A"). SP 800-131A Rev. 2 (March 2019; saved
under triazh-0.56/izpalnenie/izvori/696-sp800-131a with SHA256SUMS): Table 2, digital
signature generation "< 112 bits of security strength: ... RSA: len(n) < 2048 ... DSA: (L, N)
not (2048, 224), (2048, 256) or (3072, 256) ... Disallowed", verification "Legacy use";
Table 4, DH and MQV "< 112 bits ... Disallowed" (finite field len(p) < 2048, elliptic curve
len(n) < 224); Table 5, RSA key agreement and key transport "len(n) < 2048 Disallowed".

So a row below 112 bits is `disallowed` now, citing SP 800-131A Rev. 2, and the gate counts
it whatever the lead.

Row 1171: NIST's Transition Timelines of 30.12.2026 supersedes IR 8547's 2030 and 2035, and
disallows DSA signatures at every size. 2048 bits keep their own row, with its new dates.
"""
from datetime import date

import pytest

from qrp_mcp import mandates
from qrp_mcp.scan import scan_directory

DAY = date(2026, 12, 6)


def _row(tmp_path, name, text, family, lead=None):
    (tmp_path / name).write_text(text)
    r = scan_directory(tmp_path)
    mandates.apply(r, ["nist-ir-8547"], DAY, **({"lead_months": lead} if lead is not None else {}))
    rows = [e for e in r["evidence"]["source_code"] if e["algorithm"] == family
            and isinstance(e.get("key_size"), int)]
    return r, rows


@pytest.mark.parametrize("name, text, family", [
    ("keys.c", "#include <openssl/rsa.h>\nRSA *k(void) {\n    return RSA_generate_key(1024, RSA_F4, NULL, NULL);\n}\n", "RSA"),
    ("Legacy.java", "import java.security.*;\nclass L { void f() throws Exception {\n"
     "  KeyPairGenerator g = KeyPairGenerator.getInstance(\"DSA\");\n  g.initialize(1024);\n} }\n", "DSA"),
    ("dh.py", "from cryptography.hazmat.primitives.asymmetric import dh\n"
     "p = dh.generate_parameters(generator=2, key_size=1024)\n", "DH"),
])
def test_below_112_bits_is_disallowed_by_sp_800_131a(tmp_path, name, text, family):
    _r, rows = _row(tmp_path, name, text, family)
    assert rows, "no sized row"
    for e in rows:
        c = (e.get("mandates") or {}).get("nist-ir-8547")
        assert c, f"no clause on the row: {e}"
        assert c["status"] == "disallowed", c
        assert "SP 800-131A Rev. 2" in c["source"] and "below 112 bits" in c["clause"]
        assert c["deadline"] < DAY.isoformat()


def test_the_gate_fails_on_it_with_no_lead(tmp_path):
    r, rows = _row(tmp_path, "keys.c", "#include <openssl/rsa.h>\nRSA *k(void) {\n"
                   "    return RSA_generate_key(1024, RSA_F4, NULL, NULL);\n}\n", "RSA", lead=0)
    assert rows and r["mandates"]["nist-ir-8547"]["gate"] == "fail"


def test_2048_bits_keeps_its_own_dates(tmp_path):
    _r, rows = _row(tmp_path, "keys.c", "#include <openssl/rsa.h>\nRSA *k(void) {\n"
                    "    return RSA_generate_key(2048, RSA_F4, NULL, NULL);\n}\n", "RSA")
    (e,) = rows
    c = e["mandates"]["nist-ir-8547"]
    assert c["status"] == "due" and c["deadline"] == "2032-12-31" and "112 bits" in c["clause"]


def test_verifying_with_a_1024_bit_key_is_legacy_use_not_disallowed(tmp_path):
    # SP 800-131A Rev. 2 Table 2: digital signature verification at < 112 bits is "Legacy use".
    _r, rows = _row(tmp_path, "v.py", "from cryptography.hazmat.primitives.asymmetric import rsa, padding\n"
                    "rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key()"
                    ".verify(sig, data, padding.PKCS1v15(), h)\n", "RSA")
    verify = [e for e in rows if e.get("operation") == "verify" and e.get("key_size") == 1024]
    assert verify, rows
    for e in verify:
        c = e["mandates"]["nist-ir-8547"]
        assert c["status"] != "disallowed" and "legacy_use" in c, c


def test_a_curve_under_224_bits_is_below_112(tmp_path):
    (tmp_path / "e.py").write_text("from cryptography.hazmat.primitives.asymmetric import ec\n"
                                   "k = ec.generate_private_key(ec.SECP192R1())\n")
    r = scan_directory(tmp_path)
    mandates.apply(r, ["nist-ir-8547"], DAY)
    clauses = [e["mandates"]["nist-ir-8547"] for e in r["evidence"]["source_code"]
               if e["line"] == 2 and (e.get("mandates") or {}).get("nist-ir-8547")]
    assert clauses and all(c["status"] == "disallowed" for c in clauses), clauses


def test_the_date_says_it_is_a_month(tmp_path):
    # SP 800-131A Rev. 2 is dated "March 2019"; the gate needs a full date, so the clause says the
    # precision and the document's own words beside it, rather than inventing a day silently.
    _r, rows = _row(tmp_path, "keys.c", "#include <openssl/rsa.h>\nRSA *k(void) {\n"
                    "    return RSA_generate_key(1024, RSA_F4, NULL, NULL);\n}\n", "RSA")
    c = rows[0]["mandates"]["nist-ir-8547"]
    assert c["date_precision"] == "month" and c["date_as_written"] == "March 2019"
    assert c["deadline"].startswith("2019-03")
