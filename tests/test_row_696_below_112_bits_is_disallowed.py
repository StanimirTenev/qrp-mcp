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
it whatever the lead. A DSA key at 112 bits or more is still not dated here: IR 8547 does not
list DSA, and whether FIPS 186-5's withdrawal of DSA enters this mandate is not decided.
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


def test_2048_bits_keeps_the_ir_8547_dates(tmp_path):
    _r, rows = _row(tmp_path, "keys.c", "#include <openssl/rsa.h>\nRSA *k(void) {\n"
                    "    return RSA_generate_key(2048, RSA_F4, NULL, NULL);\n}\n", "RSA")
    (e,) = rows
    c = e["mandates"]["nist-ir-8547"]
    assert c["status"] == "due" and c["deadline"] == "2035-12-31" and "112 bits" in c["clause"]
