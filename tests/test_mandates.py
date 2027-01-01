"""`--mandate cnsa-2.0|nist-ir-8547`: each occurrence gets the dated clause that applies to it.

NIST IR 8547 (final, October 2026), section 4.1.1 Table 2 and section 4.1.2 Table 4: every
quantum-vulnerable row deprecated after 2030 and disallowed after 2035, whatever its strength
(the November 2024 draft spared the 128-bit rows the 2030 date; row 168). Section 4.1.2 names
"harvest now, decrypt later" for key establishment.

NSA CNSA 2.0 advisory (PP-22-1338, Sep 2022 Ver. 1.0), "Other requirements for NSS": software
and firmware signing and traditional networking equipment exclusively CNSA 2.0 by 2030; web
browsers/servers and cloud services, operating systems, niche equipment by 2033; custom
applications and legacy equipment updated or replaced by 2033.

Row 1171: from NIST's Transition Timelines (30.12.2026), which supersedes IR 8547's dates, each
algorithm, curve and size has its own.

`--lead-months N` makes the run exit 1 when a deadline falls within N months; a deadline
already passed exits 1 without it. Suppressed rows are listed and do not trip it.
"""

import json
from datetime import date

import pytest

from qrp_mcp import mandates, server
from qrp_mcp.scan import scan_directory

AS_OF = date(2026, 10, 25)
APP = ("from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519, ed25519\n"
       "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
       "k3 = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"
       "s = ec.generate_private_key(ec.SECP384R1()).exchange(ec.ECDH(), peer)\n"
       "x = x25519.X25519PrivateKey.generate()\n"
       "e = ed25519.Ed25519PrivateKey.generate()\n"
       "h = hashlib.md5(b\"x\")\n")


@pytest.fixture()
def tree(tmp_path):
    t = tmp_path / "repo"
    (t / ".github" / "workflows").mkdir(parents=True)
    (t / "etc" / "nginx").mkdir(parents=True)
    (t / "etc" / "ipsec").mkdir(parents=True)
    (t / "app.py").write_text(APP)
    (t / ".github" / "workflows" / "release.yml").write_text(
        "on: push\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: openssl dgst -sha256 -sign release-rsa.pem -out a.sig a.tgz\n")
    (t / "etc" / "nginx" / "nginx.conf").write_text(
        "server {\n    ssl_ecdh_curve secp384r1;\n}\n")
    (t / "etc" / "ipsec" / "swanctl.conf").write_text(
        "connections {\n  site {\n    proposals = aes256-sha384-ecp384\n  }\n}\n")
    return t


def _annotated(tree, *names):
    r = scan_directory(tree)
    mandates.apply(r, list(names), AS_OF, lead_months=0)
    return r


def _row(r, path, line, alg, kind="source_code"):
    return next(e for e in r["evidence"][kind]
                if e["path"] == path and e["line"] == line and e.get("algorithm") == alg)


def test_nist_ir_8547_by_security_strength(tree):
    r = _annotated(tree, "nist-ir-8547")
    rsa2048 = _row(r, "app.py", 2, "RSA")["mandates"]["nist-ir-8547"]
    assert rsa2048["deprecated_after"] == "2028-12-31"  # row 1171: NIST's page of 30.12.2026
    assert rsa2048["disallowed_after"] == rsa2048["deadline"] == "2032-12-31"
    assert rsa2048["strength"] == "112 bits"
    assert rsa2048["status"] == "due"
    assert "Table" in rsa2048["source"] and "Transition Timelines" in rsa2048["source"]
    rsa3072 = _row(r, "app.py", 3, "RSA")["mandates"]["nist-ir-8547"]
    assert rsa3072["strength"] == "128 bits or more"
    assert rsa3072["deprecated_after"] == "2028-12-31" and rsa3072["deadline"] == "2032-12-31"
    ed = _row(r, "app.py", 6, "Ed25519")["mandates"]["nist-ir-8547"]
    assert ed["deadline"] == "2027-12-31" and "EdDSA" in ed["clause"]


def test_strength_from_the_line_and_dates_for_every_strength(tree):
    r = _annotated(tree, "nist-ir-8547")
    # X25519 is named by its curve (row 171).
    x = _row(r, "app.py", 5, "X25519")["mandates"]["nist-ir-8547"]
    assert x["strength"] == "128 bits or more" and "conditional" not in x
    assert x["deadline"] == "2026-12-30" and x["status"] == "no_entry"  # row 1171
    # A NIST curve named on the line gives the strength and, from row 1171, the dates.
    ecdh = _row(r, "app.py", 4, "ECDH")["mandates"]["nist-ir-8547"]
    assert ecdh["strength"] == "128 bits or more" and ecdh["deprecated_after"] == "2028-12-31"


def test_cnsa_clause_follows_the_system_class(tree):
    r = _annotated(tree, "cnsa-2.0")
    sign = r["evidence"]["ci_pipeline"][0]["mandates"]["cnsa-2.0"]
    assert sign["deadline"] == "2030-12-31" and "signing" in sign["clause"]
    vpn = _row(r, "etc/ipsec/swanctl.conf", 3, "EC")["mandates"]["cnsa-2.0"]
    assert vpn["deadline"] == "2030-12-31" and "networking" in vpn["clause"]
    web = _row(r, "etc/nginx/nginx.conf", 2, "EC")["mandates"]["cnsa-2.0"]
    assert web["deadline"] == "2033-12-31" and "Web" in web["clause"]
    app = _row(r, "app.py", 2, "RSA")["mandates"]["cnsa-2.0"]
    assert app["deadline"] == "2033-12-31" and "Custom applications" in app["clause"]


def test_hndl_only_for_key_establishment(tree):
    r = _annotated(tree, "nist-ir-8547")
    assert _row(r, "app.py", 4, "ECDH")["hndl_exposed"] is True
    assert _row(r, "app.py", 5, "X25519")["hndl_exposed"] is True
    assert _row(r, "app.py", 6, "Ed25519")["hndl_exposed"] is False
    assert r["mandates"]["nist-ir-8547"]["hndl_exposed"] >= 2


def test_a_weak_hash_is_not_in_scope(tree):
    r = _annotated(tree, "nist-ir-8547")
    md5 = [e for e in r["evidence"]["source_code"] if e.get("algorithm") == "MD5"]
    assert md5 and all("mandates" not in e for e in md5)
    assert r["mandates"]["nist-ir-8547"]["not_in_scope"] >= 1


def test_summary_block(tree):
    r = _annotated(tree, "nist-ir-8547", "cnsa-2.0")
    m = r["mandates"]["cnsa-2.0"]
    assert m["as_of"] == "2026-10-25" and m["next_deadline"] == "2030-12-31"
    assert m["document"].startswith("NSA") and m["url"]
    assert m["new_products"]["from"] == "2027-01-01"
    assert r["mandates"]["nist-ir-8547"]["next_deadline"] == "2026-12-30"


def test_status_after_the_dates(tree):
    r = scan_directory(tree)
    mandates.apply(r, ["nist-ir-8547"], date(2031, 6, 1), lead_months=0)
    assert _row(r, "app.py", 2, "RSA")["mandates"]["nist-ir-8547"]["status"] == "deprecated"
    r = scan_directory(tree)
    mandates.apply(r, ["nist-ir-8547"], date(2036, 1, 1), lead_months=0)
    assert _row(r, "app.py", 2, "RSA")["mandates"]["nist-ir-8547"]["status"] == "disallowed"


@pytest.mark.parametrize("args, code", [
    (["--lead-months", "120"], 1),
    (["--lead-months", "1"], 0),
    ([], 0),
    (["--as-of", "2036-01-01"], 1),
])
def test_deadline_gate_exit_code(tree, tmp_path, args, code):
    out = tmp_path / "r.json"
    argv = [str(tree), "--mandate", "nist-ir-8547", "--as-of", "2026-10-25", *args,
            "--out", str(out)]
    assert server.scan_to_file(argv) == code
    r = json.loads(out.read_text())
    # Row 527: not a pass while the symmetric clauses of IR 8547 are not read; exit 0 still.
    assert r["mandates"]["nist-ir-8547"]["gate"] == ("fail" if code else "not_established")


def test_suppressed_rows_do_not_trip_the_gate(tmp_path):
    t = tmp_path / "repo"
    t.mkdir()
    (t / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)"
        "  # qrp:ignore RSA retired with the HSM in 2027\n")
    assert server.scan_to_file([str(t), "--mandate", "nist-ir-8547", "--lead-months", "200",
                                "--out", str(tmp_path / "r.json")]) == 0


def test_unknown_mandate_is_rejected(tree):
    with pytest.raises(SystemExit) as e:
        server.scan_to_file([str(tree), "--mandate", "fips-140"])
    assert e.value.code == 2
