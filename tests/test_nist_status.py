"""Row 1171: on 30.12.2026 NIST's page "Transition Timelines" superseded the dates of IR 8547 and
SP 800-131A, and the dates now depend on the algorithm, the curve or size and the use. The scanner
said "deprecated after 2030, disallowed after 2035" of everything.

The expected dates here are read from NIST's own data file (tests/fixtures/nist, the bytes of
01.01.2027), never typed: `_nist` below walks that file without the scanner's code. A test that types
a year does so to pin what the page says in words.
"""

import gzip
import hashlib
import importlib.util
import json
from datetime import date
from pathlib import Path

import pytest

from qrp_mcp import mandates, nist_status, remediation, server
from qrp_mcp.scan import scan_directory

ROOT = Path(__file__).resolve().parent.parent
FILES = Path(__file__).parent / "fixtures" / "nist"
DATA = gzip.decompress((FILES / "crypto-status.json.gz").read_bytes())
PAGE = gzip.decompress((FILES / "timelines.html.gz").read_bytes())
NIST = {r["id"]: r for r in json.loads(DATA)["records"]}
DAY = date(2027, 1, 1)
NAME = "nist-ir-8547"


def _nist(record, use, **known):
    """(deprecated after, disallowed or legacy use after) of NIST's file; "now" for a status with
    no start, None for one it does not have."""
    rows = []
    for s in NIST[record]["status"]:
        ok = use in s["uses"]
        for k, allowed in s.get("parameters", {}).items():
            v = known[k]
            ok = ok and (v in allowed if isinstance(allowed, list) else
                         allowed.get("gte", 0) <= v < allowed.get("lt", 10 ** 9))
        rows += [s] if ok else []
    (row,) = rows
    out = {"deprecated": None, "end": None}
    for before, part in zip([{"until": "now"}, *row["timeline"]], row["timeline"]):
        if part["status"] != "acceptable":
            out["deprecated" if part["status"] == "deprecated" else "end"] = before["until"]
    return out["deprecated"], out["end"]


def _scan(tmp_path, name, text, lead=None, day=DAY):
    tree = tmp_path / "repo"
    tree.mkdir(exist_ok=True)
    (tree / name).write_text(text)
    r = scan_directory(tree)
    failed = mandates.apply(r, [NAME], day, lead)
    return r, failed


def _clauses(r, *families):
    return [(e, e["mandates"][NAME]) for rows in r["evidence"].values() for e in rows
            if isinstance(e, dict) and (e.get("algorithm") or e.get("family")) in families
            and NAME in (e.get("mandates") or {})]


def _dates(clause):
    def said(d):
        return "now" if d == "2026-12-30" else d
    return said(clause.get("deprecated_after")), said(
        clause.get("disallowed_after") or clause.get("legacy_use_after"))


# -- the table is NIST's file ---------------------------------------------------------------


def test_the_table_is_what_the_script_makes_of_nists_two_files():
    spec = importlib.util.spec_from_file_location("nist_transitions", ROOT / "tools/nist_transitions.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    made = tool.text(tool.build(DATA, PAGE, "2027-01-01"))
    assert (ROOT / "src/qrp_mcp/data/nist_status.json").read_text(encoding="utf-8") == made


def test_every_row_of_the_table_is_a_row_of_the_file():
    table = nist_status.TABLE
    assert table["files"][0]["sha256"] == hashlib.sha256(DATA).hexdigest() == (
        "fbe5b0f99e0afc65e5965b9a430cb20ff9899881eabc8b1f479bfec95f0b23a5")
    assert table["last_updated"] == "2026-12-30" and table["read_on"] == "2027-01-01"
    vulnerable = {i for i, r in NIST.items() if r["quantum_vulnerable"]}
    assert vulnerable <= set(table["records"])
    for i, r in table["records"].items():
        assert len(r["status"]) == len(NIST[i]["status"])
        for ours, theirs in zip(r["status"], NIST[i]["status"]):
            assert ours["timeline"] == theirs["timeline"] and ours["uses"] == theirs["uses"]
            assert ours.get("parameters") == theirs.get("parameters")
            assert [s.get("table") for s in ours["sources"]] == [
                s["locator"].get("table") for s in theirs["sources"]]


def test_the_page_says_the_dates_in_words():
    rules = nist_status.RULES
    assert rules["small_curves_disallowed"]["after"] == "2027-12-31"
    assert rules["others_deprecated"]["after"] == "2028-12-31"
    assert rules["others_disallowed"]["after"] == "2032-12-31"
    assert "planned" in rules["others_disallowed"]["quote"]


# -- a date per algorithm, parameter and use -------------------------------------------------

EC = "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.%s())\n"
KEY = "from cryptography.hazmat.primitives.asymmetric import %s\nk = %s\n"


@pytest.mark.parametrize("text, family, record, use, known", [
    (EC % "SECP224R1", "EC", "ecdsa", "sign", {"curve": "P-224"}),
    (EC % "SECP256R1", "EC", "ecdsa", "sign", {"curve": "P-256"}),
    (EC % "SECP384R1", "EC", "ecdsa", "sign", {"curve": "P-384"}),
    (EC % "SECP521R1", "EC", "ecdh", "ke-initiate", {"curve": "P-521"}),
    (EC % "SECT283K1", "EC", "ecdsa", "sign", {"curve": "K-283"}),
    (EC % "SECT409K1", "EC", "ecdsa", "sign", {"curve": "K-409"}),
    (EC % "SECT571R1", "EC", "ecdsa", "sign", {"curve": "B-571"}),
    (KEY % ("ed25519", "ed25519.Ed25519PrivateKey.generate()"), "Ed25519", "eddsa", "sign",
     {"curve": "edwards25519"}),
    (KEY % ("ed448", "ed448.Ed448PrivateKey.generate()"), "Ed448", "eddsa", "sign", {"curve": "edwards448"}),
    (KEY % ("rsa", "rsa.generate_private_key(public_exponent=65537, key_size=2048)"), "RSA",
     "rsassa-pss", "sign", {"modulus_bits": 2048}),
    (KEY % ("rsa", "rsa.generate_private_key(public_exponent=65537, key_size=3072)"), "RSA",
     "rsa-oaep", "ke-initiate", {"modulus_bits": 3072}),
    (KEY % ("dsa", "dsa.generate_private_key(key_size=3072)"), "DSA", "dsa", "sign", {}),
])
def test_a_key_has_the_date_of_nists_row(tmp_path, text, family, record, use, known):
    r, failed = _scan(tmp_path, "a.py", text)
    found = [c for e, c in _clauses(r, family) if e["line"] == 2]
    assert found
    for clause in found:
        assert _dates(clause) == _nist(record, use, **known), clause
        assert nist_status.PAGE in clause["source"] and "SP 800-131A Rev. 3" in clause["source"]
    # Only what is not acceptable today fails today.
    assert failed is ("now" in _nist(record, use, **known))


@pytest.mark.parametrize("name, text, kind, bits", [
    ("swanctl.conf", "a {\n  proposals = aes256-sha256-modp2048\n}\n", "safe-prime", 2048),
    ("swanctl.conf", "a {\n  proposals = aes256-sha256-modp2048s224\n}\n", "FIPS 186-type", 2048),
    ("swanctl.conf", "a {\n  proposals = aes256-sha256-modp2048s256\n}\n", "FIPS 186-type", 2048),
    ("ipsec.conf", "conn a\n\tike=aes256-sha2_256;dh14\n", "safe-prime", 2048),
    ("ipsec.conf", "conn a\n\tike=aes256-sha2_256;dh23\n", "FIPS 186-type", 2048),
    ("ipsec.conf", "conn a\n\tike=aes256-sha2_256;dh24\n", "FIPS 186-type", 2048),
    ("a.c", "#include <openssl/dh.h>\nDH *a(void) { return DH_get_2048_224(); }\n", "FIPS 186-type", 2048),
    ("a.c", "#include <openssl/dh.h>\nDH *a(void) { return DH_get_2048_256(); }\n", "FIPS 186-type", 2048),
    ("a.c", 'void f(EVP_PKEY_CTX *c) {\n  EVP_PKEY_CTX_set_group_name(c, "dh_2048_224");\n}\n',
     "FIPS 186-type", 2048),
    ("a.sh", "#!/bin/sh\nopenssl genpkey -genparam -algorithm DHX -pkeyopt group:dh_2048_256 -out p.pem\n",
     "FIPS 186-type", 2048),
    ("a.sh", "#!/bin/sh\nopenssl genpkey -genparam -algorithm DHX -pkeyopt dh_rfc5114:3 -out p.pem\n",
     "FIPS 186-type", 2048),
    ("nginx.conf", "server {\n  ssl_ecdh_curve ffdhe3072;\n}\n", "safe-prime", 3072),
    ("sshd_config", "Port 22\nKexAlgorithms diffie-hellman-group16-sha512\n", "safe-prime", 4096),
])
def test_a_named_group_has_the_date_of_its_kind(tmp_path, name, text, kind, bits):
    r, failed = _scan(tmp_path, name, text)
    found = [c for e, c in _clauses(r, "DH") if e["line"] == 2]
    assert found
    expected = _nist("ffdh", "ke-initiate", p_bits=bits, domain_parameters=kind)
    for clause in found:
        assert _dates(clause) == expected, clause
        assert ("agencies" in clause) is (kind == "FIPS 186-type")
    assert failed is ("now" in expected)


@pytest.mark.parametrize("name, text", [
    ("swanctl.conf", "a {\n  proposals = aes256-sha256-modp1024s160\n}\n"),
    ("ipsec.conf", "conn a\n\tike=aes256-sha2_256;dh22\n"),
    ("a.c", "#include <openssl/dh.h>\nDH *a(void) { return DH_get_1024_160(); }\n"),
    ("a.c", 'void f(EVP_PKEY_CTX *c) {\n  EVP_PKEY_CTX_set_group_name(c, "dh_1024_160");\n}\n'),
])
def test_group_22_is_below_112_bits_and_disallowed(tmp_path, name, text):
    r, failed = _scan(tmp_path, name, text)
    found = [c for e, c in _clauses(r, "DH") if e["line"] == 2]
    assert found and all(c["status"] == "disallowed" for c in found) and failed


def test_a_name_that_only_holds_the_groups_letters_is_no_group(tmp_path):
    r, _ = _scan(tmp_path, "a.c", "int width_2048_256 = 1;\nint dh_2048_2560 = 2;\nint adh_2048_224x = 3;\n")
    assert not _clauses(r, "DH")


# -- the use -------------------------------------------------------------------------------

GO = ('package a\nimport (\n "crypto/dsa"\n "crypto/rsa"\n)\nfunc v(p *dsa.PublicKey, r *rsa.PublicKey) {\n'
      ' dsa.Verify(p, h, a, b)\n}\n')


def test_verifying_is_legacy_use_where_signing_is_disallowed(tmp_path):
    r, failed = _scan(tmp_path, "a.go", GO)
    (clause,) = [c for e, c in _clauses(r, "DSA") if e.get("operation") == "verify"]
    assert clause["status"] == "legacy_use" and "disallowed_after" not in clause
    assert _dates(clause) == _nist("dsa", "verify")
    assert "not established" in clause["legacy_use"]
    assert failed                       # counted like any other line: whether the data is old is not known


def test_an_unknown_use_takes_the_stricter_date_and_names_both(tmp_path):
    r, _ = _scan(tmp_path, "a.py", EC % "SECP256R1")
    ((_, clause),) = _clauses(r, "EC")
    assert {u["use"] for u in clause["by_use"]} == {
        "signing", "verifying a signature", "establishing a new key", "recomputing an established key"}
    assert "disallowed_after" in clause
    assert any("legacy_use_after" in u for u in clause["by_use"]) and "stricter" in clause["note"]


@pytest.mark.parametrize("line, status", [
    ("c = pub.encrypt(m, padding.PKCS1v15())", "disallowed"),
    ("c = key.decrypt(m, padding.PKCS1v15())", "legacy_use"),
    ("c = pub.encrypt(m, padding.OAEP(mgf=x, algorithm=y, label=None))", "not_established"),   # the size
    ("s = key.sign(m, padding.PKCS1v15(), hashes.SHA256())", "not_established"),               # the size
])
def test_rsa_key_transport_under_pkcs1_is_disallowed_for_new_keys(tmp_path, line, status):
    r, failed = _scan(tmp_path, "a.py", f"from cryptography.hazmat.primitives.asymmetric import padding\n{line}\n")
    found = [c for e, c in _clauses(r, "RSA") if e["line"] == 2]
    assert found and {c["status"] for c in found} == {status}
    assert failed is (status != "not_established")


def test_a_static_rsa_suite_is_pkcs1_key_transport(tmp_path):
    r, failed = _scan(tmp_path, "nginx.conf", "server {\n  listen 443 ssl;\n  ssl_ciphers AES128-SHA256;\n}\n")
    (row,) = r["evidence"]["static_rsa_kex"]
    assert row["mandates"][NAME]["status"] == "disallowed" and failed


# -- not known, and not named ------------------------------------------------------------------


@pytest.mark.parametrize("text, family", [
    (KEY % ("rsa", "rsa.generate_private_key(public_exponent=65537, key_size=bits)"), "RSA"),
    (KEY % ("ec", "ec.generate_private_key(curve)"), "EC"),
])
def test_an_unknown_size_gets_every_possible_date_and_no_pass(tmp_path, text, family):
    r, failed = _scan(tmp_path, "a.py", text)
    ((_, clause),) = _clauses(r, family)
    block = r["mandates"][NAME]
    assert clause["status"] == "not_established"
    assert not {"deadline", "deprecated_after", "disallowed_after"} & set(clause)
    assert len(clause["possible"]) > 1
    assert block["gate"] == "not_established" and block["dates_not_established"] == ["a.py:2"]
    assert "a.py:2" in block["gate_not_established_because"] and not failed
    # The latest of them is certain: once it is within the lead the gate fails.
    latest = clause["at_the_latest"]["deprecated_after"]
    assert latest == nist_status.RULES["others_deprecated"]["after"]
    assert not _scan(tmp_path, "a.py", text, lead=23)[1]
    assert _scan(tmp_path, "a.py", text, lead=24)[1]


def test_strict_fails_on_a_date_that_is_not_established(tmp_path, capsys):
    tree = tmp_path / "repo"
    tree.mkdir()
    (tree / "a.go").write_text('package a\nimport "crypto/ecdsa"\nfunc v(p *ecdsa.PublicKey) bool {\n'
                               " return ecdsa.VerifyASN1(p, h, s)\n}\n")
    run = [str(tree), "--mandate", NAME, "--as-of", "2027-01-01", "--out", str(tmp_path / "o.json")]
    assert server.scan_to_file(run) == 0
    assert server.scan_to_file([*run, "--strict"]) == 1
    assert "which of NIST's dates applies is not established" in capsys.readouterr().err


@pytest.mark.parametrize("name, text, family, dates", [
    ("a.py", KEY % ("x25519", "x25519.X25519PrivateKey.generate()"), "X25519",
     _nist("ecc-ka-nonconforming", "ke-initiate")),
    ("a.py", KEY % ("x448", "x448.X448PrivateKey.generate()"), "X448",
     _nist("ecc-ka-nonconforming", "ke-initiate")),
    # A curve takes the status of its strength: secp256k1 that of P-256.
    ("a.py", "import jwt\njwt.encode(p, k, algorithm='ES256K')\n", "ECDSA", _nist("ecdsa", "sign", curve="P-256")),
    ("a.py", EC % "BrainpoolP384R1", "EC", _nist("ecc-ka-nonconforming", "ke-initiate")),
    ("a.go", 'import bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"\n'
             "var ok = bls12381.PairingCheck(a, b)\n", "Pairing", ("now", "2027-12-31")),
])
def test_what_nist_does_not_name_is_said_and_never_passes(tmp_path, name, text, family, dates):
    r, failed = _scan(tmp_path, name, text)
    found = [c for e, c in _clauses(r, family) if e["line"] == 2]
    assert found and failed
    for clause in found:
        assert clause["status"] == "no_entry" and "has no entry" in clause["clause"]
        assert clause["rules"] and all(x["quote"] and x["source"] for x in clause["rules"])
        assert _dates(clause) == dates
    assert ("agencies" in found[0]) is (family == "Pairing")


def test_brainpool_signing_takes_the_date_of_its_strength(tmp_path):
    r, _ = _scan(tmp_path, "a.py", EC % "BrainpoolP384R1")
    ((_, clause),) = _clauses(r, "EC")
    (signing,) = [u for u in clause["by_use"] if u["use"] == "signing"]
    assert _dates(signing) == _nist("ecdsa", "sign", curve="P-384")


def test_a_hybrid_stays_allowed_and_the_group_beside_it_does_not(tmp_path):
    conf = "server {\n  listen 443 ssl;\n  ssl_ecdh_curve %s;\n}\n"
    r, failed = _scan(tmp_path, "nginx.conf", conf % "X25519MLKEM768")
    assert not failed and {c["status"] for _, c in _clauses(r, "X25519")} == {"composite_allowed"}
    r, failed = _scan(tmp_path, "nginx.conf", conf % "X25519MLKEM768:X25519")
    assert failed and {c["status"] for _, c in _clauses(r, "X25519")} == {"composite_allowed", "no_entry"}


# -- the block, and the scan without a mandate ------------------------------------------------


def test_the_block_says_why_the_answer_changed(tmp_path):
    r, _ = _scan(tmp_path, "a.py", EC % "SECP384R1")
    block = r["mandates"][NAME]
    assert block["url"] == "https://csrc.nist.gov/projects/crypto-transitions/timelines"
    old = block["superseded"]
    assert (old["deprecated_after"], old["disallowed_after"]) == ("2030-12-31", "2035-12-31")
    assert "supersede" in old["superseded_by"] and old["counted_by_gate"] is False
    fed = block["federal_high_value_assets"]
    assert (fed["key_establishment"], fed["signature"]) == ("2030-12-31", "2031-12-31")
    words = PAGE.decode().lower()
    assert "does not mention" in fed["on_the_page"]
    assert not any(w in words for w in ("high value", "high-value", "high impact", "high-impact", "m-26-15"))


def test_mandate_check_knows_nists_data_file(tmp_path):
    copy = tmp_path / "crypto-status.json"
    copy.write_bytes(DATA)
    assert mandates.check_documents(NAME, [str(copy)])["document_changed"] is False
    copy.write_bytes(DATA + b" ")
    assert mandates.check_documents(NAME, [str(copy)])["document_changed"] is True


def test_without_a_mandate_the_replacement_gives_the_new_dates(tmp_path):
    (tmp_path / "a.py").write_text(EC % "SECP256R1")
    (finding,) = [f for f in scan_directory(tmp_path)["findings"] if f["algorithm_family"] == "EC"]
    for option in finding["replacement"]["options"][:2]:
        cited = {s["standard"]: s for s in option["sources"]}
        new = cited["NIST Transition Timelines"]
        assert new["url"] == nist_status.TABLE["url"]
        for day in ("2027-12-31", "2028-12-31", "2032-12-31"):
            assert day in new["what"]
        assert "superseded" in cited["NIST IR 8547"]["what"]


def test_the_rust_engine_carries_the_same_sentences():
    tables = json.loads((ROOT / "crates/qrpscan/rules/pki.json").read_text(encoding="utf-8"))
    assert tables["remediation"]["sources"] == {k: list(v) for k, v in remediation.SOURCES.items()}
    from qrp_mcp import classifier
    assert tables["classifier"]["draft_notes"] == classifier._DRAFT_NOTES
