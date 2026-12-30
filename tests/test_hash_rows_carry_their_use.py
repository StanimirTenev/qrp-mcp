"""The label of the hash and cipher section reaches the CBOM, and a resolved call settles the core's
row of the same line (OTCHET-T, decisions 2 and 3)."""
from __future__ import annotations

import json

import pytest

from qrp_mcp import cyclonedx
from qrp_mcp.scan import scan_directory

CALL = "import hashlib\n\ndef f(data):\n    hasher = hashlib.md5()\n    hasher.update(data)\n    return hasher.hexdigest()\n"
NAME = 'DIGEST = "md5"\n'
FUNCTION = "import hashlib\nTABLE = {'a': hashlib.sha256}\n"


def _scan(tmp_path, text):
    (tmp_path / "a.py").write_text(text, encoding="utf-8")
    return scan_directory(tmp_path, symmetric=True)


def _core(result):
    return {r["use"] for r in result["evidence"]["source_code"] if r["algorithm"] == "MD5"}


def test_the_call_settles_the_row_and_the_counts_agree(tmp_path):
    result = _scan(tmp_path, CALL)
    assert _core(result) == {"use"}
    rows = [r["use"] for items in result["evidence"].values() for r in items if isinstance(r, dict) and "use" in r]
    assert result["use_counts"]["occurrences"] == {k: rows.count(k) for k in ("use", "mention", "not_established")}
    assert sum(result["use_counts"]["reasons"].get("not_established", {}).values()) == rows.count("not_established")


def test_a_name_alone_stays_as_it_was(tmp_path):
    assert "use" not in _core(_scan(tmp_path, NAME))


def test_a_method_that_is_handed_on_is_not_settled(tmp_path):
    (tmp_path / "b.c").write_text("const EVP_MD *pick(void) { return EVP_md5(); }\n", encoding="utf-8")
    assert _core(scan_directory(tmp_path, symmetric=True)) == {"not_established"}


@pytest.mark.parametrize("line", [
    "from pqcrypto.kem import ml_kem_768\nk = ml_kem_768.generate_keypair()\n",
    "from jwcrypto import jwk\nk = jwk.JWK.generate(kty='RSA', size=2048)\n"])
def test_a_library_the_manifest_rules_know_is_known_here(tmp_path, line):
    (tmp_path / "k.py").write_text(line, encoding="utf-8")
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    assert rows and any(r["line"] == 2 for r in rows) and all(r["use"] == "use" for r in rows if r["line"] == 2), rows


@pytest.mark.parametrize("use", ["use", "mention", "not_established"])
def test_the_cbom_follows_the_label_of_a_hash_row(tmp_path, use):
    result = _scan(tmp_path, "import hashlib\nh = hashlib.sha256(b'x').digest()\nk = hashlib.sha256(b'y').digest()\n")
    first = next(r for r in result["symmetric"]["places"] if r["line"] == 2)
    assert first["use"] == "use"
    first["use"], first["use_reason"] = use, "table"
    component = next(c for c in cyclonedx.build(result)["components"] if c["name"] == "SHA-256")
    lines = {o["line"] for o in component["evidence"]["occurrences"]}
    told = {p["name"]: p["value"] for p in component["properties"]}
    assert lines == ({2, 3} if use == "use" else {3})
    for value, name in (("mention", "qrp:named_not_used"), ("not_established", "qrp:not_established")):
        assert (name in told) == (use == value)
        if use == value:
            assert [e["line"] for e in json.loads(told[name])] == [2]


def test_a_hash_that_is_only_named_has_no_occurrence(tmp_path):
    result = _scan(tmp_path, "import hashlib\nh = hashlib.sha256(b'x').digest()\n")
    for r in result["symmetric"]["places"]:
        r["use"], r["use_reason"] = "mention", "table"
    component = next(c for c in cyclonedx.build(result)["components"] if c["name"] == "SHA-256")
    assert "evidence" not in component and component["scope"] == "excluded"
