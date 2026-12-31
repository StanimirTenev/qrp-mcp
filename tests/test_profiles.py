"""National profiles for the suggested replacement: each one's words reach the output,
each says whom its document addresses, and none of them changes what is found."""

import json
import subprocess
import sys
import typing

import pytest

from qrp_mcp import profiles, remediation
from qrp_mcp.server import scan_repo

RSA = {"classification": "classical_vulnerable", "algorithm_family": "RSA"}
MD5 = {"classification": "deprecated_weak", "algorithm_family": "MD5"}


def _uses(out):
    return {o["for"].split()[0]: o["use"] for o in out["options"]}


@pytest.mark.parametrize("name", list(profiles.PROFILES))
def test_every_profile_names_its_source_and_whom_it_addresses(name):
    out = remediation.suggest(RSA, profile=name)
    block = out["profile"]
    assert block["name"] == name and block["addresses"] and block["hybrid"]
    assert block["source"]["url"].startswith("https://")
    assert block["source"]["read_on"] == ("2026-12-31" if name == "eu-eccg" else profiles.READ_ON)


def test_cnsa2_allows_one_parameter_set_and_single_tree_hash_signatures():
    uses = _uses(remediation.suggest(RSA, profile="us-cnsa2"))
    assert uses["key"].startswith("ML-KEM-1024")
    assert uses["signatures"].startswith("ML-DSA-87")
    assert "not approved" in uses["signatures"] and "SLH-DSA" in uses["signatures"]
    assert "HSS and XMSS^MT are not allowed" in uses["firmware"]


def test_a_role_the_authority_does_not_fill_is_left_out_not_filled_with_nist():
    uses = _uses(remediation.suggest(RSA, profile="au-ism"))
    assert set(uses) == {"key", "signatures"}
    assert "not be approved beyond 2030" in uses["key"]


@pytest.mark.parametrize("name", ["de-bsi", "fr-anssi"])
def test_hybrid_required_profiles_say_so_in_the_option_and_the_note(name):
    out = remediation.suggest(RSA, profile=name)
    assert "hybrid" in _uses(out)["key"]
    assert "Hybrid, under this profile" in out["note"]
    assert "accommodated" not in out["note"]  # NIST's hybrid sentence is replaced


def test_anssi_accepts_ml_kem_512_only_hybridised():
    assert "ML-KEM-512 is conformant" in _uses(remediation.suggest(RSA, profile="fr-anssi"))["key"]


def test_bulgaria_keeps_nist_options_and_says_why():
    nist = remediation.suggest(RSA)
    bg = remediation.suggest(RSA, profile="bg")
    assert _uses(bg) == _uses(nist)
    assert "No Bulgarian national guidance" in bg["profile"]["absent"]
    assert "2030" in bg["profile"]["dates"]


def test_the_profile_minimum_also_travels_in_the_profile_block():
    out = remediation.suggest(MD5, profile="us-cnsa2")
    assert out["profile"]["symmetric"] == "AES-256; SHA-384 or SHA-512."


def test_roles_still_filter_under_a_profile():
    out = remediation.suggest(RSA, {"signature": 2, "key_establishment": 0, "undetermined": 0},
                              profile="us-cnsa2")
    assert set(_uses(out)) == {"signatures", "firmware"}


def test_unknown_profile_is_an_error_not_nist():
    with pytest.raises(ValueError, match="known: nist"):
        remediation.suggest(RSA, profile="xx")
    r = subprocess.run([sys.executable, "-m", "qrp_mcp.server", "scan", ".", "--profile", "xx"],
                       capture_output=True, text=True)
    assert r.returncode == 2 and "invalid choice" in r.stderr


def test_the_tool_parameter_lists_exactly_the_profiles():
    hint = typing.get_type_hints(scan_repo.__wrapped__ if hasattr(scan_repo, "__wrapped__")
                                 else scan_repo, include_extras=True)["profile"]
    literal = typing.get_args(hint)[0]
    assert list(typing.get_args(literal)) == profiles.names()


def _scan(tmp_path, profile):
    tree = tmp_path / "tree"
    tree.mkdir(exist_ok=True)
    (tree / "a.py").write_text(
        "import hashlib\nhashlib.md5(b'x')\nk = rsa.generate_private_key(65537, 2048)\n")
    out = tmp_path / f"{profile}.json"
    subprocess.run([sys.executable, "-m", "qrp_mcp.server", "scan", str(tree), "--out",
                    str(out), "--profile", profile], check=True, capture_output=True)
    return json.loads(out.read_text())


def test_detection_is_identical_under_every_profile(tmp_path):
    def strip(d):
        d = dict(d)
        d.pop("replacement_profile")
        d["findings"] = [{k: v for k, v in f.items() if k != "replacement"} for f in d["findings"]]
        d["coverage"] = {k: v for k, v in d["coverage"].items() if k != "window"}
        d.pop("files_left_out")
        return d
    base = strip(_scan(tmp_path, "nist"))
    for name in ("us-cnsa2", "de-bsi"):
        assert strip(_scan(tmp_path, name)) == base


def test_the_profile_reaches_the_file_and_the_tool(tmp_path):
    d = _scan(tmp_path, "de-bsi")
    assert d["replacement_profile"] == "de-bsi"
    rsa = [f for f in d["findings"] if f.get("algorithm_family") == "RSA"][0]
    assert rsa["replacement"]["profile"]["name"] == "de-bsi"
    t = scan_repo(str(tmp_path / "tree"), profile="fr-anssi")
    rsa = [f for f in t["findings"] if f.get("algorithm_family") == "RSA"][0]
    assert rsa["replacement"]["profile"]["name"] == "fr-anssi"


def test_the_cbom_has_no_profile_because_it_carries_no_replacement(tmp_path):
    (tmp_path / "a.py").write_text("k = rsa.generate_private_key(65537, 2048)\n")
    r = subprocess.run([sys.executable, "-m", "qrp_mcp.server", "cbom", str(tmp_path),
                        "--profile", "us-cnsa2"], capture_output=True, text=True)
    assert r.returncode == 2
    from qrp_mcp.server import export_cbom
    fn = getattr(export_cbom, "__wrapped__", export_cbom)
    assert "profile" not in typing.get_type_hints(fn)


@pytest.mark.parametrize("fam,expected", [("MD5", "SHA-384 or SHA-512"), ("SHA1", "SHA-384 or SHA-512"),
                                          ("RC4", "AES-256"), ("3DES", "AES-256"), ("DES", "AES-256")])
def test_cnsa2_minimum_replaces_the_nist_row_for_weak_algorithms(fam, expected):
    out = remediation.suggest({"classification": "deprecated_weak", "algorithm_family": fam},
                              profile="us-cnsa2")
    assert [o["use"] for o in out["options"]] == [f"{expected} (CNSA 2.0, all classification levels)"]
    assert out["options"][0]["sources"][0]["url"] == profiles.PROFILES["us-cnsa2"]["url"]
    assert "follows" not in out


def test_a_profile_without_a_checked_minimum_keeps_nist_and_says_so():
    out = remediation.suggest(MD5, profile="uk-ncsc")
    assert out["options"][0]["use"].startswith("SHA-256")
    assert out["follows"].startswith("NIST")


def test_an_unstandardised_pqc_finding_is_not_given_a_hash():
    out = remediation.suggest({"classification": "deprecated_weak", "algorithm_family": "MD5",
                               "pqc_family": "X"}, profile="us-cnsa2")
    assert "standardised" in out["options"][0]["use"]


def test_the_weak_rsa_first_step_says_it_is_nist_where_no_minimum_was_checked():
    out = remediation.suggest({**RSA, "weak_key": True}, profile="uk-ncsc")
    assert out["first_step_follows"].startswith("NIST")
    assert "first_step_follows" not in remediation.suggest({**RSA, "weak_key": True})


@pytest.mark.parametrize("name,expected", [
    ("de-bsi", "at least 3000 bits"), ("fr-anssi", "at least 3072 bits from 2031"),
    ("au-ism", "preferably 3072"), ("ca-cccs", "at least 3072 bits by the end of 2030"),
])
def test_a_checked_national_rsa_minimum_is_the_first_step(name, expected):
    out = remediation.suggest({**RSA, "weak_key": True}, profile=name)
    assert expected in out["note"] and "SP 800-131A" not in out["note"]
    assert out["sources_first_step"][0]["url"] == profiles.PROFILES[name]["url"]
    assert "first_step_follows" not in out


@pytest.mark.parametrize("name,fam,expected", [
    ("de-bsi", "MD5", "Table 4.1"), ("fr-anssi", "SHA1", "RecoPQHachage"),
    ("fr-anssi", "3DES", "RecoPQTailleCléSym"), ("au-ism", "MD5", "SHA-384 or SHA-512"),
    ("au-ism", "RC4", "preferably AES-256"),
])
def test_checked_national_weak_minimums_replace_nist(name, fam, expected):
    out = remediation.suggest({"classification": "deprecated_weak", "algorithm_family": fam},
                              profile=name)
    assert expected in out["options"][0]["use"] and "follows" not in out


def test_bsi_has_no_checked_cipher_minimum_so_nist_stays():
    out = remediation.suggest({"classification": "deprecated_weak", "algorithm_family": "3DES"},
                              profile="de-bsi")
    assert out["follows"].startswith("NIST")


def test_the_firmware_suggestion_names_the_backup_that_reuses_a_state():
    """LMS/XMSS are suggested for firmware signing, and "never reuse a state" was all the
    warning said. The likeliest way to reuse one is the habit every team has: restoring the
    key from a backup, or copying it to a second module. SP 800-208 prohibits exporting the
    private key and in Section 7 splits it across modules instead. Promised publicly on
    2026-09-28.
    """
    ec = {"classification": "classical_vulnerable", "algorithm_family": "ECDSA"}
    firmware = [o for o in remediation.suggest(ec)["options"] if o["for"].startswith("firmware")]
    assert firmware, "no firmware option"
    text = firmware[0]["for"]
    assert "backup" in text and "Sec. 7" in text, text
