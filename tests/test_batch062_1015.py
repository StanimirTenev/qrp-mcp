"""Row 1015: Ruby has an ecosystem of its own, and the pairs keysize, sign, encrypt and apiname of
Ruby, external of Java and ciphers of C are in the catalogue (their spellings run in
test_operation_closure.py and test_batch062_1016.py). Beside them the left-overs of 885 and 1018."""

from __future__ import annotations

import json

import pytest

import _cases_1015 as cases
from qrp_mcp import adaptive, operations
from qrp_mcp.scan import scan_directory

NOT_A_USE = ("comment", "ban", "identifier")
PAIRS = {("keysize", "Ruby"), ("sign", "Ruby"), ("encrypt", "Ruby"), ("apiname", "Ruby"), ("external", "Java"), ("ciphers", "C")}


@pytest.fixture(autouse=True)
def _python(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


@pytest.mark.parametrize("name", cases.CASES)
def test_the_case(tmp_path, name):
    files, expected, absent = cases.CASES[name]
    cases.write(tmp_path, files)
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    for line, family, fields in expected:
        assert any(r["line"] == line and r["algorithm"] == family and r["evidence_kind"] not in NOT_A_USE
                   and all(r.get(k) == v for k, v in fields.items()) for r in rows), (line, family, fields, rows)
    used = {r["algorithm"] for r in rows if r["evidence_kind"] not in NOT_A_USE + ("declaration",)}
    assert not used & set(absent), rows


def test_what_a_cipher_string_strikes_out_is_a_ban_over_several_lines_too(tmp_path):
    cases.write(tmp_path, cases.CASES["c_struck_over_lines"][0])
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    assert [(r["algorithm"], r["evidence_kind"]) for r in rows] == [("DH", "ban")]


@pytest.mark.parametrize("name", ("tf_dots", "k8s_dots"))
def test_the_start_of_a_key_and_dots_is_not_a_parsed_key(tmp_path, name):
    cases.write(tmp_path, cases.CASES[name][0])
    key, = scan_directory(tmp_path)["evidence"]["embedded_keys"]
    assert (key["key_unread"], key["confidence"]) == ("block_not_whole", "medium")


def test_ruby_and_php_are_two_ecosystems(tmp_path):
    cases.write(tmp_path, {"a.rb": "x = 1\n", "b.rake": "x = 1\n", "Gemfile": "gem 'jwt'\n", "c.php": "<?php $x = 1;\n"})
    present = {e["ecosystem"]: e for e in scan_directory(tmp_path)["ecosystems"]["present"]}
    assert set(present) == {"Ruby", "PHP"}
    assert present["Ruby"]["files"] == 3 and present["PHP"]["files"] == 1
    assert {"keysize", "sign", "encrypt", "apiname"} <= set(present["Ruby"]["closed_operations"])
    assert present["Ruby"]["open_operations"] == ["protover"] and present["PHP"]["status"] == "not_closed"
    assert "Ruby" in adaptive.KNOWN_OPERATIONS


def test_the_pairs_are_in_the_catalogue_and_say_what_they_leave_out():
    held = {(doc["operation"], eco["ecosystem"]): eco for doc in operations.catalogue() for eco in doc["ecosystems"]}
    assert PAIRS <= set(held)
    for pair in PAIRS:
        assert "Not covered:" in held[pair]["scope"], pair
        assert all(s["source"] != "none" for s in held[pair]["spellings"]), pair     # an entry no test runs


def test_a_suite_of_the_openssl_page_has_the_families_of_its_registry_name():
    """The expectations come from the page's own table, so each suite with a public key has one."""
    suites = [s for doc in operations.catalogue() if doc["operation"] == "ciphers" for eco in doc["ecosystems"]
              for s in eco["spellings"] if s["id"].startswith("suite-")]
    assert len(suites) > 180
    for s in suites:
        families = {r["match"].get("algorithm") for r in s["expect"]["rows"]}
        assert families & {"RSA", "DH", "ECDH", "GOST R 34.10"} or s["id"].startswith("suite-psk-"), s["id"]


def test_a_dependency_left_out_or_commented_by_its_notation(tmp_path):
    cases.write(tmp_path, {"build.gradle": 'dependencies {\n  implementation("com.example:tool:1") {\n'
                                           "    exclude group: 'org.bouncycastle', module: 'bcprov-jdk18on'\n  }\n"
                                           '  testImplementation "localhost:8080"\n}\n'})
    evidence = scan_directory(tmp_path)["evidence"]
    assert not evidence["dependencies"], evidence["dependencies"]


def test_the_rust_twin_reads_these_inputs_and_answers():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == cases.answers(), "run `python tests/_cases_1015.py`"


def test_the_rust_twin_has_the_same_catalogue():
    table = json.loads((cases.FIXTURE.parents[2] / "rules" / "2c.json").read_text(encoding="utf-8"))["adaptive"]
    assert table["operation_closure"] == operations.closure_section()
    assert table["code_suffixes"]["Ruby"] == [".rb", ".rake"]


def test_the_copied_files_of_row_1019_name_their_source_and_licence():
    for notice in (cases.Path(__file__).parent / "fixtures" / "row1019.NOTICE", cases.FIXTURE.parent / "row1019.NOTICE"):
        text = notice.read_text(encoding="utf-8")
        assert "09a0a5d6a463c39d6c99912d510f47a8a3343f17" in text and "Apache License, Version 2.0" in text
