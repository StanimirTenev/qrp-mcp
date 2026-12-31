"""0.64.0: rows 1169 (a name that holds an algorithm's name) and the members of a JSON Web Key."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from _cases_0640 import FAULTS, FIXTURE, TWINS, answers, rows_of, scan, write

from qrp_mcp.scan import scan_directory

ROOT = Path(__file__).resolve().parent.parent
CASES = {**FAULTS, **TWINS}


@pytest.mark.parametrize("name", CASES)
def test_the_line_says_its_use(name, tmp_path):
    path, text, line, wanted = CASES[name]
    result = scan(write(tmp_path, {path: text}))
    assert [r[2:] for r in rows_of(result) if r[1] == line] == sorted(map(list, wanted))


@pytest.mark.parametrize("name", [n for n in FAULTS if not n.startswith("jwk")])
def test_a_name_makes_nothing_ready(name, tmp_path):
    path, text, *_ = CASES[name]
    assert scan(write(tmp_path, {path: text}))["summary"]["pqc_readiness"] == "not_established"


def test_no_name_of_a_registry_is_somebody_s_own():
    """A setting keeps its use for every algorithm name the registries hold, and for every spelling the scanner reads."""
    from qrp_mcp import notuse, oids
    data = ROOT / "src" / "qrp_mcp" / "data"
    names = [n[0] for n in json.loads((data / "registry_names.json").read_text(encoding="utf-8"))["names"]]
    suites = json.loads((data / "tls_cipher_suites.json").read_text(encoding="utf-8"))["openssl_to_iana"]
    names += [*suites, *suites.values(), *(w for spelled in notuse._SPELLED.values() for w in spelled)]
    tables = [t for n, t in vars(oids).items() if not n.startswith("__") and isinstance(t, dict)]
    while tables:                                                       # and every name behind an OID, `COMPSIG-MLDSA65-...` among them
        for x in tables.pop() if not isinstance(tables[-1], dict) else [y for kv in tables.pop().items() for y in kv]:
            if isinstance(x, str):
                names += [x] if not re.search(r"[_ ]", x) else []
            elif isinstance(x, (dict, list, tuple, set, frozenset)):
                tables.append(x)
    assert len(names) > 900 and "COMPSIG-MLDSA65-ECDSA-P256-SHA512" in names
    wrong = {(w, n) for n in names for w in re.findall("[a-z]+", n.lower().partition("@")[0]) if notuse._is_own(w)}
    assert not wrong


def test_both_engines_know_the_same_words():
    from qrp_mcp import notuse
    text = (ROOT / "crates" / "qrpscan" / "src" / "notuse.rs").read_text(encoding="utf-8")
    for name, words in (("NAME_PARTS", notuse._NAME_PARTS), ("NAME_WORDS", notuse._NAME_WORDS)):
        there = re.search(rf"const {name}: &\[&str\] = &\[(.*?)\];", text, re.S)
        assert there and re.findall(r'"(\w+)"', there[1]) == sorted(words)


def test_the_stored_answers_are_these(tmp_path):
    """The Rust twin (tests_0640.rs) is held to the same file."""
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == json.loads(json.dumps(answers(tmp_path)))


def test_the_eu_profile_is_version_3_of_the_agreed_mechanisms(tmp_path):
    """Row 742: ACM 3.0 (December 2026), note 62: a KEM on lattices shall be combined."""
    result = scan_directory(write(tmp_path, {"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 3072)\n"}), profile="eu-eccg")
    text = json.dumps(result)
    assert "Version 3.0, December 2026" in text and "shall be combined with a classical cryptomechanism" in text
    assert '"read_on": "2026-12-31"' in text and "April 2025" not in text
