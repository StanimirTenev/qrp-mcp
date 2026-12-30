"""W17 (0.63.0): a list of defaults is a setting, a call that agrees on a key decides the role, test code decides no
headline, and the first page counts the uses first. The shapes and their twins are in _cases_w17.py; the Rust twin reads
the same files and Python's answers from crates/qrpscan/tests/fixtures/w17_offers.json."""

from __future__ import annotations

import json

import pytest

import _cases_w17 as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    from qrp_mcp.scan import scan_directory
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield json.loads(json.dumps(cases.fixture(scan_directory, tmp_path_factory.mktemp("w17"))))


def _short(got, name):
    said = got[name]["summary"]
    return [got[name]["rows"], said["pqc_readiness"], said["readiness_by_role"]["key_establishment"]]


@pytest.mark.parametrize("name", cases.OFFERS)
def test_a_list_handed_on_as_the_default_is_a_use(got, name):
    """The use stands at the list or, where the list is a constant, at the line that hands it on (W22)."""
    rows, headline, role = _short(got, name)
    assert any(use == "use" for use, _ in rows) or ["mention", "constant"] in rows, rows
    assert headline == role and headline.startswith("hybrid_")


@pytest.mark.parametrize("name", cases.TWINS_WANT)
def test_a_list_that_offers_nothing_keeps_its_answer(got, name):
    assert _short(got, name) == cases.TWINS_WANT[name]


def test_a_macro_nobody_reads_is_not_offered(got):
    rows, headline, _ = _short(got, "tls_macro_nobody_reads")
    assert "use" not in [use for use, _ in rows] and headline != "hybrid_partial"


@pytest.mark.parametrize("name", cases.MORE_WANT)
def test_the_role_and_the_headline(got, name):
    _, headline, role = cases.MORE_WANT[name]
    assert _short(got, name)[1:] == [headline, role]


def test_the_calls_are_named_and_no_family_is(got):
    part = got["role_php_derive"]["summary"]["by_role"]["key_establishment"]
    assert part["families"] == [] and part["decided_by_the_key"]["count"] == 1
    assert part["decided_by_the_key"]["places"] == [{"path": "b.php", "line": 3, "call": "openssl_pkey_derive"}]
    assert "openssl_pkey_derive at b.php:3" in part["because"][-1]
    assert "decided_by_the_key" not in got["same_role_named_only"]["summary"]["by_role"]["key_establishment"]


def test_what_did_not_decide_is_said(got):
    beside = got["head_tls_beside_ssh"]["summary"]
    assert "nginx.conf:1" in beside["tls_question_open"]["because"][0]
    assert got["head_tls_in_a_test"]["summary"]["tls_question_open"] is None
    aside = got["head_kem_used_by_a_test_named_in_code"]["summary"]["test_code_set_aside"]
    assert aside == {"would_read": "hybrid_partial", "families": ["ML-KEM"]}
    assert got["same_head_only_tests"]["summary"]["test_code_set_aside"] is None


def test_the_rust_fixture_holds_todays_answers(got):
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == got, "run `python tests/_cases_w17.py fixture`"


# --- the first page --------------------------------------------------------------------------------------------------

def _scan(tmp_path, files):
    from qrp_mcp.scan import scan_directory
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8", newline="\n")
    return scan_directory(tmp_path)


def test_the_page_counts_the_uses_first(tmp_path):
    from qrp_mcp import failon, whatfirst
    result = _scan(tmp_path, {"a.py": "import hashlib\nhashlib.md5(b'x')\nhashlib.md5(b'y')\n",
                              "c.py": "import hashlib\ndef f(h=hashlib.md5):\n    return h(b'')\n"})
    assert failon.apply(result, ["weak"])
    assert result["fail_on"]["weak"]["count"] == 3                      # the field keeps its meaning
    page = whatfirst.build(result)
    assert "| Weak now | 2 | 1 |" in page
    assert page.count("2 place(s) in use, and 1 whose use is not established") == 2     # the group and the gate
    assert "3 place(s)" not in page and "3 place(s)" not in failon.messages(result)[0]


def test_the_page_says_what_stands_beside_the_headline(tmp_path):
    from qrp_mcp import whatfirst
    page = whatfirst.build(_scan(tmp_path, {
        "sshd_config": cases.SSHD, "nginx.conf": cases.NGINX, "tests/test_k.py": cases.KEM}))
    assert "Not settled for TLS: " in page and "nginx.conf:1" in page
    page = whatfirst.build(_scan(tmp_path / "b", {
        "a.py": cases.SIGNS, "b.php": "<?php\n$s = openssl_pkey_derive($pub, $key);\n", "tests/test_k.py": cases.KEM}))
    assert "1 call(s) agree on a key or unwrap one" in page and "openssl_pkey_derive at `b.php:2`" in page
    assert "with the test code it would read" not in page  # the tests alone change nothing here
    named = cases.MORE["head_kem_used_by_a_test_named_in_code"][0]
    page = whatfirst.build(_scan(tmp_path / "c", named))
    assert "with the test code it would read `hybrid_partial` (ML-KEM)" in page
