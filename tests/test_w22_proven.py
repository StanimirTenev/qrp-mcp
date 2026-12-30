"""W22: a public-key row says `use` only where the operation was seen. The shapes and their twins are in _cases_w22.py; the Rust
twin reads the same files and Python's answers from crates/qrpscan/tests/fixtures/w22_proven.json."""

from __future__ import annotations

import json

import pytest

import _cases_w22 as cases
from qrp_mcp.scan import scan_directory


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.answers(tmp_path_factory.mktemp("w22"))


def _names(kind):
    return [name for name in cases.files() if name.startswith(kind + "/")]


def _said(got, name, path=None, piece=None):
    """[use, reason, shown by] of the case's rows on that line."""
    _, own, own_piece, family = cases.files()[name]
    line = cases.at(name, path or own, piece or own_piece)
    return [r[3:6] for r in got["trees"][name]["rows"] if r[:3] == [path or own, line, family]]


@pytest.mark.parametrize("name", _names("shown"))
def test_the_use_says_what_shows_it(got, name):
    _, reason, short = name.split("/")
    want = cases.SHOWN[reason][short][4]
    uses = [r for r in _said(got, name) if r[0] == "use"]
    assert uses and any(want in (r[2] or "") for r in uses), got["trees"][name]["rows"]


@pytest.mark.parametrize("name", _names("lowered"))
def test_a_name_without_an_operation_is_open_and_stays_where_it_is(got, name):
    assert _said(got, name) == [["not_established", "no_operation_seen", None]], got["trees"][name]["rows"]


@pytest.mark.parametrize("name", _names("moved/constant"))
def test_the_use_of_a_constant_stands_at_the_operation(got, name):
    _, text, constant, use, _, want = cases.MOVED[name.split("/")[2]]
    assert _said(got, name)[0][:2] == ["mention", "constant"], got["trees"][name]["rows"]
    there = _said(got, name, piece=use)
    assert [r[0] for r in there] == ["use"] and want in there[0][2]
    at = [r[7] for r in got["trees"][name]["rows"] if r[7]]
    assert f"{cases.files()[name][1]}:{cases.at(name, cases.files()[name][1], use)}" in at


def test_the_use_stands_in_the_file_that_offers_the_list(got):
    name = "moved/abroad/go"
    assert _said(got, name)[0][:2] == ["mention", "constant"]
    assert _said(got, name, *cases.ABROAD[2])[0][0] == "use"


def test_the_row_of_a_group_says_what_the_source_says_at_its_place(tmp_path):
    (tmp_path / "s.js").write_text("options.ecdhCurve = 'P-384';\n", encoding="utf-8", newline="\n")
    (tmp_path / "t.js").write_text("show({ group: 'P-384' });\n", encoding="utf-8", newline="\n")
    evidence = scan_directory(tmp_path)["evidence"]
    assert [(r["path"], r["use"], bool(r.get("use_shown_by"))) for r in evidence["tls_groups"]] == [("s.js", "use", True)]
    assert not any(r["use"] == "use" for r in evidence["source_code"] if r["path"] == "t.js")


@pytest.mark.parametrize("name", _names("others"))
def test_hashes_and_ciphers_are_not_asked(got, name):
    said = _said(got, name)
    assert said and all(r[1] != "no_operation_seen" and r[2] is None for r in said), got["trees"][name]["rows"]


@pytest.mark.parametrize("name", cases.HEADS)
def test_the_headline_is_not_calmer(got, name):
    """Rows without proof that could change the answer of a role: `readiness_open` says how many they are and where."""
    _, headline, (role, readiness, could, places) = cases.HEADS[name]
    said = got["heads"][name]["said"]
    part = said[2][role]
    still = part.get("readiness_open") or {}
    assert (said[0], still.get("could_read"), still.get("places", 0)) == (headline, could, places), part
    assert part["pqc_readiness"] in (readiness, "not_established")
    assert not could or "profile.json:2" in still["because"][0]


def test_the_only_rsa_without_proof_never_reads_as_free_of_classical_algorithms(got):
    for name in ("only_rsa_without_proof", "beside_a_kem"):
        assert got["heads"][name]["said"][0] not in ("no_quantum_vulnerable_detected", "pqc_ready", "none_found", "unknown")


def test_the_page_names_the_role_that_is_open(tmp_path):
    from qrp_mcp import whatfirst
    from qrp_mcp.scan import scan_directory
    page = whatfirst.build(scan_directory(cases._tree(tmp_path, cases.HEADS["beside_a_kem"][0])))
    assert "Open for signature: 1 place(s) show no operation" in page and "profile.json:2" in page


def test_the_rust_fixture_is_todays_answer(got):
    """`python tests/_cases_w22.py fixture` writes it."""
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == got
