"""Task F (0.63.0): the verdict rests on what is used, not on a word that looks like an algorithm. The trees are in
_cases_063f.py; the Rust twin reads the same trees and Python's answers from crates/qrpscan/tests/fixtures/f_trees.json."""

from __future__ import annotations

import json

import pytest

import _cases_063f as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.answers(tmp_path_factory.mktemp("f"))


@pytest.mark.parametrize("name", cases.codes())
def test_a_code_of_a_place_is_no_algorithm_and_a_choice_is_one(got, name):
    found = {family for family, _ in got[name]["findings"]}
    want = cases.trees()[name][1]
    assert want <= found if want else not found, got[name]["rows"]


@pytest.mark.parametrize("name", cases.headlines())
def test_the_headline_is_of_what_is_used(got, name):
    _, headline, named = cases.headlines()[name]
    summary = got[name]["summary"]
    assert summary["pqc_readiness"] == headline, got[name]["rows"]
    because = (summary["readiness_not_established"] or {}).get("because") or []
    said = {b.split(" ", 1)[0] for b in because if "no row settles that it is used" in b}
    assert said == named, because
    # The parts say no more than the headline.
    parts = {v for k, v in summary["readiness_by_role"].items() if k != "roles_differ"}
    if headline in ("not_established", "unknown", "pqc_ready", "no_quantum_vulnerable_detected"):
        assert not parts & {"classical_only", "hybrid_partial"}, summary["by_role"]


@pytest.mark.parametrize("name", cases.uses())
def test_what_the_headline_rests_on_is_read_as_a_use(got, name):
    _, family, wanted = cases.uses()[name]
    said = {r[5] for group in got[name]["rows"].values() for r in group if r[2] == family}
    if wanted == "none":
        assert not said, got[name]["rows"]
    elif wanted == "use":
        assert "use" in said, got[name]["rows"]
    else:
        assert "use" not in said and (wanted == "other" or wanted in said), got[name]["rows"]


@pytest.mark.parametrize("name", cases.judges())
def test_what_the_judges_found(got, name):
    said: dict[str, set[str]] = {}
    for row in [r[2:3] + r[5:6] for group in got[name]["rows"].values() for r in group] + [r[2:4] for r in got[name]["symmetric"]]:
        said.setdefault(row[0], set()).add(row[1])
    for family, wanted in cases.judges()[name][1].items():
        here = said.get(family, set())
        assert (wanted in here if wanted in ("use", "not_established") else not here if wanted == "none" else here and "use" not in here), said


def test_a_list_that_is_cut_says_so(got):
    cut = [(name, prop) for name, prop, _ in got["judges/a_long_list.py"]["cut"]]
    assert ("MD5", "qrp:not_established:not_listed") in cut
    assert got["judges/a_long_list.py"]["cut"][0][2].startswith("6 of 56 places are not in qrp:not_established")
    assert not any(said["cut"] for name, said in got.items() if name != "judges/a_long_list.py")


@pytest.mark.parametrize("name", cases.opens())
def test_classical_only_says_which_post_quantum_family_is_open(got, name):
    _, headline, could, named = cases.opens()[name]
    summary = got[name]["summary"]
    assert summary["pqc_readiness"] == headline, got[name]["rows"]
    still = summary["readiness_open"]
    assert (still or {}).get("could_read") == could
    assert {b.split(" ", 1)[0] for b in (still or {}).get("because", [])} == named


def test_the_page_and_the_cbom_say_what_is_open(tmp_path):
    from qrp_mcp import cyclonedx, whatfirst
    from qrp_mcp.scan import scan_directory
    for name in ("open/a_returned_name.ts", "open/no_doubt.py"):
        folder = tmp_path / name.rsplit("/", 1)[1]
        folder.mkdir()
        for path, text in cases.opens()[name][0].items():
            (folder / path).write_text(text, encoding="utf-8")
        result = scan_directory(folder)
        said = "ML-DSA is named at m.ts:3, and no row settles that it is used"
        props = {p["name"]: p["value"] for p in cyclonedx.build(result)["metadata"]["properties"]}
        page = whatfirst.build(result).split("## ")[0]
        assert (f"Open: it could read `hybrid_partial`. {said}." in page) == (name != "open/no_doubt.py")
        assert (said in props.get("qrp:summary:readiness_open", "")) == (name != "open/no_doubt.py")


def test_each_finding_says_how_many_of_its_rows_are_a_use(got):
    for name, said in got.items():
        rows = [r for group in said["rows"].values() for r in group]
        for family, counts in said["findings"]:
            assert set(counts) == {"use", "mention", "not_established"}, (name, family)
        for family, counts in said["findings"]:
            of_it = [r[5] for r in rows if r[2] == family]
            if of_it and not {"tls_groups", "embedded_keys"} & set(said["rows"]):
                assert counts == {u: of_it.count(u) for u in counts}, (name, family)
    assert dict(map(tuple, ((f, c["use"]) for f, c in got["head/one_use_among_many_names.py"]["findings"])))["RSA"] >= 1


def test_the_rust_fixture_holds_todays_answers(got):
    want = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert {n: t["files"] for n, t in want.items()} == {n: t[0] for n, t in cases.trees().items()}
    assert {n: t["want"] for n, t in want.items()} == got


def test_the_gates_count_as_before_and_the_doubt_is_said(tmp_path):
    """Point 3. A row whose use is not established is dated and counted as it was; the headline names the same family.
    A mention is still dated by a mandate and never counted by --fail-on: the one place where a gate can fail beside a
    headline that says nothing. The label of the row says why."""
    from datetime import date

    from qrp_mcp import failon, mandates
    from qrp_mcp.scan import scan_directory
    for name, text, headline, used in (("doubt", cases._WORKFLOW, "not_established", "not_established"),
                                       ("mention", cases._COMPARED.replace("RSA", "ssh-rsa"), "unknown", "mention")):
        folder = tmp_path / name / ".github/workflows"
        folder.mkdir(parents=True)
        (folder / ("release.yml" if name == "doubt" else "a.py")).write_text(text, encoding="utf-8")
        result = scan_directory(tmp_path / name)
        assert result["summary"]["pqc_readiness"] == headline
        assert mandates.apply(result, ["nist-ir-8547"], date(2030, 1, 1), 120)
        assert result["mandates"]["nist-ir-8547"]["in_scope"] == 1
        [row] = [r for r in result["evidence"]["source_code"] if r.get("mandates")]
        assert row["use"] == used
        assert not failon.apply(result, ["weak"])
