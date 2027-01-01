"""W25: a public-key operation whose algorithm the file does not name reaches every report, and a Noise protocol name handed
to a call is a key establishment. The shapes and their twins are in _cases_w25.py."""

from __future__ import annotations

import json

import pytest

import _cases_w25 as cases
from qrp_mcp import baseline, closure, cyclonedx, failon, mandates, notjudged, server, whatfirst
from qrp_mcp.scan import scan_directory

UNNAMED = "public-key algorithm not settled by the file"


@pytest.fixture(autouse=True, scope="module")
def python_engine():
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield


@pytest.fixture(scope="module")
def got(tmp_path_factory, python_engine):
    return cases.answers(tmp_path_factory.mktemp("w25"))


def _scan(tmp_path, *names):
    files = {}
    for name in names:
        files |= cases.HEADS[name][0]
    return cases.scan(cases.write(tmp_path / "-".join(names), files))


@pytest.mark.parametrize("name", cases.HEADS)
def test_the_headline_and_the_roles(got, name):
    _, headline, key, signature, undetermined = cases.HEADS[name]
    said = got[name]["head"]
    parts = said["readiness_by_role"]
    assert (said["pqc_readiness"], parts["key_establishment"], parts["signature"], parts.get("undetermined")) == (
        headline, key, signature, undetermined)
    assert parts["roles_differ"] == (len({v for k, v in parts.items() if k != "roles_differ"}) > 1)


def test_the_reason_names_the_place_and_the_operation(got):
    said = got["signs"]["head"]
    why = said["readiness_not_established"]
    assert why["would_read"] == "unknown" and why["places"] == 1
    assert "signs or verifies at S.java:4" in why["because"][0]
    assert why["because"] == said["by_role"]["signature"]["because"]


def test_a_settled_role_keeps_its_answer_and_says_what_is_open(got):
    said = got["beside_rsa"]["head"]
    for held in (said, said["by_role"]["signature"]):
        assert held["pqc_readiness"] == "classical_only"
        assert held["readiness_open"]["places"] == 1 and held["readiness_open"]["could_read"] == "hybrid_partial"
        assert "S.java:4" in held["readiness_open"]["because"][0]


def test_test_code_opens_nothing_beside_the_rest(got):
    assert got["tests_beside_rsa"]["head"]["readiness_open"] is None


@pytest.mark.parametrize("name", cases.NOISE)
def test_a_noise_name(got, name):
    family = cases.NOISE[name][2]
    found = [r for r in got[f"noise/{name}"]["rows"] if r[2] in ("X25519", "X448")]
    assert [(r[2], r[3], r[4]) for r in found] == ([(family, "use", "operation")] if family else [])


def test_the_finding_does_not_say_false(got):
    assert got["signs"]["findings"][0][:3] == [UNNAMED, None, None]
    assert got["rsa"]["findings"][0][1] is True


def test_the_markdown_lists_the_place(tmp_path):
    page = whatfirst.build(_scan(tmp_path, "signs"))
    assert "| Not established | 1 | 0 |" in page
    assert "- `S.java:4` public-key operation, algorithm not named: signs or verifies" in page
    assert "| Signatures | 0 | 0 |" in page


def test_the_markdown_lists_a_line_that_names_only_the_hash(tmp_path):
    page = whatfirst.build(_scan(tmp_path, "only_a_hash_named"))
    assert "| Not established | 1 | 0 |" in page and "`s.rb:3`" in page
    assert "| Not established | 0 | 0 |" in whatfirst.build(_scan(tmp_path, "hash"))


def test_the_markdown_is_the_same_at_every_level(tmp_path):
    root = cases.write(tmp_path / "t", cases.HEADS["signs"][0])
    pages = {whatfirst.build(server._at_level(scan_directory(str(root)), level)) for level in ("full", "masked", "trimmed")}
    assert len(pages) == 1


def test_the_cbom(tmp_path):
    component = next(c for c in cyclonedx.build(_scan(tmp_path, "signs"))["components"] if c["bom-ref"] == "crypto:unknown")
    said = {p["name"]: p["value"] for p in component["properties"]}
    assert component["name"] == "public-key operation, algorithm not named"
    assert component["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    assert said["qrp:quantum_vulnerable"] == "not_established"
    assert json.loads(said["qrp:operations"]) == ["signs or verifies"]
    named = next(c for c in cyclonedx.build(_scan(tmp_path, "rsa"))["components"] if c["name"].startswith("RSA"))
    assert {"name": "qrp:quantum_vulnerable", "value": "true"} in named["properties"]


def test_the_gates_do_not_pass_what_they_could_not_judge(tmp_path):
    from datetime import date
    result = _scan(tmp_path, "signs")
    result["evidence"]["source_code"][0]["baseline_state"] = "new"
    assert failon.apply(result, ["new", "weak"]) is False
    for block in result["fail_on"].values():
        assert block["gate"] == "not_established" and block["not_counted"]["algorithm_not_named"] == 1
        assert "S.java:4" in block["gate_not_established_because"]
    assert mandates.apply(result, ["nist-ir-8547"], date(2026, 12, 31)) is False
    block = result["mandates"]["nist-ir-8547"]
    assert (block["in_scope"], block["not_in_scope"], block["algorithm_not_named"]) == (0, 0, 1)
    assert "S.java:4" in block["gate_not_established_because"]
    assert notjudged.block(result)["algorithms_not_named"]["count"] == 1


def test_the_gates_of_a_named_algorithm_stay(tmp_path):
    result = _scan(tmp_path, "rsa")
    result["evidence"]["source_code"][0]["baseline_state"] = "new"
    assert failon.apply(result, ["new", "weak"]) is True
    assert result["fail_on"]["weak"]["gate"] == "pass" and result["fail_on"]["new"]["gate"] == "fail"
    assert "algorithms_not_named" not in notjudged.block(result)


@pytest.mark.parametrize("line, gate, count", [
    ("return builder.sign(key, hashes.SHA256())", "not_established", 1),
    ("return builder.digest(key, hashes.SHA256())", "pass", 0),                        # no signature
    ("return key.sign(builder, ec.ECDSA(hashes.SHA256()))", "pass", 0)])               # the algorithm is named
def test_the_gates_and_a_signature_with_only_its_hash_named(tmp_path, line, gate, count):
    from datetime import date
    root = cases.write(tmp_path, {"a.py": "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric "
                                          f"import ec\n\n\ndef f(builder, key):\n    {line}\n"})
    result = scan_directory(str(root), symmetric=True)
    assert failon.apply(result, ["weak"]) is False
    weak = result["fail_on"]["weak"]
    assert (weak["gate"], weak["not_counted"]["algorithm_not_named"]) == (gate, count)
    assert ("a.py:6" in weak.get("gate_not_established_because", "")) is bool(count)
    mandates.apply(result, ["nist-ir-8547"], date(2026, 12, 31))
    assert result["mandates"]["nist-ir-8547"]["algorithm_not_named"] == count
    # Row 1171: the curve of the ECDSA key is not shown either, another reason with the same place.
    unnamed = result["mandates"]["nist-ir-8547"].get("gate_not_established_because", "").split("which of the document")[0]
    assert ("a.py:6" in unnamed) is bool(count)
    assert ("algorithms_not_named" in notjudged.block(result)) is bool(count)


def test_a_name_taken_out_of_the_call_is_not_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(closure, "closure_comparability", lambda a, b: {"verdict": "comparable"})
    before = cases.scan(cases.write(tmp_path / "a", {"S.java": cases.RSA_SIGNS}))
    after = cases.scan(cases.write(tmp_path / "b", {"S.java": cases.SIGNS}))
    said = closure.prove_closure(before, after)["closure"]
    assert not said["closed"] and not said["new"]
    assert [c["now_algorithm"] for c in said["changed"]] == [UNNAMED]
    gone = cases.scan(cases.write(tmp_path / "c", {"S.java": "class S {}\n"}))
    assert closure.prove_closure(before, gone)["closure"]["closed"]


def test_the_baseline_knows_the_place(tmp_path):
    assert baseline.family(_scan(tmp_path, "signs")["evidence"]["source_code"][0]) == UNNAMED


def test_the_rust_fixture_is_todays_answer(got):
    """`python tests/_cases_w25.py fixture` writes it."""
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(json.dumps(got))
