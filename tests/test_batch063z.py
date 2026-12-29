"""Batch 0.63.0, task Z: the parts put together. The CBOM counts uses, not names; hashes and ciphers
are in it by default; one server without a group keeps the question open beside one that has it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

SCHEMA_DIR = Path(__file__).parent / "schema"


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _cases():
    import _cases_063z
    return _cases_063z


def _document(tmp_path, name: str, symmetric: bool = False) -> dict:
    from qrp_mcp import cyclonedx
    return cyclonedx.build(_cases().scan(tmp_path, name, symmetric))


def _by_ref(document: dict) -> dict[str, dict]:
    return {c["bom-ref"]: c for c in document["components"]}


def _props(component: dict) -> dict[str, str]:
    return {p["name"].removeprefix("qrp:"): p["value"] for p in component.get("properties", [])}


def _places(component: dict) -> set[str]:
    return {f"{o['location']}:{o['line']}"
            for o in component.get("evidence", {}).get("occurrences", [])}


def test_the_answers_the_rust_test_reads_are_these():
    cases = _cases()
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == cases.answers()


def test_every_cbom_is_valid_with_one_component_per_ref(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    load = lambda n: json.loads((SCHEMA_DIR / f"{n}.schema.json").read_text())  # noqa: E731
    schema = load("bom-1.6")
    store = {f"http://cyclonedx.org/schema/{n}.SNAPSHOT.schema.json": load(n) for n in ("spdx", "jsf-0.82")}
    validator = jsonschema.Draft7Validator(
        schema, resolver=jsonschema.RefResolver.from_schema(schema, store=store))
    for name in _cases().TREES:
        for symmetric in (False, True):
            document = _document(tmp_path, name, symmetric)
            assert [e.message for e in validator.iter_errors(document)] == [], name
            refs = [c["bom-ref"] for c in document["components"]]
            assert len(refs) == len(set(refs)), name


# -- 1: the merge ------------------------------------------------------------------------------------

def test_a_place_of_the_module_has_its_entry_in_every_per_occurrence_list(tmp_path):
    for component in _document(tmp_path, "module", True)["components"]:
        occurrences = component.get("evidence", {}).get("occurrences", [])
        assert not any("_row" in o for o in occurrences)
        if occurrences:
            said = _props(component)
            for name in ("confidence", "evidence_kind", "occurrence_evidence"):
                assert len(json.loads(said[name])) == len(occurrences), (component["name"], name)


# -- 2: a use is an occurrence, a mention is named ---------------------------------------------------

def counts(result: dict, document: dict) -> dict[str, int]:
    """The rows of source code and infrastructure, and where the CBOM has them: a component of an
    algorithm the scan classified (`qrp:classification`) holds each as an occurrence or named."""
    held = [c for c in document["components"] if "classification" in _props(c)]
    return {"rows": len(result["evidence"]["source_code"]) + len(result["evidence"]["iac"]),
            "occurrences": sum(len(c.get("evidence", {}).get("occurrences", [])) for c in held),
            # The document's own: a family with nothing but comments and bans has no component.
            "named": sum(int(_props(c).get("named_not_used:count", 0)) for c in [*held, document]),
            "ec_on_a_key_line": sum(int(p["value"]) for p in document["properties"]
                                    if p["name"] == "qrp:evidence:ec_rows_on_a_key_line")}


def test_no_row_leaves_the_document_without_a_trace(tmp_path):
    from qrp_mcp import cyclonedx
    import _cases_063v
    for cases in (_cases(), _cases_063v):
        for name, files in cases.TREES.items():
            from qrp_mcp.scan import scan_directory
            result = scan_directory(cases.write(tmp_path / cases.__name__ / name, files))
            n = counts(result, cyclonedx.build(result))
            assert n["rows"] == n["occurrences"] + n["named"] + n["ec_on_a_key_line"], (name, n)


def _named(component: dict) -> list[tuple]:
    return [(x["location"], x["line"], x["rule"], x["use_reason"])
            for x in json.loads(_props(component).get("named_not_used", "[]"))]


def test_a_mention_is_named_and_the_same_word_in_use_is_an_occurrence(tmp_path):
    found = _by_ref(_document(tmp_path, "many_names"))["crypto:x25519"]
    assert _places(found) == {"a.js:72"}                                # the control
    assert _named(found)[0] == ("a.js", 1, "mention", "comparison")
    # The list is bounded, its count is whole.
    assert len(_named(found)) == 50 and _props(found)["named_not_used:count"] == "70"


def test_a_component_of_mentions_stays_without_evidence(tmp_path):
    found = _by_ref(_document(tmp_path, "use_and_mention"))
    for ref, at in (("crypto:ml-kem-768", ("b.py", 3)), ("crypto:x25519", ("a.js", 5))):
        assert "evidence" not in found[ref]
        assert _named(found[ref]) == [(*at, "mention", "comparison")]
        assert not {"confidence", "occurrence_evidence"} & set(_props(found[ref]))
    assert _places(found["crypto:rsa-2048"]) == {"a.js:3"}              # the control
    hybrid = _by_ref(_document(tmp_path, "hybrid_only_named"))
    assert "evidence" not in hybrid["hybrid:x25519mlkem768"]
    # The TLS version pinned beside it is not said to support what is only compared.
    [tls] = [c for r, c in hybrid.items() if r.startswith("protocol:")]
    assert "X25519MLKEM768" not in json.dumps(tls)


def test_a_line_switched_off_and_an_unused_constant_are_named(tmp_path):
    off = _by_ref(_document(tmp_path, "switched_off"))
    assert _named(off["crypto:rsa-1024"]) == [("a.c", 4, "build_off", "operation")]
    assert _places(off["crypto:rsa-2048"]) == {"a.c:6"}                 # the control
    constants = _by_ref(_document(tmp_path, "constants"))
    assert _named(constants["crypto:eddsa"]) == [("pkcs11.h", 1, "unused_constant", "not_settled")]
    # Given to an operation, whether it is a use is not established: an occurrence that says so.
    [place] = constants["crypto:rsa"]["evidence"]["occurrences"]
    assert (place["location"], place["line"]) == ("a.c", 3)
    assert place["additionalContext"].startswith("[use: not_established] ")
    [said] = json.loads(_props(constants["crypto:rsa"])["occurrence_evidence"])
    assert (said["use"], said["use_reason"]) == ("not_established", "table")


def test_a_forbidden_version_is_named_and_an_enabled_one_is_an_occurrence(tmp_path):
    found = {c["name"]: c for c in _document(tmp_path, "forbidden_protocol")["components"]
             if c["bom-ref"].startswith("protocol:") and "httpd" in json.dumps(c)}
    assert "evidence" not in found["SSLv3 (forbidden)"]
    assert _named(found["SSLv3 (forbidden)"]) == [("httpd.conf", 2, "ban", "ban")]
    assert _places(found["TLSv1.2"]) == {"httpd.conf:2"}                # the control


def test_a_scan_without_the_field_is_read_as_before(tmp_path):
    from qrp_mcp import cyclonedx
    result = _cases().scan(tmp_path, "use_and_mention")
    for rows in result["evidence"].values():
        for row in rows:
            row.pop("use", None)
            row.pop("use_reason", None)
    assert _places(_by_ref(cyclonedx.build(result))["crypto:x25519"]) == {"a.js:5"}
