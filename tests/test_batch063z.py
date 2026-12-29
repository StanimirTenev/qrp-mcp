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
