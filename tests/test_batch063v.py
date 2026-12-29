"""Batch 0.63.0, task V (rows 1043, 1027, 1028, 1030): the CBOM says only what the scan knows.

Row 1043 (outside report, 27.12.2026): ML-KEM-768 of a Node file carried `qrp:providers` "Go
standard library" and `qrp:standalone_pqc` `pqc4.go:3`, read from the ML-KEM-1024 of a Go file
scanned with it. What a finding says of its rows -- provider, place, use -- is now said by each
variant from its own rows; the classification is still the family's."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

jsonschema = pytest.importorskip("jsonschema")
SCHEMA_DIR = Path(__file__).parent / "schema"


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _cases():
    import _cases_063v
    return _cases_063v


def _by_ref(tmp_path, name: str) -> dict[str, dict]:
    return {c["bom-ref"]: c for c in _cases().document(tmp_path, name)["components"]}


def _props(component: dict) -> dict[str, str]:
    return {p["name"].removeprefix("qrp:"): p["value"] for p in component.get("properties", [])}


def _list(component: dict, name: str):
    said = _props(component).get(name)
    return None if said is None else json.loads(said)


def _places(component: dict) -> set[str]:
    return {f"{o['location']}:{o['line']}"
            for o in component.get("evidence", {}).get("occurrences", [])}


def test_every_cbom_is_valid_with_one_component_per_ref(tmp_path):
    schema = json.loads((SCHEMA_DIR / "bom-1.6.schema.json").read_text())
    store = {f"http://cyclonedx.org/schema/{name}.SNAPSHOT.schema.json":
             json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text())
             for name in ("spdx", "jsf-0.82")}
    validator = jsonschema.Draft7Validator(
        schema, resolver=jsonschema.RefResolver.from_schema(schema, store=store))
    for name in _cases().TREES:
        document = _cases().document(tmp_path, name)
        assert [e.message for e in validator.iter_errors(document)] == [], name
        refs = [c["bom-ref"] for c in document["components"]]
        assert len(refs) == len(set(refs)), name


def test_the_rust_fixture_is_pythons_answer():
    cases = _cases()
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(
        json.dumps(cases.answers()))


# --- 1043 -----------------------------------------------------------------------------------

@pytest.mark.parametrize("name,go", [("node_and_go", "pqc4.go:3"), ("go_and_node", "a.go:3")])
def test_1043_a_provider_and_a_place_stay_with_their_variant(tmp_path, name, go):
    found = _by_ref(tmp_path, name)
    node = found["crypto:ml-kem-768"]
    assert "providers" not in _props(node) and "standalone_pqc" not in _props(node)
    assert "provider_validation" not in _props(node)
    assert _props(node)["classification"] == "pqc_ready"      # the family's, inherited
    # Control: the variant whose row says it.
    assert _list(found["crypto:ml-kem-1024"], "providers") == ["Go standard library"]
    assert _list(found["crypto:ml-kem-1024"], "standalone_pqc") == [go]


def test_1043_two_variants_in_one_file_and_two_providers_of_one(tmp_path):
    found = _by_ref(tmp_path, "one_file_two_variants")
    assert _list(found["crypto:ml-kem-1024"], "standalone_pqc") == ["a.go:3"]
    assert _list(found["crypto:ml-kem-768"], "standalone_pqc") == ["a.go:4"]
    assert all(_list(found[f"crypto:ml-kem-{n}"], "providers") == ["Go standard library"]
               for n in (768, 1024))
    both = _by_ref(tmp_path, "one_variant_two_providers")["crypto:ml-kem-768"]
    assert _list(both, "providers") == ["Go standard library", "pqcrypto"]


def test_1043_a_pinned_version_stays_with_its_provider(tmp_path):
    found = _by_ref(tmp_path, "rsa_sizes")
    assert _list(found["crypto:rsa-2048"], "provider_pins") == {
        "pyca/cryptography": "47.0.0 (requirements.txt:1)"}
    assert not {"providers", "provider_pins"} & set(_props(found["crypto:rsa-4096"]))


def test_1043_the_familys_own_component_does_not_speak_for_a_variant(tmp_path):
    found = _by_ref(tmp_path, "beside_the_family")
    family = found["crypto:ml-kem"]
    assert _places(family) == {"a.js:1"}
    assert "providers" not in _props(family) and "standalone_pqc" not in _props(family)
    assert _list(found["crypto:ml-kem-1024"], "providers") == ["Go standard library"]


def test_1043_a_fallback_names_the_place_of_its_curve(tmp_path):
    found = _by_ref(tmp_path, "fallback_by_curve")
    assert _list(found["crypto:ecdh-p-256"], "fallback_beside_hybrid") == ["a.conf:1"]
    assert _list(found["crypto:ecdh-p-384"], "fallback_beside_hybrid") == ["b.conf:1"]


def test_1043_a_mention_goes_to_the_variant_it_names(tmp_path):
    found = _by_ref(tmp_path, "named_and_not_used")
    named = {ref: [(f"{x['location']}:{x['line']}", x.get("names"))
                   for x in _list(found[ref], "named_not_used")]
             for ref in ("crypto:ml-kem-768", "crypto:ml-kem-1024")}
    assert ("b.js:3", None) in named["crypto:ml-kem-768"]
    assert "b.js:3" not in [place for place, _ in named["crypto:ml-kem-1024"]]
    # A row that names no variant stands on one of them, and says that it names the family.
    assert [p for n in named.values() for p in n if p[0] == "a.go:5"] == [("a.go:5", "ML-KEM")]


def test_1043_test_code_is_said_of_the_component_it_is_true_of(tmp_path):
    found = _by_ref(tmp_path, "test_code_beside")
    assert _places(found["crypto:rsa"]) == {"tests/test_a.py:2"}
    assert found["crypto:rsa"].get("scope") == "excluded"
    assert "scope" not in found["crypto:rsa-2048"]            # control
