"""Batch 0.63.0, task R, point 1 (the PKI Consortium's checker, 29.12.2026): SHA-256, SHA-384 and
ChaCha20-Poly1305 stood twice in the CBOM of open62541, `crypto:...` seen in the source and `implied:...`
fixed by an OPC UA policy. An algorithm the scan saw has one component; the policies link to it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import _cases_063r as cases

SCHEMA_DIR = Path(__file__).parent / "schema"


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _props(component: dict) -> dict[str, str]:
    return {p["name"].removeprefix("qrp:"): p["value"] for p in component.get("properties", [])}


def _linked(document: dict) -> set[str]:
    return {r for c in document["components"]
            for s in ((c.get("cryptoProperties") or {}).get("protocolProperties") or {}).get("cipherSuites", [])
            for r in s.get("algorithms", [])}


@pytest.mark.parametrize("name,seen", [
    ("opcua_and_hashes", {"sha-256": "SHA-256", "sha-384": "SHA-384", "chacha20-poly1305": "ChaCha20-Poly1305"}),
    ("energy_and_hashes", {"sha-512": "SHA-512"}), ("aws_and_hashes", {"sha-256": "SHA-256", "sha-384": "SHA-384"})])
def test_an_algorithm_seen_is_one_component(tmp_path, name, seen):
    document = cases.document(tmp_path, name)
    by_ref = {c["bom-ref"]: c for c in document["components"]}
    for slug, algorithm in seen.items():
        assert f"implied:{slug}" not in by_ref
        own = by_ref[f"crypto:{slug}"]
        assert own["name"] == algorithm and own["bom-ref"] in _linked(document)
        assert json.loads(_props(own)["implied_by"]) and _props(own)["implied_source"]
        # Seen: neither the mark of an implied one, nor a place the policy put there.
        assert "basis" not in _props(own) and "seen_in_source" not in _props(own)
        assert {o["location"] for o in own["evidence"]["occurrences"]} <= {"a.py", "b.py"}
        assert own["bom-ref"] in document["compositions"][0]["assemblies"]
    names = [(c["name"], json.dumps(c["cryptoProperties"]["algorithmProperties"], sort_keys=True))
             for c in document["components"]
             if (c.get("cryptoProperties") or {}).get("assetType") == "algorithm"]
    assert len(names) == len(set(names))
    assert _linked(document) <= set(by_ref)


def test_a_real_difference_stays_apart(tmp_path):
    by_ref = {c["bom-ref"]: c for c in cases.document(tmp_path, "opcua_and_aes")["components"]}
    assert {"crypto:aes-gcm", "implied:aes-256-cbc"} <= set(by_ref)
    assert "implied_by" not in _props(by_ref["crypto:aes-gcm"])
    # The code's HMAC is with SHA-256 and has that name now: one component with the policy's.
    assert "implied:hmac-sha-256" not in by_ref and "implied_by" in _props(by_ref["crypto:hmac-sha-256"])


def test_what_is_only_implied_is_marked_and_what_no_policy_names_is_not(tmp_path):
    alone = {c["bom-ref"]: c for c in cases.document(tmp_path, "opcua_alone")["components"]}
    assert "crypto:sha-256" not in alone
    assert _props(alone["implied:sha-256"])["seen_in_source"] == "false"
    seen = {c["bom-ref"]: c for c in cases.document(tmp_path, "hashes_alone")["components"]}
    assert "implied_by" not in _props(seen["crypto:sha-256"])


def test_every_cbom_is_valid(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((SCHEMA_DIR / "bom-1.6.schema.json").read_text())
    store = {f"http://cyclonedx.org/schema/{name}.SNAPSHOT.schema.json":
             json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text()) for name in ("spdx", "jsf-0.82")}
    validator = jsonschema.Draft7Validator(
        schema, resolver=jsonschema.RefResolver.from_schema(schema, store=store))
    for name in cases.TREES:
        assert [e.message for e in validator.iter_errors(cases.document(tmp_path, name))] == [], name


def test_the_rust_fixture_is_pythons_answer():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(json.dumps(cases.answers()))
