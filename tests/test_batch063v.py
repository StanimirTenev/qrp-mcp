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
    # Row 1031: the import only names the family, so its place is named and is no occurrence.
    assert "evidence" not in family
    assert [(x["location"], x["line"]) for x in _list(family, "named_not_used")] == [("a.js", 1)]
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


# --- 1027 -----------------------------------------------------------------------------------

def _protocols(tmp_path, name: str) -> dict[str, dict]:
    return {c["name"]: c for c in _by_ref(tmp_path, name).values()
            if (c.get("cryptoProperties") or {}).get("assetType") == "protocol"}


def _supported(protocol: dict, what: str) -> list[str]:
    return [p["value"] for p in protocol["properties"]
            if p["name"] == f"pkic:profile:{what}Supported"]


def _entry(protocol: dict) -> list[str] | None:
    """The refs under the protocol's own name in `cipherSuites`."""
    pp = protocol["cryptoProperties"]["protocolProperties"]
    assert "cryptoRefArray" not in pp
    return next((s["algorithms"] for s in pp.get("cipherSuites", [])
                 if s["name"] == protocol["name"]), None)


def test_1027_configured_groups_are_supported_and_not_in_use(tmp_path):
    found = _protocols(tmp_path, "tls_groups")
    tls13, tls12 = found["TLSv1.3"], found["TLSv1.2"]
    # By IANA's names, one per group whatever the file calls it.
    classical = ["x25519", "secp256r1", "brainpoolP384r1", "ffdhe2048"]
    assert _supported(tls13, "keyExchange") == ["X25519MLKEM768", *classical]
    assert _supported(tls12, "keyExchange") == classical
    assert _entry(tls13)[0] == "hybrid:x25519mlkem768"
    assert "tls-group:x25519-offered-alone" in _entry(tls12)
    # Control: a suite keeps its own entry, and its links say nothing about a group.
    assert [s["name"] for s in tls12["cryptoProperties"]["protocolProperties"]["cipherSuites"]] == [
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLSv1.2"]


def test_1027_the_same_from_code_and_nothing_where_no_group_is_set(tmp_path):
    [go] = _protocols(tmp_path, "tls_go").values()
    assert _supported(go, "keyExchange") == ["X25519MLKEM768", "secp256r1"]
    [plain] = _protocols(tmp_path, "tls_no_group").values()
    assert _entry(plain) is None and _supported(plain, "keyExchange") == []


def test_1027_the_iana_names():
    from qrp_mcp.assets import CLASSICAL_GROUPS
    from qrp_mcp.cyclonedx import _iana_group
    # tls-parameters-8, the registry's own spelling.
    registry = {"x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "brainpoolP256r1",
                "brainpoolP384r1", "brainpoolP512r1", "brainpoolP256r1tls13",
                "brainpoolP384r1tls13", "brainpoolP512r1tls13", "curveSM2", "sect571r1",
                "secp256k1", "secp224r1", "ffdhe2048", "ffdhe8192", "GC256A", "GC512C"}
    names = {_iana_group(g) for g in CLASSICAL_GROUPS}
    assert registry <= names
    assert {n for n in names if n not in registry} <= {
        *(f"sect{n}" for n in ("163k1", "163r1", "163r2", "193r1", "193r2", "233k1", "233r1",
                               "239k1", "283k1", "283r1", "409k1", "409r1", "571k1")),
        *(f"secp{n}" for n in ("160k1", "160r1", "160r2", "192k1", "192r1", "224k1")),
        "ffdhe3072", "ffdhe4096", "ffdhe6144", "GC256B", "GC256C", "GC256D", "GC512A", "GC512B"}
    assert _iana_group("SSL_GROUP_SECP384R1") == "secp384r1"
    assert _iana_group("CurveP521") == "secp521r1"
    assert _iana_group("some-curve") == "some-curve"         # never a guess


# --- 1028 -----------------------------------------------------------------------------------

WITHOUT_AGREEMENT = {"Basic128Rsa15": "RSA-PKCS1-1.5", "Basic256": "RSA-OAEP-SHA-1-MGF1-SHA-1",
                     "Basic256Sha256": "RSA-OAEP-SHA-1-MGF1-SHA-1",
                     "Aes128_Sha256_RsaOaep": "RSA-OAEP-SHA-1-MGF1-SHA-1",
                     "Aes256_Sha256_RsaPss": "RSA-OAEP-SHA-256-MGF1-SHA-256"}


def test_1028_opcua_policies_declare_what_they_support(tmp_path):
    found = {name.removeprefix("OPC UA SecurityPolicy "): c
             for name, c in _protocols(tmp_path, "opcua").items()}
    assert len(found) == 30
    names = {ref: c["name"] for ref, c in _by_ref(tmp_path / "again", "opcua").items()}
    for policy, protocol in found.items():
        exchange, signs = (_supported(protocol, w) for w in ("keyExchange", "authentication"))
        assert {"name": "pkic:profile:protocol", "value": "OPC UA"} in protocol["properties"]
        # Each name is that of an algorithm the policy links to.
        assert {*exchange, *signs} <= {names[r] for r in _entry(protocol)}, policy
        if policy == "None" or policy.startswith("PubSub-"):
            assert exchange == signs == [], policy
        else:
            assert len(exchange) == len(signs) == 1, policy
        if policy in WITHOUT_AGREEMENT:
            assert exchange == [WITHOUT_AGREEMENT[policy]]
        elif exchange:
            assert exchange[0].startswith(("ECDHE-", "X25519", "X448", "FFDHE")), policy


def test_1028_an_unknown_policy_supports_nothing_known(tmp_path):
    [unknown] = _protocols(tmp_path, "opcua_unknown").values()
    assert _supported(unknown, "keyExchange") == _supported(unknown, "authentication") == []


def test_1028_ssh_and_ike_by_the_name_the_line_offers(tmp_path):
    [plain] = [c for n, c in _protocols(tmp_path, "ssh").items() if n == "SSH"]
    assert _supported(plain, "keyExchange") == ["curve25519-sha256"]
    assert _supported(plain, "authentication") == ["Ed25519"]
    [hybrid] = _protocols(tmp_path, "ssh_hybrid").values()
    # The hybrid once, not its halves; the group the third line removes is not offered.
    assert _supported(hybrid, "keyExchange") == ["mlkem768x25519-sha256",
                                                 "diffie-hellman-group14-sha256"]
    assert _supported(hybrid, "authentication") == ["ECDSA-P-256", "RSA"]
    [ike] = _protocols(tmp_path, "ike").values()
    assert _supported(ike, "keyExchange") == ["ecp384-ke1_mlkem768"]
    # Control: a line that names no algorithm supports none.
    [bare] = [c for n, c in _protocols(tmp_path, "ssh_no_algorithm").items() if n == "SSHv2"]
    assert _supported(bare, "keyExchange") == [] and _entry(bare) is None


def test_1028_other_policies(tmp_path):
    energy = _protocols(tmp_path, "energy")
    suite = energy["DLMS/COSEM security suite 1"]
    assert _supported(suite, "keyExchange") == ["ECDH-P-256"]
    assert _supported(suite, "authentication") == ["ECDSA-P-256"]
    assert _supported(energy["DLMS/COSEM security suite 0"], "keyExchange") == []
    # A TLS policy: its groups only; ECDHE is no group and the certificate decides who signs.
    aws = _protocols(tmp_path, "aws")
    assert _supported(aws["ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"], "keyExchange") == [
        "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
    old = aws["ELBSecurityPolicy-2016-08"]
    assert _supported(old, "keyExchange") == _supported(old, "authentication") == []


# --- 1030 -----------------------------------------------------------------------------------

def _contexts(component: dict) -> dict[str, str]:
    return {f"{o['location']}:{o['line']}": o.get("additionalContext", "")
            for o in component["evidence"]["occurrences"]}


def test_1030_a_line_switched_off_says_so_and_a_removal_is_no_occurrence(tmp_path):
    key = _by_ref(tmp_path, "switched_off")["crypto:ed25519"]
    said = _contexts(key)
    # The three lines of the header name a switch, `#undef` among them: named with the reason
    # (row 1031), and the call is the only occurrence.
    assert set(said) == {"key.c:2"}
    assert [(x["line"], x["use_reason"]) for x in _list(key, "named_not_used")] == [
        (1, "build"), (2, "ban"), (3, "constant")]
    # Control: the call is plain code.
    assert not said["key.c:2"].startswith("[")
    assert _list(key, "occurrence_evidence")[-1] == {
        "evidence_kind": "call", "build_state": "active", "use": "use",
        "use_reason": "argument_of_an_operation"}


def test_1030_a_hybrid_says_what_its_place_says(tmp_path):
    found = _by_ref(tmp_path, "hybrid_left_out")
    for ref in ("hybrid:x25519mlkem768", "crypto:ml-kem-768", "crypto:x25519"):
        assert "evidence" not in found[ref], ref
        assert [(x["line"], x["rule"]) for x in _list(found[ref], "named_not_used")] == [
            (4, "build_off")], ref


def test_1030_available_is_not_ready_in_the_cbom_too(tmp_path):
    offered = _by_ref(tmp_path, "only_offered")["crypto:ml-kem-768"]
    assert "only offered" in _props(offered)["available_not_ready"]
    assert "evidence" not in offered
    assert [(x["location"], x["rule"]) for x in _list(offered, "named_not_used")] == [
        ("kem.h", "mention")]
    used = _by_ref(tmp_path, "node_and_go")["crypto:ml-kem-768"]       # control
    assert "available_not_ready" not in _props(used)
    # A group offered alone is another sense of the word, and no tag.
    group = _by_ref(tmp_path, "tls_groups")["tls-group:x25519-offered-alone"]
    assert not any(c.startswith("[") for c in _contexts(group).values())


def test_1030_test_code_is_said_of_every_kind_of_component(tmp_path):
    found = _by_ref(tmp_path, "test_places")
    seen = set()
    for component in found.values():
        places = _contexts(component) if component.get("evidence") else {}
        if component["type"] == "file" or not places:
            continue
        for place, context in places.items():
            assert context.startswith("[test]") == place.startswith("tests/"), context
        only_tests = all(place.startswith("tests/") for place in places)
        assert (component.get("scope") == "excluded") == only_tests, component["bom-ref"]
        seen.add((component["bom-ref"].split(":")[0], only_tests))
    assert seen >= {(kind, tests) for kind in ("protocol", "dependency", "private-key")
                    for tests in (True, False)}


def test_1030_a_key_in_a_template_and_a_choice_not_settled(tmp_path):
    [key] = [c for r, c in _by_ref(tmp_path, "key_in_a_template").items()
             if r.startswith("private-key:")]
    assert all(c.startswith("[template] ") for c in _contexts(key).values())
    [choice] = [c for c in _by_ref(tmp_path, "not_settled").values() if c["bom-ref"] == "crypto:unknown"]
    assert _list(choice, "occurrence_evidence")[0]["possible_algorithms"] == ["RSA", "EC"]


def test_1030_every_occurrence_carries_its_evidence(tmp_path):
    for name in _cases().TREES:
        for component in _by_ref(tmp_path, name).values():
            places = component.get("evidence", {}).get("occurrences", [])
            assert not any("_row" in o for o in places)
            if places:
                said = _list(component, "occurrence_evidence")
                assert len(said) == len(places), (name, component["bom-ref"])
                assert all(x["evidence_kind"] for x in said)
                assert [x["evidence_kind"] for x in said] == _list(component, "evidence_kind")
                assert not {"comment", "ban"} & {x.get("evidence_kind") for x in said}


def test_1030_the_rust_table_is_this_one():
    from qrp_mcp.cyclonedx import _IANA_GROUPS, _OCCURRENCE_FIELDS
    rules = json.loads((Path(__file__).parent.parent / "crates" / "qrpscan" / "rules" /
                        "pki.json").read_text(encoding="utf-8"))["cbom"]
    assert rules["occurrence_fields"] == json.loads(json.dumps(_OCCURRENCE_FIELDS))
    assert rules["tls_groups"]["iana"] == _IANA_GROUPS


# --- identity of a component ----------------------------------------------------------------

def test_a_hybrid_depends_on_the_parameter_set_it_names(tmp_path):
    document = _cases().document(tmp_path, "hybrid_beside_the_family")
    assert "crypto:ml-kem" in {c["bom-ref"] for c in document["components"]}
    [link] = document["dependencies"]
    assert link["dependsOn"] == ["crypto:ml-kem-768", "crypto:x25519"]


def test_a_certificates_key_points_at_its_own_size(tmp_path):
    found = _by_ref(tmp_path, "certificate_beside_the_family")
    [certificate] = [c for r, c in found.items() if r.startswith("certificate:")]
    material = certificate["components"][0]["cryptoProperties"]["relatedCryptoMaterialProperties"]
    ref = material["algorithmRef"]
    assert ref.split("-")[0] in found                         # the family's own is there too
    assert "ca.crt:1" in _places(found[ref]) and "ca.crt:1" not in _places(found[ref.split("-")[0]])
