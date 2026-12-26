"""Rows 1012, 1013, 1014 (25.12.2026): what a CBOM profile check needs from the CBOM.

An outside checker of the PKI Consortium's profiles (pkic/cbom at 2ff95c8b) read the open62541
CBOM of 0.61.0: no lifecycle phase, no place for the subject's type and identifier, and 27 OPC UA
policies with nothing under them. Now the phase is there, the person can name the subject, and a
policy whose source fixes its algorithms links to them, as what it can offer (`protocolProperties.cipherSuites`)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import _cases_1012 as cases
from qrp_mcp import opcua
from qrp_mcp.cyclonedx import build
from qrp_mcp.scan import scan_directory
from qrp_mcp.server import export_cbom

jsonschema = pytest.importorskip("jsonschema")
SCHEMA_DIR = Path(__file__).parent / "schema"


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _validator():
    schema = json.loads((SCHEMA_DIR / "bom-1.6.schema.json").read_text())
    store = {f"http://cyclonedx.org/schema/{name}.SNAPSHOT.schema.json":
             json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text())
             for name in ("spdx", "jsf-0.82")}
    return jsonschema.Draft7Validator(
        schema, resolver=jsonschema.RefResolver.from_schema(schema, store=store))


def _cbom(tmp_path, name: str) -> dict:
    return build(scan_directory(cases.write(tmp_path / name, cases.TREES[name])))


def _protocols(document: dict) -> dict[str, dict]:
    return {c["name"]: c for c in document["components"]
            if (c.get("cryptoProperties") or {}).get("assetType") == "protocol"}


def _props(component: dict) -> dict[str, str]:
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def _uses(document: dict, protocol: str) -> set[str] | None:
    """The names of what the protocol links to; None where the field is absent."""
    names = {c["bom-ref"]: c["name"] for c in document["components"]}
    pp = _protocols(document)[protocol]["cryptoProperties"]["protocolProperties"]
    # The profile of the PKI Consortium reads this field as "in use"; a policy only allows.
    assert "cryptoRefArray" not in pp
    suites = pp.get("cipherSuites")
    return None if suites is None else {names[r] for s in suites for r in s.get("algorithms", [])}


# --- 1013 -----------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(cases.TREES))
def test_1013_every_cbom_says_pre_build_and_is_valid(tmp_path, name):
    document = _cbom(tmp_path, name)
    assert document["metadata"]["lifecycles"] == [{"phase": "pre-build"}]
    assert [e.message for e in _validator().iter_errors(document)] == []


# --- 1012 -----------------------------------------------------------------------------------

EXPECTED = {
    "Basic128Rsa15": {"RSA-PKCS1-1.5-SHA-1", "RSA-PKCS1-1.5", "P-SHA-1", "AES-128-CBC",
                      "HMAC-SHA-1", "SHA1"},
    "Basic256Sha256": {"RSA-PKCS1-1.5-SHA-256", "RSA-OAEP-SHA-1-MGF1-SHA-1", "P-SHA-256",
                       "AES-256-CBC", "HMAC-SHA-256", "SHA1", "SHA-256"},
    "Aes256_Sha256_RsaPss": {"RSA-PSS-SHA-256", "RSA-OAEP-SHA-256-MGF1-SHA-256", "P-SHA-256",
                             "AES-256-CBC", "HMAC-SHA-256", "SHA-256"},
    "ECC_nistP384_AesGcm": {"ECDSA-SHA-384", "ECDHE-secp384r1", "HKDF-SHA-384", "AES-256-GCM",
                            "SHA-384"},
    "ECC_curve25519": {"Ed25519", "X25519", "HKDF-SHA-256", "SHA-256", "ChaCha20-Poly1305",
                       "Poly1305"},
    "PubSub-Aes128-CTR": {"AES-128-CTR", "HMAC-SHA-256", "SHA-256"},
    "None": set(),
}


def test_1012_every_opcua_policy_links_to_its_algorithms(tmp_path):
    assert set(cases.OPCUA) == set(opcua.POLICIES)
    document = _cbom(tmp_path, "opcua")
    for policy in cases.OPCUA:
        uses = _uses(document, f"OPC UA SecurityPolicy {policy}")
        assert uses is not None, policy
        assert bool(uses) == (policy != "None"), policy
        if policy in EXPECTED:
            assert uses == EXPECTED[policy], policy


def test_1012_policy_none_says_so_and_an_unknown_name_claims_nothing(tmp_path):
    none = _protocols(_cbom(tmp_path, "opcua"))["OPC UA SecurityPolicy None"]
    assert none["cryptoProperties"]["protocolProperties"]["cipherSuites"] == [
        {"name": "OPC UA SecurityPolicy None", "algorithms": []}]
    assert _props(none)["qrp:algorithms"] == "none"
    assert "links to nothing" in _props(none)["qrp:linked_by"]
    unknown = _protocols(_cbom(tmp_path, "opcua_unknown"))["OPC UA SecurityPolicy Basic192"]
    assert "cipherSuites" not in unknown["cryptoProperties"]["protocolProperties"]
    assert _props(unknown)["qrp:algorithms"] == "not established"


def test_1012_an_implied_component_is_not_a_finding(tmp_path):
    root = cases.write(tmp_path / "t", cases.TREES["opcua_one"])
    scan = scan_directory(root)
    before = json.dumps(scan, sort_keys=True)
    document = build(scan)
    assert json.dumps(scan, sort_keys=True) == before
    implied = [c for c in document["components"] if c["bom-ref"].startswith("implied:")]
    assert {c["name"] for c in implied} == EXPECTED["Basic128Rsa15"] - {"SHA1"}
    assemblies = set(document["compositions"][0]["assemblies"])
    for c in implied:
        props = _props(c)
        assert props["qrp:basis"] == "implied_by_protocol"
        assert props["qrp:seen_in_source"] == "false"
        assert json.loads(props["qrp:implied_by"]) == ["OPC UA SecurityPolicy Basic128Rsa15"]
        assert "OPC Foundation profile database" in props["qrp:implied_source"]
        assert "evidence" not in c and "qrp:classification" not in props
        assert c["bom-ref"] not in assemblies
    # SHA-1 was seen: the policy's own row names it, so the link goes to that component.
    assert "crypto:sha1" in assemblies


def test_1012_energy_profiles_link_where_the_source_fixes_the_algorithms(tmp_path):
    document = _cbom(tmp_path, "energy")
    assert _uses(document, "DLMS/COSEM security suite 1") == {
        "AES-128-GCM", "ECDSA-P-256", "ECDH-P-256", "SHA-256", "AES-128-KW"}
    assert _uses(document, "ISO 15118-20") == {"ECDSA-secp521r1-SHA-512", "SHA-512", "Ed448"}
    suites = _protocols(document)["IEEE 2030.5"]["cryptoProperties"]["protocolProperties"][
        "cipherSuites"]
    assert [s["name"] for s in suites] == ["TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"]
    assert "implied:aes-128-ccm-8" in suites[0]["algorithms"]
    # No source read here names the algorithms of these two.
    assert _uses(document, "Modbus/TCP Security") is None
    assert _uses(document, "OCPP security profile 2") is None
    assert all(_uses(d, name) is None for d in [_cbom(tmp_path, "energy_mismatch")]
               for name in _protocols(d))


def test_1012_aws_policy_carries_its_suites(tmp_path):
    document = _cbom(tmp_path, "aws")
    pp = _protocols(document)["ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"][
        "cryptoProperties"]["protocolProperties"]
    assert [s["name"] for s in pp["cipherSuites"]] == [
        "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"]          # its hybrid groups
    uses = _uses(document, "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")
    assert {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ECDH"} <= uses
    # The certificate, not the policy, decides the signature.
    assert not {n for n in uses if n.startswith(("ECDSA", "RSA"))}
    assert "RSA-PKCS1-1.5" in _uses(document, "ELBSecurityPolicy-2016-08")
    assert _uses(document, "ELBSecurityPolicy-No-Such-2030-01") is None


def test_1012_aws_table_agrees_with_the_versions_and_key_transport_table():
    from qrp_mcp import aws_tls
    assert set(aws_tls.SUITES) == set(aws_tls.POLICIES)
    for policy, suites in aws_tls.SUITES.items():
        versions, _pq, rsa = aws_tls.POLICIES[policy]
        assert any("_WITH_" not in s for s in suites) == ("TLSv1.3" in versions), policy
        assert any(s.startswith("TLS_RSA_") for s in suites) == rsa, policy
        assert any("_WITH_" in s for s in suites) == (versions != ("TLSv1.3",)), policy


def test_1012_ssh_and_ike_link_to_what_their_own_lines_name(tmp_path):
    document = _cbom(tmp_path, "ssh")
    assert {"Ed25519", "curve25519-sha256 (SSH key exchange offered alone)"} <= _uses(document, "SSH")
    # `Protocol 2` names no algorithm; the KexAlgorithms line below it is another place.
    assert _uses(document, "SSHv2") is None
    ike = _cbom(tmp_path, "ike")
    [name] = _protocols(ike)
    assert "ML-KEM-768" in _uses(ike, name)


def test_1012_a_tls_version_alone_links_to_nothing(tmp_path):
    both = {**cases.TREES["tls_version"], **cases.TREES["opcua_one"]}
    document = build(scan_directory(cases.write(tmp_path / "both", both)))
    assert _uses(document, "OPC UA SecurityPolicy Basic128Rsa15")
    assert _uses(document, "TLSv1.2") is None
    alone = _cbom(tmp_path, "tls_version")
    assert _uses(alone, "TLSv1.2") is None
    assert not [c for c in alone["components"] if c["bom-ref"].startswith("implied:")]


def test_1012_the_rust_tables_are_these(tmp_path):
    root = Path(__file__).parent.parent / "crates" / "qrpscan"
    out = tmp_path / "implied.json"
    subprocess.run([sys.executable, str(root / "tools" / "export_implied.py"), str(out)], check=True)
    assert out.read_text(encoding="utf-8") == (root / "rules" / "implied.json").read_text(
        encoding="utf-8")


def test_the_rust_fixture_is_pythons_answer():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(
        json.dumps(cases.answers()))


# --- 1014 -----------------------------------------------------------------------------------

def _cli(tree: Path, out: Path, *options: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "qrp_mcp.server", "cbom", str(tree), "--out",
                           str(out), *options], capture_output=True, text=True)


def _options(kind, identifier) -> list[str]:
    return ([f"--subject-type={kind}"] if kind is not None else []) + (
        [f"--subject-identifier={identifier}"] if identifier is not None else [])


def test_1014_nothing_new_without_the_options(tmp_path):
    root = cases.write(tmp_path / "tree", cases.TREES["plain"])
    target = export_cbom(str(root))["metadata"]["component"]
    assert set(target) == {"type", "bom-ref", "name"}
    named = export_cbom(str(root), subject_type="product", subject_identifier=cases.PURL)
    assert set(named["metadata"]["component"]) == {*target, "purl", "properties"}


@pytest.mark.parametrize("kind", cases.TYPES)
@pytest.mark.parametrize("identifier", [cases.PURL, cases.TAG])
def test_1014_four_types_by_two_identifiers(tmp_path, kind, identifier):
    root = cases.write(tmp_path / "tree", cases.TREES["plain"])
    out = tmp_path / "c.json"
    run = _cli(root, out, *_options(kind, identifier))
    if (kind == "product") != (identifier == cases.PURL):
        assert run.returncode == 2 and not out.exists()
        assert f"the identifier of a {kind} is a" in run.stderr
        with pytest.raises(ValueError, match="the identifier of a"):
            export_cbom(str(tmp_path / "no-such-tree"), subject_type=kind,
                        subject_identifier=identifier)
        return
    assert run.returncode == 0, run.stderr
    document = json.loads(out.read_text())
    assert [e.message for e in _validator().iter_errors(document)] == []
    target = document["metadata"]["component"]
    props = _props(target)
    assert props["pkic:profile:subjectType"] == kind
    if kind == "product":
        assert target["purl"] == identifier and "pkic:profile:subjectIdentifier" not in props
    else:
        assert props["pkic:profile:subjectIdentifier"] == identifier and "purl" not in target
    assert export_cbom(str(root), subject_type=kind,
                       subject_identifier=identifier)["metadata"]["component"] == target
    # Two documents that say different things do not share a serial number.
    assert document["serialNumber"] != export_cbom(str(root))["serialNumber"]


@pytest.mark.parametrize("kind,identifier", cases.GOOD)
def test_1014_accepted(kind, identifier):
    from qrp_mcp import subject
    assert subject.problem(kind, identifier) is None


@pytest.mark.parametrize("kind,identifier", cases.BAD)
def test_1014_refused(kind, identifier):
    from qrp_mcp import subject
    assert subject.problem(kind, identifier)


@pytest.mark.parametrize("options", [
    ["--subject-identifier", cases.PURL], ["--subject-type", "application"],
    ["--subject-type", "product", "--subject-identifier", "example"]])
def test_1014_refused_before_the_scan(tmp_path, options):
    # The refusal comes first: the tree does not exist and that is not what is said.
    run = _cli(tmp_path / "no-such-tree", tmp_path / "c.json", *options)
    assert run.returncode == 2 and not (tmp_path / "c.json").exists()
    assert "subject" in run.stderr or "identifier of a product" in run.stderr
    assert "not a directory" not in run.stderr and "unrecognized" not in run.stderr
