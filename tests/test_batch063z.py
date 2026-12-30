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
            "not_established": sum(int(_props(c).get("not_established:count", 0)) for c in held),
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
            assert n["rows"] == (n["occurrences"] + n["named"] + n["not_established"]
                                 + n["ec_on_a_key_line"]), (name, n)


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
    # Given to an operation, whether it is a use is not established: an occurrence that says so. The constant
    # itself is read in a.c, so it is no longer named as unused.
    places = constants["crypto:rsa"]["evidence"]["occurrences"]
    assert [(p["location"], p["line"]) for p in places] == [("a.c", 3), ("pkcs11.h", 2)]
    assert all("[use: not_established] " in p["additionalContext"] for p in places)
    said = json.loads(_props(constants["crypto:rsa"])["occurrence_evidence"])
    assert [(s["use"], s["use_reason"]) for s in said] == [("not_established", "table"), ("not_established", "consumer_not_seen")]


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


# -- 3: hashes and ciphers on by default ---------------------------------------------------------------

def _run(tmp_path, command: str, tree: Path, *options: str):
    from qrp_mcp import server
    out = tmp_path / "out"
    code = server.scan_to_file([str(tree), "--out", str(out), *options], cbom=command == "cbom")
    text = out.read_text(encoding="utf-8")
    return code, text if "markdown" in options else json.loads(text)


def _still(document: dict) -> dict:
    """Without the moment of the run and what the section says of itself."""
    return {k: v for k, v in document.items() if k not in ("symmetric", "coverage")}


def test_the_section_is_there_unless_switched_off(tmp_path):
    from qrp_mcp import server
    tree = _cases().write(tmp_path / "t", _cases().TREES["module"])
    _, on = _run(tmp_path, "scan", tree)
    _, said = _run(tmp_path, "scan", tree, "--symmetric")
    _, off = _run(tmp_path, "scan", tree, "--no-symmetric")
    assert on["symmetric"] == said["symmetric"] and on["symmetric"]["count"] > 5
    assert "symmetric" not in off
    assert _still(on) == _still(off)                    # findings, fingerprint, summary, readiness
    assert server.scan_repo(str(tree))["symmetric"] == on["symmetric"]
    assert "symmetric" not in server.scan_repo(str(tree), symmetric=False)


def test_the_cbom_has_them_unless_switched_off(tmp_path):
    from qrp_mcp import cyclonedx, server
    from qrp_mcp.scan import scan_directory
    tree = _cases().write(tmp_path / "t", _cases().TREES["module"])
    names = lambda d: {c["name"] for c in d["components"] if c["type"] == "cryptographic-asset"}  # noqa: E731
    _, on = _run(tmp_path, "cbom", tree)
    _, off = _run(tmp_path, "cbom", tree, "--no-symmetric")
    assert {"SHA-256", "HMAC-SHA-256", "AES-256-GCM", "3DES-CBC"} <= names(on) - names(off)
    assert names(off) - names(on) == {"3DES"}                    # its one place says the mode: 3DES-CBC
    assert names(server.export_cbom(str(tree))) == names(on)
    assert names(server.export_cbom(str(tree), symmetric=False)) == names(off)
    # Off is the document of a scan that never had the section, field by field.
    plain = cyclonedx.build(server._at_level(scan_directory(tree), "masked"))
    assert off["components"] == plain["components"] and off["serialNumber"] == plain["serialNumber"]


def test_a_weak_hash_or_cipher_is_counted_once(tmp_path):
    """MD5, SHA-1, 3DES, DES and RC4 are rows of the core and of the module."""
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "a.py").write_text("import hashlib\nhashlib.md5(b'')\nhashlib.sha1(b'')\n")
    (tree / "b.js").write_text("const c = require('crypto');\nc.createCipheriv('des-ede3-cbc', k, i);\n"
                               "c.createCipheriv('des-cbc', k, i);\nc.createCipheriv('rc4', k, null);\n")
    code_on, on = _run(tmp_path, "scan", tree, "--fail-on", "weak")
    code_off, off = _run(tmp_path, "scan", tree, "--no-symmetric", "--fail-on", "weak")
    assert {r["algorithm"] for r in on["symmetric"]["places"]} == {"MD5", "SHA1", "3DES", "DES", "RC4"}
    assert (code_on, on["fail_on"]) == (code_off, off["fail_on"]) and code_on == 1
    pages = [_run(tmp_path, "scan", tree, "--format", "markdown", *more)[1] for more in ([], ["--no-symmetric"])]
    assert pages[0].count("a.py:2") == pages[1].count("a.py:2") == 1
    table = lambda page: [x for x in page.splitlines() if x.startswith("|") and "seconds" not in x]  # noqa: E731
    assert table(pages[0]) == table(pages[1])
    # And one place of the CBOM is one occurrence.
    _, cbom = _run(tmp_path, "cbom", tree)
    for component in cbom["components"]:
        places = [(o["location"], o["line"]) for o in component.get("evidence", {}).get("occurrences", [])]
        assert len(places) == len(set(places)), component["name"]


def test_the_core_is_told_either_way(tmp_path, monkeypatch):
    """The core's own default is True, so a run without the module says False."""
    import sys
    import types
    import qrp_mcp
    from qrp_mcp import engine
    from qrp_mcp.scan import scan_directory
    asked: list = []

    def scan_repo(path, symmetric=True):
        asked.append(symmetric)
        return scan_directory(path, symmetric=symmetric)
    core = types.SimpleNamespace(__version__="9.9.9", PORT_OF=f"qrp-mcp {qrp_mcp.__version__}",
                                 SYMMETRIC=True, scan_repo=scan_repo)
    monkeypatch.setitem(sys.modules, "qrpscan", core)
    tree = _cases().write(tmp_path / "t", _cases().TREES["module"])
    monkeypatch.delenv("QRP_ENGINE")
    for symmetric in (False, True):
        result = engine.rust_scan(tree, "nist", {}, None, [], symmetric)
        assert ("symmetric" in result) == symmetric
    assert asked == [False, True]


# -- 4 (row 1058): the key exchange is asked of each server ---------------------------------------------

@pytest.mark.parametrize("name", [
    "nginx_one", "nginx_beside", "nginx_same_file", "nginx_one_line", "nginx_http_place", "nginx_auto",
    "nginx_upstream_group", "nginx_other_context", "nginx_included_from_two", "apache_beside",
    "haproxy_beside", "library_beside", "files_beside"])
def test_a_server_without_a_group_keeps_the_question_open_and_is_named(tmp_path, name):
    result = _cases().scan(tmp_path, f"servers_{name}")
    _, wanted = _cases().SERVERS[name]
    exchange = result["tls_termination"]["key_exchange"]
    assert [f"{x['path']}:{x['line']}" for x in exchange["not_settled"]] == wanted
    summary = result["summary"]
    assert summary["pqc_readiness"] == "not_established"
    assert summary["by_role"]["key_establishment"]["pqc_readiness"] == "not_established"
    if exchange["configured"] == "in_part" or name == "library_beside":
        assert wanted[0] in summary["readiness_not_established"]["because"][0]


@pytest.mark.parametrize("name", [
    "nginx_two_set", "nginx_inherits", "nginx_conf_command", "nginx_included_into_http",
    "nginx_group_of_an_include", "nginx_snippet", "nginx_plain_server", "apache_inherits",
    "haproxy_default", "test_code_beside"])
def test_a_server_that_has_or_inherits_a_group_is_settled(tmp_path, name):
    result = _cases().scan(tmp_path, f"servers_{name}")
    assert _cases().SERVERS[name][1] == [] and "key_exchange" not in result["tls_termination"]
    assert result["summary"]["pqc_readiness"] == "hybrid_partial"


def test_a_classical_headline_stays_and_the_open_server_is_named_beside_it(tmp_path):
    from qrp_mcp.scan import scan_directory
    files = {**_cases().SERVERS["nginx_beside"][0],
             "a.py": "from cryptography.hazmat.primitives.asymmetric import dh\n"
                     "p = dh.generate_parameters(generator=2, key_size=2048)\n"}
    files["b.conf"] = files["b.conf"].replace("X25519MLKEM768", "X25519")
    summary = scan_directory(_cases().write(tmp_path / "t", files))["summary"]
    assert summary["pqc_readiness"] == "classical_only"
    part = summary["by_role"]["key_establishment"]
    assert part["pqc_readiness"] == "classical_only" and "a.conf:1" in part["because"][0]


def test_the_cbom_does_not_give_a_server_the_group_of_another(tmp_path):
    document = _document(tmp_path, "servers_nginx_same_file")
    pins = [c for c in document["components"] if c["name"] == "TLSv1.3"]
    said = {next(iter(_places(c))): _props(c).get("key_exchange") for c in pins}
    assert set(said) == {"a.conf:3", "a.conf:8"} and said["a.conf:3"] is None
    assert said["a.conf:8"].startswith("library default, not resolved")
    linked = {next(iter(_places(c))): "X25519MLKEM768" in json.dumps(c) for c in pins}
    assert linked == {"a.conf:3": True, "a.conf:8": False}


def test_a_forbidden_version_says_nothing_of_the_key_exchange(tmp_path):
    from qrp_mcp.scan import scan_directory
    files = {"a.conf": _cases().SERVERS["nginx_beside"][0]["b.conf"],
             "b.conf": "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol all -SSLv3\n</VirtualHost>\n"}
    rows = scan_directory(_cases().write(tmp_path / "t", files))["evidence"]["protocols"]
    said = {p["version"]: "key_exchange" in p for p in rows if p["path"] == "b.conf"}
    assert said["SSLv3"] is False and said["TLSv1.2"] is True


# -- 5: the neighbour's name --------------------------------------------------------------------------

@pytest.mark.parametrize("line, families", [
    ("c, _ := des.NewTripleDESCipher(k)", {"3DES"}),
    ("c := New3DESCipher(k)", {"3DES"}),
    ("c := newTripleDesKey(k)", {"3DES"}),
    ("c, _ := des.NewCipher(k)", {"DES"}),                                  # the controls
    ("c := NewDESCipher(k)", {"DES"}),
    ("c := des.NewTripleDESCipher(k); d := NewDESCipher(k)", {"3DES", "DES"}),
])
def test_triple_des_is_not_des_as_well(tmp_path, line, families):
    from qrp_mcp.scan import scan_directory
    (tmp_path / "a.go").write_text(f'package a\n\nimport "crypto/des"\n\nfunc f() {{\n\t{line}\n}}\n')
    rows = [r for r in scan_directory(tmp_path)["evidence"]["source_code"] if r["line"] == 6]
    assert {r["algorithm"] for r in rows} == families


@pytest.mark.parametrize("line, families", [
    ("CurvePreferences: []tls.CurveID{tls.X25519}", {"X25519"}),
    ("CurvePreferences: []tls.CurveID{tls.CurveP256}", {"ECDH"}),            # the control
])
def test_a_group_is_a_use_of_its_own_family_alone(tmp_path, line, families):
    from qrp_mcp.scan import scan_directory
    (tmp_path / "a.go").write_text(f'package a\n\nimport "crypto/tls"\n\nvar c = &tls.Config{{{line}}}\n')
    rows = [r for r in scan_directory(tmp_path)["evidence"]["source_code"] if r["line"] == 5]
    assert {r["algorithm"] for r in rows if r["use"] == "use"} == families


# -- 7: the versions of the settings of rows 1020 and 1022 reach the CBOM and the gate ----------------

def test_the_versions_of_the_new_settings_reach_the_cbom_and_the_gate(tmp_path):
    import _cases_063g as settings
    from qrp_mcp import cyclonedx, failon
    from qrp_mcp.scan import scan_directory
    seen = {"enabled": 0, "forbidden": 0}
    for row in (1020, 1022):
        for name, case in settings.ROWS[row].items():
            tree = tmp_path / str(row) / name
            tree.mkdir(parents=True)
            settings.write(tree, case[0])
            result = scan_directory(tree)
            on, off = set(), set()
            for p in result["evidence"]["protocols"]:
                if p.get("version") and p.get("deprecated"):
                    (off if p.get("banned") else on).add((p["path"], p["line"], p["version"]))
            used, named = set(), set()
            for c in cyclonedx.build(result)["components"]:
                if (c.get("cryptoProperties") or {}).get("assetType") != "protocol":
                    continue
                version = c["cryptoProperties"]["protocolProperties"].get("version")
                used |= {(o["location"], o["line"], version)
                         for o in c.get("evidence", {}).get("occurrences", [])}
                named |= {(x["location"], x["line"], version)
                          for x in json.loads(_props(c).get("named_not_used", "[]"))}
            assert on <= used and not on & named, name
            assert off <= named and not off & used, name
            tripped = failon.apply(result, ["weak"])
            why = json.dumps(result["fail_on"])
            assert tripped or not on, name
            for path, line, _ in on:
                assert f"{line}" in why and path in why, name
            seen["enabled"] += len(on)
            seen["forbidden"] += len(off)
            if off and not on:
                assert "deprecated protocol version" not in why, name
    assert seen["enabled"] > 20 and seen["forbidden"] > 5, seen


# --- the gate and the label ---------------------------------------------------------------------

def test_a_mention_does_not_trip_the_weak_gate_and_is_counted(tmp_path):
    from qrp_mcp import failon
    from qrp_mcp.scan import scan_directory
    (tmp_path / "a.js").write_text("if (x === 'md5') { y = 1; }\n")
    named = scan_directory(tmp_path)
    assert not failon.apply(named, ["weak"])
    assert named["fail_on"]["weak"]["not_counted"]["mention"] == 1
    (tmp_path / "b.js").write_text("const h = require('crypto').createHash('md5');\n")   # control
    used = scan_directory(tmp_path)
    assert failon.apply(used, ["weak"])
    assert [p["path"] for p in used["fail_on"]["weak"]["places"]] == ["b.js"]
