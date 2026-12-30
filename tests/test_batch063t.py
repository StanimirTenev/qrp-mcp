"""Batch 0.63.0, task T: in the CBOM an occurrence is a place where the algorithm is used. A place whose
use is not established is one only where its component has nothing better; otherwise it stands beside
them in `qrp:not_established`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

SCHEMA_DIR = Path(__file__).parent / "schema"


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _cases():
    import _cases_063t
    return _cases_063t


def _by_ref(tmp_path, name: str, symmetric: bool = False) -> dict[str, dict]:
    from qrp_mcp import cyclonedx
    return {c["bom-ref"]: c for c in
            cyclonedx.build(_cases().scan(tmp_path, name, symmetric))["components"]}


def _props(component: dict) -> dict[str, str]:
    return {p["name"].removeprefix("qrp:"): p["value"] for p in component.get("properties", [])}


def _places(component: dict) -> list[str]:
    return [f"{o['location']}:{o['line']}"
            for o in component.get("evidence", {}).get("occurrences", [])]


def _doubt(component: dict) -> list[dict]:
    return json.loads(_props(component).get("not_established", "[]"))


def test_the_answers_the_rust_test_reads_are_these():
    cases = _cases()
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == cases.answers()


def test_a_place_in_doubt_stands_beside_a_use(tmp_path):
    rsa = _by_ref(tmp_path, "both")["crypto:rsa"]
    assert _places(rsa) == ["a.c:7"]                                    # the control: the use stays
    [place] = _doubt(rsa)
    assert (place["location"], place["line"], place["use_reason"]) == ("a.c", 3, "table")
    assert "CKM_RSA_PKCS" in place["context"]
    assert _props(rsa)["not_established:count"] == "1"
    assert "use" not in _props(rsa)
    # It is not called unused, and the lists per occurrence follow the occurrences.
    assert "a.c:3" not in [f"{x['location']}:{x['line']}"
                           for x in json.loads(_props(rsa).get("named_not_used", "[]"))]
    for name in ("confidence", "evidence_kind", "occurrence_evidence", "role", "operation"):
        assert len(json.loads(_props(rsa)[name])) == 1


def test_a_component_all_in_doubt_lists_its_places_apart_and_says_so(tmp_path):
    rsa = _by_ref(tmp_path, "all_in_doubt")["crypto:rsa"]
    assert "evidence" not in rsa and _props(rsa)["use"] == "not_established"
    assert [(x["location"], x["line"]) for x in _doubt(rsa)] == [("a.c", 2), ("a.c", 6)]
    assert all(x["context"].startswith("[use: not_established] ") for x in _doubt(rsa))


def test_the_variant_decides_and_not_the_family(tmp_path):
    found = _by_ref(tmp_path, "variants")
    used, open_ = found["crypto:ec-p-256"], found["crypto:ec-p-384"]
    assert _places(used) == ["a.py:2"] and [x["line"] for x in _doubt(used)] == [3]
    assert "evidence" not in open_ and [x["line"] for x in _doubt(open_)] == [5] and _props(open_)["use"] == "not_established"


def test_the_list_is_bounded_and_its_count_whole(tmp_path):
    rsa = _by_ref(tmp_path, "many")["crypto:rsa"]
    assert len(_doubt(rsa)) == 50 and _props(rsa)["not_established:count"] == "60"
    assert len(_places(rsa)) == 1


def test_what_is_known_of_a_place_in_doubt_is_kept(tmp_path):
    found = _by_ref(tmp_path, "reached")["crypto:ec-p-256"]
    assert _places(found) == ["lib/keys.py:5"]
    doubt = {f"{x['location']}:{x['line']}": x["context"] for x in _doubt(found)}
    assert set(doubt) == {"lib/keys.py:2", "tests/test_a.py:2"}
    assert "[test]" in doubt["tests/test_a.py:2"] and "[test]" not in doubt["lib/keys.py:2"]
    assert set(json.loads(_props(found)["reached_from"])) == {"lib/keys.py:2", "lib/keys.py:5"}
    assert "scope" not in found


def test_a_library_keeps_its_manifest_line(tmp_path):
    [library] = [c for c in _by_ref(tmp_path, "library").values() if c["type"] == "library"]
    assert _places(library) == ["requirements.txt:1"]
    assert not {"use", "not_established"} & set(_props(library))


def test_every_row_is_in_exactly_one_list(tmp_path):
    from collections import Counter
    from qrp_mcp import cyclonedx
    for name in _cases().TREES:
        result = _cases().scan(tmp_path, name)
        document = cyclonedx.build(result)
        rows = Counter((r["path"], r["line"]) for part in ("source_code", "iac")
                       for r in result["evidence"][part])
        held = [c for c in document["components"] if "classification" in _props(c)]
        lists = [Counter((o["location"], o["line"]) for c in held
                         for o in c.get("evidence", {}).get("occurrences", [])),
                 Counter((x["location"], x["line"]) for c in held for x in _doubt(c)),
                 Counter((x["location"], x["line"]) for c in held
                         for x in json.loads(_props(c).get("named_not_used", "[]")))]
        if name == "many":                      # the list is cut at 50: count instead
            whole = sum(int(_props(c).get("not_established:count", 0)) for c in held)
            assert sum(rows.values()) == sum(lists[0].values()) + whole + sum(lists[2].values())
            continue
        assert sum(lists, Counter()) == rows, name


def test_the_scan_result_is_not_changed(tmp_path):
    result = _cases().scan(tmp_path, "both")
    from qrp_mcp import cyclonedx
    before = json.dumps(result, sort_keys=True, default=str)
    cyclonedx.build(result)
    assert json.dumps(result, sort_keys=True, default=str) == before


def test_a_scan_without_the_label_is_read_as_before(tmp_path):
    from qrp_mcp import cyclonedx
    result = _cases().scan(tmp_path, "both")
    for rows in result["evidence"].values():
        for row in rows:
            row.pop("use", None), row.pop("use_reason", None)
    rsa = {c["bom-ref"]: c for c in cyclonedx.build(result)["components"]}["crypto:rsa"]
    assert {"a.c:3", "a.c:7"} <= set(_places(rsa)) and not _doubt(rsa)


def test_every_cbom_is_valid(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    from qrp_mcp import cyclonedx
    load = lambda n: json.loads((SCHEMA_DIR / f"{n}.schema.json").read_text())  # noqa: E731
    schema = load("bom-1.6")
    store = {f"http://cyclonedx.org/schema/{n}.SNAPSHOT.schema.json": load(n) for n in ("spdx", "jsf-0.82")}
    validator = jsonschema.Draft7Validator(
        schema, resolver=jsonschema.RefResolver.from_schema(schema, store=store))
    for name in _cases().TREES:
        document = cyclonedx.build(_cases().scan(tmp_path, name, True))
        assert [e.message for e in validator.iter_errors(document)] == [], name
        assert "_apart" not in json.dumps(document) and "_row" not in json.dumps(document)
