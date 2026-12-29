"""Batch 0.63.0, task R, point 3: the scan knew that `rsa.generate_private_key` of a.py is pyca/cryptography's
and that requirements.txt declares it, and the CBOM linked neither to the other. The library now
`provides` the algorithms the code takes from it, and no others."""

from __future__ import annotations

import json

import pytest

import _cases_063r3 as cases


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


@pytest.mark.parametrize("name", cases.TREES)
def test_a_library_provides_what_the_code_takes_from_it(tmp_path, name):
    document = cases.document(tmp_path, name)
    provided = {d["ref"]: d["provides"] for d in document.get("dependencies", []) if "provides" in d}
    assert provided == cases.TREES[name][1]
    refs = {c["bom-ref"] for c in document["components"]}
    assert {r for ref, given in provided.items() for r in [ref, *given]} <= refs


def test_the_twins_do_hold_the_library_and_the_algorithm(tmp_path):
    # Without these the empty answers above would prove nothing.
    for name, wanted in [("two_installed", {"library", "crypto:rsa-2048"}), ("system_package", {"library", "crypto:rsa"}),
                         ("of_the_standard_library", {"library", "crypto:sha-256"}), ("not_declared", {"crypto:rsa-2048"})]:
        components = cases.document(tmp_path, name)["components"]
        assert wanted <= {c["bom-ref"] for c in components} | {c["type"] for c in components}, name


def test_the_rust_fixture_is_pythons_answer():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(json.dumps(cases.answers()))
