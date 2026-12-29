"""Batch 0.63.0, task R, point 2: a lockfile states the version on the line below the name, and it was
dropped (the PKI Consortium's checker, 29.12.2026: `sshpk`, `tweetnacl` and `@peculiar/x509` without a
version). Every lockfile read, and every manifest line that pins one exact version, now gives `version`
and a package URL; a range gives neither."""

from __future__ import annotations

import json

import pytest

import _cases_063r2 as cases


@pytest.fixture(autouse=True)
def _python_engine(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


@pytest.mark.parametrize("name", cases.CASES)
def test_the_version_and_the_package_url(tmp_path, name):
    from qrp_mcp import assets
    rows, libraries = cases.scan(tmp_path, name)
    wanted = cases.CASES[name][1]
    assert [(d["package"], d.get("version"), d.get("requested"), assets.purl(d)) for d in rows] == wanted
    # The component of one version has that version's URL; of no version, none.
    urls = {(package, version): url for package, version, _, url in wanted}
    for c in libraries:
        if "qrp:versions_pinned" not in {p["name"] for p in c["properties"]}:
            assert c.get("purl") == urls[c["name"], c.get("version")]


def _libraries(tmp_path, name):
    return [(c["name"], c.get("version"), c.get("purl")) for c in cases.scan(tmp_path, name)[1]]


@pytest.mark.parametrize("name", ["npm_two_versions", "npm_v1_nested", "npm_v2_says_it_twice"])
def test_two_installed_versions_are_two_components(tmp_path, name):
    assert _libraries(tmp_path, name) == [
        ("sshpk", "1.16.1", "pkg:npm/sshpk@1.16.1"), ("sshpk", "1.18.0", "pkg:npm/sshpk@1.18.0")]


def test_each_copy_stands_on_its_own_line(tmp_path):
    lines = cases.CASES["npm_v1_nested"][0]["package-lock.json"].splitlines()
    rows, _ = cases.scan(tmp_path, "npm_v1_nested")
    assert [d["version"] in lines[d["line"]] for d in rows] == [True, True]


def test_a_request_beside_them_has_no_version(tmp_path):
    assert _libraries(tmp_path, "npm_request_and_two") == [
        ("sshpk", None, None), ("sshpk", "1.16.1", "pkg:npm/sshpk@1.16.1"),
        ("sshpk", "1.18.0", "pkg:npm/sshpk@1.18.0")]


def test_what_is_not_a_list_of_installed_versions_stays_one_component(tmp_path):
    # go.sum keeps hashes of versions no longer used; two manifests ask for two versions (row 165).
    assert _libraries(tmp_path, "go")[1] == ("golang.org/x/crypto", None, "pkg:golang/golang.org/x/crypto")
    assert _libraries(tmp_path, "pins_disagree") == [("cryptography", None, "pkg:pypi/cryptography")]


def test_every_ref_is_used_once_and_every_url_is_accepted(tmp_path):
    from qrp_mcp import subject
    for name in cases.CASES:
        libraries = cases.scan(tmp_path, name)[1]
        assert len({c["bom-ref"] for c in libraries}) == len(libraries), name
        assert [c["purl"] for c in libraries if "purl" in c and subject.problem("product", c["purl"])] == [], name


def test_a_line_made_to_be_slow_is_not():
    # With a separator that could be read two ways, 24 commas took 6 seconds and each one more doubled it.
    import time

    from qrp_mcp import assets
    start = time.monotonic()
    for pattern, line in ((assets._LOCK_YARN, "a@1" + ",1" * 20000), (assets._LOCK_YARN, "a@1" + ", 1" * 20000),
                          (assets._LOCK_PNPM, "  a@1" + "version" * 1500)):
        assert not pattern.match(line)
    assert time.monotonic() - start < 2


def test_the_rust_fixture_is_pythons_answer():
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8")) == json.loads(json.dumps(cases.answers()))
