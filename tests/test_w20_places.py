"""W20 (0.63.0): a public-key row that says "use" is one. The shapes and the twins, by class, are in _cases_w20.py; the Rust
twin reads the same files and Python's answers from crates/qrpscan/tests/fixtures/w20_places.json."""

from __future__ import annotations

import json

import pytest

import _cases_w20 as cases


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.answers(tmp_path_factory.mktemp("w20"))


def _paths(kind):
    return [p for p in cases.files() if p.startswith(kind + "/")]


@pytest.mark.parametrize("path", _paths("lowered"))
def test_what_is_kept_described_or_shown_is_no_use(got, path):
    """Its row is still there, with the reason of its class."""
    assert got["said"][path][0] == cases.want(path), got["rows"][path]


@pytest.mark.parametrize("path", _paths("twins"))
def test_the_twin_keeps_its_answer(got, path):
    assert got["said"][path][0] == path.split("/")[2], got["rows"][path]


@pytest.mark.parametrize("path", _paths("moved"))
def test_the_line_that_hands_on_the_constant_is_the_use(got, path):
    name = path.split("/")[2]
    _, text, _, use, family = cases.MOVED[name]
    assert got["said"][path] == ["mention", "constant"], got["rows"][path]
    there = [r for r in got["rows"][path] if r[1] == cases._line(text, use) and r[2] == family]
    assert [r[3] for r in there] == ["use"], got["rows"][path]


@pytest.mark.parametrize("text, piece, family, reason, want", cases.ASKED)
def test_a_line_of_a_message_or_a_table_is_asked_itself(text, piece, family, reason, want):
    from qrp_mcp import kept
    from qrp_mcp.notuse import _Places
    said = kept.of_code(_Places(text, ".py", "a.py"), {"algorithm": family, "use": "use", "use_reason": reason}, cases._line(text, piece) - 1)
    assert said == (want and tuple(want))


def test_the_rust_fixture_is_of_these_files_and_answers(got):
    """`python tests/_cases_w20.py fixture` writes it."""
    fixture = json.loads(cases.FIXTURE.read_text(encoding="utf-8"))
    assert {k: (v["text"], v["rows"]) for k, v in fixture["trees"].items()} == {p: (t, got["rows"][p]) for p, (t, *_) in cases.files().items()}


@pytest.fixture(scope="module")
def read(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.heads(tmp_path_factory.mktemp("w20h"))


@pytest.mark.parametrize("name", cases.HEADS)
def test_what_the_key_establishment_reads(read, name):
    """Not by test code alone, and not `classical_only` beside a hybrid that crypto/tls offers by itself."""
    _, want, piece = cases.HEADS[name]
    assert read[name][1] == want and piece in " ".join(read[name][2]), read[name]


def test_the_page_counts_lists_of_authorities_apart():
    from qrp_mcp import whatfirst
    def row(path, n, ca=True):
        return {"path": path, "line": n, "certificate": {"sha256": f"{path}{n}", "is_ca": ca}}
    rows = [row("ca.pem", n) for n in range(12)] + [row("few.pem", n) for n in range(9)] + [row("mixed.pem", n, n < 9) for n in range(12)]
    assert whatfirst._authorities({"source_code": rows}) == {"ca.pem"}


def test_the_page_says_the_count_of_the_lists(tmp_path, monkeypatch):
    from qrp_mcp import whatfirst
    from qrp_mcp.scan import scan_directory
    monkeypatch.setenv("QRP_ENGINE", "python")
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\nhashlib.md5(b'y')\n", encoding="utf-8")
    result = scan_directory(tmp_path)
    page = whatfirst.build(result)
    assert "| Weak now | 2 | 0 |" in page and "certificate authorities" not in page
    monkeypatch.setattr(whatfirst, "_authorities", lambda evidence: {"a.py"})
    page = whatfirst.build(result)
    assert "| Weak now | 0 | 0 |\n| Weak now, in lists of certificate authorities | 2 | 0 |" in page
    assert "2 of these place(s) are in lists of certificate authorities" in page and "`a.py` (2)" in page and "own places are 0" in page


@pytest.mark.parametrize("line, groups, hybrids", cases.GROUP_LINES)
def test_a_comment_behind_a_directive_offers_no_group(line, groups, hybrids):
    from qrp_mcp import assets
    assert ([g["group"] for g in assets.scan_tls_groups(line)], assets.scan_hybrid_groups(line)) == (groups, hybrids)
