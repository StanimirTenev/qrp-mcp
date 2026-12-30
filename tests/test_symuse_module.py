"""The --symmetric module: hashes, MACs, ciphers, key derivation, password hashing, generators.

The fixture projects (crates/qrpscan/tests/fixtures/symuse, one per language) say on each line what
must be found there, `~ ALGORITHM;digest=..;mode=..;bits=..;role=..`; a line that says nothing must
give no row. `_cases_symuse.py` writes every rule of the table out as a program. The Rust tests
(tests_symuse.rs) read the same files. New names are imported inside the tests."""
from __future__ import annotations

import copy
import json
import re
import sys
import types
from pathlib import Path

import pytest

import qrp_mcp
from qrp_mcp import cyclonedx, engine, server
from qrp_mcp.scan import scan_directory

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "crates" / "qrpscan" / "tests" / "fixtures"
PROJECTS = ["c", "csharp", "go", "java", "js", "php", "python", "ruby", "rust"]
LANGUAGES = ["Python", "Go", "Java", "JS", "C#", "Rust", "C", "Ruby", "PHP"]


def _marks(project: Path) -> dict:
    out = {}
    for f in sorted(project.rglob("*")):
        for n, line in enumerate(f.read_text(encoding="utf-8").split("\n"), 1):
            m = re.search(r"(?:#|//|/\*)~ (.*?)(?:\*/)?\s*$", line)
            if m:
                out[f.relative_to(project).as_posix(), n] = [w.strip().split(";") for w in m[1].split(",")]
    return out


@pytest.mark.parametrize("lang", PROJECTS)
def test_a_project_per_language_gives_what_its_lines_say(lang):
    project = FIXTURES / "symuse" / lang
    rows: dict = {}
    for r in scan_directory(project, symmetric=True)["symmetric"]["places"]:
        rows.setdefault((r["path"], r["line"]), []).append(r)
    marks = _marks(project)
    assert len(marks) > 15 and set(rows) == set(marks)
    for at, wanted in marks.items():
        got = {r["algorithm"]: r for r in rows[at]}
        assert set(got) == {w[0] for w in wanted}, at
        for name, *fields in wanted:
            said = dict(f.split("=", 1) for f in fields)
            assert {k: got[name].get(k) for k in said} == said, at
            assert got[name].get("digest") == said.get("digest"), at     # never a guessed one


@pytest.mark.parametrize("lang", LANGUAGES)
def test_every_rule_is_found_in_use_and_only_there(lang):
    import _cases_symuse as cases
    from qrp_mcp import symuse
    text, expected, missing = cases.programs(lang)
    assert missing == [] and len(expected) >= len(symuse.table()["languages"][lang]["rules"])
    got: dict = {}
    for r in symuse.section([cases.FILE[lang]], lambda _: text)["places"]:
        got.setdefault(r["line"], []).append(r["algorithm"])
    assert got == expected


def test_the_answers_the_rust_test_reads_are_these():
    import _cases_symuse as cases
    assert json.loads(cases.OUT.read_text(encoding="utf-8")) == cases.answers()


def test_one_table_for_both_engines():
    ours = Path(qrp_mcp.__file__).parent / "data" / "symuse.json"
    assert ours.read_bytes() == (ROOT / "crates/qrpscan/rules/symuse.json").read_bytes()


def test_the_module_opens_no_file(monkeypatch):
    from qrp_mcp import symuse
    symuse.table()
    monkeypatch.setattr("builtins.open", lambda *a, **k: pytest.fail("the module opened a file"))
    monkeypatch.setattr(Path, "read_text", lambda *a, **k: pytest.fail("the module opened a file"))
    asked = []
    section = symuse.section(["a.py", "b.md"], lambda p: asked.append(p) or "import hashlib\nhashlib.md5(b'')\n")
    assert section["count"] == 1 and asked == ["a.py"]


def test_a_constant_of_another_file_and_an_ambiguous_one(tmp_path):
    from qrp_mcp import symuse
    files = {"K.java": 'class K { static final String ALGO = "AES/GCM/NoPadding"; static final String TWO = "SHA-256"; }\n',
             "L.java": 'class L { static final String TWO = "SHA-512"; }\n',
             "A.java": "import java.security.MessageDigest;\nimport javax.crypto.Cipher;\nclass A { void f() {\n"
                       "Cipher.getInstance(K.ALGO);\nMessageDigest.getInstance(K.TWO);\n} }\n"}
    rows = symuse.section(sorted(files), files.get)["places"]
    assert [(r["line"], r["algorithm"], r.get("mode"), r["role"]) for r in rows] == [
        (4, "AES", "gcm", "encryption"), (5, "hash", None, "not established")]


def test_places_do_not_move_with_other_alphabets_and_line_ends():
    from qrp_mcp import symuse
    text = "# Здравей, 世界 🙂\r\nимя = 'ключ'; import hashlib\r\nimport hashlib\rx = 'é'; y = hashlib.sha256(b'')\r\n"
    assert [r["line"] for r in symuse.section(["a.py"], lambda _: text)["places"]] == [4]


# --- The result and the CBOM --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def tree(tmp_path_factory):
    d = tmp_path_factory.mktemp("symuse")
    (d / "a.py").write_text(
        "import hashlib, hmac, os\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(65537, 2048)\nh = hashlib.md5(b'')\ns = hashlib.sha256(b'')\n"
        "m = hmac.new(k, b'', 'sha256')\nr = os.urandom(8)\n")
    (d / "b.js").write_text("const c = require('crypto');\nc.createCipheriv('aes-256-gcm', k, i);\n"
                            "c.createHash('sha1');\nc.createCipheriv('des-ede3-cbc', k, i);\n")
    (d / "c.vb").write_text("Dim x = 1\n")
    return d


def _json(doc) -> str:
    return json.dumps(doc, ensure_ascii=False)


def test_the_module_takes_nothing_from_the_core_and_changes_nothing(tree):
    off, on = scan_directory(tree), scan_directory(tree, symmetric=True)
    assert "symmetric" not in off and on["symmetric"]["count"] == 7
    assert on["symmetric"]["not_read"]["languages_without_a_table"] == {"Visual Basic": 1}
    skip = ("symmetric", "coverage")
    assert _json({k: v for k, v in off.items() if k not in skip}) \
        == _json({k: v for k, v in on.items() if k not in skip})
    a, b = cyclonedx.build(off), cyclonedx.build(on)
    assert a["serialNumber"] != b["serialNumber"]
    own = ("qrp:proof", "qrp:roles", "qrp:proof:places_already_listed")
    new = {c["bom-ref"]: c for c in b["components"]}
    # A place the module names more closely goes to its variant, with all the core says of it.
    three = next(c for c in a["components"] if c["bom-ref"] == "crypto:3des")
    now = new["crypto:3des-cbc"]
    assert "crypto:3des" not in new and now["evidence"] == three["evidence"]
    left = {(p["name"], p["value"]) for p in three["properties"]} - {(p["name"], p["value"]) for p in now["properties"]}
    assert {name for name, _ in left} <= {"qrp:standard"}         # what a standard says is said per name
    for old in a["components"]:
        if old is three:
            continue
        now = new[old["bom-ref"]]
        assert old["evidence"]["occurrences"] == now["evidence"]["occurrences"][:len(old["evidence"]["occurrences"])] \
            if "evidence" in old else True
        assert (old.get("properties") or []) == [p for p in now.get("properties") or [] if p["name"] not in own]
        assert {k: v for k, v in old.items() if k not in ("evidence", "properties")} \
            == {k: v for k, v in now.items() if k not in ("evidence", "properties")}
    md5 = new["crypto:md5"]                          # its line was listed: once there, the proof beside it
    assert len({(o["location"], o["line"]) for o in md5["evidence"]["occurrences"]}) == len(md5["evidence"]["occurrences"])
    assert any(p["name"] == "qrp:proof:places_already_listed" for p in md5["properties"])
    aes = new["crypto:aes-256-gcm"]["cryptoProperties"]["algorithmProperties"]
    assert (aes["primitive"], aes["parameterSetIdentifier"], aes["mode"]) == ("ae", "256", "gcm")


def test_the_cbom_of_every_project_is_valid():
    jsonschema = pytest.importorskip("jsonschema")
    d = Path(__file__).parent / "schema"
    load = lambda n: json.loads((d / n).read_text(encoding="utf-8"))  # noqa: E731
    schema = load("bom-1.6.schema.json")
    store = {"http://cyclonedx.org/schema/spdx.SNAPSHOT.schema.json": load("spdx.schema.json"),
             "http://cyclonedx.org/schema/jsf-0.82.SNAPSHOT.schema.json": load("jsf-0.82.schema.json")}
    check = jsonschema.Draft7Validator(schema, resolver=jsonschema.RefResolver.from_schema(schema, store=store))
    doc = cyclonedx.build(scan_directory(FIXTURES / "symuse", symmetric=True))
    assert [e.message for e in check.iter_errors(doc)] == []
    assert len(doc["components"]) > 25


# --- The engines ----------------------------------------------------------------------------------------

def test_a_core_without_the_module_leaves_the_run_to_python(tree, monkeypatch):
    m = types.ModuleType("qrpscan")
    m.__version__, m.PORT_OF, calls = "9.9.9", f"qrp-mcp {qrp_mcp.__version__}", []

    def scan_repo(path, symmetric=False):
        calls.append(symmetric)
        return copy.deepcopy(scan_directory(path, symmetric=symmetric))
    m.scan_repo = scan_repo
    monkeypatch.setitem(sys.modules, "qrpscan", m)
    monkeypatch.delenv("QRP_ENGINE", raising=False)
    assert engine.rust_scan(tree, "nist", {}, None, [], symmetric=True) is None and calls == []
    m.SYMMETRIC = True
    result = engine.rust_scan(tree, "nist", {}, None, [], symmetric=True)
    assert calls == [True] and result["coverage"]["instrument"]["engine"] == "qrpscan 9.9.9"


@pytest.mark.parametrize("option", [[], ["--symmetric"]])
@pytest.mark.parametrize("command", ["scan", "cbom"])
def test_both_engines_write_the_same_bytes(command, option, tree, tmp_path, monkeypatch):
    core = pytest.importorskip("qrpscan")
    if not getattr(core, "SYMMETRIC", False):
        pytest.skip("the installed core has no module")
    # The moment of the run and the name of the engine are the only things that differ.
    moment = re.compile(r'"(?:started_at|finished_at|timestamp)": "[^"]*"|"seconds": [\d.]+|qrpscan \d[\d.]*'
                        r'|"engine": "[^"]*"|"qrp:coverage:(?:window|instrument:engine)[^}]*')
    for project in (tree, FIXTURES / "symuse"):
        texts = []
        for name in ("python", "rust"):
            monkeypatch.setenv("QRP_ENGINE", name)
            out = tmp_path / f"{name}.json"
            assert server.scan_to_file([str(project), "--out", str(out), *option], cbom=command == "cbom") == 0
            text = out.read_text(encoding="utf-8")
            assert ("qrpscan " + core.__version__ in text) == (name == "rust")
            texts.append(moment.sub("", text))
        assert texts[0] == texts[1]


def test_every_language_says_how_it_holds_a_name():
    """Perl and Swift came in one branch and the table of held names in another: merged, every file of
    the two failed, and the section only named them."""
    from qrp_mcp import symuse
    table = symuse.table()
    assert set(table["languages"]) == set(table["held"]["languages"])
