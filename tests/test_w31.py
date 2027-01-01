"""W31, the review of 0.64.0: a use behind a literal that looks like a comment, behind a jump, and of a name bound again."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
from _cases_w28 import scan, write
from _cases_w31 import BOUND, FIXTURE, HANDED, JUMPS, LANGUAGE, LITERAL, LONG, NAMED, ODD, REPORT, SETTINGS, STAYS, TAIL, answers, documents, line, literal_cases, read

from qrp_mcp import failon, literals, mandates, nist_status, notuse, symuse, unrun
from qrp_mcp.scan import scan_directory

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def stored(tmp_path_factory):
    return answers(tmp_path_factory.mktemp("w31"), {**literal_cases(), **documents()})


@pytest.mark.parametrize("name", HANDED)
def test_a_certificate_over_lines_is_used_where_it_is_handed_over(name, stored):
    at = HANDED[name][1].count("\n")
    assert [r[4] for r in stored[f"handed/{name}"]["said"] if r[0] == "source_code" and r[1:3] == [at, "RSA"]] == ["use"]


@pytest.mark.parametrize("name", REPORT)
def test_the_inputs_of_the_review(name, stored, tmp_path):
    path, text, uses = REPORT[name]
    rows = [(r[1], r[2], r[4]) for r in stored[f"report/{name}"]["said"] if r[0] == "source_code" and r[1] in uses]
    assert {r[:2] for r in rows} == set(uses.items()) and "mention" not in {r[2] for r in rows}
    if name != "js":
        assert failon.apply(scan(write(tmp_path, {path: text})), ["weak"])


@pytest.mark.parametrize("lang", LANGUAGE)
def test_a_literal_changes_nothing_around_it(lang, stored):
    """Each operation above, beside and below a literal reads as it does where the literal is a plain one."""
    wrong = [name for name in stored if name.startswith(lang + "/") and name.endswith("/x") and stored[name]["said"] != stored[name[:-1] + "plain"]["said"]]
    assert wrong == [] and len(LITERAL[lang]) * (4 if lang != "py" else 2) == sum(n.startswith(lang + "/") and n.endswith("/x") for n in stored)
    assert set(TAIL) == {"none", "comment", "own_line"}


@pytest.mark.parametrize("name", STAYS)
def test_a_comment_beside_a_literal_stays_one(name, stored):
    rows = [r for r in stored[f"stays/{name}"]["said"] if r[1] == STAYS[name][2] and r[0] != "summary"]
    assert [r for r in rows if "mention" not in r] == []


@pytest.mark.parametrize("name", JUMPS)
def test_behind_a_jump(name, stored):
    """RUNS: a use. DEAD: a mention, cannot_run."""
    asked = 0
    for n, line in enumerate(JUMPS[name][1].split("\n"), 1):
        want = "cannot_run" if "DEAD" in line else "use" if "RUNS" in line else None
        rows = [r for r in stored[f"jump/{name}"]["said"] if r[1] == n and r[2] == "MD5"]
        if want:
            asked += 1
            assert rows and all(("cannot_run" in r) == (want == "cannot_run") and ("mention" in r) == (want == "cannot_run") for r in rows), (n, rows)
    assert asked or "ASKED" in JUMPS[name][1]


@pytest.mark.parametrize("name", BOUND)
def test_what_a_name_is_bound_to(name, stored):
    _, line, want = BOUND[name]
    rows = [r for r in stored[f"bound/{name}"]["said"] if r[1] == line and r[2] == "MD5"]
    reasons = {"bound_again": ("mention", "bound_again"), "open": ("not_established", "unknown_function"), "use": ("use", "operation")}
    assert len(rows) == 2 and {tuple(r[4:6]) for r in rows} == {reasons[want]}


@pytest.mark.parametrize("name", NAMED)
def test_a_call_whose_family_stands_elsewhere(name, stored):
    """The coordinator's case: `crypto_kem_keypair(pk, sk)` was a mention where only a comment names ML-KEM-768."""
    asked = 0
    for n, line in enumerate(NAMED[name][1].split("\n"), 1):
        rows = {r[4] for r in stored[f"named/{name}"]["said"] if r[1] == n and r[3:5] != ["comment", "mention"]}
        want = {"CALL": {"not_established"}, "USE": {"use"}, "SAID": {"mention"}, "NOTHING": set()}
        for word, uses in want.items():
            if word in line.split():
                asked += 1
                assert rows == uses or word == "SAID" and not rows, (n, rows)
    assert asked


@pytest.mark.parametrize("name", SETTINGS)
def test_a_setting_and_a_label(name, stored):
    _, _, line, family, use = SETTINGS[name]
    rows = [r for r in stored[f"setting/{name}"]["said"] if r[1] == line and r[2] == family]
    assert rows and {r[4] for r in rows} == {use}


@pytest.mark.parametrize("name", [n for n in SETTINGS if n.startswith(("group_", "name_", "scalar_"))])
def test_a_label_makes_nothing_ready(name, stored):
    said = stored[f"setting/{name}"]["said"]
    assert said[-1][2] == ("unknown" if name.startswith("name_") else "not_established") and "use" not in {r[4] for r in said}


OFFICIAL = json.loads((ROOT / "src/qrp_mcp/data/official_names.json").read_text(encoding="utf-8"))["sources"]


@pytest.mark.parametrize("source", OFFICIAL, ids=lambda s: s["what"].split(":")[0])
def test_every_official_constant_is_no_name_of_somebody(source):
    """Finding 4: over the whole table, as itself, quoted and as a member, for each family the constant names."""
    wrong, asked = [], 0
    for name in source["names"]:
        for line in (f"algorithm = {name.replace('*', 'x9Yz')}", f'key_spec: "{name.replace("*", "x9Yz")}"', f"algorithm = lib.Spec.{name.replace('*', 'x9Yz')}"):
            for family in notuse._SPELLED:
                if any(h >= 0 for h in notuse._hits(line.lower(), line.lower(), 0, len(line), family)):
                    asked += 1
                    wrong += [(line, family)] if notuse._is_a_name(line.lower(), family) else []
    assert wrong == [] and asked and source["source"].startswith("https://")


def test_both_engines_hold_one_table_of_official_names():
    assert (ROOT / "src/qrp_mcp/data/official_names.json").read_bytes() == (ROOT / "crates/qrpscan/rules/official_names.json").read_bytes()


_JWT_GO = 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc f(c jwt.Claims) *jwt.Token {\n\treturn jwt.NewWithClaims(jwt.SigningMethod@, c)\n}\n'
_JWT_JAVA = "import com.nimbusds.jose.*;\nclass A { JWSHeader h = new JWSHeader(JWSAlgorithm.@); }\n"


@pytest.mark.parametrize("name, curve, strength", [("ES256", "P-256", 128), ("ES384", "P-384", 192), ("ES512", "P-521", 256)])
@pytest.mark.parametrize("path, text", [("a.go", _JWT_GO), ("A.java", _JWT_JAVA), ("jwt.yaml", "jwt:\n  algorithm: @\n"), ("a.py", 'import jwt\nt = jwt.encode(p, k, algorithm="@")\n'),
                                        ("a.js", "const jwt = require('jsonwebtoken');\nconst t = jwt.sign(p, k, { algorithm: '@' });\n")])
def test_the_name_of_a_jws_algorithm_says_its_curve(path, text, name, curve, strength, tmp_path):
    """Finding 8: RFC 7518, 3.4."""
    result = scan_directory(write(tmp_path, {path: text.replace("@", name)}))
    mandates.apply(result, ["nist-ir-8547"], date(2027, 1, 1), None)
    rows = [r for c in result["evidence"].values() if isinstance(c, list) for r in c if isinstance(r, dict) and r.get("algorithm") == "ECDSA"]
    assert rows and {(tuple(nist_status.curves(r, "ECDSA")), nist_status.security_strength(r, "ECDSA")) for r in rows} == {((curve,), strength)}
    assert all(r["mandates"]["nist-ir-8547"]["status"] != "not_established" for r in rows)


@pytest.mark.parametrize("text, curves", [("ES256K", ["secp256k1"]), ('["ES256", "ES512"]', ["P-256", "P-521"]), ("AES256", []), ("ES2560", []), ("cose.ES256", []), ("ES256 on brainpoolP256r1", ["brainpoolP256r1"])])
def test_what_else_reads_like_one(text, curves):
    assert nist_status.curves({"excerpt": text}, "ECDSA") == curves


def test_the_gate_on_a_name_handed_over(tmp_path):
    def gate(name: str) -> bool:
        return failon.apply(scan(write(tmp_path / name, {"a.py": BOUND[name][0]})), ["weak"])
    assert [n for n in BOUND if BOUND[n][2] == "use" and not gate(n)] == []


def test_a_literal_over_lines_and_one_cut_off():
    assert literals.spans("`a${b", ".js") == () and literals.spans("`a", ".go") == ()
    assert [(s.kind, s.start, s.end) for s in literals.spans("x = y / z / 2 /* c */", ".js")] == [("c", 14, 21)]


@pytest.mark.parametrize("ext, text", [(".js", "x = `" + "${`" * 30000), (".js", "=/[" * 60000), (".js", "`a${" * 30000 + "}`" * 30000), (".js", "a / b /* c */ " * 20000), (".kt", '"${' * 40000), (".rs", 'r#"' * 40000), (".rs", "/*" * 60000),
                                       (".php", "<?php " + "<<<A\n" * 30000), (".cs", '"""' * 40001), (".cpp", 'R"a(' * 40000), (".java", '\\"""' * 40000), (".swift", '#"' * 40000), (".js", "(" * 100000 + "/a/")])
def test_hostile_literals_are_read_quickly(ext, text):
    import time
    began = time.perf_counter()
    literals.spans(text, ext)
    assert time.perf_counter() - began < 10


def test_the_stored_answers_are_these(stored, tmp_path):
    """The Rust twin (tests_w31.rs, literals.rs) is held to this file."""
    kept = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert kept["documents"] == {k: json.loads(json.dumps(stored[k])) for k in documents()}
    texts = sorted({("." + path.rsplit(".", 1)[1], text) for path, text in documents().values()}) + ODD
    assert kept["long"] == {"files": LONG, "fingerprint": scan(write(tmp_path, LONG))["coverage_fingerprint"]}
    assert kept["literals"] == [read(*t) for t in texts]


def _counted(monkeypatch, owner, name):
    calls, real = [], getattr(owner, name)
    monkeypatch.setattr(owner, name, lambda *a, **k: calls.append(1) or real(*a, **k))
    return calls


def test_a_line_of_a_megabyte(tmp_path):
    """Finding 11: the Rust engine's search for a literal ran out of stack there, and its document said so."""
    said = line(tmp_path)
    assert said[2] is None and json.loads(FIXTURE.read_text(encoding="utf-8"))["line"]["said"] == json.loads(json.dumps(said))


def test_many_calls_on_one_name_are_read_once(monkeypatch, tmp_path):
    """Finding 9: 3,000 `h.update("md5")` on one object took 58 seconds; what is assigned to `h` was read for each of them."""
    calls = _counted(monkeypatch, symuse._Held, "_assigned")
    text = "import hmac\n\ndef f(k):\n    h = hmac.new(k, b'', 'sha256')\n" + '    h.update("md5")\n' * 400
    rows = [r for r in scan(write(tmp_path, {"a.py": text}))["evidence"]["source_code"] if r["algorithm"] == "MD5"]
    assert len(calls) < 40 and {r["use"] for r in rows} == {"mention"}


def test_many_jumps_in_one_block_are_read_once(monkeypatch):
    """Finding 9: 3,000 lines `; return a` in one block took 17 seconds."""
    calls = _counted(monkeypatch, unrun._Blocks, "statement")
    text = "function f(a) {\n c();\n" + "; return a\n" * 3000 + "}\n"
    dead = unrun._never_braces(unrun._File(text, ".js"), ".js")
    assert len(dead) == 1 and len(calls) < 9100
