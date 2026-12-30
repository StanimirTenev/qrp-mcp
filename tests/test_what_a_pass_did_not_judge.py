"""B1 M5, M6, M12, S4, K6: a gate passed and the command line said nothing of the folders left out
by name, the files not read, the test code that would have failed and the key sizes nobody could
read. One line says it; `--strict` makes it a failure; `--min-coverage` works with --fail-on."""

from __future__ import annotations

import json

import pytest

from qrp_mcp import server
from test_fail_on import _tree

MD5 = "import hashlib\nh = hashlib.md5(p)\n"
RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size={})\n"
CLEAN = {"a.py": "x = 1\n"}
WEAK = ["--fail-on", "weak"]


@pytest.fixture(autouse=True)
def _python(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


def _run(tmp_path, capsys, files, *args, name="repo"):
    tree, out = _tree(tmp_path, files, name), tmp_path / "out.json"
    try:
        code = server.scan_to_file([str(tree), "--out", str(out), *args])
    except SystemExit as stop:
        return stop.code, capsys.readouterr().err, None
    said = [x for x in capsys.readouterr().err.splitlines() if "not judged" in x or "--strict" in x]
    return code, said, json.loads(out.read_text(encoding="utf-8"))


CASES = {
    "vendor": ({"vendor/v.py": MD5, "build/b.py": MD5}, "2 file(s) in folders left out by name (build/, vendor/)",
               "folders_left_out_by_name", {"build": 1, "vendor": 1}),
    "sql": ({"a.sql": "select 1\n"}, "1 file(s) were not read", "files_not_read", 1),
    "pem": ({"k.pem": "-----BEGIN PRIVATE KEY-----\nxx\n-----END PRIVATE KEY-----\n"},
            "1 file(s) not decoded (k.pem)", "files_not_decoded", ["k.pem"]),
    "deep": ({"d.json": "[" * 300 + "]" * 300}, "1 file(s) not decoded (d.json)", "files_not_decoded", ["d.json"]),
    "tests": ({"tests/test_a.py": MD5}, "1 row(s) of test code that would have failed",
              "test_code_that_would_have_failed", 1),
    "size": ({"k.py": RSA.format("int(BITS)")}, "1 key size(s) not determined (k.py:2)",
             "key_sizes_not_determined", {"count": 1, "places": [{"path": "k.py", "line": 2}]}),
}


@pytest.mark.parametrize("case", CASES)
def test_a_pass_says_what_it_did_not_judge(tmp_path, capsys, case):
    files, words, field, value = CASES[case]
    code, said, r = _run(tmp_path, capsys, {**CLEAN, **files}, *WEAK)
    assert code == 0 and len(said) == 1 and words in said[0], said
    assert said[0].startswith("qrp-mcp: passed, not judged: ")
    assert r["not_judged"][field] == value
    code, said, r = _run(tmp_path, capsys, {}, *WEAK, "--strict")
    assert code == 1 and len(said) == 1 and words in said[0], said
    assert r["fail_on"]["weak"]["gate"] != "fail" and r["not_judged"]["strict"] is True


def test_a_pass_over_everything_says_nothing(tmp_path, capsys):
    files = {**CLEAN, "k.py": RSA.format(3072), "j.py": "t = jwt.encode(p, key, algorithm='RS256')\n",
             ".git/HEAD": "ref: x\n"}
    code, said, r = _run(tmp_path, capsys, files, *WEAK, "--strict")
    assert (code, said) == (0, []) and "not_judged" not in r


def test_a_readme_and_a_picture_do_not_fail_strict_and_notes_do(tmp_path, capsys):
    quiet = {"README.md": "x\n", "docs/a.PNG": "x", "LICENSE": "x\n", "LICENSE-MIT": "x\n", ".gitignore": "x\n"}
    code, said, r = _run(tmp_path, capsys, {**CLEAN, **quiet}, *WEAK, "--strict")
    assert (code, said) == (0, []) and r["coverage"]["scope"]["files_not_examined"] == 5
    code, said, r = _run(tmp_path, capsys, {"notes.txt": "x\n", "license.bin": "x"}, *WEAK, "--strict")
    assert code == 1 and r["not_judged"]["files_not_read"] == 2


def test_a_gate_that_fails_says_why_and_no_more(tmp_path, capsys):
    code, said, r = _run(tmp_path, capsys, {"a.py": MD5, "a.sql": "x\n"}, *WEAK, "--strict")
    assert (code, said) == (1, []) and "not_judged" not in r


def test_a_mandate_that_passes_says_it_too(tmp_path, capsys):
    ask = ["--mandate", "nist-ir-8547", "--as-of", "2026-01-01"]
    files = {"vendor/v.py": MD5, "a.py": "x = 1\n"}
    code, said, _ = _run(tmp_path, capsys, files, *ask, "--min-coverage", "100")
    assert code == 0 and "vendor/" in said[0]
    assert _run(tmp_path, capsys, {}, *ask, "--strict")[0] == 1


def test_no_gate_says_nothing(tmp_path, capsys):
    code, said, r = _run(tmp_path, capsys, {**CLEAN, "a.sql": "x\n"})
    assert (code, said) == (0, []) and "not_judged" not in r


def test_min_coverage_works_with_fail_on_alone(tmp_path, capsys):
    files = {**CLEAN, "a.sql": "x\n"}
    code, _, r = _run(tmp_path, capsys, files, *WEAK, "--min-coverage", "80")
    block = r["fail_on"]["weak"]
    assert (code, block["gate"], block["count"]) == (1, "fail", 0)
    assert block["gate_failed_because"].startswith("coverage 50.0% is below --min-coverage 80%")
    code, said, r = _run(tmp_path, capsys, files, *WEAK, "--min-coverage", "50")
    assert (code, r["fail_on"]["weak"]["gate"]) == (0, "not_established") and len(said) == 1


@pytest.mark.parametrize("option", [["--strict"], ["--min-coverage", "50"]])
def test_a_condition_of_a_gate_needs_a_gate(tmp_path, capsys, option):
    code, said, _ = _run(tmp_path, capsys, CLEAN, *option)
    assert code == 2 and "needs --mandate or --fail-on" in said
