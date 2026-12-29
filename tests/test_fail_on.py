"""`scan --fail-on new|weak`: exit 1 on something new or weak in product code, and say where.

Suppressed rows, test code and templates do not trip it; each has the same line as a control that
does. A baseline that cannot be read, or was made with another scope, is exit 2 and never a pass."""
from __future__ import annotations

import json

import pytest

from qrp_mcp import server

IMPORT = "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
MD5 = "a = hashlib.md5(b'x')\n"
RSA1024 = "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
RSA3072 = "k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"
EC = "e = ec.generate_private_key(ec.SECP256R1())\n"


def _key():
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519.Ed25519PrivateKey.generate().private_bytes(
        s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode()


KEY = _key()


@pytest.fixture(params=["python", "rust"])
def engine(request, monkeypatch):
    if request.param == "rust":
        qrpscan = pytest.importorskip("qrpscan")
        from qrp_mcp import __version__
        if qrpscan.PORT_OF != f"qrp-mcp {__version__}":
            pytest.skip("qrpscan is a port of another release")
        monkeypatch.delenv("QRP_ENGINE", raising=False)
    else:
        monkeypatch.setenv("QRP_ENGINE", "python")
    return request.param


def _tree(tmp_path, files, name="repo"):
    tree = tmp_path / name
    for rel, text in files.items():
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(text, encoding="utf-8", newline="\n")
    return tree


def _scan(tmp_path, tree, *extra):
    out = tmp_path / "out.json"
    out.unlink(missing_ok=True)
    try:
        code = server.scan_to_file([str(tree), "--out", str(out), *extra])
    except SystemExit as stop:
        return stop.code, None
    return code, json.loads(out.read_text(encoding="utf-8"))


def _baseline(tmp_path, tree, *extra):
    base = tmp_path / "base.json"
    assert _scan(tmp_path, tree, "--write-baseline", str(base), *extra)[0] == 0
    return base


def _places(doc, value):
    return [(p["path"], p["family"]) for p in doc["fail_on"][value]["places"]]


NGINX = "ssl_protocols TLSv1 TLSv1.3;\nssl_ciphers RC4-SHA;\n"


@pytest.mark.parametrize("files,expected", [
    # a template of a configuration (row 816), beside the same file under its own name
    ({"nginx.conf.sample": NGINX}, []),
    ({"nginx.conf": NGINX}, [("nginx.conf", "TLSv1.0"), ("nginx.conf", "RC4")]),
    ({"a.py": IMPORT + MD5}, [("a.py", "MD5")]),
    ({"a.py": IMPORT + RSA1024}, [("a.py", "RSA")]),
    ({"nginx.conf": "ssl_protocols TLSv1 TLSv1.3;\n"}, [("nginx.conf", "TLSv1.0")]),
    ({"config/master.key": KEY}, [("config/master.key", "PRIVATE KEY")]),
    # controls: large enough, not for security, a comment, a protocol switched off
    ({"a.py": IMPORT + RSA3072 + EC}, []),
    ({"a.py": IMPORT + "a = hashlib.md5(b'x', usedforsecurity=False)\n"}, []),
    ({"a.py": IMPORT + "# hashlib.md5(b'x') was here\n"}, []),
    ({"nginx.conf": "ssl_protocols TLSv1.3;\n"}, []),
    # set aside, beside the first case as their control
    ({"tests/test_a.py": IMPORT + MD5}, []),
    ({"a.py": IMPORT + MD5.rstrip() + "  # qrp:ignore MD5 a cache key\n"}, []),
])
def test_weak(tmp_path, capsys, engine, files, expected):
    code, doc = _scan(tmp_path, _tree(tmp_path, files), "--fail-on", "weak")
    assert doc["coverage"]["instrument"]["engine"].startswith(
        "qrpscan" if engine == "rust" else "python")
    assert (_places(doc, "weak"), code) == (expected, 1 if expected else 0)
    said = capsys.readouterr().err
    assert (f"--fail-on weak: {len(expected)} place(s)" in said) is bool(expected)
    for path, family in expected:
        assert f"{path}:" in said and family in said


def test_what_is_set_aside_is_counted(tmp_path):
    tree = _tree(tmp_path, {"tests/test_a.py": IMPORT + MD5,
                            "a.py": IMPORT + MD5.rstrip() + "  # qrp:ignore MD5 a cache key\n"})
    aside = _scan(tmp_path, tree, "--fail-on", "weak")[1]["fail_on"]["weak"]["not_counted"]
    assert (aside["test_code"], aside["suppressed"]) == (1, 1)


def test_a_template_does_not_trip_it():
    from qrp_mcp import failon
    row = {"path": "deploy/x.conf", "line": 1, "algorithm": "MD5", "evidence_kind": "call",
           "in_test_code": False}
    result = {"findings": [{"algorithm_family": "MD5", "raw_value": "MD5",
                            "classification": "deprecated_weak"}],
              "evidence": {"source_code": [row]}, "coverage": {"scope": {}}}
    assert failon.apply(result, ["weak"]) is True
    result["templates"] = {"files": [{"path": "deploy/x.conf"}]}
    assert failon.apply(result, ["weak"]) is False
    assert result["fail_on"]["weak"]["not_counted"]["template"] == 1


def test_new(tmp_path, capsys):
    tree = _tree(tmp_path, {"a.py": IMPORT + RSA3072 + MD5})
    base = _baseline(tmp_path, tree)
    gate = ("--baseline", str(base), "--fail-on", "new")
    code, doc = _scan(tmp_path, tree, *gate)
    assert (code, doc["fail_on"]["new"]["gate"]) == (0, "pass")
    # moved down, not new; then one new use
    (tree / "a.py").write_text("# header\n" + IMPORT + RSA3072 + MD5, encoding="utf-8")
    assert _scan(tmp_path, tree, *gate)[0] == 0
    (tree / "b.py").write_text(IMPORT.splitlines()[0] + "\n" + MD5, encoding="utf-8")
    capsys.readouterr()
    code, doc = _scan(tmp_path, tree, *gate)
    assert (code, _places(doc, "new")) == (1, [("b.py", "MD5")])
    assert "--fail-on new: 1 place(s)" in (said := capsys.readouterr().err) and "b.py:2" in said
    # without the option the same new row is reported and exits 0, as before
    assert _scan(tmp_path, tree, "--baseline", str(base))[0] == 0


@pytest.mark.parametrize("command,because", [
    ("cosign sign --key cosign.key app", "signing command"),
    ("gpg --encrypt -r x f", "public-key encryption command"),
])
def test_a_new_command_in_a_pipeline_is_new(tmp_path, command, because):
    """The scan lists it as a finding, whatever the key: `new` does not pass over it."""
    flow = ".github/workflows/r.yml"
    tree = _tree(tmp_path, {flow: "on: push\njobs:\n  a:\n    steps:\n      - run: make\n"})
    base = _baseline(tmp_path, tree)
    gate = ("--baseline", str(base), "--fail-on", "new")
    assert _scan(tmp_path, tree, *gate)[0] == 0
    _tree(tmp_path, {flow: f"on: push\njobs:\n  a:\n    steps:\n      - run: {command}\n"})
    code, doc = _scan(tmp_path, tree, *gate)
    assert (code, [p["because"] for p in doc["fail_on"]["new"]["places"]]) == (1, [because])
    assert _scan(tmp_path, tree, "--fail-on", "weak")[0] == 0


def test_new_is_not_tripped_by_what_is_set_aside(tmp_path):
    tree = _tree(tmp_path, {"a.py": IMPORT + RSA3072})
    base = _baseline(tmp_path, tree)
    _tree(tmp_path, {"tests/test_b.py": IMPORT + MD5,
                     "c.py": IMPORT.splitlines()[0] + "\n" + MD5.rstrip()
                             + "  # qrp:ignore MD5 a cache key\n",
                     "d.go": "package d\nimport \"crypto/mlkem\"\n"
                             "func K() { mlkem.GenerateKey768() }\n",
                     "e.py": "# hashlib.md5 was here\n"})
    code, doc = _scan(tmp_path, tree, "--baseline", str(base), "--fail-on", "new")
    block = doc["fail_on"]["new"]
    # test code holds the import's rows too, so only the least is held there
    assert (code, block["places"]) == (0, []), block
    assert block["not_counted"]["suppressed"] == 1
    assert block["not_counted"]["test_code"] >= 1 and block["not_counted"]["post_quantum"] >= 1


def test_many_places_are_bounded(tmp_path, capsys):
    tree = _tree(tmp_path, {"a.py": IMPORT + MD5 * 30})
    code, doc = _scan(tmp_path, tree, "--fail-on", "weak")
    block = doc["fail_on"]["weak"]
    assert (code, block["count"], len(block["places"]), block["places_not_shown"]) == (1, 30, 20, 10)
    assert "and 25 more" in capsys.readouterr().err


def test_unread_files_are_not_a_pass(tmp_path, capsys):
    tree = _tree(tmp_path, {"a.py": "x = 1\n", "b.bin": "?\n"})
    code, doc = _scan(tmp_path, tree, "--fail-on", "weak")
    assert (code, doc["fail_on"]["weak"]["gate"]) == (0, "not_established")
    assert "1 file(s) were not read" in capsys.readouterr().err


def test_a_baseline_that_cannot_answer_is_an_error(tmp_path, capsys):
    tree = _tree(tmp_path, {"a.py": IMPORT + MD5})
    base = _baseline(tmp_path, tree)
    good = json.loads(base.read_text(encoding="utf-8"))

    def refused(text, *extra):
        base.write_text(text, encoding="utf-8")
        capsys.readouterr()
        code, doc = _scan(tmp_path, tree, "--baseline", str(base), "--fail-on", "new", *extra)
        assert (code, doc) == (2, None), text[:80]
        return capsys.readouterr().err

    refused("not json")
    refused("{}")
    refused(json.dumps({**good, "entries": "none"}))
    refused(json.dumps({**good, "entries": [{"key": 1}]}))
    assert "does not say what it was made from" in refused(
        json.dumps({k: v for k, v in good.items() if k != "scope"}))
    assert "another scope" in refused(json.dumps(
        {**good, "scope": {**good["scope"], "directory_in_repository": "src"}}))
    assert "made from another one" in refused(json.dumps(
        {**good, "entries": [{**good["entries"][0], "path": "elsewhere/z.py"}]}))
    # control: the file as written passes
    base.write_text(json.dumps(good), encoding="utf-8")
    assert _scan(tmp_path, tree, "--baseline", str(base), "--fail-on", "new")[0] == 0
    # no baseline at all, a missing one, and one being written
    assert _scan(tmp_path, tree, "--fail-on", "new")[0] == 2
    assert _scan(tmp_path, tree, "--fail-on", "new", "--baseline", str(tmp_path / "no"))[0] == 2
    assert _scan(tmp_path, tree, "--fail-on", "new", "--baseline", str(base),
                 "--write-baseline", str(base))[0] == 2


def test_another_directory_or_exclude_is_another_scope(tmp_path):
    tree = _tree(tmp_path, {"src/a.py": IMPORT + MD5, "old/b.py": IMPORT + MD5})
    (tree / ".git").mkdir()
    base = _baseline(tmp_path, tree)
    gate = ("--baseline", str(base), "--fail-on", "new")
    assert _scan(tmp_path, tree, *gate)[0] == 0
    assert _scan(tmp_path, tree / "src", *gate)[0] == 2
    (tree / ".qrp.toml").write_text('exclude = ["old/"]\n', encoding="utf-8")
    assert _scan(tmp_path, tree, *gate)[0] == 2


def test_the_baseline_of_the_config_file(tmp_path):
    tree = _tree(tmp_path, {"a.py": IMPORT + RSA3072})
    (tree / ".qrp.toml").write_text('baseline = "../base.json"\n', encoding="utf-8")
    _baseline(tmp_path, tree)
    assert _scan(tmp_path, tree, "--fail-on", "new")[0] == 0
    (tree / "b.py").write_text(IMPORT + MD5, encoding="utf-8")
    assert _scan(tmp_path, tree, "--fail-on", "new")[0] == 1


def test_sarif_carries_it(tmp_path):
    tree = _tree(tmp_path, {"a.py": IMPORT + MD5})
    code, doc = _scan(tmp_path, tree, "--format", "sarif", "--fail-on", "weak")
    assert (code, doc["runs"][0]["properties"]["fail_on"]["weak"]["count"]) == (1, 1)
