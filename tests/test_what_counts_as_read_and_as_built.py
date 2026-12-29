"""B1 M4, M8, M9, M10, M11: a file of bytes that are no text is not read; a file named `con.py` is in
the folder; `#if 0` code does not trip the gate and a Jinja template does; an empty path is refused."""

from __future__ import annotations

import os
import random

import pytest

from qrp_mcp import server
from qrp_mcp.certificates import not_text
from qrp_mcp.scan import scan_directory
from test_fail_on import _key, _scan, _tree
from test_one_file_never_stops_the_scan import _call

MD5 = "import hashlib\nh = hashlib.md5(p)\n"
CYRILLIC = "# \u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0430 \u043d\u0430 \u043a\u043b\u044e\u0447\u0430\n" * 30


@pytest.fixture(autouse=True)
def _python(monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")


NO_TEXT = {
    "utf-32 with its mark": MD5.encode("utf-32"), "utf-32-le": MD5.encode("utf-32-le"),
    "utf-32-be": MD5.encode("utf-32-be"), "ebcdic": (MD5 * 5).encode("cp037"),
    "ebcdic 500": (MD5 * 300).encode("cp500"), "random": random.Random(1).randbytes(3000),
    "random long": random.Random(2).randbytes(30_000), "zeros": bytes(5000),
}
TEXT = {
    "utf-16": MD5.encode("utf-16"), "utf-16-le": MD5.encode("utf-16-le"), "utf-8": (CYRILLIC + MD5).encode(),
    "utf-16-be": MD5.encode("utf-16-be"), "utf-16 cyrillic": (CYRILLIC + MD5).encode("utf-16-le"),
    "utf-8 cut at 4096": b"#" + "\u0436".encode() * 5000 + b"\n" + MD5.encode(),
    "latin-1": (MD5 + "# caf\xe9\n").encode("latin-1"), "cp1251": (CYRILLIC + MD5).encode("cp1251"),
    "koi8-r": (CYRILLIC + MD5).encode("koi8-r"), "shift-jis": ("# \u6697\u53f7\u5316\u306e\u9375\n" * 30 + MD5).encode("shift_jis"),
    "gbk": ("# \u52a0\u5bc6\u5bc6\u94a5\n" * 30 + MD5).encode("gbk"), "a form feed": ("\x0c" + MD5).encode(),
    "one stray NUL": MD5.encode() + b"# \x00\xe9\n", "a script with an archive": MD5.encode() * 200 + random.Random(3).randbytes(9000),
}


@pytest.mark.parametrize("name", [*NO_TEXT, *TEXT])
def test_bytes_that_are_no_text_are_not_read(tmp_path, name):
    raw = {**NO_TEXT, **TEXT}[name]
    assert not_text(raw) is (name in NO_TEXT)
    if name in ("utf-32 with its mark", "ebcdic", "random", "latin-1", "a script with an archive"):
        (tmp_path / "a.py").write_bytes(raw)
        r = scan_directory(tmp_path, settings=None)
        unread = ["a.py"] if name in NO_TEXT else []
        assert (r["unreadable_files"], r["files_read"]) == (unread, [] if unread else ["a.py"])
        assert bool(r["evidence"]["source_code"]) is not bool(unread)
        assert r["coverage"]["accounts_for_every_file"]


def test_a_key_in_bytes_is_still_read(tmp_path):
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "k.der").write_bytes(key.private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption()))
    r = scan_directory(tmp_path, settings=None)
    assert (r["unreadable_files"], len(r["evidence"]["embedded_keys"])) == ([], 1)


@pytest.mark.skipif(os.name != "nt", reason="the names are reserved on Windows alone")
def test_a_file_with_a_reserved_name_is_counted(tmp_path):
    (tmp_path / "a.py").write_text(MD5)
    held = ["\\\\?\\" + str(tmp_path / n) for n in ("con.py", "nul.py")]
    for path in held:
        with open(path, "w") as f:
            f.write(MD5)
    try:
        r = scan_directory(tmp_path, settings=None)
    finally:
        for path in held:
            os.remove(path)
    assert (r["files_present"], r["files_read"], r["unreadable_files"]) == (3, ["a.py"], ["con.py", "nul.py"])


OFF = "#include <openssl/evp.h>\n#if 0\nint f(){{ {}; }}\n#endif\n"


def test_code_no_build_holds_does_not_trip_the_gate(tmp_path):
    for n, call in enumerate(("EVP_md5()", "RSA_generate_key_ex(r, 1024, e, 0)")):
        code, doc = _scan(tmp_path, _tree(tmp_path, {"a.c": OFF.format(call)}, f"off{n}"), "--fail-on", "weak")
        assert (code, doc["fail_on"]["weak"]["not_counted"]["not_built"]) == (0, 1)
        assert {i.get("build_state") for i in doc["evidence"]["source_code"]} == {"off"}


@pytest.mark.parametrize("gate", ["#if 1", "#ifdef LEGACY", "#ifndef NO_MD5"])
def test_code_a_build_can_hold_still_trips_it(tmp_path, gate):
    text = OFF.format("EVP_md5()").replace("#if 0", gate)
    assert _scan(tmp_path, _tree(tmp_path, {"a.c": text}), "--fail-on", "weak")[0] == 1


def test_a_key_under_if_0_is_still_in_the_tree(tmp_path):
    lines = "".join(f'"{x}\\n"\n' for x in _key().splitlines())
    text = f"#if 0\nstatic const char *k =\n{lines};\n#endif\n"
    code, doc = _scan(tmp_path, _tree(tmp_path, {"a.c": text}), "--fail-on", "weak")
    assert (code, len(doc["evidence"]["embedded_keys"])) == (1, 1)


CONF = "ssl_protocols TLSv1;\nssl_ciphers RC4-SHA;\n"


@pytest.mark.parametrize("name,code", [
    ("nginx.conf.j2", 1), ("templates/nginx.conf", 1), ("templates/nginx.conf.j2", 1),
    ("nginx.conf.example", 0), ("nginx.conf.sample", 0), ("nginx.conf.tmpl", 0)])
def test_what_a_template_is_for_the_gate_is_what_it_is_for_the_scan(tmp_path, name, code):
    got, doc = _scan(tmp_path, _tree(tmp_path, {name: CONF}), "--fail-on", "weak")
    listed = [t["path"] for t in (doc.get("templates") or {}).get("files", [])]
    assert (got, bool(doc["findings"]), listed) == (code, bool(code), [] if code else [name])


def test_an_empty_path_is_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.py").write_text(MD5)
    for argv in (["scan", ""], ["cbom", " "], ["control", "", "--seed", "1"], ["scan", ".", "--baseline", ""],
                 ["scan", ".", "--out", ""]):
        with pytest.raises(SystemExit) as stop:
            server.main(argv)
        assert stop.value.code == 2 and "is empty" in capsys.readouterr().err, argv
    for tool in ("scan_repo", "export_cbom", "run_self_seeded_control"):
        assert "the path is empty" in _call(tool, {"path": ""})
    with pytest.raises(SystemExit) as stop:
        server.main(["scan", ".", "--out", str(tmp_path / "o.json")])
    assert stop.value.code == 0
