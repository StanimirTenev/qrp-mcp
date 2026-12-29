"""Row 974 (0.59.2): 0.59.1 stopped the whole scan (exit 2, "invalid literal for int() with base
0: '0644'") on an octal number in a `#define` -- the value row 959 reads was handed to int(x, 0).

* Every place that turns a `#define` / `#if` value into a number reads it as C does: octal (`0644`,
  `00`), hex, binary, any u/l suffix. Anything else (`08`, `0x`, an expression, another macro, a run
  of thousands of digits) is "value not determined", never an error.
* A file the preprocessor pass cannot read leaves its rows without a state and is named under
  `build_state_not_read` with the class of the error; the scan of every other file goes on.
* The same shape elsewhere (found by fuzzing the test tree): a value `str.isdigit()` accepts and
  int() does not (`²`), and a number longer than Python's 4300-digit limit.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from qrp_mcp import preproc
from qrp_mcp.scan import scan_directory
from qrp_mcp.server import scan_repo

_RSA = "void f(void){ RSA_generate_key_ex(0,2048,0,0); }\n"
_REPRO = "#include <openssl/rsa.h>\n#define MODE 0644\n" + _RSA


def _tree(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


def _cli(tree: Path, out: Path) -> dict:
    r = subprocess.run([sys.executable, "-m", "qrp_mcp.server", "scan", str(tree), "--no-config",
                        "--level", "full", "--out", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-400:]
    return json.loads(out.read_text())


def _rsa_2048(result: dict, path: str) -> list[dict]:
    return [e for e in result["evidence"]["source_code"]
            if e["path"] == path and e["algorithm"] == "RSA" and e.get("key_size") == 2048]


@pytest.mark.parametrize("text,value", [
    ("0644", 0o644), ("00", 0), ("0", 0), ("0x1F", 31), ("0X1f", 31), ("0b101", 5), ("0B1", 1),
    ("0644U", 0o644), ("1UL", 1), ("0x10ull", 16), ("(0644)", 0o644), (" ( 1 ) ", 1), ("42", 42),
])
def test_974_c_literals_have_their_value(text, value):
    assert preproc.c_int(text) == value


@pytest.mark.parametrize("text", [
    "08", "09", "0x", "0b", "0b2", "0x1G", "1+2", "(1 << 4)", "FOO", "", "1.0", "-1", "0644 X",
    "1" * 5000,
])
def test_974_anything_else_is_not_determined(text):
    assert preproc.c_int(text) is None


def test_974_the_repro_scans_through_the_cli_and_the_tool(tmp_path):
    tree = _tree(tmp_path / "tree", {"okt.c": _REPRO})
    for result in (_cli(tree, tmp_path / "out.json"), scan_repo.fn(str(tree))
                   if hasattr(scan_repo, "fn") else scan_repo(str(tree))):
        assert _rsa_2048(result, "okt.c"), "the RSA call next to `#define MODE 0644` is lost"


@pytest.mark.parametrize("define,state", [
    ("#define USE_LEGACY 00\n", "off"),
    ("#define USE_LEGACY 0x0\n", "off"),
    ("#define USE_LEGACY 0b0\n", "off"),
    ("#define USE_LEGACY 0UL\n", "off"),
    ("#define USE_LEGACY 0644\n", "active"),
    ("#define USE_LEGACY 0b1\n", "active"),
    ("#define USE_LEGACY 1U\n", "active"),
    ("#define USE_LEGACY 08\n", "conditional"),
    ("#define USE_LEGACY 0x\n", "conditional"),
    ("#define USE_LEGACY (1 << 2)\n", "conditional"),
    ("#define USE_LEGACY OTHER_MACRO\n", "conditional"),
])
def test_974_the_value_decides_if_as_c_reads_it(tmp_path, define, state):
    text = "#include <openssl/rsa.h>\n" + define + "#if USE_LEGACY\n" + _RSA + "#endif\n"
    result = scan_directory(_tree(tmp_path, {"f.c": text}))
    rows = _rsa_2048(result, "f.c")
    assert rows and rows[0].get("build_state") == state, (define, rows)


@pytest.mark.parametrize("cond,state", [("0644", "active"), ("00", "off"), ("0b0", "off"),
                                        ("09", "conditional")])
def test_974_a_literal_in_the_if_itself(tmp_path, cond, state):
    text = "#include <openssl/rsa.h>\n#if " + cond + "\n" + _RSA + "#endif\n"
    rows = _rsa_2048(scan_directory(_tree(tmp_path, {"f.c": text})), "f.c")
    assert rows and rows[0].get("build_state") == state, (cond, rows)


def test_974_a_file_the_pass_cannot_read_does_not_stop_the_scan(tmp_path, monkeypatch):
    # The guard, independent of any literal: make the pass fail on one file.
    real = preproc._file_values

    def failing(defines):
        if any(rest.strip().startswith("BROKEN") for _l, _w, rest, _s in defines):
            raise ValueError("invalid literal quoted from the scanned file: SECRET")
        return real(defines)

    monkeypatch.setattr(preproc, "_file_values", failing)
    tree = _tree(tmp_path, {
        "bad.c": "#include <openssl/rsa.h>\n#define BROKEN 1\n" + _RSA,
        "good.c": "#include <openssl/rsa.h>\n#define OFF 0\n#if OFF\n" + _RSA + "#endif\n",
    })
    result = scan_directory(tree)
    assert result["build_state_not_read"] == [{"path": "bad.c", "error": "ValueError"}]
    assert "SECRET" not in json.dumps(result["build_state_not_read"])
    assert _rsa_2048(result, "bad.c") and "build_state" not in _rsa_2048(result, "bad.c")[0]
    assert _rsa_2048(result, "good.c")[0].get("build_state") == "off", "the other file lost its state"


def test_974_the_cli_exits_0_when_the_pass_fails_on_a_file(tmp_path, monkeypatch):
    from qrp_mcp import server

    def failing(defines):
        raise ValueError("boom")

    monkeypatch.setattr(preproc, "_file_values", failing)
    monkeypatch.setenv("QRP_ENGINE", "python")       # what is broken here is the Python pass
    tree = _tree(tmp_path / "tree", {"bad.c": "#define X 1\n" + _RSA, "ok.py": "import rsa\n"})
    out = tmp_path / "out.json"
    with pytest.raises(SystemExit) as done:
        server.main(["scan", str(tree), "--no-config", "--out", str(out)])
    assert done.value.code == 0
    assert json.loads(out.read_text())["build_state_not_read"][0]["path"] == "bad.c"


def test_974_no_key_when_every_file_was_read(tmp_path):
    assert "build_state_not_read" not in scan_directory(_tree(tmp_path, {"okt.c": _REPRO}))


@pytest.mark.parametrize("name,text", [
    ("gen.sh", "keytool -genkeypair -keyalg RSA -keysize ² -alias x\n"),
    ("K.java", 'KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");\nk.initialize('
     + "1" * 5000 + ");\n"),
    ("k.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n"
     "k = rsa.generate_private_key(public_exponent=65537, key_size=" + "1" * 5000 + ")\n"),
    ("B.kt", 'val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")\n'
     "kpg.initialize(\n    KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)\n"
     "        .setKeySize(" + "1" * 5000 + ")\n        .build()\n)\n"),
], ids=["superscript-digit", "5000-digits", "5000-digits-python", "5000-digits-keystore"])
def test_974_odd_digits_elsewhere_do_not_stop_the_scan(tmp_path, name, text):
    tree = _tree(tmp_path / "tree", {name: text, "okt.c": _REPRO})
    assert _rsa_2048(_cli(tree, tmp_path / "out.json"), "okt.c")


@pytest.mark.parametrize("value,state", [("0", "off"), ("00", "off"), ("0UL", "off"),
                                         ("0x0", "active"), ("0b0", "active")])
def test_974_a_switch_is_off_by_a_decimal_zero_only(tmp_path, value, state):
    # Row 910's `#define WOLF_CONF_KYBER 0` switches its own macro off. A hex zero is a code --
    # `#define CKK_RSA 0x00000000UL`, `#define LMS_SHA256 0x0000` -- and stays what it was
    # (an earlier draft of 0.59.2 read it as off and moved 12 rows in four trees).
    text = f"/* by value */\n#define WOLF_CONF_KYBER {value}\n"
    rows = [e for e in scan_directory(_tree(tmp_path, {"pp/cfg.h": text}))["evidence"]["source_code"]
            if e["line"] == 2]
    assert rows and all(e.get("build_state") == state for e in rows), (value, rows)
