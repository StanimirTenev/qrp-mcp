"""The Rust core (qrpscan) reads the tree where it implements the run; Python otherwise (engine.py).

(a) without the extension the Python scan runs; (b) every option qrpscan does not implement keeps
the run in Python, and so do a `.qrp.toml`, an output file inside the tree, QRP_ENGINE=python and a
port of another release; (c) with the real extension both engines give the same scan and CBOM at
every level, the engine marker and the read window apart; (d) `coverage.instrument.engine` says
which engine ran, in the scan result and in the CBOM.

(a), (b) and (d) use a stand-in module, so they run without a Rust build; (c) needs the wheel
(`pip install qrpscan` or `maturin develop` in crates/qrpscan-py) and is skipped without it.
"""

from __future__ import annotations

import copy
import json
import sys
import types
from pathlib import Path

import pytest

from qrp_mcp import __version__, scan, server

ROOT = Path(__file__).resolve().parent.parent
CODE = ("from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "k2 = rsa.generate_private_key(public_exponent=65537, key_size=1024)"
        "  # qrp:ignore RSA legacy HSM\n"
        "e = ec.generate_private_key(ec.SECP256R1())\n")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    d = tmp_path / "tree"
    d.mkdir()
    (d / "app.py").write_text(CODE)
    return d


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    """A stand-in qrpscan: the Python result, with its own instrument as the real one has."""
    m = types.ModuleType("qrpscan")
    m.__version__ = "9.9.9"
    m.PORT_OF = f"qrp-mcp {__version__}"
    m.SYMMETRIC = True          # the module of hashes and ciphers, on by default since 0.63.0
    m.calls = []

    def scan_repo(path: str, symmetric: bool = True) -> dict:
        m.calls.append(path)
        result = copy.deepcopy(scan.scan_directory(path, settings=None, symmetric=symmetric))
        result["coverage"]["instrument"] = {"tool": "qrpscan", "version": m.__version__}
        return result

    m.scan_repo = scan_repo
    monkeypatch.setitem(sys.modules, "qrpscan", m)
    monkeypatch.delenv("QRP_ENGINE", raising=False)
    return m


def _cli(argv: list[str]) -> int:
    return server.scan_to_file(argv[1:], cbom=argv[0] == "cbom")


def _engine_of(doc: dict) -> str:
    """coverage.instrument.engine of a scan result, or the same property of a CBOM."""
    if "coverage" in doc:
        return doc["coverage"]["instrument"]["engine"]
    return next(p["value"] for p in doc["properties"]
                if p["name"] == "qrp:coverage:instrument:engine")


# (a) ---------------------------------------------------------------------------------------------

def test_without_the_extension_the_python_scan_runs(tree, monkeypatch):
    monkeypatch.setitem(sys.modules, "qrpscan", None)       # import qrpscan -> ImportError
    monkeypatch.delenv("QRP_ENGINE", raising=False)
    assert server.scan_repo(str(tree))["coverage"]["instrument"]["engine"] == "python"
    assert _engine_of(server.export_cbom(str(tree))) == "python"


# (b) ---------------------------------------------------------------------------------------------

def test_plain_tools_and_commands_go_to_rust(tree, tmp_path, stub):
    server.scan_repo(str(tree))
    server.scan_repo(str(tree), level="full")
    server.export_cbom(str(tree), level="trimmed")
    out = tmp_path / "out.json"
    for argv in (["scan", str(tree), "--out", str(out)],
                 ["scan", str(tree), "--out", str(out), "--level", "full", "--no-config"],
                 ["cbom", str(tree), "--out", str(out), "--level", "trimmed"]):
        assert _cli(argv) == 0
    assert len(stub.calls) == 6


@pytest.mark.parametrize("extra", [
    ["--profile", "nist"], ["--profile", "de-bsi"], ["--format", "sarif"],
    ["--mandate", "de-bsi"], ["--as-of", "2030-01-01"], ["--control-seed", "1"],
    ["--config", "CFG"], ["--baseline", "BASE"], ["--write-baseline", "WB"],
])
def test_an_option_qrpscan_does_not_implement_keeps_the_run_in_python(extra, tree, tmp_path,
                                                                     stub):
    cfg = tmp_path / "qrp.toml"
    cfg.write_text('level = "masked"\n')
    base = tmp_path / "base.json"
    _cli(["scan", str(tree), "--out", str(tmp_path / "first.json"), "--write-baseline",
          str(base)])
    stub.calls.clear()
    extra = [{"CFG": str(cfg), "BASE": str(base), "WB": str(tmp_path / "wb.json")}.get(x, x)
             for x in extra]
    out = tmp_path / "out.json"
    _cli(["scan", str(tree), "--out", str(out), *extra])
    assert stub.calls == []
    if "--format" not in extra:
        assert json.loads(out.read_text(encoding="utf-8"))["coverage"]["instrument"]["engine"] == "python"


def test_the_options_exist_as_spelled_here():
    """The list above is the scan command's: an option renamed would make it pass vacuously."""
    help_text = server.scan_to_file.__code__.co_consts
    for opt in ("--profile", "--format", "--mandate", "--as-of", "--control-seed", "--config",
                "--baseline", "--write-baseline", "--lead-months", "--min-coverage"):
        assert opt in help_text


def test_a_config_file_in_the_tree_keeps_the_run_in_python(tree, stub):
    (tree / ".qrp.toml").write_text('exclude = ["legacy/"]\n')
    assert server.scan_repo(str(tree))["coverage"]["instrument"]["engine"] == "python"
    assert stub.calls == []


def test_another_profile_from_the_tool_keeps_the_run_in_python(tree, stub):
    assert server.scan_repo(str(tree), profile="de-bsi")["coverage"]["instrument"]["engine"] == "python"
    assert stub.calls == []


def test_an_output_file_inside_the_tree_keeps_the_run_in_python(tree, stub):
    assert _cli(["scan", str(tree), "--out", str(tree / "result.json")]) == 0
    assert stub.calls == []


def test_qrp_engine_python_forces_the_python_scan(tree, stub, monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")
    assert server.scan_repo(str(tree))["coverage"]["instrument"]["engine"] == "python"
    assert stub.calls == []


def test_a_port_of_another_release_is_not_used(tree, stub):
    stub.PORT_OF = "qrp-mcp 0.0.1"
    assert server.scan_repo(str(tree))["coverage"]["instrument"]["engine"] == "python"
    assert stub.calls == []


def test_the_self_seeded_control_stays_python(tree, stub):
    from qrp_mcp import control
    control.run(str(tree), 1)
    assert stub.calls == []


# (d) ---------------------------------------------------------------------------------------------

def test_the_engine_is_named_and_the_instrument_is_qrp_mcps_own(tree, stub, monkeypatch):
    rust = server.scan_repo(str(tree))
    monkeypatch.setenv("QRP_ENGINE", "python")
    python = server.scan_repo(str(tree))
    ri, pi = rust["coverage"]["instrument"], python["coverage"]["instrument"]
    assert ri["engine"] == "qrpscan 9.9.9" and pi["engine"] == "python"
    assert list(ri) == list(pi)                       # same keys, same order
    assert {k: v for k, v in ri.items() if k != "engine"} == {
        k: v for k, v in pi.items() if k != "engine"}


def test_the_cbom_names_the_engine(tree, stub, monkeypatch):
    assert _engine_of(server.export_cbom(str(tree))) == "qrpscan 9.9.9"
    monkeypatch.setenv("QRP_ENGINE", "python")
    assert _engine_of(server.export_cbom(str(tree))) == "python"


class _Panic(BaseException):
    """Stands for pyo3's PanicException, which is a BaseException and not an Exception."""


def test_a_failing_rust_core_falls_back_to_python_and_says_so(tree, stub, monkeypatch, capsys):
    """Row 1009: qrpscan panicked on keycloak and wolfSSL and the scan failed with it."""
    def panics(path: str, symmetric: bool = True) -> dict:
        stub.calls.append(path)
        raise _Panic("byte index 42 is not a char boundary")
    monkeypatch.setattr(stub, "scan_repo", panics)
    doc = server.scan_repo(str(tree))
    assert stub.calls, "the Rust core was not tried"
    instrument = doc["coverage"]["instrument"]
    assert instrument["engine"] == "python"
    assert instrument["engine_fallback"] == {"engine": "qrpscan 9.9.9", "error": "_Panic"}
    assert "Python engine" in capsys.readouterr().err
    monkeypatch.setenv("QRP_ENGINE", "python")
    python = server.scan_repo(str(tree))
    assert "engine_fallback" not in python["coverage"]["instrument"]
    assert doc["findings_fingerprint"] == python["findings_fingerprint"]
    monkeypatch.delenv("QRP_ENGINE")
    assert _engine_of(server.export_cbom(str(tree))) == "python"


def test_closure_reads_the_two_engines_as_one_instrument(tree, stub, monkeypatch):
    """The engine is not one of the fields compare_coverage and closure hold equal."""
    from qrp_mcp import coverage
    rust = server.scan_repo(str(tree))["coverage"]
    monkeypatch.setenv("QRP_ENGINE", "python")
    python = server.scan_repo(str(tree))["coverage"]
    # instrument_dirty only from a working checkout with changes, for both runs alike.
    assert [d["reason"] for d in coverage.compare(rust, python)["differences"]
            if d["reason"] != "instrument_dirty"] == []


# (c) ---------------------------------------------------------------------------------------------

TIMING = {"seconds", "duration_seconds", "elapsed_seconds", "scan_seconds", "started_at",
          "finished_at"}


def _without_timing(o):
    if isinstance(o, dict):
        return {k: _without_timing(v) for k, v in o.items() if k not in TIMING}
    if isinstance(o, list):
        return [_without_timing(x) for x in o]
    return o


def _without_timing_and_engine(doc: dict) -> dict:
    """The document less the read window and the one field that names the engine."""
    doc = _without_timing(doc)
    if "coverage" in doc:
        del doc["coverage"]["instrument"]["engine"]
    else:
        doc["properties"] = [p for p in doc["properties"]
                             if p["name"] != "qrp:coverage:instrument:engine"]
    return doc


def _real_qrpscan():
    m = pytest.importorskip("qrpscan")
    if getattr(m, "PORT_OF", None) != f"qrp-mcp {__version__}":
        pytest.skip(f"qrpscan is a port of {m.PORT_OF}, not qrp-mcp {__version__}")
    return m


@pytest.mark.parametrize("name", ["crates/qrpscan/conformance/fixture-tls",
                                  "crates/qrpscan/conformance/fixture-outside",
                                  "crates/qrpscan/tests/fixtures/row1008",
                                  "crates/qrpscan/tests/fixtures/row1009",
                                  "tests/fixtures/signing", "tests/fixtures/ssh-kex-fallback",
                                  "tests/fixtures/fips", "tree"])
@pytest.mark.parametrize("command", ["scan", "cbom"])
@pytest.mark.parametrize("level", ["masked", "full", "trimmed"])
def test_both_engines_give_the_same_document(name, command, level, tree, tmp_path, monkeypatch):
    rs = _real_qrpscan()
    path = tree if name == "tree" else ROOT / name
    if not path.is_dir():
        pytest.skip(f"{name} is not in this checkout")
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1796860800")
    docs = {}
    for engine in ("rust", "python"):
        if engine == "python":
            monkeypatch.setenv("QRP_ENGINE", "python")
        else:
            monkeypatch.delenv("QRP_ENGINE", raising=False)
        out = tmp_path / f"{engine}.json"
        assert _cli([command, str(path), "--level", level, "--out", str(out)]) == 0
        docs[engine] = json.loads(out.read_text(encoding="utf-8"))
    assert _engine_of(docs["rust"]) == f"qrpscan {rs.__version__}"
    assert _engine_of(docs["python"]) == "python"
    assert (json.dumps(_without_timing_and_engine(docs["rust"]))
            == json.dumps(_without_timing_and_engine(docs["python"])))


def test_both_engines_name_the_same_files_as_not_read(tmp_path, monkeypatch):
    """Row 1011: the files that were not read, with their reasons, which `findings_fingerprint` does not hold. Without the
    wheel each engine is held to one stored list (test_w28.py, tests_w28.rs)."""
    from _cases_w28 import UNREAD, not_read, write
    _real_qrpscan()
    path = str(write(tmp_path / "unread", UNREAD))
    monkeypatch.delenv("QRP_ENGINE", raising=False)
    rust = server.scan_repo(path, level="full")
    monkeypatch.setenv("QRP_ENGINE", "python")
    python = server.scan_repo(path, level="full")
    assert [_engine_of(d) == "python" for d in (rust, python)] == [False, True]
    assert not_read(rust) == not_read(python) != []


def test_an_extension_of_another_release_is_named(tree, stub, capsys):
    stub.PORT_OF, stub.__version__ = "qrp-mcp 0.0.1", "0.0.1"
    scan.scan_directory(tree, rust=True)
    said = capsys.readouterr().err
    assert stub.calls == [] and "qrpscan 0.0.1" in said and "is not used" in said


def test_an_extension_of_this_release_says_nothing(tree, stub, capsys):
    scan.scan_directory(tree, rust=True)
    assert stub.calls and "not used" not in capsys.readouterr().err
