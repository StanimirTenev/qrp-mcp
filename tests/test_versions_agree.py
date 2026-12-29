"""B1 K3: the 0.63.0-rc1 wheel of qrpscan said `port_of: qrp-mcp 0.62.0`, so qrp-mcp never used it.
Every file of this list holds the version, and a release sets them all; `qrpscan.PORT_OF` is made
from the crate's version and is in none. The pins of what is on PyPI are held to it by the
`versions` job of qrpscan.yml, and `plugin/uv.lock` follows after the upload."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from qrp_mcp import __version__

ROOT = Path(__file__).resolve().parent.parent
V = r"(\d+\.\d+\.\d+[\w.\-]*)"
HOLD = {
    "src/qrp_mcp/__init__.py": [rf'__version__ = "{V}"'],
    "pyproject.toml": [rf'(?m)^version = "{V}"', rf'"qrpscan=={V}"'],
    "uv.lock": [rf'name = "{n}"\nversion = "{V}"\nsource = \{{ editable' for n in ("qrp-mcp",)],
    "server.json": [rf'(?m)^  "version": "{V}"', rf'(?m)^      "version": "{V}"'],
    "crates/qrpscan/Cargo.toml": [rf'(?m)^version = "{V}"'],
    "crates/qrpscan/Cargo.lock": [rf'name = "qrpscan"\nversion = "{V}"'],
    "crates/qrpscan-py/Cargo.toml": [rf'(?m)^version = "{V}"', rf"qrp-mcp {V}'s scan result"],
    "crates/qrpscan-py/Cargo.lock": [rf'name = "qrpscan"\nversion = "{V}"', rf'name = "qrpscan-py"\nversion = "{V}"'],
    "crates/qrpscan-py/pyproject.toml": [rf'(?m)^version = "{V}"'],
    "action.yml": [rf"qrp-mcp=={V}"],
    "plugin/.mcp.json": [rf"qrp-mcp=={V}"],
    "plugin/pyproject.toml": [rf'(?m)^version = "{V}"', rf"qrp-mcp=={V}"],
    "plugin/.claude-plugin/plugin.json": [rf'"version": "{V}"'],
    ".claude-plugin/marketplace.json": [rf'"version": "{V}"'],
    "CITATION.cff": [rf"(?m)^version: {V}"],
}


def _as_python(version: str) -> str:
    """`0.63.0-rc.1` of Cargo is `0.63.0rc1` of Python."""
    release, _, pre = version.partition("-")
    return release + pre.replace(".", "")


@pytest.mark.parametrize("name", HOLD)
def test_every_file_that_holds_the_version_holds_this_one(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    for pattern in HOLD[name]:
        found = re.findall(pattern, text)
        assert found and {_as_python(v) for v in found} == {__version__}, (pattern, found)


def test_the_port_takes_its_version_from_the_crate():
    text = (ROOT / "crates/qrpscan/src/lib.rs").read_text(encoding="utf-8")
    assert not re.search(r'PORT_OF: &str = "', text) and 'env!("CARGO_PKG_VERSION")' in text


def test_a_core_of_this_release_says_so():
    qrpscan = pytest.importorskip("qrpscan")
    if _as_python(qrpscan.__version__) != __version__:
        pytest.skip(f"the core installed here is {qrpscan.__version__}")
    assert qrpscan.PORT_OF == f"qrp-mcp {__version__}"


def test_lead_months_needs_a_mandate_and_is_not_negative(tmp_path, capsys):
    from qrp_mcp import server
    for args, words in ((["--lead-months", "3"], "needs --mandate"),
                        (["--mandate", "nist-ir-8547", "--lead-months", "-5"], "0 or more")):
        with pytest.raises(SystemExit) as stop:
            server.scan_to_file([str(tmp_path), *args])
        assert stop.value.code == 2 and words in capsys.readouterr().err
    (tmp_path / ".qrp.toml").write_text('mandate = ["nist-ir-8547"]\n')
    assert server.scan_to_file([str(tmp_path), "--lead-months", "3", "--out", str(tmp_path / "o")]) == 0
    (tmp_path / ".qrp.toml").write_text("lead_months = 3\n")
    assert server.scan_to_file([str(tmp_path), "--out", str(tmp_path / "o")]) == 0
