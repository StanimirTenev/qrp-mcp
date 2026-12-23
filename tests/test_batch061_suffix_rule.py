"""Batch 0.61.0, item 1: the output does not depend on the Python version.

`pathlib.PurePath.suffix` changed in Python 3.14 ("A single dot is considered a valid suffix"):
`dsset-example.com.` has the suffix `.` there and none in 3.12; `..x` has none there and `.x` in
3.12. On 0.60.0 the scan's coverage counted `dsset-example.com.` under the kind `(no extension)`
on 3.12 and `.` on 3.14 (Rust port, round 4, pytest-dirs snapshot b09d6448d6242844; reproduced
here by giving 3.12 the 3.14 rule). The rule is now qrp-mcp's own (`pathname`), as 3.12 has it.
"""
import ast
import json
import pathlib
from pathlib import Path

from qrp_mcp import pathname
from qrp_mcp.scan import scan_directory

SRC = Path(pathname.__file__).parent


def _suffix_314(self):
    name = self.name
    i = name.rfind(".")
    return name[i:] if i != -1 and name[:i].strip(".") else ""


def _stem_314(self):
    name = self.name
    i = name.rfind(".")
    return name[:i] if i != -1 and name[:i].strip(".") else name


def _tree(tmp_path):
    (tmp_path / "dsset-example.com.").write_text("example.com. IN DS 54321 13 2 " + "AB" * 32 + "\n")
    (tmp_path / "..cfg").write_text("x\n")
    (tmp_path / "notes.").write_text("x\n")
    (tmp_path / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                   "rsa.generate_private_key(65537, 2048)\n")
    return tmp_path


_CLOCK = ("seconds", "started_at", "finished_at", "duration_seconds", "elapsed_seconds",
          "scan_seconds")


def _without_clock(value):
    if isinstance(value, dict):
        return {k: _without_clock(v) for k, v in value.items() if k not in _CLOCK}
    if isinstance(value, list):
        return [_without_clock(v) for v in value]
    return value


def test_the_rule_is_python_312s():
    for name, suffix, stem in (("a.", "", "a."), ("dsset-example.com.", "", "dsset-example.com."),
                               (".env", "", ".env"), ("..x", ".x", "."), ("a..b", ".b", "a."),
                               (".a.b", ".b", ".a"), ("Makefile", "", "Makefile"),
                               ("x/y/z.tar.gz", ".gz", "z.tar"), ("C.java", ".java", "C")):
        assert (pathname.suffix(name), pathname.stem(name)) == (suffix, stem), name
        assert pathname.suffix(Path(name)) == suffix


def test_the_scan_is_the_same_under_python_314s_rule(tmp_path, monkeypatch):
    tree = _tree(tmp_path)
    here = json.dumps(_without_clock(scan_directory(tree)), sort_keys=True, default=str)
    monkeypatch.setattr(pathlib.PurePath, "suffix", property(_suffix_314))
    monkeypatch.setattr(pathlib.PurePath, "stem", property(_stem_314))
    assert Path("a.").suffix == "."  # the 3.14 rule is in force
    there = json.dumps(_without_clock(scan_directory(tree)), sort_keys=True, default=str)
    assert here == there


def test_no_module_reads_pathlibs_suffix_or_stem():
    """A new `.suffix` would bring the interpreter's rule back without a red test elsewhere."""
    found = []
    for py in sorted(SRC.glob("*.py")):
        if py.name == "pathname.py":
            continue
        for node in ast.walk(ast.parse(py.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Attribute) and node.attr in ("suffix", "stem", "suffixes")
                    and not (isinstance(node.value, ast.Name) and node.value.id in ("self", "pathname"))):
                found.append(f"{py.name}:{node.lineno} .{node.attr}")
    assert found == []
