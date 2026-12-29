"""Row 1035: `--min-coverage 100` passed over a folder that could not be opened. `coverage_pct`
said 100.0 and the gate `pass` beside a sentence saying the scan cannot account for every file.
A folder not entered holds an unknown number of files, so no percentage is given and no minimum is
met. The folders left out by name (build/, target/, vendor/) are said on the gate."""
import json
import os
import sys
from datetime import date

import pytest

from qrp_mcp import mandates, server
from qrp_mcp.scan import scan_directory

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions and links")

KEY = "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"


@pytest.fixture(params=["python", "default"])
def engine(request, monkeypatch):
    """The Python engine, and the one an installation runs (qrpscan where it is installed)."""
    if request.param == "python":
        monkeypatch.setenv("QRP_ENGINE", "python")
    else:
        monkeypatch.delenv("QRP_ENGINE", raising=False)


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "ok.py").write_text("print(1)\n")
    yield root
    root.chmod(0o755)
    for d in root.iterdir():
        if d.is_dir() and not d.is_symlink():
            d.chmod(0o755)


def _closed(root, name="secret"):
    (root / name).mkdir()
    (root / name / "k.py").write_text(KEY)
    (root / name).chmod(0)
    if os.access(root / name, os.R_OK):
        pytest.skip("this user opens every folder")


def _deep(root):
    """Folders nested past the longest path the system opens."""
    here = os.getcwd()
    try:
        os.chdir(root)
        for _ in range(60):
            os.mkdir("d" * 100)
            os.chdir("d" * 100)
        with open("k.py", "w") as f:
            f.write(KEY)
    finally:
        os.chdir(here)


def _outside_link(root):
    (root.parent / "outside").mkdir()
    (root / "linked").symlink_to(root.parent / "outside", target_is_directory=True)


def _run(*argv):
    with pytest.raises(SystemExit) as stop:
        server.main(list(argv))
    return stop.value.code or 0


def _cli(root, tmp_path, *more):
    out = tmp_path / "out.json"
    code = _run("scan", str(root), "--no-config", "--mandate", "eu-pqc-roadmap",
                "--as-of", "2026-12-27", "--out", str(out), *more)
    return code, json.loads(out.read_text())


@pytest.mark.parametrize("make", [_closed, _deep, _outside_link])
def test_a_folder_not_entered_is_not_full_coverage(tree, tmp_path, engine, make):
    make(tree)
    code, r = _cli(tree, tmp_path, "--min-coverage", "100")
    scope = r["coverage"]["scope"]
    assert r["coverage"]["accounts_for_every_file"] is False
    assert scope["coverage_pct"] is None and scope["read_in_full_pct"] is None
    assert "is not known" in scope["coverage_pct_not_established"]
    gate = r["mandates"]["eu-pqc-roadmap"]
    assert gate["gate"] == "fail" and code == 1
    assert scope["coverage_pct_not_established"] in gate["gate_failed_because"]


def test_without_a_minimum_the_gate_is_not_established(tree, tmp_path, engine):
    _closed(tree)
    code, r = _cli(tree, tmp_path)
    gate = r["mandates"]["eu-pqc-roadmap"]
    assert gate["gate"] == "not_established" and code == 0
    assert "could not be entered" in gate["gate_not_established_because"]


def test_a_minimum_of_zero_is_met_by_anything(tree, tmp_path, engine):
    _closed(tree)
    code, r = _cli(tree, tmp_path, "--min-coverage", "0")
    assert r["mandates"]["eu-pqc-roadmap"]["gate"] == "not_established" and code == 0


def test_the_root_itself_not_listed(tree, engine):
    tree.chmod(0o300)
    if os.access(tree, os.R_OK):
        pytest.skip("this user opens every folder")
    r = scan_directory(tree, rust=True)
    assert r["coverage"]["accounts_for_every_file"] is False
    assert r["unreadable_directories"] == ["./"]
    assert r["coverage"]["scope"]["coverage_pct"] is None


def test_control_a_tree_read_whole_passes(tree, tmp_path, engine):
    (tree / "open").mkdir()
    (tree / "open" / "a.py").write_text("print(2)\n")
    code, r = _cli(tree, tmp_path, "--min-coverage", "100")
    assert r["coverage"]["scope"]["coverage_pct"] == 100.0
    assert "coverage_pct_not_established" not in r["coverage"]["scope"]
    assert r["mandates"]["eu-pqc-roadmap"]["gate"] == "pass" and code == 0
    assert "left_out_before_counting" not in r["mandates"]["eu-pqc-roadmap"]


def test_control_a_deadline_still_fails_beside_a_closed_folder(tree, tmp_path, engine):
    _closed(tree)
    (tree / "k.py").write_text(KEY)
    code, r = _cli(tree, tmp_path, "--lead-months", "600")
    assert r["mandates"]["eu-pqc-roadmap"]["gate"] == "fail" and code == 1


def test_folders_left_out_by_name_are_said_on_the_gate(tree, tmp_path, engine):
    for name in ("build", "target", "node_modules", ".git"):
        (tree / name).mkdir()
        (tree / name / "k.py").write_text(KEY)
    code, r = _cli(tree, tmp_path, "--min-coverage", "100")
    gate = r["mandates"]["eu-pqc-roadmap"]
    assert gate["left_out_before_counting"]["files"] == 3
    assert gate["left_out_before_counting"]["by_directory"] == {
        "build": 1, "target": 1, "node_modules": 1}
    # Said, and the gate is as it was: whether it should move is the owner's decision.
    assert gate["gate"] == "pass" and code == 0


def test_sarif_and_cbom_give_no_percentage(tree, tmp_path, engine):
    _closed(tree)
    out = tmp_path / "o.json"
    _run("scan", str(tree), "--no-config", "--format", "sarif", "--out", str(out))
    props = json.loads(out.read_text())["runs"][0]["properties"]
    assert props["accounts_for_every_file"] is False
    assert props["coverage"]["coverage_pct"] is None
    assert "coverage_pct_not_established" in props["coverage"]
    _run("cbom", str(tree), "--no-config", "--out", str(out))
    doc = json.loads(out.read_text())
    found = {p["name"]: p["value"] for p in doc["properties"]}
    assert found.get("qrp:coverage:scope:coverage_pct") != "100.0"
    assert "qrp:coverage:scope:coverage_pct_not_established" in found
    assert doc["compositions"][0]["aggregate"] == "unknown"


def test_the_gate_reads_a_result_without_the_new_field():
    """A result written by 0.62.0 has no `coverage_pct_not_established`."""
    result = {"findings": [], "evidence": {}, "coverage": {"scope": {
        "coverage_pct": 100.0, "files_present": 1, "files_not_examined": 0}, "not_examined": []}}
    assert mandates.apply(result, ["eu-pqc-roadmap"], date(2026, 12, 27),
                          None, 100) is False
