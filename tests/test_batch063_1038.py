"""Row 1038: `closure` called a file moved into build/ "removed", under the verdict `comparable`.
The second run's own coverage block lists the files left out by a directory's name; a file that
turns up there has left the scope, and nothing in it is closed or removed."""
import copy
import os
import sys

import pytest

from qrp_mcp import closure
from qrp_mcp.coverage import EXCLUDED_PATHS_LISTED
from qrp_mcp.scan import scan_directory

KEY = "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"


@pytest.fixture(params=[False, True], ids=["python", "default"])
def run(request, tmp_path):
    def scan(commit):
        r = copy.deepcopy(scan_directory(tmp_path, rust=request.param))
        # Two clean, pinned runs of one instrument, whatever checkout the tests run from.
        r["coverage"]["instrument"]["source_commit"] = {"pinned": True, "commit": "t", "dirty": False}
        r["coverage"]["corpus"]["pinned_at"] = {"pinned": True, "kind": "git", "commit": commit,
                                                "dirty": False}
        r["excerpt_level"] = "full"
        return r
    return scan


def _prove(before, after):
    out = closure.prove_closure(before, after)
    assert out["comparability"]["verdict"] == "comparable", out["comparability"]
    return out["closure"], out["statement"]


@pytest.mark.parametrize("to", ["build", "dist", "target", "vendor", "node_modules", "lib/build",
                                "build/deep/er"])
def test_a_file_moved_into_a_left_out_directory_is_not_removed(tmp_path, run, to):
    (tmp_path / "signer.py").write_text(KEY)
    before = run("a")
    (tmp_path / to).mkdir(parents=True)
    (tmp_path / "signer.py").rename(tmp_path / to / "signer.py")
    c, said = _prove(before, run("b"))
    assert c["removed"] == [] and c["closed"] == []
    assert [m["now_at"] for m in c["moved_out_of_scope"]] == [[f"{to}/signer.py"]]
    assert "1 in a file moved out of scope" in said and "0 removed with" in said


def test_a_directory_that_becomes_left_out(tmp_path, run):
    """vendor/ is read until a package manifest stands beside it (row 507)."""
    (tmp_path / "lib" / "vendor").mkdir(parents=True)
    (tmp_path / "lib" / "vendor" / "k.py").write_text(KEY)
    before = run("a")
    assert before["evidence"]["source_code"]
    (tmp_path / "lib" / "go.mod").write_text("module x\n")
    c, _ = _prove(before, run("b"))
    assert [m["now_at"] for m in c["moved_out_of_scope"]] == [["lib/vendor/k.py"]]
    assert c["removed"] == []


def test_a_directory_too_large_to_name_its_files(tmp_path, run):
    (tmp_path / "signer.py").write_text(KEY)
    build = tmp_path / "build"
    build.mkdir()
    for i in range(EXCLUDED_PATHS_LISTED + 5):
        (build / f"a{i:03}.o").write_text("")
    before = run("a")
    (tmp_path / "signer.py").rename(build / "signer.py")
    c, _ = _prove(before, run("b"))
    assert c["removed"] == [] and "build/" in c["unverifiable"][0]["why"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_a_folder_only_the_second_run_could_not_enter(tmp_path, run):
    (tmp_path / "signer.py").write_text(KEY)
    (tmp_path / "ok.py").write_text("print(1)\n")
    before = run("a")
    shut = tmp_path / "shut"
    shut.mkdir()
    (tmp_path / "signer.py").rename(shut / "signer.py")
    shut.chmod(0)
    try:
        if os.access(shut, os.R_OK):
            pytest.skip("this user opens every folder")
        after = run("b")
    finally:
        shut.chmod(0o755)
    c, _ = _prove(before, after)
    assert c["removed"] == [] and "shut/" in c["unverifiable"][0]["why"]


def test_control_a_deleted_file_is_removed(tmp_path, run):
    (tmp_path / "signer.py").write_text(KEY)
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "other.py").write_text(KEY)
    before = run("a")
    (tmp_path / "signer.py").unlink()
    c, said = _prove(before, run("b"))
    assert len(c["removed"]) == 1 and c.get("moved_out_of_scope", []) == [] == c["unverifiable"]
    assert "out of scope" not in said


def test_control_a_copy_that_was_there_before_did_not_move(tmp_path, run):
    (tmp_path / "signer.py").write_text(KEY)
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "signer.py").write_text(KEY)
    before = run("a")
    (tmp_path / "signer.py").unlink()
    c, _ = _prove(before, run("b"))
    assert len(c["removed"]) == 1 and c.get("moved_out_of_scope", []) == []


def test_control_a_large_directory_that_did_not_grow(tmp_path, run):
    (tmp_path / "signer.py").write_text(KEY)
    (tmp_path / "build").mkdir()
    for i in range(EXCLUDED_PATHS_LISTED + 5):
        (tmp_path / "build" / f"a{i:03}.o").write_text("")
    before = run("a")
    (tmp_path / "signer.py").unlink()
    c, _ = _prove(before, run("b"))
    assert len(c["removed"]) == 1 and c["unverifiable"] == []


def test_control_a_line_taken_out_is_closed_and_a_rename_in_scope_is_relocated(tmp_path, run):
    (tmp_path / "a.py").write_text(KEY)
    (tmp_path / "b.py").write_text(KEY.replace("k =", "other ="))
    before = run("a")
    (tmp_path / "a.py").write_text("print(1)\n")
    (tmp_path / "b.py").rename(tmp_path / "c.py")
    c, _ = _prove(before, run("b"))
    assert len(c["closed"]) == 1 and [m["now_at"] for m in c["relocated"]] == ["c.py"]
    assert c.get("moved_out_of_scope", []) == []
