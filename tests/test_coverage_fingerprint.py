"""`coverage_fingerprint` (0.64.0): the SHA-256 of what was not read, and why, beside `findings_fingerprint`. The Rust twin
holds the same tree to the same value (`tests_0640.rs`)."""
from __future__ import annotations

import json
import shutil
import subprocess
from collections import defaultdict

import pytest
from _cases_w28 import UNREAD, write
from qrp_mcp import cyclonedx, sarif
from qrp_mcp.scan import coverage_fingerprint, scan_directory

SAME_IN_RUST = "b6b1656c5bca7ea02a35e60481c4886b2b7f42d4f26bb0b4e562a630d4358743"


def _of(root) -> str:
    return scan_directory(root)["coverage_fingerprint"]["sha256"]


def test_the_value_is_the_stored_one(tmp_path):
    assert _of(write(tmp_path / "t", UNREAD)) == SAME_IN_RUST


def test_it_moves_with_the_files_left_out_and_not_with_the_findings(tmp_path):
    root = write(tmp_path / "t", UNREAD)
    before, findings = _of(root), scan_directory(root)["findings_fingerprint"]
    (root / "app.py").write_text("import hashlib\nhashlib.sha1(b'a')\n")
    assert _of(root) == before and scan_directory(root)["findings_fingerprint"] != findings
    (root / "photo.png").rename(root / "picture.png")                   # the same count of the same type
    assert _of(root) != before


def test_the_same_file_left_out_for_another_reason_is_another_value():
    def block(reason):
        return {"not_examined": [{"reason": reason, "count": 1, "paths": ["a.x"]}], "directories_not_entered": {"paths": []},
                "symlinks_not_followed": {"paths": []}, "examined_without_result": {"paths": []}, "examined_partly": {"items": []},
                "scope": {"files_excluded_before_counting": {"directories": []}}}
    assert coverage_fingerprint(block("type_not_claimed")) != coverage_fingerprint(block("too_large"))


def test_two_copies_and_a_git_folder_give_one_value(tmp_path):
    one = write(tmp_path / "one", UNREAD)
    two = shutil.copytree(one, tmp_path / "elsewhere" / "two")
    subprocess.run(["git", "init", "-q", str(two)], check=True)
    assert _of(one) == _of(two)


def test_a_long_folder_counts_the_files_it_does_not_list(tmp_path):
    root = write(tmp_path / "t", {"a.py": "x = 1\n", **{f"node_modules/{n:03}.js": "" for n in range(60)}})
    before = _of(root)
    write(root, {"node_modules/999.js": ""})
    assert _of(root) != before


@pytest.mark.parametrize("folder", ["node_modules", "vendor", "lib/node_modules"])
def test_a_file_behind_the_listed_ones_counts_by_its_name(folder, tmp_path):
    """0.64.0, second review, finding 7: 60 files left out, and one of the ten that are not listed has another name."""
    root = write(tmp_path / "t", {"a.py": "x = 1\n", **{f"{folder}/{n:03}.js": "" for n in range(60)}})
    before = _of(root)
    (root / folder / "055.js").rename(root / folder / "055a.js")
    assert _of(root) != before


def test_it_is_in_the_cbom_and_in_sarif(tmp_path):
    result = scan_directory(write(tmp_path / "t", UNREAD))
    said = json.dumps(cyclonedx.build(result))
    assert '"qrp:coverage_fingerprint:sha256", "value": "%s"' % SAME_IN_RUST in said
    assert SAME_IN_RUST in json.dumps(sarif.build(result, defaultdict(str)))


def test_links_count_by_their_path_and_each_once(tmp_path):
    root = write(tmp_path / "t", UNREAD)
    values = {_of(root)}
    for name, target in (("out.txt", "/etc/hosts"), ("in.py", "app.py"), ("folder", "/etc"), ("broken", "nowhere")):
        (root / name).symlink_to(target)
        values.add(_of(root))
    assert len(values) == 5
