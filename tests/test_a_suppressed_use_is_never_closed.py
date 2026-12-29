"""B1 S1: `# qrp:ignore MD5 reason` written at the end of the line made `closure` count the use as
closed: 1 closed, 0 suppressed. The comment signs the marker left behind made it another line. A
use the owner suppressed is suppressed, whatever the comment looks like, and for --baseline too."""

from __future__ import annotations

import copy

import pytest

from qrp_mcp import baseline, closure, server
from qrp_mcp.scan import scan_directory

PY = "import hashlib\nh = hashlib.md5(p){}\n"
JS = "const c = require('crypto');\nconst h = c.createHash('md5');{}\n"
CONF = "ssl_ciphers RC4-SHA;{}\n"
# file -> the file without a marker, and what is written at the end of the line (or before it)
WAYS = {
    "a.py": (PY, "  # qrp:ignore MD5 legacy"),
    "b.py": (PY, "  ## qrp:ignore MD5 legacy"),
    "c.py": (PY, "\t# qrp:ignore MD5 until=2999-01-01 owner=j legacy"),
    "d.py": (PY, "  # checksum of a cache; qrp:ignore MD5 legacy"),
    "e.py": (PY, "  # noqa: S324  # qrp:ignore MD5 legacy"),
    "a.js": (JS, " // qrp:ignore MD5 legacy"),
    "b.js": (JS, " /* qrp:ignore MD5 legacy */"),
    "c.js": (JS, " /* old: qrp:ignore MD5 legacy */"),
    "d.js": (JS, " //qrp:ignore MD5 legacy"),
    "e.js": (JS, " /** qrp:ignore MD5 legacy **/"),
    "a.conf": (CONF, " # qrp:ignore RC4 legacy"),
    "b.conf": (CONF, "\t#qrp:ignore RC4 legacy"),
}
ABOVE = {
    "f.py": (PY.format(""), PY.format("").replace("h =", "# qrp:ignore-next-line MD5 legacy\nh =")),
    "f.js": (JS.format(""), JS.format("").replace("const h", "/* qrp:ignore-next-line MD5 legacy */\nconst h")),
}


def _write(root, files):
    for name, text in files.items():
        (root / name).write_text(text)


def _scan(root, level):
    r = server._at_level(scan_directory(root, settings=None), level)
    r["coverage"]["instrument"]["source_commit"] = {"pinned": True, "commit": "t", "dirty": False}
    r["coverage"]["corpus"]["pinned_at"] = {"pinned": True, "kind": "git", "commit": "c", "dirty": False}
    return r


BEFORE = {**{n: t.format("") for n, (t, _) in WAYS.items()}, **{n: b for n, (b, _) in ABOVE.items()}}
AFTER = {**{n: t.format(m) for n, (t, m) in WAYS.items()}, **{n: a for n, (_, a) in ABOVE.items()}}


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    root = tmp_path_factory.mktemp("tree")
    _write(root, BEFORE)
    first = scan_directory(root, settings=None)
    held = baseline.document(first)
    before = {level: _scan(root, level) for level in ("full", "masked", "trimmed")}
    _write(root, AFTER)
    after = {level: _scan(root, level) for level in before}
    return held, before, after


def _paths(rows):
    return sorted(r["path"] for r in rows)


@pytest.mark.parametrize("level", ["full", "masked", "trimmed"])
def test_every_way_to_suppress_is_suppressed_and_not_closed(runs, level):
    _, before, after = runs
    c = closure.prove_closure(before[level], after[level])["closure"]
    assert _paths(c["closed"]) == []
    assert _paths(c["suppressed"]) == sorted(BEFORE)
    assert c["new"] == []


def test_a_baseline_holds_what_was_suppressed_since(runs):
    held, _, after = runs
    now = copy.deepcopy(after["full"])
    block = baseline.apply(now, held, "b.json")
    rows = [i for items in now["suppressed"]["evidence"].values() for i in items]
    assert {i["baseline_state"] for i in rows} == {"baselined"}
    assert (block["new_items"], block["absent"]) == ([], 0)


def test_a_use_that_is_gone_is_still_closed(tmp_path):
    """The twins: a suppression that was there before the fix, one of another family, and one in
    another file close nothing less."""
    files = {"a.py": "import hashlib\nh = hashlib.md5(p)\nk = hashlib.md5(q)  # qrp:ignore MD5 legacy\n",
             "b.py": "import hashlib\nh = hashlib.md5(p)\ns = hashlib.sha1(q)\n",
             "c.py": PY.format("")}
    _write(tmp_path, files)
    before = _scan(tmp_path, "full")
    _write(tmp_path, {"a.py": files["a.py"].replace("h = hashlib.md5(p)\n", ""),
                      "b.py": "import hashlib\ns = hashlib.sha1(q)  # qrp:ignore SHA-1 legacy\n",
                      "c.py": "import hashlib\n", "d.py": PY.format("  # qrp:ignore MD5 legacy")})
    c = closure.prove_closure(before, _scan(tmp_path, "full"))["closure"]
    said = {(r["path"], r["line"]) for r in c["closed"] + c["changed"]}
    assert said == {("a.py", 2), ("b.py", 2), ("c.py", 2)}, c


def test_a_code_line_that_ends_in_a_comment_sign_keeps_it(tmp_path):
    from qrp_mcp.suppression import read_markers
    keep = ["x = 1  # why # qrp:ignore MD5 a", "/* qrp:ignore MD5 a", "# qrp:ignore MD5 a",
            "f(); /* qrp:ignore MD5 a"]
    _, out = read_markers("a.py", keep)
    assert [line.rstrip() for line in out] == ["x = 1  # why", "/*", "#", "f(); /*"]
    assert [len(line) for line in out] == [len(line) for line in keep]
