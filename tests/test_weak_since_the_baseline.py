"""B1 S3: `N = 4096` became `N = 1024` and `--fail-on new` passed: the line that makes the key,
`key_size=N`, had not changed. What is weak now and was not at the baseline is new."""

from __future__ import annotations

import json

import pytest

from qrp_mcp import baseline
from test_fail_on import _scan, _tree

MAKES = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
         "N = {}\nk = rsa.generate_private_key(public_exponent=65537, key_size=N)\n")


@pytest.fixture
def held(tmp_path, monkeypatch):
    monkeypatch.setenv("QRP_ENGINE", "python")

    def write(files, edit=None):
        file = tmp_path / "b.json"
        code, _ = _scan(tmp_path, _tree(tmp_path, files), "--write-baseline", str(file))
        assert code == 0
        doc = json.loads(file.read_text(encoding="utf-8"))
        if edit:
            edit(doc)
            file.write_text(json.dumps(doc), encoding="utf-8")
        return ["--baseline", str(file), "--fail-on", "new"]
    return write


def _old(doc):
    """As 0.62.0 wrote it."""
    assert doc.pop("says_weak") is True
    for entry in doc["entries"]:
        entry.pop("weak", None)


def test_a_key_that_became_too_short_is_new_and_says_why(tmp_path, held):
    ask = held({"a.py": MAKES.format(4096)})
    code, r = _scan(tmp_path, _tree(tmp_path, {"a.py": MAKES.format(1024)}), *ask)
    assert code == 1
    place, = r["fail_on"]["new"]["places"]
    assert (place["path"], place["line"]) == ("a.py", 3)
    assert place["because"] == "1024-bit key, below the minimum; not weak at the baseline"
    row, = [i for i in r["evidence"]["source_code"] if i["line"] == 3]
    assert (row["baseline_state"], row["weak_since_baseline"]) == ("new", True)
    assert (r["baseline"]["new"], r["baseline"]["absent"]) == (1, 0)


@pytest.mark.parametrize("then,now", [(4096, 4096), (4096, 3072), (1024, 4096), (1024, 1024),
                                      (1024, 512)])
def test_what_was_weak_or_is_not_weak_stays_known(tmp_path, held, then, now):
    ask = held({"a.py": MAKES.format(then)})
    code, r = _scan(tmp_path, _tree(tmp_path, {"a.py": MAKES.format(now)}), *ask)
    assert (code, r["baseline"]["new"]) == (0, 0)
    assert "weak_since_baseline" not in json.dumps(r["evidence"])


def test_a_baseline_of_an_older_version_answers_as_before(tmp_path, held):
    ask = held({"a.py": MAKES.format(4096)}, _old)
    code, r = _scan(tmp_path, _tree(tmp_path, {"a.py": MAKES.format(1024)}), *ask)
    assert (code, r["baseline"]["new"]) == (0, 0)


def test_of_two_equal_lines_the_one_that_became_weak_is_new(tmp_path, held):
    two = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "def f():\n    N = {}\n    return rsa.generate_private_key(public_exponent=65537, key_size=N)\n"
           "def g():\n    N = {}\n    return rsa.generate_private_key(public_exponent=65537, key_size=N)\n")
    ask = held({"a.py": two.format(1024, 4096)})
    code, r = _scan(tmp_path, _tree(tmp_path, {"a.py": two.format(1024, 4096)}), *ask)
    assert (code, r["baseline"]["new"]) == (0, 0)


def test_equal_lines_take_the_weak_entries_first():
    def rows(*sizes):
        return {"evidence": {"source_code": [
            {"path": "a.py", "line": n, "algorithm": "RSA", "excerpt": "k = new(N)", "key_size": s,
             "evidence_kind": "call"} for n, s in enumerate(sizes, 1)]},
            "findings": [], "target": "t",
            "coverage": {"instrument": {"version": "x"}, "corpus": {"target": "t"}}}

    def new(then, now):
        return [i["line"] for i in baseline.apply(rows(*now), baseline.document(rows(*then)), "b")["new_items"]]

    assert new((1024, 4096), (4096, 1024)) == []
    assert new((4096, 4096), (1024, 4096)) == [1]
    assert new((1024, 4096), (1024, 1024)) == [2]
    assert new((4096,), (1024, 1024)) == [1, 2]
    assert new((1024,), (4096, 1024)) == [2]


def test_a_tree_read_twice_has_nothing_new(tmp_path, held):
    """The weakness is read at two points of a run, when a baseline is written and when it is
    applied: both must see the same rows weak."""
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n"
    files = {"a.py": MAKES.format(1024) + "import hashlib\nh = hashlib.md5(p)\n"
             "c = hashlib.sha1(p, usedforsecurity=False)\nk2 = rsa.generate_private_key(65537, 1024)  # qrp:ignore RSA old\n",
             "nginx.conf": "ssl_protocols TLSv1 TLSv1.2;\nssl_ciphers RC4-SHA:DES-CBC3-SHA;\nssl_ecdh_curve X25519;\n",
             "k.pem": key, "tests/test_a.py": MAKES.format(512), "a.go": "package a\nimport \"crypto/rc4\"\nvar c, _ = rc4.NewCipher(k)\n",
             "deploy.sh": "openssl genrsa -out k 1024\nopenssl dgst -md5 -sign k f\n", "a.js": "crypto.createHash('md5')\n"}
    ask = held(files)
    code, r = _scan(tmp_path, _tree(tmp_path, files), *ask)
    assert (code, r["baseline"]["new"], r["baseline"]["absent"]) == (0, 0, 0)
