"""W9, section 5: an import under another name whose path ends like a library (`ourecdsa` for the project's
own `jwk/ecdsa`) made each of its calls a use. The function is in the tree: what it does decides."""
from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

CALL = 'package jwk\nimport ourecdsa "{}"\nfunc f() {{\n\tc := ourecdsa.{}(a)\n\t_ = c\n}}\n'
OWN = {
    "table": ("CurveFromAlgorithm", 'package ecdsa\nfunc CurveFromAlgorithm(a string) string { return table[a] }\n'),
    "signs": ("SignIt", 'package ecdsa\nimport "crypto/ecdsa"\nfunc SignIt(a []byte) []byte { b, _ := ecdsa.SignASN1(r, k, a); return b }\n'),
}


def _tree(root, name, module="github.com/me/jwx/jwk/ecdsa"):
    call, text = OWN[name]
    (root / "jwk" / "ecdsa").mkdir(parents=True)
    (root / "a.go").write_text(CALL.format(module, call), encoding="utf-8")
    (root / "jwk" / "ecdsa" / "c.go").write_text(text, encoding="utf-8")
    return root


def _label(result):
    return {r["use"] for r in result["evidence"]["source_code"] if r["path"] == "a.go" and r["line"] == 4}


def test_a_table_of_the_project_is_no_use(tmp_path):
    assert "use" not in _label(scan_directory(_tree(tmp_path, "table")))


def test_a_function_of_the_project_that_signs_is_one(tmp_path):
    assert _label(scan_directory(_tree(tmp_path, "signs"))) == {"use"}


def test_the_librarys_own_package_stays_a_use(tmp_path):
    (tmp_path / "a.go").write_text('package a\nimport xe "crypto/ecdsa"\nfunc f() {\n\tk, _ := xe.GenerateKey(c, r)\n\t_ = k\n}\n', encoding="utf-8")
    assert _label(scan_directory(tmp_path)) == {"use"}


@pytest.mark.parametrize("name", OWN)
def test_both_engines_agree(tmp_path, monkeypatch, name):
    qrpscan = pytest.importorskip("qrpscan")
    if not getattr(qrpscan, "PORT_OF", "").endswith(__import__("qrp_mcp").__version__) or not getattr(qrpscan, "SYMMETRIC", False):
        pytest.skip("another release")
    tree = _tree(tmp_path, name)
    monkeypatch.delenv("QRP_ENGINE", raising=False)
    assert _label(scan_directory(tree, rust=True)) == _label(scan_directory(tree))
