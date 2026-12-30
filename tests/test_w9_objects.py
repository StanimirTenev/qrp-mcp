"""W9 (0.63.0): operations of an object of a known library, whose call does not name the algorithm
(`p256.sign(m, k)`). The probes, shapes and twins are in _cases_w9.py; the Rust twin reads the same files
and Python's answers from crates/qrpscan/tests/fixtures/w9_objects.json."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

import _cases_w9 as cases

# The pattern table reads `rsa.` in any Python file: a use before W9 too, and not this reader's.
BEFORE = {"python_parameter", "python_save"}


@pytest.fixture(scope="module")
def got(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("QRP_ENGINE", "python")
        yield cases.answers(tmp_path_factory.mktemp("w9"))


@pytest.mark.parametrize("library", cases.LIBRARIES)
def test_every_operation_is_a_use_in_every_shape(got, library):
    missed = [(op, shape, answer) for op, shapes in got["probes"][library].items() for shape, answer in shapes.items() if answer != "use"]
    assert not missed
    assert not [w for w in got["wrong"] if w[0] == library]


@pytest.mark.parametrize("name", cases.SHAPES)
def test_the_shape_is_a_use(got, name):
    assert got["shapes"][name] == "use"


@pytest.mark.parametrize("name", cases.TWINS)
def test_the_twin_is_no_use(got, name):
    if name in BEFORE:
        assert got["twins"][name] == "use", "closed elsewhere: take it out of BEFORE"
    else:
        assert got["twins"][name] != "use"


def test_no_call_has_two_uses_of_one_family(got):
    for path, rows in got["rows"].items():
        places = [(line, family) for line, family, _, _, use, _ in rows if use == "use"]
        assert len(places) == len(set(places)), path


def test_the_rust_fixture_holds_todays_answers(got):
    assert json.loads(cases.FIXTURE.read_text(encoding="utf-8"))["rows"] == json.loads(json.dumps(got["rows"]))


@pytest.mark.parametrize("text, ext", [
    ("p384: zz } = require('@noble/curves/nist.js');\nzz.sign(m, k)", ".ts"),
    ("ed448: } } = require('@noble/curves/ed448.js');\nzz.sign(m, k);\nzz", ".ts"),
    ("k\n\nimport \"crypto/ecdsa\"\n\nfunc f() { k, err := ecdsa.GenerateKey(c, r) }", ".go"),
])
def test_a_broken_file_ends(text, ext):
    """A bracket with no opener, and a name with nothing before it: no error, and no loop without an end."""
    code = f"from qrp_mcp import libcalls; libcalls.operations({text!r}, {ext!r})"
    subprocess.run([sys.executable, "-c", code], check=True, timeout=60)
