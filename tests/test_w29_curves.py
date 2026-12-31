"""W29, row 1160: a curve spelled out by its parameters has its name, whatever the installed `cryptography` names."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from _cases_w29_curves import FIXTURE, KEYS, SAME, WITHOUT, answers, files

import qrp_mcp
from qrp_mcp.certificates import _CURVES, CURVE_OIDS

DATA = Path(qrp_mcp.__file__).parent / "data" / "curves.json"
ROWS = json.loads(DATA.read_text(encoding="utf-8"))["curves"]


@pytest.fixture(scope="module")
def said(tmp_path_factory):
    return answers(tmp_path_factory.mktemp("w29curves"))


def test_the_private_key_of_each_curve_has_its_name(said):
    wrong = []
    for kind in ("private", "compressed"):
        for name in KEYS[kind]:
            (family, _, curve), = said[f"{kind}/{name}.pem"][0]
            if (family, curve) != ("EC", None if name in WITHOUT else SAME.get(name, name)):
                wrong.append((kind, name, family, curve))
    assert len(KEYS["private"]) == 82 and wrong == []


def test_a_public_key_and_a_certificate_have_it_too(said):
    for kind in ("public", "certificate"):
        for name in KEYS[kind]:
            assert SAME.get(name, name) in {r[2] for r in said[f"{kind}/{name}.pem"][1]}, (kind, name)


@pytest.mark.parametrize("what", ["b", "base", "order"])
def test_a_curve_with_one_other_parameter_has_no_name(said, what):
    key, rows, _ = said[f"public/other_{what}.pem"]
    assert key == [] and rows and {r[2] for r in rows} == {None}


def test_the_stored_answers_are_these(said):
    """The same file for `cryptography` 50 and 51, and for the Rust twin (tests_w29.rs)."""
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == {"files": files(), "answers": json.loads(json.dumps(said))}


def test_the_table_has_every_curve_known_by_an_oid():
    aliases = {n for n in SAME if n.startswith("wap-")}
    assert {r[0] for r in ROWS} == {name for name, _ in CURVE_OIDS.values()} - aliases
    root = Path(__file__).resolve().parent.parent
    assert DATA.read_bytes() == (root / "crates/qrpscan/rules/curves.json").read_bytes()
    for name, p, a, _, base, y, _ in ROWS:
        if name in _CURVES:
            assert (int(p, 16), int(a, 16), int(base[2:], 16), int(y, 16)) == _CURVES[name]


# -- Each entry proved: the base point is on the curve and of the order the table gives -----------------------

def _times(x: int, y: int, f: int) -> int:
    """In the binary field with the reduction polynomial f."""
    out, top = 0, f.bit_length() - 1
    while y:
        if y & 1:
            out ^= x
        y >>= 1
        x <<= 1
        if x >> top:
            x ^= f
    return out


def _inverse(x: int, f: int) -> int:
    u, v, g, h = x, f, 1, 0
    while u != 1:
        j = u.bit_length() - v.bit_length()
        if j < 0:
            u, v, g, h, j = v, u, h, g, -j
        u ^= v << j
        g ^= h << j
    while g.bit_length() >= f.bit_length():
        g ^= f << g.bit_length() - f.bit_length()
    return g


def _add(p, q, f, a, binary):
    if p is None or q is None:
        return p or q
    (x, y), (u, v) = p, q
    if binary:
        if x == u:
            if y ^ v == x or x == 0:
                return None
            s = x ^ _times(y, _inverse(x, f), f)
            w = _times(s, s, f) ^ s ^ a
            return w, _times(x, x, f) ^ _times(s ^ 1, w, f)
        s = _times(y ^ v, _inverse(x ^ u, f), f)
        w = _times(s, s, f) ^ s ^ x ^ u ^ a
        return w, _times(s, x ^ w, f) ^ w ^ y
    if x == u and (y + v) % f == 0:
        return None
    s = ((3 * x * x + a) * pow(2 * y, -1, f) if x == u else (v - y) * pow(u - x, -1, f)) % f
    w = (s * s - x - u) % f
    return w, (s * (x - w) - y) % f


@pytest.mark.parametrize("row", ROWS, ids=[r[0] for r in ROWS])
def test_the_base_point_is_on_the_curve_and_of_its_order(row):
    name, *numbers = row
    f, a, b, base, y, order = (int(v, 16) for v in numbers)
    binary = name.startswith(("sect", "c2")) or name.endswith("wtls1")
    x = int(row[4][2:], 16)
    if binary:
        assert _times(y, y, f) ^ _times(x, y, f) == _times(_times(x, x, f), x ^ a, f) ^ b
        assert row[4][:2] == ("03" if _times(y, _inverse(x, f), f) & 1 else "02")
    else:
        assert (y * y - x * x * x - a * x - b) % f == 0
        assert row[4][:2] == ("03" if y & 1 else "02")
    out, point, n = None, (x, y), order
    while n:
        if n & 1:
            out = _add(out, point, f, a, binary)
        point, n = _add(point, point, f, a, binary), n >> 1
    assert out is None
