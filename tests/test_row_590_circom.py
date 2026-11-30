"""Row 590 (crypto-asset probe, 25.11.2026, probes/pairing/circom/circuit.circom): `.circom` is read.

On 0.54.0 a circom circuit was `files_skipped_by_type: {".circom": 1}`, so
`component v = EdDSAPoseidonVerifier();` -- EdDSA over the Baby Jubjub curve, whose discrete
logarithm Shor's algorithm computes -- was invisible.

The templates are circomlib's (iden3/circomlib, circuits/ at 8852c3bc, saved in
zadachi/qrp-mcp/triazh-0.55/izpalnenie/izvori/circomlib): eddsa.circom `EdDSAVerifier(n)`,
eddsamimc.circom `EdDSAMiMCVerifier()`, eddsamimcsponge.circom `EdDSAMiMCSpongeVerifier()`,
eddsaposeidon.circom `EdDSAPoseidonVerifier()` -- EdDSA, a check of a signature; babyjub.circom
`BabyAdd`, `BabyDbl`, `BabyCheck`, `BabyPbk` ("Arithmetic on Baby Jubjub elliptic curve"),
escalarmul*.circom `EscalarMul`, `EscalarMulAny`, `EscalarMulFix` and montgomery.circom's
conversions -- EC on Baby Jubjub. A template counts where it is instantiated (`component x = T(...)`,
or circom 2.1's anonymous `T(...)(...)`), never on its `include` line or in its own `template T()`
definition, and never in a `//` or `/* */` comment. Pedersen and Poseidon (hashes) are not read.
"""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

HEAD = 'pragma circom 2.1.6;\ninclude "circomlib/circuits/eddsaposeidon.circom";\ntemplate Main() {\n'
TAIL = '}\ncomponent main = Main();\n'


def _rows(tmp_path, body, name="c.circom"):
    (tmp_path / name).write_text(HEAD + body + TAIL)
    result = scan_directory(tmp_path)
    return result, [r for r in result["evidence"]["source_code"] if r["path"] == name]


def test_circom_is_read(tmp_path):
    result, _ = _rows(tmp_path, "    signal input a;\n")
    assert ".circom" not in (result.get("files_skipped_by_type") or {})
    assert "c.circom" in result["files_read"]


@pytest.mark.parametrize("call, family", [
    ("component v = EdDSAVerifier(80);", "EdDSA"),
    ("component v = EdDSAMiMCVerifier();", "EdDSA"),
    ("component v = EdDSAMiMCSpongeVerifier();", "EdDSA"),
    ("component v = EdDSAPoseidonVerifier();", "EdDSA"),
    ("component verifiers[4];", None),
    ("verifiers[i] = EdDSAPoseidonVerifier();", "EdDSA"),
    ("EdDSAPoseidonVerifier()(enabled, Ax, Ay, S, R8x, R8y, M);", "EdDSA"),
    ("component pbk = BabyPbk();", "EC"),
    ("component add = BabyAdd();", "EC"),
    ("component dbl = BabyDbl();", "EC"),
    ("component chk = BabyCheck();", "EC"),
    ("component mul = EscalarMulAny(254);", "EC"),
    ("component mulFix = EscalarMulFix(253, BASE8);", "EC"),
    ("component m = EscalarMul(256, base);", "EC"),
    ("component e2m = Edwards2Montgomery();", "EC"),
    ("component madd = MontgomeryAdd();", "EC"),
], ids=lambda v: str(v)[:40])
def test_each_circomlib_template_is_a_row_where_it_is_instantiated(tmp_path, call, family):
    _, rows = _rows(tmp_path, f"    {call}\n")
    on_line = [r for r in rows if r["line"] == 4 and r.get("evidence_kind") == "call"]
    if family is None:
        assert on_line == [], on_line
        return
    assert [r["algorithm"] for r in on_line] == [family], on_line
    assert on_line[0].get("curve") == "BabyJubJub", on_line[0]
    if family == "EdDSA":
        assert on_line[0].get("role") == "signature", on_line[0]


@pytest.mark.parametrize("body", [
    "    // component v = EdDSAPoseidonVerifier();\n",
    "    /* component v = EdDSAPoseidonVerifier(); */\n",
    "    signal input a;\n",
])
def test_comments_include_and_definitions_are_not_uses(tmp_path, body):
    (tmp_path / "t.circom").write_text("pragma circom 2.0.0;\ntemplate EdDSAPoseidonVerifier() {\n}\n")
    _, rows = _rows(tmp_path, body)
    calls = [r for r in rows if r.get("evidence_kind") == "call"]
    assert calls == [], calls
    defined = [r for r in scan_directory(tmp_path)["evidence"]["source_code"]
               if r["path"] == "t.circom" and r.get("evidence_kind") == "call"]
    assert defined == [], defined
