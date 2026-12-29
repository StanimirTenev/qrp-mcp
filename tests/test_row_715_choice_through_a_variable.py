"""Row 715 (06.12.2026; probe `linkedin-postove/2026-12-06/patelski/proba/src`, 0.56.0), parts 1 and 3:
(1) `legacy() { return fresh("RSA"); }` with `fresh(String alg)` calling
`KeyPairGenerator.getInstance(alg)` -- RSA silent; (3) `g.initialize(System.getenv("KEY_BITS") ...)`
-- not in chosen_outside_files. Part 2 (Spring @Value bound to a properties key) is for a decision."""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

SIGNER = """package app;
import java.security.*;
public class Signer {
    public KeyPair fresh(String alg) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(alg);
        g.initialize(System.getenv("KEY_BITS") == null ? 3072 : Integer.parseInt(System.getenv("KEY_BITS")));
        return g.generateKeyPair();
    }
    public KeyPair legacy() throws Exception { return fresh("RSA"); }
}
"""


def _scan(tmp_path, body, name="Signer.java"):
    (tmp_path / name).write_text(body)
    return scan_directory(tmp_path)


def test_the_literal_passed_to_the_parameter(tmp_path):
    rows = _scan(tmp_path, SIGNER)["evidence"]["source_code"]
    got = [r for r in rows if r["line"] == 5 and r["algorithm"] == "RSA"]
    assert got and "the parameter alg of fresh" in got[0]["description"], rows


@pytest.mark.parametrize("calls", [
    'fresh("RSA"); fresh("EC");',     # two values: not guessed
    "fresh(name);",                   # not a literal
], ids=["two-values", "variable"])
def test_not_resolved(tmp_path, calls):
    body = SIGNER.replace('return fresh("RSA");', calls + " return null;")
    rows = _scan(tmp_path, body)["evidence"]["source_code"]
    # Row 1025: the call is a row that names no algorithm, never one picked from the values.
    here = [r for r in rows if r["line"] == 5]
    assert [r["algorithm"] for r in here] == ["public-key algorithm not settled by the file"], rows


@pytest.mark.parametrize("line", [
    'g.initialize(Integer.parseInt(System.getenv("KEY_BITS")));',
    'bits = int(os.environ["RSA_KEY_BITS"])',
    'size := os.Getenv("MODULUS_SIZE")',
], ids=["java", "python", "go"])
def test_a_key_size_read_from_the_environment_is_a_place(tmp_path, line):
    name = {"g.": "A.java", "bi": "a.py", "si": "a.go"}[line[:2]]
    places = _scan(tmp_path, line + "\n", name)["chosen_outside_files"]["places"]
    assert places and places[0]["line"] == 1, places


def test_the_probe_key_bits(tmp_path):
    places = _scan(tmp_path, SIGNER)["chosen_outside_files"]["places"]
    assert [p["setting"] for p in places] == ["KEY_BITS"], places
