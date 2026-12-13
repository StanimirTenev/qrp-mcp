"""FrodoKEM's parameter set on the line, as ML-KEM's is.

Reported by the maintainer (12.12.2026): on 0.58.0 `oqs.KeyEncapsulation("FrodoKEM-976-AES")`,
`oqs.KeyEncapsulation("eFrodoKEM-1344-SHAKE")` and `OQS_KEM_new(OQS_KEM_alg_frodokem_1344_shake)`
gave FrodoKEM with `parameter_set` None, while `oqs.KeyEncapsulation("ML-KEM-768")` gave "768".

The set is the size (640, 976, 1344) and the variant that generates the matrix A (AES or SHAKE),
as `"976-AES"` -- the form the registry hybrids already give their FrodoKEM half (row 548,
`FrodoKEM-640-SHAKE-X448`). The ephemeral eFrodoKEM is a parameter set of its own (FrodoKEM
specification, "eFrodoKEM-976-AES"): its value carries the name, `"eFrodoKEM-1344-SHAKE"`.
FrodoKEM's standing is not changed here.
"""

from pathlib import Path

import pytest

from qrp_mcp import classifier, profiles
from qrp_mcp.scan import scan_directory

PQ_PY = """import oqs
kem = oqs.KeyEncapsulation("FrodoKEM-976-AES")
efrodo = oqs.KeyEncapsulation("eFrodoKEM-1344-SHAKE")
mlkem = oqs.KeyEncapsulation("ML-KEM-768")
"""

OQS_C = """#include <oqs/oqs.h>
void f(void) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_frodokem_1344_shake);
}
"""


def test_the_reported_files(tmp_path: Path):
    (tmp_path / "pq.py").write_text(PQ_PY)
    (tmp_path / "oqs.c").write_text(OQS_C)
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    got = sorted((r["path"], r["line"], r["algorithm"], r.get("parameter_set"))
                 for r in rows if r["algorithm"] in ("FrodoKEM", "ML-KEM"))
    assert got == [
        ("oqs.c", 3, "FrodoKEM", "1344-SHAKE"),
        ("pq.py", 2, "FrodoKEM", "976-AES"),
        ("pq.py", 3, "FrodoKEM", "eFrodoKEM-1344-SHAKE"),
        ("pq.py", 4, "ML-KEM", "768"),
    ]


def _sets(tmp_path: Path, line: str, name: str = "a.c") -> list:
    (tmp_path / name).write_text(line + "\n")
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    return sorted(r.get("parameter_set") or "" for r in rows
                  if r["algorithm"] == "FrodoKEM" and r["evidence_kind"] not in ("ban", "comment"))


@pytest.mark.parametrize("line,name,want", [
    # liboqs: the strings (OQS_KEM_alg_* values) and the macros.
    ('k = oqs.KeyEncapsulation("FrodoKEM-640-AES")', "a.py", "640-AES"),
    ('k = oqs.KeyEncapsulation("FrodoKEM-640-SHAKE")', "a.py", "640-SHAKE"),
    ('k = oqs.KeyEncapsulation("eFrodoKEM-976-AES")', "a.py", "eFrodoKEM-976-AES"),
    ("OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_frodokem_976_aes);", "a.c", "976-AES"),
    ("OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_efrodokem_640_shake);", "a.c", "eFrodoKEM-640-SHAKE"),
    ("OQS_KEM_efrodokem_1344_aes_keypair(pk, sk);", "a.c", "eFrodoKEM-1344-AES"),
    # PQClean's namespaces and oqs-provider's group names.
    ("PQCLEAN_FRODOKEM1344SHAKE_CLEAN_crypto_kem_keypair(pk, sk);", "a.c", "1344-SHAKE"),
    ('groups = "frodo640aes"', "a.py", "640-AES"),
])
def test_each_set(tmp_path, line, name, want):
    assert _sets(tmp_path, line, name) == [want]


@pytest.mark.parametrize("line,name", [
    # The size without the variant is not a whole parameter set.
    ('k = "frodo640"', "a.py"),
    ('k = "FrodoKEM"', "a.py"),
])
def test_no_set_where_the_line_does_not_say_one(tmp_path, line, name):
    assert _sets(tmp_path, line, name) in ([""], [])


def test_two_sets_on_a_line_are_two_rows(tmp_path):
    line = 'ALGS = ["FrodoKEM-640-AES", "eFrodoKEM-640-AES"]'
    assert _sets(tmp_path, line, "a.py") == ["640-AES", "eFrodoKEM-640-AES"]


def test_standing_unchanged():
    assert classifier._PQC_SCHEMES["FrodoKEM"] == ("unstructured lattice", "candidate")


@pytest.mark.parametrize("value,name", [
    ("976-AES", "FrodoKEM-976-AES"),
    ("1344-SHAKE", "FrodoKEM-1344-SHAKE"),
    ("eFrodoKEM-1344-SHAKE", "eFrodoKEM-1344-SHAKE"),
    ("eFrodoKEM-640-AES", "eFrodoKEM-640-AES"),
])
def test_parameter_set_name(value, name):
    assert profiles.parameter_set_name({"algorithm": "FrodoKEM", "parameter_set": value}) == name


def test_parameter_set_name_other_families_unchanged():
    assert profiles.parameter_set_name({"algorithm": "ML-KEM", "parameter_set": "768"}) == "ML-KEM-768"
    assert profiles.parameter_set_name({"algorithm": "ML-DSA", "parameter_set": "ML-DSA-65"}) == "ML-DSA-65"
