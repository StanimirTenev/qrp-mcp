"""Row 670: the parameter set read on a row did not reach the classified finding.

`OQS_KEM_new(OQS_KEM_alg_ml_kem_512)` (0.55.0): the evidence row carries `parameter_set:
"512"`, the ML-KEM finding carried nothing about it -- only the CBOM's
parameterSetIdentifier did. The finding now names the parameter sets its rows read, as it
names their providers, for ML-KEM, ML-DSA, SLH-DSA and the others that carry one. Absent
where no row read one (an empty list would read as "checked, none").
"""
from qrp_mcp.scan import scan_directory


def _finding(tmp_path, files, family):
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    r = scan_directory(tmp_path)
    return r, next(f for f in r["findings"] if f["algorithm_family"] == family)


def test_ml_kem_512_reaches_the_finding(tmp_path):
    _r, f = _finding(tmp_path, {"k.c": "#include <oqs/oqs.h>\nvoid f(void) { OQS_KEM *k = "
                                       "OQS_KEM_new(OQS_KEM_alg_ml_kem_512); }\n"}, "ML-KEM")
    assert f["parameter_sets"] == ["512"]


def test_two_sets_are_both_named(tmp_path):
    r, f = _finding(tmp_path, {"k.c": "#include <oqs/oqs.h>\nvoid f(void) {\n"
                                      "  OQS_KEM *a = OQS_KEM_new(OQS_KEM_alg_ml_kem_512);\n"
                                      "  OQS_KEM *b = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);\n}\n"},
                    "ML-KEM")
    rows = sorted({e["parameter_set"] for e in r["evidence"]["source_code"] if e.get("parameter_set")})
    assert set(f["parameter_sets"]) == set(rows) and len(rows) == 2


def test_ml_dsa_from_go(tmp_path):
    _r, f = _finding(tmp_path, {"s.go": 'package s\nimport "crypto/mldsa"\n'
                                        "func f() { k, _ := mldsa.GenerateKey(mldsa.MLDSA65()); _ = k }\n"},
                     "ML-DSA")
    assert f.get("parameter_sets") == ["65"], f


def test_no_set_read_no_field(tmp_path):
    _r, f = _finding(tmp_path, {"k.py": "from pqcrypto.kem import ml_kem\nml_kem.generate()\n"}, "ML-KEM")
    assert "parameter_sets" not in f
