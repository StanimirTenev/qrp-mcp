"""Row 987 (0.60.0): PQClean's ML-KEM (`crypto_kem/ml-kem-{512,768,1024}`, PQClean@0586a824) keeps
the reference code's internal names -- `#define KYBER_N 256` in params.h, `KYBER_SYMBYTES` in
kem.c -- and about 2,300 such lines came out as the family Kyber (round-3, superseded), the
reverse of row 8. The aarch64 kem.c also gave "Kyber keygen/encapsulate call" rows, the family
taken from those names.

A bare Kyber name (KYBER_BY_NAME_ONLY: no Kyber library or draft identifier on the line) in a file
whose path has an `ml-kem` / `ml_kem` / `mlkem` directory, or which carries PQClean's ML-KEM
namespace (`PQCLEAN_MLKEM768_...`), is ML-KEM's code under its old name. Control (row 8): a round-3
Kyber identifier (`pqcrystals_kyber768_ref`, `PQCLEAN_KYBER768_*`, `OQS_KEM_alg_kyber_768`,
`X25519Kyber768Draft00`) stays Kyber wherever it is, and `KYBER_N` outside ML-KEM code stays Kyber.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory

_PARAMS_H = ("#ifndef PQCLEAN_MLKEM768_CLEAN_PARAMS_H\n#define PQCLEAN_MLKEM768_CLEAN_PARAMS_H\n"
             "#define KYBER_N 256\n#define KYBER_Q 3329\n#define KYBER_SYMBYTES 32\n#endif\n")
_KEM_C = ('#include "params.h"\n#include "kem.h"\n'
          "int crypto_kem_keypair(uint8_t *pk, uint8_t *sk) {\n"
          "    uint8_t coins[2 * KYBER_SYMBYTES];\n"
          "    randombytes(coins, 2 * KYBER_SYMBYTES);\n"
          "    crypto_kem_keypair_derand(pk, sk, coins);\n    return 0;\n}\n"
          "int crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {\n"
          "    uint8_t coins[KYBER_SYMBYTES];\n"
          "    crypto_kem_enc_derand(ct, ss, pk, coins);\n    return 0;\n}\n")


def _scan(tmp_path: Path, files: dict[str, str]) -> dict:
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def _families(result: dict) -> set[str]:
    return {e["algorithm"] for e in result["evidence"]["source_code"]
            if e.get("evidence_kind") not in ("comment",)}


@pytest.mark.parametrize("directory", ["crypto_kem/ml-kem-768/clean", "crypto_kem/ml-kem-768/aarch64",
                                       "src/kem/ml_kem/ref", "mlkem768/src"])
def test_row_987_kyber_names_under_an_ml_kem_directory_are_ml_kem(tmp_path, directory):
    result = _scan(tmp_path, {f"{directory}/params.h": _PARAMS_H.replace("PQCLEAN_MLKEM768_CLEAN_", "X_"),
                              f"{directory}/kem.c": _KEM_C})
    assert "Kyber" not in _families(result)
    assert "ML-KEM" in _families(result)
    calls = [e for e in result["evidence"]["source_code"] if e.get("operation")]
    assert calls and {e["algorithm"] for e in calls} == {"ML-KEM"}
    assert "Kyber" not in result["summary"]["by_role"]["key_establishment"]["families"]


def test_row_987_pqclean_ml_kem_namespace_alone(tmp_path):
    result = _scan(tmp_path, {"params.h": _PARAMS_H})
    assert _families(result) == {"ML-KEM"}


@pytest.mark.parametrize("line", [
    "pqcrystals_kyber768_ref_keypair(pk, sk);",
    "PQCLEAN_KYBER768_CLEAN_crypto_kem_keypair(pk, sk);",
    "OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_kyber_768);",
    'const char *g = "X25519Kyber768Draft00";',
])
def test_row_987_control_round3_identifiers_stay_kyber(tmp_path, line):
    result = _scan(tmp_path, {"crypto_kem/ml-kem-768/clean/x.c": f"void f(void) {{\n    {line}\n}}\n"})
    assert "Kyber" in _families(result)


def test_row_987_control_kyber_n_outside_ml_kem_code_stays_kyber(tmp_path):
    result = _scan(tmp_path, {"kyber/ref/params.h": "#define KYBER_N 256\n#define KYBER_Q 3329\n"})
    assert "Kyber" in _families(result)
    assert "ML-KEM" not in _families(result)
