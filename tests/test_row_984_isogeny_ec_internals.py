"""Row 984 (0.60.0): SQIsign's own curve arithmetic (`ec_point_t`, `ec_basis_t`, `ec_dbl`, in
`src/ec/ref/include/ec.h` of SQISign/the-sqisign@4392da59) was read as classical EC, call/high, and
made the signature role `hybrid_pre_standard` in a tree that signs with SQIsign only.

Cause: the OpenSSL EC names in the "Elliptic curve usage" rule (`EC_POINT_*`, `EC_KEY_new*`,
`EC_KEY_generate_key`, `EC_GROUP_new*`, `EVP_PKEY_EC`) sat under IGNORECASE, so `ec_point_t` was
read as OpenSSL's `EC_POINT_`. OpenSSL spells its C API in capitals; the lower-case names are other
code's (an isogeny library's, OpenSSL's own internal `ec_point_*` helpers sit beside the public
calls). The operation: an OpenSSL EC C API name -- every spelling of the group is tested.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory

_SQISIGN_EC_H = (
    "/* SQIsign: arithmetic on supersingular curves over GF(p^2), used for isogenies */\n"
    "typedef struct { int x[2]; int z[2]; } ec_point_t;\n"
    "typedef struct { ec_point_t P; ec_point_t Q; } ec_basis_t;\n"
    "void ec_dbl(ec_point_t *res, const ec_point_t *P);\n"
)


def _ec_uses(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    result = scan_directory(tmp_path)
    return [e for e in result["evidence"]["source_code"]
            if e["algorithm"] == "EC" and e.get("evidence_kind") in ("call", "reference", "declaration")]


def test_row_984_sqisign_ec_h_is_not_classical_ec(tmp_path):
    (tmp_path / "src/ec").mkdir(parents=True)
    (tmp_path / "src/ec/ec.h").write_text(_SQISIGN_EC_H)
    result = scan_directory(tmp_path)
    ec = [e for e in result["evidence"]["source_code"] if e["algorithm"] == "EC"
          and e.get("evidence_kind") in ("call", "reference", "declaration")]
    assert ec == []
    assert "EC" not in result["summary"]["by_role"]["signature"]["families"]


@pytest.mark.parametrize("line", [
    "ec_point_t P;",
    "void ec_point_init(ec_point_t *p);",
    "x = ec_key_new();",
    "ec_key_new_by_curve_name(1);",
    "ec_key_generate_key(k);",
    "g = ec_group_new(m);",
    "g = ec_group_new_by_curve_name(n);",
    "int t = evp_pkey_ec;",
])
def test_row_984_lower_case_is_not_openssl(tmp_path, line):
    assert _ec_uses(tmp_path, {"f.c": f"void f(void) {{\n    {line}\n}}\n"}) == []


@pytest.mark.parametrize("line", [
    "EC_POINT_mul(group, r, NULL, p, k, ctx);",
    "EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);",
    "EC_KEY_generate_key(k);",
    "EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_secp384r1);",
    "EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);",
])
def test_row_984_control_openssl_names_still_read(tmp_path, line):
    text = f"#include <openssl/ec.h>\nvoid f(void) {{\n    {line}\n}}\n"
    assert _ec_uses(tmp_path, {"f.c": text}), line
