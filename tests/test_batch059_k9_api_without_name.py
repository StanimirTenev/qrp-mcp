"""Batch 0.59.0, class K9, the part in batch 1 (rows 641, 636, 784r): an API that signs, generates
or verifies without the algorithm's name in it gives no row.

641: secure elements. The fixture is `razuznavane-iot-2/proba/fixture/src/r08/se_calls.c` (our own
lines: only the API names, called with neutral arguments; nothing is copied from cryptoauthlib or
Plug&Trust). Lines 2, 4, 7, 9, 10 (and atcab_verify_extern, 11) give 0 on 0.58.0; the enum
`kSSS_CipherType_EC_NIST_P` (12) already gives EC. The families: ATECC608 is ECC P-256 only
(atcab_*), STM32 PKA ModExp is RSA, Espressif DS is RSA; for SE05x `sss_asymmetric_sign_digest`
the family is the key's, so only "a row" is asked.

636: firmware signature verified through mbedTLS `mbedtls_pk_verify` (family from the parsed key).
The row asks for a row; what its family field holds is P4's decision (PARTIDA does not say), so
only "a row on the line" is asked.

784r: an injected secp256k1 implementation, `initEccLib(eccLib)`, named in `where_to_look`.
"""

from __future__ import annotations

import json

import pytest

from _batch059 import at, fails_until, must_not_flip, scan, show

pytestmark = pytest.mark.batch059

SE = ("r08/se_calls.c",
      "#include <stdint.h>\n"
      "int e1(uint8_t *d, uint8_t *s) { return atcab_sign(0, d, s); }\n"
      "int e2(uint8_t *p, uint8_t *o) { return atcab_ecdh(2, p, o); }\n"
      "int e3(uint8_t *p) { return atcab_genkey(0, p); }\n"
      "int e4(void *me, uint8_t *d, uint8_t *s, uint16_t *l) { return optiga_crypt_ecdsa_sign(me, d, 32, 0xE0F0, s, l); }\n"
      "int e5(void *me, void *pk, uint8_t *ss) { return optiga_crypt_ecdh(me, 0xE100, pk, 1, ss); }\n"
      "int e6(void *ctx, uint8_t *d, uint8_t *s, size_t *l) { return sss_asymmetric_sign_digest(ctx, d, 32, s, l); }\n"
      "int e7(void *h, void *in) { return HAL_PKA_ECDSASign(h, in, 1000); }\n"
      "int e8(void *h, void *in) { return HAL_PKA_ModExp(h, in, 1000); }\n"
      "int e9(void *m, void *data, void *sig) { return esp_ds_sign(m, data, sig); }\n"
      "int e10(uint8_t *d, uint8_t *s, uint8_t *pk, bool *ok) { return atcab_verify_extern(d, s, pk, ok); }\n"
      "int e11(void) { return kSSS_CipherType_EC_NIST_P; }\n")


@fails_until("641")
@pytest.mark.parametrize("line, family", [
    (2, "ECDSA"),   # atcab_sign
    (4, "EC"),      # atcab_genkey (EC or ECDSA)
    (7, None),      # sss_asymmetric_sign_digest: family from the key
    (9, "RSA"),     # HAL_PKA_ModExp
    (10, "RSA"),    # esp_ds_sign
    (11, "ECDSA"),  # atcab_verify_extern
], ids=lambda v: str(v))
def test_641_secure_element_calls_give_a_row(tmp_path, line, family):
    result = scan(tmp_path, {SE[0]: SE[1]})
    found = at(result, SE[0], line)
    if family is None:
        assert found, f"641: se_calls.c:{line} gives no row"
    else:
        assert any(family in str(e.get("algorithm")) for e in found), \
            f"641: se_calls.c:{line} gives no {family} row: {show(found)}"


@must_not_flip
@pytest.mark.parametrize("line, family", [(3, "ECDH"), (5, "ECDSA"), (6, "ECDH"), (8, "ECDSA"),
                                         (12, "EC")],  # kSSS_CipherType_EC_NIST_P: EC already on 0.58.0
                         ids=lambda v: str(v))
def test_641_the_calls_found_today_stay(tmp_path, line, family):
    result = scan(tmp_path, {SE[0]: SE[1]})
    assert any(e.get("algorithm") == family for e in at(result, SE[0], line)), show(at(result, SE[0], line))


@fails_until("636")
def test_636_mbedtls_pk_verify_of_firmware_gives_a_row(tmp_path):
    path = "boot/verify.c"
    result = scan(tmp_path, {path: "#include <mbedtls/pk.h>\n"
                                   "int verify_fw(const unsigned char *hash, const unsigned char *sig, size_t n) {\n"
                                   "    mbedtls_pk_context pk;\n    mbedtls_pk_init(&pk);\n"
                                   "    if (mbedtls_pk_parse_public_keyfile(&pk, \"fw_pub.pem\") != 0) return -1;\n"
                                   "    return mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32, sig, n);\n}\n"})
    found = at(result, path, 6)
    assert found, "636: mbedtls_pk_verify (firmware signature check) gives no row"


@fails_until("784r")
def test_784r_an_injected_ecc_library_is_named_in_where_to_look(tmp_path):
    path = "src/init.ts"
    result = scan(tmp_path, {path: "import * as bitcoin from 'bitcoinjs-lib';\n"
                                   "export function setup(eccLib: any): void {\n"
                                   "  bitcoin.initEccLib(eccLib);\n}\n"})
    text = json.dumps(result["where_to_look"].get("items", []))
    assert "initEccLib" in text or f"{path}:3" in text or (path in text and '"line": 3' in text), \
        f"784r: initEccLib(eccLib) not in where_to_look: {text[:400]}"
