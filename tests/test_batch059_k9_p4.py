"""Batch 0.59.0 P4, class K9 (rows 641, 636): one test per spelling beyond P1's fixture.

Every fixture line is ours: the API names called with neutral arguments. Nothing of
cryptoauthlib, esp-idf, Plug&Trust, the STM32 HAL or Mbed TLS is copied.
"""

from __future__ import annotations

import pytest

from _batch059 import at, must_not_flip, scan, show
from qrp_mcp.libcalls import PK_NOT_NAMED

pytestmark = pytest.mark.batch059

PATH = "fw/se.c"


def _one(tmp_path, body: str, line: int = 2) -> list[dict]:
    result = scan(tmp_path, {PATH: "#include <stdint.h>\n" + body})
    return [e for e in at(result, PATH, line) if e.get("_list") == "source_code"]


@pytest.mark.parametrize("call, family, curve", [
    ("atcab_sign(0, d, s)", "ECDSA", "P-256"),
    ("atcab_sign_ext(dev, 0, d, s)", "ECDSA", "P-256"),
    ("atcab_verify_extern(d, s, pk, &ok)", "ECDSA", "P-256"),
    ("atcab_verify_extern_ext(dev, d, s, pk, &ok)", "ECDSA", "P-256"),
    ("atcab_genkey(0, pk)", "EC", "P-256"),
    ("atcab_genkey_ext(dev, 0, pk)", "EC", "P-256"),
    ("esp_ds_sign(m, data, sig)", "RSA", None),
    ("esp_ds_start_sign(m, data, &ctx)", "RSA", None),
    ("HAL_PKA_ModExp(h, in, 1000)", "RSA", None),
    ("HAL_PKA_ModExp_IT(h, in)", "RSA", None),
], ids=lambda v: str(v))
def test_641_each_spelling_gives_its_family(tmp_path, call, family, curve):
    rows = _one(tmp_path, f"int f(void) {{ return {call}; }}\n")
    assert [(e["algorithm"], e.get("curve"), e["evidence_kind"]) for e in rows] == \
        [(family, curve, "call")], show(rows)


@must_not_flip
def test_641_atcab_ecdh_stays_ecdh_and_gains_its_curve(tmp_path):
    rows = _one(tmp_path, "int f(uint8_t *p, uint8_t *o) { return atcab_ecdh(2, p, o); }\n")
    assert [(e["algorithm"], e.get("curve")) for e in rows] == [("ECDH", "P-256")], show(rows)


def test_641_esp_ds_size_from_the_size_the_file_sets(tmp_path):
    rows = _one(tmp_path, "int f(void *m, void *d, void *s) { return esp_ds_sign(m, d, s); }\n"
                          "int g(esp_ds_data_t *k) { k->rsa_length = ESP_DS_RSA_3072; return 0; }\n")
    assert [(e["algorithm"], e.get("key_size")) for e in rows] == [("RSA", 3072)], show(rows)


def test_641_esp_ds_no_size_from_the_enum_that_names_all_four(tmp_path):
    rows = _one(tmp_path, "int f(void *m, void *d, void *s) { return esp_ds_sign(m, d, s); }\n"
                          "typedef enum {\n    ESP_DS_RSA_1024 = (1024 / 32) - 1,\n"
                          "    ESP_DS_RSA_2048 = (2048 / 32) - 1,\n} esp_digital_signature_length_t;\n")
    assert [e["algorithm"] for e in rows] == ["RSA"], show(rows)
    assert not isinstance(rows[0].get("key_size"), int), rows[0].get("key_size")


@pytest.mark.parametrize("named, family", [
    ("kSSS_CipherType_EC_NIST_P", "ECDSA"), ("kSSS_CipherType_EC_BRAINPOOL", "ECDSA"),
    ("kSSS_CipherType_EC_TWISTED_ED", "Ed25519"), ("kSSS_CipherType_EC_MONTGOMERY", PK_NOT_NAMED),
    ("kSSS_CipherType_RSA", "RSA"), (None, PK_NOT_NAMED)])
def test_641_sss_sign_takes_the_key_type_the_file_names(tmp_path, named, family):
    other = f"int t(void) {{ return {named}; }}\n" if named else ""
    rows = _one(tmp_path, "int f(void *c, uint8_t *d, uint8_t *s, size_t *l) "
                          "{ return sss_asymmetric_sign_digest(c, d, 32, s, l); }\n" + other)
    assert family in [e["algorithm"] for e in rows], show(rows)


@pytest.mark.parametrize("named, family", [
    ("mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA));", "RSA"),
    ("mbedtls_ecp_keypair *k = mbedtls_pk_ec(pk);", "ECDSA"),
    (None, PK_NOT_NAMED)])
def test_636_mbedtls_pk_verify_takes_the_family_the_file_names(tmp_path, named, family):
    other = f"void s(void) {{ {named} }}\n" if named else ""
    rows = _one(tmp_path, "int f(mbedtls_pk_context *pk, const unsigned char *h, const unsigned char *s, "
                          "size_t n) { return mbedtls_pk_verify(pk, MBEDTLS_MD_SHA256, h, 32, s, n); }\n"
                + other)
    assert family in [e["algorithm"] for e in rows], show(rows)


def test_636_a_family_not_named_counts_as_no_family(tmp_path):
    result = scan(tmp_path, {PATH: "int f(void *pk, const unsigned char *h, const unsigned char *s, "
                                   "size_t n) { return mbedtls_pk_verify(pk, 0, h, 32, s, n); }\n"},
                  control=False)
    assert result["summary"]["quantum_vulnerable_count"] == 0
    assert [f["classification"] for f in result["findings"]] == ["unknown"]


@must_not_flip
@pytest.mark.parametrize("text", [
    "int my_atcab_sign_wrapper(void) { return 0; }\n",
    "int f(void) { return x.atcab_sign; }\n",
    "/* atcab_sign(0, d, s) */\n",
])
def test_641_a_longer_name_a_member_or_a_comment_is_not_the_call(tmp_path, text):
    rows = _one(tmp_path, text)
    assert not [e for e in rows if e["algorithm"] == "ECDSA"], show(rows)


def test_784r_clearing_the_library_is_not_a_lead(tmp_path):
    result = scan(tmp_path, {"src/a.ts": "import { initEccLib } from 'bitcoinjs-lib';\n"
                                         "initEccLib(undefined);\nexport function initEccLib(x) {}\n"})
    leads = [i for i in result["chosen_outside_files"]["leads"]["items"]
             if i["rule"] == "injected_implementation"]
    assert leads == []
