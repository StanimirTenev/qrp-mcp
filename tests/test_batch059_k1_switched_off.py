"""Batch 0.59.0, class K1 (rows 910, 915 and the K1 rows of ANALIZ 17.12: 835, 851, 852, 857, 874,
892, 902): an algorithm switched off, forbidden or only declared is counted as a use, and makes the
tree look PQC ready.

The fixtures are the iot-2 probe's (`razuznavane-iot-2/proba/fixture/`: pp-undef, pp-def0, pp-if0,
pp-ifdef, off-r07, dop) and the spellings the rows quote. Row 852's `pkcs11.h` part waits for
stenly's decision (PARTIDA §8 item 5); only its `--disable-modules=` part is here.

The positives at the end must not flip (PARTIDA §6 items 1-2): a `#ifndef *_NO_*` guard, `#if 1`,
sdkconfig `=y`, Kconfig `default y` (esp-pqc) and an active `#define` stay uses.
"""

from __future__ import annotations

import pytest

from _batch059 import at, fails_until, must_not_flip, rows, scan, show

pytestmark = pytest.mark.batch059

_PQC_OFF = {
    # 910, pp-undef/src/pp/cfg.h
    "910-undef": {"pp/cfg.h": "/* LMS switched off */\n#undef MBEDTLS_LMS_C\n#undef PSA_WANT_ALG_ML_DSA\n"},
    # 910, pp-def0/src/pp/cfg.h
    "910-define0": {"pp/cfg.h": "/* off by value */\n#define WOLF_CONF_KYBER 0\n#define WOLF_CONF_MLDSA 0\n"},
    # 910, pp-if0/src/pp/cfg.h
    "910-if0": {"pp/cfg.h": "/* dead block */\n#if 0\n#define WOLFSSL_HAVE_MLDSA\n"
                            "#define PSA_WANT_ALG_ML_KEM 1\n#endif\n"},
    # 910, pp-ifdef/src/pp/cfg.h: conditional, and nothing in the tree sets CONFIG_BOARD_PQ
    "910-ifdef": {"pp/cfg.h": "/* only if the board asks */\n#if defined(CONFIG_BOARD_PQ)\n"
                              "#define WOLFSSL_HAVE_MLDSA\n#define PSA_WANT_ALG_ML_KEM 1\n#endif\n"},
    # 910, off-r07/src/r07/user_settings_stm32.h
    "910-r07": {"r07/user_settings_stm32.h": "/* STM32 build: PQC only if asked */\n#ifdef WOLF_CONF_KYBER\n"
                                             "    #define WOLFSSL_HAVE_MLKEM\n#endif\n#if 0\n"
                                             "    #define WOLFSSL_HAVE_MLDSA\n#endif\n"},
    # 835: libdigidocpp vcpkg-ports/xmlsec/CMakeLists.txt:80-87, a guard around a switch-off
    "835-xmlsec-no": {"xmlsec/config.h": "#ifndef XMLSEC_NO_MLDSA\n#define XMLSEC_NO_MLDSA 1\n#endif\n"
                                         "#ifndef XMLSEC_NO_MLKEM\n#define XMLSEC_NO_MLKEM 1\n#endif\n"
                                         "#ifndef XMLSEC_NO_SLHDSA\n#define XMLSEC_NO_SLHDSA 1\n#endif\n"},
    # 835: the row's own fixture, CMakeLists.txt:1
    "835-add-definitions": {"CMakeLists.txt": "add_definitions(-DXMLSEC_NO_MLDSA=1)\n"},
    # 874: opensky-pqc-eval scripts/bootstrap_liboqs.sh:118, and the row's fixture bootstrap.sh:3
    "874-oqs-off": {"scripts/bootstrap.sh": "#!/bin/sh\ncmake -S liboqs -B build -DOQS_ENABLE_SIG_STFL_LMS=OFF "
                                            "-DOQS_ENABLE_SIG_STFL_XMSS=OFF\n"
                                            "cmake -S liboqs -B build2 -DOQS_ENABLE_KEM_ML_KEM=OFF\n"},
    # 851: a parameter set the standard does not have, so the key can never be used
    "851-ml-kem-9999": {"Unusable.java": "class Unusable {\n  static final String JWK = "
                                         "\"{\\\"kty\\\": \\\"AKP\\\", \\\"alg\\\": \\\"ML-KEM-9999\\\"}\";\n}\n"},
    # 852 (b): strongSwan scripts/test.sh:26, a Botan configure that leaves XMSS out
    "852-disable-modules": {"scripts/test.sh": "#!/bin/sh\nBOTAN_CONFIG=\"--disable-modules=pkcs11,tls,x509,xmss\"\n"},
    # 892: santuario, constants declared and never chosen (razuznavane-gaz fixture dop6 Pqc.java:2-4)
    "892-declared-only": {"pqc/Pqc.java": "class Pqc {\n"
                                          "  static final String A = \"http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65\";\n"
                                          "  static final String B = \"http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#ml-dsa-65\";\n"
                                          "  static final String C = EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768;\n}\n"},
}


# P2 (row 910, the preprocessor state) fixes the 910 cases; the others wait for P3.
_FIXED_IN_P2 = {"910-undef", "910-define0", "910-if0", "910-ifdef", "910-r07"}


@pytest.mark.parametrize("case", [
    case if case in _FIXED_IN_P2 else pytest.param(case, marks=fails_until("835/851/852/874/892"))
    for case in sorted(_PQC_OFF)])
def test_k1_pqc_switched_off_or_only_declared_is_not_pqc_ready(tmp_path, case):
    result = scan(tmp_path, _PQC_OFF[case])
    summary = result["summary"]
    pqc = [e for e in result["evidence"]["source_code"] if e["path"] != "kontrola/Kontrola.java"]
    assert summary["pqc_ready_count"] == 0 and "hybrid_partial" not in summary["readiness_by_role"].values(), (
        f"{case}: switched-off/declared-only PQC counted as ready: pqc_ready_count="
        f"{summary['pqc_ready_count']}, readiness_by_role={summary['readiness_by_role']}; rows: {show(pqc)}")


@fails_until("902")
def test_902_a_pqc_option_set_off_in_cmake_is_not_broken_pqc_present(tmp_path):
    # esp-pqc components/liboqs/cmake/oqs_kconfig_options.cmake:153-158
    result = scan(tmp_path, {"cmake/oqs_options.cmake":
                             "set(OQS_ENABLE_SIG_cross_rsdp_128_balanced OFF CACHE BOOL \"\" FORCE)\n"})
    summary = result["summary"]
    assert summary["broken_pqc_count"] == 0 and summary["pqc_readiness"] != "broken_pqc_present", (
        f"902: CROSS set OFF counted: broken_pqc_count={summary['broken_pqc_count']}, "
        f"pqc_readiness={summary['pqc_readiness']}; rows: {show(at(result, 'cmake/oqs_options.cmake', 1))}")


@fails_until("857")
def test_857_an_excluded_group_in_a_cipher_string_is_not_a_use(tmp_path):
    # atak-civ streamingsocketmanagement.cpp:421
    result = scan(tmp_path, {"tls.c": 'void f(SSL_CTX *c) { SSL_CTX_set_cipher_list(c, "DEFAULT:!ECDH"); }\n'})
    used = [e for e in at(result, "tls.c", 1) if e.get("algorithm") == "ECDH" and e.get("evidence_kind") != "ban"]
    assert not used, f"857: '!ECDH' in a cipher string read as a use: {show(used)}"


@fails_until("915")
def test_915_ssl_op_no_is_a_ban_not_a_configured_version(tmp_path):
    # dop/src/opt/opt.c:1-4 (the fixture's line 5, a max version TLS 1.0, would rightly keep TLSv1.0)
    result = scan(tmp_path, {"opt/opt.c":
                             "#include <openssl/ssl.h>\n"
                             "void o1(SSL_CTX *c) { SSL_CTX_set_options(c, SSL_OP_NO_SSLv2); }\n"
                             "void o2(SSL_CTX *c) { SSL_CTX_set_options(c, SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 "
                             "| SSL_OP_NO_TLSv1_1); }\n"
                             "void o3(SSL_CTX *c) { SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION); }\n"})
    configured = [(p["line"], p["version"]) for p in result["evidence"]["protocols"]
                  if p["line"] in (2, 3) and not p.get("banned")]
    assert result["summary"]["deprecated_protocols"] == [] and not configured, (
        f"915: SSL_OP_NO_<v> read as a configured version: deprecated_protocols="
        f"{result['summary']['deprecated_protocols']}, not banned: {configured}")


# --- must not flip -------------------------------------------------------------------------

def _kinds(result, path, family):
    return [e.get("evidence_kind") for e in rows(result) if e.get("path") == path and e.get("algorithm") == family]


@must_not_flip
def test_k1_keeps_a_body_under_ifndef_no_guard_as_a_use(tmp_path):
    result = scan(tmp_path, {"rsa.c": "#ifndef OPENSSL_NO_RSA\nint g(RSA *r, BIGNUM *e) "
                                      "{ return RSA_generate_key_ex(r, 3072, e, NULL); }\n#endif\n"})
    kinds = _kinds(result, "rsa.c", "RSA")
    assert kinds and "ban" not in kinds, kinds


@must_not_flip
def test_k1_keeps_if_1_as_built(tmp_path):
    # r07/on/user_settings_pq.h
    result = scan(tmp_path, {"r07/user_settings_pq.h": "/* PQ build */\n#if 1\n    #define WOLFSSL_HAVE_MLKEM\n"
                                                       "    #define WOLFSSL_HAVE_MLDSA\n#endif\n#define HAVE_ECC\n"})
    kinds = _kinds(result, "r07/user_settings_pq.h", "ML-KEM")
    assert kinds and "ban" not in kinds, kinds
    assert result["summary"]["pqc_ready_count"] >= 1


@must_not_flip
def test_k1_keeps_sdkconfig_y_as_a_use(tmp_path):
    # r04/on/sdkconfig:2-3
    result = scan(tmp_path, {"sdkconfig": "CONFIG_MBEDTLS_ECDSA_C=y\nCONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED=y\n"})
    kinds = _kinds(result, "sdkconfig", "ECDSA")
    assert kinds and "ban" not in kinds, kinds
    assert any(e.get("curve") == "P-256" or "P-256" in str(e.get("algorithm")) for e in at(result, "sdkconfig", 2)), \
        show(at(result, "sdkconfig", 2))


@must_not_flip
def test_k1_keeps_kconfig_default_y_as_built(tmp_path):
    # samo-default: esp-pqc Kconfig.pqc, every option `default y`
    result = scan(tmp_path, {"r05/Kconfig.pqc":
                             "menu \"PQC\"\n    config MBEDTLS_USE_BUNDLED_PQC\n        bool \"Use bundled PQC mbedTLS\"\n"
                             "        default y\n    config MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_GROUP_X25519MLKEM768\n"
                             "        bool \"X25519MLKEM768 hybrid group\"\n        default y\n"
                             "        depends on MBEDTLS_USE_BUNDLED_PQC\n    config MBEDTLS_SSL_TLS1_3_SIG_MLDSA65\n"
                             "        bool \"ML-DSA-65 signatures\"\n        default y\nendmenu\n"})
    assert result["summary"]["readiness_by_role"]["key_establishment"] == "hybrid_partial", result["summary"]
    assert result["summary"]["pqc_ready_count"] >= 1


@must_not_flip
def test_k1_keeps_an_active_define_as_a_use(tmp_path):
    # samo-on r02/on/crypto_config.h:2-4
    result = scan(tmp_path, {"r02/crypto_config.h": "/* PSA wants: active = compiled in */\n"
                                                    "#define PSA_WANT_ALG_ML_DSA 1\n#define PSA_WANT_ALG_ML_KEM 1\n"})
    for family in ("ML-DSA", "ML-KEM"):
        kinds = _kinds(result, "r02/crypto_config.h", family)
        assert kinds and "ban" not in kinds, (family, kinds)


@must_not_flip
def test_k1_keeps_a_hybrid_group_in_nginx(tmp_path):
    result = scan(tmp_path, {"nginx.conf": "server {\n    listen 443 ssl;\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n"})
    assert result["summary"]["readiness_by_role"]["key_establishment"] == "hybrid_partial", result["summary"]


@must_not_flip
def test_k1_keeps_a_minimum_version_as_configured(tmp_path):
    result = scan(tmp_path, {"opt.c": "void o3(SSL_CTX *c) { SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION); }\n"})
    assert ("TLSv1.2", False) in [(p["version"], bool(p.get("banned"))) for p in result["evidence"]["protocols"]]
