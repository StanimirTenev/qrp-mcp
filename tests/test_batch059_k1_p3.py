"""Batch 0.59.0 P3, class K1 part 2 and K26a (plan: kritichna-infrastruktura/partida/PARTIDA.md §4).

K1 part 2: an algorithm switched off or only offered is not a use, and does not make the tree
post-quantum ready. Kconfig (`default n`, no default, `help` text), CMake (`option(X … OFF)`,
`set(X OFF …)`, `-DX=OFF`, `if()` on an option nothing sets), `*_NO_*` switches, a map entry set to
false (row 703 and ShorList's 16 `switch_off` decoys), and "available is not ready": a constant, a
C declaration at file scope, a parameter set the standard does not have (rows 851, 852, 892).

K26a (rows 799, 783, 627, 446): the summary and by_role are counted from the findings the result
lists, and RSA/EC whose role could not be read counts in both parts.
"""

from __future__ import annotations

import pytest

from _batch059 import at, must_not_flip, rows, scan, show

pytestmark = pytest.mark.batch059

# The ShorList adapter's rule for qrp-mcp (shorlist generator/shorlist/adapters/qrp_mcp.py, 27489af):
# a row is a use unless its evidence_kind is one of these.
_NOT_USE = {"comment", "ban", "named_but_not_used", "identifier"}

# ShorList 0.2.0 decoys with decoy_class `switch_off` (P1-K33: 16 of the 26 false alarms of 0.58.0),
# each as its context_filename and context_template.
_SWITCH_OFF_DECOYS = {
    "SL-0138": ("tls_policy.py", 'ENABLED = {"slhdsa_sha2_128f": False}\n'),
    "SL-0191": ("tls_policy.py", 'ENABLED = {"brainpoolP512r1": False}\n'),
    "SL-0480": ("tls_policy.py", 'ENABLED = {"TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA": False}\n'),
    "SL-0484": ("tls_policy.py", 'ENABLED = {"TLS_DH_DSS_WITH_AES_256_CBC_SHA256": False}\n'),
    "SL-0488": ("tls_policy.py", 'ENABLED = {"TLS_DH_anon_WITH_AES_256_GCM_SHA384": False}\n'),
    "SL-0492": ("tls_policy.py", 'ENABLED = {"TLS_ECDH_RSA_WITH_AES_256_CBC_SHA": False}\n'),
    "SL-0496": ("tls_policy.py", 'ENABLED = {"TLS_RSA_WITH_ARIA_128_GCM_SHA256": False}\n'),
    "SL-0500": ("tls_policy.py", 'ENABLED = {"TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256": False}\n'),
    "SL-0504": ("tls_policy.py", 'ENABLED = {"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA": False}\n'),
    "SL-0530": ("ssh_policy.py", 'ENABLED = {"diffie-hellman-group16-sha512": False}\n'),
    "SL-0558": ("ssh_policy.py", 'ENABLED = {"x509v3-ecdsa-sha2-nistp521": False}\n'),
    "SL-0635": ("jwt_header.py", 'ENABLED = {"HPKE-2": False}\n'),
    "SL-0687": ("cose_params.py", 'ENABLED = {"RS512": False}\n'),
    "SL-0703": ("cose_params.py", 'ENABLED = {"Ed448": False}\n'),
    "SL-2114": ("mbedtls_config.h", "#undef MBEDTLS_KEY_EXCHANGE_RSA_ENABLED\n"),
    "SL-2116": ("mbedtls_config.h", "#undef MBEDTLS_ECDSA_C\n"),
}


def _uses(result) -> list[dict]:
    return [e for e in rows(result) if e.get("algorithm") and e.get("evidence_kind") not in _NOT_USE]


@pytest.mark.parametrize("decoy", sorted(_SWITCH_OFF_DECOYS))
def test_shorlist_switch_off_decoy_is_not_a_use(tmp_path, decoy):
    name, text = _SWITCH_OFF_DECOYS[decoy]
    result = scan(tmp_path, {name: text}, control=False)
    assert not _uses(result), f"{decoy}: switched off, reported as a use: {show(_uses(result))}"


@must_not_flip
@pytest.mark.parametrize("decoy", ["SL-0496", "SL-0687", "SL-0558"])
def test_the_same_map_entry_set_true_is_a_use(tmp_path, decoy):
    name, text = _SWITCH_OFF_DECOYS[decoy]
    result = scan(tmp_path, {name: text.replace("False", "True")}, control=False)
    assert _uses(result), f"{decoy} set True gives no use"


def test_703_a_parameter_set_mapped_to_false_is_not_a_call(tmp_path):
    # Boulder cmd/ceremony/main.go:130-134 (allowedMLDSAParams), written here
    result = scan(tmp_path, {"ceremony/main.go":
                             "package main\n"
                             "var allowedMLDSAParams = map[string]bool{\n"
                             "\tmldsa.MLDSA44().String(): true,\n"
                             "\tmldsa.MLDSA65().String(): false,\n"
                             "\tmldsa.MLDSA87().String(): true,\n"
                             "}\n"})
    off = [e for e in at(result, "ceremony/main.go", 4) if e.get("algorithm") == "ML-DSA"]
    assert off and all(e["evidence_kind"] == "ban" for e in off), show(off)
    for line in (3, 5):
        kept = [e for e in at(result, "ceremony/main.go", line) if e.get("algorithm") == "ML-DSA"]
        assert kept and all(e["evidence_kind"] not in _NOT_USE for e in kept), show(kept)


# --- Kconfig and CMake ------------------------------------------------------------------------

def _state(result, path, family):
    return {(e["line"], e.get("build_state"), e.get("evidence_kind")) for e in rows(result)
            if e.get("path") == path and e.get("algorithm") == family}


def test_kconfig_default_n_is_off_no_default_is_conditional_and_help_is_not_a_use(tmp_path):
    # razuznavane-toplofikacia fixture dop3/kconfig/src/Kconfig:2-4, and esp-pqc's Falcon help text
    result = scan(tmp_path, {"Kconfig": "menu \"pqc\"\n"
                                        "    config PQC_ENABLE_SIG_SLH_DSA\n"
                                        "        bool \"Enable SLH-DSA (FIPS 205)\"\n"
                                        "        default n\n"
                                        "    config PQC_ENABLE_KEM_ML_KEM\n"
                                        "        bool \"Enable ML-KEM\"\n"
                                        "    config PQC_BIG_STACK\n"
                                        "        bool \"Larger stack\"\n"
                                        "        default y\n"
                                        "        help\n"
                                        "          Falcon and ML-DSA need a larger stack.\n"
                                        "endmenu\n"})
    slh = _state(result, "Kconfig", "SLH-DSA")
    assert slh and all(s == "off" for _, s, _ in slh), slh
    kem = _state(result, "Kconfig", "ML-KEM")
    assert kem and all(s == "conditional" for _, s, _ in kem), kem
    helped = [e for e in at(result, "Kconfig", 11) if e.get("algorithm") in ("Falcon", "ML-DSA")]
    assert all(e["evidence_kind"] == "comment" for e in helped), show(helped)
    summary = result["summary"]
    assert summary["pqc_ready_count"] == 0 and summary["pqc_pre_standard_count"] == 0, summary
    assert "hybrid_partial" not in summary["readiness_by_role"].values(), summary


def test_kconfig_no_default_set_in_a_defconfig_is_active(tmp_path):
    result = scan(tmp_path, {"Kconfig": "config PQC_ENABLE_KEM_ML_KEM\n    bool \"Enable ML-KEM\"\n",
                             "configs/board_defconfig": "CONFIG_PQC_ENABLE_KEM_ML_KEM=y\n"})
    kem = _state(result, "Kconfig", "ML-KEM")
    assert kem and all(s == "active" for _, s, _ in kem), kem
    assert result["summary"]["pqc_ready_count"] >= 1


def test_cmake_option_off_and_set_off_are_bans(tmp_path):
    result = scan(tmp_path, {"CMakeLists.txt": "option(OQS_ENABLE_KEM_ML_KEM \"ML-KEM\" OFF)\n"
                                               "option(OQS_ENABLE_SIG_ML_DSA \"ML-DSA\")\n"
                                               "set(OQS_ENABLE_SIG_SLH_DSA OFF CACHE BOOL \"\" FORCE)\n"
                                               "cmake_dependent_option(OQS_ENABLE_SIG_STFL_XMSS \"XMSS\" OFF "
                                               "\"OQS_STFL\" OFF)\n"})
    for line, family in ((1, "ML-KEM"), (2, "ML-DSA"), (3, "SLH-DSA"), (4, "XMSS")):
        got = [e for e in at(result, "CMakeLists.txt", line) if e.get("algorithm") == family]
        assert got and all(e["evidence_kind"] == "ban" for e in got), (line, show(got))
    assert result["summary"]["pqc_ready_count"] == 0, result["summary"]


def test_902_cross_under_a_cmake_if_on_a_default_n_option_is_not_broken_pqc_present(tmp_path):
    # esp-pqc components/liboqs/cmake/oqs_kconfig_options.cmake:153-158 and Kconfig:108-110
    result = scan(tmp_path, {
        "cmake/oqs_options.cmake": "if(CONFIG_LIBOQS_ENABLE_SIG_CROSS)\n"
                                   "    set(OQS_ENABLE_SIG_cross_rsdp_128_balanced ON CACHE BOOL \"\" FORCE)\n"
                                   "else()\n"
                                   "    set(OQS_ENABLE_SIG_cross_rsdp_128_small OFF CACHE BOOL \"\" FORCE)\n"
                                   "endif()\n",
        "Kconfig": "config LIBOQS_ENABLE_SIG_CROSS\n    bool \"CROSS\"\n    default n\n"})
    cross = _state(result, "cmake/oqs_options.cmake", "CROSS")
    assert (2, "conditional", "call") in cross or any(s == "conditional" for _, s, _ in cross), cross
    summary = result["summary"]
    assert summary["broken_pqc_count"] == 0 and summary["pqc_readiness"] != "broken_pqc_present", summary
    cross_finding = [f for f in result["findings"] if f["algorithm_family"] == "CROSS"]
    assert cross_finding and "not_built_by_default" in cross_finding[0], cross_finding


@must_not_flip
def test_cross_under_a_cmake_if_on_a_default_y_option_stays_broken_pqc_present(tmp_path):
    result = scan(tmp_path, {
        "cmake/oqs_options.cmake": "if(CONFIG_LIBOQS_ENABLE_SIG_CROSS)\n"
                                   "    set(OQS_ENABLE_SIG_cross_rsdp_128_balanced ON CACHE BOOL \"\" FORCE)\n"
                                   "endif()\n",
        "Kconfig": "config LIBOQS_ENABLE_SIG_CROSS\n    bool \"CROSS\"\n    default y\n"})
    assert result["summary"]["broken_pqc_count"] == 1, result["summary"]


# --- `*_NO_*` ---------------------------------------------------------------------------------

def test_835_body_under_ifndef_no_switch_defined_in_its_file_is_off(tmp_path):
    result = scan(tmp_path, {"xmlsec/config.h": "#ifndef XMLSEC_NO_MLDSA\n#define XMLSEC_NO_MLDSA 1\n#endif\n"
                                                "#ifndef XMLSEC_NO_MLDSA\n"
                                                "#define XMLSEC_HAVE_MLDSA_SIGN 1\n#endif\n"})
    states = _state(result, "xmlsec/config.h", "ML-DSA")
    assert (5, "off", "declaration") in states, states
    assert result["summary"]["pqc_ready_count"] == 0, result["summary"]


@must_not_flip
def test_ifndef_no_switch_defined_in_another_file_does_not_switch_this_file_off(tmp_path):
    # One example configuration's `#define WOLFSSL_NO_ML_KEM` does not build the whole tree without it.
    result = scan(tmp_path, {"examples/cfg/user_settings.h": "#define WOLFSSL_NO_ML_KEM\n",
                             "src/kem.c": "#ifndef WOLFSSL_NO_ML_KEM\n"
                                          "int k(void) { return wc_MlKemKey_Encapsulate(0, 0, 0, 0); }\n#endif\n"})
    assert all(s != "off" for _, s, _ in _state(result, "src/kem.c", "ML-KEM"))


# --- available is not ready ---------------------------------------------------------------------

def test_852_pkcs11_constants_are_kept_as_findings_but_not_ready(tmp_path):
    # razuznavane-otbrana fixture lazhlivo/src/defs.h:1-4 (PKCS#11 v3.2 pkcs11.h names); row 135's
    # CKM_* findings stay, only their readiness changes (stenly's decision, 18.12, PARTIDA §8 item 5).
    result = scan(tmp_path, {"pkcs11/pkcs11.h": "#define CKA_HSS_LMS_TYPE 0x00000618UL\n"
                                                "#define CKM_XMSS_KEY_PAIR_GEN 0x00004034UL\n"
                                                "#define CKM_XMSSMT 0x00004037UL\n"
                                                "#define CKP_SLH_DSA_SHA2_128S 0x00000001UL\n"})
    families = {f["algorithm_family"]: f for f in result["findings"]}
    for family in ("HSS/LMS", "XMSS", "SLH-DSA"):
        assert family in families and "available_not_ready" in families[family], families.get(family)
    assert all(e.get("offered") == "constant" for e in rows(result) if e.get("path") == "pkcs11/pkcs11.h")
    summary = result["summary"]
    assert summary["pqc_ready_count"] == 0 and "hybrid_partial" not in summary["readiness_by_role"].values()


def test_892_c_prototypes_and_function_headers_are_offered(tmp_path):
    # hostap's shape (src/crypto/crypto.h:1406-1454, src/ap/sta_info.c:2233), written here: the
    # interface is declared and a wrapper defined, and every ML-KEM call is under a switch nobody sets.
    result = scan(tmp_path, {
        "crypto/crypto.h": "struct crypto_ml_kem;\n"
                           "struct crypto_ml_kem * crypto_ml_kem_init(int variant);\n"
                           "int crypto_ml_kem_keygen(struct crypto_ml_kem *ml_kem);\n",
        "ap/sta.c": "void ap_sta_free_ml_kem_data(struct sta *s)\n{\n#ifdef CONFIG_PQC\n"
                    "\tcrypto_ml_kem_deinit(s->ml_kem);\n#endif\n}\n"})
    offered = [e for e in rows(result) if e.get("algorithm") == "ML-KEM" and e.get("build_state") == "active"]
    assert offered and all(e.get("offered") for e in offered), show(offered)
    assert result["summary"]["pqc_ready_count"] == 0, result["summary"]


@must_not_flip
def test_a_call_inside_a_function_body_is_a_use(tmp_path):
    result = scan(tmp_path, {"crypto/crypto.h": "int crypto_ml_kem_keygen(struct crypto_ml_kem *ml_kem);\n",
                             "kem.c": "int f(struct crypto_ml_kem *k)\n{\n"
                                      "\treturn crypto_ml_kem_keygen(k);\n}\n"})
    used = [e for e in at(result, "kem.c", 3) if e.get("algorithm") == "ML-KEM"]
    assert used and not any(e.get("offered") for e in used), show(used)
    assert result["summary"]["pqc_ready_count"] >= 1


@must_not_flip
def test_a_java_constant_that_is_used_in_its_file_is_not_offered(tmp_path):
    result = scan(tmp_path, {"Kem.java": "import javax.crypto.KEM;\nclass Kem {\n"
                                         "  static final String ALG = \"ML-KEM-768\";\n"
                                         "  KEM k() throws Exception { return KEM.getInstance(ALG); }\n}\n"})
    assert result["summary"]["pqc_ready_count"] >= 1, result["summary"]


# --- K26a ---------------------------------------------------------------------------------------

def test_799_a_classical_family_named_only_by_identifiers_is_counted(tmp_path):
    # bdbcat/s63_pi src/dsa/dsa_utils.cpp:126/408 and CMakeLists.txt:340-341 (0.57.0: 0 vulnerable)
    result = scan(tmp_path, {"src/dsa/dsa_utils.cpp": "int _dsa_verify_hash (mp_int *r, mp_int *s, mp_int *hash,\n"
                                                      "    mp_int *g, mp_int *p, mp_int *q, mp_int *y);\n"
                                                      "int v(void) { int val = _dsa_verify_hash(0, 0, 0, 0, 0, 0, 0); "
                                                      "return val; }\n",
                             "CMakeLists.txt": "SET(SRC_DSA\n    src/dsa/dsa_utils.cpp\n)\n"}, control=False)
    summary = result["summary"]
    dsa = [f for f in result["findings"] if f["algorithm_family"] == "DSA"]
    assert dsa and dsa[0]["quantum_vulnerable"], result["findings"]
    assert summary["total_findings"] == len(result["findings"]), summary
    assert summary["quantum_vulnerable_count"] == 1, summary
    # A name does not say the role: counted under `undetermined`, not dropped.
    assert "DSA" in summary["by_role"]["undetermined"]["families"], summary["by_role"]
    held = summary.get("readiness_not_established") or {}
    assert summary["pqc_readiness"] == "classical_only" or held.get("would_read") == "classical_only", summary


def test_783_by_role_and_total_findings_count_the_same_findings(tmp_path):
    # bitcoinjs-lib's shape: DH named only in a test fixture's message text, EC only by an identifier.
    result = scan(tmp_path, {"test/fixtures/ecdsa.json": '{"message": "Diffie Hellman"}\n',
                             "src/ecc.ts": "export function initEccLib(eccLib) { _ecc = eccLib; }\n",
                             "src/sign.ts": "import * as ecc from 'tiny-secp256k1';\n"
                                            "export const s = (h, k) => ecc.sign(h, k);\n"})
    summary = result["summary"]
    listed = {f["algorithm_family"] for f in result["findings"]}
    assert summary["total_findings"] == len(result["findings"]), summary
    in_parts = {fam for part in ("key_establishment", "signature", "undetermined")
                for fam in summary["by_role"].get(part, {}).get("families", [])}
    assert in_parts <= listed, (in_parts, listed)
    assert summary["quantum_vulnerable_count"] == sum(f["quantum_vulnerable"] for f in result["findings"])


def test_627_rsa_of_undetermined_role_is_counted_as_undetermined(tmp_path):
    # DNP3 SAv5 probe (linkedin-postove/2026-11-26/stai/proba/georgi): RSA whose role is not read
    # beside ML-KEM left only key_establishment `pqc_ready` beside the headline.
    result = scan(tmp_path, {"kem.py": "from pqcrypto.kem.ml_kem_768 import generate_keypair\n"
                                       "pk, sk = generate_keypair()\n"})
    summary = result["summary"]
    assert "RSA" in summary["by_role"]["role_not_determined"], summary["by_role"]
    assert summary["by_role"]["undetermined"] == {"families": ["RSA"], "pqc_readiness": "classical_only"}
    assert summary["readiness_by_role"]["undetermined"] == "classical_only"
    assert summary["readiness_by_role"]["roles_differ"] is True
    assert summary["pqc_readiness"] == "hybrid_partial", summary


def test_658_a_crypto_policies_no_subpolicy_is_a_ban(tmp_path):
    result = scan(tmp_path, {"crypto-policies/config": "DEFAULT:NO-SHA1\n"})
    sha1 = [e for e in at(result, "crypto-policies/config", 1) if e.get("algorithm") == "SHA1"]
    assert sha1 and all(e["evidence_kind"] == "ban" for e in sha1), show(sha1)


def test_852_a_macro_declaring_a_pkcs11_type_in_a_header_is_offered(tmp_path):
    # strongSwan src/libstrongswan/plugins/pkcs11/pkcs11.h:98/110/111
    result = scan(tmp_path, {"pkcs11/pkcs11.h": "ULONGDEF(CK_SLH_DSA_PARAMETER_SET_TYPE);\n"
                                                "ULONGDEF(CK_XMSS_PARAMETER_SET_TYPE);\n"})
    offered = [e for e in rows(result) if e.get("path") == "pkcs11/pkcs11.h"]
    assert offered and all(e.get("offered") == "file_scope" for e in offered), show(offered)
    assert result["summary"]["pqc_ready_count"] == 0, result["summary"]


def test_a_kconfig_dependency_naming_an_algorithm_does_not_build_it(tmp_path):
    # sdk-nrf subsys/nrf_security/Kconfig.psa.nordic:31-46
    result = scan(tmp_path, {"Kconfig.psa": "config PSA_HAS_ASYM_SIGN_SUPPORT\n\tbool\n\tdefault y\n"
                                            "\tdepends on \\\n\t\tPSA_WANT_ALG_ECDSA || \\\n"
                                            "\t\tPSA_WANT_ALG_ML_DSA\n"})
    dsa = _state(result, "Kconfig.psa", "ML-DSA")
    assert dsa and all(s == "conditional" for _, s, _ in dsa), dsa
    assert result["summary"]["pqc_ready_count"] == 0, result["summary"]


def test_a_hash_named_only_by_an_identifier_is_counted_but_has_no_role(tmp_path):
    # corpus: pimalaya/himalaya (MD5), armink/EasyLogger (SHA-224) at P3
    result = scan(tmp_path, {"util.c": "#include <openssl/evp.h>\nint md5_digest_len = 16;\n"}, control=False)
    summary = result["summary"]
    assert summary["total_findings"] == len(result["findings"]), summary
    assert "MD5" not in summary["by_role"].get("undetermined", {}).get("families", []), summary["by_role"]


@must_not_flip
def test_a_shell_default_after_colon_dash_is_not_a_removal(tmp_path):
    result = scan(tmp_path, {"k.sh": "#!/bin/sh\nssh-keygen -t ${T:-ed25519}\n"})
    rows_ = [e for e in at(result, "k.sh", 2) if e.get("algorithm") == "Ed25519"]
    assert rows_ and all(e["evidence_kind"] != "ban" for e in rows_), show(rows_)


@must_not_flip
def test_a_cipher_string_removal_after_colon_is_a_ban(tmp_path):
    result = scan(tmp_path, {"tls.c": 'void f(SSL_CTX *c) { SSL_CTX_set_cipher_list(c, "HIGH:-ECDH"); }\n'})
    ecdh = [e for e in at(result, "tls.c", 1) if e.get("algorithm") == "ECDH"]
    assert all(e["evidence_kind"] == "ban" for e in ecdh), show(ecdh)


def test_an_identifier_of_a_hash_alone_reads_no_quantum_vulnerable_detected(tmp_path):
    # K26a, stated: a tree whose only finding is a hash named by an identifier now reads
    # `no_quantum_vulnerable_detected` (35d667b counted nothing and read `unknown`).
    result = scan(tmp_path, {"util.c": "#include <openssl/evp.h>\nint md5_digest_len = 16;\n"}, control=False)
    summary = result["summary"]
    held = summary.get("readiness_not_established") or {}
    assert "no_quantum_vulnerable_detected" in (summary["pqc_readiness"], held.get("would_read")), summary
