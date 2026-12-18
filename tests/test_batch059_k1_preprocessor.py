"""Batch 0.59.0 P2, class K1 part 1: the C preprocessor state of a row (ZA-OPRAVYANE row 910) and
the Kconfig output files `defconfig` and `.config` read as configuration (row 913 (a)).

Readiness comes from the state of the line, not from its evidence kind: `#undef X`, `#define X 0`
and a line under `#if 0` are off; a line under `#ifdef X` / `#if defined(X)` where nothing in the
tree sets X, or under a condition this pass does not evaluate, is conditional. Only active rows
make a post-quantum family count as ready; the others stay visible with their `build_state`.

Fixture strings are the iot-2 probe's (`razuznavane-iot-2/proba/fixture/`: r03, r11, r13) and
hostap's shape (`#CONFIG_PQC=y` in a defconfig, `-DCONFIG_PQC` under `ifdef CONFIG_PQC` in a
Makefile), written here, not copied.
"""

from __future__ import annotations

import pytest

from _batch059 import scan, show

pytestmark = pytest.mark.batch059

_PQ_UNDER_IFDEF = ("pq/cfg.h", "#ifdef CONFIG_BOARD_PQ\n#define WOLFSSL_HAVE_MLKEM\n#define PSA_WANT_ALG_ML_DSA 1\n"
                               "#endif\n")


def _pqc(result, path):
    return [e for e in result["evidence"]["source_code"] if e["path"] == path
            and e["algorithm"] in ("ML-KEM", "ML-DSA", "HSS/LMS", "Kyber")]


def _not_ready(result) -> bool:
    summary = result["summary"]
    return (summary["pqc_ready_count"] == 0 and summary["pqc_pre_standard_count"] == 0
            and "hybrid_partial" not in summary["readiness_by_role"].values())


# --- 913 (a): defconfig and .config are read -------------------------------------------------

def test_913a_defconfig_and_dot_config_are_read_as_kconfig_output(tmp_path):
    result = scan(tmp_path, {
        # r13/off/defconfig (hostap's shape)
        "r13/off/defconfig": "CONFIG_DRIVER_NL80211=y\nCONFIG_SAE=y\n#CONFIG_WPS=y\n#CONFIG_PQC=y\n",
        # r11/on/.config, r11/off/.config (SWUpdate)
        "r11/on/.config": "CONFIG_SIGNED_IMAGES=y\nCONFIG_SIGALG_CMS=y\nCONFIG_CMS_REQUIRE_HYBRID_PQC=y\n",
        "r11/off/.config": "CONFIG_SIGALG_CMS=y\n# CONFIG_CMS_REQUIRE_HYBRID_PQC is not set\n",
        # r03/build/zephyr/.config, outside build/ (913 (b) is batch 3)
        "r03/gen/.config": "CONFIG_MBEDTLS=y\nCONFIG_PSA_WANT_ALG_ECDSA=y\n"
                           "# CONFIG_PSA_WANT_ALG_ML_DSA is not set\nCONFIG_PSA_WANT_ALG_ML_KEM=n\n",
    })
    read = set(result["files_read"])
    for path in ("r13/off/defconfig", "r11/on/.config", "r11/off/.config", "r03/gen/.config"):
        assert path in read, f"913a: {path} not read (files_skipped_by_type: {result['files_skipped_by_type']})"
    kinds = {(e["line"], e["algorithm"]): e["evidence_kind"] for e in result["evidence"]["source_code"]
             if e["path"] == "r03/gen/.config"}
    assert kinds.get((2, "ECDSA")) not in (None, "ban", "comment"), f"913a: ECDSA=y not a row: {kinds}"
    assert kinds.get((3, "ML-DSA")) == "ban" and kinds.get((4, "ML-KEM")) == "ban", \
        f"913a: `# … is not set` / `=n` not read as a switch off: {kinds}"
    assert _not_ready(result), result["summary"]


# --- 910: the state is carried on the row and into the finding --------------------------------

def test_910_rows_carry_their_build_state(tmp_path):
    result = scan(tmp_path, {
        "pp/off.h": "#undef MBEDTLS_LMS_C\n#define WOLF_CONF_KYBER 0\n#if 0\n#define WOLFSSL_HAVE_MLDSA\n#endif\n",
        _PQ_UNDER_IFDEF[0]: _PQ_UNDER_IFDEF[1],
    })
    off = {(e["line"], e.get("build_state")) for e in _pqc(result, "pp/off.h")}
    assert off == {(1, "off"), (2, "off"), (4, "off")}, off
    cond = _pqc(result, "pq/cfg.h")
    assert cond and all(e.get("build_state") == "conditional" and "CONFIG_BOARD_PQ" in e.get("build_gate", "")
                        for e in cond), show(cond)
    findings = {f["algorithm_family"]: f for f in result["findings"]}
    assert findings["ML-KEM"]["build_states"] == {"active": 0, "conditional": 1, "off": 0}, findings["ML-KEM"]
    assert "not counted" in findings["ML-KEM"]["not_built_by_default"]
    assert _not_ready(result), result["summary"]


def test_910_a_condition_set_in_a_defconfig_is_active(tmp_path):
    # PARTIDA §6 item 2: the switch is set in the tree's own configuration.
    result = scan(tmp_path, {_PQ_UNDER_IFDEF[0]: _PQ_UNDER_IFDEF[1], "configs/board_defconfig": "CONFIG_BOARD_PQ=y\n"})
    assert all(e.get("build_state") == "active" for e in _pqc(result, "pq/cfg.h")), show(_pqc(result, "pq/cfg.h"))
    assert result["summary"]["pqc_ready_count"] >= 1, result["summary"]


def test_910_hostap_shape_commented_switch_and_gated_makefile_flag_stay_conditional(tmp_path):
    files = {"src/crypto/kem.c": "#ifdef CONFIG_PQC\nvoid k(void) { wc_MlKemKey_Encapsulate(0, 0, 0, 0); }\n#endif\n",
             "hostapd/Makefile": "ifdef CONFIG_PQC\nCFLAGS += -DCONFIG_PQC\nendif\n",
             "hostapd/defconfig": "CONFIG_SAE=y\n#CONFIG_PQC=y\n"}
    result = scan(tmp_path, files)
    rows = _pqc(result, "src/crypto/kem.c")
    assert rows and all(e.get("build_state") == "conditional" for e in rows), show(rows)
    assert _not_ready(result), result["summary"]


def test_910_hostap_shape_switch_on_in_defconfig_is_active(tmp_path):
    files = {"src/crypto/kem.c": "#ifdef CONFIG_PQC\nvoid k(void) { wc_MlKemKey_Encapsulate(0, 0, 0, 0); }\n#endif\n",
             "hostapd/Makefile": "ifdef CONFIG_PQC\nCFLAGS += -DCONFIG_PQC\nendif\n",
             "hostapd/defconfig": "CONFIG_SAE=y\nCONFIG_PQC=y\n"}
    result = scan(tmp_path, files)
    rows = _pqc(result, "src/crypto/kem.c")
    assert rows and all(e.get("build_state") == "active" for e in rows), show(rows)
    assert result["summary"]["pqc_ready_count"] >= 1, result["summary"]


def test_910_else_of_if_1_is_off_and_an_unevaluated_condition_is_conditional(tmp_path):
    result = scan(tmp_path, {"pp/a.h": "#if 1\n#define HAVE_ECC\n#else\n#define WOLFSSL_HAVE_MLKEM\n#endif\n"
                                       "#if WOLF_CONF_KYBER == 1\n#define WOLFSSL_HAVE_MLDSA\n#endif\n"})
    states = {(e["line"], e["algorithm"]): e.get("build_state") for e in _pqc(result, "pp/a.h")}
    # The `#if` line itself names Kyber: it takes the state of the block it opens.
    assert states == {(4, "ML-KEM"): "off", (6, "Kyber"): "conditional", (7, "ML-DSA"): "conditional"}, states
    assert _not_ready(result), result["summary"]


# --- must not flip ----------------------------------------------------------------------------

def test_910_keeps_a_header_under_an_include_guard_as_built(tmp_path):
    result = scan(tmp_path, {"inc/pq.h": "#ifndef PQ_H\n#define PQ_H\n#define PSA_WANT_ALG_ML_KEM 1\n#endif\n"})
    rows = _pqc(result, "inc/pq.h")
    assert rows and all(e.get("build_state") == "active" for e in rows), show(rows)
    assert result["summary"]["pqc_ready_count"] >= 1


def test_910_keeps_a_switch_defined_elsewhere_in_the_tree_as_built(tmp_path):
    # wolfSSL's shape: user_settings_pq.h defines WOLFSSL_HAVE_MLKEM, the code tests it.
    result = scan(tmp_path, {"cfg/user_settings_pq.h": "#if 1\n#define WOLFSSL_HAVE_MLKEM\n#endif\n",
                             "src/kem.c": "#ifdef WOLFSSL_HAVE_MLKEM\n"
                                          "void k(void) { wc_MlKemKey_Encapsulate(0, 0, 0, 0); }\n#endif\n"})
    rows = _pqc(result, "src/kem.c")
    assert rows and all(e.get("build_state") == "active" for e in rows), show(rows)
    assert result["summary"]["pqc_ready_count"] >= 1


def test_910_keeps_a_switch_passed_on_a_cmake_line_as_built(tmp_path):
    result = scan(tmp_path, {"CMakeLists.txt": "add_compile_definitions(BOARD_PQ=1)\n",
                             "src/kem.c": "#if defined(BOARD_PQ)\n"
                                          "void k(void) { wc_MlKemKey_Encapsulate(0, 0, 0, 0); }\n#endif\n"})
    rows = _pqc(result, "src/kem.c")
    assert rows and all(e.get("build_state") == "active" for e in rows), show(rows)
