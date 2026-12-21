"""Rows 959-962 (0.59.1): four forms the prior-art probe for "Available is not ready" found
(statia-nalichno-ne-gotovo/razuznavane/RAZUZNAVANE.md §2в item 4, its fixture proba/fixture/).

* 959: `#if MACRO` where the same file `#define`s MACRO to a number is decided by that number.
* 960: a PKCS#11 constant definition (`#define CKM_RSA_PKCS 0x…UL`, CKK_/CKA_/CKP_ alike) offers the
  mechanism; it is `offered: constant` for every family, not only a post-quantum one.
* 961: an entry struck out of an OpenSSL cipher string (`!MD5`, `!RSA`, `-3DES`) is a ban of its
  family, in code and in configuration, and a use on the same line stays a use.
* 962: a negative word in the text of a log or error message (`wpa_printf(…, "Unsupported ML-KEM
  variant")`, `ESP_LOGE(TAG, "Unsupported ECDSA curve")`) bans nothing: the message is text.

The fixture strings are ours, in the shapes of the probe and of the three lines it named (hostap
crypto_openssl.c:5862, esp-idf psa_crypto_driver_esp_ecdsa.c:535 and secure_boot.c:335).
"""

from __future__ import annotations

import pytest

from _batch059 import at, scan, show

_FORMS_HEAD = ("#include <openssl/evp.h>\n#include <openssl/ssl.h>\n"
               "#define OPENSSL_NO_MD5 1\n#define USE_LEGACY 0\n#define USE_MODERN 1\n")


def _alg(result, path, line, family):
    return [e for e in at(result, path, line) if e.get("algorithm") == family]


def _one(result, path, line, family):
    found = _alg(result, path, line, family)
    assert found, f"{path}:{line} {family}: no row ({show(at(result, path, line))})"
    return found[0]


# -- 959 ----------------------------------------------------------------------------------------

_MACRO_C = _FORMS_HEAD + (
    "#if USE_LEGACY\n"                                                          # 6
    "void f5(void){ EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-768\", NULL); }\n"
    "#endif\n"
    "#if USE_MODERN\n"                                                          # 9
    "void f6(void){ EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-768\", NULL); }\n"
    "#endif\n"
    "#if !USE_LEGACY\n"                                                         # 12
    "void f7(void){ EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, \"RSA\", NULL); }\n"
    "#endif\n"
    "#if USE_LEGACY && defined(HAVE_X)\n"                                       # 15
    "void f8(void){ const EVP_MD *m = EVP_md5(); }\n"
    "#endif\n"
    "#ifdef HAVE_NEVER_DEFINED_MLKEM\n"                                         # 18
    "void f9(void){ EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-768\", NULL); }\n"
    "#endif\n"
    "#if USE_LEGACY == 1\n"                                                     # 21
    "void f10(void){ const EVP_MD *m = EVP_md5(); }\n"
    "#endif\n"
    "#if NOT_DEFINED_HERE\n"                                                    # 24
    "void f11(void){ const EVP_MD *m = EVP_md5(); }\n"
    "#endif\n")


def test_959_if_macro_defined_zero_in_the_same_file_is_off(tmp_path):
    result = scan(tmp_path, {"forms.c": _MACRO_C})
    row = _one(result, "forms.c", 7, "ML-KEM")
    assert row.get("build_state") == "off", f"#if USE_LEGACY with USE_LEGACY 0: {row.get('build_state')}"
    assert row.get("build_gate", "").startswith("6:"), row.get("build_gate")
    assert _one(result, "forms.c", 16, "MD5").get("build_state") == "off", "0 && X is off"


def test_959_if_macro_defined_one_in_the_same_file_is_active(tmp_path):
    result = scan(tmp_path, {"forms.c": _MACRO_C})
    assert _one(result, "forms.c", 10, "ML-KEM").get("build_state") == "active"
    assert _one(result, "forms.c", 13, "RSA").get("build_state") == "active", "#if !USE_LEGACY"


def test_959_what_the_file_does_not_decide_stays_conditional(tmp_path):
    result = scan(tmp_path, {"forms.c": _MACRO_C})
    # #ifdef of a macro nothing defines, a comparison, a macro the file does not define
    assert _one(result, "forms.c", 19, "ML-KEM").get("build_state") == "conditional"
    assert _one(result, "forms.c", 22, "MD5").get("build_state") == "conditional"
    assert _one(result, "forms.c", 25, "MD5").get("build_state") == "conditional"


@pytest.mark.parametrize("define", [
    "#ifdef HAVE_X\n#define USE_LEGACY 0\n#endif\n",          # under another condition
    "#define USE_LEGACY 0\n#undef USE_LEGACY\n",              # undefined again
    "#define USE_LEGACY 0\n#define USE_LEGACY 1\n",           # defined twice, two values
])
def test_959_a_value_the_file_does_not_fix_stays_conditional(tmp_path, define):
    text = define + "#if USE_LEGACY\nvoid f(void){ const EVP_MD *m = EVP_md5(); }\n#endif\n"
    result = scan(tmp_path, {"f.c": text})
    line = text.count("\n") - 1
    assert _one(result, "f.c", line, "MD5").get("build_state") == "conditional", define


def test_959_the_default_under_its_own_ifndef_decides(tmp_path):
    # `#ifndef X / #define X 0 / #endif` is the file's default, read as row 835 reads
    # `#ifndef XMLSEC_NO_MLDSA / #define XMLSEC_NO_MLDSA 1` (a builder's -DX=1 is not in the files).
    text = ("#ifndef USE_LEGACY\n#define USE_LEGACY 0\n#endif\n"
            "#if USE_LEGACY\nvoid f(void){ const EVP_MD *m = EVP_md5(); }\n#endif\n")
    result = scan(tmp_path, {"f.c": text})
    assert _one(result, "f.c", 5, "MD5").get("build_state") == "off"


@pytest.mark.parametrize("elsewhere", [
    {"sdkconfig": "CONFIG_X=y\n"},
    {"CMakeLists.txt": "add_compile_definitions(CONFIG_X=1)\n"},
    {"other.h": "#define CONFIG_X 1\n"},
])
def test_959_a_default_the_tree_sets_elsewhere_does_not_decide(tmp_path, elsewhere):
    # 0.59.1 read the default as off beside CONFIG_X=y: the value is not the file's to fix.
    text = ("#ifndef CONFIG_X\n#define CONFIG_X 0\n#endif\n"
            "#if CONFIG_X\nvoid f(void){ const EVP_MD *m = EVP_md5(); }\n#endif\n")
    result = scan(tmp_path, {"f.c": text, **elsewhere})
    assert _one(result, "f.c", 5, "MD5").get("build_state") != "off", elsewhere


def test_959_an_unguarded_define_decides_whatever_the_tree_sets(tmp_path):
    text = "#define CONFIG_X 0\n#if CONFIG_X\nvoid f(void){ const EVP_MD *m = EVP_md5(); }\n#endif\n"
    result = scan(tmp_path, {"f.c": text, "sdkconfig": "CONFIG_X=y\n"})
    assert _one(result, "f.c", 3, "MD5").get("build_state") == "off"


def test_959_a_define_after_the_if_does_not_decide_it(tmp_path):
    text = ("#if USE_LEGACY\nvoid f(void){ const EVP_MD *m = EVP_md5(); }\n#endif\n"
            "#define USE_LEGACY 0\n")
    result = scan(tmp_path, {"f.c": text})
    assert _one(result, "f.c", 2, "MD5").get("build_state") == "conditional"


# -- 960 ----------------------------------------------------------------------------------------

_PKCS11_H = ("#define CKM_RSA_PKCS 0x00000001UL\n"
             "#define CKK_EC (0x00000003UL)\n"
             "#define CKM_ECDSA 0x00001041UL\n"
             "#define CKM_ML_KEM 0x0000000FUL\n")
_PKCS11_USE = ("void t8(CK_SESSION_HANDLE h){ CK_MECHANISM mech = { CKM_RSA_PKCS, NULL, 0 }; "
               "C_EncryptInit(h, &mech, 0); }\n")


def test_960_a_pkcs11_constant_definition_offers_any_family(tmp_path):
    result = scan(tmp_path, {"p11.h": _PKCS11_H})
    for line, family in ((1, "RSA"), (3, "ECDSA"), (4, "ML-KEM")):
        row = _one(result, "p11.h", line, family)
        assert row.get("offered") == "constant", f"line {line} {family}: {row}"


def test_960_also_in_a_c_file_next_to_a_use(tmp_path):
    result = scan(tmp_path, {"forms.c": "#include <openssl/evp.h>\n" + _PKCS11_H,
                             "twins.c": _PKCS11_USE})
    assert _one(result, "forms.c", 2, "RSA").get("offered") == "constant"
    # the mechanism passed to C_EncryptInit is a use, and stays one
    use = _one(result, "twins.c", 1, "RSA")
    assert not use.get("offered") and use.get("evidence_kind") not in ("comment", "ban"), use


def test_960_a_constant_that_is_not_pkcs11_stays_what_it_was(tmp_path):
    # `#define RSA_KEY_BITS 2048` is a setting, and the classical row is not made an offer
    result = scan(tmp_path, {"k.c": "#define MY_ALG_RSA 0x01\n"
                                    "void f(void){ RSA *r = RSA_new(); }\n"})
    for e in at(result, "k.c", 1) + at(result, "k.c", 2):
        assert not e.get("offered"), show([e])


def test_960_the_finding_and_the_verdict_stay(tmp_path):
    # Row 135's intent: a PKCS#11 header still has RSA findings; only the row says what it is.
    result = scan(tmp_path, {"p11.h": _PKCS11_H}, control=False)
    assert any(f["algorithm_family"] == "RSA" for f in result["findings"]), result["findings"]


# -- 961 ----------------------------------------------------------------------------------------

def _kinds(result, path, line):
    return {e["algorithm"]: (e.get("evidence_kind"), e.get("not_a_use_rule"))
            for e in at(result, path, line) if e.get("_list") == "source_code"}


def test_961_struck_out_entries_in_a_cipher_string_in_code_are_bans(tmp_path):
    text = 'void f6(SSL_CTX *ctx){ SSL_CTX_set_cipher_list(ctx, "HIGH:!MD5:!RC4:!3DES:!RSA"); }\n'
    kinds = _kinds(scan(tmp_path, {"f.c": text}), "f.c", 1)
    for family in ("MD5", "RC4", "3DES", "RSA"):
        assert kinds.get(family, (None,))[0] == "ban", f"!{family}: {kinds.get(family)}"
    assert kinds["MD5"][1] == "ban list"


def test_961_a_minus_entry_is_a_removal(tmp_path):
    text = 'void h(SSL_CTX *ctx){ SSL_CTX_set_cipher_list(ctx, "ALL:-RSA:-MD5:-3DES"); }\n'
    kinds = _kinds(scan(tmp_path, {"f.c": text}), "f.c", 1)
    for family in ("MD5", "3DES", "RSA"):
        assert kinds.get(family, (None,))[0] == "ban", f"-{family}: {kinds.get(family)}"


def test_961_in_configuration_too(tmp_path):
    files = {"nginx.conf": "server {\n    ssl_ciphers HIGH:!aNULL:!MD5:!RSA;\n}\n",
             "ssl.conf": "SSLCipherSuite HIGH:!aNULL:!MD5:!kRSA:!3DES\n"}
    result = scan(tmp_path, files)
    nginx, apache = _kinds(result, "nginx.conf", 2), _kinds(result, "ssl.conf", 1)
    assert nginx.get("MD5", (None,))[0] == "ban" and nginx.get("RSA", (None,))[0] == "ban", nginx
    assert apache.get("MD5", (None,))[0] == "ban" and apache.get("RSA", (None,))[0] == "ban", apache
    assert apache.get("3DES", (None,))[0] == "ban", apache


def test_961_a_use_on_the_same_line_stays_a_use(tmp_path):
    files = {"f.c": 'void f(SSL_CTX *c){ SSL_CTX_set_cipher_list(c, "!RSA:!MD5:RSA+AES:MD5"); }\n',
             "nginx.conf": "ssl_ciphers !aRSA:ECDHE-RSA-AES128-GCM-SHA256;\n"}
    result = scan(tmp_path, files)
    code, conf = _kinds(result, "f.c", 1), _kinds(result, "nginx.conf", 1)
    assert code.get("RSA", (None,))[0] not in ("ban", None, "comment"), code
    assert code.get("MD5", (None,))[0] not in ("ban", None, "comment"), code
    assert conf.get("RSA", (None,))[0] not in ("ban", None, "comment"), conf


def test_961_the_live_twin_and_the_negated_call_stay_uses(tmp_path):
    files = {"t.c": ('void t6(SSL_CTX *ctx){ SSL_CTX_set_cipher_list(ctx, "HIGH:MD5:RC4:3DES:RSA"); }\n'
                     'int g(SSL_CTX *c){ if(!SSL_CTX_set_cipher_list(c, "AES128-SHA")) return 0; return 1; }\n'),
             "s.sh": 'T="${T:-ed25519}"\nssh-keygen -t "$T"\n'}
    result = scan(tmp_path, files)
    twin = _kinds(result, "t.c", 1)
    for family in ("MD5", "RC4", "3DES", "RSA"):
        assert twin.get(family, (None,))[0] == "call", f"{family}: {twin}"
    assert _kinds(result, "t.c", 2).get("RSA", (None,))[0] == "call", _kinds(result, "t.c", 2)
    assert all(k != "ban" for k, _ in _kinds(result, "s.sh", 1).values()), _kinds(result, "s.sh", 1)


# -- 962 ----------------------------------------------------------------------------------------

_LOGS = {
    "crypto_openssl.c": ("void f(int v) {\n"
                         "\t\twpa_printf(MSG_DEBUG, \"OpenSSL: Unsupported ML-KEM variant: %d\",\n"
                         "\t\t\t   v);\n}\n"),
    "psa_crypto_driver_esp_ecdsa.c": ("void g(long curve) {\n"
                                      "            ESP_LOGE(TAG, \"Unsupported ECDSA curve: %ld\", curve);\n"
                                      "}\n"),
    "secure_boot.c": ("void h(void) {\n"
                      "                    ESP_LOGW(TAG, \"Not write disabled ECDSA curve mode "
                      "(set WR_DIS_ECDSA_CURVE_MODE->1)\");\n}\n"),
    "log.c": ("void k(void) { LOG_ERR(\"Unsupported ECDSA curve\"); }\n"
              "void m(void) { fprintf(stderr, \"ECDSA disabled\\n\"); }\n"),
    "err.py": "def k():\n    raise ValueError(\"Unsupported ECDSA curve\")\n",
}


@pytest.mark.parametrize("path, line, family", [
    ("crypto_openssl.c", 2, "ML-KEM"),
    ("psa_crypto_driver_esp_ecdsa.c", 2, "ECDSA"),
    ("secure_boot.c", 2, "ECDSA"),
    ("log.c", 1, "ECDSA"),
    ("log.c", 2, "ECDSA"),
    ("err.py", 2, "ECDSA"),
])
def test_962_a_negative_word_in_a_message_bans_nothing(tmp_path, path, line, family):
    result = scan(tmp_path, dict(_LOGS))
    row = _one(result, path, line, family)
    assert row.get("evidence_kind") != "ban", f"message text read as a ban: {row}"
    # the name in the message is text, not a use either
    assert row.get("evidence_kind") == "comment", f"message text read as a use: {row}"


@pytest.mark.parametrize("text, family", [
    ('Security.setProperty("jdk.tls.disabledAlgorithms", "SSLv3, RC4, 3DES_EDE_CBC");\n', "RC4"),
    ('ssh_config = {"disabled": ["ssh-rsa"]}\n', "RSA"),
    ('BANNED_CIPHERS = ["RC4", "3DES"]\n', "RC4"),
    ('void f(SSL_CTX *c){ SSL_CTX_set_cipher_list(c, "DEFAULT:!RC4"); }\n', "RC4"),
])
def test_962_a_ban_outside_a_message_stays_a_ban(tmp_path, text, family):
    name = "Policy.java" if "Security" in text else ("f.c" if "SSL_CTX" in text else "p.py")
    result = scan(tmp_path, {name: text})
    row = _one(result, name, 1, family)
    assert row.get("evidence_kind") == "ban", f"{text.strip()}: {row}"
