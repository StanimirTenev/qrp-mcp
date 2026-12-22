"""Row 982 (0.60.0): `crypto_sign_seed_keypair` in PQClean's SPHINCS+ (`crypto_sign/sphincs-*/*/sign.c`,
`nistapi.h`, PQClean@0586a824) was read as libsodium's Ed25519, call/high -- a library of
post-quantum schemes only came out as `signature: hybrid_partial` (Ed25519 + the PQ schemes).

The bare `crypto_sign_*` names the Ed25519 rule reads (`seed_keypair`, `detached`,
`verify_detached`, `init`, `update`, `final_create`, `final_verify`, `state`, `statebytes`) are
libsodium's API, and the NIST/SUPERCOP signature API is spelt the same way. A file that defines,
declares or `#define`s one of them implements a signature API itself -- a libsodium caller never
does -- so in that file those names are not Ed25519. A name glued to Ed25519
(`crypto_sign_ed25519_*`), the PHP/PyNaCl spellings, and a plain call in a caller's file still are.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory

_NAMES = ("seed_keypair", "detached", "verify_detached", "init", "update", "final_create",
          "final_verify", "state", "statebytes")


def _scan(tmp_path: Path, files: dict[str, str]) -> dict:
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def _ed25519(result: dict) -> list[dict]:
    return [e for e in result["evidence"]["source_code"] if e["algorithm"] == "Ed25519"
            and e.get("evidence_kind") not in ("comment", "identifier")]


_SIGN_C = (  # the shape of PQClean crypto_sign/sphincs-*/clean/sign.c
    '#include "nistapi.h"\n#include "params.h"\n'
    "int crypto_sign_seed_keypair(uint8_t *pk, uint8_t *sk,\n"
    "                             const uint8_t *seed) {\n"
    "    memcpy(sk, seed, CRYPTO_SEEDBYTES);\n    return 0;\n}\n"
    "int crypto_sign_keypair(uint8_t *pk, uint8_t *sk) {\n"
    "    uint8_t seed[CRYPTO_SEEDBYTES];\n    randombytes(seed, CRYPTO_SEEDBYTES);\n"
    "    crypto_sign_seed_keypair(pk, sk, seed);\n    return 0;\n}\n"
)
_NISTAPI_H = (  # the shape of PQClean nistapi.h
    "#define crypto_sign_seed_keypair SPX_NAMESPACE(crypto_sign_seed_keypair)\n"
    "int crypto_sign_seed_keypair(uint8_t *pk, uint8_t *sk,\n"
    "                             const uint8_t *seed);\n"
)


def test_row_982_sphincs_sign_c_and_nistapi_h_are_not_ed25519(tmp_path):
    result = _scan(tmp_path, {"crypto_sign/sphincs-sha2-128f-simple/clean/sign.c": _SIGN_C,
                              "crypto_sign/sphincs-sha2-128f-simple/clean/nistapi.h": _NISTAPI_H})
    assert _ed25519(result) == []
    assert "Ed25519" not in result["summary"]["by_role"]["signature"]["families"]


@pytest.mark.parametrize("head", [
    "int\ncrypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *seed)\n{",
    "static int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *s) {",
    "int *crypto_sign_state(void) {",
    "#define crypto_sign_seed_keypair PQCLEAN_NAMESPACE(crypto_sign_seed_keypair)",
])
def test_row_982_definition_spellings(tmp_path, head):
    text = head + "\n    return 0;\n}\nvoid g(void) { crypto_sign_seed_keypair(0, 0, 0); }\n"
    assert _ed25519(_scan(tmp_path, {"impl.c": text})) == []


def test_row_982_the_minimal_repro(tmp_path):
    text = ("#include <stdint.h>\n/* SPHINCS+ (SLH-DSA) reference: NIST API */\n"
            "int crypto_sign_seed_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);\n")
    assert _ed25519(_scan(tmp_path, {"sign.c": text})) == []


@pytest.mark.parametrize("name", _NAMES)
def test_row_982_a_file_defining_the_name_implements_it(tmp_path, name):
    text = (f"int crypto_sign_{name}(unsigned char *a, unsigned long long b) {{\n"
            "    return 0;\n}\n"
            f"int g(void) {{ return crypto_sign_{name}(0, 0); }}\n")
    assert _ed25519(_scan(tmp_path, {"impl.c": text})) == []


@pytest.mark.parametrize("name", _NAMES)
def test_row_982_control_a_caller_is_still_ed25519(tmp_path, name):
    text = (f"#include <sodium.h>\nint g(unsigned char *a) {{\n"
            f"    return crypto_sign_{name}(a, 0);\n}}\n")
    assert _ed25519(_scan(tmp_path, {"caller.c": text})), name


@pytest.mark.parametrize("files", [
    {"a.php": "<?php\n$kp = sodium_crypto_sign_seed_keypair($seed);\n"},
    {"a.py": "from nacl.bindings import crypto_sign_seed_keypair\n"
             "pk, sk = nacl.bindings.crypto_sign_seed_keypair(seed)\n"},
    # libsodium's own crypto_sign.c defines the generic name over the Ed25519 one.
    {"crypto_sign.c": "int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,\n"
                      "                             const unsigned char *seed) {\n"
                      "    return crypto_sign_ed25519_seed_keypair(pk, sk, seed);\n}\n"},
])
def test_row_982_control_other_spellings_stay(tmp_path, files):
    assert _ed25519(_scan(tmp_path, files))
