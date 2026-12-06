"""Row 705: under `--mandate cnsa-2.0`, a firmware image verified in a boot path got the
"Custom applications and legacy equipment ... by 2033" class, not "Software and firmware
signing ... by 2030" (blevins and riabokonenko probes, 0.55.0): `uECC_verify(...,
uECC_secp256r1())` in firmware/boot_verify.c and libsodium `crypto_sign_verify_detached`
in firmware/verify.c. Only the release script's `openssl dgst -sign` was `signing`.

The CNSA 2.0 FAQ (Ver. 2.1, Dec 2024, saved under izvori/705-cnsa) puts the verifier at the
centre of the class: "In many firmware-signing cases the validation algorithm is not easily
updated. Thus, firmware-signing algorithms are frequently locked in for the life of a
system" ("Why are firmware signatures more urgent?"). So a signature row in a firmware or
boot path is in the signing class, as a path already decides networking and web. Key
establishment there, and a signature outside such a path, keep their class.
"""
from datetime import date

import pytest

from qrp_mcp import mandates
from qrp_mcp.scan import scan_directory


def _classes(tmp_path, path, text):
    f = tmp_path / path
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)
    r = scan_directory(tmp_path)
    mandates.apply(r, ["cnsa-2.0"], date(2026, 12, 6))
    return {(e["algorithm"], e["mandates"]["cnsa-2.0"]["class"])
            for e in r["evidence"]["source_code"] if (e.get("mandates") or {}).get("cnsa-2.0")}


@pytest.mark.parametrize("path, text, family", [
    ("firmware/boot_verify.c", '#include "uECC.h"\nint v(const uint8_t *h, const uint8_t *s, '
     'const uint8_t *p) {\n    return uECC_verify(p, h, 32, s, uECC_secp256r1());\n}\n', "EC"),
    ("firmware/verify.c", "#include <sodium.h>\nint ok(const unsigned char *s, const unsigned char *m, "
     "unsigned long long n, const unsigned char *pk) {\n    return crypto_sign_verify_detached(s, m, n, pk) == 0;\n}\n",
     "Ed25519"),
    ("bootloader/src/image.c", "#include <mbedtls/ecdsa.h>\nint v(mbedtls_ecdsa_context *c) {\n"
     "  return mbedtls_ecdsa_read_signature(c, h, 32, s, n);\n}\n", "ECDSA"),
])
def test_a_signature_in_a_firmware_path_is_firmware_signing(tmp_path, path, text, family):
    got = _classes(tmp_path, path, text)
    assert (family, "signing") in got, got


def test_key_exchange_in_firmware_keeps_its_class(tmp_path):
    got = _classes(tmp_path, "firmware/kex.c", "#include <openssl/ec.h>\nint k(EVP_PKEY_CTX *c) {\n"
                   "  return EVP_PKEY_derive_set_peer(c, peer); /* ECDH */\n}\nvoid x(void) { ECDH_compute_key(a, b, c, d, e); }\n")
    assert got and all(cls == "custom" for _, cls in got), got


def test_a_signature_outside_firmware_keeps_its_class(tmp_path):
    got = _classes(tmp_path, "app/verify.c", "#include <sodium.h>\nint ok(const unsigned char *s) {\n"
                   "    return crypto_sign_verify_detached(s, m, n, pk) == 0;\n}\n")
    assert got and all(cls == "custom" for _, cls in got), got


def test_spring_boot_is_no_boot_path(tmp_path):
    got = _classes(tmp_path, "src/main/java/org/springframework/boot/Sig.java",
                   "import java.security.*;\nclass S { void f() throws Exception {\n"
                   "  Signature s = Signature.getInstance(\"SHA256withECDSA\"); s.verify(b); } }\n")
    assert got and all(cls == "custom" for _, cls in got), got
