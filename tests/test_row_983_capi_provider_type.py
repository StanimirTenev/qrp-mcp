"""Row 983 (0.60.0): `CryptAcquireContext(&ctx, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)` only
to call `CryptGenRandom` (PQClean common/randombytes.c:95, MAYO-C randombytes_system.c:112,
the-sqisign randombytes_system.c:114) gave RSA as an identifier "in a file with other crypto", and
`undetermined: RSA, classical_only` -- trees of post-quantum schemes only came out hybrid.

A CryptoAPI provider type (Microsoft Learn, "Cryptographic Provider Types": PROV_RSA_FULL,
PROV_RSA_AES, PROV_RSA_SIG, PROV_RSA_SCHANNEL, PROV_DSS, PROV_DSS_DH, PROV_DH_SCHANNEL, ...) names
the family a CSP's key operations would use. In a file that makes no key operation
(CryptGenKey, CryptImportKey, CryptExportKey, CryptGetUserKey, CryptSignHash,
CryptVerifySignature, CryptEncrypt, CryptDecrypt) it names nothing that is used. Row 373 (CryptGenKey
with CALG_RSA_*) is the control, and a provider type beside a key operation stays.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory

_TYPES = ("PROV_RSA_FULL", "PROV_RSA_AES", "PROV_RSA_SIG", "PROV_RSA_SCHANNEL", "PROV_DSS",
          "PROV_DSS_DH", "PROV_DH_SCHANNEL")

# The shape of PQClean common/randombytes.c around line 95, with the other crypto the original
# carries (the reason the identifier counted: "in a file with other crypto").
_RANDOMBYTES = """#include <windows.h>
#include <wincrypt.h>
#include "fips202.h"
static int randombytes_win32_randombytes(void *buf, const size_t n) {{
    HCRYPTPROV ctx;
    BOOL tmp;
    tmp = CryptAcquireContext(&ctx, NULL, NULL, {prov},
                              CRYPT_VERIFYCONTEXT);
    if (tmp == FALSE) {{
        return -1;
    }}
    tmp = CryptGenRandom(ctx, (DWORD)n, (BYTE *)buf);
    CryptReleaseContext(ctx, 0);
    return 0;
}}
void seed(void) {{ shake256(out, 32, in, 32); EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL); }}
"""


def _scan(tmp_path: Path, files: dict[str, str]) -> dict:
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def _from_provider_type(result: dict) -> list[dict]:
    return [e for e in result["evidence"]["source_code"] if "PROV_" in (e.get("description") or "")]


@pytest.mark.parametrize("prov", _TYPES)
def test_row_983_provider_type_for_random_bytes_is_not_a_use(tmp_path, prov):
    result = _scan(tmp_path, {"common/randombytes.c": _RANDOMBYTES.format(prov=prov)})
    assert _from_provider_type(result) == []
    assert result["summary"]["by_role"].get("undetermined", {}).get("families", []) in ([], ["EdDSA"],
                                                                                         ["Ed25519"])


@pytest.mark.parametrize("files", [
    {"rand.go": "package r\nimport \"syscall\"\nfunc f() {\n\tvar h syscall.Handle\n"
                "\tsyscall.CryptAcquireContext(&h, nil, nil, syscall.PROV_RSA_FULL, "
                "syscall.CRYPT_VERIFYCONTEXT)\n\tsyscall.CryptGenRandom(h, 32, &b[0])\n}\n"
                "// crypto/sha256\n"},
    {"Rand.cs": "using System.Security.Cryptography;\nclass N {\n  const uint PROV_RSA_FULL = 1;\n"
                "  static void F() { CryptAcquireContext(out h, null, null, PROV_RSA_FULL, 0xF0000000);"
                " CryptGenRandom(h, 32, buf); var s = SHA256.Create(); }\n}\n"},
    {"rand.py": "import ctypes, hashlib\nPROV_RSA_FULL = 1\n"
                "advapi32.CryptAcquireContextW(ctypes.byref(h), None, None, PROV_RSA_FULL, 0xF0000000)\n"
                "advapi32.CryptGenRandom(h, 32, buf)\nhashlib.sha256(b'')\n"},
])
def test_row_983_other_languages(tmp_path, files):
    assert _from_provider_type(_scan(tmp_path, files)) == []


@pytest.mark.parametrize("op", [
    "CryptGenKey(ctx, AT_SIGNATURE, 0, &key);",
    "CryptImportKey(ctx, blob, len, 0, 0, &key);",
    "CryptGetUserKey(ctx, AT_KEYEXCHANGE, &key);",
    "CryptSignHash(hash, AT_SIGNATURE, NULL, 0, sig, &len);",
    "CryptEncrypt(key, 0, TRUE, 0, buf, &len, sizeof buf);",
])
def test_row_983_control_with_a_key_operation_it_stays(tmp_path, op):
    text = _RANDOMBYTES.format(prov="PROV_RSA_FULL").replace(
        "CryptReleaseContext(ctx, 0);", op + "\n    CryptReleaseContext(ctx, 0);")
    assert _from_provider_type(_scan(tmp_path, {"capi.c": text}))


def test_row_983_control_row_373_cryptgenkey_rsa(tmp_path):
    text = ("#include <wincrypt.h>\nvoid f(HCRYPTPROV p) {\n    HCRYPTKEY k;\n"
            "    CryptGenKey(p, CALG_RSA_SIGN, 2048 << 16, &k);\n}\n")
    rsa = [e for e in _scan(tmp_path, {"k.c": text})["evidence"]["source_code"] if e["algorithm"] == "RSA"]
    assert rsa
