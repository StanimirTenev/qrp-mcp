"""Row 788 (11.12.2026), google/longfellow-zk fde2947: `android.sh:81` and `ios.sh:64` configure
OpenSSL with `no-ml-dsa no-ml-kem no-slh-dsa no-rc4`, which LEAVE those algorithms out of the
build; 0.57.0 counted them as uses of ML-DSA, ML-KEM, SLH-DSA and RC4, and the only two ML-KEM
lines of the tree made key establishment `hybrid_partial`.

The operation: leaving an algorithm out of a build is not a use. OpenSSL's Configure
`no-<feature>` (INSTALL.md, "Enable and Disable Features"), the `OPENSSL_NO_<feature>` macro
given on a compiler line or by `#define`, and autoconf's `--disable-<feature>` /
`--without-<feature>` (wolfSSL `./configure --disable-mlkem`). The row stays, as a removal.
"""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory


def _rows(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return [(f["algorithm"], f.get("evidence_kind")) for f in
            scan_directory(tmp_path)["evidence"]["source_code"]]


@pytest.mark.parametrize("name, text, family", [
    ("android.sh", "./Configure no-ml-dsa no-ml-kem no-slh-dsa no-rc4 android-arm64\n", "ML-DSA"),
    ("ios.sh", "./Configure no-ml-dsa no-ml-kem no-slh-dsa no-rc4 ios64-xcrun\n", "ML-KEM"),
    ("ios2.sh", "./Configure no-ml-dsa no-ml-kem no-slh-dsa no-rc4 ios64-xcrun\n", "SLH-DSA"),
    ("ios3.sh", "./Configure no-ml-dsa no-ml-kem no-slh-dsa no-rc4 ios64-xcrun\n", "RC4"),
    ("Makefile.sh", "CFLAGS += -DOPENSSL_NO_ML_KEM\n", "ML-KEM"),
    ("opensslconf.h", "#define OPENSSL_NO_RC4\n", "RC4"),
    ("wolf.sh", "./configure --disable-mlkem --enable-ecc\n", "ML-KEM"),
], ids=lambda v: str(v)[:14])
def test_row_788_leaving_out_of_the_build_is_not_a_use(tmp_path, name, text, family):
    rows = [kind for fam, kind in _rows(tmp_path, name, text) if fam == family]
    assert rows and set(rows) == {"ban"}


def test_row_788_the_key_establishment_role_is_not_raised(tmp_path):
    (tmp_path / "android.sh").write_text("./Configure no-ml-dsa no-ml-kem android-arm64\n")
    (tmp_path / "kex.py").write_text("from cryptography.hazmat.primitives.asymmetric import ec\n"
                                     "shared = key.exchange(ec.ECDH(), peer)\n")
    summary = scan_directory(tmp_path)["summary"]
    assert summary["by_role"]["key_establishment"]["pqc_readiness"] != "hybrid_partial"


@pytest.mark.parametrize("name, text, family", [
    ("enable.sh", "./Configure enable-ml-dsa linux-x86_64\n", "ML-DSA"),
    ("guard.c", "#ifndef OPENSSL_NO_RC4\nRC4_set_key(&k, 16, d);\n#endif\n", "RC4"),
], ids=lambda v: str(v)[:14])
def test_row_788_enabling_or_guarding_is_unchanged(tmp_path, name, text, family):
    assert any(kind != "ban" for fam, kind in _rows(tmp_path, name, text) if fam == family)
