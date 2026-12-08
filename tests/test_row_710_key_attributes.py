"""Row 710 (06.12.2026; probe `linkedin-postove/2026-12-06/augustinus/proba/DeviceKey.swift`, 0.55.0):
`SecKeyCreateRandomKey` with kSecAttrKeyTypeECSECPrimeRandom, `kSecAttrKeySizeInBits: 256` on the
next line and kSecAttrTokenIDSecureEnclave gave EC with key_size and curve undetermined, and nothing
said the key is in the Secure Enclave. The class (key size + where the key lives, Apple Security
and Android Keystore): the attributes dictionary (Swift, Objective-C) and the KeyGenParameterSpec
builder chain (setKeySize, setIsStrongBoxBacked), and KeyProperties.KEY_ALGORITHM_EC/RSA, which gave
nothing. Objective-C (.m) files are not read by the scan (files_skipped_by_type); not in this row."""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

SWIFT = """import Security
let attrs: [String: Any] = [
    kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    kSecAttrKeySizeInBits as String: 256,
    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
]
let key = SecKeyCreateRandomKey(attrs as CFDictionary, nil)
"""
ANDROID = """KeyPairGenerator kpg = KeyPairGenerator.getInstance(
        KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
kpg.initialize(new KeyGenParameterSpec.Builder("k", KeyProperties.PURPOSE_SIGN)
        .setKeySize(384)
        .setIsStrongBoxBacked(true)
        .build());
"""


@pytest.mark.parametrize("name, body, line, family, size, curve, location", [
    ("DeviceKey.swift", SWIFT, 3, "EC", 256, "P-256", "secure_enclave"),
], ids=["swift-secure-enclave"])
def test_the_dictionary_gives_size_and_place(tmp_path, name, body, line, family, size, curve, location):
    (tmp_path / name).write_text(body)
    rows = [r for r in scan_directory(tmp_path)["evidence"]["source_code"]
            if r["line"] == line and r["algorithm"] == family]
    assert rows, scan_directory(tmp_path)["evidence"]["source_code"]
    assert rows[0].get("key_size") == size and rows[0].get("curve") == curve, rows[0]
    assert rows[0].get("key_location") == location, rows[0]


def test_android_strongbox(tmp_path):
    (tmp_path / "Keys.java").write_text(ANDROID)
    rows = [r for r in scan_directory(tmp_path)["evidence"]["source_code"] if r["algorithm"] == "EC"]
    assert rows and rows[0].get("key_location") == "strongbox", rows
    assert rows[0].get("key_size") == 384 and rows[0].get("curve") == "P-384", rows


def test_without_the_token_nothing_is_said_of_the_place(tmp_path):
    (tmp_path / "K.swift").write_text(SWIFT.replace(
        "    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,\n", ""))
    rows = scan_directory(tmp_path)["evidence"]["source_code"]
    assert rows and not any(r.get("key_location") for r in rows), rows
