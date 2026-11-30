"""Row 647 (Biddick rooms, 28.11.2026): (a) `cipher_suites` carried name, written, families and tls13,
but no AEAD/CBC flag -- TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA stood beside a GCM suite unmarked; (b)
Apache `SSLCipherSuite RSA:!aNULL` gave RSA with `role: undetermined` and `static_rsa_kex: []`: the
bare alias was not read as RSA key exchange.

(a) Each suite now has `aead` and `bulk_mode`, read from its IANA name: GCM, CCM, CCM_8 and
CHACHA20_POLY1305 are AEAD modes; CBC is not; RC4 is a stream cipher; NULL encrypts nothing, and
RFC 9150's TLS_SHA256_SHA256 / TLS_SHA384_SHA384 are integrity only. Every TLS 1.3 suite of RFC 8446
B.4 is AEAD.
(b) openssl-ciphers(1) (OpenSSL 3.0, saved 30.11.2026): "kRSA, aRSA, RSA -- Cipher suites using RSA
key exchange, RSA authentication, or both of them respectively". `RSA` is both, so every suite it
selects exchanges the key by RSA: it is a static RSA key exchange entry, as `kRSA` already was.
`aRSA` (authentication only) and `!RSA` / `-RSA` are not.
"""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory


def _suites(tmp_path, text):
    (tmp_path / "nginx.conf").write_text(text)
    return {s["name"]: s for row in scan_directory(tmp_path)["cipher_suites"] for s in row["suites"]}


@pytest.mark.parametrize("written, aead, mode", [
    ("ECDHE-RSA-AES128-GCM-SHA256", True, "GCM"),
    ("ECDHE-ECDSA-AES256-CCM8", True, "CCM_8"),
    ("ECDHE-ECDSA-AES128-CCM", True, "CCM"),
    ("ECDHE-RSA-CHACHA20-POLY1305", True, "CHACHA20_POLY1305"),
    ("ECDHE-RSA-AES128-SHA", False, "CBC"),
    ("DES-CBC3-SHA", False, "CBC"),
    ("RC4-SHA", False, "RC4"),
    ("NULL-SHA256", False, "NULL"),
    ("TLS_AES_128_GCM_SHA256", True, "GCM"),
    ("TLS_CHACHA20_POLY1305_SHA256", True, "CHACHA20_POLY1305"),
    ("TLS_AES_128_CCM_8_SHA256", True, "CCM_8"),
    ("TLS_SHA256_SHA256", False, "integrity_only"),
])
def test_each_suite_says_its_mode(tmp_path, written, aead, mode):
    suites = _suites(tmp_path, f"ssl_ciphers {written};\n")
    (suite,) = suites.values()
    assert (suite["aead"], suite["bulk_mode"]) == (aead, mode), suite


def _static(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)["evidence"]["static_rsa_kex"]


@pytest.mark.parametrize("name, text", [
    ("ssl.conf", "SSLCipherSuite RSA:!aNULL\n"),
    ("nginx.conf", "ssl_ciphers 'HIGH:RSA+AESGCM:!MD5';\n"),
    ("haproxy.cfg", "global\n  ssl-default-bind-ciphers RSA:@STRENGTH\n"),
])
def test_the_bare_rsa_alias_is_static_rsa(tmp_path, name, text):
    rows = _static(tmp_path, name, text)
    assert rows and any(s.startswith("RSA") for s in rows[0]["suites"]), rows


@pytest.mark.parametrize("text", [
    "SSLCipherSuite HIGH:!RSA:!aNULL\n",
    "SSLCipherSuite ECDHE+aRSA:-RSA\n",
    "SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256\n",
])
def test_not_the_alias(tmp_path, text):
    assert _static(tmp_path, "ssl.conf", text) == []


def test_a_trailing_comment_is_not_the_alias(tmp_path):
    assert _static(tmp_path, "nginx.conf", "ssl_ciphers ECDHE+AESGCM;  # no static RSA here\n") == []


@pytest.mark.parametrize("text", ["ssl_ciphers ECDHE+RSA:EDH+RSA;\n", "ssl_ciphers EECDH+RSA+AESGCM;\n"])
def test_rsa_joined_to_another_key_exchange_selects_nothing(tmp_path, text):
    # `+` intersects: `openssl ciphers -v ECDHE+RSA` -> no cipher match (OpenSSL 3.0.13).
    assert _static(tmp_path, "nginx.conf", text) == []
