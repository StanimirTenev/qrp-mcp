"""Rows 789 and 790 (12.12.2026), found on libiec61850 6e265c5 (the IEC 61850 / 62351-3 stack):
`hal/tls/mbedtls3/tls_mbedtls.c:897` `self->minKeyLengthInBits = 1024;` -- the default floor
for the peer's key -- and `:893` `MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION`. 0.57.0 said nothing on
either line (`weak_key_check: null`, no protocols row).

Row 789, the operation: a configured minimum accepted key size is a policy with a size, in every
ecosystem; a floor below 2048 for RSA is weak. Row 790: insecure (legacy) renegotiation allowed.
One test per spelling (tlspolicy.py names the source of each).
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from qrp_mcp.scan import scan_directory


def _scan(tmp_path, name, text):
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def _floors(result):
    return [(r["line"], r["key_size_floor"], r["weak_floor"]) for r in result["evidence"]["protocols"]
            if "key_size_floor" in r]


@pytest.mark.parametrize("name, text, line, floor", [
    ("tls_mbedtls.c", "static void f(TLSConfiguration self) {\n    self->minKeyLengthInBits = 1024;\n}\n", 2, 1024),
    ("profile.c", "const mbedtls_x509_crt_profile p = {\n    .rsa_min_bitlen = 1024,\n};\n", 2, 1024),
    ("server.c", "TLSConfiguration_setMinimumKeyLength(tlsConfig, 1024);\n", 1, 1024),
    ("wolf.c", "wolfSSL_CTX_SetMinRsaKey_Sz(ctx, 1024);\n", 1, 1024),
    ("wolf2.c", "wolfSSL_SetMinRsaKey_Sz(ssl, 768);\n", 1, 768),
    ("user_settings.h", "#define WOLFSSL_MIN_RSA_BITS 1024\n", 1, 1024),
    ("CMakeLists.txt", "add_definitions(-DWOLFSSL_MIN_RSA_BITS=1024)\n", 1, 1024),
    ("java.security", "jdk.certpath.disabledAlgorithms=MD2, MD5, RSA keySize < 1024, DSA keySize < 1024\n", 1, 1024),
    ("lib/security/java.security", "jdk.tls.disabledAlgorithms=SSLv3, RSA keySize <= 1023\n", 1, 1024),
    ("go.mod", "module x\n\ngodebug rsa1024min=0\n", 3, 0),
    ("openssl.cnf", "[system_default_sect]\nCipherString = DEFAULT@SECLEVEL=1\n", 2, 1024),
    ("tls.c", "SSL_CTX_set_security_level(ctx, 0);\n", 1, 0),
], ids=lambda v: str(v)[:18])
def test_row_789_each_spelling_is_a_floor(tmp_path, name, text, line, floor):
    assert (line, floor, True) in _floors(_scan(tmp_path, name, text))


def test_row_789_a_floor_at_the_minimum_is_not_weak(tmp_path):
    result = _scan(tmp_path, "c.c", "wolfSSL_CTX_SetMinRsaKey_Sz(ctx, 2048);\n")
    assert _floors(result) == [(1, 2048, False)]
    assert not [f for f in result["evidence"]["source_code"] if f.get("key_size_floor")]


def test_row_789_the_floor_is_a_weak_rsa_finding(tmp_path):
    result = _scan(tmp_path, "tls_mbedtls.c", "    self->minKeyLengthInBits = 1024;\n")
    rows = [f for f in result["evidence"]["source_code"] if f.get("key_size_floor")]
    assert [(r["line"], r["algorithm"], r["key_size"]) for r in rows] == [(1, "RSA", 1024)]
    rsa = next(f for f in result["findings"] if f["algorithm_family"] == "RSA")
    assert rsa["weak_key"] is True and rsa["raw_value"] == "RSA-1024"


@pytest.mark.parametrize("text", [
    "    if (keyLengthBits < (size_t)(self->tlsConfig->minKeyLengthInBits))\n",
    "    self->minKeyLengthInBits = keyLengthInBits;\n",
    "    int minKeyLengthInBits;\n",
    "    // self->minKeyLengthInBits = 1024;\n",
])
def test_row_789_a_read_a_variable_or_a_comment_is_no_floor(tmp_path, text):
    assert _floors(_scan(tmp_path, "t.c", text)) == []


def _renegotiation(result):
    return [(r["line"], r["setting"]) for r in result["evidence"]["protocols"]
            if r.get("insecure_renegotiation")]


@pytest.mark.parametrize("name, text, line", [
    ("tls_mbedtls.c", "mbedtls_ssl_conf_legacy_renegotiation(&(self->conf), MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION);\n", 1),
    ("polar.c", "ssl_legacy_renegotiation(&ssl, SSL_LEGACY_ALLOW_RENEGOTIATION);\n", 1),
    ("ctx.c", "SSL_CTX_set_options(ctx, SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION);\n", 1),
    ("ctx2.c", "SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv3 | SSL_OP_LEGACY_SERVER_CONNECT);\n", 1),
    ("client.py", "import ssl\nctx = ssl.create_default_context()\nctx.options |= ssl.OP_LEGACY_SERVER_CONNECT\n", 3),
    ("agent.js", "const opts = { secureOptions: crypto.constants.SSL_OP_LEGACY_SERVER_CONNECT };\n", 1),
    ("client.rb", "ctx.options |= OpenSSL::SSL::OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION\n", 1),
    ("openssl.cnf", "[system_default_sect]\nOptions = UnsafeLegacyRenegotiation\n", 2),
    ("openssl2.cnf", "[system_default_sect]\nOptions = ServerPreference,UnsafeLegacyServerConnect\n", 2),
    ("ssl.conf", "SSLInsecureRenegotiation on\n", 1),
    ("gnutls.c", 'gnutls_priority_set_direct(session, "NORMAL:%UNSAFE_RENEGOTIATION", NULL);\n', 1),
    ("app.properties", "sun.security.ssl.allowUnsafeRenegotiation=true\n", 1),
    ("schannel.reg", '[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL]\n"AllowInsecureRenegoClients"=dword:00000001\n', 2),
], ids=lambda v: str(v)[:18])
def test_row_790_each_spelling_allows_insecure_renegotiation(tmp_path, name, text, line):
    assert [n for n, _ in _renegotiation(_scan(tmp_path, name, text))] == [line]


@pytest.mark.parametrize("name, text", [
    ("clear.c", "SSL_CTX_clear_options(ctx, SSL_OP_LEGACY_SERVER_CONNECT);\n"),
    ("mask.py", "ctx.options &= ~ssl.OP_LEGACY_SERVER_CONNECT\n"),
    ("ssl.h", "# define SSL_OP_LEGACY_SERVER_CONNECT SSL_OP_BIT(2)\n"),
    ("mbed.h", "#define MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION 1\n"),
    ("off.cnf", "Options = -UnsafeLegacyRenegotiation\n"),
    ("off.conf", "SSLInsecureRenegotiation off\n"),
    ("java.properties", "sun.security.ssl.allowUnsafeRenegotiation=false\n"),
    ("c.c", "/* MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION is not used */\n"),
], ids=lambda v: str(v)[:18])
def test_row_790_clearing_defining_or_saying_it_is_no_row(tmp_path, name, text):
    assert _renegotiation(_scan(tmp_path, name, text)) == []


def test_rows_789_790_reach_the_cbom_and_the_cli(tmp_path):
    (tmp_path / "tls_mbedtls.c").write_text(
        "mbedtls_ssl_conf_legacy_renegotiation(&c, MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION);\n"
        "self->minKeyLengthInBits = 1024;\n")
    out = tmp_path.parent / (tmp_path.name + "-cbom.json")
    subprocess.run([sys.executable, "-c", "import sys; from qrp_mcp.server import main; "
                    "sys.argv[0] = 'qrp-mcp'; sys.exit(main())", "cbom", str(tmp_path),
                    "--out", str(out)], check=True, capture_output=True)
    names = {c["name"] for c in json.loads(out.read_text())["components"]}
    assert "TLS insecure renegotiation allowed (MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION)" in names
    assert "TLS minimum RSA key size 1024 (minKeyLengthInBits)" in names
