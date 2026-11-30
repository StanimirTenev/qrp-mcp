"""Row 633 (27.11.2026): `@SECLEVEL=0` / `@SECLEVEL=1` had no row of their own -- seen only inside
the excerpt of other rows, or nowhere (`CipherString = DEFAULT@SECLEVEL=1` in openssl.cnf gave 0).

openssl-ciphers(1) (OpenSSL 3.0, docs.openssl.org, saved 30.11.2026): "@SECLEVEL=n can be used at
any point to set the security level to n, which should be a number between zero and five,
inclusive". SSL_CTX_set_security_level(3) says what each level prohibits ("Level 0 Everything is
permitted", "Level 1 ... RSA, DSA and DH keys shorter than 1024 bits and ECC keys shorter than 160
bits are prohibited", "Level 2 ... shorter than 2048 bits ... shorter than 224 bits", ...). Every
cipher string that carries it -- openssl.cnf CipherString, nginx ssl_ciphers, Apache SSLCipherSuite,
HAProxy ciphers, Python set_ciphers, curl --ciphers, a Node `ciphers` option -- and the calls
SSL_CTX_set_security_level / SSL_set_security_level are now a protocols row with `basis:
security_level`, `security_level` and what the level allows. No family is claimed.
"""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory


def _levels(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    rows = scan_directory(tmp_path)["evidence"]["protocols"]
    return [(r["line"], r["security_level"]) for r in rows if r.get("basis") == "security_level"]


@pytest.mark.parametrize("name, text, line, level", [
    ("openssl.cnf", "[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = DEFAULT@SECLEVEL=1\n", 3, 1),
    ("nginx.conf", "server {\n  ssl_ciphers 'DEFAULT:@SECLEVEL=0';\n}\n", 2, 0),
    ("ssl.conf", "SSLCipherSuite HIGH:!aNULL:@SECLEVEL=2\n", 1, 2),
    ("haproxy.cfg", "global\n  ssl-default-bind-ciphers ECDHE+AESGCM:@SECLEVEL=1\n", 2, 1),
    ("client.py", "import ssl\nctx = ssl.create_default_context()\nctx.set_ciphers('DEFAULT@SECLEVEL=0')\n", 3, 0),
    ("fetch.sh", "curl --ciphers 'DEFAULT@SECLEVEL=1' https://legacy.example\n", 1, 1),
    ("server.js", "const opts = { ciphers: 'DEFAULT:@SECLEVEL=0' }\n", 1, 0),
    ("tls.c", "SSL_CTX_set_security_level(ctx, 0);\n", 1, 0),
    ("conn.c", "SSL_set_security_level(ssl, 1);\n", 1, 1),
], ids=lambda v: str(v)[:20])
def test_each_spelling_has_a_row(tmp_path, name, text, line, level):
    assert _levels(tmp_path, name, text) == [(line, level)]


def test_the_row_says_what_the_level_allows(tmp_path):
    (tmp_path / "openssl.cnf").write_text("CipherString = DEFAULT@SECLEVEL=1\n")
    row = next(r for r in scan_directory(tmp_path)["evidence"]["protocols"]
               if r.get("basis") == "security_level")
    assert "1024" in row["description"] and "160" in row["description"]
    assert row["version"] is None and "algorithm" not in row


def test_a_comment_is_no_row(tmp_path):
    assert _levels(tmp_path, "openssl.cnf", "# CipherString = DEFAULT@SECLEVEL=0\n") == []
