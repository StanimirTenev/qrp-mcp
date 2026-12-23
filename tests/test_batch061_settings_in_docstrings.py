"""Batch 0.61.0, item 5 (Python suspect of the Rust port, round 4): a docstring that quotes a
setting was read as the setting.

The per-line setting rules of `_read_one` (cipher suites, static RSA key exchange, TLS groups,
hybrid groups, protocol versions, SSH KexAlgorithms, security level, policy names, DNSSEC
records) refuse a line that starts with a comment marker (`#`, `//`, `/*`, `*`, ...), but had no
docstring state and no block-comment state: the docstring of tests/test_static_rsa_in_code_
cipher_lists.py (`Ruby's \\`ctx.ciphers =\\`. OpenSSL: "TLS_RSA_WITH_AES_128_CBC_SHA  AES128-SHA"`)
gave a `static_rsa_kex` row, while the RSA row of the same line was already `comment`. A line
that begins inside a docstring or a block comment is now refused by the same rules; a value's
triple-quoted string (`CONF = \"\"\"...`) stays configuration, as it does for the source rows.
"""
from qrp_mcp.scan import scan_directory

DOC = ('"""Notes.\n\n'
       "Ruby's `ctx.ciphers =`. OpenSSL: \"TLS_RSA_WITH_AES_128_CBC_SHA  AES128-SHA\"; \"kRSA, aRSA,\n"
       "ssl_ecdh_curve X25519:prime256v1;\n"
       "ssl_protocols TLSv1 TLSv1.1;\n"
       "KexAlgorithms diffie-hellman-group14-sha1\n"
       '"""\nx = 1\n')
BLOCK = ("/*\n  ssl_ciphers AES128-SHA;\n  ssl_ecdh_curve prime256v1;\n  ssl_protocols TLSv1;\n*/\n"
         "int x;\n")
VALUE = 'CONF = """\nssl_ciphers AES128-SHA;\nssl_ecdh_curve prime256v1;\nssl_protocols TLSv1;\n"""\n'


def _settings(result, path):
    ev = result["evidence"]
    return {k: [i["line"] for i in ev[k] if i.get("path") == path]
            for k in ("static_rsa_kex", "tls_groups", "protocols", "ssh_kex")}


def test_a_docstring_sets_nothing(tmp_path):
    (tmp_path / "notes.py").write_text(DOC)
    assert _settings(scan_directory(tmp_path), "notes.py") == {
        "static_rsa_kex": [], "tls_groups": [], "protocols": [], "ssh_kex": []}


def test_a_block_comment_sets_nothing(tmp_path):
    (tmp_path / "notes.c").write_text(BLOCK)
    assert _settings(scan_directory(tmp_path), "notes.c") == {
        "static_rsa_kex": [], "tls_groups": [], "protocols": [], "ssh_kex": []}


def test_a_value_string_is_still_configuration(tmp_path):
    (tmp_path / "conf.py").write_text(VALUE)
    s = _settings(scan_directory(tmp_path), "conf.py")
    assert s["static_rsa_kex"] == [2] and s["tls_groups"] == [3] and 4 in s["protocols"]


def test_the_same_lines_as_code_are_settings(tmp_path):
    (tmp_path / "r.rb").write_text("ctx.ciphers = 'AES128-SHA'\n")
    (tmp_path / "nginx.conf").write_text("ssl_ciphers AES128-SHA;\nssl_ecdh_curve prime256v1;\n")
    r = scan_directory(tmp_path)
    assert _settings(r, "r.rb")["static_rsa_kex"] == [1]
    assert _settings(r, "nginx.conf")["static_rsa_kex"] == [1]
    assert _settings(r, "nginx.conf")["tls_groups"] == [2]
