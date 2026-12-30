"""Protocol versions that C and C++ code sets through a TLS library's documented calls (row 1015,
operation `protover`, ecosystem C). The line rules read a version beside a known setting on one
line; this reads the call: over several lines, and by the names the line rules did not have.

Sources (read 29.12.2026):
  OpenSSL 3.5, doc/man3: SSL_CTX_set_min_proto_version ("SSL3_VERSION, TLS1_VERSION, ... DTLS1_VERSION,
    DTLS1_2_VERSION"); SSL_CTX_set_options (SSL_OP_NO_SSLv3 ... SSL_OP_NO_DTLSv1_2);
    SSL_CTX_new (the version-specific methods); SSL_CONF_cmd (MinProtocol, MaxProtocol, Protocol,
    -min_protocol, -max_protocol, -no_ssl3 ... -no_tls1_3).
  curl, CURLOPT_SSLVERSION(3): CURL_SSLVERSION_*, "It is also possible to OR one of the CURL_SSLVERSION_
    macros with one of the CURL_SSLVERSION_MAX_ macros".
  Mbed TLS, ssl.h: 2.28 mbedtls_ssl_conf_min_version(conf, major, minor), "With DTLS, use
    MBEDTLS_SSL_MINOR_VERSION_2 for DTLS 1.0 and MBEDTLS_SSL_MINOR_VERSION_3 for DTLS 1.2"; 3.6
    mbedtls_ssl_conf_min_tls_version.
  GnuTLS, "Priority Strings": VERS-TLS1.0 ... VERS-DTLS1.2 after `+`, `-` or `!`.
  wolfSSL, ssl.h: wolfSSL_CTX_SetMinVersion, wolfSSL_SetMinVersion, wolfSSL_SetVersion, the methods.

The twin is crates/qrpscan/src/protover.rs, with the same patterns from rules.json."""

from __future__ import annotations

import re
from typing import Any

from . import blocks, calltext, oldtls

EXTENSIONS = frozenset((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"))
_HINT = re.compile(r"_proto_version|SSL_(?:CTX_)?(?:set|clear)_options|v[13](?:_[1-3])?_(?:client_|server_)?method|"
                   r"SSL_CONF_cmd|CURL_SSLVERSION|mbedtls_ssl_conf_m|gnutls_(?:priority|set_default)|_Set(?:Min)?Version")
_WORDS = ("_proto_version", "_options", "_method", "SSL_CONF_cmd", "CURL_SSLVERSION",
          "mbedtls_ssl_conf_m", "gnutls_", "MinVersion", "SetVersion")
_CALL = re.compile(r"(?<!\w)((?:wolf)?SSL_(?:CTX_)?(?:set_(?:min|max)_proto_version|set_options|clear_options|SetMinVersion|"
                   r"SetVersion)|SSL_CONF_cmd|curl_easy_setopt|mbedtls_ssl_conf_(?:min|max)_(?:tls_)?version|"
                   r"gnutls_(?:priority_set_direct|priority_init2?|set_default_priority_append))\s*\(")
_METHOD = re.compile(r"(?<!\w)((?:wolf)?(SSLv3|D?TLSv1(?:_[1-3])?)_(?:(?:client|server)_)?method(?:_ex)?)\s*\((?!\s*void\b)")
_PROTO = re.compile(r"(?<!\w)(SSL3|D?TLS1(?:_[1-3])?)_VERSION(?!\w)")
_OPTION = re.compile(r"(?<![\w~])(?:WOLF)?SSL_OP_NO_(SSLv[23]|D?TLSv1(?:_[1-3])?)(?!\w)")
_WOLF = re.compile(r"(?<!\w)WOLFSSL_(SSLV3|D?TLSV1(?:_[1-3])?)(?!\w)")
_CURL_OPTION = re.compile(r"(?<!\w)CURLOPT_(?:PROXY_)?SSLVERSION(?!\w)")
_CURL = re.compile(r"(?<!\w)CURL_SSLVERSION_(?:MAX_)?(SSLv[23]|TLSv1(?:_[0-3])?)(?!\w)")
_MBED = re.compile(r"(?<!\w)MBEDTLS_SSL_VERSION_(TLS1_[23])(?!\w)")
_MBED_MINOR = re.compile(r"(?<!\w)MBEDTLS_SSL_MINOR_VERSION_([0-4])(?!\w)")
_CONF = re.compile(r"\"(MinProtocol|MaxProtocol|Protocol|-min_protocol|-max_protocol)\"\s*,\s*\"([^\"]*)\"", re.I)
_CONF_NO = re.compile(r"\"-no_(ssl3|tls1(?:_[1-3])?)\"")
_CONF_ITEM = re.compile(r"([+-]?)([A-Za-z][\w.]*)")
_DATAGRAM = "MBEDTLS_SSL_TRANSPORT_DATAGRAM"


def _compared(bare: str, start: int, end: int | None) -> bool:
    """`if (method == TLSv1_method())` asks and sets nothing (row 1074)."""
    after = "" if end is None else bare[end + 1:].lstrip()
    return bare[:start].rstrip().endswith(("==", "!=")) or after.startswith(("==", "!="))


def scan(lines: list[str]) -> list[dict[str, Any]]:
    text = "\n".join(lines)
    if not (any(word in text for word in _WORDS) and _HINT.search(text)):
        return []
    code, bare = calltext.views(text)
    at = blocks.line_finder(text)
    rows: list[dict[str, Any]] = []
    given: set[tuple[int, str, bool]] = set()

    def add(pos: int, word: str, setting: str, banned: bool = False) -> None:
        name, n = oldtls.version(word), at(pos)
        if name and (n, name, banned) not in given:
            given.add((n, name, banned))
            rows.append(oldtls.row(n, name, setting, lines[n - 1], banned))

    for m in _METHOD.finditer(bare):
        if _compared(bare, m.start(), calltext.closes(bare, bare.index("(", m.end(1)))):
            continue
        add(m.start(), m.group(2), m.group(1))
    for call in _CALL.finditer(bare):
        end = calltext.closes(bare, call.end() - 1)
        if end is None:
            continue
        name, start = call.group(1), call.end()
        said = code[start:end]
        if name.startswith("gnutls_"):
            for i in oldtls._GNUTLS.finditer(said):
                if not i.group(2).endswith("ALL"):
                    add(start + i.start(), i.group(2), f"{name} priority string", i.group(1) != "+")
        elif name == "SSL_CONF_cmd":
            for i in _CONF_NO.finditer(said):
                add(start + i.start(), i.group(1), f"{name} -no_{i.group(1)}", True)
            for i in _CONF.finditer(said):
                for item in _CONF_ITEM.finditer(i.group(2)):
                    add(start + i.start(2) + item.start(), item.group(2), f"{name} {i.group(1)}", item.group(1) == "-")
        elif name == "curl_easy_setopt":
            for i in _CURL.finditer(said) if _CURL_OPTION.search(said) else ():
                add(start + i.start(), i.group(1), "CURLOPT_SSLVERSION")
        elif name.startswith("mbedtls_"):
            for i in _MBED.finditer(said):
                add(start + i.start(), i.group(1), name)
            for i in _MBED_MINOR.finditer(said):
                minor = int(i.group(1))
                datagram = _DATAGRAM in bare and minor in (2, 3)
                add(start + i.start(), f"DTLSv1.{(0, 2)[minor - 2]}" if datagram else f"TLSv1.{minor - 1}" if minor else "SSLv3", name)
        else:
            for i in (_OPTION if name.endswith("options") else _WOLF if name.endswith("Version") else _PROTO).finditer(said):
                add(start + i.start(), i.group(1), name, name.endswith("set_options"))
    return rows


def report(rel_path: str, lines: list[str], protocols: list[dict[str, Any]]) -> None:
    oldtls.merge(rel_path, scan(lines), protocols)
