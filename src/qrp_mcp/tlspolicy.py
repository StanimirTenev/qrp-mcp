"""Two TLS policies that name no algorithm in use: the smallest key a peer may present, and
whether insecure renegotiation is allowed (batch 0.58.0, ZA-OPRAVYANE rows 789 and 790).

Found on libiec61850 (6e265c5), the IEC 61850 / IEC 62351-3 stack, and lib60870 beside it:
`hal/tls/mbedtls3/tls_mbedtls.c:897` sets `minKeyLengthInBits = 1024` (the default floor for the
peer certificate's key) and `:893` passes `MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION`. 0.57.0 said
nothing on either line.

Each is a TLS place (evidence.protocols), read over the whole file, not behind the line gate.

Row 789, a minimum accepted RSA key size. `key_size_floor` is the smallest RSA modulus the
setting accepts, in bits; 0 means no floor. A floor below 2048 is `weak_floor: true`, and where
the line has no other RSA row it also gives an RSA source row of that size, so the finding of
the family says that 1024-bit keys are accepted. The spellings, by ecosystem:

* mbed TLS, `mbedtls_x509_crt_profile` (include/mbedtls/x509_crt.h): `rsa_min_bitlen`,
  "Minimum size for RSA keys".
* libiec61850 / lib60870 (mz-automation, hal/inc/tls_config.h):
  `TLSConfiguration_setMinimumKeyLength(config, bits)`, and the HAL's own default
  `minKeyLengthInBits = N`.
* wolfSSL (ssl.h): `wolfSSL_CTX_SetMinRsaKey_Sz(ctx, bits)` / `wolfSSL_SetMinRsaKey_Sz`, and the
  build setting `WOLFSSL_MIN_RSA_BITS`.
* OpenSSL security level: rows 633's `@SECLEVEL=n` / `SSL_CTX_set_security_level` (assets.py)
  gain the floor of their level (SSL_CTX_set_security_level(3): level 1 prohibits RSA keys
  shorter than 1024 bits, level 2 shorter than 2048, ...; level 0 permits everything).
* Java (java.security): `RSA keySize < N` in `jdk.certpath.disabledAlgorithms` or
  `jdk.tls.disabledAlgorithms` disables keys below N, so N is the floor (`<= N`: N + 1). That
  line already gives an RSA row as a ban, so it gives the protocols row only.
* Go: `rsa1024min=0` in GODEBUG (go.dev/doc/godebug, Go 1.24: "allows RSA keys smaller than
  1024 bits") is no floor. It is also a place in chosen_outside_files, as before.

Not read: a floor computed at run time or passed in a variable (`minKeyLengthInBits =
keyLengthInBits` is silent), and an mbed TLS profile written as a positional initializer.

Row 790, insecure (legacy) renegotiation allowed: RFC 5746 closes the renegotiation splice
attack only between peers that both send the extension. The spellings:

* mbed TLS: `MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION` (mbedtls_ssl_conf_legacy_renegotiation,
  "allow legacy renegotiation"); PolarSSL's `SSL_LEGACY_ALLOW_RENEGOTIATION`.
* OpenSSL (SSL_CTX_set_options(3)): `SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION` and
  `SSL_OP_LEGACY_SERVER_CONNECT`, also as Python `ssl.OP_LEGACY_SERVER_CONNECT`, Node
  `crypto.constants.SSL_OP_*` and Ruby `OpenSSL::SSL::OP_*`; in a configuration
  (SSL_CONF_cmd(3), `Options`): `UnsafeLegacyRenegotiation`, `UnsafeLegacyServerConnect`
  (a leading `-` clears the option and is no row).
* Apache mod_ssl: `SSLInsecureRenegotiation on`.
* GnuTLS priority strings: `%UNSAFE_RENEGOTIATION`.
* Java JSSE: `sun.security.ssl.allowUnsafeRenegotiation=true`.
* Windows SCHANNEL (KB 977377): `AllowInsecureRenegoClients` / `AllowInsecureRenegoServers` = 1.

A line that clears the option (`clear_options`, `& ~`, `&= ~`), a preprocessor line and a
comment give nothing.
"""

from __future__ import annotations

import re
from typing import Any, Iterator

from .assets import SECLEVEL_SETTING

# Every match below holds one of these: the file is read only when it has one.
BYTES = (b"min_bitlen", b"MinimumKeyLength", b"MinRsaKey", b"MIN_RSA_BITS", b"minKeyLength",
         b"keySize", b"rsa1024min", b"RENEGOTIATION", b"UnsafeLegacy", b"LEGACY_SERVER_CONNECT",
         b"InsecureRenegotiation", b"allowUnsafeRenegotiation", b"AllowInsecureReneg",
         b"SECLEVEL", b"security_level")

RSA_MINIMUM = 2048
_SECLEVEL_FLOOR = {0: 0, 1: 1024, 2: 2048, 3: 3072, 4: 7680, 5: 15360}

_INT = r"(\d{3,5})"
_FLOORS: list[tuple[str, re.Pattern]] = [
    ("rsa_min_bitlen (mbed TLS certificate profile)",
     re.compile(r"\brsa_min_bitlen\s*=\s*" + _INT + r"\b")),
    ("TLSConfiguration_setMinimumKeyLength",
     re.compile(r"\bTLSConfiguration_setMinimumKeyLength\s*\(\s*[\w>.\-]+\s*,\s*" + _INT
                + r"\s*\)")),
    ("wolfSSL SetMinRsaKey_Sz",
     re.compile(r"\bwolfSSL_(?:CTX_)?SetMinRsaKey_Sz\s*\(\s*[\w>.\-]+\s*,\s*" + _INT
                + r"\s*\)")),
    ("WOLFSSL_MIN_RSA_BITS",
     re.compile(r"(?:\b|(?<=-D))WOLFSSL_MIN_RSA_BITS\b(?:\s*=\s*|\s+)" + _INT + r"\b")),
    # libiec61850 / lib60870 HAL default (tls_mbedtls.c), and the same name in a struct.
    ("minKeyLengthInBits", re.compile(r"\bminKeyLengthInBits\s*=\s*" + _INT + r"\s*;")),
]
_JAVA_LIST = re.compile(r"^\s*jdk\.(tls|certpath)\.disabledAlgorithms\s*[=:]")
_JAVA_RSA_SIZE = re.compile(r"\bRSA\s+keySize\s*(<=?)\s*(\d{3,5})\b")
_GO_RSA1024MIN = re.compile(r"\brsa1024min\s*=\s*0\b")

_RENEGOTIATION: list[tuple[str, re.Pattern]] = [
    ("MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION",
     re.compile(r"\b(?:MBEDTLS_)?SSL_LEGACY_ALLOW_RENEGOTIATION\b")),
    ("SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION",
     re.compile(r"\b(?:SSL_)?OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION\b")),
    ("SSL_OP_LEGACY_SERVER_CONNECT", re.compile(r"\b(?:SSL_)?OP_LEGACY_SERVER_CONNECT\b")),
    ("Options UnsafeLegacyRenegotiation",
     re.compile(r"(?<![-\w])UnsafeLegacyRenegotiation\b")),
    ("Options UnsafeLegacyServerConnect",
     re.compile(r"(?<![-\w])UnsafeLegacyServerConnect\b")),
    ("SSLInsecureRenegotiation on",
     re.compile(r"^\s*SSLInsecureRenegotiation\s+on\b", re.IGNORECASE)),
    ("%UNSAFE_RENEGOTIATION", re.compile(r"%UNSAFE_RENEGOTIATION\b")),
    ("sun.security.ssl.allowUnsafeRenegotiation",
     re.compile(r"\bsun\.security\.ssl\.allowUnsafeRenegotiation\s*[=:,]?\s*[\"']?\s*true\b",
                re.IGNORECASE)),
    ("SCHANNEL AllowInsecureReneg",
     re.compile(r"\bAllowInsecureRenego(?:Clients|Servers)\b\"?\s*=\s*(?:dword:)?0*1\b",
                re.IGNORECASE)),
]
_CLEARS = re.compile(r"clear_?options|&\s*=?\s*~|\bdisable\w*\s*\(", re.IGNORECASE)
_SKIP_START = ("//", "/*", "*", "--", ";", "<!--")
_DEFINE = re.compile(r"^#\s*define\s")


def _code_lines(lines: list[str]) -> Iterator[tuple[int, str, bool]]:
    """(number, line, is a #define) of the lines that are not a comment or another
    preprocessor line. A `#define` is kept for the build settings (WOLFSSL_MIN_RSA_BITS) and
    read for nothing else: a library header defines the renegotiation flags it offers."""
    block = False
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if block:
            if "*/" in stripped:
                block = False
            continue
        if stripped.startswith("/*") and "*/" not in stripped:
            block = True
            continue
        if not stripped or stripped.startswith(_SKIP_START):
            continue
        if _DEFINE.match(stripped):
            yield number, line, True
            continue
        # `#` starts a comment in shell, Python, YAML and conf files, and a directive in C:
        # neither is a setting here.
        if stripped.startswith("#"):
            continue
        yield number, line, False


def _floor_row(setting: str, floor: int, said: str) -> dict[str, Any]:
    weak = floor < RSA_MINIMUM
    shown = f"{floor} bits" if floor else "no floor"
    return {
        "protocol": "tls", "version": None, "basis": "key_size_floor", "deprecated": False,
        "setting": setting, "key_size_floor": floor, "weak_floor": weak,
        "description": (f"Minimum accepted RSA key size: {shown} ({said}). "
                        + (f"RSA keys shorter than {RSA_MINIMUM} bits are accepted here."
                           if weak else "It bounds the keys a peer may present; it names "
                                        "no algorithm in use.")),
    }


def _source(number: int, floor: int, setting: str, excerpt: str) -> dict[str, Any]:
    return {"line": number, "algorithm": "RSA", "key_size": floor,
            "description": (f"RSA keys from {floor} bits are accepted here: a minimum key "
                            f"size set by {setting}"),
            "excerpt": excerpt, "evidence_kind": "declaration", "key_size_floor": floor}


def seclevel_floor(level: int) -> int:
    """The smallest RSA key OpenSSL accepts at a security level (SSL_CTX_set_security_level(3))."""
    return _SECLEVEL_FLOOR[level]


def scan(lines: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(protocol rows, RSA source rows) of the key-size floors and renegotiation settings in a
    file. Rows carry `line` and `excerpt`; the caller adds the path."""
    protocols: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    java = None
    for number, line, define in _code_lines(lines):
        excerpt = line.strip()[:200]
        if define:
            m = _FLOORS[3][1].search(line)
            if m:
                floor = int(m.group(1))
                protocols.append({**_floor_row(_FLOORS[3][0], floor, "a wolfSSL build setting"),
                                  "line": number, "excerpt": excerpt})
                if floor < RSA_MINIMUM:
                    sources.append(_source(number, floor, _FLOORS[3][0], excerpt))
            continue
        head = _JAVA_LIST.match(line)
        if head:
            java = head.group(1)
        if java:
            for m in _JAVA_RSA_SIZE.finditer(line):
                floor = int(m.group(2)) + (1 if m.group(1) == "<=" else 0)
                protocols.append({**_floor_row(
                    f"jdk.{java}.disabledAlgorithms", floor,
                    f"`RSA keySize {m.group(1)} {m.group(2)}` in jdk.{java}.disabledAlgorithms"),
                    "line": number, "excerpt": excerpt})
            if not line.rstrip().endswith("\\"):
                java = None
            continue
        for setting, pattern in _FLOORS:
            for m in pattern.finditer(line):
                floor = int(m.group(1))
                protocols.append({**_floor_row(setting, floor, f"set by {setting}"),
                                  "line": number, "excerpt": excerpt})
                if floor < RSA_MINIMUM:
                    sources.append(_source(number, floor, setting, excerpt))
        for m in SECLEVEL_SETTING.finditer(line):
            # The protocols row is assets.scan_security_level's (row 633); a level that accepts
            # RSA keys below the minimum gives the RSA row of that size here.
            floor = seclevel_floor(int(m.group(1) or m.group(2)))
            if 0 < floor < RSA_MINIMUM:
                sources.append(_source(number, floor, "the OpenSSL security level", excerpt))
        if _GO_RSA1024MIN.search(line) and re.search(r"godebug|GODEBUG|go:debug", line):
            protocols.append({**_floor_row("GODEBUG rsa1024min=0", 0,
                                           "Go accepts RSA keys smaller than 1024 bits"),
                              "line": number, "excerpt": excerpt})
        if _CLEARS.search(line):
            continue
        for setting, pattern in _RENEGOTIATION:
            if pattern.search(line):
                protocols.append({
                    "protocol": "tls", "version": None, "basis": "insecure_renegotiation",
                    "deprecated": False, "setting": setting, "insecure_renegotiation": True,
                    "description": (f"Insecure (legacy) TLS renegotiation is allowed here "
                                    f"({setting}): a peer without the RFC 5746 extension may "
                                    f"renegotiate, the condition of the renegotiation splice "
                                    f"attack."),
                    "line": number, "excerpt": excerpt})
                break
    return protocols, sources
