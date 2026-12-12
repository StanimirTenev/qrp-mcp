"""Symmetric keys and secrets written into a web framework's configuration (batch 0.58.0,
ZA-OPRAVYANE row 795).

Raised on 12.12.2026 (IIS2Bleed and the IIS zero-days: an exposed ASP.NET machineKey lets anyone
forge or decrypt forms-authentication tickets and view state, and survives patching). A
web.config with `<machineKey validationKey="<128 hex>" decryptionKey="<64 hex>"
validation="HMACSHA256" decryption="AES"/>` gave nothing at all on 0.57.0: the scan reports
public-key cryptography and the weak symmetric families, and AES and HMAC-SHA256 are neither.

The operation: a symmetric key or secret written literally in a framework's configuration is
an embedded key (evidence.embedded_keys, `key_material: "shared secret"`), with the algorithm
the configuration names where it names one. It is not a quantum finding; it is key material
anyone who reads the file holds, and it must be rotated when the file is exposed. A value the
framework generates or reads from elsewhere is not embedded.

* ASP.NET `<machineKey>` (learn.microsoft.com, machineKey element, ASP.NET Settings Schema):
  `validationKey` and `decryptionKey` are hex keys or `AutoGenerate[,IsolateApps|,IsolateByAppId]`;
  `validation` is SHA1, MD5, 3DES, AES, HMACSHA256, HMACSHA384, HMACSHA512 or `alg:...`;
  `decryption` is Auto, DES, 3DES, AES or `alg:...`. The weak values (SHA1, MD5, DES, 3DES) are
  already source rows by the algorithm rules, as before.
* Django `SECRET_KEY = "..."` (settings), Flask `SECRET_KEY` / `app.secret_key` /
  `app.config["SECRET_KEY"] = "..."`, Rails `secret_key_base: ...` (config/secrets.yml,
  credentials written in clear), Laravel `APP_KEY=base64:...` (.env). The algorithm is not named
  where the secret is, so none is given. A value of fewer than 16 characters, an environment
  read (`os.environ`, `getenv`, `ENV[...]`, `<%= ... %>`, `${...}`) or an empty value is not a row.
"""

from __future__ import annotations

import re
from typing import Any

BYTES = (b"machineKey", b"SECRET_KEY", b"secret_key", b"secret_key_base", b"APP_KEY")

_MACHINE_KEY = re.compile(r"<machineKey\b([^>]*)>", re.IGNORECASE)
_ATTR = re.compile(r'\b(validationKey|decryptionKey|validation|decryption)\s*=\s*"([^"]*)"',
                   re.IGNORECASE)
_HEX = re.compile(r"[0-9A-Fa-f]{16,}")
_VALIDATION = {"HMACSHA256": "HMAC-SHA256", "HMACSHA384": "HMAC-SHA384",
               "HMACSHA512": "HMAC-SHA512", "SHA1": "HMAC-SHA1", "MD5": "HMAC-MD5",
               "AES": "AES", "3DES": "3DES"}
_DECRYPTION = {"AES": "AES", "3DES": "3DES", "DES": "DES"}

_LITERAL = r"""(?P<q>["'])(?P<v>[^"'\n]{16,})(?P=q)"""
_FRAMEWORK: list[tuple[str, re.Pattern]] = [
    ("Django/Flask SECRET_KEY",
     re.compile(r"^\s*SECRET_KEY\s*=\s*" + _LITERAL)),
    ("Flask secret key",
     re.compile(r"""^\s*\w+\.(?:secret_key\s*=|config\s*\[\s*["']SECRET_KEY["']\s*\]\s*=)\s*"""
                + _LITERAL)),
    ("Rails secret_key_base",
     re.compile(r"""^\s*secret_key_base\s*:\s*(?:(?P<q>["'])(?P<v>[^"'\n]{16,})(?P=q)|"""
                r"""(?P<v2>[0-9A-Za-z+/=]{16,})\s*$)""")),
    ("Laravel APP_KEY",
     re.compile(r"""^\s*APP_KEY\s*=\s*["']?(?P<v>base64:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/=]{16,})"""
                r"""["']?\s*$""")),
]
_FROM_ELSEWHERE = re.compile(r"environ|getenv|ENV\[|<%=|\$\{|\{\{")


def scan(lines: list[str]) -> list[dict[str, Any]]:
    """Embedded-key rows for the framework secrets written in this file (no path)."""
    out: list[dict[str, Any]] = []
    text = "\n".join(lines)
    for m in _MACHINE_KEY.finditer(text):
        number = text.count("\n", 0, m.start()) + 1
        attrs = {k.lower(): v for k, v in _ATTR.findall(m.group(1))}
        for name, alg_attr, table in (("validationKey", "validation", _VALIDATION),
                                      ("decryptionKey", "decryption", _DECRYPTION)):
            value = attrs.get(name.lower(), "")
            if not _HEX.fullmatch(value):
                continue
            alg = attrs.get(alg_attr, "")
            out.append({
                "line": number, "type": f"ASP.NET machineKey {name}",
                "key_material": "shared secret", "key_size": len(value) * 4,
                **({"key_algorithm": table[alg.upper()]} if alg.upper() in table else {}),
                "description": (f"ASP.NET machineKey {name} written in the file ({len(value) * 4} "
                                f"bits{', ' + alg_attr + ' ' + alg if alg else ''}): whoever "
                                f"reads the file can forge or decrypt what the key protects. "
                                f"Not a quantum finding; rotate it if the file was exposed."),
            })
    for number, line in enumerate(lines, 1):
        if _FROM_ELSEWHERE.search(line):
            continue
        for kind, pattern in _FRAMEWORK:
            m = pattern.match(line)
            if not m:
                continue
            value = m.group("v") or (m.groupdict().get("v2") or "")
            out.append({
                "line": number, "type": kind, "key_material": "shared secret",
                "description": (f"{kind} written in the file ({len(value)} characters): the "
                                f"framework's signing secret, held by whoever reads the file. "
                                f"Not a quantum finding; rotate it if the file was exposed."),
            })
            break
    return out
