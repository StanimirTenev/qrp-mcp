"""Security settings of configuration files read by their own grammar, and the ones that are not
decoded (row 1021).

A file could count as read although nothing in it was understood and nothing said so: WEP and TKIP in
wpa_supplicant.conf, `createUser ... MD5 ... DES` in snmpd.conf, LANMAN and NTLMv1 in smb.conf,
`SSLCIPH(TRIPLE_DES_SHA_US)` in an MQSC script. `scan` gives

  * a row for each algorithm such a setting stands for, by the tool's own documentation;
  * a protocol row (SMB 1, SSL 3.0);
  * (line, setting) for each recognised security setting whose value is not decoded -- one of these
    grammars, or any key that names a cipher, a signature, digest, MAC, key-exchange or encryption
    algorithm. It goes to `examined_partly` as `setting_not_decoded`, unless the line has a row.

Passphrases and WEP keys are left out of the excerpts.

Sources (read 29.12.2026):
  wpa_supplicant.conf (hostap, examples/wpa_supplicant.conf): "TKIP = Temporal Key Integrity
    Protocol", "WEP104 = WEP (Wired Equivalent Privacy) with 104-bit key", "wep_key0..3: Static WEP
    key"; the key_mgmt list. WEP and TKIP encrypt with RC4 (IEEE 802.11); OWE is Diffie-Hellman
    over an elliptic-curve group by default (RFC 8110).
  snmpd.conf(5): "createUser [-e ENGINEID] username (MD5|SHA|SHA-512|SHA-384|SHA-256|SHA-224)
    authpassphrase [DES|AES] [privpassphrase]"; the usmUser protocols' OIDs: RFC 3414, 3826, 7860.
  smb.conf(5): "ntlmv1-permitted (alias yes) - Allow NTLMv1 and above for all clients", `lanman
    auth`, `client NTLMv2 auth`; the hashes from samba libcli/auth/smbencrypt.c: E_md4hash,
    E_deshash ("DES forward-only Hash"), SMBOWFencrypt ("Does the des encryption").
  IBM MQ 9.3, "Deprecated CipherSpecs": the SSL 3.0 table's encryption and data-integrity columns.
    It names no key exchange, so none is reported.
"""

from __future__ import annotations

import re
from typing import Any

from .components import MAC_OR_KDF_NOTE

REASON = "setting_not_decoded"  # its meaning is in certificates.UNPARSED_REASONS

_WIFI = re.compile(r"^\s*(?:network=\{|(?:wpa_pairwise|rsn_pairwise|wpa_key_mgmt|wep_key[0-3]|wep_default_key)\s*=)")
_WIFI_SETTING = re.compile(r"^\s*(pairwise|group|group_cipher|wpa_pairwise|rsn_pairwise|key_mgmt|wpa_key_mgmt|wep_key[0-3])\s*=\s*([^#]*)")
_WIFI_KNOWN = frozenset("CCMP CCMP-256 GCMP GCMP-256 NONE WPA-PSK WPA-NONE FT-PSK WPA-PSK-SHA256 WPA-PSK-SHA384 FT-PSK-SHA384".split())
_SNMP = re.compile(r"^\s*(?:createUser\s+(.+)|def(Auth|Priv)Type\s+(\S+)|usmUser\s+(.+))$")
_WORD = re.compile(r'"[^"]*"|\S+')
_USM = re.compile(r"(?<![\d.])\.?1\.3\.6\.1\.6\.3\.10\.1\.([12])\.(\d+)(?![\d.])")
_USM_AUTH = {"1": "NONE", "2": "MD5", "3": "SHA", "4": "SHA-224", "5": "SHA-256", "6": "SHA-384", "7": "SHA-512"}
_USM_PRIV = {"1": "NONE", "2": "DES", "4": "AES"}
_AUTH = {"MD5": "MD5", "SHA": "SHA1", "SHA1": "SHA1", "SHA-1": "SHA1", "SHA-224": "SHA224", "SHA224": "SHA224",
         **{n: None for n in ("NONE", "SHA-256", "SHA256", "SHA-384", "SHA384", "SHA-512", "SHA512")}}
_PRIV = {"DES": "DES", "3DES": "3DES", **{n: None for n in ("NONE", "AES", "AES-128", "AES128", "AES-192", "AES192", "AES-256", "AES256")}}
_SMB_GLOBAL = re.compile(r"^\s*\[global\]\s*$", re.IGNORECASE)
_SMB_SETTING = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 ]*?)\s*=\s*([^#;]*)")
_YES, _NO = frozenset({"yes", "true", "1", "on"}), frozenset({"no", "false", "0", "off"})
_SMB1 = frozenset({"NT1", "LANMAN2", "LANMAN1", "CORE", "COREPLUS"})
_CHANNEL = re.compile(r"\bSSLCIPH\s*\(\s*'?([^')\s]+)'?\s*\)", re.IGNORECASE)
_MQ_SSL3 = {
    "AES_SHA_US": ("SHA1",), "DES_SHA_EXPORT": ("DES", "SHA1"), "DES_SHA_EXPORT1024": ("DES", "SHA1"),
    "FIPS_WITH_DES_CBC_SHA": ("DES", "SHA1"), "FIPS_WITH_3DES_EDE_CBC_SHA": ("3DES", "SHA1"), "NULL_MD5": ("MD5",),
    "NULL_SHA": ("SHA1",), "RC2_MD5_EXPORT": ("RC2", "MD5"), "RC4_MD5_EXPORT": ("RC4", "MD5"), "RC4_MD5_US": ("RC4", "MD5"),
    "RC4_SHA_US": ("RC4", "SHA1"), "RC4_56_SHA_EXPORT1024": ("RC4", "SHA1"), "TRIPLE_DES_SHA_US": ("3DES", "SHA1"),
}
# sshd(8) of OpenSSH 7.3p1: "Protocol 1 public keys consist of the following space-separated
# fields: options, bits, exponent, modulus, comment"; known_hosts has the host names first. RSA only.
_SSH1 = re.compile(r"(?:^|\s)([0-9]{3,5}) ([0-9]{1,10}) ([0-9]{90,})(?=\s|$)")
# Any other file: a key that names what an algorithm is chosen for, and one value.
_ANY = re.compile(r"^\s*(?:[-*]\s+)?[\"']?([\w.-]*?(?:cipher[-_]?(?:suites?|specs?|list|s)?|"
                  r"(?:encryption|signature|signing|digest|hash|mac|key[-_]?exchange)[-_]?alg(?:orithm)?s?))[\"']?"
                  r"\s*(?:[:=]\s*|\s)[\"']?([A-Za-z][\w.:+!@/-]*)[\"']?\s*[,;]?\s*(?:#.*)?$", re.IGNORECASE)
_STRONG = re.compile(r"(?:tls|aes|rijndael|camellia|aria|sm4|seed|x?chacha|poly|gcm|ccm|cbc|ctr|cfb|ofb|ecb|xts|siv|gmac|cmac|umac|"
                     r"hmac|mac|etm|openssh|com|sha|blake|bcrypt|scrypt|argon|pbkdf|none|null|no|yes|true|false|on|off)?[\d]*[a-z]?",
                     re.IGNORECASE)


def _strong(value: str) -> bool:
    """Every part of the value is a symmetric cipher, a mode, a current hash or a switch."""
    return all(_STRONG.fullmatch(part) for part in re.split(r"[\W_]+", value))


def scan(lines: list[str], suffix: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[tuple[int, str]]]:
    """(algorithm rows, protocol rows, settings not decoded)."""
    rows: list[dict[str, Any]] = []
    protocols: list[dict[str, Any]] = []
    unread: list[tuple[int, str]] = []
    wifi = any(_WIFI.match(line) for line in lines)
    smb = any(_SMB_GLOBAL.match(line) for line in lines)

    def add(number: int, family: str, said: str, excerpt: str) -> None:
        if not any(r["line"] == number and r["algorithm"] == family for r in rows):
            rows.append({"line": number, "algorithm": family, "excerpt": excerpt.strip()[:200], "evidence_kind": "declaration", "description": said})

    def version(number: int, protocol: str, name: str, setting: str, excerpt: str) -> None:
        protocols.append({"line": number, "excerpt": excerpt.strip()[:200], "protocol": protocol, "version": name, "basis": "configured_switch",
                          "setting": setting, "deprecated": True, "description": f"{setting} allows {name}"})

    def snmp(number: int, table: dict[str, str | None], name: str, setting: str, use: str, excerpt: str) -> None:
        if name.upper() not in table:
            unread.append((number, setting))
        elif table[name.upper()]:
            add(number, table[name.upper()], f"{table[name.upper()]} {use} ({setting})", excerpt)

    for number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or text.startswith(("#", ";", "//", "<!--")) or suffix == ".mqsc" and text.startswith("*"):
            continue
        if (m := _SSH1.search(line)) and len(m.group(3)) <= 4300 and abs(int(m.group(3)).bit_length() - int(m.group(1))) <= 1:
            rows.append({"line": number, "algorithm": "RSA", "excerpt": line.strip()[:200], "evidence_kind": "declaration",
                         "description": f"RSA in an SSH protocol 1 public key of {m.group(1)} bits", "key_size": int(m.group(1))})
            continue
        if wifi and (m := _WIFI_SETTING.match(line)):
            key, value = m.group(1), m.group(2).strip()
            if key.startswith("wep_key"):
                if value:
                    add(number, "RC4", f"RC4 in WEP (a static key, {key})", f"{key}=...")
                continue
            for name in value.split():
                if name.startswith("WEP") or name == "TKIP":
                    add(number, "RC4", f"RC4 in {'TKIP' if name == 'TKIP' else 'WEP'} ({key})", line)
                elif name == "OWE":
                    add(number, "ECDH", f"ECDH in Opportunistic Wireless Encryption ({key} OWE, RFC 8110)", line)
                elif name not in _WIFI_KNOWN and (number, key) not in unread:
                    unread.append((number, key))
            continue
        if m := _SNMP.match(line):
            words = _WORD.findall(m.group(1) or "")
            if words[:1] == ["-e"]:
                words = words[2:]
            mac, cipher = f"in HMAC, SNMPv3 authentication; {MAC_OR_KDF_NOTE}", "as SNMPv3 privacy protocol"
            if m.group(1) and len(words) >= 3:
                excerpt = " ".join(["createUser", *("..." if i in (2, 4) else w for i, w in enumerate(words))])
                snmp(number, _AUTH, words[1], "createUser authentication", mac, excerpt)
                if len(words) > 3:
                    snmp(number, _PRIV, words[3], "createUser privacy", cipher, excerpt)
            elif m.group(2):
                snmp(number, _AUTH if m.group(2) == "Auth" else _PRIV, m.group(3), f"def{m.group(2)}Type", mac if m.group(2) == "Auth" else cipher, line)
            elif m.group(4):
                for part, oid in _USM.findall(m.group(4)):
                    snmp(number, _AUTH if part == "1" else _PRIV, (_USM_AUTH if part == "1" else _USM_PRIV).get(oid, "?"),
                         "usmUser authentication" if part == "1" else "usmUser privacy", mac if part == "1" else cipher, "usmUser ...")
            continue
        if smb and (m := _SMB_SETTING.match(line)):
            key, value = " ".join(m.group(1).lower().split()), m.group(2).strip()
            low = value.lower()
            if key in ("lanman auth", "client lanman auth"):
                if low in _YES:
                    add(number, "DES", f"DES in the LANMAN password hash and response ({key})", line)
            elif key in ("ntlm auth", "client ntlmv2 auth"):
                v1 = low in _YES | {"ntlmv1-permitted", "mschapv2-and-ntlmv2-only"} if key == "ntlm auth" else low in _NO
                if v1:
                    said = "MS-CHAPv2" if low.startswith("mschapv2") else "NTLMv1"
                    add(number, "DES", f"DES in the {said} response ({key} = {low})", line)
                    add(number, "MD4", f"MD4 as the NT password hash of {said} ({key} = {low})", line)
                elif low not in _YES | _NO | {"ntlmv2-only", "disabled"}:
                    unread.append((number, key))
            elif key in ("server min protocol", "client min protocol", "min protocol", "server max protocol", "client max protocol", "max protocol", "protocol"):
                if value.upper() in _SMB1:
                    version(number, "smb", "SMB 1", f"{key} = {value.upper()}", line)
                elif not re.match(r"(?i)SMB[23]|default\Z", value):
                    unread.append((number, key))
            elif key == "kerberos encryption types" and low != "strong":
                unread.append((number, key))
            continue
        if suffix == ".mqsc":
            if m := _CHANNEL.search(line):
                name = m.group(1).upper()
                for family in _MQ_SSL3.get(name, ()):
                    add(number, family, f"{family} named by the IBM MQ CipherSpec {name}", line)
                if name in _MQ_SSL3:
                    version(number, "tls", "SSLv3", f"SSLCIPH({name})", line)
                elif not re.match(r"TLS_(?:AES|CHACHA20)_", name):
                    unread.append((number, "SSLCIPH"))
            continue
        if (m := _ANY.match(line)) and not _strong(m.group(2)):
            unread.append((number, m.group(1)))
    return rows, protocols, unread
