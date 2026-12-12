"""Energy and OT protocol security profiles (batch 0.58.0, ZA-OPRAVYANE rows 791, 792, 793).

On ten public energy repositories (libiec61850, lib60870, opendnp3, GuruxDLMS.c,
Gurux.DLMS.Python, EVerest, ecog-io/iso15118, citrineos-core, the EPRI IEEE 2030.5 client,
openleadr-python) 0.57.0's `evidence.protocols` held TLS versions only: a protocol's own
security profile -- which fixes the algorithms -- was never named.

Each profile is a protocols row (`protocol` is the protocol's name, `profile` the profile,
`profile_algorithms` what the profile fixes, `profile_source` where that list comes from). In
the CBOM it is a protocol of type `other`, because CycloneDX 1.6 and 1.7 have no type for
these protocols. Where the profile is recognised but its algorithms are in a paid
specification, `profile_algorithms` is null and the row says so; nothing is filled in from
memory. What each profile fixes, and the source:

* DLMS/COSEM security suites (GuruxDLMS.c development/include/enums.h:157-172, read
  11.12.2026): suite 0 AES-GCM-128 and AES-128 key wrap; suite 1 AES-GCM-128, ECDSA P-256,
  ECDH P-256, SHA-256, AES-128 key wrap; suite 2 AES-GCM-256, ECDSA P-384, ECDH P-384,
  SHA-384, AES-256 key wrap. Spelled `DLMS_SECURITY_SUITE_V0..V2` (C) and
  `SecuritySuite.SUITE_0..2` / `SecuritySuite.Suite0..2` (Gurux Python, Java, C#), read only in
  a file that names DLMS or Gurux. Suites 1 and 2 also give the ECDSA and ECDH rows of their
  curve: an assignment, a `case` label or the enum's own definition is a declaration; any other
  mention (a comparison) a reference.
* OCPP security profiles (Open Charge Alliance, OCPP Security Operations Guide, January 2026):
  1 HTTP Basic authentication without TLS, 2 TLS with Basic authentication, 3 TLS with client
  certificates. 0 is no OCPP profile; libocpp (EVerest, connectivity_manager.cpp) reads it as
  "insecure security profile 0 without authentication". 0 and 1 are `tls_not_established`.
  Read where a `SecurityProfile` / `security_profile` / `securityProfile` key is given a literal
  value (not compared) in a file that names OCPP or sits under a path that does.
* ISO 15118 (CharIN, Implementation guide for TLS with ISO 15118, 18.04.2026), by the message
  namespace a stack offers: -2 (`urn:iso:15118:2:2013:MsgDef`, `...:2:2010:...`) TLS 1.2 with
  TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256 / TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 and secp256r1
  ECDSA; -20 (`urn:iso:std:iso:15118:-20:...`) TLS 1.3 with mutual authentication,
  ecdsa_secp521r1_sha512 and Ed448.
* IEEE 2030.5 by its namespace `urn:ieee:std:2030.5:ns`: the cipher suite
  TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 (EPRI IEEE-2030.5-Client cipher_suite.md: "The 2030.5
  protocol requires the cipher suite TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"). The curve is not
  stated there and is not given here.
* Modbus/TCP Security by its role OID 1.3.6.1.4.1.50316.802.1 (Modbus Organization,
  MODBUS/TCP Security Protocol Specification, 2021): TLS 1.2 or later; R-39 requires an RSA key
  exchange suite.
* IEC 62351-3 (TLS for the TCP profiles of IEC 61850 and IEC 60870-5-104) by the
  mz-automation entry points that build a TLS connection under it: `IedServer_createWithTlsSupport`,
  `IedConnection_createWithTlsSupport`, `CS104_Connection_createSecure`,
  `CS104_Slave_createSecure`. Its cipher-suite tables are in the paid standard:
  `profile_algorithms` null.
* IEC 62351-6 (GOOSE and sampled values) in SCL files, below.

Not recognised: DNP3 Secure Authentication. No open-source SAv5 code was found (opendnp3 has
none; its only words for it are a task priority and a code-generator field), and its methods
are in IEEE 1815-2012, which is withdrawn and paid.

Row 792, SCL (IEC 61850-6: .icd .cid .scd .iid .ssd .sed) and the DNP3 device profile XML
(`DNP3DeviceProfileDocument`) are read as configuration. In SCL (schema 2007B4, SCL_IED.xsd):
`GSEControl/@securityEnable` and `SampledValueControl/@securityEnable` are None, Signature or
SignatureAndEncryption with the default None; `AccessPoint/GOOSESecurity` and `SMVSecurity`
name the certificate; `McSecurity` has `signature` and `encryption`. A control block whose
securityEnable is None, or absent (the schema's default), is a row saying its messages carry no
IEC 62351-6 protection. The device profile's own security section is not interpreted: its
schema was not read.

Row 793: a line naming the ISO 15118-20 profile followed, within the same branch, by a P-256
curve is a mismatch row: -20 fixes secp521r1 and Ed448. The window is the next 12 lines, ended
early by a line naming ISO 15118-2. The name may be in a comment -- the author's own statement
of what the lines are for (`EC_CURVE=prime256v1  # TODO Check correct version for ISO
15118-20`); a line that names both parts, or the curves -20 fixes, anchors nothing. One row per
curve line. This is a reading of nearby lines, not of the program's flow.
"""

from __future__ import annotations

import re
from typing import Any

# --- what each profile fixes ---------------------------------------------------------------
DLMS_SUITES: dict[int, dict[str, Any]] = {
    0: {"algorithms": ["AES-GCM-128", "AES-128 key wrap"], "asymmetric": []},
    1: {"algorithms": ["AES-GCM-128", "ECDSA P-256", "ECDH P-256", "SHA-256",
                       "AES-128 key wrap"],
        "asymmetric": [("ECDSA", "P-256"), ("ECDH", "P-256")]},
    2: {"algorithms": ["AES-GCM-256", "ECDSA P-384", "ECDH P-384", "SHA-384",
                       "AES-256 key wrap"],
        "asymmetric": [("ECDSA", "P-384"), ("ECDH", "P-384")]},
}
DLMS_SOURCE = "GuruxDLMS.c development/include/enums.h:157-172 (DLMS_SECURITY_SUITE)"
OCPP_SOURCE = "Open Charge Alliance, OCPP Security Operations Guide (January 2026)"
OCPP_PROFILES = {
    0: ("no OCPP security profile: no authentication and no TLS (libocpp, EVerest)", False),
    1: ("HTTP Basic authentication without TLS", False),
    2: ("TLS with HTTP Basic authentication", True),
    3: ("TLS with client certificates (mutual TLS)", True),
}
CHARIN_SOURCE = "CharIN, Implementation guide for TLS with ISO 15118 (18.04.2026)"
ISO15118 = {
    "ISO 15118-2": ["TLS 1.2", "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
                    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDSA secp256r1"],
    "ISO 15118-20": ["TLS 1.3", "mutual authentication", "ECDSA secp521r1 (ecdsa_secp521r1_sha512)",
                     "Ed448"],
}
IEEE2030_5 = (["TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"],
              "EPRI IEEE-2030.5-Client cipher_suite.md")
MODBUS = (["TLS 1.2 or later", "RSA key exchange suite required (R-39)"],
          "Modbus Organization, MODBUS/TCP Security Protocol Specification (2021)")
NOT_PUBLIC = "not stated in a public source this scan read (the standard is paid)"

# --- spellings -------------------------------------------------------------------------------
_DLMS_SUITE = re.compile(r"\b(?:DLMS_SECURITY_SUITE_V|SecuritySuite\.(?:SUITE_|Suite))([0-2])\b")
_DLMS_FILE = re.compile(rb"(?i)dlms|gurux")
_OCPP_PROFILE_DECL = re.compile(
    r"""(?<!\w)["']?(?:SecurityProfile|security_profile|securityProfile|SECURITY_PROFILE)["']?"""
    r"""\s*(?<![=!<>])(?::|=(?!=))\s*["']?([0-3])\b["']?(?!\.\d)""")
_OCPP_FILE = re.compile(rb"(?i)ocpp")
_ISO15118 = re.compile(r"urn:iso:15118:2:20(?:10|13):MsgDef|urn:iso:std:iso:15118:-20:\w+")
_IEEE2030_5 = re.compile(r"urn:ieee:std:2030\.5:ns")
_MODBUS_OID = re.compile(r"1\.3\.6\.1\.4\.1\.50316\.802\.1\b|"
                         r"\{\s*1\s*,\s*3\s*,\s*6\s*,\s*1\s*,\s*4\s*,\s*1\s*,\s*50316\s*,\s*802\s*,"
                         r"\s*1\s*\}")
_IEC62351_3 = re.compile(r"\b(?:IedServer_createWithTlsSupport|IedConnection_createWithTlsSupport|"
                         r"CS104_Connection_createSecure|CS104_Slave_createSecure)\s*\(")
_ISO20_MARK = re.compile(r"(?i)15118[-_:]?-?20\b|iso15118_20\b|\bISO_?20\b|iso-20\b")
_ISO2_MARK = re.compile(r"(?i)15118[-_:]?-?2\b|iso15118_2\b|\bISO_?2\b|iso-2\b")
_ISO20_CURVES = re.compile(r"(?i)secp521r1|\bP-521\b|ed448")
_P256 = re.compile(r"(?i)\b(?:prime256v1|secp256r1|P-256|nistp256)\b")

BYTES = (b"SECURITY_SUITE", b"SecuritySuite", b"ecurityProfile", b"ecurity_profile",
         b"SECURITY_PROFILE", b"urn:iso", b"urn:ieee:std:2030.5", b"50316", b"WithTlsSupport",
         b"_createSecure", b"15118")

_SKIP_START = ("//", "/*", "*", "#", "--", ";", "<!--")


def _comment(stripped: str) -> bool:
    return stripped.startswith(_SKIP_START) and not stripped.startswith(("#define", "#if"))


def _row(protocol: str, profile: str, algorithms: list[str] | None, source: str | None,
         said: str, number: int, line: str, **extra: Any) -> dict[str, Any]:
    return {"protocol": protocol, "version": None, "basis": "protocol_profile",
            "deprecated": False, "profile": profile, "profile_algorithms": algorithms,
            "profile_source": source, "description": said, "line": number,
            "excerpt": line.strip()[:200], **extra}


def _declared(line: str, start: int) -> bool:
    before = line[:start].rstrip()
    return (before.endswith("=") and not before.endswith(("==", "!=", "<=", ">="))
            or line.lstrip().startswith("case ") or before.endswith("("))


def scan(rel_path: str, raw: bytes, lines: list[str]) -> tuple[list[dict[str, Any]],
                                                                 list[dict[str, Any]]]:
    """(protocol rows, source rows) of the energy protocol profiles in one file."""
    protocols: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    dlms = bool(_DLMS_FILE.search(raw))
    ocpp = bool(_OCPP_FILE.search(raw)) or "ocpp" in rel_path.lower()
    block = False
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if block:
            block = "*/" not in stripped
            continue
        if stripped.startswith("/*") and "*/" not in stripped:
            block = True
            continue
        if not stripped or _comment(stripped):
            continue
        if dlms:
            for m in _DLMS_SUITE.finditer(line):
                suite = int(m.group(1))
                info = DLMS_SUITES[suite]
                defined = bool(re.match(rf"\s*DLMS_SECURITY_SUITE_V{suite}\s*=\s*{suite}\b",
                                        line[m.start():]))
                kind = "declaration" if defined or _declared(line, m.start()) else "reference"
                protocols.append(_row(
                    "dlms", f"DLMS/COSEM security suite {suite}", info["algorithms"],
                    DLMS_SOURCE,
                    f"DLMS/COSEM security suite {suite} ({', '.join(info['algorithms'])})"
                    + (" is set here." if kind == "declaration" else " is named here."),
                    number, line, security_suite=suite, profile_basis=kind))
                for family, curve in info["asymmetric"]:
                    sources.append({
                        "line": number, "algorithm": family, "curve": curve,
                        "key_size": int(curve[2:]),
                        "description": f"{family} {curve} fixed by DLMS/COSEM security suite "
                                       f"{suite}", "excerpt": stripped[:200],
                        "evidence_kind": kind})
        if ocpp:
            m = _OCPP_PROFILE_DECL.search(line)
            if m:
                value = int(m.group(1))
                said, tls = OCPP_PROFILES[value]
                protocols.append(_row(
                    "ocpp", f"OCPP security profile {value}", None if tls else [],
                    OCPP_SOURCE if value else "libocpp (EVerest) connectivity_manager.cpp",
                    f"OCPP security profile {value}: {said}."
                    + ("" if tls else " The connection to the charging station has no "
                                      "transport encryption.")
                    + (" Which TLS suites and keys are used is not fixed by the profile."
                       if tls else ""),
                    number, line, security_profile=value,
                    **({} if tls else {"tls_not_established": True})))
        for m in _ISO15118.finditer(line):
            profile = "ISO 15118-20" if ":-20:" in m.group(0) else "ISO 15118-2"
            protocols.append(_row(
                "iso15118", profile, ISO15118[profile], CHARIN_SOURCE,
                f"{profile} is offered here ({m.group(0)}); it fixes "
                f"{', '.join(ISO15118[profile])}.", number, line))
        if _IEEE2030_5.search(line):
            protocols.append(_row(
                "ieee2030.5", "IEEE 2030.5", IEEE2030_5[0], IEEE2030_5[1],
                "IEEE 2030.5 (its namespace) is spoken here; the protocol requires "
                "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8. The curve is not stated in that source.",
                number, line))
        if _MODBUS_OID.search(line):
            protocols.append(_row(
                "modbus", "Modbus/TCP Security", MODBUS[0], MODBUS[1],
                "The Modbus/TCP Security role OID is read here: TLS 1.2 or later, with an RSA "
                "key exchange suite required by the specification (R-39).", number, line))
        if _IEC62351_3.search(line):
            protocols.append(_row(
                "iec62351", "IEC 62351-3", None, None,
                f"A TLS connection under IEC 62351-3 is built here; the algorithms of the "
                f"profile are {NOT_PUBLIC}.", number, line))
    protocols.extend(_iso20_mismatch(lines))
    return protocols, sources


def _iso20_mismatch(lines: list[str]) -> list[dict[str, Any]]:
    """Row 793: P-256 named in the branch of the file that names ISO 15118-20."""
    out = []
    flagged: set[int] = set()
    for number, line in enumerate(lines, 1):
        # A line naming both parts, or naming the curves -20 fixes, says which is which and is
        # no anchor (`a prime256v1 (ISO 15118-2) and a secp521r1 (ISO 15118-20) leaf`).
        if (not _ISO20_MARK.search(line) or _ISO2_MARK.search(line)
                or _ISO20_CURVES.search(line)):
            continue
        for later in range(number, min(number + 12, len(lines)) + 1):
            text = lines[later - 1]
            if later > number and _ISO2_MARK.search(text) and not _ISO20_MARK.search(text):
                break
            # The curve must be set in code: a comment line, or a line that also names -2 or the
            # curves -20 fixes, says which is which.
            code = "" if text.lstrip().startswith(("#", "//", "/*", "*")) else text.split("#", 1)[0]
            if _ISO2_MARK.search(code) or _ISO20_CURVES.search(code):
                code = ""
            curve = _P256.search(code)
            if curve and later in flagged:
                break
            if curve:
                flagged.add(later)
                out.append(_row(
                    "iso15118", "ISO 15118-20", ISO15118["ISO 15118-20"], CHARIN_SOURCE,
                    f"{curve.group(0)} is set for ISO 15118-20 here (named at line {number}); "
                    f"the profile fixes ECDSA secp521r1 and Ed448, not P-256.",
                    later, text, profile_mismatch=True, profile_named_at=number))
                break
    return out


# --- row 792: SCL and the DNP3 device profile -----------------------------------------------
SCL_EXTENSIONS = {".icd", ".cid", ".scd", ".iid", ".ssd", ".sed"}
SCL_MARKER = b"<SCL"
DNP3_PROFILE_MARKER = b"DNP3DeviceProfileDocument"
_SCL_CONTROL = re.compile(r"<(GSEControl|SampledValueControl)\b([^>]*)>")
_SCL_ATTR = re.compile(r'\b(name|securityEnable)\s*=\s*"([^"]*)"')
_SCL_CERT = re.compile(r"<(GOOSESecurity|SMVSecurity)\b")
_SCL_MC = re.compile(r"<McSecurity\b([^>]*)")
_KIND = {"GSEControl": "GOOSE", "SampledValueControl": "sampled values"}
SCL_SOURCE = "IEC 61850-6 SCL schema 2007B4 (SCL_IED.xsd)"


def is_scl(suffix: str, head: bytes) -> bool:
    return suffix in SCL_EXTENSIONS and SCL_MARKER in head


def scan_scl(lines: list[str]) -> list[dict[str, Any]]:
    """The IEC 62351-6 settings of the GOOSE and sampled-value control blocks of an SCL file.
    An element's attributes may run over several lines; the row is at the element's start."""
    out: list[dict[str, Any]] = []
    text = "\n".join(lines)

    def at(pos: int) -> tuple[int, str]:
        number = text.count("\n", 0, pos) + 1
        return number, lines[number - 1]

    for m in _SCL_CONTROL.finditer(text):
        attrs = dict(_SCL_ATTR.findall(m.group(2)))
        setting = attrs.get("securityEnable")
        value = setting or "None"
        kind = _KIND[m.group(1)]
        name = attrs.get("name", "?")
        protected = value != "None"
        out.append(_row(
            "iec61850", "IEC 62351-6", None, SCL_SOURCE,
            (f"{kind} control block {name}: securityEnable {value}"
             + ("" if setting else " (absent; the schema's default)")
             + (" -- its messages carry IEC 62351-6 protection; the MAC algorithm is "
                + NOT_PUBLIC + "." if protected else
                " -- its messages carry no IEC 62351-6 authentication or encryption.")),
            *at(m.start()), security_enable=value,
            **({} if setting else {"default_applied": True}),
            **({} if protected else {"protection_off": True})))
    for m in _SCL_CERT.finditer(text):
        out.append(_row(
            "iec61850", "IEC 62351-6", None, SCL_SOURCE,
            f"{m.group(1)}: the certificate that protects "
            f"{'GOOSE' if m.group(1) == 'GOOSESecurity' else 'sampled values'} is named "
            f"here; its algorithm is in the certificate, not in this file.", *at(m.start())))
    for m in _SCL_MC.finditer(text):
        attrs = dict(re.findall(r'\b(signature|encryption)\s*=\s*"([^"]*)"', m.group(1)))
        out.append(_row(
            "iec61850", "IEC 62351-6", None, SCL_SOURCE,
            f"McSecurity: signature {attrs.get('signature', 'false')}, encryption "
            f"{attrs.get('encryption', 'false')} (the schema's default for each is false).",
            *at(m.start())))
    out.sort(key=lambda r: r["line"])
    return out
