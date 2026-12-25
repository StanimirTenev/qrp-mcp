"""The algorithms a named protocol policy or profile fixes (batch 0.62.0, ZA-OPRAVYANE row 1012).

Until 0.61.1 a policy such as OPC UA `Basic128Rsa15` was a protocol component of the CBOM with
no link to its algorithms, so a reader asking what the interface uses got an empty list. The
tables here say which algorithms the policy fixes, each from the source named beside its table;
`cyclonedx.build` writes the links. Nothing here is a finding: the scan result does not change.

Links exist only for a name whose source fixes the algorithms:

* OPC UA SecurityPolicies: `opcua.UNITS` (the OPC Foundation profile database);
* AWS ELB TLS policies: `aws_tls.SUITES` (AWS's "Ciphers by policy" tables);
* DLMS/COSEM security suites, ISO 15118-2 and -20, IEEE 2030.5: `ENERGY` below, the lists
  `energy.py` already carries as `profile_algorithms`, with their sources.

A TLS version, a listener, an OCPP profile, Modbus/TCP Security ("an RSA key exchange suite",
without naming one) and IEC 62351 (paid tables) fix no algorithm in a source read here.

What a cipher suite's name says is read by the RFC that defines it: RFC 5246 section 7.4.7.1
(static RSA is RSAES-PKCS1-v1_5) and appendix C, RFC 5289 (the _SHA256 and _SHA384 suites), RFC
7251 (AES-CCM-8), RFC 8446 appendix B.4 (TLS 1.3: an AEAD and the HKDF hash).

`crates/qrpscan/rules/implied.json` is these tables for the Rust core, written by
`crates/qrpscan/tools/export_implied.py`; a test holds the two together.
"""

from __future__ import annotations

import json
import re
from typing import Any

from . import aws_tls, energy, opcua

# Component name -> the CycloneDX fields. Names follow the patterns of the CycloneDX
# cryptography registry (cryptography-defs.json) where it has one. `family` is this scanner's
# name of the public-key family, so a reader can join the component to the inventory.
_AES = {f"AES-{bits}-{mode}": {"primitive": primitive, "parameterSetIdentifier": str(bits),
                               "mode": mode.lower()}
        for bits in (128, 256)
        for mode, primitive in (("CBC", "block-cipher"), ("CTR", "block-cipher"), ("GCM", "ae"))}
ALGORITHMS: dict[str, dict[str, str]] = {
    "RSA-PKCS1-1.5-SHA-1": {"primitive": "signature", "padding": "pkcs1v15", "family": "RSA"},
    "RSA-PKCS1-1.5-SHA-256": {"primitive": "signature", "padding": "pkcs1v15", "family": "RSA"},
    "RSA-PSS-SHA-256": {"primitive": "signature", "family": "RSA"},
    "RSA-PKCS1-1.5": {"primitive": "pke", "padding": "pkcs1v15", "family": "RSA"},
    "RSA-OAEP-SHA-1-MGF1-SHA-1": {"primitive": "pke", "padding": "oaep", "family": "RSA"},
    "RSA-OAEP-SHA-256-MGF1-SHA-256": {"primitive": "pke", "padding": "oaep", "family": "RSA"},
    "ECDSA": {"primitive": "signature", "family": "ECDSA"},
    "ECDSA-SHA-256": {"primitive": "signature", "family": "ECDSA"},
    "ECDSA-SHA-384": {"primitive": "signature", "family": "ECDSA"},
    **{f"ECDSA-{curve}": {"primitive": "signature", "curve": curve.split("-SHA")[0],
                          "family": "ECDSA"}
       for curve in ("secp256r1", "secp384r1", "secp521r1-SHA-512")},
    "Ed25519": {"primitive": "signature", "curve": "Ed25519", "family": "Ed25519"},
    "Ed448": {"primitive": "signature", "curve": "Ed448", "family": "Ed448"},
    "ECDH": {"primitive": "key-agree", "family": "ECDH"},
    "ECDHE": {"primitive": "key-agree", "family": "ECDH"},
    **{f"{kind}-{curve}": {"primitive": "key-agree", "curve": curve, "family": "ECDH"}
       for kind, curves in (("ECDH", ("secp256r1", "secp384r1")),
                            ("ECDHE", ("secp256r1", "secp384r1", "brainpoolP256r1",
                                       "brainpoolP384r1")))
       for curve in curves},
    "X25519": {"primitive": "key-agree", "curve": "Curve25519", "family": "X25519"},
    "X448": {"primitive": "key-agree", "curve": "Curve448", "family": "X448"},
    "FFDHE": {"primitive": "key-agree", "family": "DH"},
    # The hybrid TLS groups (draft-ietf-tls-ecdhe-mlkem): one key encapsulation.
    "X25519MLKEM768": {"primitive": "kem", "family": "X25519 + ML-KEM"},
    "SecP256r1MLKEM768": {"primitive": "kem", "family": "ECDH + ML-KEM"},
    "SecP384r1MLKEM1024": {"primitive": "kem", "family": "ECDH + ML-KEM"},
    **_AES,
    "AES-128-CCM-8": {"primitive": "ae", "parameterSetIdentifier": "128", "mode": "ccm"},
    "AES-128-KW": {"primitive": "block-cipher", "parameterSetIdentifier": "128", "mode": "other"},
    "AES-256-KW": {"primitive": "block-cipher", "parameterSetIdentifier": "256", "mode": "other"},
    "ChaCha20-Poly1305": {"primitive": "ae"},
    "Poly1305": {"primitive": "mac"},
    "HMAC-SHA-1": {"primitive": "mac"},
    "HMAC-SHA-256": {"primitive": "mac"},
    "HMAC-SHA-384": {"primitive": "mac"},
    "HKDF-SHA-256": {"primitive": "kdf"},
    "HKDF-SHA-384": {"primitive": "kdf"},
    "P-SHA-1": {"primitive": "kdf"},
    "P-SHA-256": {"primitive": "kdf"},
    "SHA-1": {"primitive": "hash", "parameterSetIdentifier": "160"},
    "SHA-256": {"primitive": "hash", "parameterSetIdentifier": "256"},
    "SHA-384": {"primitive": "hash", "parameterSetIdentifier": "384"},
    "SHA-512": {"primitive": "hash", "parameterSetIdentifier": "512"},
}

# The same algorithm as a component the scan's own evidence makes: where the document holds that
# component, the link goes to it and no implied one is written.
HELD = {"Ed25519": "crypto:ed25519", "Ed448": "crypto:ed448", "X25519": "crypto:x25519",
        "X448": "crypto:x448", "SHA-1": "crypto:sha1", "ECDSA": "crypto:ecdsa",
        "ECDH": "crypto:ecdh", "ECDHE": "crypto:ecdh",
        "ECDSA-secp256r1": "crypto:ecdsa-p-256", "ECDSA-secp384r1": "crypto:ecdsa-p-384",
        "ECDH-secp256r1": "crypto:ecdh-p-256", "ECDH-secp384r1": "crypto:ecdh-p-384",
        "X25519MLKEM768": "hybrid:x25519mlkem768",
        "SecP256r1MLKEM768": "hybrid:secp256r1mlkem768",
        "SecP384r1MLKEM1024": "hybrid:secp384r1mlkem1024"}

# --- OPC UA: a conformance unit's algorithm -> the components it is made of ------------------
# The hash is named by the unit's own description ("The hash algorithm is SHA1 ..."); Ed25519
# and Ed448 units name none, so none is given.
UNIT_ALGORITHMS: dict[str, tuple[str, ...]] = {
    "RSA-PKCS15-SHA1": ("RSA-PKCS1-1.5-SHA-1", "SHA-1"),
    "RSA-PKCS15-SHA2-256": ("RSA-PKCS1-1.5-SHA-256", "SHA-256"),
    "RSA-PSS-SHA2-256": ("RSA-PSS-SHA-256", "SHA-256"),
    "ECDSA-SHA2-256": ("ECDSA-SHA-256", "SHA-256"),
    "ECDSA-SHA2-384": ("ECDSA-SHA-384", "SHA-384"),
    "PureEdDSA-25519": ("Ed25519",),
    "PureEdDSA-448": ("Ed448",),
    "RSA-PKCS15": ("RSA-PKCS1-1.5",),
    "RSA-OAEP-SHA1": ("RSA-OAEP-SHA-1-MGF1-SHA-1", "SHA-1"),
    "RSA-OAEP-SHA2-256": ("RSA-OAEP-SHA-256-MGF1-SHA-256", "SHA-256"),
    "RSADH": ("FFDHE",),
    "ECC-nistP256": ("ECDHE-secp256r1",),
    "ECC-nistP384": ("ECDHE-secp384r1",),
    "ECC-brainpoolP256r1": ("ECDHE-brainpoolP256r1",),
    "ECC-brainpoolP384r1": ("ECDHE-brainpoolP384r1",),
    "ECC-curve25519": ("X25519",),
    "ECC-curve448": ("X448",),
    "P-SHA1": ("P-SHA-1", "SHA-1"),
    "P-SHA2-256": ("P-SHA-256", "SHA-256"),
    "HKDF-SHA2-256": ("HKDF-SHA-256", "SHA-256"),
    "HKDF-SHA2-384": ("HKDF-SHA-384", "SHA-384"),
    "AES128-CBC": ("AES-128-CBC",),
    "AES256-CBC": ("AES-256-CBC",),
    "AES128-CTR": ("AES-128-CTR",),
    "AES256-CTR": ("AES-256-CTR",),
    "AES128-GCM": ("AES-128-GCM",),
    "AES256-GCM": ("AES-256-GCM",),
    "ChaCha20Poly1305": ("ChaCha20-Poly1305",),
    "Poly1305": ("Poly1305",),
    "HMAC-SHA1": ("HMAC-SHA-1", "SHA-1"),
    "HMAC-SHA2-256": ("HMAC-SHA-256", "SHA-256"),
    "HMAC-SHA2-384": ("HMAC-SHA-384", "SHA-384"),
}

# --- energy profiles: algorithms and suites, from the lists in energy.py ---------------------
ENERGY: dict[str, dict[str, Any]] = {
    "DLMS/COSEM security suite 0": {"algorithms": ["AES-128-GCM", "AES-128-KW"]},
    "DLMS/COSEM security suite 1": {"algorithms": [
        "AES-128-GCM", "ECDSA-secp256r1", "ECDH-secp256r1", "SHA-256", "AES-128-KW"]},
    "DLMS/COSEM security suite 2": {"algorithms": [
        "AES-256-GCM", "ECDSA-secp384r1", "ECDH-secp384r1", "SHA-384", "AES-256-KW"]},
    "ISO 15118-2": {"algorithms": ["ECDSA-secp256r1"],
                    "suites": ["TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
                               "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"]},
    "ISO 15118-20": {"algorithms": ["ECDSA-secp521r1-SHA-512", "SHA-512", "Ed448"]},
    "IEEE 2030.5": {"suites": ["TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"]},
}
_ENERGY_SOURCE = {"DLMS": energy.DLMS_SOURCE, "ISO ": energy.CHARIN_SOURCE,
                  "IEEE": energy.IEEE2030_5[1]}

_SUITE = re.compile(r"TLS_(?:(ECDHE|ECDH|RSA)(?:_(ECDSA|RSA))?_WITH_)?"
                    r"(AES_(?:128|256)_(?:GCM|CBC|CCM_8)|CHACHA20_POLY1305)(?:_(SHA\d*))?")
_HASH = {"SHA": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384"}


def suite_algorithms(name: str) -> list[str]:
    """What the suite's name fixes. An RSA certificate's signature is left out: the suite does
    not say which RSA scheme signs."""
    exchange, auth, cipher, digest = _SUITE.fullmatch(name).groups()
    out = [{"RSA": "RSA-PKCS1-1.5"}.get(exchange, exchange)] if exchange else []
    if auth == "ECDSA":
        out.append("ECDSA")
    out.append("ChaCha20-Poly1305" if cipher.startswith("CHACHA") else cipher.replace("_", "-"))
    if digest:
        # A CBC suite's hash is the HMAC's; an AEAD suite's is the PRF's or HKDF's.
        out += [f"HMAC-{_HASH[digest]}"] if "CBC" in cipher else [_HASH[digest]]
    return out


SUITES = {name: suite_algorithms(name) for name in sorted(
    {s for suites in aws_tls.SUITES.values() for s in suites}
    | {s for profile in ENERGY.values() for s in profile.get("suites", [])})}


def _entry(algorithms: list[str], source: str, suites: list[str] = (),
           units: dict[str, str] | None = None, without: tuple[str, ...] = ()) -> dict[str, Any]:
    names = list(dict.fromkeys([*algorithms, *(a for s in suites for a in SUITES[s]
                                               if a not in without)]))
    return {"algorithms": names, "source": source, "suites": list(suites),
            **({"units": units} if units else {})}


def _table() -> dict[str, dict[str, dict[str, Any]]]:
    """Field of the protocol row -> its value -> what that name fixes."""
    policies = {}
    for policy, units in opcua.UNITS.items():
        named = {role: unit for role, unit in units.items() if unit not in ("None", "-")}
        policies[policy] = _entry([a for u in named.values() for a in UNIT_ALGORITHMS[u]],
                                  opcua.UNITS_SOURCE, units=named)
    # AWS: "the certificate, not the policy, decides RSA or ECDSA signatures" (aws_tls.py).
    aws = {policy: _entry(list(aws_tls.PQ_GROUPS) if aws_tls.POLICIES[policy][1] else [],
                          aws_tls.SUITES_SOURCE, suites, without=("ECDSA",))
           for policy, suites in aws_tls.SUITES.items()}
    profiles = {name: _entry(p.get("algorithms", []), _ENERGY_SOURCE[name[:4]],
                             p.get("suites", []),
                             # Its ECDSA is named with its curve.
                             without=("ECDSA",) if name == "ISO 15118-2" else ())
                for name, p in ENERGY.items()}
    return {"security_policy": policies, "policy": aws, "profile": profiles}


TABLE = _table()


def fixed(asset: dict[str, Any]) -> dict[str, Any] | None:
    """What the policy or profile a protocol row names fixes; None where no source says."""
    # A mismatch row (row 793) is a place that does not do what the profile fixes.
    if asset.get("banned") or asset.get("profile_mismatch"):
        return None
    for field, table in TABLE.items():
        if asset.get(field) in table:
            return table[asset[field]]
    return None


def component(name: str, ref: str, implied_by: list[str], sources: list[str],
              prop) -> dict[str, Any]:
    """The component of an algorithm the document holds only because a policy fixes it."""
    fields = {k: v for k, v in ALGORITHMS[name].items() if k != "family"}
    family = ALGORITHMS[name].get("family")
    return {
        "type": "cryptographic-asset", "bom-ref": ref, "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": fields},
        "properties": [
            prop("basis", "implied_by_protocol"),
            prop("seen_in_source", "false"),
            *([prop("family", family)] if family else []),
            prop("implied_by", json.dumps(implied_by, ensure_ascii=False)),
            prop("implied_source", "; ".join(sources)),
        ],
    }
