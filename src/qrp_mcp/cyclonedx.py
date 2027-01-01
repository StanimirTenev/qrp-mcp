"""A CycloneDX 1.6 CBOM that carries its own coverage.

Every scanner computes coverage. The measured gap is that the number dies at the
export boundary: it lives in the tool's native report, which an engineer reads,
and is absent from the CBOM, which is the document that gets signed and handed to
an auditor. At least one competing scanner emits `filesScanned`, `analyzedFiles`
and an unreadable counter natively and drops all three on the way into CycloneDX,
while using `properties` freely in the same document for other things.

So the argument here is not that the schema forbids it. The schema has no home for
it -- the root object is `additionalProperties: false`, so a top-level `coverage`
key is invalid -- and `properties` is the escape hatch the format supplies for
exactly this. This emitter uses it, deliberately and visibly. A document that has
to flatten a structured measurement into dotted name-value strings is the evidence
that the field is missing; a tidier document would hide the argument.

Three things travel that a bare component list cannot say:

  compositions   how complete the component list is, in the schema's own vocabulary.
                 `complete` only when every file present was examined. Anything else
                 is `incomplete`, which is a word the format has had since 1.3 and
                 which the reference emitter never writes: checked on the
                 sonar-cryptography tree, no code path constructs a Composition and
                 the sample CBOM in its own README carries none. So the vocabulary
                 for saying "this list is not everything" already exists and goes
                 unused, which is a count anyone can repeat rather than an opinion
                 about a gap.
  properties     the whole coverage block, flattened. Instrument, corpus, window,
                 scope, and every file not examined with its reason.
  evidence       where each asset was found: file, line and matched text, matching
                 the shape the reference emitter already publishes.

Determinism is a requirement rather than a nicety, because the comparison tool in
`coverage.compare` reads these documents. Two runs of the same instrument over the
same corpus that find the same things get the same serial number: it is derived from
the target, the two pins and a digest of the findings and counts rather than drawn at
random. Since release A the whole document is byte-identical across such runs: the
timestamp is the tree's commit time (or SOURCE_DATE_EPOCH, or absent), and the read
window stays in the scan result, named in the CBOM rather than carried. Two runs whose
instrument differs get different serial numbers, which is the pin argument stated in one
field.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from . import (assets, baseline as baseline_mod, confidence, implied, oids, preproc, remediation,
               standards, subject, symuse, unseen)
from .classifier import SIZED_FAMILIES, classical_status
from .assets import CLASSICAL_GROUPS, GROUP_CONSTANT, TLS_SETTING_NOTE
from .detectors import (PQ_OPERATION_FAMILIES, PROVIDER_PACKAGES, SOURCE_EXTENSIONS, in_test_code,
                        _package_key)
from .classifier import known_algorithms
from . import pathname, unnamed

SPEC_VERSION = "1.6"

# CycloneDX namespaces `properties` by convention rather than by schema, so the
# prefix is what keeps these from colliding with another tool's keys.
NS = "qrp:"

# A cryptographic asset's primitive, in the schema's enum. Derived from the
# classifier's own `kind` where it says enough, and named per family where it does
# not: `kind` calls both a KEM and a Diffie-Hellman exchange `key_exchange`, and
# those are different primitives. Anything not covered here is `unknown`, which is
# the schema's word and is honest -- but a family arriving here regularly means it
# belongs in one of the tables instead.
_PRIMITIVE_BY_KIND = {
    "signature": "signature",
    "key_exchange": "key-agree",
    "public_key": "pke",
}
_KEM_FAMILIES = {
    "ML-KEM", "Kyber", "FrodoKEM", "Classic McEliece", "NTRU", "BIKE", "HQC", "SIKE",
    "SMAUG-T",      # ZA-OPRAVYANE row 139
}
_PRIMITIVE_BY_FAMILY = {
    "ECVRF": "other",   # row 535: a VRF; the schema has no primitive for one
    "Pairing": "other",  # rows 562, 563: a SNARK, a KZG commitment, a pairing check
    "MD5": "hash",
    "SHA1": "hash",
    "DES": "block-cipher",
    "3DES": "block-cipher",
    "RC4": "stream-cipher",
    "RC2": "block-cipher",
    "MD2": "hash",      # MD2 and MD4: row 139
    "MD4": "hash",
    "SHA-224": "hash",
    "SHA3-224": "hash",
    "AES-ECB": "block-cipher",
    "PPK (RFC 8784)": "other",
    # Not an algorithm: a certificate format whose strength is the CA's and cosigners'.
    "MTC": "other",
}


# -- M4: the standard fields, each from a table with a source (release A) -----------------
#
# Filled only where the scan read what the table needs; otherwise absent, never guessed.
#
# `oid`: the algorithm's own identifier, only where the family is one algorithm and not a
# combination with a hash (ECDSA's OIDs all name one, so ECDSA gets none). The same
# entries, from the same RFCs, as oids.OIDS: RFC 8017 App. C (rsaEncryption), RFC 3279
# (id-dsa, dhpublicnumber, md5, sha1), RFC 5480 (id-ecPublicKey), RFC 8410 (X25519, X448,
# Ed25519, Ed448). A test holds the two tables together.
_OID_BY_FAMILY = {
    "RSA": "1.2.840.113549.1.1.1",
    "DSA": "1.2.840.10040.4.1",
    "DH": "1.2.840.10046.2.1",
    "EC": "1.2.840.10045.2.1",
    "X25519": "1.3.101.110",
    "X448": "1.3.101.111",
    "Ed25519": "1.3.101.112",
    "Ed448": "1.3.101.113",
    "MD5": "1.2.840.113549.2.5",
    "SHA1": "1.3.14.3.2.26",
}
# A post-quantum OID names a parameter set, so it is stated only where one set was read.
# NIST CSOR (Computer Security Objects Register), as classifier._OID_FAMILIES:
# kems 2.16.840.1.101.3.4.4.{1,2,3} = ML-KEM-512/768/1024 (FIPS 203); sigAlgs
# 2.16.840.1.101.3.4.3.{17,18,19} = ML-DSA-44/65/87 (FIPS 204, RFC 9881) and .20-.31 = the
# twelve pure SLH-DSA sets in FIPS 205 order (RFC 9909).
_PQC_OID = {
    ("ML-KEM", "512"): "2.16.840.1.101.3.4.4.1",
    ("ML-KEM", "768"): "2.16.840.1.101.3.4.4.2",
    ("ML-KEM", "1024"): "2.16.840.1.101.3.4.4.3",
    ("ML-DSA", "44"): "2.16.840.1.101.3.4.3.17",
    ("ML-DSA", "65"): "2.16.840.1.101.3.4.3.18",
    ("ML-DSA", "87"): "2.16.840.1.101.3.4.3.19",
    **{("SLH-DSA", f"{h}-{n}{v}"): f"2.16.840.1.101.3.4.3.{20 + i}"
       for i, (h, n, v) in enumerate((h, n, v) for h in ("SHA2", "SHAKE")
                                     for n in (128, 192, 256) for v in "sf")},
}
# `nistQuantumSecurityLevel`: the category the standard assigns to the parameter set.
# FIPS 203 §8 (ML-KEM-512/768/1024: 1/3/5), FIPS 204 §4 Table 1 (ML-DSA-44/65/87: 2/3/5),
# FIPS 205 §11 Table 2 (SLH-DSA-*-128/192/256: 1/3/5).
_PQC_CATEGORY = {
    ("ML-KEM", "512"): 1, ("ML-KEM", "768"): 3, ("ML-KEM", "1024"): 5,
    ("ML-DSA", "44"): 2, ("ML-DSA", "65"): 3, ("ML-DSA", "87"): 5,
    **{("SLH-DSA", f"{h}-{n}{v}"): {128: 1, 192: 3, 256: 5}[n]
       for h in ("SHA2", "SHAKE") for n in (128, 192, 256) for v in "sf"},
}
# ...and 0 -- "none of the categories are met", the schema's own words -- for the classical
# public-key families Shor's algorithm breaks (NIST IR 8547, Tables 2 and 4, lists RSA, ECDSA, EdDSA,
# DH and ECDH as quantum-vulnerable; the rest are the same integer-factorisation and
# discrete-log problems).
_SHOR_BROKEN = {
    "RSA", "DSA", "DH", "EC", "ECDSA", "ECDH", "EdDSA", "Ed25519", "Ed448", "X25519", "X448",
    "Schnorr", "BLS", "GOST R 34.10", "SM2", "ElGamal", "XEdDSA", "X3DH", "ECVRF",
    "Pairing",
}
# `classicalSecurityLevel` (bits). NIST SP 800-57 Part 1 Rev. 5, Table 2: IFC/FFC by the
# modulus size exactly as tabulated (4096 is not in the table, so it gets none); ECC by
# the size of n in ranges. Table 3 for hash collision resistance (SHA-224: 112; MD5 and
# SHA-1 are "<80" there, not a number, so they get none). NIST SP 800-186 for the
# Montgomery and Edwards curves (Curve25519/Edwards25519: 128, Curve448/Edwards448: 224).
_IFC_FFC_STRENGTH = {1024: 80, 2048: 112, 3072: 128, 7680: 192, 15360: 256}
_IFC_FFC = {"RSA", "DSA", "DH", "ElGamal"}
_ECC = {"EC", "ECDSA", "ECDH"}
_ECC_STRENGTH = ((512, 256), (384, 192), (256, 128), (224, 112), (160, 80))
_FIXED_STRENGTH = {"X25519": 128, "Ed25519": 128, "X448": 224, "Ed448": 224,
                   "SHA-224": 112, "SHA3-224": 112}
# `curve`: where the family fixes it, in the names the schema recommends
# (neuromancer.sk/std, "other" category); otherwise only a curve read from the file.
_FIXED_CURVE = {"X25519": "Curve25519", "X448": "Curve448",
                "Ed25519": "Ed25519", "Ed448": "Ed448"}
# `parameterSetIdentifier` where the family's name fixes the number (release 3d, M4c): the
# schema's own examples, "in AES128, '128' identifies the key length in bits, in SHA256, '256'
# identifies the digest length". Digest lengths: RFC 1319 (MD2), RFC 1320 (MD4), RFC 1321
# (MD5), FIPS 180-4 (SHA-1, SHA-224), FIPS 202 (SHA3-224). Key lengths: FIPS 46-3 (DES, 56 of
# its 64 key bits), RFC 7748 §5 (X25519 32-byte, X448 56-byte keys), RFC 8032 §5.1.5/§5.2.5
# (Ed25519 32-octet, Ed448 57-octet keys) -- the sizes certificates._key_info gives a parsed
# key. A fixed-size family is one component: there is no other size to keep apart.
_FIXED_SIZE = {"MD2": 128, "MD4": 128, "MD5": 128, "SHA1": 160, "SHA-224": 224,
               "SHA3-224": 224, "DES": 56, "X25519": 256, "X448": 448,
               "Ed25519": 256, "Ed448": 456}
# The same for a TLS group or an SSH key exchange offered alone, by its registered name: the
# curve's size (SEC 2, RFC 5639, RFC 7748), the FFDHE group's (RFC 7919), the MODP group's of
# an SSH diffie-hellman-groupN (RFC 4253 §8.1 group1 = Oakley Group 2, 1024 bits; RFC 3526
# groups 14-18, named for SSH by RFC 8268). A hash in the name (`-sha256`) is not a size.
_GROUP_SIZE = re.compile(
    r"(?i)^(?:(?:secp|prime|nistp|p-?)(192|224|256|384|521)(?:r1|v1)?|brainpoolp(256|384|512)r1"
    r"(?:tls13)?|ffdhe(2048|3072|4096|6144|8192)|ecdh-sha2-nistp(256|384|521)|"
    r"(x25519|curve25519(?:-sha256(?:@libssh\.org)?)?)|(x448|curve448(?:-sha512)?)|"
    r"diffie-hellman-group(1|14|15|16|17|18)-sha(?:1|256|512))$")
_SSH_MODP = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}


def _listener_algorithm(a: dict[str, Any]) -> str:
    """Row 490: ML-DSA-65, ECDSA 256; `(named in a path)` where only a file's name says it."""
    size = a.get("parameter_set") or a.get("key_size")
    name = (f"{a['family']}-{size}" if size and a["family"] in ("ML-DSA", "ML-KEM", "SLH-DSA")
            else f"{a['family']} {size}" if size else a["family"])
    return (name + (f", {a['part']}" if a.get("part") else "")
            + (" (named in a path)" if a.get("named_in_a_path") else ""))


def _group_size(name: str) -> str | None:
    m = _GROUP_SIZE.match(name.strip())
    if not m:
        return None
    if m.group(5):
        return "256"
    if m.group(6):
        return "448"
    if m.group(7):
        return str(_SSH_MODP[m.group(7)])
    return next(g for g in m.groups()[:4] if g)
# `cryptoFunctions`: what the algorithm implements, by primitive (schema enum). Key
# agreement derives the shared key (NIST SP 800-56A Rev. 3 §5.8: key derivation is part of
# every key-agreement scheme). `pke` is said per family: an "EC" key is not an algorithm.
_FUNCTIONS_BY_PRIMITIVE = {
    "signature": ["keygen", "sign", "verify"],
    "kem": ["keygen", "encapsulate", "decapsulate"],
    "key-agree": ["keygen", "keyderive"],
    "hash": ["digest"],
    "block-cipher": ["encrypt", "decrypt"],
    "stream-cipher": ["encrypt", "decrypt"],
}
_FUNCTIONS_BY_FAMILY = {
    "RSA": ["keygen", "encrypt", "decrypt", "sign", "verify"],
    "ElGamal": ["keygen", "encrypt", "decrypt"],
}


def _classical_strength(family: str, sizes: list[int]) -> int | None:
    if family in _FIXED_STRENGTH:
        return _FIXED_STRENGTH[family]
    if len(sizes) != 1:
        return None
    if family in _IFC_FFC:
        return _IFC_FFC_STRENGTH.get(sizes[0])
    if family in _ECC:
        return next((bits for floor, bits in _ECC_STRENGTH if sizes[0] >= floor), None)
    return None


def _m4_fields(family: str, primitive: str, sizes: list[int],
               in_use: list[dict[str, Any]]) -> tuple[dict[str, Any], str | None, list[str]]:
    """The M4 fields for one family: algorithmProperties additions, the OID, and every
    parameter set read when there was more than one (named, none chosen)."""
    sets = sorted({i["parameter_set"] for i in in_use if i.get("parameter_set")})
    curves = sorted({c.strip() for i in in_use if i.get("curve")
                     for c in str(i["curve"]).split(",") if c.strip()})
    one_set = sets[0] if len(sets) == 1 else None
    fields: dict[str, Any] = {}
    # A key size wins where one was read (the existing rule); otherwise one parameter set.
    if len(sizes) != 1 and one_set:
        fields["parameterSetIdentifier"] = one_set
    curve = _FIXED_CURVE.get(family) or (curves[0] if len(curves) == 1 else None)
    if curve:
        fields["curve"] = curve
    functions = _FUNCTIONS_BY_FAMILY.get(family) or _FUNCTIONS_BY_PRIMITIVE.get(primitive)
    if functions:
        fields["cryptoFunctions"] = list(functions)
    strength = _classical_strength(family, sizes)
    if strength is not None:
        fields["classicalSecurityLevel"] = strength
    if family in _SHOR_BROKEN:
        fields["nistQuantumSecurityLevel"] = 0
    elif (family, one_set) in _PQC_CATEGORY:
        fields["nistQuantumSecurityLevel"] = _PQC_CATEGORY[(family, one_set)]
    oid = _OID_BY_FAMILY.get(family) or _PQC_OID.get((family, one_set))
    return fields, oid, sets if len(sets) > 1 else []


# What a protocol asset says beyond its version, carried as properties. The default a
# listener got because nothing was written, the standing of an OPC UA policy, and the
# fragmentation of an IKE configuration all have to reach the document that is sent,
# and an excerpt -- masked by default -- cannot carry them.
_PROTOCOL_FIELDS = ("security_policy", "policy_status", "policy", "allows_versions",
                    "post_quantum", "default_applied", "product", "fragmentation",
                    "fragmentation_default", "udp_setting", "udp_size", "included_by",
                    "listener", "library_defaults", "peer_verification",
                    # Row 556: an Android <pin-set>.
                    "pinning", "pins", "pin_digest", "pin_expiration",
                    "verification_setting", "dnssec_algorithm", "dnssec_mnemonic",
                    "recipient_family", "hndl", "key_exchange", "policy_known",
                    # switches.py (batch 0.42.0).
                    "setting", "tls_disabled", "weak_crypto_allowed",
                    "channel", "channel_type", "tls_not_established",
                    # fortios.py (row 228).
                    "default_setting", "default_value", "firmware", "defaults_documented_for",
                    "defaults_applied", "defaults_not_evaluated",
                    # tlspolicy.py and energy.py (rows 789-793).
                    "key_size_floor", "weak_floor", "insecure_renegotiation", "profile",
                    "profile_algorithms", "profile_source", "profile_basis", "security_suite",
                    "security_profile", "security_enable", "protection_off",
                    "profile_mismatch", "profile_named_at")
_CDX_PROTOCOLS = {"tls", "ssh", "ipsec", "ike", "sstp", "wpa"}


def _protocol_label(asset: dict[str, Any]) -> str:
    if asset.get("profile"):
        return asset["profile"] + (" (profile does not match the algorithm)"
                                   if asset.get("profile_mismatch") else "")
    if asset.get("basis") == "key_size_floor":
        floor = asset["key_size_floor"]
        return f"TLS minimum RSA key size {floor or 'none'} ({asset['setting']})"
    if asset.get("insecure_renegotiation"):
        return f"TLS insecure renegotiation allowed ({asset['setting']})"
    if asset.get("listener"):
        return f"TLS listener ({asset['listener']})"
    if asset.get("basis") == "configured_pin":
        return f"TLS public-key pin ({asset.get('pin_digest') or 'digest not named'})"
    if asset.get("peer_verification"):
        # "off" for every row but nginx's ssl_verify_client on / optional (stage 3b).
        return f"TLS peer verification {asset['peer_verification']} ({asset['verification_setting']})"
    if asset.get("basis") == "firmware_defaults":
        return f"FortiOS firmware defaults ({asset['firmware']})"
    if asset.get("channel"):
        return f"IBM MQ channel {asset['channel']} ({asset['setting']})"
    if asset.get("tls_disabled"):
        return f"TLS disabled ({asset['setting']})"
    if asset.get("weak_crypto_allowed"):
        return f"Strong cryptography off ({asset['setting']})"
    if asset.get("security_policy"):
        return f"OPC UA SecurityPolicy {asset['security_policy']}"
    if asset.get("policy"):
        return asset["policy"] + (" (default: ssl_policy absent)"
                                  if asset.get("default_applied") else "")
    if asset.get("product"):
        return f"{asset.get('version') or 'IKE'} ({asset['product']})"
    if asset.get("dnssec_algorithm") is not None:
        return f"DNSSEC algorithm {asset['dnssec_algorithm']} (not named by this scan)"
    if asset.get("basis") == "encrypted_at_rest":
        return ("age" if asset["protocol"] == "age" else "OpenPGP") + " encryption at rest" + (
            f" ({asset['recipient_family']} recipient)" if asset.get("recipient_family") else "")
    return asset.get("version") or asset["protocol"].upper()


# Said beside every provider, so the name is not read as more than it is.
PROVIDER_VALIDATION = (
    "not claimed: the provider is named from the API in the file, not from the build, "
    "and whether that module is CMVP-validated (FIPS 140-3) has to be checked against "
    "the CMVP list for the version actually deployed")


def _vulnerable(finding: dict[str, Any]) -> str:
    return {True: "true", False: "false"}.get(finding["quantum_vulnerable"], "not_established")


def _primitive(family: str, items: list[dict[str, Any]] | None = None) -> str:
    # ZA-OPRAVYANE row P6 (04.11.2026): an EC key from certificates and ECDSA code was `pke`
    # while every occurrence said `role: signature`. RSA and EC follow the roles their
    # occurrences show; undetermined or mixed, EC is `unknown` and RSA keeps `pke`.
    if family in ("RSA", "EC") and items is not None:
        roles = {i.get("role") for i in items}
        if roles == {"signature"}:
            return "signature"
        if roles == {"key_establishment"}:
            return "pke" if family == "RSA" else "key-agree"
        return "pke" if family == "RSA" else "unknown"
    if family in _PRIMITIVE_BY_FAMILY:
        return _PRIMITIVE_BY_FAMILY[family]
    if family in _KEM_FAMILIES:
        return "kem"
    kind = _kinds().get(family)
    return _PRIMITIVE_BY_KIND.get(kind or "", "unknown")


def _kinds() -> dict[str, str]:
    """Family to kind, from the same table the classifier answers from.

    Read here rather than taken off the finding: a finding carries the
    classification, not the kind, and inferring one from the other would put a
    guess where the table already has the answer.
    """
    return {a["family"]: a["kind"] for a in known_algorithms()}


def _ref(prefix: str, name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return f"{prefix}:{slug}"


def _flatten(value: Any, path: str = "") -> list[tuple[str, str]]:
    """Coverage block to dotted name-value pairs.

    Lossless for the numbers, which is what a reader has to be able to
    reconstruct. Lists of scalars are joined rather than indexed because the
    claimed extensions are a set and the order carries nothing; lists of objects
    keep their index because `not_examined[0]` and `not_examined[1]` are
    different reasons and collapsing them is the defect this block exists against.
    """
    if isinstance(value, dict):
        out: list[tuple[str, str]] = []
        for key, sub in value.items():
            out.extend(_flatten(sub, f"{path}:{key}" if path else key))
        return out
    if isinstance(value, list):
        # File names are data, and data can hold any separator. Until 0.28.0 they were
        # joined by commas unless a name held one, and then indexed -- lossless, but
        # where the names sat depended on what they were called (Joel Hillier, CAP-1,
        # 5 Oct 2026). Now one shape for every list of names: a JSON array, `[]` empty.
        # A list of objects (linked entries) stays indexed, field by field, as before.
        if (path.rsplit(":", 1)[-1] == "paths"
                and all(not isinstance(item, (dict, list)) for item in value)):
            return [(path, json.dumps([str(item) for item in value], ensure_ascii=False))]
        if not value:
            return [(path, "")]
        # A set of scalars is joined, unless an item itself contains the separator
        # (a file called "a,b.c"); then it is indexed, so the list reads back exactly.
        if (all(not isinstance(item, (dict, list)) for item in value)
                and not any("," in str(item) for item in value)):
            return [(path, ",".join(str(item) for item in value))]
        out = []
        for index, item in enumerate(value):
            out.extend(_flatten(item, f"{path}:{index}"))
        return out
    if isinstance(value, bool):
        return [(path, "true" if value else "false")]
    if value is None:
        return [(path, "")]
    return [(path, str(value))]


# Row 749: the corpus digest the CBOM carries, over the files with CRLF folded to LF.
CONTENT_DIGEST_BASIS = (
    "over the files read with CRLF folded to LF, so one tree checked out with CRLF (Windows) "
    "and with LF gives one document; the digest over the raw bytes is in the scan result's "
    "coverage.corpus.content_digest")


def _cbom_corpus(coverage: dict[str, Any]) -> dict[str, Any]:
    corpus = {**coverage["corpus"], "target": _target_name(coverage), "target_basis": TARGET_BASIS}
    folded = corpus.pop("content_digest_crlf_as_lf", None)
    if folded:
        corpus["content_digest"] = folded
        corpus["content_digest_basis"] = CONTENT_DIGEST_BASIS
    return corpus


def _target_name(coverage: dict[str, Any]) -> str:
    target = str(coverage["corpus"]["target"]).replace("\\", "/").rstrip("/")
    return target.rsplit("/", 1)[-1] or target


def _serial(coverage: dict[str, Any], findings_digest: str = "") -> str:
    """A serial number that is a function of the run, not of the moment.

    Same instrument over the same corpus gives the same document; a different
    emitter commit gives a different one even at the same version. That is the
    version-does-not-pin-the-emitter finding expressed where a reader trips over
    it rather than in prose.
    """
    corpus = coverage["corpus"]
    instrument = coverage["instrument"]
    corpus_pin = corpus.get("pinned_at") or {}
    tool_pin = instrument.get("source_commit") or {}
    # Not the target path (row 430): one commit scanned at two places, or on two machines,
    # is one document. The commit, the instrument and the findings say what it is.
    seed = "|".join([
        str(corpus_pin.get("commit") or corpus_pin.get("reason") or ""),
        instrument["version"],
        str(tool_pin.get("commit") or tool_pin.get("reason") or ""),
        # What was found and how much was read: a directory that is not under git
        # can change without any pin changing, and a different result must not
        # share a serial with the old one.
        findings_digest,
    ])
    return f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, seed)}"


# Where the read time lives, said in the CBOM in place of the times themselves.
WINDOW_NOT_CARRIED = (
    "not carried in the CBOM: the read time differs on every run and would make two "
    "documents of one unchanged tree differ; it is in the scan result's coverage.window")

# Row 487: the scanned folder by its own name. Its absolute path named the machine it was
# scanned on, and two CBOMs of one commit from two places differed in it.
TARGET_BASIS = (
    "the scanned folder's own name; its absolute path is not carried in the CBOM (it names "
    "the machine and differs between two places that hold one tree); it is in the scan "
    "result's coverage.corpus.target")


def _timestamp(coverage: dict[str, Any]) -> tuple[str | None, str]:
    """A timestamp that is a function of the tree, and what it is.

    SOURCE_DATE_EPOCH first (the reproducible-builds convention), then the commit time
    of a clean checkout. Otherwise none: the schema makes the field optional, and a
    clock reading would be the one thing in the document the tree did not decide.
    """
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch.isdigit():
        stamp = datetime.fromtimestamp(int(epoch), timezone.utc).isoformat(timespec="seconds")
        return stamp, "SOURCE_DATE_EPOCH, set by whoever ran the scan"
    pin = coverage["corpus"].get("pinned_at") or {}
    if pin.get("pinned") and pin.get("dirty") is False and pin.get("committed_at"):
        # git 2.45+ writes UTC as "Z" in %cI, older git as "+00:00": one form, so one commit
        # gives the same bytes whichever git read it.
        stamp = pin["committed_at"].replace("Z", "+00:00")
        return stamp, ("the commit time of the scanned tree's commit "
                                     "(a clean checkout), not the time of the run")
    return None, ("not stated: the tree is not a clean checkout and SOURCE_DATE_EPOCH is "
                  "not set, so nothing but the clock could give one")


def _occurrence(item: dict[str, Any], context: str | None = None) -> dict[str, Any]:
    """One row as an occurrence. The context is the matched line when the scan kept it (a
    'trimmed' scan does not), otherwise what the rule looks for -- prefixed with the kind of
    evidence when it is not code. `_row` is the row itself: `_confidence_properties` reads each
    occurrence's properties from it, and `build` takes it out (row 1043)."""
    return {"location": item["path"], "line": item["line"],
            "additionalContext": _context(item, context), "_row": item}


def _occurrences(located: list[dict[str, Any]], family: str,
                 family_of: dict[str, str]) -> list[dict[str, Any]]:
    """Where a family was found. The detector names what it matched ("PPK"); the
    classifier names the family ("PPK (RFC 8784)"), so the evidence is joined
    through the findings' own raw_value -> family pairs rather than by string
    equality, which silently dropped every PPK location."""
    return [
        _occurrence(item)
        for item in located
        if family_of.get(item.get("algorithm"), item.get("algorithm")) == family
        and not _why_named(item)
    ]


def _named_not_used(located: list[dict[str, Any]], family: str, family_of: dict[str, str],
                    variant: str | None = None) -> list[dict[str, Any]]:
    """Row 977: where the family is named and not used -- a comment, a sentence or log message in a
    string, a key file's name in a string, another scanner's rule -- or taken out (row 1030: `#undef
    LIBSSH2_ED25519`). Until 0.60.0 these were
    occurrences tagged `[comment]`, and a consumer counting occurrences (BF-CBOM's normalizer)
    counted each as a use. Kept here, named, outside `evidence.occurrences`. From 0.63.0 every row
    `_why_named` gives a reason for.

    On the component of one variant, a row that names the family or another variant says which
    in `names` (row 1043)."""
    def named(item: dict[str, Any]) -> str | None:
        said = _parameter(item)
        return said[0] if said else None

    return [_named(item, **({"names": f"{family}-{named(item)}" if named(item) else family}
                            if variant is not None and named(item) != variant else {}))
            for item in located
            if family_of.get(item.get("algorithm"), item.get("algorithm")) == family
            and _why_named(item)]


def _named(item: dict[str, Any], **more: str) -> dict[str, Any]:
    """One entry of `qrp:named_not_used`."""
    return {"location": item["path"], "line": item["line"], "rule": _why_named(item),
            "context": item.get("excerpt") or item.get("description", ""),
            **{k: item[k] for k in ("operation", "use_reason", "build_gate") if item.get(k)}, **more}


# How many entries the property spells out; `qrp:named_not_used:count` has the whole number.
_NAMED_LISTED = 50


def _cut(name: str, count: int) -> list[dict[str, str]]:
    """Said before a list that is cut, by the list's own name: its count alone has to be compared to be noticed."""
    left = count - _NAMED_LISTED
    return [] if left <= 0 else [{"name": f"{NS}{name}:not_listed",
                                  "value": f"{left} of {count} places are not in {NS}{name}; the scan's JSON has every one"}]


def _evidence(component: dict[str, Any], group: list[dict[str, Any]],
              texts: list[str] | None = None) -> None:
    """The places of one asset: the rows that use it are its occurrences, the others are named."""
    said = list(zip(group, texts or [None] * len(group)))
    used = [_occurrence(item, text) for item, text in said if not _why_named(item)]
    if used:
        component["evidence"] = {"occurrences": used}
    component["_named"] = [_named({**item, "excerpt": text} if text is not None else item)
                           for item, text in said if _why_named(item)]


def _named_properties(components: list[dict[str, Any]]) -> None:
    """The two properties of a component's places that name and do not use (`_named`)."""
    for component in components:
        named = component.pop("_named", None)
        if named:
            component["properties"] += [
                *_cut("named_not_used", len(named)),
                {"name": f"{NS}named_not_used",
                 "value": json.dumps(named[:_NAMED_LISTED], ensure_ascii=False)},
                {"name": f"{NS}named_not_used:count", "value": str(len(named))}]


# What a reader who knows none of our properties sees on an asset that is only named (loss 5 of W3).
NAMED_ONLY = "Named in the files read; no place that uses it was found."


def _refs(value: Any) -> set[str]:
    """Every string inside: the refs among them are what the component points to."""
    if isinstance(value, dict):
        value = list(value.values())
    return set().union(*map(_refs, value)) if isinstance(value, list) else {value} if isinstance(
        value, str) else set()


def _named_only(components: list[dict[str, Any]], dependencies: list[dict[str, Any]]) -> None:
    """An asset with no place of use, only names, is `scope: excluded` with a description, both the
    schema's own fields ("not reachable within a call graph at runtime"). Not one that an asset in
    use points to: a protocol's cipher suite, a certificate's key, a hybrid's half."""
    by_ref = {c["bom-ref"]: c for c in components}
    depends = {d["ref"]: d["dependsOn"] for d in dependencies}
    waiting = [ref for ref, c in by_ref.items() if c.get("evidence") or not c.get("_named")]
    used = set(waiting)
    while waiting:
        ref = waiting.pop()
        for to in _refs(by_ref[ref].get("cryptoProperties")) | set(depends.get(ref, ())):
            if to in by_ref and to not in used:
                used.add(to)
                waiting.append(to)
    for ref, component in by_ref.items():
        if ref not in used:
            component["scope"] = "excluded"
            component["description"] = NAMED_ONLY


def _parameter(item: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """The one parameter set, curve or key size an occurrence names (release 3b, M4c), as
    (label, fields); None where it names none or more than one. A parameter set first (the
    post-quantum sets), then a curve, then a key size."""
    if item.get("parameter_set"):
        return str(item["parameter_set"]), {"parameter_set": str(item["parameter_set"])}
    curve = item.get("curve")
    if curve and "," not in str(curve):
        size = item.get("key_size")
        return str(curve), {"curve": str(curve),
                            **({"key_size": size} if isinstance(size, int) else {})}
    if isinstance(item.get("key_size"), int):
        return str(item["key_size"]), {"key_size": item["key_size"]}
    return None


def _reached_properties(components: list[dict[str, Any]]) -> None:
    """Row 554: `qrp:reached_from` on a component whose occurrences other files read import and
    call, as {"path:line": [the places]} (an occurrence carries no properties of its own)."""
    for component in components:
        found = {f"{o['location']}:{o['line']}": o["_row"]["reached_from"]
                 for o in [*(component.get("evidence", {}).get("occurrences") or []),
                           *component.get("_apart", [])]
                 if o["_row"].get("reached_from")}
        if found:
            component.setdefault("properties", []).append(
                {"name": f"{NS}reached_from", "value": json.dumps(found, ensure_ascii=False)})


def _confidence_properties(components: list[dict[str, Any]],
                           family_by_ref: dict[str, str] | None = None) -> None:
    """`qrp:confidence` on every component with occurrences (release E): a JSON array with
    one level per occurrence, in the order of `evidence.occurrences`. CycloneDX 1.6 gives an
    occurrence no properties (`additionalProperties: false`), so the component carries them.

    Each entry is read from the occurrence's own row (`_row`), never from another row of the
    same line (row 1043: `ML-KEM-768` called beside a variable named `mlkem1024_key`)."""
    for component in components:
        rows = [o["_row"] for o in component.get("evidence", {}).get("occurrences") or []]
        if not rows:
            continue
        own = (family_by_ref or {}).get(component["bom-ref"], component["name"])
        properties = component.setdefault("properties", [])

        def say(name: str, values: list[Any], **how: Any) -> None:
            properties.append({"name": f"{NS}{name}", "value": json.dumps(values, **how)})

        said = [_said_of_place(r) for r in rows]
        say("confidence", [r.get("confidence") or "unknown" for r in rows])
        # How it was found: call, declaration, import, reference, default, or the basis of an
        # asset (row 149).
        say("evidence_kind", [str(x.get("evidence_kind") or "not graded") for x in said])
        say("occurrence_evidence", said, ensure_ascii=False)       # row 1030
        # The role an RSA or EC line shows (row 184), only on a component of a family whose role
        # a line can show; an occurrence whose line showed none is "not read".
        if own in remediation.ROLE_FAMILIES:
            say("role", [r["role"] if r.get("role") in ("signature", "key_establishment",
                                                        "undetermined") else "not read"
                         for r in rows])
        # Row 480: the call on the key; row 494: and a post-quantum KEM's or signature's.
        if own in remediation.OPERATION_FAMILIES or own in PQ_OPERATION_FAMILIES:
            say("operation", [r["operation"] if r.get("operation") in _OPERATIONS else "not read"
                              for r in rows])
        # Row 495: the key an RSA key wraps on this line.
        if own == "RSA" and any(isinstance(r.get("wraps"), dict) for r in rows):
            say("wraps", [r["wraps"] if isinstance(r.get("wraps"), dict) else None for r in rows],
                ensure_ascii=False)
        # Row 484: a curve that is a default, not written in the file (Android Keystore).
        if any(r.get("curve_basis") for r in rows):
            say("curve_basis", [r.get("curve_basis") or "read from the file" for r in rows])
        # Row 991: one state per occurrence where any is not active; "not evaluated" for a row in
        # no file the preprocessor pass reads.
        states = [r.get("build_state") or "not evaluated" for r in rows]
        if any(s not in ("active", "not evaluated") for s in states):
            say("build_state", states)
            gates = [r.get("build_gate") for r in rows]
            if any(gates):
                say("build_gate", gates, ensure_ascii=False)
        # Where ML-KEM stands in a configured order (row 185).
        if own == "ML-KEM":
            say("negotiation", [_order_text(r["order"]) if r.get("order") else
                                "seen in code only, or in a list this scan does not read as an "
                                "order: whether it is negotiated is not established"
                                for r in rows])


_OPERATIONS = ("sign", "verify", "encrypt", "decrypt", "keygen", "encapsulate", "decapsulate")


def _order_text(order: dict[str, Any]) -> str:
    """One occurrence's place in a configured order, in words (row 185)."""
    if order.get("position") is None:
        return f"offered in {order['setting']}: {order['note']}"
    head = "preferred" if order["preferred"] else "offered"
    return (f"{head}: position {order['position']} of {order['of']} in {order['setting']} "
            f"(first: {order['first']}); {order['note']}")


def _scope(component: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    """`excluded` when every place of the component is test code, otherwise nothing.

    The schema has carried this since 1.6 and says it verbatim: "Components that are
    excluded provide the ability to document component usage for test and other
    non-runtime purposes." Identical in 1.7 and 2.0-dev.

    ⚠️ v0.18.0 shipped `[test]` in `additionalContext` and set no scope at all -- a
    private spelling of a standard field, which is the thing this project criticises
    other tools for. The marker stays, because the two say different things: `scope` is
    a property of the component, the marker is a property of one sighting, and a family
    that runs in production and also appears in a fixture needs both facts.

    Nothing is emitted for the mixed case: the schema's default is already `required`,
    and writing it out would claim a judgement where the default carries it.
    """
    if rows and all(row.get("in_test_code") for row in rows):
        component["scope"] = "excluded"


# What an occurrence says of its place (row 1030). Each line: a field of the evidence row, the tag it
# puts before `additionalContext`, and the values that put it (None: any). Every field a row has goes
# into `qrp:occurrence_evidence`, tag or not. A NEW FIELD OF A FINDING IS ONE LINE HERE, and
# tools/export_pki.py takes the table to the Rust writer.
#
# The tags are for the values that are not the code doing the thing, so a reader who sees only the
# occurrence can tell: an occurrence without a tag is plain code in plain code. Measured on certbot
# 2026-09-26: 78 of 389 source findings (20%) were comment evidence and travelled unmarked. A row that
# is no use at all (`_why_named`) is not an occurrence but in `qrp:named_not_used`.
_OCCURRENCE_FIELDS: tuple[tuple[str, str | None, tuple[str, ...] | None], ...] = (
    ("evidence_kind", "[{}]", ("comment", "identifier")),          # row 470
    ("not_a_use_rule", None, None),
    ("build_state", "[build: {}]", ("off", "conditional")),        # row 910
    # Rows 851, 852, 892. A group's `offered: alone` is no such value.
    ("offered", "[offered: {}]", tuple(preproc.OFFERED_SHAPES)),
    ("in_a_template", "[template]", None),
    ("in_test_code", "[test]", None),
    ("in_build_output", "[build output]", None),                   # row 780
    ("provider", None, None),
    ("possible_algorithms", None, None),                           # row 1025
    ("verified_after", None, None),                                # row 594
    ("setting", None, None),
    ("proposal", None, None),
    ("ike_group", None, None),
    ("post_quantum_key_exchange", None, None),
    ("baseline_state", None, None),
    ("use", "[use: {}]", ("not_established",)),                    # row 1031
    ("use_reason", None, None),
)
# A comment, a sentence or a message, and a line that takes the algorithm out (`!RC4`, `#undef`).
_NOT_A_USE = {"comment", "ban"}
# The shapes of preproc.OFFERED_SHAPES that no file read refers to.
_UNUSED_CONSTANT = {"constant", "declared_only"}


def _why_named(item: dict[str, Any]) -> str | None:
    """Why this row is no occurrence, or None where it is one. `use` decides (row 1031); a row
    whose use is not established is for `_set_apart`. Without the field (a scan written
    before 0.63.0) the kind of evidence does."""
    kind, use = "ban" if item.get("banned") else item.get("evidence_kind"), item.get("use")
    # A call that runs, of a family only a comment names, is no sighting of the family either: it stands there with its operation.
    if use == "mention" or (use is None or item.get("family_named_by")) and kind in _NOT_A_USE:
        return item.get("not_a_use_rule") if kind == "comment" and item.get("not_a_use_rule") \
            else kind if kind in _NOT_A_USE else "mention"
    if item.get("build_state") == "off":
        return "build_off"
    # The net of `unseen.py` found what refers to the constant, or could not follow it: no "unused".
    if item.get("offered") in _UNUSED_CONSTANT and use == "not_established" \
            and item.get("use_reason") != unseen.REASON:
        return "unused_constant"
    return None


def _in_doubt(occurrence: dict[str, Any]) -> bool:
    """The file does not settle whether this place is a use (row 1031)."""
    return occurrence["_row"].get("use") == "not_established"


def _family_said(component: dict[str, Any]) -> str | None:
    """The family of an algorithm's component, or of a variant's; None for a key, a certificate or a library."""
    for p in component.get("properties", ()):
        if p["name"] == f"{NS}family":
            return p["value"]
    algorithm = component.get("cryptoProperties", {}).get("assetType") == "algorithm"
    return component["name"] if algorithm else None


def _set_apart(components: list[dict[str, Any]]) -> None:
    """An occurrence is a place where the algorithm is used. A place whose use is not established
    stands in `qrp:not_established`, and where the component has no other, `qrp:use` says so too: the
    row alone decides, not what another file holds. By component, so by variant, and never as unused.
    A library, whose occurrence is its manifest line, is left alone. One line has one answer for one
    family: where another component of the family uses it on the same line (a variant, the static RSA
    key exchange of a suite), the open place is counted and not listed."""
    used = {(o["location"], o.get("line"), family) for c in components if (family := _family_said(c))
            for o in (c.get("evidence") or {}).get("occurrences") or [] if not _in_doubt(o)}
    for component in components:
        places = (component.get("evidence") or {}).get("occurrences") or []
        doubt = [o for o in places if _in_doubt(o)]
        if not doubt or component["type"] != "cryptographic-asset":
            continue
        properties = component.setdefault("properties", [])
        if len(doubt) == len(places):
            properties.append({"name": f"{NS}use", "value": "not_established"})
            del component["evidence"]["occurrences"]
            if not component["evidence"]:
                del component["evidence"]
        else:
            component["evidence"]["occurrences"] = [o for o in places if not _in_doubt(o)]
        component["_apart"] = doubt                         # `_reached_properties` reads them too
        family, every = _family_said(component), len(doubt)
        doubt = [o for o in doubt if (o["location"], o.get("line"), family) not in used]
        if len(doubt) < every:
            properties.append({"name": f"{NS}used_on_the_same_line:count", "value": str(every - len(doubt))})
        if not doubt:
            continue
        listed = [{"location": o["location"], "line": o["line"], "context": o["additionalContext"],
                   **{k: o["_row"][k] for k in ("operation", "use_reason", "build_gate")
                      if o["_row"].get(k)}} for o in doubt[:_NAMED_LISTED]]
        properties += [
            *_cut("not_established", len(doubt)),
            {"name": f"{NS}not_established", "value": json.dumps(listed, ensure_ascii=False)},
            {"name": f"{NS}not_established:count", "value": str(len(doubt))}]


def _said_of_place(item: dict[str, Any]) -> dict[str, Any]:
    """The fields of _OCCURRENCE_FIELDS the row has; how it was found is the basis of an asset."""
    row = {**item, "evidence_kind": item.get("evidence_kind") or item.get("basis")}
    return {field: row[field] for field, _, _ in _OCCURRENCE_FIELDS if row.get(field)}


def _context(item: dict[str, Any], text: str | None = None) -> str:
    """The matched text, prefixed with what kind of place it sits in.

    Composable, because a place can be both: a name inside a test fixture gets
    `[identifier][test]`. Anything that is plain code in plain code gets no prefix, so an
    unprefixed occurrence means exactly what it used to mean.
    """
    if text is None:
        text = item.get("excerpt") or item.get("description", "")
    tags = [tag.format(item[field]) for field, tag, values in _OCCURRENCE_FIELDS
            if tag and item.get(field) and (values is None or item[field] in values)]
    # The code's own statement that this digest is not a security use (row 147): kept in
    # the inventory, and said where the occurrence is, as the scan result says it.
    if item.get("role") == "non_security_use":
        tags.append("[non_security_use]")
    # Row 519: a KMS SDK call's key is in the KMS (`key_location`).
    if item.get("key_location") and "command_type" not in item:
        tags.append(f"[key: {item['key_location']}]")
    # The owner of this place, by CODEOWNERS (ZA-OPRAVYANE row 94). Per occurrence, because
    # a component is an algorithm and one algorithm sits in many teams' code; with the line
    # that said it, because it is the file's assumption and not a fact.
    if item.get("owners"):
        tags.append(f"[owners: {' '.join(item['owners'])} per {item['owners_source']}]")
    elif item.get("unowned_by"):
        # Row 174: said, so an occurrence nobody owns is not mistaken for one never checked.
        tags.append(f"[owners: none per {item['unowned_by']}]")
    return f"{''.join(tags)} {text}" if tags else text


# Findings that are not algorithms. Signing commands are counted in the document
# properties; embedded keys become related-crypto-material below.
_NOT_ALGORITHMS = {"signing_command", "private_key", "public_key_encryption"}


def _findings_digest(scan_result: dict[str, Any]) -> str:
    import hashlib
    import json
    material = {
        "findings": sorted((f["algorithm_family"], f["classification"])
                           for f in scan_result["findings"]),
        # Embedded-key items carry neither an algorithm nor a command type; every
        # part is made a string so mixed items sort.
        "evidence": sorted((str(e.get("path")), str(e.get("line")),
                            str(e.get("algorithm") or e.get("command_type") or e.get("description")))
                           for items in scan_result["evidence"].values() for e in items),
        "scope": {k: scan_result["coverage"]["scope"].get(k)
                  for k in ("files_present", "files_examined", "files_not_examined")},
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True, default=str).encode()).hexdigest()


def _certificate_components(located: list[dict[str, Any]],
                            algorithm_refs: set[str]) -> list[dict[str, Any]]:
    """Each parsed certificate as an asset of type `certificate` (release C), one per DER
    digest however many files carry it, with the subject key as related material.

    The subject key is nested inside the first certificate that names it, and the others
    point at it by `subjectPublicKeyRef`. It used to stand at the top level with no
    occurrence of its own -- a claim located nowhere, which Cryben's scorer counts as a
    false positive (qrp-pokazateli kragg-2). Where it is, is where its certificate is.

    Validity is data: notValidBefore/After are the certificate's own, and nothing here
    says whether it has expired, which would make the document a function of the clock."""
    certs: dict[str, list[dict[str, Any]]] = {}
    for item in located:
        if item.get("certificate") and item.get("evidence_kind") not in _NOT_A_USE:
            certs.setdefault(item["certificate"]["sha256"], []).append(item)

    def algorithm_ref(family: str | None, detail: Any = None) -> str | None:
        """The component of the parameter set, curve or size the key has, which holds this
        certificate's own row; where there is none, the family's."""
        for name in (f"{family}-{detail}" if family and detail else None, family):
            if name and _ref("crypto", name) in algorithm_refs:
                return _ref("crypto", name)
        return None

    keys: dict[str, dict[str, Any]] = {}
    out: list[dict[str, Any]] = []
    for digest, rows in sorted(certs.items()):
        cert = rows[0]["certificate"]
        key = cert["public_key"]
        properties: dict[str, Any] = {"subjectName": cert["subject"],
                                      "issuerName": cert["issuer"],
                                      "notValidBefore": cert["not_before"],
                                      "notValidAfter": cert["not_after"]}
        signature_families = cert["signature_algorithm"]["families"]
        detail = key.get("curve") or key.get("parameter_set") or key.get("size")
        # A checked self-signature: the signing key is the subject key, so its size is known.
        signature_ref = algorithm_ref(
            signature_families[0] if signature_families else None,
            detail if cert.get("self_signature_verified") and not key.get("composite")
            else None)
        if signature_ref:
            properties["signatureAlgorithmRef"] = signature_ref
        nested = None
        if key.get("algorithm") and not key.get("composite"):
            key_ref = _ref("public-key", f"{key['algorithm']}-{detail}" if detail
                           else key["algorithm"])
            if key_ref not in keys:
                material: dict[str, Any] = {"type": "public-key"}
                if algorithm_ref(key["algorithm"], detail):
                    material["algorithmRef"] = algorithm_ref(key["algorithm"], detail)
                if key.get("size"):
                    material["size"] = key["size"]
                keys[key_ref] = {
                    "type": "cryptographic-asset",
                    "bom-ref": key_ref,
                    "name": " ".join(str(p) for p in (key["algorithm"], detail) if p)
                            + " public key",
                    "cryptoProperties": {"assetType": "related-crypto-material",
                                         "relatedCryptoMaterialProperties": material,
                                         **({"oid": key["oid"]} if key.get("oid") else {})},
                    "properties": [{"name": f"{NS}basis", "value": "certificate_subject_key"}]
                                  + ([{"name": f"{NS}curve", "value": key["curve"]}]
                                     if key.get("curve") else []),
                }
                nested = keys[key_ref]
            properties["subjectPublicKeyRef"] = key_ref
        properties["certificateFormat"] = "X.509"
        seen: set[tuple[str, int]] = set()
        occurrences = []
        for row in rows:
            if (row["path"], row["line"]) not in seen:
                seen.add((row["path"], row["line"]))
                occurrences.append(_occurrence(row))
        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": f"certificate:{digest}",
            "name": cert["subject"] or f"certificate {digest[:16]} (empty subject)",
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "cryptoProperties": {"assetType": "certificate",
                                 "certificateProperties": properties},
            "properties": [
                {"name": f"{NS}basis", "value": "parsed_certificate"},
                {"name": f"{NS}serial", "value": cert["serial"]},
                {"name": f"{NS}signatureAlgorithm",
                 "value": f"{cert['signature_algorithm']['name']} "
                          f"({cert['signature_algorithm']['oid']})"},
                {"name": f"{NS}subjectPublicKey",
                 "value": " ".join(str(key[k]) for k in ("algorithm", "size", "curve",
                                                         "parameter_set") if key.get(k))},
                {"name": f"{NS}selfSigned", "value": "true" if cert["self_signed"] else "false"},
                # Batch 0.61.0: why a self-signature was not checked (the library may lack it).
                *([{"name": f"{NS}selfSignatureNotChecked", "value": cert["self_signature_not_checked"]}]
                  if cert.get("self_signature_not_checked") else []),
                # Row 989: basicConstraints, three states (absent says nothing).
                {"name": f"{NS}isCA", "value": {True: "true", False: "false"}.get(
                    cert.get("is_ca"), "not stated: " + {
                        "no_basic_constraints": "no basicConstraints",
                        "extensions_unreadable": "the extensions did not parse"}.get(
                        str(cert.get("is_ca_not_stated")), "not read"))},
                *([{"name": f"{NS}pathLenConstraint", "value": str(cert["path_length"])}]
                  if cert.get("path_length") is not None else []),
                {"name": f"{NS}encoding",
                 "value": ", ".join(sorted({r["certificate"]["format"] for r in rows}))},
            ],
            "evidence": {"occurrences": occurrences},
        }
        _scope(component, rows)
        if nested:
            component["components"] = [nested]
        out.append(component)
    return out


def _finding_properties(finding: dict[str, Any]) -> list[dict[str, str]]:
    """What a finding says beyond its classification, as properties."""
    out: list[dict[str, str]] = []
    # Row 183: present in the files, compiled only under a build switch nothing turns on.
    if finding.get("not_enabled"):
        out.append({"name": f"{NS}not_enabled",
                    "value": finding["not_enabled"]["basis"]})
    # Row 991: the family's rows by preprocessor state (row 910), and why it is not counted.
    if finding.get("build_states"):
        out.append({"name": f"{NS}build_states",
                    "value": json.dumps(finding["build_states"])})
    if finding.get("not_built_by_default"):
        out.append({"name": f"{NS}not_built_by_default",
                    "value": finding["not_built_by_default"]})
    # Batch 0.59.0: only constants, declarations and the like name it: available, not counted.
    if finding.get("available_not_ready"):
        out.append({"name": f"{NS}available_not_ready", "value": finding["available_not_ready"]})
    # Row 463: every use is a name this file defines (`mlkem_key`, `kyber_exchange`) or
    # another identifier row: the summary does not count it, and the component says so.
    if finding.get("identifier_only"):
        out.append({"name": f"{NS}identifier_only", "value": "true"})
    # Row 690: named in Python only by uncalled imports and type annotations: not counted.
    if finding.get("named_without_a_call"):
        out.append({"name": f"{NS}named_without_a_call", "value": "true"})
    # Row 594: every row is a decode a verification follows -- low, and not counted.
    if finding.get("verified_after_only"):
        out.append({"name": f"{NS}verified_after_only", "value": "true"})
    if finding.get("classification_if_used"):
        out.append({"name": f"{NS}classification_if_used",
                    "value": finding["classification_if_used"]})
    # The modules the evidence names, one JSON array like every other list here.
    # Not `certificationLevel`: that field states a validation, and nothing in a
    # file establishes one. Not `implementationPlatform`: that is a CPU.
    if finding.get("providers"):
        out.append({
            "name": f"{NS}providers",
            "value": json.dumps(finding["providers"], ensure_ascii=False)})
        out.append({
            "name": f"{NS}provider_validation", "value": PROVIDER_VALIDATION})
    # The version a manifest pins for the provider, and where an openssl.cnf
    # activates the FIPS provider -- both read from files, neither a validation.
    if finding.get("provider_pins"):
        out.append({
            "name": f"{NS}provider_pins",
            "value": json.dumps(finding["provider_pins"], ensure_ascii=False)})
    if finding.get("fips_provider_configured_in"):
        out.append({
            "name": f"{NS}provider_configuration",
            "value": ("FIPS provider activated in "
                      + ", ".join(finding["fips_provider_configured_in"])
                      + "; whether the process running this code loads that "
                        "configuration is not in the files")})
    # A pinned image that cannot negotiate the group at every place it is used: the
    # scan's summary does not count it as ready, and the component says why.
    if finding.get("not_negotiable_by"):
        out.append({
            "name": f"{NS}not_negotiable_by",
            "value": json.dumps(finding["not_negotiable_by"], ensure_ascii=False)})
    # Offered alone beside a hybrid on the same line: its classical fallback (row 99).
    if finding.get("fallback_beside_hybrid"):
        out.append({
            "name": f"{NS}fallback_beside_hybrid",
            "value": json.dumps(finding["fallback_beside_hybrid"], ensure_ascii=False)})
    # ML-KEM with no classical half at these places (row 555).
    if finding.get("standalone_pqc"):
        out.append({
            "name": f"{NS}standalone_pqc",
            "value": json.dumps(finding["standalone_pqc"], ensure_ascii=False)})
    return out


# What a finding reads from its rows: a provider, a place, a use. A variant (a parameter set,
# curve or key size) says these from its own rows only (row 1043); what is left is said of the
# family as a whole and is true of each variant.
_FROM_ROWS = {"build_states", "providers", "provider_pins", "fips_provider_configured_in",
              "not_negotiable_by", "fallback_beside_hybrid", "standalone_pqc"}


def _of_rows(finding: dict[str, Any], rows: list[dict[str, Any]],
             scan_result: dict[str, Any]) -> dict[str, Any]:
    """The finding as these rows alone say it."""
    out = {k: v for k, v in finding.items() if k not in _FROM_ROWS}
    places = {f"{r['path']}:{r['line']}" for r in rows}
    used = [r for r in rows if r.get("evidence_kind") not in _NOT_A_USE]
    states = {"active": 0, "conditional": 0, "off": 0}
    for r in used:
        states[r.get("build_state", "active")] += 1
    pins: dict[str, set[str]] = {}
    for r in rows:
        if r.get("provider_pin"):
            pins.setdefault(r["provider"], set()).add(
                f"{r['provider_pin']['version']} ({r['provider_pin']['pinned_in']})")
    images = {f"{s['image']} ({s['path']}:{s['line']})"
              for s in scan_result["evidence"].get("library_support") or []
              if s.get("not_negotiable") and places & set(s.get("group_places") or [])}
    own = {
        "build_states": states if states["conditional"] or states["off"] else None,
        "providers": sorted({r["provider"] for r in rows if r.get("provider")}),
        "provider_pins": {name: min(said) for name, said in sorted(pins.items())
                          if len(said) == 1},
        "fips_provider_configured_in": [
            p for p in finding.get("fips_provider_configured_in") or []
            if any(p in (r.get("fips_provider_configured_in") or []) for r in rows)],
        "not_negotiable_by": sorted(images) if finding.get("not_negotiable_by") else None,
        "fallback_beside_hybrid": [p for p in finding.get("fallback_beside_hybrid") or []
                                   if p in places],
        "standalone_pqc": sorted({f"{r['path']}:{r['line']}" for r in rows
                                  if r.get("standalone_pqc")}),
        "identifier_only": bool(used) and all(r.get("evidence_kind") == "identifier"
                                              for r in used),
        "verified_after_only": bool(used) and all(r.get("verified_after") for r in used),
    }
    out.update({k: v for k, v in own.items() if v})
    return out


# The order of a named curve's base point, in bits: SEC 2 v2.0 section 2 (secp*), FIPS 186-4
# appendix D (P-*), RFC 5639 section 3 (brainpool*). A curve named without a key size read
# was reported `undetermined` although the curve fixes it (Daniel Stokes, 10.11.2026).
_CURVE_BITS = {name: bits for bits, names in {
    192: ("p-192", "secp192r1", "prime192v1"),
    224: ("p-224", "secp224r1"),
    256: ("p-256", "secp256r1", "prime256v1", "secp256k1", "brainpoolp256r1"),
    384: ("p-384", "secp384r1", "brainpoolp384r1"),
    521: ("p-521", "secp521r1"),
    512: ("brainpoolp512r1",),
}.items() for name in names}


def _size_and_status(family: str, finding: dict[str, Any], sizes: list[int],
                     curve: str | None = None) -> list[dict[str, str]]:
    """`qrp:key_size` and the classical status with its source, for one component of an RSA,
    DSA, DH or EC family (ZA-OPRAVYANE rows 181, 182). The size is this component's own --
    a child's, never the family's smallest -- and `undetermined` where none was read, never
    left out. Not on a post-quantum or fixed-size component: no size decides anything there."""
    if family not in SIZED_FAMILIES or finding.get("classification") != "classical_vulnerable":
        return []
    if len(sizes) == 1:
        said, size = str(sizes[0]), sizes[0]
    elif len(sizes) > 1:
        said, size = "several: see qrp:observedKeySizes", min(sizes)
    elif curve:
        said, size = f"set by the curve {curve}", _CURVE_BITS.get(curve.lower().replace("nist ", ""))
    else:
        said, size = "undetermined", None
    out = [{"name": f"{NS}key_size", "value": said}]
    status = classical_status(family, size)
    if status:
        if len(sizes) > 1:
            status = {"status": status["status"],
                      "source": f"for the smallest, {min(sizes)} bits: {status['source']}"}
        out += [{"name": f"{NS}classical_status", "value": status["status"]},
                {"name": f"{NS}classical_status_source", "value": status["source"]}]
    return out


def _parameter_components(family: str, finding: dict[str, Any],
                          by_parameter: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]],
                          family_by_ref: dict[str, str],
                          scan_result: dict[str, Any], beside: bool) -> list[dict[str, Any]]:
    """One algorithm component per (family, parameter set / curve / key size) the occurrences
    name: RSA-2048 apart from RSA-3072, ECDSA-P-256 apart from ECDSA-P-384 (release 3b, M4c;
    CISA M-23-02 item 4 asks for the key length of each asset). `parameterSetIdentifier` is the
    parameter set, or the key size in bits (the schema's own example: "in AES128, '128'
    identifies the key length in bits"); the curve has its own field."""
    def order(label: str) -> tuple:
        fields = by_parameter[label][0]
        return (fields.get("key_size") or 0, label)

    out: list[dict[str, Any]] = []
    for label in sorted(by_parameter, key=order):
        fields, items = by_parameter[label]
        sizes = [fields["key_size"]] if "key_size" in fields else []
        m4, oid, _ = _m4_fields(family, _primitive(family, items), sizes, items)
        identifier = fields.get("parameter_set") or (str(fields["key_size"]) if sizes else None)
        name = fields.get("name") or f"{family}-{label}"
        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": _ref("crypto", name),
            "name": name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": _primitive(family, items),
                    **({"parameterSetIdentifier": identifier} if identifier else {}),
                    **m4,
                },
                **({"oid": oid} if oid else {}),
            },
            "properties": [
                {"name": f"{NS}classification", "value": finding["classification"]},
                {"name": f"{NS}quantum_vulnerable",
                 "value": "true" if finding["quantum_vulnerable"] else "false"},
                {"name": f"{NS}family", "value": family},
            ],
        }
        for key in ("pqc_family", "pqc_status"):
            if finding.get(key):
                component["properties"].append({"name": f"{NS}{key}", "value": finding[key]})
        component["properties"] += _size_and_status(family, finding, sizes, fields.get("curve"))
        said = _of_rows(finding, items, scan_result)
        if beside:       # the family's own component is written, and counts the states of all
            said.pop("build_states", None)
            said.pop("not_built_by_default", None)
        component["properties"] += _finding_properties(said)
        _evidence(component, items)
        _scope(component, items)
        family_by_ref[component["bom-ref"]] = family
        out.append(component)
    return out


def _key_components(scan_result: dict[str, Any], components: list[dict[str, Any]],
                    family_by_ref: dict[str, str]) -> list[dict[str, Any]]:
    """Row 502: one related-crypto-material component per key, not one for all of them.

    A private key from evidence.embedded_keys, and (row 503) a public-key PEM that parsed, from
    its source row. `algorithmRef` is the algorithm component with an occurrence at the key's
    own file and line, of the key's family, where there is exactly one; otherwise none. A key
    that did not parse keeps the generic name and says why."""
    at: dict[tuple[str, Any], list[str]] = {}
    for c in components:
        if c.get("cryptoProperties", {}).get("assetType") != "algorithm":
            continue
        for o in (c.get("evidence") or {}).get("occurrences", []):
            at.setdefault((o["location"], o.get("line")), []).append(c["bom-ref"])
    # Row 526: a PPK's secret is a secret key, not a private key.
    keys = [("secret-key" if k.get("key_material") == "shared secret" else "private-key", k)
            for k in scan_result["evidence"]["embedded_keys"]] + [
        ("public-key", k) for k in scan_result["evidence"].get("source_code", [])
        if k.get("key_material") == "public key"]
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for kind, k in keys:
        family = k.get("key_algorithm") if kind == "private-key" else k.get("algorithm")
        size = k.get("key_size")
        rcm: dict[str, Any] = {"type": kind}
        if family:
            refs = [r for r in at.get((k["path"], k["line"]), [])
                    if family_by_ref.get(r) == family]
            if len(set(refs)) == 1:
                rcm["algorithmRef"] = refs[0]
        if isinstance(size, int) and not isinstance(size, bool):
            rcm["size"] = size
        if kind == "secret-key":
            # Row 795: a framework's secret (ASP.NET machineKey, SECRET_KEY) by its own type.
            label = ("PPK (RFC 8784) secret key" if k.get("type") == "strongSwan PPK secret"
                     else k.get("type") or "Secret key")
            name = label + (f", {size} bits" if isinstance(size, int) else "")
        elif family:
            name = (f"{family}-{size}" if isinstance(size, int) else family) + (
                " private key" if kind == "private-key" else " public key")
        else:
            name = "Embedded private key material"
        # The slug alone folds `a_b.pem` and `a-b.pem` together; the exact place is hashed in.
        place = f"{kind}|{k['path']}|{k['line']}"
        if kind == "secret-key" and k.get("type") != "strongSwan PPK secret":
            place += f"|{k.get('type')}"  # row 795: two keys of one machineKey element
        if place in seen:
            continue
        seen.add(place)
        ref = _ref(kind, f"{k['path']}-{k['line']}") + "-" + hashlib.sha256(
            place.encode("utf-8", "backslashreplace")).hexdigest()[:8]
        properties = []
        if k.get("curve"):
            properties.append({"name": f"{NS}curve", "value": str(k["curve"])})
        if k.get("key_unread"):
            properties.append({"name": f"{NS}key_unread", "value": str(k["key_unread"])})
        elif kind == "private-key" and not family:
            properties.append({"name": f"{NS}key_unread", "value": "family_not_named"})
        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": rcm},
            "evidence": {"occurrences": [
                _occurrence({"basis": "key_material", **k},
                            k.get("excerpt") or k.get("description", ""))]},
        }
        _scope(component, [k])
        if properties:
            component["properties"] = properties
        out.append(component)
    return out


# The TLS hybrid groups of HYBRIDS (detectors.py): the ones a TLS protocol component can name
# as its key exchange. The SSH and IKE hybrids configure another protocol.
# Rows 477, 478: a composite ML-DSA signature (RFC 10073) by its name, with its OID and pre-hash.
_COMPOSITES = {name: (oid, prehash) for oid, (name, _, _, prehash) in oids.COMPOSITE_ML_DSA.items()}

_TLS_HYBRIDS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
                "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00", "curveSM2MLKEM768",
                # Row 711 (detectors.HYBRIDS).
                "SecP256r1MLKEM512", "MLKEM512X25519", "MLKEM1024X448"}


# Rows 1027, 1028: what a protocol supports, as the PKI Consortium's profile reads it: "Services and
# other protocols have no `cipherSuites`. They declare the supported sets as repeated properties
# `pkic:profile:keyExchangeSupported` and `pkic:profile:authenticationSupported`" (pkic/cbom at
# 216dc19e, docs/methodology/mapping-cyclonedx-spdx.md, "Supported and in use").
def _supported(protocol: dict[str, Any], what: str, names: list[str]) -> None:
    protocol["properties"] += [{"name": f"pkic:profile:{what}Supported", "value": name}
                               for name in dict.fromkeys(names)]


# IANA, TLS Supported Groups (tls-parameters-8, updated 2026-12-23): the registry's spelling of the
# groups of assets.CLASSICAL_GROUPS where it is not the lower-cased one, and other names of its curves
# (SEC 2 / FIPS 186-4; Go's CurveP256).
_IANA_GROUPS = {
    **{f"{prefix}{bits}": f"secp{bits}r1" for prefix in ("p", "curvep") for bits in (256, 384, 521)},
    "prime256v1": "secp256r1", "curvesm2": "curveSM2",
    **{f"brainpoolp{bits}r1{tls13}": f"brainpoolP{bits}r1{tls13}"
       for bits in (256, 384, 512) for tls13 in ("", "tls13")},
    **{f"gc{n}": f"GC{n.upper()}" for n in ("256a", "256b", "256c", "256d", "512a", "512b", "512c")},
}


def _iana_group(written: str) -> str:
    """A classical TLS group by its IANA name; as written where the registry has none."""
    constant = GROUP_CONSTANT.fullmatch(written)
    key = (constant.group(1) if constant else written).lower().replace("-", "").replace("_", "")
    return _IANA_GROUPS.get(key) or (key if key in CLASSICAL_GROUPS else written)


def _tls_links(scan_result: dict[str, Any], hybrid_built) -> dict[str, dict[str, Any]]:
    """Rows 465, 475: by file, the TLS groups and the cipher suites the file configures.

    The link is by file, and said so (`qrp:linked_by`): a protocol version pinned in a file is
    joined to the groups and suites the same file sets, never to another file's. A group goes
    to every version the file pins, a hybrid (a TLS 1.3 group) only to TLS 1.3 or an unversioned
    pin; a TLS 1.3 suite (TLS_AES_*) only to TLS 1.3, the other suites to the other pins,
    because nginx's `ssl_ciphers` and OpenSSL's CipherString do not set TLS 1.3 suites."""
    out: dict[str, dict[str, Any]] = {}
    for item in scan_result["evidence"].get("tls_groups", []):
        groups = out.setdefault(item["path"], {"groups": [], "hybrids": [], "suites": []})
        ref = _ref("tls-group", f"{item['group']}-offered-alone")
        if ref not in groups["groups"]:
            groups["groups"].append(ref)
    for item in scan_result.get("hybrid_names", []):
        if item["name"] in _TLS_HYBRIDS and hybrid_built(item):
            links = out.setdefault(item["path"], {"groups": [], "hybrids": [], "suites": []})
            ref = _ref("hybrid", item["name"])
            if ref not in links["hybrids"]:
                links["hybrids"].append(ref)
    for item in scan_result.get("cipher_suites", []):
        links = out.setdefault(item["path"], {"groups": [], "hybrids": [], "suites": []})
        for suite in item["suites"]:
            if all(s["name"] != suite["name"] for s in links["suites"]):
                links["suites"].append(suite)
    return out


def _link_for(links: dict[str, Any] | None, version: str | None) -> dict[str, Any]:
    """What one plain TLS version pin is linked to, from its file's links."""
    if not links:
        return {}
    tls13 = version in (None, "TLSv1.3")
    groups = links["hybrids"] + links["groups"] if tls13 else list(links["groups"])
    suites = [s["name"] for s in links["suites"]
              if version is None or s["tls13"] == (version == "TLSv1.3")]
    return {k: v for k, v in (("groups", groups), ("suites", suites)) if v}


def _resolve_refs(wanted: list[str], refs: set[str]) -> list[str]:
    """The refs among `wanted` the document holds; a family component replaced by its parameter
    children (release 3d) resolves to them. Never a ref to nothing."""
    out: list[str] = []
    for ref in wanted:
        found = [ref] if ref in refs else (
            sorted(r for r in refs if r.startswith(ref + "-")) if ref.startswith("crypto:") else [])
        out.extend(r for r in found if r not in out)
    return out


def _summary_properties(summary: dict[str, Any]) -> list[dict[str, str]]:
    out = [{"name": f"{NS}summary:pqc_readiness", "value": str(summary.get("pqc_readiness"))}]
    if summary.get("by_role") is not None:
        out.append({"name": f"{NS}summary:by_role",
                    "value": json.dumps(summary["by_role"], ensure_ascii=False)})
    if summary.get("readiness_not_established"):
        out.append({"name": f"{NS}summary:readiness_not_established",
                    "value": json.dumps(summary["readiness_not_established"], ensure_ascii=False)})
    for key in ("readiness_open", "tls_question_open", "test_code_set_aside"):
        if summary.get(key):
            out.append({"name": f"{NS}summary:{key}", "value": json.dumps(summary[key], ensure_ascii=False)})
    return out


def _said_by_name(fixed: dict[str, Any] | None, asset: dict[str, Any]) -> list[dict[str, str]]:
    """Row 1012: which algorithms the policy fixes and by what source, or that none is known."""
    out: list[dict[str, str]] = []
    if asset.get("security_policy"):
        out.append({"name": f"{NS}algorithms", "value": (
            "not established" if fixed is None
            else json.dumps(fixed["units"]) if fixed.get("units") else "none")})
    if fixed and fixed["algorithms"]:
        out.append({"name": f"{NS}linked_by", "value": (
            "the name: the algorithms this policy or profile fixes; a component with qrp:basis "
            f"implied_by_protocol was not seen in the files. Source: {fixed['source']}")})
    elif fixed:
        out.append({"name": f"{NS}linked_by", "value": (
            "the name: this policy fixes no algorithm, so its entry in cipherSuites links to "
            f"nothing. Source: {fixed['source']}")})
    return out


def _implied_components(named: list[tuple[dict[str, Any], dict[str, Any], str]],
                        components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Row 1012: link each policy to the algorithms it fixes, and return the components of those
    the document does not already hold from the scan's own evidence. They are no finding: they
    have no occurrence, no classification, and stay out of `compositions`.

    The links stand in `cipherSuites`, never in `cryptoRefArray`: a policy says what can be used, and
    the PKI Consortium's profile reads `cryptoRefArray` as what is in use (pkic/cbom,
    mapping-cyclonedx-spdx.md, "Supported and in use"); a scan of source does not show that.

    An algorithm the scan did see has one component, its own, whichever module made it: the suites
    link to it and it gets `implied_by` and `implied_source`; its places stay the scan's."""
    by_ref = {c["bom-ref"]: c for c in components}
    held = {c["bom-ref"]: c["name"] for c in components}
    by: dict[str, tuple[list[str], list[str]]] = {}
    seen_by: dict[str, tuple[list[str], list[str]]] = {}

    def ref(name: str, protocol: str, source: str) -> str:
        own = implied.HELD.get(name)
        if own not in held:
            own = _ref("crypto", name) if held.get(_ref("crypto", name)) == name else None
        policies, sources = (by.setdefault(name, ([], [])) if own is None
                             else seen_by.setdefault(own, ([], [])))
        for value, seen in ((protocol, policies), (source, sources)):
            if value not in seen:
                seen.append(value)
        return own or _ref("implied", name)

    for protocol, fixed, kind in named:
        refs = {a: ref(a, protocol["name"], fixed["source"]) for a in fixed["algorithms"]}
        pp = protocol["cryptoProperties"]["protocolProperties"]
        suites = [{"name": s, "algorithms": list(dict.fromkeys(
            refs[a] for a in implied.SUITES[s] if a in refs))} for s in fixed["suites"]]
        # What no suite of its own holds (all of an OPC UA policy, the groups of an AWS one) stands
        # under the policy's name.
        placed = {r for s in suites for r in s["algorithms"]}
        rest = [r for r in dict.fromkeys(refs.values()) if r not in placed]
        if rest or not suites:
            suites.append({"name": protocol["name"], "algorithms": rest})
        pp["cipherSuites"] = suites

        # Row 1028: the same as the profile's properties, by the names of the components linked to.
        # Of a TLS policy only its hybrid groups: ECDHE is no group, and the certificate decides who
        # signs. An OPC UA policy without a key agreement unit has one for RSA encryption
        # (opcua.UNITS); `pke` is no key exchange for the profile's tools, so it is said here.
        def names(*primitives: str) -> list[str]:
            return [held.get(refs[a], a) for a in fixed["algorithms"]
                    if implied.ALGORITHMS[a]["primitive"] in primitives]

        if kind == "tls":
            _supported(protocol, "keyExchange", names("kem"))
            continue
        _supported(protocol, "keyExchange",
                   names("key-agree", "kem") or (names("pke") if kind == "opcua" else []))
        _supported(protocol, "authentication", names("signature"))
    for own, (policies, sources) in seen_by.items():
        by_ref[own].setdefault("properties", []).extend([
            {"name": f"{NS}implied_by", "value": json.dumps(policies, ensure_ascii=False)},
            {"name": f"{NS}implied_source", "value": "; ".join(sources)}])
    return [implied.component(name, _ref("implied", name), policies, sources,
                              lambda k, v: {"name": f"{NS}{k}", "value": v})
            for name, (policies, sources) in sorted(by.items())]


def _link_same_line(protocols: list[dict[str, Any]], components: list[dict[str, Any]],
                    family_by_ref: dict[str, str], in_use_at: dict[tuple, dict[str, Any]],
                    offered_as: dict[str, str], halves: dict[str, list[str]]) -> None:
    """Row 1012: an SSH or IKE row links to the algorithm components the scan found in use on the
    row's own lines (`KexAlgorithms ...`, a key line, the first post-quantum proposal). In
    `cipherSuites`, as in `_implied_components`: the lines say what is offered. Row 1028: and in the
    profile's two properties, a key exchange once, by the name the line offers it under -- not the
    families and halves the scan reads in that name as well. An EC row is the key or the curve of
    the algorithm beside it, so it is named only where nothing else is."""
    at: dict[tuple, list[tuple[str, str | None]]] = {}
    for c in components:
        if (c.get("cryptoProperties") or {}).get("assetType") != "algorithm":
            continue
        family = family_by_ref.get(c["bom-ref"])
        for o in c.get("evidence", {}).get("occurrences", []):
            if family is None or (o["location"], o["line"], family) in in_use_at:
                at.setdefault((o["location"], o["line"]), []).append(
                    (c["bom-ref"], o.get("_row", {}).get("role")))
    by_ref = {c["bom-ref"]: c for c in components}
    for protocol in protocols:
        found = [x for o in (protocol.get("evidence") or {}).get("occurrences", [])
                 for x in at.get((o["location"], o["line"]), [])]
        refs = sorted({r for r, _ in found})
        if refs:
            protocol["cryptoProperties"]["protocolProperties"]["cipherSuites"] = [
                {"name": protocol["name"], "algorithms": refs}]
            protocol["properties"].append({"name": f"{NS}linked_by", "value": (
                "same line: the algorithms found on the lines of these occurrences; what the "
                "protocol uses besides them is not stated by those lines")})
        named = [r for r in refs if r in offered_as]
        parts = {family_by_ref.get(half) for r in named for half in halves.get(r, [])} | {
            p["value"] for r in named for p in by_ref[r]["properties"] if p["name"] == f"{NS}family"}

        def plain(ref: str, *primitives: str) -> bool:
            return (ref in family_by_ref and by_ref[ref]["cryptoProperties"]["algorithmProperties"]
                    ["primitive"] in primitives)

        def names(own: list[str]) -> list[str]:
            return [offered_as.get(r, by_ref[r]["name"]) for r in
                    [r for r in own if family_by_ref.get(r) != "EC"] or own]

        _supported(protocol, "keyExchange", names(named + [
            r for r in refs if plain(r, "key-agree", "kem") and family_by_ref[r] not in parts]))
        _supported(protocol, "authentication", names(
            [r for r in refs if plain(r, "signature") or (r, "signature") in found]))


def _by_installed_version(rows: list[dict[str, Any]]
                          ) -> list[tuple[str | None, list[dict[str, Any]]]]:
    """The rows of one library, apart where lockfiles say that several versions of it are installed:
    each is a component. go.sum is no such list, it keeps the hashes of versions no longer used
    (go.dev/ref/mod#go-sum-files), and what manifests ask for stays together (row 165)."""
    installed = {d["version"] for d in rows if d.get("version") and assets.states_installed(d["path"])}
    if len(installed) < 2:
        return [(None, rows)]
    # Keyed as the bom-ref will spell it, so that no two components share one.
    parts: dict[str, list[dict[str, Any]]] = {}
    for d in rows:
        version = d.get("version")
        parts.setdefault(_ref("", version) if version in installed else "", []).append(d)
    return [(key or None, part) for key, part in sorted(parts.items())]


def _library_purl(rows: list[dict[str, Any]], versions: list[str]) -> dict[str, str]:
    """The package URL the rows agree on; without a version where they name several."""
    urls = [url for d in rows if (url := assets.purl(d))]
    bases = {url.rpartition("@")[0] for url in urls}
    if len(bases) != 1 or any(d.get("replaced_by") for d in rows):
        return {}
    return {"purl": urls[0] if len(versions) == 1 else bases.pop()}


def _library_links(components: list[dict[str, Any]],
                   libraries: dict[tuple[str, str], list[str]]) -> list[dict[str, Any]]:
    """The algorithms the code takes from a declared library, as `provides` ("a cryptographic library
    which implements a cryptographic algorithm"). Only what a row says: its `provider`, whose
    package detectors.PROVIDER_PACKAGES names, or, in a Python file, a symbol resolved through the
    file's imports to the package's own module. What a library could do besides stays in
    `qrp:implements`. With two installed versions the row does not say which one."""
    modules = {assets._py_module(package): (ecosystem, package)
               for ecosystem, package in libraries if ecosystem == "pypi"}
    given: dict[str, set[str]] = {}
    for component in components:
        if (component.get("cryptoProperties") or {}).get("assetType") != "algorithm":
            continue
        for o in component.get("evidence", {}).get("occurrences", []):
            package = PROVIDER_PACKAGES.get(o.get("_row", {}).get("provider") or "")
            if package is None and str(o["location"]).endswith(".py"):
                package = modules.get(str(o.get("symbol") or "").split(".")[0])
            refs = libraries.get(package) if package else None
            if refs and len(refs) == 1:
                given.setdefault(refs[0], set()).add(component["bom-ref"])
    return [{"ref": ref, "provides": sorted(refs)} for ref, refs in sorted(given.items())]


def _symmetric_variants(scan_result: dict[str, Any]) -> dict[tuple, tuple[str, str]]:
    """(path, line, family) of a place the `symmetric` section names more closely than the family's
    own component does -> (label, name) of that variant: `3DES` in CBC mode is `3DES-CBC`. The
    core's row of the line goes to that component, as an RSA row goes to `RSA-2048`."""
    out = {}
    for row in (scan_result.get("symmetric") or {}).get("places") or []:
        name = standards.variant(row)
        for family in (row["algorithm"], *(["AES-ECB"] if row.get("mode") == "ecb" else [])):
            if name != family:
                out[row["path"], row["line"], family] = (name.removeprefix(family + "-"), name)
    return out


def _symmetric_components(scan_result: dict[str, Any], components: list[dict[str, Any]]) -> None:
    """The `symmetric` section (symuse.py): one component per variant (standards.variant), the
    algorithm's own for the places that name none. A component the core has written already (MD5,
    SHA1, 3DES-CBC) gets the proven places added to it; an occurrence the core wrote stays as it
    is, and what the module knows of that line is a property."""
    held = {c["bom-ref"]: c for c in components}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in (scan_result.get("symmetric") or {}).get("places") or []:
        grouped.setdefault(standards.variant(row), []).append(row)
    primitives = symuse.table()["primitives"]
    findings = {f["algorithm_family"]: f for f in scan_result["findings"]}
    for name, rows in sorted(grouped.items()):
        component, algorithm = held.get(_ref("crypto", name)), rows[0]["algorithm"]
        fields = standards.fields(name, primitives["algorithms"].get(
            algorithm, primitives["kinds"][rows[0]["kind"]]), rows)
        if component is None:
            finding = findings.get(algorithm)
            component = {
                "type": "cryptographic-asset", "bom-ref": _ref("crypto", name), "name": name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": fields},
                "properties": ([{"name": f"{NS}classification", "value": finding["classification"]},
                                {"name": f"{NS}quantum_vulnerable",
                                 "value": "true" if finding["quantum_vulnerable"] else "false"}]
                               if finding else []) + (
                    [{"name": f"{NS}family", "value": algorithm}] if name != algorithm else []),
                "evidence": {"occurrences": []}}
            components.append(component)
        else:
            own = component["cryptoProperties"]["algorithmProperties"]
            own.update({k: v for k, v in fields.items() if k not in own})
        occurrences = component.setdefault("evidence", {}).setdefault("occurrences", [])
        names = component.setdefault("_named", [])
        at = {(o["location"], o.get("line")) for o in occurrences}
        at_named = {(n["location"], n["line"]) for n in names}
        roles: dict[str, int] = {}
        listed = []
        for row in rows:
            roles[row["role"]] = roles.get(row["role"], 0) + 1
            said = f"[{row['how']}][role: {row['role']}, {row['role_basis']}]"
            said += "".join(f"[{k}: {row[k]}]" for k in ("digest", "named", "mode", "bits", "padding")
                            if k in row) + (f"[variants: {', '.join(row['variants'])}]" if "variants" in row else "") + ("[test code]" if row.get("in_test_code") else "")
            o = {"location": row["path"], "line": row["line"], "symbol": row["symbol"],
                 "additionalContext": said}
            if (row["path"], row["line"]) in at:
                listed.append(o)
            elif _why_named(row):       # `use: mention`, as for a row of the core
                if (row["path"], row["line"]) not in at_named:
                    names.append(_named({**row, "excerpt": said}))
            else:
                # `_confidence_properties` has one entry per occurrence, this one's too.
                occurrences.append({**o, "_row": {
                    "basis": row["how"], "in_test_code": row.get("in_test_code"),
                    **{k: row[k] for k in ("use", "use_reason") if k in row},
                    "confidence": "medium" if row["how"] == "selected" else "high"}})
        component.setdefault("properties", []).extend([
            {"name": f"{NS}proof", "value": "name resolved to a library and using position"},
            {"name": f"{NS}roles", "value": json.dumps(roles, sort_keys=True)},
            *([{"name": f"{NS}proof:places_already_listed", "value": json.dumps(listed)}]
              if listed else [])])
        if not occurrences:
            del component["evidence"]


def _symmetric_digest(scan_result: dict[str, Any]) -> list[str]:
    """What the section adds to the serial number: with it the document is another one."""
    section = scan_result.get("symmetric")
    if not section:
        return []
    rows = json.dumps([section["places"], section["algorithm_not_established"]])
    return ["symmetric " + hashlib.sha256(rows.encode()).hexdigest()]


def build(scan_result: dict[str, Any], subject_type: str | None = None,
          subject_identifier: str | None = None) -> dict[str, Any]:
    """A CycloneDX 1.6 document from one scan, with the coverage block inside it.

    The subject's type and identifier are the person's (row 1014, subject.py); without them the
    document says nothing about either."""
    refused = subject.problem(subject_type, subject_identifier)
    if refused:
        raise ValueError(refused)
    coverage = scan_result["coverage"]
    scope = coverage["scope"]
    instrument = coverage["instrument"]

    located = list(scan_result["evidence"]["source_code"]) + list(scan_result["evidence"]["iac"])
    by_family = {f["algorithm_family"]: f for f in scan_result["findings"]
                 if f["algorithm_family"] not in _NOT_ALGORITHMS}
    # Row 981: an EC row on a line where ECDSA or ECDH is used (`ecdsa.GenerateKey(elliptic.P256(),
    # ...)`) is that key's curve, already on the ECDSA/ECDH component; as a component of its own it
    # counted one key twice. The scan result keeps both rows.
    # Code only: a certificate's subject key (EC) and its signature (ECDSA) are two assets.
    def _code(i: dict[str, Any]) -> bool:
        return (not i.get("certificate")
                and pathname.suffix(str(i.get("path") or "")).lower() in SOURCE_EXTENSIONS)
    keyed = [i for i in located if i.get("algorithm") in ("ECDSA", "ECDH") and _code(i)
             and i.get("evidence_kind") not in ("comment", "ban", "identifier")]
    keyed_lines = {(i.get("path"), i.get("line")) for i in keyed}
    # A curve in use is not dropped for a name beside it that is not.
    key_used = {(i.get("path"), i.get("line")) for i in keyed if not _why_named(i)}
    ec_before = any(i.get("algorithm") == "EC" for i in located)
    all_located = len(located)
    located = [i for i in located if not (i.get("algorithm") == "EC" and _code(i)
                                          and (i.get("path"), i.get("line")) in (
                                              keyed_lines if _why_named(i) else key_used))]
    ec_merged = all_located - len(located)
    if ec_before and "EC" in by_family and not any(i.get("algorithm") == "EC" for i in located):
        del by_family["EC"]
    # Measured on the line and, until 0.17.0, dropped on the way out: the document
    # named the family and said nothing about the modulus.
    observed_sizes: dict[str, list[int]] = scan_result.get("algorithm_key_sizes_observed", {})
    family_of = {f["raw_value"]: f["algorithm_family"] for f in scan_result["findings"]
                 if f.get("raw_value") and f.get("algorithm_family")}

    # The family a certificate is signed with, where no file states the signing key's size
    # (an issuer's key): its own component stays, for signatureAlgorithmRef (release 3d).
    signed_unsized: set[str] = set()
    for item in located:
        cert = item.get("certificate")
        if cert and item.get("evidence_kind") not in _NOT_A_USE:
            signers = cert["signature_algorithm"]["families"]
            if signers and not (cert.get("self_signature_verified")
                                and not cert["public_key"].get("composite")):
                signed_unsized.add(signers[0])

    variant_at = _symmetric_variants(scan_result)
    general = {r["algorithm"] for r in (scan_result.get("symmetric") or {}).get("places") or []
               if standards.variant(r) == r["algorithm"]}
    components: list[dict[str, Any]] = []
    family_by_ref: dict[str, str] = {}
    for family in sorted(by_family):
        finding = by_family[family]
        # The sightings the inventory itself uses: a comment or a ban cannot set a field.
        in_use = [item for item in located
                  if family_of.get(item.get("algorithm"), item.get("algorithm")) == family
                  and item.get("evidence_kind") not in _NOT_A_USE]
        # M4c (release 3b): one component per parameter set, curve or key size an occurrence
        # names, each with its own occurrences; the family's own component keeps the rest.
        by_parameter: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = {}
        for item in in_use:
            # A fixed-size family (Ed25519, MD5) has no second size to keep apart.
            closer = variant_at.get((item["path"], item["line"], family))
            said = (closer[0], {"name": closer[1]}) if closer else \
                None if family in _FIXED_SIZE else _parameter(item)
            if said:
                by_parameter.setdefault(said[0], (said[1], []))[1].append(item)
        routed = {id(item) for _, items in by_parameter.values() for item in items}
        if by_parameter:
            in_use = [item for item in in_use if id(item) not in routed]
        family_sizes = ([_FIXED_SIZE[family]] if family in _FIXED_SIZE else
                        [] if by_parameter else observed_sizes.get(family, []))
        m4, oid, several_sets = _m4_fields(family, _primitive(family, in_use), family_sizes,
                                           in_use)
        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": _ref("crypto", family),
            "name": family,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": _primitive(family, in_use),
                    # The schema's own example for this field is the key length:
                    # "in AES128, '128' identifies the key length in bits".
                    #
                    # Stated only where ONE size was observed. Where several were,
                    # the field is left out and every size is named in a property
                    # instead: choosing one of them would publish a number that
                    # looks measured and is not, and a reader cannot tell the
                    # difference. A string, because the schema says string.
                    **({"parameterSetIdentifier": str(family_sizes[0])}
                       if len(family_sizes) == 1 else {}),
                    **m4,
                },
                **({"oid": oid} if oid else {}),
            },
            # The classification and the post-quantum family have no field in the
            # schema, so they travel as properties for the same reason coverage
            # does. Named, not silently dropped.
            "properties": [
                {"name": f"{NS}classification", "value": finding["classification"]},
                {"name": f"{NS}quantum_vulnerable", "value": _vulnerable(finding)},
            ],
        }
        # W25: a public-key operation whose algorithm the file does not name.
        if finding["raw_value"] in unnamed.UNNAMED:
            does = sorted({unnamed.kind(i) for i in in_use if not _why_named(i)} or {unnamed.kind(i) for i in in_use})
            component["name"] = unnamed.NAME
            component["properties"].append({"name": f"{NS}operations", "value": json.dumps(does)})
            if does and {unnamed.role(k) for k in does} == {"signature"}:
                component["cryptoProperties"]["algorithmProperties"]["primitive"] = "signature"
            elif does == ["agrees on a key"]:
                component["cryptoProperties"]["algorithmProperties"]["primitive"] = "key-agree"
        # More than one size for the same family: all of them, none chosen.
        if len(family_sizes) > 1:
            component["properties"].append({
                "name": f"{NS}observedKeySizes",
                "value": ", ".join(str(s) for s in family_sizes),
            })
        # More than one parameter set read: all of them, none chosen (as for sizes).
        if several_sets:
            component["properties"].append({
                "name": f"{NS}observedParameterSets", "value": ", ".join(several_sets)})
        for key in ("pqc_family", "pqc_status"):
            if finding.get(key):
                component["properties"].append({"name": f"{NS}{key}", "value": finding[key]})
        component["properties"] += _size_and_status(family, finding, family_sizes)
        # Row 1043: beside its variants, the family's own component says what the rows left to it
        # say; the count of states is the family's (row 991), and so is a fallback's place no
        # variant has.
        rest = [item for item in located if id(item) not in routed
                and family_of.get(item.get("algorithm"), item.get("algorithm")) == family]
        said = finding
        if by_parameter:
            said = _of_rows(finding, rest, scan_result)
            theirs = {f"{i['path']}:{i['line']}" for _, items in by_parameter.values()
                      for i in items}
            for key, value in (("build_states", finding.get("build_states")),
                               ("fallback_beside_hybrid",
                                [p for p in finding.get("fallback_beside_hybrid") or []
                                 if p not in theirs])):
                if value:
                    said[key] = value
        component["properties"] += _finding_properties(said)
        occurrences = _occurrences(rest, family, family_of)
        # The rows of this component the scan counts, a use or not: with none, it is not written.
        counted = [item for item in rest if item.get("evidence_kind") not in _NOT_A_USE]
        children = _parameter_components(family, finding, by_parameter, family_by_ref, scan_result,
                                         bool(counted) or family in signed_unsized or family in general)
        if children and not counted and family not in signed_unsized and family not in general:
            # Every sighting names its parameter set, curve or size (release 3d, M4c): the
            # family's own component would be a sizeless asset with nothing in it. A comment or a
            # ban goes to the variant it names, else to the first.
            labels = [child["name"][len(family) + 1:] for child in children]
            for n, child in enumerate(children):
                child["_named"] += _named_not_used([item for item in rest if (
                    labels.index(label) if (label := (_parameter(item) or ("",))[0]) in labels
                    else 0) == n], family, family_of, labels[n])
            components.extend(children)
            continue
        if occurrences:
            component["evidence"] = {"occurrences": occurrences}
        component["_named"] = _named_not_used(rest, family, family_of)
        _scope(component, counted or rest or [
            item for item in located
            if family_of.get(item.get("algorithm"), item.get("algorithm")) == family])
        components.append(component)
        family_by_ref[component["bom-ref"]] = family
        components.extend(children)

    components.extend(_key_components(scan_result, components, family_by_ref))

    components.extend(_certificate_components(located, {c["bom-ref"] for c in components}))

    # Protocols. CycloneDX has assetType "protocol" for exactly this, and a
    # version pin is the one thing it can honestly carry: which algorithms get
    # negotiated is not in the line that pins the version.
    protocols = scan_result["evidence"].get("protocols", [])
    # Banned and configured are kept apart: `-SSLv3` and `ssl_protocols SSLv3`
    # are opposite facts, and merging them would report a ban as a use.
    # A named policy (OPC UA, AWS) or an IKE configuration is one component per policy
    # and per state: what it says is in the fields below, and two files that say
    # different things about the same policy are two facts.
    # Rows 465, 475: a plain TLS version pin (no policy, listener or switch; not forbidden; `all`
    # in Apache counts) is linked to
    # the groups and suites its own file sets. The link is part of the key, so two files that
    # pin the same version with different groups are two components, and a pin with nothing to
    # link keeps the ref it had.
    in_use_at: dict[tuple, dict[str, Any]] = {}
    for item in located:
        if item.get("evidence_kind") not in _NOT_A_USE:
            at = (item.get("path"), item.get("line"),
                  family_of.get(item.get("algorithm"), item.get("algorithm")))
            if at not in in_use_at or _why_named(in_use_at[at]) and not _why_named(item):
                in_use_at[at] = item

    def half_row(hybrid: dict[str, Any]) -> dict[str, Any] | None:
        """The row of a half on the hybrid's line, one that is a use where there is one."""
        rows = [in_use_at[at] for family, _ in hybrid["halves"]
                if (at := (hybrid["path"], hybrid["line"], family)) in in_use_at]
        return next((row for row in rows if not _why_named(row)), rows[0] if rows else None)
    tls_links = _tls_links(scan_result, lambda h: bool(
        (row := half_row(h)) and not _why_named(row)))
    suite_by_name = {s["name"]: s for links in tls_links.values() for s in links["suites"]}
    by_protocol: dict[tuple[str, str | None, bool, str, str], list[dict[str, Any]]] = {}
    for asset in protocols:
        said = json.dumps({k: asset[k] for k in _PROTOCOL_FIELDS if k in asset},
                          sort_keys=True)
        link = (_link_for(tls_links.get(asset["path"]), asset.get("version"))
                if asset["protocol"] == "tls" and not asset.get("banned")
                and set(json.loads(said)) <= {"key_exchange", "included_by"}
                else {})
        if asset.get("key_exchange"):       # row 1058: the groups of the file are another server's
            link = {k: v for k, v in link.items() if k != "groups"}
        by_protocol.setdefault(
            (asset["protocol"], asset.get("version"), bool(asset.get("banned")), said,
             json.dumps(link, sort_keys=True) if link else ""),
            []).append(asset)
    linked_protocols: list[tuple[dict[str, Any], dict[str, Any]]] = []
    # Row 1012: the protocols whose name fixes their algorithms, and the SSH and IKE rows.
    named_protocols: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    line_protocols: list[dict[str, Any]] = []
    for (name, version, banned, said, linked), group in sorted(by_protocol.items(),
                                                               key=lambda kv: str(kv[0])):
        label = _protocol_label(group[0]) + (" (forbidden)" if banned else "")
        properties = [
            {"name": f"{NS}basis", "value": group[0].get("basis", "configured_protocol")},
            {"name": f"{NS}deprecated",
             "value": "true" if any(a.get("deprecated") for a in group) else "false"},
            # A version listed to forbid it is evidence of hardening, not of use.
            {"name": f"{NS}forbidden", "value": "true" if banned else "false"},
        ]
        # The pointer beside every TLS setting (row 25), on the components the scan marked
        # as a TLS place (a commented-out pin is not one); the statement stays out.
        if any(a.get("tls_termination") for a in group):
            properties.append({"name": f"{NS}tls_termination",
                               "value": TLS_SETTING_NOTE})
        for key, value in json.loads(said).items():
            properties.append({"name": f"{NS}{key}", "value": (
                json.dumps(value) if isinstance(value, (list, dict))
                else ("true" if value is True else "false" if value is False else str(value)))})
        if linked:
            properties.append({"name": f"{NS}linked_by", "value": (
                "same file: the groups and cipher suites set in the file that pins this "
                "version; which of them a connection negotiates is not stated by the files")})
        fixed = implied.fixed(group[0])
        properties += _said_by_name(fixed, group[0])
        if name == "opcua":
            # Row 1028: CycloneDX has no type for it, and `other` "state[s] no protocol"
            # (pkic/cbom, versioning-and-legacy-cboms.md).
            properties.append({"name": "pkic:profile:protocol", "value": "OPC UA"})
        component = {
            "type": "cryptographic-asset",
            # Stable across runs: the same policy in the same state gets the same ref.
            "bom-ref": _ref("protocol", label + (
                "-" + hashlib.sha256(said.encode()).hexdigest()[:8] if said != "{}" else "") + (
                "-" + hashlib.sha256(linked.encode()).hexdigest()[:8] if linked else "")),
            "name": label,
            "cryptoProperties": {
                "assetType": "protocol",
                # CycloneDX's protocol types are a closed list: OPC UA is `other`, and
                # the property above names it.
                "protocolProperties": {"type": name if name in _CDX_PROTOCOLS else "other",
                                       **({"version": version} if version else {})},
            },
            "properties": properties,
        }
        _evidence(component, group, [a.get("excerpt", "") for a in group])
        _scope(component, group)
        components.append(component)
        if linked:
            linked_protocols.append((component, json.loads(linked)))
        if fixed:
            named_protocols.append((component, fixed, name))
        elif name in ("ssh", "ike") and not banned:
            line_protocols.append(component)

    # A classical TLS group offered as a group of its own, beside or instead of a hybrid.
    # Its own component, so a document from before the fallback was removed and one from
    # after differ by a component rather than by nothing. One per group, however it is
    # spelled: `X25519` and `x25519` would otherwise repeat a bom-ref.
    by_group: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result["evidence"].get("tls_groups", []):
        by_group.setdefault(_ref("tls-group", f"{item['group']}-offered-alone"),
                            []).append(item)
    # The name each group or key exchange is offered by, for `keyExchangeSupported`.
    offered_as: dict[str, str] = {}
    for ref, group in sorted(by_group.items()):
        offered_as[ref] = _iana_group(group[0]["group"])
        component = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"{group[0]['group']} (TLS group offered alone)",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                "primitive": "key-agree",
                **({"parameterSetIdentifier": _group_size(group[0]["group"])}
                   if _group_size(group[0]["group"]) else {})}},
            "properties": [
                {"name": f"{NS}basis", "value": "configured_group"},
                {"name": f"{NS}offered", "value": "alone"},
                {"name": f"{NS}family", "value": group[0]["family"]},
                {"name": f"{NS}tls_termination", "value": TLS_SETTING_NOTE},
            ],
            "evidence": {"occurrences": [
                _occurrence(g)
                for g in group
            ]},
        }
        _scope(component, group)
        components.append(component)

    # RSA key exchange enabled by a cipher-suite setting (ZA-OPRAVYANE row 43): one
    # component, whichever suites name it; the suites travel as a property.
    static_rsa = scan_result["evidence"].get("static_rsa_kex", [])
    if static_rsa:
        suites: list[str] = []
        for item in static_rsa:
            suites.extend(s for s in item["suites"] if s not in suites)
        component = {
            "type": "cryptographic-asset",
            "bom-ref": _ref("tls-kex", "RSA-static"),
            "name": "RSA key exchange (static RSA cipher suites)",
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"primitive": "pke"}},
            "properties": [
                # A FortiOS switch or firmware default enables the suites without naming
                # them (batch 0.42.0): its basis is said, not folded into a cipher suite's.
                {"name": f"{NS}basis", "value": ", ".join(sorted(
                    {g.get("basis", "configured_cipher_suite") for g in static_rsa}))},
                {"name": f"{NS}family", "value": "RSA"},
                {"name": f"{NS}key_exchange", "value": "RSA"},
                {"name": f"{NS}suites", "value": ", ".join(suites)},
                {"name": f"{NS}tls_termination", "value": TLS_SETTING_NOTE},
            ],
            "evidence": {"occurrences": [
                _occurrence(g)
                for g in static_rsa
            ]},
        }
        _scope(component, static_rsa)
        components.append(component)

    # A TLS server image pinned beside the hybrid groups the tree configures
    # (ZA-OPRAVYANE row 41): whether its library can negotiate them, where established.
    by_image: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result["evidence"].get("library_support", []):
        by_image.setdefault(item["image"], []).append(item)
    for image, group in sorted(by_image.items()):
        first = group[0]
        properties = [
            {"name": f"{NS}basis", "value": "pinned_image"},
            {"name": f"{NS}support", "value": first["support"]},
            {"name": f"{NS}groups", "value": ", ".join(first["groups"])},
        ]
        if first.get("tls_library"):
            properties.append({"name": f"{NS}tls_library", "value": first["tls_library"]})
            properties.append({"name": f"{NS}not_negotiable",
                               "value": ", ".join(first.get("not_negotiable") or [])})
        components.append({
            "type": "container",
            "bom-ref": _ref("image", image),
            "name": image,
            "properties": properties,
            "evidence": {"occurrences": [
                _occurrence(g, g["description"])
                for g in group
            ]},
        })

    # The same for SSH: a classical algorithm in a KexAlgorithms list, beside or instead
    # of a hybrid (ZA-OPRAVYANE row 22). OpenSSH's names are case-sensitive on the wire
    # but not in this table, so one component per name however it is spelled.
    by_kex: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result["evidence"].get("ssh_kex", []):
        by_kex.setdefault(_ref("ssh-kex", f"{item['group']}-offered-alone"), []).append(item)
    for ref, group in sorted(by_kex.items()):
        offered_as[ref] = group[0]["group"]
        component = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"{group[0]['group']} (SSH key exchange offered alone)",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                "primitive": "key-agree",
                **({"parameterSetIdentifier": _group_size(group[0]["group"])}
                   if _group_size(group[0]["group"]) else {})}},
            "properties": [
                {"name": f"{NS}basis", "value": "configured_kex"},
                {"name": f"{NS}offered", "value": "alone"},
                {"name": f"{NS}family", "value": group[0]["family"]},
            ],
            "evidence": {"occurrences": [
                _occurrence(g)
                for g in group
            ]},
        }
        _scope(component, group)
        components.append(component)

    # Row 522: the same for IKE, a strongSwan proposal that can be negotiated classical.
    by_ike: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result["evidence"].get("ike_proposals", []):
        by_ike.setdefault(_ref("ike-ke", f"{item['group']}-offered-alone"), []).append(item)
    for ref, group in sorted(by_ike.items()):
        offered_as[ref] = group[0]["group"]
        component = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"{group[0]['group']} (IKE key exchange offered alone)",
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"primitive": "key-agree"}},
            "properties": [
                {"name": f"{NS}basis", "value": "configured_ike"},
                {"name": f"{NS}offered", "value": "alone"},
                {"name": f"{NS}family", "value": group[0]["family"]},
            ],
            "evidence": {"occurrences": [
                _occurrence(g)
                for g in group
            ]},
        }
        _scope(component, group)
        components.append(component)

    # An EC key whose private scalar is small enough to read off the public key
    # (ZA-OPRAVYANE row 32). Related key material, one component per curve and scalar:
    # the same weak key in two files is one key.
    by_weak: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result["evidence"].get("weak_keys", []):
        by_weak.setdefault(_ref("weak-key", f"{item['curve']}-k{item['scalar']}"),
                           []).append(item)
    for ref, group in sorted(by_weak.items()):
        component = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"EC key on {group[0]['curve']} with private scalar {group[0]['scalar']}",
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": {"type": "public-key"}},
            "properties": [
                {"name": f"{NS}basis", "value": group[0]["basis"]},
                {"name": f"{NS}curve", "value": group[0]["curve"]},
                {"name": f"{NS}scalar", "value": str(group[0]["scalar"])},
                {"name": f"{NS}bound", "value": str(group[0]["bound"])},
            ],
            "evidence": {"occurrences": [
                _occurrence(g, g["description"])
                for g in group
            ]},
        }
        _scope(component, group)
        components.append(component)

    # A hybrid is one asset made of two (release A, M4h): its own component, and a
    # `dependencies` entry from it to each half the inventory holds. Kept only where a
    # half is in use on the same line, so a hybrid named in a comment is not an asset.
    # A half the inventory does not hold is named, not pointed at: a ref to a component
    # that is not in the document would be a link to nothing.
    # A half's own component is the parameter set's the hybrid names, or -- where the document
    # has none -- the family's: `crypto:ml-kem` holds the rows of other places.
    family_refs = {c["bom-ref"] for c in components}

    def half_ref(family: str, pset: str | None) -> str | None:
        for name in (f"{family}-{pset}" if pset else None, family):
            if name and _ref("crypto", name) in family_refs:
                return _ref("crypto", name)
        return None
    by_hybrid: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result.get("hybrid_names", []):
        if half_row(item):
            by_hybrid.setdefault(item["name"], []).append(item)
    hybrid_dependencies: list[dict[str, Any]] = []
    for name, group in sorted(by_hybrid.items()):
        halves = group[0]["halves"]
        ref = _ref("hybrid", name)
        offered_as[ref] = name
        held = [half_ref(family, pset) for family, pset in halves if half_ref(family, pset)]
        missing = [family for family, pset in halves if not half_ref(family, pset)]
        composite = _COMPOSITES.get(name)
        properties = [
            {"name": f"{NS}basis", "value": "named_composite_signature" if composite
             else "named_hybrid"},
            {"name": f"{NS}halves", "value": " + ".join(
                f"{family}-{pset}" if pset and family in {"ML-KEM", "Kyber", "ML-DSA"} else
                f"{family} ({pset})" if pset else family for family, pset in halves)},
        ]
        if composite:
            properties.append({"name": f"{NS}prehash", "value": composite[1]})
        if missing:
            properties.append({"name": f"{NS}half_not_in_inventory",
                               "value": ", ".join(missing)})
        # Row 489: the KMS keys a composite's declaration was tied to, or why not.
        kms = next((g["kms_keys"] for g in group if g.get("kms_keys")), None)
        if kms:
            said = [f"{h['half']} -> {h['key_at']} ({h['key_spec']}, alias at {h['alias_at']}, "
                    f"resolved at {h['alias_resolved_at']})" for h in kms["halves"]]
            said += [f"alias at {n['alias_at']}: {n['reason']}" for n in kms["not_linked"]]
            properties.append({"name": f"{NS}kms_keys", "value": (
                "linked: " if kms["linked"] else "not linked: ") + "; ".join(said)})
        component = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            # A composite signs; the key-exchange hybrids encapsulate.
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                "primitive": "combiner",
                "cryptoFunctions": (["keygen", "sign", "verify"] if composite else
                                    ["keygen", "encapsulate", "decapsulate"])},
                **({"oid": composite[0]} if composite else {})},
            "properties": properties,
        }
        # Row 1030: the place says of the hybrid what it says of its half.
        _evidence(component, [half_row(g) for g in group],
                  [f"{name}: hybrid of " + " and ".join(f for f, _ in halves)] * len(group))
        if all(in_test_code(g["path"]) for g in group):
            component["scope"] = "excluded"
        components.append(component)
        if held:
            hybrid_dependencies.append({"ref": ref, "dependsOn": sorted(held)})

    # Dependencies are libraries, not cryptographic assets: what is installed is
    # not what is called. They travel as `library` components carrying the
    # families they implement, and the basis says the difference out loud.
    # One component per library, however many manifests declare it: a monorepo
    # names the same dependency in every module, and a repeated bom-ref breaks
    # the uniqueness the schema requires of compositions.assemblies.
    # Grouped by the bom-ref, not the spelling: certbot's manifests name `PyOpenSSL`,
    # `pyOpenSSL` and `pyopenssl`, one package (PEP 503) and one ref; the name is the
    # first spelling in order.
    by_library: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for dependency in scan_result["evidence"].get("dependencies", []):
        by_library.setdefault((dependency["ecosystem"],
                               _ref("dependency", dependency["package"])),
                              []).append(dependency)
    libraries: dict[tuple[str, str], list[str]] = {}
    for ecosystem, package, installed, group in (
            (ecosystem, min(d["package"] for d in rows), installed, part)
            for (ecosystem, _), rows in sorted(by_library.items())
            for installed, part in _by_installed_version(rows)):
        families: list[str] = []
        for dependency in group:
            for family in dependency["families"]:
                if family not in families:
                    families.append(family)
        # The pinned version (row 165): the component's own field where every manifest that
        # pins it agrees; where they disagree, each one is named instead of one chosen.
        versions = sorted({d["version"] for d in group if d.get("version")})
        component = {
            "type": "library",
            "bom-ref": _ref("dependency", f"{ecosystem}:{package}" + (
                installed or "")),
            "name": package,
            **({"version": versions[0]} if len(versions) == 1 else {}),
            **_library_purl(group, versions),
            "properties": [
                {"name": f"{NS}basis", "value": group[0].get("basis", "declared_dependency")},
                {"name": f"{NS}ecosystem", "value": ecosystem},
                {"name": f"{NS}implements", "value": ", ".join(families)},
                *([{"name": f"{NS}versions_pinned", "value": ", ".join(versions)}]
                  if len(versions) > 1 else []),
            ],
            "evidence": {"occurrences": [
                # Where it is imported (row 157), said beside the manifest's statement.
                _occurrence(dependency, dependency["description"] + (
                    f" [{dependency['imported']}]" if dependency.get("imported") else ""))
                for dependency in group
            ]},
        }
        _scope(component, group)
        components.append(component)
        libraries.setdefault(_package_key(ecosystem, package), []).append(component["bom-ref"])

    # Each file an occurrence cites, with the SHA-256 of the bytes that were read
    # (release A, 05-novi-merki T2). Occurrences have no hash field in 1.6, so a `file`
    # component named exactly as the occurrence's location carries the schema's own
    # `hashes`. Not inventory: left out of the composition below.
    digests: dict[str, str] = scan_result.get("evidence_file_sha256") or {}
    folded: dict[str, str] = scan_result.get("evidence_file_sha256_crlf_as_lf") or {}
    # Rows 465, 475: the links of each TLS pin, now that every component they may name exists,
    # in the schema's own field for what is supported, `cipherSuites`: each suite with the families
    # it names, then the groups, which belong to no suite, under the pin's name (row 1027). Not
    # `cryptoRefArray`, which says what is in use. A ref the document does not hold is left out.
    # Rows 531, 539: a named CSPRNG is a `drbg` component only where its DRBG family is read on the
    # line (OpenSSL's EVP_RAND_fetch with CTR-DRBG, HASH-DRBG or HMAC-DRBG, the registry's names).
    # Every other generator row -- a weak one above all -- stays in the qrp:randomness properties.
    drbg: dict[str, list[dict[str, Any]]] = {}
    for row in (scan_result.get("randomness") or {}).get("calls") or []:
        if row.get("class") == "csprng" and row.get("drbg_family"):
            drbg.setdefault(row["drbg_family"], []).append(
                {"location": row["path"], "line": row["line"],
                 "_row": {"basis": "randomness", **row}})
    for family, occurrences in sorted(drbg.items()):
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": _ref("crypto", family),
            "name": family,
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"primitive": "drbg"}},
            "properties": [{"name": f"{NS}basis", "value": "randomness"}],
            "evidence": {"occurrences": occurrences},
        })
    _symmetric_components(scan_result, components)
    held_refs = {c["bom-ref"] for c in components}
    for component, link in linked_protocols:
        pp = component["cryptoProperties"]["protocolProperties"]
        suites = []
        for name in link.get("suites", []):
            wanted = [_ref("crypto", f) for f in suite_by_name[name]["families"]]
            if "RSA" in suite_by_name[name]["families"] and name.startswith("TLS_RSA_"):
                wanted.append(_ref("tls-kex", "RSA-static"))
            algorithms = _resolve_refs(wanted, held_refs)
            suites.append({"name": name, **({"algorithms": algorithms} if algorithms else {})})
        groups = _resolve_refs(link.get("groups", []), held_refs)
        if groups:
            suites.append({"name": component["name"], "algorithms": groups})
            _supported(component, "keyExchange", [offered_as[r] for r in groups])
        if suites:
            pp["cipherSuites"] = suites
    _link_same_line(line_protocols, components, family_by_ref, in_use_at, offered_as,
                    {d["ref"]: d["dependsOn"] for d in hybrid_dependencies})
    implied_components = _implied_components(named_protocols, components)
    dependencies = hybrid_dependencies + _library_links(components, libraries)
    cited = sorted({o["location"] for c in components
                    for o in c.get("evidence", {}).get("occurrences", [])
                    if o.get("location") in digests})
    evidence_files = [{
        "type": "file",
        "bom-ref": f"file:{path}",
        "name": path,
        "hashes": [{"alg": "SHA-256", "content": digests[path]}],
        "properties": [{"name": f"{NS}basis", "value": "evidence_file"}] + (
            # Row 429: the same across a CRLF and an LF checkout of one commit.
            [{"name": f"{NS}sha256_crlf_as_lf", "value": folded[path]}] if path in folded else []),
    } for path in cited]
    _named_only(components, hybrid_dependencies)
    standards.describe(components + implied_components)
    _named_properties(components)
    _set_apart(components)
    _confidence_properties(components, family_by_ref)
    _reached_properties(components)
    for component in components:
        for o in component.get("evidence", {}).get("occurrences", []):
            o.pop("_row", None)
        component.pop("_apart", None)

    # `complete` is a claim about the component list, so it is tied to the file
    # count rather than to the run finishing without error. Anything short of
    # every present file examined is `incomplete` -- a word the schema has had
    # since 1.3 and which almost nothing populates from a measurement.
    # `complete` is a claim on the second axis -- that every asset present was found --
    # and nothing in a reading figure licenses it. Reading every file says the
    # denominator is whole, not that the list of components is. So a held control is
    # what makes `complete` sayable; without one the honest word is `unknown`.
    control_held = bool((coverage.get("claims", {}).get("control") or {}).get("held"))
    # A recognised report (row 144) holds no asset this list could be missing.
    unread = scope["files_not_examined"] - sum(
        r["count"] for r in coverage["not_examined"] if r["reason"] == "report_document")
    # Row 476: a file left out by its directory's name (vendor/, dist/) is not read either, and
    # a reader of the standard fields has only this word to learn it. `.git` is not the tree.
    excluded = scope.get("files_excluded_before_counting") or {}
    unread += excluded.get("total", 0) - (excluded.get("by_directory") or {}).get(".git", 0)
    if unread == 0:
        aggregate = "complete" if control_held else "unknown"
    else:
        aggregate = "incomplete"
    if not coverage["accounts_for_every_file"]:
        # The identity present == examined + not examined failed, so the tool
        # cannot say how complete the list is. `unknown` is the honest value and
        # it is different from `incomplete`, which asserts a known shortfall.
        aggregate = "unknown"

    timestamp, timestamp_basis = _timestamp(coverage)
    document: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        # A document that also says what it describes is another document (row 1014).
        "serialNumber": _serial(coverage, "|".join(
            [_findings_digest(scan_result), *(x for x in (subject_type, subject_identifier) if x),
             *_symmetric_digest(scan_result)])),
        "version": 1,
        "metadata": {
            **({"timestamp": timestamp} if timestamp else {}),
            # Row 1013: the scan reads files and runs no build. The only command that takes a
            # build's output (`build-gap`) writes no CBOM.
            "lifecycles": [{"phase": "pre-build"}],
            "tools": {"components": [{
                "type": "application",
                "name": instrument["tool"],
                "version": instrument["version"],
                # Which code ran (ZA-OPRAVYANE row 148), beside the version it carries.
                **({"properties": [{"name": f"{NS}revision", "value": instrument["revision"]}]}
                   if instrument.get("revision") else {}),
            }]},
            # Named by the directory's own name, not its absolute path (row 430); the commit,
            # where there is one, is its version.
            "component": {
                "type": "application",
                "bom-ref": _ref("target", _target_name(coverage)),
                "name": _target_name(coverage),
                **({"version": (coverage["corpus"].get("pinned_at") or {})["commit"]}
                   if (coverage["corpus"].get("pinned_at") or {}).get("commit") else {}),
                **subject.fields(subject_type, subject_identifier),
            },
            # Row 976: the scan's headline and its roles, so a reader of the CBOM alone need not
            # rebuild them from the per-algorithm classifications.
            **({"properties": _summary_properties(scan_result["summary"])}
               if scan_result.get("summary") else {}),
        },
        "components": components + implied_components + evidence_files,
        **({"dependencies": dependencies} if dependencies else {}),
        "compositions": [{
            "aggregate": aggregate,
            "assemblies": [c["bom-ref"] for c in components],
        }],
        # The read window is the one part of the block that changes when the tree does
        # not; it is named in its place rather than dropped.
        "properties": [
            {"name": f"{NS}coverage:{name}", "value": value}
            for name, value in _flatten({
                **coverage, "window": WINDOW_NOT_CARRIED,
                "corpus": _cbom_corpus(coverage)})
        ] + [{"name": f"{NS}timestamp_basis", "value": timestamp_basis}] + (
            # The fingerprint of the normalised findings (row 178), as the scan result has it.
            [{"name": f"{NS}findings_fingerprint:sha256",
              "value": scan_result["findings_fingerprint"]["sha256"]},
             {"name": f"{NS}findings_fingerprint:format",
              "value": scan_result["findings_fingerprint"]["format"]}]
            if scan_result.get("findings_fingerprint") else []) + (
            # The same for what was not read, and why.
            [{"name": f"{NS}coverage_fingerprint:sha256", "value": scan_result["coverage_fingerprint"]["sha256"]},
             {"name": f"{NS}coverage_fingerprint:format", "value": scan_result["coverage_fingerprint"]["format"]}]
            if scan_result.get("coverage_fingerprint") else []) + (
            # Files read that belong to no ecosystem: no operation of theirs is closed
            # (ecosystems.not_attributed, 24.11.2026). The CBOM is the exit that leaves on its own.
            [{"name": f"{NS}ecosystems:not_attributed:count",
              "value": str(scan_result["ecosystems"]["not_attributed"]["count"])},
             {"name": f"{NS}ecosystems:not_attributed:paths",
              "value": json.dumps(scan_result["ecosystems"]["not_attributed"]["paths"],
                                  ensure_ascii=False)},
             {"name": f"{NS}ecosystems:not_attributed:meaning",
              "value": scan_result["ecosystems"]["not_attributed"]["meaning"]}]
            if (scan_result.get("ecosystems") or {}).get("not_attributed") else []) + (
            # Where the algorithm is chosen outside the files read (rows 156, 176).
            [{"name": f"{NS}chosen_outside_files:count",
              "value": str(scan_result["chosen_outside_files"]["count"])},
             {"name": f"{NS}chosen_outside_files:places",
              "value": ", ".join(f"{p['path']}:{p['line']}"
                                 for p in scan_result["chosen_outside_files"]["places"])}]
            if scan_result.get("chosen_outside_files") else []) + (
            # Row 440: a default written beside the read, which the environment can replace.
            [{"name": f"{NS}chosen_outside_files:overridable_defaults",
              "value": json.dumps([{"place": f"{p['path']}:{p['line']}", "default": p["default"],
                                    "family": p["default_family"]}
                                   for p in scan_result["chosen_outside_files"]["places"]
                                   if p.get("overridable")], ensure_ascii=False)}]
            if any(p.get("overridable") for p in
                   (scan_result.get("chosen_outside_files") or {}).get("places", [])) else []) + (
            # Row 472: two TLS layers that disagree, as one open finding.
            [{"name": f"{NS}layer_disagreements", "value": json.dumps(
                [{**{k: v for k, v in d.items() if k != "layers"},
                  "layers": [{"location": x["path"], "line": x["line"], "setting": x["setting"],
                              "value": x["value"], "post_quantum": x["post_quantum"]}
                             for x in d["layers"]]}
                 for d in scan_result["layer_disagreements"]], ensure_ascii=False)}]
            if scan_result.get("layer_disagreements") else []) + (
            # Row 490: each nginx TLS server block with its groups and certificates.
            [{"name": f"{NS}tls_listeners", "value": json.dumps(
                [{"location": x["path"], "line": x["line"],
                  "ports": [p["port"] for p in x["listen"]],
                  "groups": [f"{g['name']} ({' + '.join(g['families']) or 'not in table'})"
                             for g in x["groups"]["groups"]],
                  "groups_set": x["groups"]["set"],
                  "certificates": [_listener_algorithm(a) for c in x["certificates"]
                                   for a in c["algorithms"]
                                   if c["setting"] == "ssl_certificate"],
                  "certificates_set": sorted({c["set"] for c in x["certificates"]})}
                 for x in scan_result["tls_listeners"]["places"]], ensure_ascii=False)}]
            if scan_result.get("tls_listeners") else []) + (
            # Row 530: the groups the client side asks for; whether they meet is not established.
            [{"name": f"{NS}tls_client_groups", "value": json.dumps(
                [{"location": x["path"], "line": x["line"], "setting": x["setting"],
                  "groups": [g["name"] for g in x["groups"]],
                  "meet_a_listener": "not established"}
                 for x in scan_result["tls_client_groups"]["places"]], ensure_ascii=False)}]
            if scan_result.get("tls_client_groups") else []) + (
            # Row 517: each place that loads a trust store, with the anchors read in it.
            [{"name": f"{NS}trust_stores", "value": json.dumps(
                [{"location": x["path"], "line": x["line"], "setting": x["setting"],
                  "file": x["file"], "file_read": x["file_read"],
                  "outside_the_tree": x["outside_the_tree"],
                  "anchors": [f"{a['family']}" + (f"-{a['key_size']}" if a.get("key_size")
                                                  else "") for a in x["anchors"]]}
                 for x in scan_result["trust_stores"]["places"]], ensure_ascii=False)}]
            if scan_result.get("trust_stores") else []) + (
            # Row 473: the lines closed as not a use, with the rule that closed each.
            [{"name": f"{NS}named_but_not_used:lines", "value": json.dumps(
                [{"family": r["family"], "location": r["path"], "line": r["line"],
                  "rule": r["rule"]} for r in scan_result["named_but_not_used_lines"]],
                ensure_ascii=False)}]
            if scan_result.get("named_but_not_used_lines") else []) + (
            # Row 477: OIDs under a watched arc that this version does not know.
            [{"name": f"{NS}oids_not_known", "value": json.dumps(
                [{"location": o["path"], "line": o["line"], "oid": o["oid"],
                  "statement": o["statement"]} for o in scan_result["oids_not_known"]],
                ensure_ascii=False)}]
            if scan_result.get("oids_not_known") else []),
    }

    # Signing commands found in CI are evidence of cryptography being used without
    # being a cryptographic asset the schema can hold. Counted here rather than
    # dropped: a tool that quietly discards a category of its own findings on
    # export is the behaviour this emitter was written to argue against.
    ci = [c for c in scan_result["evidence"]["ci_pipeline"]
          if c.get("operation") != "public_key_encryption"]
    document["properties"].append(
        {"name": f"{NS}evidence:ci_signing_commands", "value": str(len(ci))}
    )
    # Row 981: so the rows of the scan can be counted: occurrences, named places and these.
    if ec_merged:
        document["properties"].append(
            {"name": f"{NS}evidence:ec_rows_on_a_key_line", "value": str(ec_merged)})
    # A family every row of which is a comment or a ban has no finding, and so no component.
    alone = [_named(item, names=family) for item in located if (family := str(family_of.get(
        item.get("algorithm"), item.get("algorithm")))) not in by_family and _why_named(item)]
    if alone:
        document["_named"] = alone
        _named_properties([document])
    # Row 500: each step, with the key it names and what is known of the key's algorithm.
    if ci:
        document["properties"].append({
            "name": f"{NS}evidence:signing_commands", "value": json.dumps(
                [{"location": c["path"], "line": c["line"], "command": c["command_type"],
                  **({"signing_key": c["signing_key"]} if c.get("signing_key") else {}),
                  **({"key_algorithm": c["key_algorithm"]} if c.get("key_algorithm") else {}),
                  # Row 482: file, tpm, pkcs11_token or kms.
                  **({"key_location": c["key_location"]} if c.get("key_location") else {})}
                 for c in ci], ensure_ascii=False)})
    # Row 479: encryption to a public key in a script, counted apart from signing.
    encrypting = [c for c in scan_result["evidence"]["ci_pipeline"]
                  if c.get("operation") == "public_key_encryption"]
    if encrypting:
        document["properties"].append({
            "name": f"{NS}evidence:public_key_encryption_commands", "value": json.dumps(
                [{"location": c["path"], "line": c["line"], "command": c["command_type"],
                  "role": c["role"], "hndl_exposed": c["hndl_exposed"],
                  "description": c["description"],
                  **({"recipient_key": c["recipient_key"]} if c.get("recipient_key") else {})}
                 for c in encrypting], ensure_ascii=False)})
    # Rows 531, 539: the generator rows, the places to check and the FIPS 203/204 requirements, in
    # our own properties and without excerpts; context, as in the scan result.
    section = scan_result.get("randomness") or {}
    if "calls" in section:
        said = ("class", "api", "algorithm", "why", "seed", "drbg_family", "nonblocking")
        document["properties"].extend([
            {"name": f"{NS}randomness:calls", "value": json.dumps(
                [{"location": r["path"], "line": r["line"], **{k: r[k] for k in said if k in r},
                  **({"in_test_code": True} if r.get("in_test_code") else {})}
                 for r in section["calls"]], ensure_ascii=False)},
            {"name": f"{NS}randomness:places", "value": json.dumps(
                [{"location": p["path"], "line": p["line"], "class": p["class"], "api": p["api"],
                  "link": p["link"], "link_scope": p["link_scope"], "anchors": p["anchors"]}
                 for p in section.get("places") or []], ensure_ascii=False)},
            {"name": f"{NS}randomness:pqc_requirements", "value": json.dumps(
                [{"location": q["path"], "line": q["line"], "family": q["family"],
                  "parameter_set": q["parameter_set"], "operations": q.get("operations", []),
                  "generators": q["generators"],
                  "requirements": [{k: x[k] for k in ("document", "section", "page", "applies_to",
                                                      "level", "min_strength_bits") if k in x}
                                   for x in q["requirements"]]}
                 for q in section.get("pqc_requirements") or []], ensure_ascii=False)},
            {"name": f"{NS}randomness:pqc_requirements_meaning",
             "value": section.get("pqc_requirements_meaning", "")},
            {"name": f"{NS}randomness:not_read",
             "value": json.dumps((section.get("not_read") or {}).get("what", []),
                                 ensure_ascii=False)},
            *({"name": f"{NS}randomness:{k}", "value": str(section["counts"][k])}
              for k in ("calls_seen", "calls_classified", "calls_seen_not_classified",
                        "chosen_at_run_time") if k in (section.get("counts") or {})),
        ])
    symmetric = scan_result.get("symmetric")
    if symmetric:
        document["properties"].extend([
            {"name": f"{NS}symmetric:meaning", "value": symmetric["meaning"]},
            {"name": f"{NS}symmetric:algorithm_not_established",
             "value": json.dumps(symmetric["algorithm_not_established"])},
            {"name": f"{NS}symmetric:not_read", "value": json.dumps(symmetric["not_read"])}])
    # The bound of the recoverable-key check, where it ran, found or not (row 154).
    check = scan_result.get("weak_key_check")
    if check:
        document["properties"].extend([
            {"name": f"{NS}weak_key_check:bound", "value": str(check["bound"])},
            {"name": f"{NS}weak_key_check:ec_public_keys_checked",
             "value": str(check["ec_public_keys_checked"])},
            {"name": f"{NS}weak_key_check:statement", "value": check["statement"]},
        ])
    return document
