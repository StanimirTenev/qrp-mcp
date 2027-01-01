"""Deterministic classification of cryptographic algorithms for quantum vulnerability.

No network, no LLM, no external services: the same input always produces the same output.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, fields
from typing import Any, Literal, get_args

from . import nist_status
from .jcachoice import UNNAMED

CONTRACT_VERSION = "cfp-v1"

# ---------------------------------------------------------------------------
# Deterministic algorithm knowledge base
# ---------------------------------------------------------------------------
# Classification values:
#   classical_vulnerable  -> public-key algorithm broken by a large quantum
#                            computer (Shor).
#   pqc_ready             -> post-quantum algorithm with a published standard.
#   pqc_pre_standard      -> post-quantum algorithm without one: selected,
#                            candidate, or a pre-standard version (round-3 Kyber).
#   symmetric_reduced     -> symmetric cipher; only weakened by Grover, not
#                            broken. Not a migration blocker on its own.
#   hash                  -> hash primitive of acceptable strength.
#   deprecated_weak       -> broken/deprecated primitive regardless of quantum.
#   unknown               -> could not be classified.
#   identifier_only       -> (set by scan.py, never here) a post-quantum family named only
#                            in identifiers the scan read as names, not uses (row 463);
#                            `classification_if_used` says what it would be.

Classification = Literal[
    # Not an algorithm: a mechanism that confers quantum resistance without one.
    # RFC 8784 is the case, and it is kept distinct from pqc_ready so that a
    # preshared key is never counted as if it were ML-KEM.
    "quantum_resistant_mechanism",
    "classical_vulnerable",
    "pqc_ready",
    # Post-quantum by design, no published standard behind it. Kept apart from
    # pqc_ready because an implementation of today's specification need not match
    # the standard when it comes: FIPS 203's own 2023 draft differs from the final.
    "pqc_pre_standard",
    "symmetric_reduced",
    "hash",
    "deprecated_weak",
    "unknown",
]

Usage = Literal["signature", "public_key", "key_exchange", "cipher", "explicit"]

# The longest matching token wins, so this list is grouped for reading rather
# than ordered for correctness. Adding a short token can no longer shadow a
# longer one that was already here.
# fields: token, family, classification, kind
_PUBLIC_KEY_FAMILIES: list[tuple[str, str, str, str]] = [
    # A mechanism rather than an algorithm. RFC 8784 mixes a preshared key into
    # IKEv2 key derivation, so the session resists a quantum adversary without any
    # post-quantum algorithm being present. A scanner that only reads algorithm
    # names cannot see this by construction -- which is why a deployment that had
    # done the work read as "classical_only" here until it was pointed out.
    ("PPK", "PPK (RFC 8784)", "quantum_resistant_mechanism", "key_exchange"),
    # Post-quantum
    ("MLKEM", "ML-KEM", "pqc_ready", "key_exchange"),
    # Round-3 Kyber is not ML-KEM. FIPS 203 Appendix C: ML-KEM uses a different
    # Fujisaki-Okamoto variant, so the two do not interoperate. Until 0.28.0 this
    # token mapped to ML-KEM and a pre-standard KEM read as the standard. The third
    # column is "pqc_ready" for every post-quantum row; what a finding is called is
    # decided by its status below (see _pqc_classification).
    ("KYBER", "Kyber", "pqc_ready", "key_exchange"),
    ("MLDSA", "ML-DSA", "pqc_ready", "signature"),
    # The OpenSSH 10.4 experimental key type (ssh-mldsa44-ed25519@openssh.com). The
    # token is longer than MLDSA, so it wins; it also contains ED25519, so the hybrid's
    # classical half is said in the note rather than in also_present.
    ("MLDSA44ED25519EXPERIMENTAL", "ML-DSA-44-Ed25519 experimental",
     "pqc_ready", "signature"),
    ("DILITHIUM", "ML-DSA", "pqc_ready", "signature"),
    # Rows 415, 416: the round-3 schemes by their libraries' own names (detectors).
    ("DILITHIUMROUND3", "Dilithium round 3", "pqc_ready", "signature"),
    ("SPHINCSROUND3", "SPHINCS+ round 3", "pqc_ready", "signature"),
    # Row 576: leanSig / hash-sig's generalized XMSS (ePrint 2025/055), not RFC 8391 XMSS.
    ("GENERALIZEDXMSS", "Generalized XMSS", "pqc_ready", "signature"),
    ("SLHDSA", "SLH-DSA", "pqc_ready", "signature"),
    ("SPHINCS", "SLH-DSA", "pqc_ready", "signature"),
    ("FALCON", "Falcon", "pqc_ready", "signature"),
    ("FRODO", "FrodoKEM", "pqc_ready", "key_exchange"),
    ("CLASSICMCELIECE", "Classic McEliece", "pqc_ready", "key_exchange"),
    ("MCELIECE", "Classic McEliece", "pqc_ready", "key_exchange"),
    # Streamlined NTRU Prime by its own name: in "sntrup761x25519" the letters
    # "ntru" are inside a longer word, so the generic token no longer reaches it.
    ("SNTRUP", "NTRU", "pqc_ready", "key_exchange"),
    ("NTRU", "NTRU", "pqc_ready", "key_exchange"),
    ("BIKE", "BIKE", "pqc_ready", "key_exchange"),
    ("HQC", "HQC", "pqc_ready", "key_exchange"),
    ("XMSS", "XMSS", "pqc_ready", "signature"),
    # Stateful hash-based signatures, SP 800-208. CNSA 2.0 requires LMS or XMSS
    # for firmware and code signing, so leaving them out was not a small gap. LMS
    # used to be excluded because the squashed token also matched inside "films";
    # requiring the token to begin a word removed that reason.
    ("HSS", "HSS/LMS", "pqc_ready", "signature"),
    ("LMS", "HSS/LMS", "pqc_ready", "signature"),
    # FIPS 206 renames Falcon to FN-DSA, and "DSA" sits inside "FN-DSA": before
    # the longest token began winning, a standardised post-quantum signature was
    # reported as classical DSA.
    ("FNDSA", "Falcon", "pqc_ready", "signature"),
    # The nine schemes NIST advanced to the third additional-signatures round on
    # 14 May 2026. None is standardised; all are candidates, and an inventory that
    # cannot name them reports "unknown", which reads as nothing found.
    ("FAEST", "FAEST", "pqc_ready", "signature"),
    ("SQISIGN", "SQIsign", "pqc_ready", "signature"),
    ("QRUOV", "QR-UOV", "pqc_ready", "signature"),
    ("SNOVA", "SNOVA", "pqc_ready", "signature"),
    ("SDITH", "SDitH", "pqc_ready", "signature"),
    ("MQOM", "MQOM", "pqc_ready", "signature"),
    ("MAYO", "MAYO", "pqc_ready", "signature"),
    ("UOV", "UOV", "pqc_ready", "signature"),
    # Dropped by NIST at the end of the second round. Naming it is the point:
    # unrecognised reads as nothing found, not as a scheme that lost its process.
    ("CROSS", "CROSS", "pqc_ready", "signature"),
    # Post-quantum by design, but no longer safe to rely on. Recognising them is
    # the point: unrecognised is the worst of the three outcomes, because it
    # reads as "nothing found" rather than "found and broken".
    ("SIKE", "SIKE", "pqc_ready", "key_exchange"),
    # Row 723: the NIST round-3 multivariate finalist (liboqs and PQClean carried it).
    ("RAINBOW", "Rainbow", "pqc_ready", "signature"),
    ("HAWK", "HAWK", "pqc_ready", "signature"),
    # Isogeny key exchange outside any standardisation process. MIKE and CSIDH are
    # non-interactive (NIKE), so key agreement rather than a KEM. "MIKE" is matched
    # only as the whole value -- see _WORDLIKE_SUFFIX -- because inside a phrase it is
    # a person, the MkDocs versioning tool, or MIKEY.
    ("MIKE", "MIKE", "pqc_ready", "key_exchange"),
    ("CSIDH", "CSIDH/CTIDH", "pqc_ready", "key_exchange"),
    ("CTIDH", "CSIDH/CTIDH", "pqc_ready", "key_exchange"),
    # Korea's KpqC selections (January 2025), which Bouncy Castle ships; no NIST or IETF
    # standard behind any of them (ZA-OPRAVYANE row 139). NTRU+ is under NTRU above.
    ("HAETAE", "HAETAE", "pqc_ready", "signature"),
    ("AIMER", "AIMer", "pqc_ready", "signature"),
    ("SMAUGT", "SMAUG-T", "pqc_ready", "key_exchange"),
    # Merkle Tree Certificates. Not an algorithm, and not a mechanism that protects
    # anything by being present: code naming MTC issues or verifies them, and whether
    # that authentication resists a quantum computer is the CA's and the cosigners'
    # signature algorithm, which the identifier does not carry. "unknown" in this column
    # sends it to its own branch in classify_algorithm.
    ("MTC", "MTC", "unknown", "signature"),
    # LMS is deliberately absent: the squashed token "LMS" also matches ordinary
    # words such as "films", and a false positive here is worse than a miss.
    # Classical elliptic-curve
    ("ECDSA", "ECDSA", "classical_vulnerable", "signature"),
    ("EDDSA", "EdDSA", "classical_vulnerable", "signature"),
    ("ED25519", "Ed25519", "classical_vulnerable", "signature"),
    ("ED448", "Ed448", "classical_vulnerable", "signature"),
    ("X25519", "X25519", "classical_vulnerable", "key_exchange"),
    ("CURVE25519", "X25519", "classical_vulnerable", "key_exchange"),
    ("X448", "X448", "classical_vulnerable", "key_exchange"),
    ("ECDH", "ECDH", "classical_vulnerable", "key_exchange"),
    ("ECPUBLICKEY", "EC", "classical_vulnerable", "public_key"),
    # Classical RSA / DSA / DH
    ("RSASSA", "RSA", "classical_vulnerable", "public_key"),
    ("RSAPSS", "RSA", "classical_vulnerable", "public_key"),
    ("RSA", "RSA", "classical_vulnerable", "public_key"),
    ("DSA", "DSA", "classical_vulnerable", "signature"),
    # Signature schemes common in blockchains. Both rest on discrete-log/pairing
    # hardness and fall to Shor exactly as ECDSA does.
    ("SCHNORR", "Schnorr", "classical_vulnerable", "signature"),
    ("BLS", "BLS", "classical_vulnerable", "signature"),
    # Discrete-log schemes Shor breaks like the rest, which had no family: the Russian and
    # Chinese elliptic-curve standards and ElGamal (row 139). SM2 used to be called EC.
    ("GOSTR3410", "GOST R 34.10", "classical_vulnerable", "signature"),
    ("GOST3410", "GOST R 34.10", "classical_vulnerable", "signature"),
    ("SM2", "SM2", "classical_vulnerable", "signature"),
    # Signal's XEdDSA signatures and X3DH key agreement, on Curve25519 / Curve448 (PKCS#11 3.1
    # 6.3.15 and 6.5: CKK_EC_MONTGOMERY keys). XEdDSA "create[s] and verif[ies] EdDSA-compatible
    # signatures using ... the X25519 and X448 elliptic curve Diffie-Hellman functions"; X3DH's DH
    # "will be either the X25519 or X448 function" (signal.org/docs/specifications). Elliptic-curve
    # discrete log, which Shor's algorithm breaks; Signal's own PQXDH: "Authentication in PQXDH is
    # not quantum-secure" -- the XEdDSA signature it keeps. Two families, one role each (stage 3b,
    # approved 18.11.2026). XEdDSA is not EdDSA: the key is a Montgomery key, and it is the
    # longer token.
    ("XEDDSA", "XEdDSA", "classical_vulnerable", "signature"),
    ("X3DH", "X3DH", "classical_vulnerable", "key_exchange"),
    # Row 535: a verifiable random function over an elliptic curve (ECVRF, RFC 9381) -- leader
    # election, sortition. Its pseudorandomness rests on the decisional Diffie-Hellman problem in
    # the curve's group (RFC 9381, 7.2, 7.3), which Shor's algorithm breaks. Its own role, `vrf`:
    # not a signature, so a signature scheme does not replace it.
    ("ECVRF", "ECVRF", "classical_vulnerable", "vrf"),
    # Rows 562, 563: pairing-based cryptography over BN254 (alt_bn128) or BLS12-381 -- zk-SNARKs
    # (Groth16, PLONK with KZG), KZG polynomial commitments (EIP-4844), the EVM's pairing and curve
    # precompiles. A pairing maps into a group whose discrete logarithm, like those of G1 and G2,
    # Shor's algorithm computes. Its own role, `proof`: a SNARK verifier or a commitment is not a
    # signature, and a signature scheme does not replace it. BLS signatures keep their own family.
    ("PAIRING", "Pairing", "classical_vulnerable", "proof"),
    ("ELGAMAL", "ElGamal", "classical_vulnerable", "public_key"),
    ("DIFFIEHELLMAN", "DH", "classical_vulnerable", "key_exchange"),
    ("DHE", "DH", "classical_vulnerable", "key_exchange"),
    ("DH", "DH", "classical_vulnerable", "key_exchange"),
    # Named curves, before the generic token. secp256k1 used to be classified
    # only because "EC" happens to sit inside the letters of "secp" -- right for
    # the wrong reason, and it stopped being right the moment token matching
    # required a word boundary.
    ("SECP", "EC", "classical_vulnerable", "public_key"),
    ("BRAINPOOL", "EC", "classical_vulnerable", "public_key"),
    ("PRIME256V1", "EC", "classical_vulnerable", "public_key"),
    ("EC", "EC", "classical_vulnerable", "public_key"),
]

# The mathematical family a post-quantum scheme rests on, and where it stands.
# "Post-quantum" is not one property. Families fail in different ways and on
# different timelines, and a scheme can be post-quantum by design while being
# withdrawn or broken in practice: SIKE fell to a classical attack in 2022, and
# HAWK was withdrawn from NIST standardisation in 2026. A tool that reports both
# as simply "PQC" is reporting a category, not an assessment.
#   standardised -> published standard
#   selected     -> chosen for standardisation, standard not yet published
#   superseded   -> a submission replaced by a standard it does not interoperate with
#   candidate    -> under evaluation or recommended by a national body
#   research     -> published research in no standardisation process
#   withdrawn    -> pulled from standardisation by its own authors
#   eliminated   -> dropped by NIST at the end of an evaluation round
#   broken       -> a practical attack is public
_PQC_SCHEMES: dict[str, tuple[str, str]] = {
    "ML-KEM": ("structured lattice", "standardised"),
    "Kyber": ("structured lattice", "superseded"),
    "ML-DSA-44-Ed25519 experimental": ("structured lattice", "superseded"),
    "Dilithium round 3": ("structured lattice", "superseded"),
    "SPHINCS+ round 3": ("hash-based", "superseded"),
    # Row 576: research -- "a generic framework from this paper" (leanSig README, ePrint 2025/055),
    # in no standardisation process.
    "Generalized XMSS": ("hash-based", "research"),
    "ML-DSA": ("structured lattice", "standardised"),
    "SLH-DSA": ("hash-based", "standardised"),
    "XMSS": ("hash-based", "standardised"),
    "Falcon": ("structured lattice", "selected"),
    "HQC": ("code-based", "selected"),
    "Classic McEliece": ("code-based", "candidate"),
    "BIKE": ("code-based", "candidate"),
    "FrodoKEM": ("unstructured lattice", "candidate"),
    "NTRU": ("structured lattice", "candidate"),
    "HAWK": ("structured lattice", "withdrawn"),
    "SIKE": ("isogeny-based", "broken"),
    "Rainbow": ("multivariate", "broken"),
    "HSS/LMS": ("hash-based", "standardised"),
    "SQIsign": ("isogeny-based", "candidate"),
    "FAEST": ("symmetric-based", "candidate"),
    "SDitH": ("code-based", "candidate"),
    "MQOM": ("multivariate", "candidate"),
    "MAYO": ("multivariate", "candidate"),
    "UOV": ("multivariate", "candidate"),
    "QR-UOV": ("multivariate", "candidate"),
    "SNOVA": ("multivariate", "candidate"),
    "CROSS": ("code-based", "eliminated"),
    "MIKE": ("isogeny-based", "research"),
    "CSIDH/CTIDH": ("isogeny-based", "research"),
    # Recommended by a national body (KpqC, Korea), so candidate in the sense above.
    "HAETAE": ("structured lattice", "candidate"),
    "SMAUG-T": ("structured lattice", "candidate"),
    "AIMer": ("symmetric-based", "candidate"),
}

_PQC_UNSAFE = ("withdrawn", "broken", "eliminated")
# The public attack behind a "broken", where the finding names it (row 723).
_BROKEN_NOTE = {
    "Rainbow": (" Ward Beullens, \"Breaking Rainbow Takes a Weekend on a Laptop\" (Cryptology ePrint "
                "Archive 2022/214): the secret key of a Rainbow public key for the SL 1 parameters "
                "of the second-round submission recovered after on average 53 hours on a laptop."),
}


def _pqc_classification(status: str) -> str:
    """What a post-quantum finding is called, from where its scheme stands.

    Only a published standard is pqc_ready. Until 0.28.0 everything not unsafe was:
    HQC, selected and unpublished, counted the same as ML-KEM (Bill Buchanan, 5 Oct
    2026). One rule for every status rather than one family, so a candidate cannot
    read as more ready than a selected scheme.
    """
    if status in _PQC_UNSAFE:
        return "deprecated_weak"
    return "pqc_ready" if status == "standardised" else "pqc_pre_standard"

# Weak / deprecated tokens that can co-occur (e.g. a weak signature hash).
_WEAK_TOKENS: list[tuple[str, str]] = [
    ("MD5", "MD5 is cryptographically broken"),
    ("SHA1", "SHA-1 is deprecated and collision-prone"),
    ("RC4", "RC4 is insecure"),
    ("TRIPLEDES", "3DES is deprecated"),
    ("3DES", "3DES is deprecated"),
    ("DES", "DES is broken"),
    # PKCS#12's legacy bag encryption (ZA-OPRAVYANE row 85); its 40-bit form is the
    # export-grade key length the scheme's name states.
    ("RC2", "RC2 is obsolete; PKCS#12's 40-bit RC2 has an export-grade key"),
    # RFC 6150 and RFC 6149 moved both to Historic (row 139).
    ("MD4", "MD4 is broken (RFC 6150)"),
    ("MD2", "MD2 is broken (RFC 6149)"),
    # Row 594: a JOSE token accepted or made with no verified signature (detectors, JWT-unverified).
    ("JWTUNVERIFIED", "JWT-unverified: a JSON Web Token accepted or made with no signature "
                      "(alg \"none\"), with verification switched off, or decoded without "
                      "verification. Where nothing verifies it anyone can forge one; a decode that "
                      "a verification follows says so on its row (verified_after). Not a quantum "
                      "risk: there is no signature to break"),
]
# The family a weak token names, where it is not the token itself.
_WEAK_FAMILY = {"JWTUNVERIFIED": "JWT-unverified"}

_SYMMETRIC_TOKENS: list[tuple[str, str]] = [
    ("CHACHA", "ChaCha20"),
    ("AESECB", "AES-ECB"),
    ("AES", "AES"),
]

_HASH_TOKENS: list[tuple[str, str]] = [
    ("SHA512", "SHA-512"),
    ("SHA384", "SHA-384"),
    ("SHA256", "SHA-256"),
    ("SHA224", "SHA-224"),
    ("SHA3224", "SHA3-224"),
    ("SHA3", "SHA-3"),
]

# What NIST says of these (row 104). Until 0.64.0 the initial public draft of SP 800-131A Rev. 3
# (October 2024), said as a draft; now NIST's Transition Timelines (row 1171), from its data file.
_DRAFT_NOTES: dict[str, str] = {
    "SHA-224": f" {nist_status.PAGE}: SHA-224 for signing and applying protection is "
               f"{nist_status.status_of('sha-224', 'sign')}; for verifying, "
               f"{nist_status.status_of('sha-224', 'verify')}.",
    "SHA3-224": f" {nist_status.PAGE}: SHA3-224 for signing and applying protection is "
                f"{nist_status.status_of('sha3-224', 'sign')}; for verifying, "
                f"{nist_status.status_of('sha3-224', 'verify')}.",
    "AES-ECB": f" ECB encrypts equal blocks to equal ciphertext; {nist_status.PAGE}: ECB for "
               f"encryption is {nist_status.status_of('ecb', 'encrypt', block_cipher='AES')}; for "
               f"decryption, {nist_status.status_of('ecb', 'decrypt', block_cipher='AES')}.",
}

_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

WEAK_RSA_MIN_BITS = 2048

# -- The classical status of a key size, with its source (ZA-OPRAVYANE rows 179, 182) -----
#
# Read from the publication itself, NIST SP 800-131A Rev. 2 (March 2019,
# doi:10.6028/NIST.SP.800-131Ar2), on 01.11.2026:
# * Table 2 (digital signatures): generation disallowed for RSA len(n) < 2048, ECDSA
#   len(n) < 224 and DSA (L, N) other than (2048, 224), (2048, 256), (3072, 256); legacy use
#   for verification only down to RSA 1024, DSA L 512, ECDSA len(n) 160.
# * Table 4 (SP 800-56A key agreement): finite-field DH disallowed for len(p) < 2048 or
#   len(q) < 224; elliptic-curve DH disallowed for len(n) < 224.
# * Table 5 (SP 800-56B): RSA key agreement and key transport disallowed for len(n) < 2048.
# The minimum is the same for every role, so a role the line does not show changes nothing
# here. The scan reads one number: the modulus, p (or L), or the curve's size. For RSA that
# is the whole condition; for DH and DSA, len(q) and conformance to SP 800-56A / the exact
# (L, N) pair are not read, so a size at the minimum only "meets the minimum length".
#
# A break done in public, apart from a policy minimum: Boudot, Gaudry, Guillevic, Heninger,
# Thome and Zimmermann, "Comparing the difficulty of factorization and discrete logarithm:
# a 240-digit experiment" (CRYPTO 2020, ePrint 2020/697), factored RSA-240, a 795-bit
# number, and computed a discrete logarithm over a 795-bit prime field. A key at or below
# that size is of a size already broken; this key itself was not.
_SP800_131A = "NIST SP 800-131A Rev. 2 (March 2019)"
_MIN_BITS = {"RSA": 2048, "DSA": 2048, "DH": 2048, "EC": 224, "ECDSA": 224, "ECDH": 224}
_BROKEN_IN_PUBLIC_BITS = {"RSA": 795, "DSA": 795, "DH": 795}
_RECORD = ("ePrint 2020/697 (Boudot et al., CRYPTO 2020): a 795-bit RSA modulus factored "
           "and a 795-bit prime-field discrete logarithm computed, in public")
_TABLES = {
    "RSA": "Table 2 (signature generation: len(n) < 2048 disallowed; verification: legacy "
           "use down to 1024) and Table 5 (key agreement and transport: len(n) < 2048 "
           "disallowed)",
    "DSA": "Table 2 (signature generation: (L, N) other than (2048, 224), (2048, 256), "
           "(3072, 256) disallowed; verification: legacy use down to L = 512)",
    "DH": "Table 4 (finite-field DH: len(p) < 2048 or len(q) < 224 disallowed)",
    "EC": "Table 2 (ECDSA: len(n) < 224 disallowed for signature generation) and Table 4 "
          "(EC DH: len(n) < 224 disallowed)",
}
_TABLES["ECDSA"] = _TABLES["EC"]
_TABLES["ECDH"] = _TABLES["EC"]
# The families whose key has a size the scan can read and whose status depends on it.
SIZED_FAMILIES = frozenset(_MIN_BITS)


def classical_status(family: str, key_size: int | None) -> dict[str, str] | None:
    """`{status, source}` for a classical key of this family and size, or None where
    SP 800-131A Rev. 2 sets no size for the family (a fixed-size curve, a post-quantum
    scheme). Status: broken_in_public, disallowed, acceptable, meets_minimum_length, or
    undetermined when no size was read -- never a guess."""
    if family not in _MIN_BITS:
        return None
    where = f"{_SP800_131A}, {_TABLES[family]}"
    if not isinstance(key_size, int) or key_size <= 0:
        return {"status": "undetermined",
                "source": f"key size not read on the lines that name it; {where} not applied"}
    minimum = _MIN_BITS[family]
    if key_size <= _BROKEN_IN_PUBLIC_BITS.get(family, 0):
        return {"status": "broken_in_public",
                "source": f"{key_size} bits is at or below a size broken in public: {_RECORD}; "
                          f"this key itself was not. Also below the {minimum}-bit minimum "
                          f"of {where}"}
    if key_size < minimum:
        return {"status": "disallowed", "source": f"below the {minimum}-bit minimum of {where}"}
    if family == "RSA":
        return {"status": "acceptable", "source": f"len(n) >= 2048: {where}"}
    unread = ("len(q) and conformance to SP 800-56A are not read" if family == "DH" else
              "N and the (L, N) pair are not read" if family == "DSA" else
              "whether the curve is one SP 800-56A or SP 800-186 lists is not checked")
    return {"status": "meets_minimum_length",
            "source": f"meets the {minimum}-bit minimum length of {where}; {unread}"}

# Said in the reason where the family has something specific to say.
# Row 671: informative, not a downgrade. Read in the primary sources (01.12.2026, saved with
# their hashes): CIRG, "Initial Assessment of Anthropic's Findings on Lattice Cryptography"
# (cirg.org/statements/1/, 30.11.2026) and Anthropic's post of 30.11.2026. Only ML-KEM and
# ML-DSA, the two schemes both name: the paper says "The keys of Falcon are not treated".
_STRUCTURED_LATTICE_NOTED = {"ML-KEM", "ML-DSA"}
_STRUCTURED_LATTICE_NOTE = (
    " A quantum algorithm for module lattices published by Anthropic on 30.11.2026 does not "
    "reach the standardised parameters: CIRG, \"even (say) 2^1000 quantum operations would be "
    "far below its cost for the smallest parameter sets (ML-KEM-512 and ML-DSA-44)\"; Anthropic: "
    "it does \"lower our long-term confidence in structured lattices\". CIRG recommends choosing "
    "\"the highest security level each application can support\" and \"hybrids that combine "
    "schemes based on different mathematical foundations\".")
_PRE_STANDARD_NOTE = {
    "Kyber": (
        " Named as Kyber, not as ML-KEM: round-3 Kyber uses a different "
        "Fujisaki-Okamoto variant from FIPS 203 ML-KEM (FIPS 203, Appendix C) and the "
        "two do not interoperate. Whether this code was updated to FIPS 203 under the "
        "old name is not visible from the name; the standard is ML-KEM."
    ),
    "Dilithium round 3": (
        " Named as round-3 CRYSTALS-Dilithium (Bouncy Castle's crystals.dilithium classes), not "
        "as FIPS 204 ML-DSA: FIPS 204 Appendix D documents the differences from Dilithium 3.1, "
        "and Bouncy Castle calls these the pre-standardisation round-3 algorithms. The "
        "standard is ML-DSA."
    ),
    "Generalized XMSS": (
        " Generalized XMSS (leanSig / hash-sig): XMSS-like hash-based signatures built from "
        "incomparable encodings (ePrint 2025/055), instantiated with Poseidon or SHA3. A research "
        "scheme in no standardisation process; not RFC 8391 / SP 800-208 XMSS."
    ),
    "SPHINCS+ round 3": (
        " Named as round-3 SPHINCS+ (liboqs's sphincs ids, the NIST Round 3 submission v3.1; "
        "Bouncy Castle's sphincsplus classes; pyspx, bindings for the SPHINCS+ submission), not as "
        "FIPS 205 SLH-DSA, which differs from it. "
        "liboqs removed SPHINCS+ in 0.16.0. The standard is SLH-DSA."
    ),
    "ML-DSA-44-Ed25519 experimental": (
        " A composite of ML-DSA-44 and Ed25519 in the encoding OpenSSH 10.4 shipped as an "
        "experiment, with the @openssh.com suffix. OpenSSH 10.6 enabled the scheme without "
        "the suffix, and its release notes say keys generated with the experimental support "
        "must be regenerated and/or removed. Whether a given server still accepts this key "
        "is not visible from the file."
    ),
    "MIKE": (
        " MIKE (Module Isogeny Key Exchange) is a non-interactive key exchange published "
        "in October 2026 and in no standardisation process: NIST's covered KEMs only and "
        "there is no IETF draft. Its authors ask for cryptanalysis and expect parameters "
        "may change. The SIKE break does not carry over: MIKE publishes no torsion-point "
        "images."
    ),
    "CSIDH/CTIDH": (
        " CSIDH-512 (and CTIDH-511/512) is below its claimed NIST level 1 against quantum "
        "attack (Peikert, EUROCRYPT 2020; Bonnetain-Schrottenloher, EUROCRYPT 2020); later "
        "work takes 2048-4096-bit primes for level 1. That is a quantum cost estimate, not "
        "a classical break, and the SIKE attack does not apply to CSIDH (Maino et al., "
        "EUROCRYPT 2023)."
    ),
}


def _squash(value: str) -> str:
    """Uppercase and strip non-alphanumeric chars for robust token matching."""
    return re.sub(r"[^A-Z0-9]", "", value.upper())


# Scheme names that are also ordinary English words. A value that is nothing but
# the name is an algorithm field saying BIKE, and is taken at face value. Inside a
# longer phrase the word has to carry a parameter set, because "my bike" and
# "frodo baggins" are not cryptography. The source detectors draw the same line.
_WORDLIKE_SUFFIX: dict[str, str] = {
    "FALCON": r"[-_]?(512|1024)",
    "BIKE": r"[-_]?L[135]",
    "FRODO": r"KEM|[-_]?(640|976|1344)",
    "HAWK": r"[-_]?(256|512|1024)",
    # "mayo" and "cross" are ordinary words long before they were signature
    # schemes -- Mayo Clinic, crossroads, cross-site.
    "MAYO": r"[-_]?[1235]",
    "CROSS": r"[-_]?R[-_]?SDP",
    # Only the whole value: no suffix makes either of these a scheme inside a phrase.
    # "MIKEY" is RFC 3830, and "mtctr" is a PowerPC instruction in OpenSSL.
    "MIKE": r"(?!)",
    "MTC": r"(?!)",
    # "aimer" is French for "to love" (row 139).
    "AIMER": r"[-_]?(128|192|256)",
    # ECB is a block-cipher mode, not elliptic curves: "AES-ECB" read as EC (row 104).
    "EC": r"(?![Bb])",
}


def _starts_a_word(raw: str, token: str) -> bool:
    """True if `token` appears in `raw` as a name in its own right.

    Squashing strips the separators, and once they are gone a longer name and a
    shorter one are the same string: "XMSS" is inside "FXMSS", and FXMSS is a
    different construction with no security proof. So the token is re-checked
    against the original value, allowing separators between its characters but
    requiring a non-letter, or the start of the string, in front of it.

    Only the front is anchored. Parameter sets are suffixes -- XMSSMT and
    ML-KEM-768 must still match -- so anchoring the end would refuse the forms
    real code and real certificates actually carry.

    A lowercase-to-uppercase step counts as a boundary, because certificate
    algorithm names are camelCase: the RSA in "md5WithRSAEncryption" is a name,
    while the ec in "specification" is not.
    """
    # `+` too: "SPHINCS+ round 3" (row 416) is the scheme's own name.
    pattern = r"[-_ .+]*".join(re.escape(c) for c in token)
    suffix = _WORDLIKE_SUFFIX.get(token)
    for match in re.finditer(pattern, raw, re.IGNORECASE):
        start = match.start()
        if start and raw[start - 1].isalpha():
            # camelCase is the one letter-to-letter step that is still a boundary.
            if not (raw[start - 1].islower() and raw[start].isupper()):
                continue
        if suffix and _squash(raw) != token:
            if not re.match(suffix, raw[match.end():], re.IGNORECASE):
                continue
        return True
    return False


# Object identifiers, as certificates and third-party CBOMs carry them. An OID
# has no letters, so token matching can never reach it: 2.16.840.1.101.3.4.3.17
# is ML-DSA-44 and classified as "unknown" until the number itself is looked up.
# The arcs are hierarchical, so the longest matching prefix wins -- the same
# specificity rule the token table uses.
_OID_FAMILIES: list[tuple[str, str, str, str]] = [
    # NIST CSOR post-quantum. sigAlgs = 2.16.840.1.101.3.4.3, kems = ...3.4.4
    *[(f"2.16.840.1.101.3.4.3.{n}", "ML-DSA", "pqc_ready", "signature") for n in (17, 18, 19)],
    # SLH-DSA: twelve pure variants and twelve pre-hash variants.
    *[
        (f"2.16.840.1.101.3.4.3.{n}", "SLH-DSA", "pqc_ready", "signature")
        for n in [*range(20, 32), *range(35, 47)]
    ],
    *[(f"2.16.840.1.101.3.4.4.{n}", "ML-KEM", "pqc_ready", "key_exchange") for n in (1, 2, 3)],
    # Classical. PKCS#1, ANSI X9.62 / X9.57, the EdDSA arc, and the SECG and
    # brainpool named-curve arcs.
    ("1.2.840.113549.1.1", "RSA", "classical_vulnerable", "public_key"),
    # PKCS#3. Three DH keys in OpenSSL's test tree read as nothing without it.
    ("1.2.840.113549.1.3.1", "DH", "classical_vulnerable", "key_exchange"),
    ("1.2.840.10046.2.1", "DH", "classical_vulnerable", "key_exchange"),  # X9.42

    ("1.2.840.10045.4", "ECDSA", "classical_vulnerable", "signature"),
    ("1.2.840.10045.2.1", "EC", "classical_vulnerable", "public_key"),
    ("1.2.840.10045.3", "EC", "classical_vulnerable", "public_key"),
    ("1.2.840.10040.4", "DSA", "classical_vulnerable", "signature"),
    ("1.3.101.110", "X25519", "classical_vulnerable", "key_exchange"),
    ("1.3.101.111", "X448", "classical_vulnerable", "key_exchange"),
    ("1.3.101.112", "Ed25519", "classical_vulnerable", "signature"),
    ("1.3.101.113", "Ed448", "classical_vulnerable", "signature"),
    ("1.3.132.0", "EC", "classical_vulnerable", "public_key"),
    ("1.3.36.3.3.2.8", "EC", "classical_vulnerable", "public_key"),
]

_LOOKS_LIKE_AN_OID = re.compile(r"^\d+(?:\.\d+)+$")


def _find_oid_family(raw: str) -> tuple[str, str, str, str] | None:
    """Resolve a dotted object identifier to a family, longest arc first."""
    value = (raw or "").strip()
    if not _LOOKS_LIKE_AN_OID.match(value):
        return None
    matches = [
        entry
        for entry in _OID_FAMILIES
        if value == entry[0] or value.startswith(entry[0] + ".")
    ]
    if not matches:
        return None
    return max(matches, key=lambda entry: len(entry[0]))


def _all_public_key_families(squashed: str, raw: str) -> list[tuple[str, str, str, str]]:
    """Every family whose token appears in the value, longest token first.

    Longest first rather than list order, because the recurring defect in this
    file has been a short generic token shadowing a longer specific one: DSA
    eating FN-DSA, AES eating FAEST, EC eating McEliece and secp256k1. Ordering
    the table by hand made that a matter of vigilance; ordering the matches by
    length makes it a property of the matcher.
    """
    oid = _find_oid_family(raw)
    if oid is not None:
        # An OID names exactly one algorithm. There is no phrase to search and no
        # second component hiding in the digits.
        return [oid]

    hits = [
        entry
        for entry in _PUBLIC_KEY_FAMILIES
        if entry[0] in squashed and _starts_a_word(raw, entry[0])
    ]
    # Post-quantum first, then longest token. A hybrid or a composite holds if
    # either half holds, so X25519MLKEM768 is a post-quantum key agreement that
    # also contains X25519 -- not an X25519 exchange that happens to mention
    # ML-KEM. Length breaks the remaining ties, which is what stops DSA from
    # shadowing FN-DSA.
    hits.sort(key=lambda entry: (entry[2] == "pqc_ready", len(entry[0])), reverse=True)

    seen: set[str] = set()
    unique: list[tuple[str, str, str, str]] = []
    for entry in hits:
        # A token contained in one already accepted is the same name seen through
        # a shorter lens: EC inside ECDSA, RSA inside RSASSA. It is not a second
        # component, and listing it would make every ECDSA finding look composite.
        if any(entry[0] in kept[0] for kept in unique):
            continue
        if entry[1] in seen:
            continue
        seen.add(entry[1])
        unique.append(entry)
    return unique


def _find_public_key_family(squashed: str, raw: str) -> tuple[str, str, str, str] | None:
    families = _all_public_key_families(squashed, raw)
    return families[0] if families else None


def _find_weak_token(squashed: str) -> tuple[str, str] | None:
    for token, note in _WEAK_TOKENS:
        if token in squashed:
            return token, note
    return None


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
# Plain dataclasses with pydantic's model_dump(), which is all of pydantic.BaseModel the
# package used: importing pydantic and building these four models was 0.15 s of every
# scan's start, before the first file was read (release 3c). model_dump() gives what
# pydantic's gave -- the fields in order, nested models and containers as new dicts and
# lists -- and the two checks pydantic made that could fail here are kept.
def _dumped(value: Any) -> Any:
    if isinstance(value, _Model):
        return value.model_dump()
    if isinstance(value, dict):
        return {k: _dumped(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_dumped(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_dumped(v) for v in value)
    if isinstance(value, (set, frozenset)):
        return type(value)(_dumped(v) for v in value)
    return value


class _Model:
    def model_dump(self) -> dict[str, Any]:
        return {f.name: _dumped(getattr(self, f.name)) for f in fields(self)}


_CLASSIFICATIONS = frozenset(get_args(Classification))


@dataclass(kw_only=True, eq=True)
class FingerprintRequest(_Model):
    asset_name: str
    algorithms: list[str] | None = None
    tls_metadata: dict[str, Any] | None = None
    crypto_evidence: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.asset_name, str) or not self.asset_name:
            raise ValueError("asset_name: a string of at least 1 character")
        if self.algorithms is not None:
            self.algorithms = list(self.algorithms)


@dataclass(kw_only=True, eq=True)
class Finding(_Model):
    source: str
    location: str
    raw_value: str
    algorithm_family: str
    # Every other family named in the same value. A composite certificate
    # algorithm carries two: id-MLDSA44-RSA2048-PSS-SHA256 is ML-DSA *and*
    # RSA-2048, and an inventory that reports only the post-quantum half is
    # describing the half that is fine.
    also_present: list[str] = field(default_factory=list)
    pqc_family: str | None = None
    pqc_status: str | None = None
    classification: Classification
    # None: a public-key operation whose algorithm the file does not name (W25). Never False for that case.
    quantum_vulnerable: bool | None
    # None: the family has a size table and no size was read, so weak or not is not
    # established (row 391). Never False for that case.
    weak_key: bool | None
    severity: str
    reason: str

    def __post_init__(self) -> None:
        if self.classification not in _CLASSIFICATIONS:
            raise ValueError(f"classification: not one of {sorted(_CLASSIFICATIONS)}")
        self.also_present = list(self.also_present)


@dataclass(kw_only=True, eq=True)
class FingerprintSummary(_Model):
    total_findings: int
    quantum_vulnerable_count: int
    pqc_ready_count: int
    # Post-quantum without a published standard, and post-quantum and broken,
    # withdrawn or eliminated. Counted apart so neither hides inside another count.
    pqc_pre_standard_count: int = 0
    broken_pqc_count: int = 0
    weak_count: int
    highest_severity: str
    pqc_readiness: str
    # Set when a value that says nothing classical is present was withheld: what it would
    # have read, and what the scan did not read or determine. None otherwise.
    readiness_not_established: dict[str, Any] | None = None
    # Beside a value that names something in use: what it could read if the post-quantum families whose use no row
    # settles were used, and their places (task F). None where nothing is open.
    readiness_open: dict[str, Any] | None = None
    # What the readiness would have read with the test code, and the families only that code uses (W17). Left out of
    # the result where the two agree.
    test_code_set_aside: dict[str, Any] | None = None
    # Deprecated protocol versions enabled somewhere in the tree. Not in weak_count, which
    # counts keys and algorithms; until 0.34.0 nothing in the summary carried them.
    deprecated_protocols: list[str] = field(default_factory=list)
    # The same readiness for key establishment and for signatures apart, with the families in
    # each (ZA-OPRAVYANE row 100). None where the summary was not built from a scan.
    by_role: dict[str, Any] | None = None


@dataclass(kw_only=True, eq=True)
class FingerprintResponse(_Model):
    contract_version: str
    asset_name: str
    findings: list[Finding]
    summary: FingerprintSummary

    def __post_init__(self) -> None:
        self.findings = list(self.findings)


# ---------------------------------------------------------------------------
# Core classifier
# ---------------------------------------------------------------------------
def classify_algorithm(
    raw_value: str,
    usage: Usage,
    *,
    source: str,
    location: str,
    key_size: int | None = None,
) -> Finding:
    """Classify a single algorithm string deterministically.

    `usage` records what the algorithm is used for at the call site; it is carried
    through the evidence contract even though the classification itself does not
    branch on it.
    """
    squashed = _squash(raw_value or "")
    if key_size is None:
        # "RSA-1024" carries its own size. The scanner appends it when it read the
        # size on the same line as the algorithm.
        m = re.search(r"(?:^|[^A-Za-z0-9])RSA[-_ ]?(\d{3,5})(?![0-9])", raw_value or "",
                      re.IGNORECASE)
        # The same for DSA, DH and the EC families, in the scanner's own spelling only
        # ("DH-512"): until 0.39.0 no size but RSA's was parsed, so DH-512 was never weak
        # (ZA-OPRAVYANE row 179).
        m = m or re.fullmatch(r"(?:DSA|DH|EC|ECDSA|ECDH)-(\d{3,5})", (raw_value or "").strip())
        if m:
            key_size = int(m.group(1))
    weak = _find_weak_token(squashed)
    families = _all_public_key_families(squashed, raw_value or "")
    family_entry = families[0] if families else None
    also_present = [entry[1] for entry in families[1:]]
    # Said out loud in the reason as well as carried in the field: a composite or
    # hybrid name is the one place where reporting a single family drops half of
    # what the value says.
    alongside = (
        f" The same value also names {', '.join(also_present)}." if also_present else ""
    )

    if family_entry is not None:
        _token, family, classification, _kind = family_entry

        if classification == "quantum_resistant_mechanism":
            return Finding(
                source=source,
                location=location,
                raw_value=raw_value,
                algorithm_family=family,
                also_present=also_present,
                pqc_family="preshared secret",
                pqc_status="standardised",
                classification="quantum_resistant_mechanism",
                quantum_vulnerable=False,
                weak_key=False,
                severity="info",
                reason=(
                    "RFC 8784 mixes a postquantum preshared key into IKEv2 key "
                    "derivation, so the session resists a quantum adversary with no "
                    "post-quantum algorithm present. This is not an algorithm and is "
                    "not counted as one. Whether it actually holds depends on the "
                    "entropy of the preshared key and on it being distributed out of "
                    "band -- neither of which is visible from a file."
                    f"{alongside}"
                ),
            )

        if classification == "unknown":
            # Merkle Tree Certificates, the one row with this column. Kept out of the
            # readiness count by being unknown: neither ready nor a mechanism.
            return Finding(
                source=source,
                location=location,
                raw_value=raw_value,
                algorithm_family=family,
                also_present=also_present,
                classification="unknown",
                quantum_vulnerable=False,
                weak_key=False,
                severity="info",
                reason=(
                    "Code that issues or verifies Merkle Tree Certificates "
                    "(draft-ietf-plants-merkle-tree-certs). Not counted as post-quantum: an "
                    "MTC's authentication rests on the signature algorithms of the CA and "
                    "the cosigners, which this identifier does not name, and the leaf keeps "
                    "an ordinary subject key (ECDSA-P256 in Cloudflare's experiment). It "
                    "says this code handles MTCs, not that a service's authentication "
                    f"resists a quantum computer.{alongside}"
                ),
            )

        if classification == "pqc_ready":
            pqc_family, pqc_status = _PQC_SCHEMES[family]

            if pqc_status in _PQC_UNSAFE:
                return Finding(
                    source=source,
                    location=location,
                    raw_value=raw_value,
                    algorithm_family=family,
                    also_present=also_present,
                    pqc_family=pqc_family,
                    pqc_status=pqc_status,
                    classification="deprecated_weak",
                    quantum_vulnerable=False,
                    weak_key=False,
                    severity="high",
                    reason=(
                        f"{family} is a post-quantum ({pqc_family}) scheme that is "
                        f"{pqc_status}; it must not be counted as quantum-resistant."
                        f"{_BROKEN_NOTE.get(family, '')}"
                    ),
                )

            if _pqc_classification(pqc_status) == "pqc_pre_standard":
                return Finding(
                    source=source,
                    location=location,
                    raw_value=raw_value,
                    algorithm_family=family,
                    also_present=also_present,
                    pqc_family=pqc_family,
                    pqc_status=pqc_status,
                    classification="pqc_pre_standard",
                    quantum_vulnerable=False,
                    weak_key=False,
                    severity="info",
                    reason=(
                        f"{family} is a post-quantum {pqc_family} scheme ({pqc_status}) "
                        f"with no published standard behind it. Not counted as "
                        f"pqc_ready: an implementation of a pre-standard specification "
                        f"need not match, or interoperate with, the standard."
                        f"{_PRE_STANDARD_NOTE.get(family, '')}{alongside}"
                    ),
                )

            return Finding(
                source=source,
                location=location,
                raw_value=raw_value,
                algorithm_family=family,
                also_present=also_present,
                pqc_family=pqc_family,
                pqc_status=pqc_status,
                classification="pqc_ready",
                quantum_vulnerable=False,
                weak_key=False,
                severity="info",
                reason=(
                    f"{family} is a post-quantum {pqc_family} scheme "
                    f"({pqc_status}); quantum-resistant"
                    # Row 672: what the sources establish is resistance at the standard's
                    # parameters (CIRG, 30.11.2026).
                    f"{' at its standardised parameters' if pqc_family == 'structured lattice' else ''}"
                    f".{_STRUCTURED_LATTICE_NOTE if family in _STRUCTURED_LATTICE_NOTED else ''}"
                    f"{alongside}"
                ),
            )

        # classical_vulnerable public-key algorithm
        # Below the classical minimum for its family (rows 179, 182): RSA, DSA, DH and the
        # EC families, each against its own table, with the table named in the reason.
        status = classical_status(family, key_size)
        weak_key = bool(status and status["status"] in ("broken_in_public", "disallowed"))
        # Row 391: a DSA key whose size was never read was "weak_key: false"; it is not
        # established, and said so.
        unread_size = bool(status and status["status"] == "undetermined")

        severity = "high"
        reasons = [f"{family} is broken by a large-scale quantum computer (Shor's algorithm)."]
        if weak_key:
            severity = "critical"
            reasons.append(f"{family} key size {key_size}: {status['status']}, "
                           f"{status['source']}.")
        if weak is not None:
            severity = "critical"
            reasons.append(weak[1] + ".")
        elif unread_size and not weak_key:
            weak_key = None
            reasons.append(f"Whether the {family} key is below the classical minimum is not "
                           f"established: {status['source']}.")

        return Finding(
            source=source,
            location=location,
            raw_value=raw_value,
            algorithm_family=family,
            also_present=also_present,
            classification="classical_vulnerable",
            quantum_vulnerable=True,
            weak_key=weak_key,
            severity=severity,
            reason=" ".join(reasons),
        )

    # No public-key family. Handle weak-only, symmetric, hash, unknown.
    if weak is not None:
        return Finding(
            source=source,
            location=location,
            raw_value=raw_value,
            algorithm_family=_WEAK_FAMILY.get(weak[0], weak[0]),
            classification="deprecated_weak",
            quantum_vulnerable=False,
            weak_key=False,
            severity="high",
            reason=weak[1] + ".",
        )

    for token, label in _SYMMETRIC_TOKENS:
        if token in squashed:
            return Finding(
                source=source,
                location=location,
                raw_value=raw_value,
                algorithm_family=label,
                classification="symmetric_reduced",
                quantum_vulnerable=False,
                weak_key=False,
                severity="low",
                reason=(f"{label} is symmetric; Grover halves effective strength but does not "
                        f"break it.{_DRAFT_NOTES.get(label, '')}"),
            )

    for token, label in _HASH_TOKENS:
        if token in squashed:
            return Finding(
                source=source,
                location=location,
                raw_value=raw_value,
                algorithm_family=label,
                classification="hash",
                quantum_vulnerable=False,
                weak_key=False,
                severity="info",
                reason=f"{label} hash is of acceptable strength.{_DRAFT_NOTES.get(label, '')}",
            )

    if raw_value in UNNAMED:
        return Finding(
            source=source,
            location=location,
            raw_value=raw_value,
            algorithm_family="unknown",
            classification="unknown",
            quantum_vulnerable=None,
            weak_key=None,
            severity="low",
            reason=("A public-key operation is here and the file does not name its algorithm: whether a "
                    "quantum computer breaks it is not established."),
        )

    return Finding(
        source=source,
        location=location,
        raw_value=raw_value,
        algorithm_family="unknown",
        classification="unknown",
        quantum_vulnerable=False,
        weak_key=False,
        severity="low",
        reason="Algorithm could not be classified; manual review recommended.",
    )


# ---------------------------------------------------------------------------
# Evidence extraction
# ---------------------------------------------------------------------------
def _safe_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _certificate_algorithms(certificate: dict[str, Any]) -> tuple[str | None, str | None, int | None]:
    """Return (signature, public_key, key_size) from either the nested form or the
    older flat form."""
    algorithms = certificate.get("algorithms")
    if isinstance(algorithms, dict):
        signature = algorithms.get("signature")
        public_key = algorithms.get("public_key")
    else:
        signature = certificate.get("signature_algorithm")
        public_key = certificate.get("public_key_algorithm")

    key = certificate.get("key")
    if isinstance(key, dict) and key.get("size_bits") is not None:
        key_size = _safe_int(key.get("size_bits"))
    else:
        key_size = _safe_int(certificate.get("public_key_size"))

    sig = signature if isinstance(signature, str) and signature.strip() else None
    pub = public_key if isinstance(public_key, str) and public_key.strip() else None
    return sig, pub, key_size


# Row 737: a signing step in a test script (OpenSSH regress/unittests/sshsig/mktestdata.sh) is
# not in a CI pipeline; its source says so.
TEST_SCRIPT_SOURCE = "repo_test_script"


def _signing_source(item: dict[str, Any]) -> str:
    from .detectors import is_ci_config_path   # detectors imports this module
    if item.get("in_test_code") and not is_ci_config_path(str(item.get("path") or "")):
        return TEST_SCRIPT_SOURCE
    return "repo_ci_pipeline"


def _signing_reason(item: dict[str, Any]) -> str:
    """Row 500: `binman sign -a sha256,rsa4096` names the key on the line. Row 724: a key
    generated in a file read (`ssh-keygen -t rsa -f rsa`, then `-Y sign -f rsa`) and a key file
    the scan read are visible too, and were said not to be. Row 726: a step in a shell script is
    not said to be in a CI/CD pipeline."""
    from .detectors import is_ci_config_path   # detectors imports this module
    where = ("CI/CD signing command detected" if is_ci_config_path(str(item.get("path") or ""))
             else "Signing command in a script detected")
    key_algorithm = str(item.get("key_algorithm") or "")
    signing_key = item.get("signing_key") or {}
    if "named on the line" in key_algorithm or item.get("key_algorithm_basis") in (
            "generated_in", "the_tool", "signature_file"):
        return f"{where}; key {key_algorithm}."
    if signing_key.get("in_tree") and signing_key.get("algorithms"):
        return (f"{where}; key {signing_key.get('path')}, read in the tree: "
                f"{', '.join(map(str, signing_key['algorithms']))}.")
    return (f"{where}; the signing key's algorithm is not visible from the "
            f"{'pipeline config' if where.startswith('CI') else 'script'} alone and should be "
            "reviewed manually.")


def extract_findings(request: FingerprintRequest) -> list[Finding]:
    findings: list[Finding] = []

    tls = request.tls_metadata or {}
    certificate = tls.get("certificate")
    if isinstance(certificate, dict):
        signature, public_key, key_size = _certificate_algorithms(certificate)
        if public_key is not None:
            findings.append(
                classify_algorithm(
                    public_key,
                    "public_key",
                    source="tls_certificate",
                    location="tls_metadata.certificate.public_key",
                    key_size=key_size,
                )
            )
        if signature is not None:
            findings.append(
                classify_algorithm(
                    signature,
                    "signature",
                    source="tls_certificate",
                    location="tls_metadata.certificate.signature",
                    key_size=key_size,
                )
            )

    cipher_suite = tls.get("cipher_suite")
    if isinstance(cipher_suite, str) and cipher_suite.strip():
        findings.append(
            classify_algorithm(
                cipher_suite,
                "cipher",
                source="tls_cipher_suite",
                location="tls_metadata.cipher_suite",
            )
        )

    packages = (
        ((request.crypto_evidence or {}).get("package_metadata", {}) or {}).get("packages", [])
    )
    if isinstance(packages, list):
        for index, package in enumerate(packages):
            name = package.get("name") if isinstance(package, dict) else None
            if isinstance(name, str) and name.strip():
                findings.append(
                    Finding(
                        source="host_package",
                        location=f"crypto_evidence.package_metadata.packages[{index}]",
                        raw_value=name,
                        algorithm_family=name,
                        classification="unknown",
                        quantum_vulnerable=False,
                        weak_key=False,
                        severity="info",
                        reason="Crypto-relevant package present; expands cryptographic attack surface.",
                    )
                )

    for index, algorithm in enumerate(request.algorithms or []):
        if isinstance(algorithm, str) and algorithm.strip():
            findings.append(
                classify_algorithm(
                    algorithm,
                    "explicit",
                    source="explicit_algorithm",
                    location=f"algorithms[{index}]",
                )
            )

    repo_scan = ((request.crypto_evidence or {}).get("repo_scan", {}) or {})

    ci_pipeline_findings = repo_scan.get("ci_pipeline_findings", [])
    if isinstance(ci_pipeline_findings, list):
        for item in ci_pipeline_findings:
            if not isinstance(item, dict):
                continue
            command_type = item.get("command_type")
            if not (isinstance(command_type, str) and command_type.strip()):
                continue
            if item.get("operation") == "public_key_encryption":
                # Row 479: encryption to a public key, not signing. Its family is the
                # recipient key's, and only where that key is a file the scan read.
                findings.append(Finding(
                    source="repo_ci_pipeline",
                    location=f"{item.get('path', '?')}:{item.get('line', '?')}",
                    raw_value=command_type,
                    algorithm_family="public_key_encryption",
                    classification="unknown",
                    quantum_vulnerable=False,
                    weak_key=False,
                    severity="info",
                    reason=("Public-key encryption in a script: what it encrypts can be "
                            "recorded now and opened by whoever later holds the recipient's "
                            "private key (harvest now, decrypt later). "
                            + str(item.get("description") or "")),
                ))
                continue
            findings.append(
                Finding(
                    source=_signing_source(item),
                    location=f"{item.get('path', '?')}:{item.get('line', '?')}",
                    raw_value=command_type,
                    algorithm_family="signing_command",
                    classification="unknown",
                    quantum_vulnerable=False,
                    weak_key=False,
                    severity="info",
                    reason=_signing_reason(item),
                )
            )

    embedded_key_findings = repo_scan.get("embedded_key_findings", [])
    if isinstance(embedded_key_findings, list):
        for item in embedded_key_findings:
            if not isinstance(item, dict):
                continue
            findings.append(
                Finding(
                    source="repo_embedded_key",
                    location=f"{item.get('path', '?')}:{item.get('line', '?')}",
                    raw_value=item.get("description") or "embedded private key material",
                    algorithm_family="private_key",
                    classification="unknown",
                    quantum_vulnerable=False,
                    weak_key=True,
                    severity="critical",
                    reason=("Postquantum preshared key (RFC 8784) committed to the repository: "
                            "whoever has the tree has the secret the PPK adds to the key "
                            "derivation; rotate it and remove it from version control history."
                            if item.get("type") == "strongSwan PPK secret" else
                            # Row 795: a framework's symmetric key or secret (framework_keys.py).
                            f"{item.get('type')} committed to the repository: whoever has the "
                            f"tree has the key; rotate it and remove it from version control "
                            f"history. A symmetric secret, not a quantum finding."
                            if item.get("key_material") == "shared secret" else
                            "Embedded private key material committed to the repository; rotate "
                            "the key and remove it from version control history."),
                )
            )

    return findings


def summarize(findings: list[Finding],
              set_aside: frozenset[str] | set[str] = frozenset(),
              protected: set[str] | None = None,
              not_weak: frozenset[str] | set[str] = frozenset()) -> FingerprintSummary:
    """`set_aside` names families whose findings stay in the list but are not counted
    towards what reassures: post-quantum or a mechanism the scan has shown does not hold
    where it was found. Never towards what warns -- a vulnerable count is not lowered --
    with one exception: a broken post-quantum scheme set aside because the tree does not build
    or use it (batch 0.59.0 P3 step 6: esp-pqc's CROSS, `default n`) is not counted in
    broken_pqc_count, as a set-aside ready scheme is not counted in pqc_ready_count.

    `not_weak` names families kept out of weak_count (row 594: read only before a
    verification).

    `protected` names the families a mechanism covers, where that is known. Then
    `mechanism_protected` needs every quantum-vulnerable family among them."""
    vulnerable = sum(1 for f in findings if f.quantum_vulnerable)
    pqc = sum(1 for f in findings if f.classification == "pqc_ready"
              and f.algorithm_family not in set_aside)
    pre_standard = sum(1 for f in findings if f.classification == "pqc_pre_standard"
                       and f.algorithm_family not in set_aside)
    # deprecated_weak alone also holds MD5; the post-quantum status is what tells a
    # broken post-quantum scheme from a broken hash.
    broken_pqc = sum(1 for f in findings if f.classification == "deprecated_weak"
                     and f.pqc_status in _PQC_UNSAFE and f.algorithm_family not in set_aside)
    weak = sum(1 for f in findings if (f.classification == "deprecated_weak" or f.weak_key)
               and f.algorithm_family not in not_weak)

    highest = "info"
    for finding in findings:
        if _SEVERITY_RANK[finding.severity] > _SEVERITY_RANK[highest]:
            highest = finding.severity

    crypto_findings = [f for f in findings if f.classification != "unknown"]
    # A quantum-resistant mechanism carries no algorithm, so counting only
    # algorithms reports a protected deployment as unprotected. RFC 8784 is the
    # case: classical key exchange plus a preshared key, which is quantum-resistant
    # and would otherwise read here as "classical_only" -- the strongest possible
    # way of saying "you have not started" about someone who had finished.
    mechanisms = sum(1 for f in findings
                     if f.classification == "quantum_resistant_mechanism"
                     and f.algorithm_family not in set_aside)
    # A broken post-quantum scheme comes first, whatever sits beside it. Until 0.28.0
    # a file holding only SIKE read "no_quantum_vulnerable_detected" -- the most
    # reassuring thing this summary can say, about the one scheme in the table with
    # a public break (Larisa Ghazaryan, 5 Oct 2026). The other counts still say what
    # else is there.
    if broken_pqc:
        readiness = "broken_pqc_present"
    elif vulnerable and pqc:
        readiness = "hybrid_partial"
    elif vulnerable and pre_standard:
        readiness = "hybrid_pre_standard"
    elif mechanisms and (protected is None or {
            f.algorithm_family for f in findings if f.quantum_vulnerable} <= protected):
        # One PPK line made the whole tree protected, with RSA signing in another file
        # (ZA-OPRAVYANE row 57). A preshared key mixed into IKEv2 protects that exchange.
        readiness = "mechanism_protected"
    elif vulnerable:
        readiness = "classical_only"
    elif pre_standard:
        # pqc_ready only when every post-quantum scheme found has a standard.
        readiness = "pqc_pre_standard"
    elif pqc:
        readiness = "pqc_ready"
    elif crypto_findings:
        readiness = "no_quantum_vulnerable_detected"
    else:
        readiness = "unknown"

    return FingerprintSummary(
        total_findings=len(findings),
        quantum_vulnerable_count=vulnerable,
        pqc_ready_count=pqc,
        pqc_pre_standard_count=pre_standard,
        broken_pqc_count=broken_pqc,
        weak_count=weak,
        highest_severity=highest,
        pqc_readiness=readiness,
    )


def fingerprint(request: FingerprintRequest) -> FingerprintResponse:
    findings = extract_findings(request)
    return FingerprintResponse(
        contract_version=CONTRACT_VERSION,
        asset_name=request.asset_name,
        findings=findings,
        summary=summarize(findings),
    )


def known_algorithms() -> list[dict[str, Any]]:
    """The deterministic algorithm knowledge base, de-duplicated by family."""
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for _token, family, classification, kind in _PUBLIC_KEY_FAMILIES:
        if family not in seen:
            seen.add(family)
            if classification == "pqc_ready":
                # The table's column marks a post-quantum row; what a scan calls it
                # depends on its status. Answering from the column said SIKE was ready.
                classification = _pqc_classification(_PQC_SCHEMES[family][1])
            unique.append({"family": family, "classification": classification, "kind": kind})
    return unique
