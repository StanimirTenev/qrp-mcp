"""What a key at rest says beyond its family (row 1023): the cipher an encrypted private key is
locked with, the size of an ssh-dss key and of DH and DSA parameters, the certificates of a Java
keystore, and the named curves `cryptography` does not load.

Sources (read 29.12.2026):
  PEM_read_bio_PrivateKey(3), "PEM ENCRYPTION FORMAT": "DEK-Info: DES-EDE3-CBC,...", "the encryption
    algorithm ... and the initialization vector"; the key comes from EVP_BytesToKey with MD5.
  RFC 5958 (EncryptedPrivateKeyInfo), RFC 8018 A.3 (pbeWithMD2AndDES-CBC ... pbeWithSHA1AndRC2-CBC), A.4 and
    B.2 (PBES2 and desCBC, des-EDE3-CBC, rc2CBC), RFC 7292 Appendix C (the PKCS #12 schemes).
  OpenSSH PROTOCOL.key: openssh-key-v1, "string ciphername".
  RFC 4253 6.6: "ssh-dss", mpint p, q, g, y. PKCS #3 DHParameter {prime, base}; X9.42 DomainParameters
    {p, g, q, ...}; Dss-Parms {p, q, g} (RFC 3279).
  OpenJDK JavaKeyStore.java, "KEYSTORE FORMAT"; JceKeyStore.java (tag 3, a sealed secret key);
    KnownOIDs.java: 1.3.6.1.4.1.42.2.17.1.1 JAVASOFT_JDKKeyProtector (KeyProtector.java: SHA over the
    password), 1.3.6.1.4.1.42.2.19.1 JAVASOFT_JCEKeyProtector (PBEWithMD5AndTripleDES).
  Curves: SEC 2 v1 and v2, ANSI X9.62, RFC 5639, WAP WTLS, as OpenSSL 3.0 `ecparam -list_curves` gives
    them, with the field size it states.
"""

from __future__ import annotations

import base64
import re
import struct
from typing import Any

_LOCKS: dict[str, tuple[tuple[str, ...], str]] = {
    "1.2.840.113549.1.5.1": (("MD2", "DES"), "pbeWithMD2AndDES-CBC"),
    "1.2.840.113549.1.5.3": (("MD5", "DES"), "pbeWithMD5AndDES-CBC"),
    "1.2.840.113549.1.5.4": (("MD2", "RC2"), "pbeWithMD2AndRC2-CBC"),
    "1.2.840.113549.1.5.6": (("MD5", "RC2"), "pbeWithMD5AndRC2-CBC"),
    "1.2.840.113549.1.5.10": (("SHA1", "DES"), "pbeWithSHA1AndDES-CBC"),
    "1.2.840.113549.1.5.11": (("SHA1", "RC2"), "pbeWithSHA1AndRC2-CBC"),
    "1.2.840.113549.1.12.1.1": (("SHA1", "RC4"), "pbeWithSHAAnd128BitRC4"),
    "1.2.840.113549.1.12.1.2": (("SHA1", "RC4"), "pbeWithSHAAnd40BitRC4"),
    "1.2.840.113549.1.12.1.3": (("SHA1", "3DES"), "pbeWithSHAAnd3-KeyTripleDES-CBC"),
    "1.2.840.113549.1.12.1.4": (("SHA1", "3DES"), "pbeWithSHAAnd2-KeyTripleDES-CBC"),
    "1.2.840.113549.1.12.1.5": (("SHA1", "RC2"), "pbeWithSHAAnd128BitRC2-CBC"),
    "1.2.840.113549.1.12.1.6": (("SHA1", "RC2"), "pbeWithSHAAnd40BitRC2-CBC"),
    "1.3.6.1.4.1.42.2.17.1.1": (("SHA1",), "the JDK keystore's own protection (SHA-1 over the password)"),
    "1.3.6.1.4.1.42.2.19.1": (("MD5", "3DES"), "PBEWithMD5AndTripleDES"),
    # Encryption schemes of PBES2.
    "1.3.14.3.2.7": (("DES",), "PBES2 with DES-CBC"),
    "1.2.840.113549.3.7": (("3DES",), "PBES2 with DES-EDE3-CBC"),
    "1.2.840.113549.3.2": (("RC2",), "PBES2 with RC2-CBC"),
}
_PBES2 = "1.2.840.113549.1.5.13"
_DEK_INFO = re.compile(r"DEK-Info:\s*([A-Za-z0-9-]+)")
_DEK_FAMILY = (("DES-EDE", "3DES"), ("DES-", "DES"), ("RC2-", "RC2"), ("RC4", "RC4"))
_SSH_DSS = re.compile(r"(?<![\w-])ssh-dss\s+(AAAAB3NzaC1kc3M[A-Za-z0-9+/]+={0,2})")
_PARAMETERS = {"DH PARAMETERS": "DH", "X9.42 DH PARAMETERS": "DH", "DSA PARAMETERS": "DSA"}
# Every file with something to read here holds one of these.
BYTES = (b"PRIVATE KEY-----", b"AAAAB3NzaC1kc3M", b" PARAMETERS-----")

CURVES: dict[str, tuple[str, int]] = {
    oid: (name, int(bits)) for name, oid, bits in (row.split() for row in """
secp112r1 1.3.132.0.6 112
secp112r2 1.3.132.0.7 112
secp128r1 1.3.132.0.28 128
secp128r2 1.3.132.0.29 128
secp160k1 1.3.132.0.9 160
secp160r1 1.3.132.0.8 160
secp160r2 1.3.132.0.30 160
secp192k1 1.3.132.0.31 192
secp192r1 1.2.840.10045.3.1.1 192
prime192v2 1.2.840.10045.3.1.2 192
prime192v3 1.2.840.10045.3.1.3 192
prime239v1 1.2.840.10045.3.1.4 239
prime239v2 1.2.840.10045.3.1.5 239
prime239v3 1.2.840.10045.3.1.6 239
secp224k1 1.3.132.0.32 224
secp224r1 1.3.132.0.33 224
sect113r1 1.3.132.0.4 113
sect113r2 1.3.132.0.5 113
sect131r1 1.3.132.0.22 131
sect131r2 1.3.132.0.23 131
sect163k1 1.3.132.0.1 163
sect163r1 1.3.132.0.2 163
sect163r2 1.3.132.0.15 163
sect193r1 1.3.132.0.24 193
sect193r2 1.3.132.0.25 193
sect233k1 1.3.132.0.26 233
sect233r1 1.3.132.0.27 233
sect239k1 1.3.132.0.3 239
sect283k1 1.3.132.0.16 283
sect283r1 1.3.132.0.17 283
sect409k1 1.3.132.0.36 409
sect409r1 1.3.132.0.37 409
sect571k1 1.3.132.0.38 571
sect571r1 1.3.132.0.39 571
c2pnb163v1 1.2.840.10045.3.0.1 163
c2pnb163v2 1.2.840.10045.3.0.2 163
c2pnb163v3 1.2.840.10045.3.0.3 163
c2pnb176v1 1.2.840.10045.3.0.4 176
c2tnb191v1 1.2.840.10045.3.0.5 191
c2tnb191v2 1.2.840.10045.3.0.6 191
c2tnb191v3 1.2.840.10045.3.0.7 191
c2pnb208w1 1.2.840.10045.3.0.10 208
c2tnb239v1 1.2.840.10045.3.0.11 239
c2tnb239v2 1.2.840.10045.3.0.12 239
c2tnb239v3 1.2.840.10045.3.0.13 239
c2pnb272w1 1.2.840.10045.3.0.16 272
c2pnb304w1 1.2.840.10045.3.0.17 304
c2tnb359v1 1.2.840.10045.3.0.18 359
c2pnb368w1 1.2.840.10045.3.0.19 368
c2tnb431r1 1.2.840.10045.3.0.20 431
wap-wsg-idm-ecid-wtls1 2.23.43.1.4.1 113
wap-wsg-idm-ecid-wtls3 2.23.43.1.4.3 163
wap-wsg-idm-ecid-wtls4 2.23.43.1.4.4 113
wap-wsg-idm-ecid-wtls5 2.23.43.1.4.5 163
wap-wsg-idm-ecid-wtls6 2.23.43.1.4.6 112
wap-wsg-idm-ecid-wtls7 2.23.43.1.4.7 160
wap-wsg-idm-ecid-wtls8 2.23.43.1.4.8 112
wap-wsg-idm-ecid-wtls9 2.23.43.1.4.9 160
wap-wsg-idm-ecid-wtls10 2.23.43.1.4.10 233
wap-wsg-idm-ecid-wtls11 2.23.43.1.4.11 233
wap-wsg-idm-ecid-wtls12 2.23.43.1.4.12 224
brainpoolP160r1 1.3.36.3.3.2.8.1.1.1 160
brainpoolP160t1 1.3.36.3.3.2.8.1.1.2 160
brainpoolP192r1 1.3.36.3.3.2.8.1.1.3 192
brainpoolP192t1 1.3.36.3.3.2.8.1.1.4 192
brainpoolP224r1 1.3.36.3.3.2.8.1.1.5 224
brainpoolP224t1 1.3.36.3.3.2.8.1.1.6 224
brainpoolP256r1 1.3.36.3.3.2.8.1.1.7 256
brainpoolP256t1 1.3.36.3.3.2.8.1.1.8 256
brainpoolP320r1 1.3.36.3.3.2.8.1.1.9 320
brainpoolP320t1 1.3.36.3.3.2.8.1.1.10 320
brainpoolP384r1 1.3.36.3.3.2.8.1.1.11 384
brainpoolP384t1 1.3.36.3.3.2.8.1.1.12 384
brainpoolP512r1 1.3.36.3.3.2.8.1.1.13 512
brainpoolP512t1 1.3.36.3.3.2.8.1.1.14 512
""".strip().splitlines() if row.strip())}


def _tlv(der: bytes, at: int) -> tuple[int, int, int] | None:
    """(tag, where the contents start, where they end) of the DER element at `at`."""
    if at < 0 or at + 2 > len(der):
        return None
    tag, first = der[at], der[at + 1]
    start, size = at + 2, first
    if first & 0x80:
        count = first & 0x7F
        if not 1 <= count <= 3 or start + count > len(der):
            return None
        size = int.from_bytes(der[start:start + count], "big")
        start += count
    return (tag, start, start + size) if start + size <= len(der) else None


def _oid_at(der: bytes, at: int) -> tuple[str, int] | None:
    """The object identifier at `at`, and where what follows it starts."""
    from .certificates import _decode_oid
    e = _tlv(der, at)
    return (_decode_oid(der[e[1]:e[2]]), e[2]) if e and e[0] == 0x06 else None


def lock_of(der: bytes) -> tuple[tuple[str, ...], str] | None:
    """(families, name) of the scheme an EncryptedPrivateKeyInfo names, when it is a weak one."""
    outer = _tlv(der, 0)
    algorithm = _tlv(der, outer[1]) if outer and outer[0] == 0x30 else None
    named = _oid_at(der, algorithm[1]) if algorithm and algorithm[0] == 0x30 else None
    if not named:
        return None
    if named[0] != _PBES2:
        return _LOCKS.get(named[0]) if named[0].startswith(("1.2.840.113549.1.", "1.3.6.1.4.1.42.")) else None
    parameters = _tlv(der, named[1])
    derivation = _tlv(der, parameters[1]) if parameters else None
    scheme = _tlv(der, derivation[2]) if derivation else None
    cipher = _oid_at(der, scheme[1]) if scheme else None
    return _LOCKS.get(cipher[0]) if cipher else None


def _mpint_bits(der: bytes, at: int) -> int | None:
    e = _tlv(der, at)
    return int.from_bytes(der[e[1]:e[2]], "big").bit_length() or None if e and e[0] == 0x02 else None


def ssh_dss_bits(blob: bytes) -> int | None:
    """Bits of p in an RFC 4253 ssh-dss key."""
    if len(blob) < 15 or blob[:11] != b"\0\0\0\x07ssh-dss":
        return None
    size = int.from_bytes(blob[11:15], "big")
    return int.from_bytes(blob[15:15 + size], "big").bit_length() or None if 15 + size <= len(blob) else None


def _openssh(blob: bytes) -> tuple[str, int | None]:
    """(ciphername, bits of an ssh-dss key) of an openssh-key-v1 file."""
    fields, at = [], 15
    for n in range(4):
        at += 4 if n == 3 else 0  # the number of keys, before the public key
        if at + 4 > len(blob):
            return "", None
        size = int.from_bytes(blob[at:at + 4], "big")
        fields.append(blob[at + 4:at + 4 + size])
        at += 4 + size
    return fields[0].decode("latin-1"), ssh_dss_bits(fields[3])


def curve_of(der: bytes) -> tuple[str, int] | None:
    """The named curve that follows id-ecPublicKey, for a certificate whose key `cryptography` does not
    load. Not P-256, P-384, P-521 or secp256k1: it loads those, so such a key is malformed."""
    at = der.find(b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01")
    named = _oid_at(der, at + 9) if at >= 0 else None
    return CURVES.get(named[0]) if named else None


def java_keystore(raw: bytes) -> tuple[list[bytes], list[str], bool]:
    """(certificates, the protection of each private key, whether every entry was read)."""
    certificates: list[bytes] = []
    locks: list[str] = []
    at = 12

    def take(size: int) -> bytes:
        nonlocal at
        if at + size > len(raw):
            raise ValueError("short")
        at += size
        return raw[at - size:at]

    def sized(form: str) -> bytes:
        return take(struct.unpack(form, take(struct.calcsize(form)))[0])

    try:
        version, count = struct.unpack(">II", raw[4:12])
        if version not in (1, 2):
            return [], [], False
        for _ in range(count):
            tag = struct.unpack(">I", take(4))[0]
            sized(">H"), take(8)  # alias, date
            if tag == 1:
                key = sized(">I")
                outer = _tlv(key, 0)
                algorithm = _tlv(key, outer[1]) if outer else None
                named = _oid_at(key, algorithm[1]) if algorithm else None
                locks.append(named[0] if named else "")
                chain = struct.unpack(">I", take(4))[0]
            elif tag == 2:
                chain = 1
            else:  # a sealed secret key: a serialized Java object, its length not stated
                return certificates, locks, False
            for _ in range(chain):
                if version == 2:
                    sized(">H")  # "X.509"
                certificates.append(sized(">I"))
    except (ValueError, struct.error):
        return certificates, locks, False
    return certificates, locks, len(raw) - at == 20  # the keyed SHA-1 at the end


def report(rel_path: str, in_test: bool, raw: bytes, text_of, findings: list[dict[str, Any]], keys: list[dict[str, Any]]) -> None:
    """Adds the rows, and the sizes to the rows other readers gave on the same line."""
    from . import blocks
    from .certificates import _JKS_MAGIC, _bare_body, pem_blocks
    held: dict[tuple[int, str], list[dict[str, Any]]] = {}

    def give(line: int, family: str, said: str, excerpt: str, size: int | None = None) -> None:
        if not held:
            held[(0, "")] = []
            for f in findings:
                if f.get("path") == rel_path:
                    held.setdefault((f["line"], f["algorithm"]), []).append(f)
        there = held.setdefault((line, family), [])
        for f in there:
            if size and f.get("key_size") in (None, "undetermined"):
                f["key_size"] = size
        if not there:
            row = {"path": rel_path, "line": line, "algorithm": family, "description": said, "excerpt": excerpt[:200],
                   "evidence_kind": "declaration", "in_test_code": in_test, **({"key_size": size} if size else {})}
            there.append(row)
            findings.append(row)

    def locked(line: int, lock: tuple[tuple[str, ...], str] | None) -> None:
        for family in lock[0] if lock else ():
            give(line, family, f"{family}: the private key is encrypted with {lock[1]}", lock[1])

    if raw[:4] in _JKS_MAGIC:
        for oid in java_keystore(raw)[1]:
            keys.append({"path": rel_path, "line": 1, "type": "Java keystore private key entry", "key_unread": "password_protected",
                         "description": "private key material in a Java keystore entry, encrypted under a password"})
            locked(1, _LOCKS.get(oid))
        return
    if raw[:1] == b"\x30":
        locked(1, lock_of(raw))
        return
    if not any(b in raw for b in BYTES):
        return
    text = text_of(raw)
    line_of = blocks.line_finder(text)
    for m in _SSH_DSS.finditer(text):
        line, body = line_of(m.start()), m.group(1)
        size = ssh_dss_bits(_decoded(body))
        if size:
            give(line, "DSA", f"DSA key of {size} bits in an SSH key line of type ssh-dss", "ssh-dss", size)
    for m in pem_blocks(text):
        label, line = m.group(1).strip(), line_of(m.start())
        if label in _PARAMETERS:
            der = _decoded(_bare_body(m.group(2)))
            outer = _tlv(der, 0)
            size = _mpint_bits(der, outer[1]) if outer and outer[0] == 0x30 else None
            if size:
                give(line, _PARAMETERS[label], f"{_PARAMETERS[label]} parameters of {size} bits", f"-----BEGIN {label}-----", size)
        elif label == "ENCRYPTED PRIVATE KEY":
            locked(line, lock_of(_decoded(_bare_body(m.group(2)))))
        elif label == "OPENSSH PRIVATE KEY":
            cipher, size = _openssh(_decoded(_bare_body(m.group(2))))
            family = "3DES" if cipher == "3des-cbc" else "RC4" if cipher.startswith("arcfour") else None
            if family:
                locked(line, ((family,), f"{cipher} (openssh-key-v1)"))
            if size:
                give(line, "DSA", f"DSA key of {size} bits in an openssh private key block", f"-----BEGIN {label}-----", size)
        elif label.endswith("PRIVATE KEY") and (d := _DEK_INFO.search(m.group(2)[:400])):
            name = d.group(1).upper()
            family = next((f for start, f in _DEK_FAMILY if name.startswith(start)), None)
            if family:
                locked(line, ((family,), f"{name} (DEK-Info, its key derived with MD5)"))


def _decoded(body: str) -> bytes:
    try:
        return base64.b64decode(body, validate=False)
    except ValueError:
        return b""
