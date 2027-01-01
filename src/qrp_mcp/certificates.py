"""Reading the files cryptography actually lives in: certificates and keys.

Scanning five well-known repositories put a number on the gap. OpenSSL alone
carried 894 .pem and 64 .der files that were never opened; across the five there
were 1,284 public keys, 1,059 private keys and 652 certificates. The scanner had
both halves of the ability already -- it recognised "-----BEGIN PRIVATE KEY-----"
and it resolved object identifiers -- and no path that opened such a file, so
embedded_key_findings was 0 in every one of them.

Since release C, a certificate is parsed with `cryptography`, a declared dependency
(ZA-OPRAVYANE row 127): each certificate of a PEM, DER, PKCS#7 or password-less PKCS#12
file is a row of its own, at its BEGIN line, with key, signature and validity. What the
library will not parse keeps the narrow path it always had: a walk of the DER for ASN.1
OBJECT IDENTIFIER values the classifier already knows by name. A test corpus is full of
deliberately malformed certificates -- OpenSSL's is, by design -- and accepting only
recognised identifiers means malformed input yields nothing rather than nonsense. The
block that did not parse is named, with its reason, in the coverage (`unparsed_material`).
"""

from __future__ import annotations

import base64
import codecs
import re
import os
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .oids import COMPOSITE_ML_DSA
from . import blocks, derread, keydetails, pathname
from .unseen import _CODE

# The extensions the material is kept under. .key and .pub are included because a
# deployment writes them far more often than it writes .pem.
CERTIFICATE_EXTENSIONS = {
    ".pem", ".der", ".crt", ".cer", ".cert", ".csr", ".key", ".pub", ".p12", ".pfx",
    # Java keystores. JKS keeps its certificates in clear DER -- only the integrity check
    # needs the password -- so their object identifiers read like a .der's
    # (ZA-OPRAVYANE row 84: spring-security-samples' server.jks, 65 SHA1withRSA
    # certificates, unread). A keystore keytool wrote as PKCS#12 reads like a .p12.
    ".jks", ".keystore", ".jceks",
    # PKCS#7 certificate bundles (release C): a chain as one file, read with `cryptography`.
    ".p7b", ".p7c",
    # A revocation list, signed by its issuer (RFC 2585: "File extension(s): .CRL"; RFC 7468:
    # "Certificate Revocation Lists (CRLs) are encoded using the "X509 CRL" label").
    ".crl",
}

_PEM_BLOCK = re.compile(
    r"-----BEGIN ([A-Z0-9 .]+?)-----(.*?)-----END \1-----", re.DOTALL,
)
_PEM_BEGIN = re.compile(r"(?=(?P<marker>-----BEGIN (?P<label>[A-Z0-9 .]+)-----))")
_PEM_END = re.compile(r"(?=-----END (?P<label>[A-Z0-9 .]+)-----)")


def pem_blocks(text: str) -> Iterator[re.Match]:
    """`_PEM_BLOCK.finditer(text)` in one pass (row 1037)."""
    return blocks.closed(_PEM_BLOCK, _PEM_BEGIN, _PEM_END, text)

# What the PEM label alone tells you, before decoding anything. "PRIVATE KEY" on
# its own does not name an algorithm; "RSA PRIVATE KEY" does.
_LABEL_ALGORITHMS = {
    "RSA PRIVATE KEY": "RSA",
    "RSA PUBLIC KEY": "RSA",
    "DSA PRIVATE KEY": "DSA",
    "DSA PARAMETERS": "DSA",
    "EC PRIVATE KEY": "EC",
    "EC PARAMETERS": "EC",
    "DH PARAMETERS": "DH",
    "X9.42 DH PARAMETERS": "DH",
}

_PRIVATE_KEY_LABEL = re.compile(r"PRIVATE KEY$")

# "1024 65537 15389543160... RSA1 #1" -- bits, exponent, modulus, comment.
_SSH1_KEY = re.compile(r"^(\d{3,5})\s+\d{1,10}\s+\d{50,}(?:\s+\S.*)?$")

# OpenSSH public keys and known_hosts lines name their algorithm in the clear.
_SSH_KEY_TYPES = {
    "ssh-rsa": "RSA",
    "ssh-dss": "DSA",
    "ssh-ed25519": "Ed25519",
    "sk-ssh-ed25519@openssh.com": "Ed25519",
    "ecdsa-sha2-nistp256": "ECDSA",
    "ecdsa-sha2-nistp384": "ECDSA",
    "ecdsa-sha2-nistp521": "ECDSA",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA",
    # Row 729 (07.12.2026): the key types OpenSSH added on 05.12 (openssh-portable 0b7ebf7749,
    # sshkey.c and ssh-mldsa-ecdsa.c): the P-384 security key and the ML-DSA-87 / P-384 composite.
    "sk-ecdsa-sha2-nistp384@openssh.com": "ECDSA",
    "ssh-mldsa87-p384": "ML-DSA-87-ECDSA-P384",
    "ssh-mldsa44": "ML-DSA",
    "ssh-mldsa65": "ML-DSA",
    # A composite names both halves, so the classifier can carry Ed25519 beside ML-DSA
    # rather than drop it (ZA-OPRAVYANE row 18, 08.10.2026: also_present was empty).
    "ssh-mldsa44-ed25519": "ML-DSA-44-Ed25519",
    "ssh-mldsa44@openssh.com": "ML-DSA",
    "ssh-mldsa65@openssh.com": "ML-DSA",
    # Not the same key: OpenSSH 10.4 shipped this composite as an experiment under the
    # vendor suffix; 10.6 enabled it without the suffix and says keys made with the
    # experimental support "must be regenerated and/or removed" (release notes, 10.6).
    "ssh-mldsa44-ed25519@openssh.com": "ML-DSA-44-Ed25519 experimental",
    "sntrup761x25519-sha512": "NTRU",
    "sntrup761x25519-sha512@openssh.com": "NTRU",
    "mlkem768x25519-sha256": "ML-KEM",
}


# Named curves by object identifier: RFC 5480 section 2.1.1.1 for the NIST three, SEC 2
# v2.0 appendix A.2.1 for secp256k1 (ellipticCurve 10). Without these the curve was never
# named: id-ecPublicKey records "EC" first and the curve identifier repeats the family
# (ZA-OPRAVYANE row 32, 22.10.2026).
CURVE_OIDS: dict[str, tuple[str, int]] = {
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
    "1.3.132.0.10": ("secp256k1", 256),
    **keydetails.CURVES,  # row 1023: every other named curve
}

# -- A private key recoverable from the public key ---------------------------------------
#
# A public point equal to k*G for a small k gives the private key away: the eight keys in
# Bill Buchanan's post of 22.10.2026 all had k < 256, and one was 4*G on P-384. Checking
# it needs only the public key, so it runs on every uncompressed point this file can
# locate, not on a decoded certificate (this module does not parse X.509; see above).
# The bound is stated, not implied: a scalar of 257 is not found.
SMALL_SCALAR_BOUND = 256

# (p, a, Gx, Gy) from SEC 2 v2.0 section 2.4.1, 2.4.2, 2.5.1, 2.6.1. The NIST three agree
# with RFC 5903 section 3, checked 22.10.2026. b is not needed: a point is compared with
# the table below, not tested for membership.
_CURVES: dict[str, tuple[int, int, int, int]] = {
    "P-256": (
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
        0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc,
        0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
    "P-384": (
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc,
        0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
        0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f),
    "P-521": (
        (1 << 521) - 1,
        (1 << 521) - 4,
        0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
        0x11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650),
    "secp256k1": (
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f,
        0,
        0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
        0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8),
}
_SMALL_MULTIPLES: dict[str, dict[tuple[int, int], int]] = {}


def _small_multiples(curve: str) -> dict[tuple[int, int], int]:
    """{k*G: k} for k = 1..SMALL_SCALAR_BOUND, built once per curve: 256 affine
    additions, so a key costs a dictionary lookup."""
    if curve not in _SMALL_MULTIPLES:
        p, a, gx, gy = _CURVES[curve]
        table = {(gx, gy): 1}
        x, y = gx, gy
        for k in range(2, SMALL_SCALAR_BOUND + 1):
            if (x, y) == (gx, gy):
                slope = (3 * x * x + a) * pow(2 * y, -1, p) % p
            else:
                slope = (gy - y) * pow(gx - x, -1, p) % p
            nx = (slope * slope - x - gx) % p
            x, y = nx, (slope * (x - nx) - y) % p
            table[(x, y)] = k
        _SMALL_MULTIPLES[curve] = table
    return _SMALL_MULTIPLES[curve]


# -- The size of an RSA public key --------------------------------------------------------
#
# A certificate's RSA key was named and never sized: `key_size: None` for four RSA files
# in the probe of 22.10.2026, two of them 2048 bits (ZA-OPRAVYANE row 46). The size is in
# the public key, so it is read from there and nowhere else: a SubjectPublicKeyInfo whose
# AlgorithmIdentifier is rsaEncryption with NULL parameters (RFC 3279 section 2.3.1), then
# BIT STRING, SEQUENCE, and the modulus INTEGER (RFC 8017 A.1.1); or an `RSA PUBLIC KEY`
# block, which is that SEQUENCE alone. Still not an X.509 parser: the walk is anchored on
# those bytes and anything else yields nothing. A private key (PKCS#1 or PKCS#8) is not
# read for its size.
_RSA_SPKI_ALGORITHM = bytes.fromhex("300d06092a864886f70d0101010500")


def _der_header(blob: bytes, i: int, tag: int) -> tuple[int, int] | None:
    """(length, start of contents) of the element at i if its tag is `tag`."""
    if i + 1 >= len(blob) or blob[i] != tag:
        return None
    first = blob[i + 1]
    if first < 0x80:
        return first, i + 2
    count = first & 0x7F
    if not 1 <= count <= 3 or i + 2 + count > len(blob):
        return None
    return int.from_bytes(blob[i + 2:i + 2 + count], "big"), i + 2 + count


def _modulus_bits(blob: bytes, i: int) -> int | None:
    """Bits of the modulus of the RSAPublicKey SEQUENCE at i."""
    seq = _der_header(blob, i, 0x30)
    if seq is None:
        return None
    integer = _der_header(blob, seq[1], 0x02)
    if integer is None or integer[1] + integer[0] > len(blob):
        return None
    bits = int.from_bytes(blob[integer[1]:integer[1] + integer[0]], "big").bit_length()
    # Outside this range the bytes were not a modulus; say nothing rather than a number.
    return bits if 512 <= bits <= 16384 else None


def rsa_key_sizes(blob: bytes, pkcs1_public: bool = False) -> set[int]:
    """Sizes of the RSA public keys in a DER blob."""
    sizes: set[int] = set()
    if pkcs1_public:
        bits = _modulus_bits(blob, 0)
        if bits:
            sizes.add(bits)
    at = blob.find(_RSA_SPKI_ALGORITHM)
    while at != -1:
        bit_string = _der_header(blob, at + len(_RSA_SPKI_ALGORITHM), 0x03)
        if bit_string is not None and blob[bit_string[1]:bit_string[1] + 1] == b"\x00":
            bits = _modulus_bits(blob, bit_string[1] + 1)
            if bits:
                sizes.add(bits)
        at = blob.find(_RSA_SPKI_ALGORITHM, at + 1)
    return sizes


def _der_length(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else bytes([0x81, n])


# Where an uncompressed point sits, by curve: a DER BIT STRING `03 len 00 04 X Y`
# (SubjectPublicKeyInfo, SEC 1 ECPrivateKey, PKCS#8), and OpenSSH's wire string
# `nistpNNN` followed by `04 X Y` (a .pub line and an openssh-key-v1 file both carry it).
def _point_markers(curve: str) -> list[bytes]:
    size = (_CURVES[curve][0].bit_length() + 7) // 8
    markers = [b"\x03" + _der_length(2 + 2 * size) + b"\x00\x04"]
    ssh = {"P-256": b"nistp256", "P-384": b"nistp384", "P-521": b"nistp521"}.get(curve)
    if ssh:
        markers.append(len(ssh).to_bytes(4, "big") + ssh
                       + (1 + 2 * size).to_bytes(4, "big") + b"\x04")
    return markers


def decode_text(raw: bytes) -> str:
    """Bytes to text, with the encodings a repository actually contains.

    Row 362: a PEM certificate saved by PowerShell is UTF-16 LE with a byte-order mark --
    "Out-File and the redirection operators > and >> create UTF-16LE"
    (https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1)
    -- and read as UTF-8 it held no block. Row 361: .NET writes UTF-16 without one -- "The
    GetBytes method does not prepend a preamble"
    (https://learn.microsoft.com/en-us/dotnet/api/system.text.unicodeencoding.getbytes).
    UTF-8 text holds no NUL byte, so NULs on one side of every pair and never on the other
    are UTF-16. Text outside ASCII (Cyrillic puts 0x04 there) leaves fewer of them than ASCII
    does: 26% of the pairs in the reported file with Bulgarian comments, so the share asked
    is 10%, not 90% (ZA-OPRAVYANE row 61 was ASCII only). NUL never on the other side is
    what tells it from binary content."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="ignore")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    head = raw[:4096]
    pairs = len(head) // 2
    if pairs >= 4:
        odd, even = head[1::2].count(0), head[0::2].count(0)
        if odd >= 0.1 * pairs and even == 0:
            return raw.decode("utf-16-le", errors="ignore")
        if even >= 0.1 * pairs and odd == 0:
            return raw.decode("utf-16-be", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


_CONTROLS = bytes(b for b in range(32) if b not in b"\t\n\v\f\r\x1b")


def not_text(raw: bytes) -> bool:
    """Whether the start of a file is no text decode_text can give: UTF-32, EBCDIC, or bytes that
    are no text at all (B1 M8). Such a file was counted as read and gave nothing. A file in Latin-1
    or another one-byte page keeps its ASCII, so it is read, and so is one whose tail is binary."""
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return True
    head = raw[:4096]
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")) or (head.isascii() and 0 not in head):
        return False
    pairs, odd, even = len(head) // 2, head[1::2].count(0), head[0::2].count(0)
    if pairs >= 4 and max(odd, even) >= 0.1 * pairs and min(odd, even) == 0:
        return False        # UTF-16 without its mark
    if odd + even >= 0.1 * len(head):
        return True
    try:
        codecs.getincrementaldecoder("utf-8")().decode(head, len(raw) <= 4096)
        return False
    except UnicodeDecodeError:
        pass
    if len(head) - len(head.translate(None, _CONTROLS)) >= 0.05 * len(head):
        return True
    # EBCDIC: the letters lie above 0x80, the space is 0x40 and no line ends in 0x0A.
    return (2 * len(head.translate(None, bytes(range(128)))) > len(head)
            and b"\n" not in head and head.count(0x40) > head.count(0x20))


def small_scalar_keys(rel_path: str, raw: bytes,
                      checked: list[str] | None = None) -> list[dict[str, Any]]:
    """EC public points in this file that equal k*G for k <= SMALL_SCALAR_BOUND.

    Only uncompressed points, in DER or in OpenSSH's encoding; a compressed point, a
    key inside an encrypted container and a raw point with no marker are not checked.
    `checked` gets this path once per point compared, so the bound can be stated where
    nothing was found (ZA-OPRAVYANE row 154)."""
    text = decode_text(raw)
    line_of = blocks.line_finder(text)
    blobs: list[tuple[bytes, int]] = []
    for match in pem_blocks(text):
        try:
            blobs.append((base64.b64decode(match.group(2), validate=False),
                          line_of(match.start())))
        except (ValueError, TypeError):
            continue
    for line_no, line in enumerate(text.splitlines(), start=1):
        fields = line.split()
        if len(fields) >= 2 and "ecdsa-sha2-nistp" in fields[0]:
            try:
                blobs.append((base64.b64decode(fields[1], validate=False), line_no))
            except (ValueError, TypeError):
                continue
    if not blobs and not text.lstrip().startswith("-----BEGIN"):
        blobs.append((raw, 1))
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for blob, line_no in blobs:
        for curve in _CURVES:
            size = (_CURVES[curve][0].bit_length() + 7) // 8
            for marker in _point_markers(curve):
                start = blob.find(marker)
                while start != -1:
                    body = blob[start + len(marker):start + len(marker) + 2 * size]
                    if len(body) == 2 * size:
                        point = (int.from_bytes(body[:size], "big"),
                                 int.from_bytes(body[size:], "big"))
                        k = _small_multiples(curve).get(point)
                        if checked is not None:
                            checked.append(rel_path)
                        if k is not None and (curve, k) not in seen:
                            seen.add((curve, k))
                            out.append({
                                "path": rel_path, "line": line_no, "algorithm": "EC",
                                "curve": curve, "scalar": k,
                                "bound": SMALL_SCALAR_BOUND,
                                "basis": "public_point_is_small_multiple",
                                "description": (
                                    f"private key recoverable: the public point is "
                                    f"{k}*G on {curve}, so the private scalar is {k}. "
                                    f"Found from the public key alone, by comparing it "
                                    f"with k*G for every k <= {SMALL_SCALAR_BOUND}."),
                            })
                    start = blob.find(marker, start + 1)
    return out


def _decode_oid(body: bytes) -> str:
    """DER contents octets of an OBJECT IDENTIFIER -> dotted decimal."""
    if not body:
        return ""
    first = body[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _iter_oids(der: bytes) -> set[str]:
    """Every well-formed OBJECT IDENTIFIER in the blob.

    A linear walk rather than a structural parse. The caller keeps only the
    identifiers the classifier recognises, so a coincidental 0x06 in a signature
    yields an unknown string and is dropped rather than reported.
    """
    found: set[str] = set()
    i, n = 0, len(der)
    while i < n - 1:
        if der[i] == 0x06:
            length = der[i + 1]
            # Short form only: every algorithm identifier fits well inside 127
            # bytes, and refusing the long form keeps the walk from being steered
            # by a crafted length byte.
            if 1 <= length <= 32 and i + 2 + length <= n:
                found.add(_decode_oid(der[i + 2:i + 2 + length]))
                i += 2 + length
                continue
        i += 1
    return found


# Key material is often kept in a file with no extension at all (id_rsa,
# id_ed25519) or with one this tool does not claim (.prv). Recognising it by
# extension alone left 45 such files unread in the OpenSSH tree -- found by
# comparing against CBOMkit-theia. So a small file is peeked at instead: the
# header is on the first line, and the size cap keeps this from turning into a
# reason to open every blob in the tree.
KEY_PEEK_MAX_BYTES = 64 * 1024
# Row 520: ssh.com's SSH2 private key has four dashes (openssh regress/rsa_ssh2.prv).
_KEY_HEADER = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
                         rb"^---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----", re.M)
# A header on its own is documentation: OpenSSL's PEM_read.pod prints the markers
# with the body elided ("MIICdg...."). Key material carries real base64, and the
# smallest private key there is runs to several hundred characters of it. Summed
# over lines rather than measured on one, because wrap width varies by writer. `\r`: a key
# saved with CRLF line endings is a key too (ZA-OPRAVYANE row 150, Windows).
_KEY_BODY_LINE = re.compile(rb"^[ \t]*[A-Za-z0-9+/]{16,}={0,2}[ \t\r]*$", re.M)
KEY_BODY_MIN_CHARS = 100


def leading_der_length(head: bytes, size: int) -> int | None:
    "The length of the DER SEQUENCE the file starts with, where it fits in the file."
    if len(head) < 2 or head[:1] != b"\x30":
        return None
    first = head[1]
    if first < 0x80:
        total = 2 + first
    else:
        count = first & 0x7F
        if not 1 <= count <= 3 or len(head) < 2 + count:
            return None
        total = 2 + count + int.from_bytes(head[2:2 + count], "big")
    return total if total <= size else None


def looks_like_key_file(path: Path) -> bool:
    """True when an unclaimed file begins with key material."""
    try:
        size = path.stat().st_size
        if size > KEY_PEEK_MAX_BYTES:
            return False
        with path.open("rb") as fh:
            head = fh.read(4096)
            # Row 775(a): a DER private key from the first byte (fw/blob.dat, a key and then
            # other bytes): the SEQUENCE it starts with parses as an unencrypted private key.
            length = leading_der_length(head, size)
            if length:
                body = (head + fh.read())[:length]
                return bool(_load_der_private_key(body).get("key_algorithm"))
    except OSError:
        return False
    if not _KEY_HEADER.search(head):
        return False
    body = sum(len(m.group().strip()) for m in _KEY_BODY_LINE.finditer(head))
    return body >= KEY_BODY_MIN_CHARS


# The PKCS#12 bag identifiers that mean "a private key is in here".
_PKCS12_KEY_BAGS = {
    "1.2.840.113549.1.12.10.1.1",  # keyBag
    "1.2.840.113549.1.12.10.1.2",  # pkcs8ShroudedKeyBag
}


# What a PKCS#12 file names outside its encryption: the password-based scheme its bags are
# encrypted with (RFC 7292 Appendix C, pkcs-12PbeIds) and the digest of its MAC. Both are
# readable without the password and were not reported -- the file said only
# "claimed_but_not_decoded" (ZA-OPRAVYANE row 85: spring-security-samples' dianne/rod/scott
# .p12, 40-bit RC2 and a SHA-1 MAC).
_PKCS12_PBE = {
    "1.2.840.113549.1.12.1.1": ("RC4", "pbeWithSHAAnd128BitRC4"),
    "1.2.840.113549.1.12.1.2": ("RC4", "pbeWithSHAAnd40BitRC4"),
    "1.2.840.113549.1.12.1.3": ("3DES", "pbeWithSHAAnd3-KeyTripleDES-CBC"),
    "1.2.840.113549.1.12.1.4": ("3DES", "pbeWithSHAAnd2-KeyTripleDES-CBC"),
    "1.2.840.113549.1.12.1.5": ("RC2", "pbeWithSHAAnd128BitRC2-CBC"),
    "1.2.840.113549.1.12.1.6": ("RC2", "pbeWithSHAAnd40BitRC2-CBC"),
}
_PKCS12_MARKERS = set(_PKCS12_PBE) | _PKCS12_KEY_BAGS | {
    "1.2.840.113549.1.12.10.1.3",  # certBag
}
_SHA1_OID = "1.3.14.3.2.26"


def is_certificate_file(path: Path) -> bool:
    return pathname.suffix(path).lower() in CERTIFICATE_EXTENSIONS


def _read_bytes_once(path: Path) -> bytes | None:
    """Read without following a link at the final component, as the scan does."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            return handle.read()
    except OSError:
        return None


# -- Certificates and keys parsed with `cryptography` (release C, ZA-OPRAVYANE row 127) ----
#
# A bundle was one row at line 1: object identifiers "observed in the file; the file was not
# decoded as a certificate" (certbot fullchain1.pem:30, li-trust-store ca-bundle.pem:29 were
# PostShor's rows, not ours). Now each certificate is parsed and is a row at its own BEGIN
# line, with the subject key, the signature, the validity and the names. What the library
# will not parse falls back to the identifier walk below, and is named in the coverage.

# Composite ML-DSA signatures, RFC 10073 section 7 (oids.COMPOSITE_ML_DSA, one table for the
# code reader and this parser). The same identifier is the key's and the signature's: a
# composite key signs only as itself.
COMPOSITE_SIGNATURES: dict[str, tuple[str, tuple[str, str]]] = {
    oid: (name, (halves[0][0], halves[1][0]))
    for oid, (name, _, halves, _) in COMPOSITE_ML_DSA.items()
}

_ML_DSA_SETS = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
                "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}

_PQC_SET_BY_OID: dict[str, tuple[str, str]] = {}


def pqc_set(oid: str | None) -> tuple[str, str] | None:
    """(family, parameter set) a post-quantum identifier names, or None.

    Each NIST arc names one set (FIPS 203 ML-KEM-512/768/1024 at 2.16.840.1.101.3.4.4.1-3,
    FIPS 204 ML-DSA-44/65/87 at ...3.17-19, FIPS 205's twelve SLH-DSA sets at ...3.20-31), so
    the identifier says what `ML-KEM-768` on a source line says. The set is given in the form
    a line's set takes (`768`, `65`, `SHA2-128s`), so the profiles, the CNSA 2.0 clause and
    the CBOM read a key file's set as they read a line's. The table is cyclonedx._PQC_OID,
    read the other way: the arcs are written down once."""
    if not _PQC_SET_BY_OID:
        from .cyclonedx import _PQC_OID  # local: avoids an import cycle
        _PQC_SET_BY_OID.update({dotted: key for key, dotted in _PQC_OID.items()})
        # pqc/PKI (24.11.2026): HashSLH-DSA, RFC 9909 section 3 -- sigAlgs 35-46 are the same
        # twelve parameter sets as pure SLH-DSA's 20-31, in the same order, with a pre-hash; its
        # public key identifiers are these too ("The public key identifiers for HashSLH-DSA").
        _PQC_SET_BY_OID.update({f"2.16.840.1.101.3.4.3.{int(dotted.rsplit('.', 1)[1]) + 15}": key
                                for key, dotted in _PQC_OID.items() if key[0] == "SLH-DSA"})
    return _PQC_SET_BY_OID.get(oid or "")

# `cryptography`'s curve names, in the spelling CURVE_OIDS uses.
_CURVE_NAMES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}

_CERTIFICATE_LABELS = {"CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"}
_CERTIFICATE_SUFFIXES = {".der", ".crt", ".cer", ".cert", ".p7b", ".p7c"}

# Why a block or a file that was read gave up less than it holds. Closed, like coverage's
# REASONS; adding one means adding it here first.
UNPARSED_REASONS = {
    "not_parsed_as_certificate": "a certificate block or file that `cryptography` did not "
                                 "parse: truncated, malformed, or not a certificate",
    "not_parsed_as_pkcs7": "a PKCS#7 block that did not parse as a certificate bundle",
    "not_parsed_as_key": "a private-key block whose body did not parse as a key",
    "password_protected": ("encrypted under a password, damaged, or asking for more than 1,000,000 "
                           "key derivation rounds: it was not opened"),
    "format_not_parsed": "a format `cryptography` does not read (a Java keystore)",
    # Rows 229 and 333; see grammar.py.
    "grammar_not_parsed": ("a device configuration recognised by its form (FortiOS, Cisco IOS, "
                           "Junos), read by the words it names and by some of its settings; "
                           "each entry says in `read` which, and in `not_read` what is not "
                           "parsed, such as which proposal a tunnel uses"),
    # Row 1036: the Rust engine's alone; its regular expressions have a limit Python's have not.
    "line_not_searched_whole": ("a line so long that a rule's search gave up on it: what that rule "
                                "would have found in the file may be missing"),
    # See literals.py: no input has been seen to do it, and none may stop a scan.
    "literals_not_read": ("its strings and comments could not be told from its code; it was read as it stands, so a comment in "
                          "it may be taken for code"),
    # Row 1021; see secsettings.py.
    "setting_not_decoded": ("a recognised security setting (`label`) whose value this tool does not "
                            "decode into an algorithm, and no other row on its line"),
}


def _iso(moment: Any) -> str:
    # Row 516: the year with four digits. glibc's %Y does not pad, so the ARI draft's example
    # certificate (valid from and to the year 1) read `1-01-01`, which `--as-of` could not parse.
    utc = moment.astimezone(timezone.utc)
    return f"{utc.year:04d}-" + utc.strftime("%m-%dT%H:%M:%SZ")


def _as_of() -> tuple[Any, str]:
    """What `expired` is relative to: SOURCE_DATE_EPOCH, else the date of this scan at 00:00
    UTC. Not the clock (row 431): the time of day made two scans of one tree differ in every
    certificate row. `--as-of` overrides both after the scan (pin_expiry)."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch.isdigit():
        return datetime.fromtimestamp(int(epoch), timezone.utc), "SOURCE_DATE_EPOCH"
    today = datetime.now(timezone.utc)
    return datetime(today.year, today.month, today.day, tzinfo=timezone.utc), "scan date"


def pin_expiry(result: dict[str, Any], as_of: Any) -> None:
    """`--as-of YYYY-MM-DD`: every certificate's `expired` relative to that date, 00:00 UTC."""
    moment = datetime(as_of.year, as_of.month, as_of.day, tzinfo=timezone.utc)
    lists = list((result.get("evidence") or {}).values()) + list(
        ((result.get("suppressed") or {}).get("evidence") or {}).values())
    for items in lists:
        for item in items if isinstance(items, list) else []:
            cert = item.get("certificate") if isinstance(item, dict) else None
            if not isinstance(cert, dict) or not cert.get("not_after"):
                continue
            # Compared as written, which orders the same: `datetime` has no year 0 (row 1024).
            cert.update(expired=_iso(moment) > cert["not_after"], expired_as_of=_iso(moment),
                        expired_basis="--as-of")


def _cn(name: Any) -> str | None:
    from cryptography.x509.oid import NameOID
    try:
        values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return str(values[0].value) if values else None
    except Exception:  # noqa: BLE001 -- a name the library cannot read is no name
        return None


_OID_NAMES: dict[str, str] = {}


def _oid_name(oid: Any) -> str:
    dotted = oid.dotted_string
    if dotted in COMPOSITE_SIGNATURES:
        return COMPOSITE_SIGNATURES[dotted][0]
    # Batch 0.61.0: the name `cryptography` 50.0.1 gives the identifier, from qrp-mcp's own copy
    # of its table (data/oid_names.json), not `oid._name`, which follows the installed version.
    if not _OID_NAMES:
        import json
        from pathlib import Path
        _OID_NAMES.update(json.loads((Path(__file__).with_name("data") / "oid_names.json")
                                     .read_text(encoding="utf-8"))["names"])
    name = _OID_NAMES.get(dotted)
    if name:
        return name
    from .oids import OIDS
    return OIDS[dotted][1] if dotted in OIDS else dotted


def _key_info(key: Any) -> dict[str, Any]:
    """Family, size and curve of a key object (public or private)."""
    from cryptography.hazmat.primitives.asymmetric import (
        dsa, ec, ed448, ed25519, rsa, x448, x25519)
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return {"algorithm": "RSA", "size": key.key_size}
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return {"algorithm": "EC", "size": key.key_size,
                "curve": _CURVE_NAMES.get(key.curve.name, key.curve.name)}
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return {"algorithm": "DSA", "size": key.key_size}
    # By class name: touching the `dh` module raises a deprecation warning in every scan.
    if type(key).__name__ in ("DHPublicKey", "DHPrivateKey"):
        return {"algorithm": "DH", "size": key.key_size}
    for kinds, family, size in (
            ((ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey), "Ed25519", 256),
            ((ed448.Ed448PublicKey, ed448.Ed448PrivateKey), "Ed448", 456),
            ((x25519.X25519PublicKey, x25519.X25519PrivateKey), "X25519", 256),
            ((x448.X448PublicKey, x448.X448PrivateKey), "X448", 448)):
        if isinstance(key, kinds):
            return {"algorithm": family, "size": size}
    # ML-DSA keys by their class (MLDSA65PublicKey), so an older `cryptography` without
    # the module still imports this file.
    name = type(key).__name__
    if name.startswith("MLDSA") and name[5:7].isdigit():
        return {"algorithm": "ML-DSA", "parameter_set": f"ML-DSA-{name[5:7]}"}
    return {}


def _public_key(cert: Any) -> tuple[dict[str, Any], list[str]]:
    """The subject key, and the families it puts in the inventory."""
    from cryptography.hazmat.primitives import serialization
    from .classifier import _find_oid_family  # local: avoids an import cycle
    try:
        oid = cert.public_key_algorithm_oid.dotted_string
    except Exception:  # noqa: BLE001
        return {"algorithm": None}, []
    if oid in COMPOSITE_SIGNATURES:
        name, halves = COMPOSITE_SIGNATURES[oid]
        return {"algorithm": name, "oid": oid, "composite": list(halves)}, list(halves)
    try:
        info = _key_info(cert.public_key())
    except Exception:  # noqa: BLE001 -- an algorithm the library does not load
        info = {}
    if oid in _ML_DSA_SETS:
        info = {"algorithm": "ML-DSA", "parameter_set": _ML_DSA_SETS[oid]}
    if not info:
        entry = _find_oid_family(oid)
        info = {"algorithm": entry[1] if entry else None}
        read = derread.ec_key(derread.subject_key(cert), public=True) if info["algorithm"] == "EC" else {}
        curve = keydetails.curve_of(cert.public_bytes(serialization.Encoding.DER)) if info["algorithm"] == "EC" else None
        if read:
            info.update(read)
        elif curve:
            info.update(size=curve[1], curve=curve[0])
    info["oid"] = oid
    return info, [info["algorithm"]] if info["algorithm"] else []


def _signature(cert: Any) -> tuple[dict[str, Any], list[str]]:
    from .classifier import _find_oid_family  # local: avoids an import cycle
    from .oids import OIDS
    oid = cert.signature_algorithm_oid
    dotted = oid.dotted_string
    if dotted in COMPOSITE_SIGNATURES:
        families = list(COMPOSITE_SIGNATURES[dotted][1])
    elif dotted in OIDS:
        # A hash named inside the identifier is a second family (sha1WithRSAEncryption).
        families = list(OIDS[dotted][0])
    else:
        entry = _find_oid_family(dotted)
        families = [entry[1]] if entry else []
    return {"name": _oid_name(oid), "oid": dotted, "families": families}, families


def _self_signed(cert: Any) -> tuple[bool, bool | None]:
    """(issuer is the subject and the signature does not refute it, signature checked)."""
    from cryptography.exceptions import InvalidSignature
    if cert.issuer != cert.subject:
        return False, None
    try:
        cert.verify_directly_issued_by(cert)
    except InvalidSignature:
        return False, False
    except Exception:  # noqa: BLE001 -- not checkable here (composite, unsupported key)
        checked = _checked_by_its_key(cert)
        return checked is not False, checked
    return True, True


def _checked_by_its_key(cert: Any) -> bool | None:
    """Row 1024: `verify_directly_issued_by` refuses MD5 and SHA-1 ("Unsupported signature algorithm")
    although the key object still verifies them, so a root signed with SHA-1 read as not checked.
    None where the installed library does not check the signature this way either."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from .oids import OIDS
    dotted = cert.signature_algorithm_oid.dotted_string
    scheme = OIDS[dotted][0][0] if dotted in OIDS and dotted not in COMPOSITE_SIGNATURES else None
    try:
        key = cert.public_key()
        if _key_info(key).get("algorithm") != ("EC" if scheme == "ECDSA" else scheme) or not derread.same_algorithm_twice(cert):
            return None
        how: tuple = ()
        if scheme == "RSA":
            how = (cert.signature_algorithm_parameters or padding.PKCS1v15(), cert.signature_hash_algorithm)
        elif scheme == "ECDSA":
            how = (ec.ECDSA(cert.signature_hash_algorithm),)
        elif scheme == "DSA":
            how = (cert.signature_hash_algorithm,)
        key.verify(cert.signature, cert.tbs_certificate_bytes, *how)
    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001 -- the library or its OpenSSL no longer has the hash
        return None
    return True


def _basic_constraints(cert: Any) -> dict[str, Any]:
    """Row 989: whether the certificate is a CA, from basicConstraints (RFC 5280 4.2.1.9): `is_ca`
    True or False with `path_length` where one is set; None with `is_ca_not_stated` where the
    extension is absent (a v1 certificate says nothing) or the extensions do not parse."""
    from cryptography import x509
    try:
        extensions = cert.extensions
    except Exception:  # noqa: BLE001 -- the same extension twice, a malformed one
        return {"is_ca": None, "is_ca_not_stated": "extensions_unreadable"}
    try:
        value = extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return {"is_ca": None, "is_ca_not_stated": "no_basic_constraints"}
    out: dict[str, Any] = {"is_ca": bool(value.ca)}
    if value.ca and value.path_length is not None:
        out["path_length"] = value.path_length
    return out


def describe_certificate(cert: Any, fmt: str, index: int) -> tuple[dict[str, Any], list[str]]:
    """What one certificate says, and the families its key and signature name."""
    import hashlib
    from cryptography.hazmat.primitives.serialization import Encoding
    public_key, key_families = _public_key(cert)
    signature, signature_families = _signature(cert)
    self_signed, checked = _self_signed(cert)
    # Batch 0.61.0: why a self-signature was not checked. Checking it needs the algorithm, which
    # the installed `cryptography` may lack (45.0.4 has no ML-DSA): said, not left to a None.
    not_checked = None
    if self_signed and checked is None:
        not_checked = ("composite_signature" if signature["oid"] in COMPOSITE_SIGNATURES
                       else "algorithm_not_verifiable_here")
    now, basis = _as_of()
    try:
        not_before, not_after = _iso(cert.not_valid_before_utc), _iso(cert.not_valid_after_utc)
    except ValueError:
        not_before, not_after = derread.validity(cert)
    try:
        subject, issuer = cert.subject.rfc4514_string(), cert.issuer.rfc4514_string()
    except Exception:  # noqa: BLE001
        subject, issuer = "", ""
    families: list[str] = []
    for family in key_families + signature_families:
        if family not in families:
            families.append(family)
    return {
        "format": fmt,
        "index": index,
        "sha256": hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest(),
        "subject": subject,
        "issuer": issuer,
        "subject_cn": _cn(cert.subject),
        "issuer_cn": _cn(cert.issuer),
        "serial": format(cert.serial_number, "x"),
        "not_before": not_before,
        "not_after": not_after,
        # Relative to a stated moment. Kept out of the CBOM: there validity is data.
        "expired": _iso(now) > not_after,
        "expired_as_of": _iso(now),
        "expired_basis": basis,
        "self_signed": self_signed,
        "self_signature_verified": checked,
        **({"self_signature_not_checked": not_checked} if not_checked else {}),
        **_basic_constraints(cert),
        "public_key": public_key,
        "signature_algorithm": signature,
    }, families


def _certificate_rows(rel_path: str, line: int, excerpt: str, cert: dict[str, Any],
                      families: list[str]) -> list[dict[str, Any]]:
    key = cert["public_key"]
    key_families = key.get("composite") or [key.get("algorithm")]
    shown = cert["subject"] or "an empty subject"
    rows = []
    for family in families:
        role = "subject_public_key" if family in key_families else "signature"
        row: dict[str, Any] = {
            "path": rel_path, "line": line, "algorithm": family,
            # Clock-free: the description reaches the CBOM where an excerpt is trimmed.
            "description": (f"{family} in certificate {cert['index']} ({shown}): key "
                            f"{key.get('algorithm')}"
                            + (f" {key['size']}" if key.get("size") else "")
                            + (f" {key['curve']}" if key.get("curve") else "")
                            + f", signed with {cert['signature_algorithm']['name']}, valid "
                              f"{cert['not_before']} to {cert['not_after']}"),
            "excerpt": excerpt[:200],
            "evidence_kind": "declaration",
            "certificate_role": role,
            "certificate": cert,
        }
        # A self-signature checked against the subject key was made with that key, so the
        # signature's family has its size too (release 3d); an issuer's key is not in the file.
        # The first family is the signature's, a second one its hash, which has no key (row 1024).
        if not key.get("composite") and (role == "subject_public_key"
                                         or (cert.get("self_signature_verified") and family
                                             in cert["signature_algorithm"]["families"][:1])):
            if key.get("size"):
                row["key_size"] = key["size"]
            if key.get("curve"):
                row["curve"] = key["curve"]
        # The parameter set its identifier names: the subject key's from the key's, the
        # signature's from the signature's, each of which names one set. `public_key` says
        # ML-DSA-65 already; until this the row, which the profiles, the mandates and the
        # CBOM's algorithm component read, did not.
        said = pqc_set(key.get("oid") if role == "subject_public_key"
                       else cert["signature_algorithm"].get("oid"))
        if said and said[0] == family:
            row["parameter_set"] = said[1]
        # pqc/PKI (24.11.2026): a composite's halves are the RFC 10073 table's -- the ML-DSA
        # set, the curve or the RSA size of the traditional key -- where the row said neither.
        halves = _composite_fields(key.get("oid") if role == "subject_public_key"
                                   else cert["signature_algorithm"].get("oid"))
        for name, value in halves.get(family, {}).items():
            row.setdefault(name, value)
        rows.append(row)
    # Row 450: the issuer signed with the subject key's family but another set (an ML-DSA-65 key
    # under an ML-DSA-87 issuer, or under a composite with ML-DSA-87): one row per family lost
    # the signature's set. It is a row of its own, with the signature's role.
    signature_oid = cert["signature_algorithm"].get("oid")
    said = pqc_set(signature_oid)
    signed = _composite_fields(signature_oid) or (
        {said[0]: {"parameter_set": said[1]}} if said else {})
    for family, fields in signed.items():
        subject = next((r for r in rows if r["algorithm"] == family
                        and r["certificate_role"] == "subject_public_key"), None)
        if subject is None or any(r["algorithm"] == family and r["certificate_role"] == "signature"
                                  for r in rows):
            continue
        if all(subject.get(name) == value for name, value in fields.items()):
            continue
        row = {k: v for k, v in subject.items()
               if k not in ("key_size", "curve", "parameter_set")}
        row.update(certificate_role="signature", **fields)
        rows.append(row)
    return rows


def _composite_fields(oid: str | None) -> dict[str, dict[str, Any]]:
    """pqc/PKI: {family: the fields its half of a composite ML-DSA identifier names}, from
    oids.COMPOSITE_ML_DSA (RFC 10073 section 7); {} for any other identifier."""
    entry = COMPOSITE_ML_DSA.get(oid or "")
    if not entry:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for family, param in entry[2]:
        if family == "ML-DSA":
            out[family] = {"parameter_set": param}
        elif family == "RSA" and param:
            out[family] = {"key_size": int(param)}
        elif param:
            out[family] = {"curve": param}
        else:
            out[family] = {}
    return out


def _first_tlv(blob: bytes) -> bytes:
    """The leading DER element alone: OpenSSL's TRUSTED CERTIFICATE appends its aux data."""
    head = _der_header(blob, 0, 0x30)
    return blob[:head[1] + head[0]] if head else blob


_JKS_MAGIC = (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce")


def _other_x509(raw: bytes) -> bool:
    """A DER request or revocation list: parsed, and not a certificate (certbot csr.der)."""
    from cryptography import x509
    for load in (x509.load_der_x509_csr, x509.load_der_x509_crl):
        try:
            load(raw)
            return True
        except Exception:  # noqa: BLE001
            continue
    return False


def _key_fields(info: dict[str, Any]) -> dict[str, Any]:
    if not info:
        return {"key_unread": "family_not_named"}
    return {"key_algorithm": info["algorithm"],
            **{field: info[name] for field, name in (("key_size", "size"), ("curve", "curve"),
                                                     ("parameter_set", "parameter_set"))
               if info.get(name)}}


_PUBLIC_KEY_LABELS = {"PUBLIC KEY", "RSA PUBLIC KEY"}

# Batch 0.61.0: a post-quantum key is named by its AlgorithmIdentifier and the size of its key
# field, not by the installed `cryptography`. cryptography 50.0.1 loads ML-DSA and ML-KEM-768/1024
# in seed form only, not ML-KEM-512, the expandedKey or `both` forms or SLH-DSA, and 45.0.4 none
# of them: the same file gave a named key, `family_not_named` or `body_not_a_key` by the version.
# Sizes: FIPS 203 (ek 384k+32, dk 768k+96), FIPS 204 (pk, sk), FIPS 205 (pk 2n, sk 4n); the forms
# of RFC 9881 and RFC 9935 section 6 (seed [0], expandedKey, both) and RFC 9909 (an OCTET STRING).
_PQC_KEY_SIZES = {
    ("ML-KEM", "512"): (800, 64, 1632), ("ML-KEM", "768"): (1184, 64, 2400),
    ("ML-KEM", "1024"): (1568, 64, 3168), ("ML-DSA", "44"): (1312, 32, 2560),
    ("ML-DSA", "65"): (1952, 32, 4032), ("ML-DSA", "87"): (2592, 32, 4896)}


def _der_element(blob: bytes, i: int, tag: int) -> tuple[int, int] | None:
    """(start of contents, end) of the element at i with tag `tag`, inside the blob."""
    head = _der_header(blob, i, tag)
    if head is None or head[1] + head[0] > len(blob):
        return None
    return head[1], head[1] + head[0]


def _pqc_key_fields(der: bytes, public: bool) -> dict[str, Any] | None:
    """The fields of an ML-KEM, ML-DSA or SLH-DSA key in a SubjectPublicKeyInfo (public) or an
    unencrypted PKCS#8 PrivateKeyInfo, read from the structure alone; `body_not_a_key` when the
    identifier is one of theirs and the key field has no size the standard gives; None for
    every other key, which the library reads."""
    outer = _der_element(der, 0, 0x30)
    if outer is None:
        return None
    at = outer[0]
    if not public:
        version = _der_element(der, at, 0x02)
        if version is None:
            return None
        at = version[1]
    alg = _der_element(der, at, 0x30)
    oid = _der_element(der, alg[0], 0x06) if alg else None
    if oid is None:
        return None
    said = pqc_set(_decode_oid(der[oid[0]:oid[1]]))
    if said is None:
        return None
    family, level = said
    field = _der_element(der, alg[1], 0x03 if public else 0x04)
    if field is None:
        return {"key_unread": "body_not_a_key"}
    body = der[field[0]:field[1]]
    if family == "SLH-DSA":
        n = {"128": 16, "192": 24, "256": 32}[level.split("-")[1][:3]]
        ok = len(body) == 1 + 2 * n and body[0] == 0 if public else len(body) == 4 * n
    elif public:
        ok = len(body) == 1 + _PQC_KEY_SIZES[said][0] and body[0] == 0
    else:
        seed, expanded = _PQC_KEY_SIZES[said][1:]
        seed_only = _der_element(body, 0, 0x80)
        alone = _der_element(body, 0, 0x04)
        both = _der_element(body, 0, 0x30)
        inner = _der_element(body, both[0], 0x04) if both else None
        rest = _der_element(body, inner[1], 0x04) if inner else None
        ok = ((seed_only is not None and seed_only == (2, len(body)) and len(body) == 2 + seed)
              or (alone is not None and alone[1] == len(body) and alone[1] - alone[0] == expanded)
              or (rest is not None and both[1] == len(body) and rest[1] == both[1]
                  and inner[1] - inner[0] == seed and rest[1] - rest[0] == expanded))
    if not ok:
        return {"key_unread": "body_not_a_key"}
    return {"key_algorithm": family, "parameter_set": f"{family}-{level}"}


def _load_pkcs7(der: bytes) -> list[Any]:
    from cryptography.hazmat.primitives.serialization import pkcs7
    try:
        return pkcs7.load_der_pkcs7_certificates(der)
    except Exception:  # noqa: BLE001 -- row 1024: the certificates may be read all the same
        found = derread.pkcs7_certificates(der)
        if not found:
            raise
        return found


def _pem_der(pem: bytes) -> bytes:
    # Each line stripped: a block indented in a YAML scalar or with trailing spaces is the same key.
    lines = [line.strip() for line in pem.splitlines()]
    body = b"".join(line for line in lines if line and not line.startswith(b"-----"))
    try:
        return base64.b64decode(body, validate=True)
    except Exception:  # noqa: BLE001 -- not base64: the library is asked, as before
        return b""


def _der_key_info(der: bytes, public: bool) -> dict[str, Any]:
    """`_key_info` of a DER key; row 1024: an EC key the library refuses is read by its structure."""
    from cryptography.hazmat.primitives import serialization
    try:
        key = serialization.load_der_public_key(der) if public else serialization.load_der_private_key(der, None)
    except Exception:  # noqa: BLE001 -- raised again where the structure is not an EC key either
        info = derread.ec_key(der, public)
        if not info:
            raise
        return info
    return _key_info(key)


def _identified(body: str) -> dict[str, Any]:
    """The algorithm of a SubjectPublicKeyInfo that does not load whole, by its AlgorithmIdentifier (RFC 5280
    4.1.2.7), which stands before the key: a key shortened for an example still says what it is."""
    from .classifier import _find_oid_family  # local: avoids an import cycle
    try:
        der = base64.b64decode(body[:min(len(body), 64) // 4 * 4], validate=True)
    except Exception:  # noqa: BLE001 -- not base64: nothing is said
        return {}
    outer = _der_header(der, 0, 0x30)
    alg = _der_header(der, outer[1], 0x30) if outer else None
    oid = _der_element(der, alg[1], 0x06) if alg else None
    entry = _find_oid_family(_decode_oid(der[oid[0]:oid[1]])) if oid else None
    return {"key_algorithm": entry[1]} if entry else {}


def _load_public_key(pem: bytes) -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    if pem.startswith(b"-----BEGIN PUBLIC KEY-----"):
        pqc = _pqc_key_fields(_pem_der(pem), public=True)
        if pqc is not None:
            return pqc if "key_algorithm" in pqc else {}
    try:
        return _key_fields(_key_info(serialization.load_pem_public_key(pem)))
    except Exception:  # noqa: BLE001 -- never raises: the corpus is edge cases
        info = derread.ec_key(_pem_der(pem), public=True)
        return _key_fields(info) if info else {}


def _load_private_key(pem: bytes) -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    if pem.startswith(b"-----BEGIN PRIVATE KEY-----"):
        pqc = _pqc_key_fields(_pem_der(pem), public=False)
        if pqc is not None:
            return pqc
    try:
        key = serialization.load_pem_private_key(pem, None)
    except TypeError:
        return {"key_unread": "password_protected"}
    except Exception:  # noqa: BLE001 -- never raises: the corpus is edge cases
        info = derread.ec_key(_pem_der(pem), public=False)
        return _key_fields(info) if info else {"key_unread": "body_not_a_key"}
    return _key_fields(_key_info(key))


def _load_der_private_key(raw: bytes) -> dict[str, Any]:
    """A private key in DER (openssl pkey -outform DER: PKCS#8 or the traditional form), read
    as its PEM is. Nothing for anything else, a password-protected key included."""
    pqc = _pqc_key_fields(raw, public=False)
    if pqc is not None:
        return pqc if "key_algorithm" in pqc else {}
    try:
        return _key_fields(_der_key_info(raw, public=False))
    except Exception:  # noqa: BLE001 -- never raises: the corpus is edge cases
        return {}


# Row 507: two key formats no reader claimed. A public key written as a byte array, as
# `imgtool getpub --lang rust` / `--lang c` writes one (`&[0x30, 0x59, ...]`): the DER
# SubjectPublicKeyInfo, one `0x..` per byte. And a Chromium vboot private key (.vbprivk): an
# 8-byte algorithm word, then the DER RSAPrivateKey; the size is read from the key itself.
_HEX_BYTE = re.compile(rb"0x([0-9a-fA-F]{2})(?![0-9a-fA-F])")


def byte_array_public_keys(raw: bytes) -> list[tuple[dict[str, Any], int]]:
    """The fields of each public key a byte-array file holds, one DER element after the other
    (MCUboot's ecdsa_pub_key-rs.txt holds a P-256 and a P-384 key), with the line of its first
    byte; none where the bytes are not DER public keys from the first byte on."""
    found = list(_HEX_BYTE.finditer(raw))
    der = bytes(int(m.group(1), 16) for m in found)
    out: list[tuple[dict[str, Any], int]] = []
    i = 0
    while i < len(der):
        head = _der_header(der, i, 0x30)
        if head is None or head[1] + head[0] > len(der):
            break
        end = head[1] + head[0]
        try:
            fields = _key_fields(_der_key_info(der[i:end], public=True))
        except Exception:  # noqa: BLE001 -- never raises: the corpus is edge cases
            break
        if "key_algorithm" not in fields:
            break
        out.append((fields, raw.count(b"\n", 0, found[i].start()) + 1))
        i = end
    return out


# Row 528 (audit #31, row 459): a private key written as a C byte array in a header (`static
# const unsigned char k[] = {0x30,0x77,...};`), as firmware keeps one. Each `{...}` of hex bytes
# that starts a DER SEQUENCE and parses whole as a private key; its bytes are not quoted.
_C_ARRAY = re.compile(rb"\{\s*0x30\s*,((?:\s*0x[0-9a-fA-F]{2}\s*,){30,}\s*0x[0-9a-fA-F]{2})\s*,?\s*\}")


def c_array_private_keys(raw: bytes) -> list[tuple[dict[str, Any], int]]:
    """(fields, line) of each private key a C source or header holds as a byte array."""
    out: list[tuple[dict[str, Any], int]] = []
    for m in _C_ARRAY.finditer(raw):
        der = b"\x30" + bytes(int(h.group(1), 16) for h in _HEX_BYTE.finditer(m.group(1)))
        head = _der_header(der, 0, 0x30)
        if head is None or head[1] + head[0] != len(der):
            continue
        try:
            fields = _key_fields(_der_key_info(der, public=False))
        except Exception:  # noqa: BLE001 -- never raises: a table of bytes is not a key
            continue
        if "key_algorithm" in fields:
            out.append((fields, raw.count(b"\n", 0, m.start()) + 1))
    return out


def vboot_private_key(raw: bytes) -> dict[str, Any] | None:
    """The fields of a Chromium vboot private key (.vbprivk); None where it does not parse."""
    try:
        fields = _key_fields(_der_key_info(raw[8:], public=False))
    except Exception:  # noqa: BLE001 -- never raises: the corpus is edge cases
        return None
    return fields if "key_algorithm" in fields else None


# Row 1138: a composite SSH key's ML-DSA parameter set, and its classical half.
_SSH_COMPOSITES: dict[str, tuple[str, str, dict[str, str]]] = {
    "ML-DSA-87-ECDSA-P384": ("87", "ECDSA", {"curve": "P-384"}), "ML-DSA-44-Ed25519": ("44", "Ed25519", {})}

# Row 469 (QCI CBOM-Benchmark 2.6.6): an OpenSSH private key gave "Embedded private key
# material" with no family. The openssh-key-v1 format (OpenSSH PROTOCOL.key) keeps the public
# key in the clear, ahead of the encrypted part: "openssh-key-v1\0", string ciphername, string
# kdfname, string kdfoptions, uint32 number of keys, then each public key, whose first string
# is the key type (RFC 4253 section 6.6). Read from the header, so a passphrase does not hide it.
_OPENSSH_KEY_TYPES = {
    "ssh-ed25519": ("Ed25519", 256, None), "sk-ssh-ed25519@openssh.com": ("Ed25519", 256, None),
    "ssh-ed448": ("Ed448", 456, None), "ssh-dss": ("DSA", None, None),
    "ecdsa-sha2-nistp256": ("EC", 256, "P-256"), "ecdsa-sha2-nistp384": ("EC", 384, "P-384"),
    "ecdsa-sha2-nistp521": ("EC", 521, "P-521"),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("EC", 256, "P-256"), "ssh-rsa": ("RSA", None, None),
    # Row 729: the new types (see _SSH_KEY_TYPES); a composite is named as one, its halves by the
    # classifier.
    "sk-ecdsa-sha2-nistp384@openssh.com": ("EC", 384, "P-384"),
    "ssh-mldsa87-p384": ("ML-DSA-87-ECDSA-P384", None, None),
    "ssh-mldsa44-ed25519": ("ML-DSA-44-Ed25519", None, None)}


def _openssh_key_fields(body: str) -> dict[str, Any]:
    try:
        blob = base64.b64decode(body, validate=False)
        magic = b"openssh-key-v1\0"
        if not blob.startswith(magic):
            return {"key_unread": "body_not_a_key"}
        at = len(magic)

        def string() -> bytes:
            nonlocal at
            size = int.from_bytes(blob[at:at + 4], "big")
            if at + 4 + size > len(blob):
                raise ValueError("short")
            at += 4 + size
            return blob[at - size:at]

        string(), string(), string()          # ciphername, kdfname, kdfoptions
        at += 4                               # number of keys
        public = string()
        at = 0
        blob = public
        kind = string().decode("ascii")
        family, size, curve = _OPENSSH_KEY_TYPES[kind]
        if family == "RSA":
            string()                          # e
            n = string().lstrip(b"\0")
            size = len(n) * 8 - (8 - n[0].bit_length()) if n else None
    except Exception:  # noqa: BLE001 -- never raises: a corpus is edge cases
        return {"key_unread": "family_not_named"}
    out: dict[str, Any] = {"key_algorithm": family}
    if size:
        out["key_size"] = size
    if curve:
        out["curve"] = curve
    return out


# Base64, padding, and what RFC 1421 headers carry (`Proc-Type: 4,ENCRYPTED`).
_NOT_A_BODY = re.compile(r"[^A-Za-z0-9+/=:,\-]")


def _bare_body(body: str) -> str:
    """A PEM body without its line breaks, whether real, JSON-escaped (`\\n`) or indented,
    and without the joins of a string concatenated in source (`"MIIB..." +\n "AgIU..."`):
    `+` is a base64 letter, so a join left in would corrupt the body (row 301). Row 717: C and
    C++ join adjacent literals with no `+` at all (`"MIIB...\\n"` / `"FjEU...\\n"` in a header),
    as Python does."""
    return re.sub(r"[\"']\s*\+?\s*[\"']|\\[nr]|\s", "", body)


PUBLIC_KEY_IN_CODE = " public key in a PEM block of the code"


def embedded_material(rel_path: str, raw: bytes) -> tuple[list[dict[str, Any]],
                                                          dict[int, dict[str, Any]],
                                                          list[dict[str, Any]]]:
    """PEM blocks inside a configuration file -- a JSON string with `\\n` escapes, an indented
    YAML block scalar (fix list, 04.11.2026: Fabric connection profiles and Kubernetes
    manifests). The parsed certificates as rows at their own line, the private keys' fields by
    line, and the blocks that did not parse."""
    material = _material_once(rel_path, raw)
    rows: list[dict[str, Any]] = []
    for line_no, excerpt, cert, families in material["certificates"]:
        rows.extend(_certificate_rows(rel_path, line_no, excerpt, cert, families))
    if pathname.suffix(rel_path).lower() in _CODE:
        # A public key a program carries in a string: read as in a file of its own.
        for line_no, fields in sorted({**material["named_keys"], **material["public_keys"]}.items()):
            if "key_algorithm" not in fields:
                continue
            rows.append({"path": rel_path, "line": line_no, "algorithm": fields["key_algorithm"],
                         "description": f"{fields['key_algorithm']}{PUBLIC_KEY_IN_CODE}",
                         "excerpt": "-----BEGIN PUBLIC KEY-----", "evidence_kind": "reference",
                         **{k: fields[k] for k in ("key_size", "curve", "parameter_set") if k in fields}})
    return rows, material["keys"], list(material["problems"])


def _material(rel_path: str, raw: bytes) -> dict[str, Any]:
    """Parse what `cryptography` can: certificates by line, private keys by line, the
    blocks that did not parse, and which PEM blocks were certificates read in full."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import pkcs12

    certs: list[tuple[int, str, dict[str, Any], list[str]]] = []
    keys: dict[int, dict[str, Any]] = {}
    public_keys: dict[int, dict[str, Any]] = {}
    named_keys: dict[int, dict[str, Any]] = {}
    problems: list[dict[str, Any]] = []
    parsed_blocks: set[int] = set()
    pkcs12_key: dict[str, Any] = {}
    # Row 517: a certificate's index is its place in the file, not in its block -- a PEM block
    # holds one, so every certificate of a bundle was 1 and a chain's root read as its leaf.
    placed = [0]

    def add(line: int, excerpt: str, fmt: str, found: list[Any]) -> None:
        for cert in found:
            placed[0] += 1
            try:
                described, families = describe_certificate(cert, fmt, placed[0])
            except Exception:  # noqa: BLE001 -- parsed lazily; a field may still fail
                continue
            certs.append((line, excerpt, described, families))

    def problem(line: int, label: str, reason: str) -> None:
        problems.append({"path": rel_path, "line": line, "label": label, "reason": reason})

    text = decode_text(raw)
    line_of = blocks.line_finder(text)
    pem = list(pem_blocks(text))
    for n, match in enumerate(pem):
        label = match.group(1).strip()
        if _NOT_A_BODY.search(_bare_body(match.group(2))):
            # The two markers as separate strings in code (`startswith("-----BEGIN ...")` and
            # `endswith("-----END ...")`): what lies between is code, not a block (row 301).
            continue
        line = line_of(match.start())
        if label in _CERTIFICATE_LABELS or label == "PKCS7":
            try:
                body = base64.b64decode(_bare_body(match.group(2)), validate=False)
                if label == "PKCS7":
                    found = _load_pkcs7(body)
                else:
                    found = [derread.load_certificate(
                        _first_tlv(body) if label == "TRUSTED CERTIFICATE" else body)]
            except Exception:  # noqa: BLE001 -- never raises: the corpus is edge cases
                problem(line, label, "not_parsed_as_pkcs7" if label == "PKCS7"
                        else "not_parsed_as_certificate")
                continue
            parsed_blocks.add(n)
            add(line, f"-----BEGIN {label}-----", "PKCS#7" if label == "PKCS7" else "PEM",
                found)
        elif label == "OPENSSH PRIVATE KEY":
            keys[line] = _openssh_key_fields(_bare_body(match.group(2)))
        elif label in _PUBLIC_KEY_LABELS:
            # Row 503 (D7): a public key, parsed like a private one; only what parsed is kept.
            fields = _load_public_key(
                f"-----BEGIN {label}-----\n{_bare_body(match.group(2))}\n"
                f"-----END {label}-----\n".encode())
            if "key_algorithm" in fields:
                public_keys[line] = fields
            elif label == "PUBLIC KEY":
                named_keys[line] = _identified(_bare_body(match.group(2)))
        elif _PRIVATE_KEY_LABEL.search(label):
            keys[line] = _load_private_key(match.group(0).encode())
            if keys[line].get("key_unread") == "body_not_a_key":
                # Inside a JSON string (`\n` escapes) or an indented YAML block scalar: the
                # block put together again from its base64 alone (fix list, 04.11.2026).
                keys[line] = _load_private_key(
                    f"-----BEGIN {label}-----\n{_bare_body(match.group(2))}\n"
                    f"-----END {label}-----\n".encode())
            unread = keys[line].get("key_unread")
            if unread in ("password_protected", "body_not_a_key"):
                problem(line, label, "password_protected" if unread == "password_protected"
                        else "not_parsed_as_key")

    # Row 467 (QCI CBOM-Benchmark 2.6.6): a Kubernetes TLS Secret carries its certificate as
    # the base64 of the PEM text (`tls.crt: LS0tLS1CRUdJTi...`, "-----BEGIN" encoded), and the
    # file was read and gave nothing. A base64 run that decodes to a certificate block is
    # parsed as one, at the line of the run. Certificates only: a key there is not named.
    for run in _BASE64_PEM.finditer(text):
        body = run.group(0)
        try:
            inner = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
        except Exception:  # noqa: BLE001 -- not base64 after all
            continue
        line = line_of(run.start())
        for match in pem_blocks(decode_text(inner)):
            label = match.group(1).strip()
            if label not in _CERTIFICATE_LABELS:
                continue
            try:
                found = [derread.load_certificate(
                    base64.b64decode(_bare_body(match.group(2)), validate=False))]
            except Exception:  # noqa: BLE001
                problem(line, label, "not_parsed_as_certificate")
                continue
            add(line, f"base64 of -----BEGIN {label}----- (decoded)", "PEM", found)

    # Row 717 (06.12.2026): a certificate compiled in as a C byte array (`xxd -i root.der`:
    # `const unsigned char root_der[] = { 0x30, 0x82, ... };`), as IoT firmware keeps its root of
    # trust. Each `{...}` of hex bytes that parses whole as a DER certificate; its bytes are not
    # quoted. (A private key as such an array is c_array_private_keys'.)
    if b"0x30" in raw:
        for m in _C_ARRAY.finditer(raw):
            der = b"\x30" + bytes(int(h.group(1), 16) for h in _HEX_BYTE.finditer(m.group(1)))
            head = _der_header(der, 0, 0x30)
            if head is None or head[1] + head[0] != len(der):
                continue
            try:
                found = [derread.load_certificate(der)]
            except Exception:  # noqa: BLE001 -- a table of bytes is not a certificate
                continue
            add(raw.count(b"\n", 0, m.start()) + 1, "a certificate written as a C byte array (DER)",
                "DER", found)

    if not pem and not text.lstrip().startswith("-----BEGIN"):
        suffix = os.path.splitext(rel_path)[1].lower()
        if raw[:4] in _JKS_MAGIC:
            # Row 1023: the certificates of a Java keystore are in clear.
            ders, _, whole = keydetails.java_keystore(raw)
            for der in ders:
                try:
                    add(1, "a certificate of a Java keystore", "JKS", [derread.load_certificate(der)])
                except Exception:  # noqa: BLE001 -- never raises: the corpus is edge cases
                    problem(1, "JKS", "not_parsed_as_certificate")
            if not whole:
                problem(1, "JKS", "format_not_parsed")
        elif raw[:1] == b"\x30":
            for fmt, load in (("DER", lambda b: [derread.load_certificate(b)]),
                              ("PKCS#7", _load_pkcs7)):
                try:
                    found = load(raw)
                except Exception:  # noqa: BLE001
                    continue
                add(1, f"{fmt} certificate file", fmt, found)
                break
            else:
                der_key = _load_der_private_key(raw)
                if not der_key and suffix not in _CERTIFICATE_SUFFIXES:
                    # Row 775(a): a key the file starts with, other bytes after it.
                    length = leading_der_length(raw, len(raw))
                    der_key = _load_der_private_key(raw[:length]) if length else {}
                if der_key:
                    keys[1] = der_key
                elif _iter_oids(raw) & _PKCS12_MARKERS:
                    try:
                        derread.refuse_costly_pkcs12(raw)
                        bundle = pkcs12.load_pkcs12(raw, None)
                    except Exception:  # noqa: BLE001
                        problem(1, "PKCS#12", "password_protected")
                    else:
                        found = ([bundle.cert.certificate] if bundle.cert else []) + [
                            c.certificate for c in bundle.additional_certs]
                        add(1, "PKCS#12 file", "PKCS#12", found)
                        if bundle.key is not None:
                            pkcs12_key = _key_fields(_key_info(bundle.key))
                elif suffix in _CERTIFICATE_SUFFIXES and not _other_x509(raw):
                    problem(1, "DER", "not_parsed_as_certificate")
    return {"certificates": certs, "keys": keys, "public_keys": public_keys, "named_keys": named_keys,
            "problems": problems, "parsed_blocks": parsed_blocks, "pkcs12_key": pkcs12_key}


_LAST_MATERIAL: list[Any] = [None, None, None]
# "-----BEGIN" in base64: the start of a base64 run whose text begins with a PEM block.
_BASE64_PEM = re.compile(r"(?<![A-Za-z0-9+/])LS0tLS1CRUdJTi[A-Za-z0-9+/]{16,}={0,2}")
BASE64_PEM_MARK = b"LS0tLS1CRUdJTi"


def _material_once(rel_path: str, raw: bytes) -> dict[str, Any]:
    """One parse per file: the findings and the coverage ask about the same bytes."""
    if _LAST_MATERIAL[0] == rel_path and _LAST_MATERIAL[1] is raw:
        return _LAST_MATERIAL[2]
    try:
        result = _material(rel_path, raw)
    except Exception:  # noqa: BLE001 -- never raises
        result = {"certificates": [], "keys": {}, "public_keys": {}, "named_keys": {}, "problems": [],
                  "parsed_blocks": set(), "pkcs12_key": {}}
    _LAST_MATERIAL[:] = [rel_path, raw, result]
    return result


def unparsed_material(path: Path, rel_path: str, raw: bytes | None = None) -> list[dict[str, Any]]:
    """The blocks and files that were read and did not parse, each with its reason."""
    if raw is None:
        raw = _read_bytes_once(path)
        if raw is None:
            return []
    return list(_material_once(rel_path, raw)["problems"])


# A PEM block written as string literals in code: `"-----BEGIN PRIVATE KEY-----\n"` and
# the body on the lines beneath, each in quotes (curl docs/examples/usercertinmem.c:67).
_LITERAL = re.compile(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'')


# Row 885: what stands after a private-key header. Every private key in DER is a SEQUENCE, so its
# base64 starts with `M` and a letter A-P (0x30, ITU-T X.690), with `MII`, `MIG` or `MIH` where
# its length takes the long form (0x81, 0x82), and OpenSSH's with its magic (`openssh-key-v1`,
# PROTOCOL.key); RFC 7468 keeps the body to base64 lines. The shortest key, an EC one of RFC 5915
# with the scalar alone, takes 40 characters: from there on any base64 is a body. A shorter piece
# is one where it starts as a key does or ends as base64 does (`=`): a key cut short, said so.
KEY_BLOCK_NOT_WHOLE = "block_not_whole"
_SHORTEST_KEY, _SHORTEST_PIECE = 40, 16
_KEY_START = re.compile(r"MI[GHI]|b3Blbn")
_SHORT_KEY_START = re.compile(r"M[A-P]")
_ESCAPED_BREAK = re.compile(r"\\+[nrt]")
_ARMOUR_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9-]*:[ \t]")          # Proc-Type:, DEK-Info: (RFC 1421)
_BASE64_LINE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_CODE_THAT_JOINS = re.compile(r"[^=:#]*(?:[+.]=[^=:#]*)?")


def is_key_body(body: str) -> bool:
    """Whether base64 this long, starting so, is a private key's body or a piece of one."""
    return (len(body) >= _SHORTEST_KEY or bool(_KEY_START.match(body))
            or (body.endswith("=") and len(body) % 4 == 0)
            or (len(body) >= _SHORTEST_PIECE and bool(_SHORT_KEY_START.match(body))
                and body.upper() != body))


def _leading_base64(text: str) -> tuple[str, bool]:
    """The base64 at the start of these lines, and whether nothing else came: an armour's own
    fields and empty lines are passed over, the first other line ends it."""
    body = ""
    for line in _ESCAPED_BREAK.sub("\n", text).split("\n"):
        line = line.strip(" \t\r\\")
        if not line or (not body and _ARMOUR_FIELD.match(line)):
            continue
        m = _BASE64_LINE.match(line)
        if m is None:
            return body, False
        body += m.group(0)
        if m.end() != len(line):
            return body, False
    return body, True


def key_body_follows(lines: list[str], index: int, at: int) -> bool:
    """Whether the private-key header that ends at `at` on lines[index] has a body after it: on
    the same line, in the string literals joined to it, or on the lines beneath."""
    rest = lines[index][at:]
    cut = min((i for i in (rest.find(q) for q in "\"'`") if i >= 0), default=-1)
    closed = cut >= 0
    text = rest
    if closed:
        text = rest[:cut] + "".join(a or b for a, b in _LITERAL.findall(rest[cut + 1:]))
        if not _CODE_THAT_JOINS.fullmatch(_LITERAL.sub("", rest[cut + 1:]).strip()):
            return is_key_body(_leading_base64(rest[:cut])[0])
    body, more = _leading_base64(text)
    for line in lines[index + 1:index + 200]:
        if not more or is_key_body(body):
            break
        found = [a or b for a, b in _LITERAL.findall(line)]
        piece = line
        if found:
            if not _CODE_THAT_JOINS.fullmatch(_LITERAL.sub("", line).strip()):
                break
            piece = "".join(found)
        elif closed and line.strip() and not _BASE64_LINE.fullmatch(line.strip()):
            break
        piece, more = _leading_base64(piece)
        body += piece
    return is_key_body(body)


def key_in_source(lines: list[str], index: int) -> dict[str, Any]:
    """Family and size of the private key whose header is on lines[index], or why not.
    Nothing when no whole block can be put together from the lines."""
    pieces: list[str] = []
    for line in lines[index:index + 200]:
        literals = [a or b for a, b in _LITERAL.findall(line)]
        piece = "".join(literals) if literals else line.strip()
        pieces.append(piece.replace("\\r", "").replace("\\n", "\n"))
        if "-----END" in piece:
            break
    match = next(pem_blocks("\n".join(pieces)), None)
    if not match or not _PRIVATE_KEY_LABEL.search(match.group(1)):
        return {}
    label, body = match.group(1), re.sub(r"\s+", "", match.group(2))
    if label.strip() == "OPENSSH PRIVATE KEY":      # openssh's fixed-keys.h: C literals, `\` ends
        return _openssh_key_fields(body)
    return _load_private_key(
        f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n".encode())


# Row 520: ssh.com's SSH2 private key (`---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`, RFC
# 4716-style armour with `Header: value` lines, a `\` continuing one). The blob, as OpenSSH's
# and PuTTY's importers read it: uint32 magic 0x3f6ff9eb, uint32 length, string key type
# (`if-modn{sign{rsa-pkcs1-sha1},...}` RSA, `dl-modp{...}` DSA), string cipher (`none` or
# `3des-cbc`), string key data. Unencrypted RSA data: uint32 length, then e, d, n, u, p, q,
# each a uint32 bit count and its bytes.
_SSHCOM_BLOCK = re.compile(r"^---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----[ \t\r]*\n(.*?)"
                           r"^---- END SSH2 ENCRYPTED PRIVATE KEY ----", re.M | re.S)
_SSHCOM_BEGIN = re.compile(r"(?=(?P<marker>^---- BEGIN SSH2 (?P<label>ENCRYPTED PRIVATE KEY) ----"
                           r"[ \t\r]*\n))", re.M)
_SSHCOM_END = re.compile(r"(?=^---- END SSH2 (?P<label>ENCRYPTED PRIVATE KEY) ----)", re.M)
_SSHCOM_MAGIC = 0x3F6FF9EB
_SSHCOM_FAMILIES = {"if-modn": "RSA", "dl-modp": "DSA"}


# RFC 4716, the SSH public key file format: "---- BEGIN SSH2 PUBLIC KEY ----", RFC822-style
# header lines ("Header-tag ':' ' ' Header-value", a trailing backslash continuing one), then
# the base64 of the key as SSH writes it -- string key type, then the key, an RSA key's
# string e and string n (RFC 4253 6.6).
_SSH2_PUBLIC_BLOCK = re.compile(r"^---- BEGIN SSH2 PUBLIC KEY ----[ \t\r]*\n(.*?)"
                                r"^---- END SSH2 PUBLIC KEY ----", re.M | re.S)
_SSH2_PUBLIC_BEGIN = re.compile(r"(?=(?P<marker>^---- BEGIN SSH2 (?P<label>PUBLIC KEY) ----"
                                r"[ \t\r]*\n))", re.M)
_SSH2_PUBLIC_END = re.compile(r"(?=^---- END SSH2 (?P<label>PUBLIC KEY) ----)", re.M)


def _ssh2_public_key_fields(body: str) -> dict[str, Any]:
    import struct

    lines, continued = [], False
    for line in body.splitlines():
        line = line.strip()
        if continued or ":" in line:
            continued = line.endswith("\\")
            continue
        lines.append(line)
    try:
        blob = base64.b64decode("".join(lines), validate=False)
        size = struct.unpack(">I", blob[:4])[0]
        key_type = blob[4:4 + size].decode("ascii")
    except (ValueError, TypeError, struct.error, UnicodeDecodeError):
        return {}
    family = _SSH_KEY_TYPES.get(key_type)
    if family is None:
        return {}
    out: dict[str, Any] = {"key_algorithm": family, "key_type": key_type}
    if family == "RSA":
        try:
            at = 4 + size
            e_len = struct.unpack(">I", blob[at:at + 4])[0]
            at += 4 + e_len
            n_len = struct.unpack(">I", blob[at:at + 4])[0]
            n = int.from_bytes(blob[at + 4:at + 4 + n_len], "big")
            if n:
                out["key_size"] = n.bit_length()
        except struct.error:
            pass
    return out


def _sshcom_key_fields(body: str) -> dict[str, Any]:
    import struct

    lines, continued = [], False
    for line in body.splitlines():
        line = line.strip()
        if continued or ":" in line:
            continued = line.endswith("\\")
            continue
        lines.append(line)
    try:
        blob = base64.b64decode("".join(lines), validate=False)
        if struct.unpack(">I", blob[:4])[0] != _SSHCOM_MAGIC:
            return {"key_unread": "body_not_a_key"}
        at = 8

        def string(data: bytes, at: int) -> tuple[bytes, int]:
            size = struct.unpack(">I", data[at:at + 4])[0]
            return data[at + 4:at + 4 + size], at + 4 + size

        key_type, at = string(blob, at)
        cipher, at = string(blob, at)
        data, at = string(blob, at)
    except (ValueError, TypeError, struct.error):
        return {"key_unread": "body_not_a_key"}
    family = _SSHCOM_FAMILIES.get(key_type.decode("ascii", "replace").split("{", 1)[0])
    if family is None:
        return {"key_unread": "family_not_named"}
    out: dict[str, Any] = {"key_algorithm": family}
    if cipher != b"none":
        out["key_unread"] = "password_protected"
    elif family == "RSA":
        at = 4
        try:
            for _ in range(3):      # e, d, n
                bits = struct.unpack(">I", data[at:at + 4])[0]
                at += 4 + (bits + 7) // 8
            if at <= len(data):
                out["key_size"] = bits
        except struct.error:
            pass
    return out


def scan_certificate_file(path: Path, rel_path: str,
                          raw: bytes | None = None) -> tuple[list[dict[str, Any]],
                                                             list[dict[str, Any]]]:
    """Returns (algorithm_findings, embedded_key_findings) for one file.

    Never raises: a corpus of certificates is a corpus of edge cases, and a file
    that cannot be understood has to leave the scan as nothing found rather than
    as an exception.

    `raw` is the snapshot the caller already read. It has to be passed, because
    opening the path a second time reads a file that may no longer be the one that
    was hashed: an independent analysis replaced the path between the two reads and
    got a finding that the corpus digest did not describe, and replaced it with a
    symlink to get an algorithm from outside the tree with no link reported. One
    read feeds the digest, the parse and the evidence, or they are describing
    different bytes.
    """
    from .classifier import _find_oid_family  # local: avoids an import cycle

    algorithms: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    seen: set[str] = set()

    def record(algorithm: str, description: str, line: int, excerpt: str,
               kind: str = "declaration") -> None:
        if algorithm in seen:
            return
        seen.add(algorithm)
        algorithms.append({
            "path": rel_path,
            "line": line,
            "algorithm": algorithm,
            "description": description,
            "excerpt": excerpt[:200],
            "evidence_kind": kind,
        })

    def ssh_halves(named: str, line: int, excerpt: str) -> None:
        """Row 1138: the parameter set an SSH key's type names, and a composite key's classical half as a
        row of its own, as `authorized_keys` has it: the inventory held `ML-DSA` and no second half."""
        if named not in _SSH_COMPOSITES or (algorithms[-1]["algorithm"], algorithms[-1]["line"]) != (named, line):
            return
        algorithms[-1]["parameter_set"], classical, fields = _SSH_COMPOSITES[named]
        record(classical, f"{classical} half of an ML-DSA composite", line, excerpt)
        if algorithms[-1]["algorithm"] == classical:
            algorithms[-1].update(fields)

    if raw is None:
        # No snapshot supplied: this is a direct call, so read once here. The
        # scan path always supplies one.
        try:
            raw = _read_bytes_once(path)
        except OSError:
            return [], []
        if raw is None:
            return [], []

    blobs: list[bytes] = []
    # The blobs that are an `RSA PUBLIC KEY` block, read as a bare RSAPublicKey.
    pkcs1_public: set[int] = set()
    # Row 350: a private-key block that parsed, by its blob's index: the line of its BEGIN.
    parsed_key_blobs: dict[int, int] = {}
    # Row 503 (D7): a public-key block that parsed, the same way.
    parsed_public_blobs: dict[int, int] = {}
    text = decode_text(raw)
    # What `cryptography` read (release C). A block it parsed as certificates is reported
    # from the parse, at its own line, and kept out of the identifier walk below.
    material = _material_once(rel_path, raw)
    line_of = blocks.line_finder(text)
    found_blocks = False

    for n, match in enumerate(pem_blocks(text)):
        found_blocks = True
        label = match.group(1).strip()
        line_no = line_of(match.start())
        if n in material["parsed_blocks"]:
            continue

        if (_PRIVATE_KEY_LABEL.search(label)
                and not is_key_body(_leading_base64(match.group(2))[0])):
            continue        # row 885: the two markers and no key between them

        named = _LABEL_ALGORITHMS.get(label)
        if named:
            before = len(algorithms)
            record(named, f"{named} in a {label.lower()} block", line_no,
                   f"-----BEGIN {label}-----")
            # Row 503 (D7): a PKCS#1 `RSA PRIVATE KEY` row read `undetermined` while its key
            # parsed to 2048; the size the key parsed to, on the row the label made.
            parsed = material["keys"].get(line_no, {})
            if (len(algorithms) > before and parsed.get("key_algorithm") == named
                    and isinstance(parsed.get("key_size"), int)):
                algorithms[-1]["key_size"] = parsed["key_size"]
        if _PRIVATE_KEY_LABEL.search(label):
            keys.append({
                "path": rel_path,
                "line": line_no,
                "type": label,
                "description": f"private key material in a {label.lower()} block",
                **material["keys"].get(line_no, {}),
            })
            # Row 469: the family an openssh-key-v1 header names, as a row of its own (no
            # object identifier inside to find it by, as a PKCS#8 key has).
            fields = material["keys"].get(line_no, {})
            if label == "OPENSSH PRIVATE KEY" and fields.get("key_algorithm"):
                family = fields["key_algorithm"]
                record(family, f"{family} key in an openssh private key block (key type from "
                               f"its openssh-key-v1 header)", line_no, f"-----BEGIN {label}-----")
                if algorithms and algorithms[-1]["algorithm"] == family:
                    algorithms[-1].update({k: fields[k] for k in ("key_size", "curve")
                                           if k in fields})
                ssh_halves(family, line_no, f"-----BEGIN {label}-----")
        try:
            blobs.append(base64.b64decode(_bare_body(match.group(2)), validate=False))
        except (ValueError, TypeError):
            continue
        if "key_algorithm" in material["keys"].get(line_no, {}):
            parsed_key_blobs[len(blobs) - 1] = line_no
        if label == "RSA PUBLIC KEY":
            pkcs1_public.add(len(blobs) - 1)
        if line_no in material["public_keys"]:
            parsed_public_blobs[len(blobs) - 1] = line_no

    for match in blocks.closed(_SSHCOM_BLOCK, _SSHCOM_BEGIN, _SSHCOM_END, text):
        found_blocks = True
        line_no = line_of(match.start())
        fields = _sshcom_key_fields(match.group(1))
        keys.append({"path": rel_path, "line": line_no, "type": "SSH2 ENCRYPTED PRIVATE KEY",
                     "description": "private key material in an ssh.com SSH2 private key block",
                     **fields})
        family = fields.get("key_algorithm")
        if family:
            record(family, f"{family} key in an ssh.com SSH2 private key block (key type from "
                           f"its header)", line_no, "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----")
            if "key_size" in fields and algorithms and algorithms[-1]["algorithm"] == family:
                algorithms[-1]["key_size"] = fields["key_size"]

    for match in blocks.closed(_SSH2_PUBLIC_BLOCK, _SSH2_PUBLIC_BEGIN,
                               _SSH2_PUBLIC_END, text):
        found_blocks = True
        line_no = line_of(match.start())
        fields = _ssh2_public_key_fields(match.group(1))
        family = fields.get("key_algorithm")
        if family:
            record(family, f"{family} in an RFC 4716 SSH2 public key block of type "
                           f"{fields['key_type']}", line_no, "---- BEGIN SSH2 PUBLIC KEY ----")
            if algorithms and algorithms[-1]["algorithm"] == family:
                algorithms[-1]["key_material"] = "public key"
                if "key_size" in fields:
                    algorithms[-1]["key_size"] = fields["key_size"]
            ssh_halves(family, line_no, "---- BEGIN SSH2 PUBLIC KEY ----")

    # A .der or .p12 is the same content without the armour -- unless it was parsed.
    if not blobs and not found_blocks and not material["certificates"] and not material["pkcs12_key"] \
            and not text.lstrip().startswith("-----BEGIN"):
        blobs.append(raw)
        if "key_algorithm" in material["keys"].get(1, {}):
            # A DER private key that parsed: key material, its identifiers named as a parsed
            # key's below, with its size.
            parsed_key_blobs[0] = 1
            keys.append({"path": rel_path, "line": 1, "type": "DER private key",
                         "description": "private key material in a DER private key file",
                         **material["keys"][1]})

    for line_no, line in enumerate(text.splitlines(), start=1):
        # SSH protocol 1 public key: bits, exponent, modulus, all in decimal.
        # OpenSSH keeps six of these and every one read as nothing.
        proto1 = _SSH1_KEY.match(line)
        if proto1:
            record("RSA", f"RSA in an SSH protocol 1 public key of {proto1.group(1)} bits",
                   line_no, line[:80])
            if algorithms and algorithms[-1]["algorithm"] == "RSA":
                algorithms[-1]["key_size"] = int(proto1.group(1))
            continue
        head = line.split(" ", 1)[0].strip()
        # An SSH certificate is a public key line whose type carries the suffix
        # -cert-v01@openssh.com. The algorithm is the same one, certified; openssh
        # keeps 41 such files and every one of them read as nothing.
        certified = head.endswith("-cert-v01@openssh.com")
        if certified:
            head = head[:-len("-cert-v01@openssh.com")]
            if head.startswith("sk-"):
                head += "@openssh.com"
        elif head.endswith("-cert") and head[:-len("-cert")] in _SSH_KEY_TYPES:
            # Row 729: the ML-DSA composites' certificates are `<type>-cert` (ssh-mldsa-eddsa.c,
            # ssh-mldsa-ecdsa.c), without the -v01@openssh.com suffix.
            certified, head = True, head[:-len("-cert")]
        named = _SSH_KEY_TYPES.get(head)
        if named:
            record(named, f"{named} in an SSH {'certificate' if certified else 'key'} "
                   f"of type {head}", line_no, line)
            if named == "ML-DSA" and algorithms and (algorithms[-1]["algorithm"], algorithms[-1]["line"]) == (named, line_no):
                algorithms[-1]["parameter_set"] = head[len("ssh-mldsa"):][:2]
            ssh_halves(named, line_no, line)
            # The key field is RFC 4253 Sec. 6.6's encoding, the modulus in it: an RSA key's
            # size is on the line (closure keysize/PKI). A certificate's blob starts otherwise.
            field = line.split()[1] if len(line.split()) > 1 else ""
            if named == "RSA" and not certified and algorithms and algorithms[-1]["algorithm"] == "RSA":
                fields = _ssh2_public_key_fields(field)
                if fields.get("key_type") == head and "key_size" in fields:
                    algorithms[-1]["key_size"] = fields["key_size"]

    for index, blob in enumerate(blobs):
        if index in parsed_key_blobs:
            # Row 350: an .ovpn's inline `<key>` gave "observed in the file; the file was not
            # decoded" at line 1, beside the decoded certificate. The key did parse: its
            # identifiers are named at its own line, as from a parsed key.
            for oid in sorted(_iter_oids(blob)):
                entry = _find_oid_family(oid)
                if entry is not None:
                    record(entry[1], f"{entry[1]} object identifier {oid} in a private key "
                           f"block that parsed as a key", parsed_key_blobs[index], oid,
                           kind="reference")
                    fields = material["keys"][parsed_key_blobs[index]]
                    if (algorithms and algorithms[-1]["algorithm"] == fields["key_algorithm"]
                            and isinstance(fields.get("key_size"), int)):
                        algorithms[-1]["key_size"] = fields["key_size"]
            continue
        if index in parsed_public_blobs:
            line_at = parsed_public_blobs[index]
            fields = material["public_keys"][line_at]
            for oid in sorted(_iter_oids(blob)):
                entry = _find_oid_family(oid)
                if entry is not None:
                    record(entry[1], f"{entry[1]} object identifier {oid} in a public key "
                           f"block that parsed as a key", line_at, oid, kind="reference")
            for item in algorithms:
                if (item["line"] == line_at and item["algorithm"] == fields["key_algorithm"]
                        and "key_material" not in item):
                    item["key_material"] = "public key"
                    if "parsed as a key" not in item["description"]:
                        item["description"] += "; the public key block parsed as a key"
                    if isinstance(fields.get("key_size"), int):
                        item["key_size"] = fields["key_size"]
                    if fields.get("curve"):
                        item["curve"] = fields["curve"]
            continue
        # Sorted: _iter_oids returns a set, so the order of the evidence list
        # changed between interpreters with different hash seeds. A report whose
        # own field order moves between runs cannot be diffed.
        for oid in sorted(_iter_oids(blob)):
            entry = _find_oid_family(oid)
            if entry is None and oid in COMPOSITE_ML_DSA:
                # pqc/PKI (24.11.2026, row 477): a composite ML-DSA key the library does not
                # load is both its halves (RFC 10073 section 7), with the set, curve or size
                # the identifier names, as on a certificate.
                name = COMPOSITE_ML_DSA[oid][0]
                for family, fields in _composite_fields(oid).items():
                    record(family, f"{family} half of the composite {name}, object identifier "
                           f"{oid} observed in the file; the file was not decoded as a "
                           f"certificate", 1, oid, kind="reference")
                    for item in algorithms:
                        if item["algorithm"] == family and item["line"] == 1:
                            for field, value in fields.items():
                                item.setdefault(field, value)
                continue
            if entry is not None:
                # What this says, exactly: the identifier's bytes are in the file.
                # It does not say the file decoded as a certificate. An independent
                # analysis put a valid RSA identifier into arbitrary bytes in a .der
                # and got an RSA finding, which is correct for what was measured and
                # was described here in words that claimed more. The narrow sentence
                # is the true one.
                record(entry[1],
                       f"{entry[1]} object identifier {oid} observed in the file; "
                       f"the file was not decoded as a certificate",
                       1, oid, kind="reference")

    # The curve of an EC key, from its named-curve identifier. Attached to the EC
    # finding however it was recorded (a PEM label, id-ecPublicKey, the curve OID).
    curves = sorted({CURVE_OIDS[oid] for blob in blobs for oid in _iter_oids(blob)
                     if oid in CURVE_OIDS}, key=lambda c: (c[1], c[0]))
    for item in algorithms:
        if item["algorithm"] == "EC" and curves:
            item["curve"] = ", ".join(name for name, _ in curves)
            item["key_size"] = curves[0][1]
            item["description"] += f"; curve {item['curve']} from its object identifier"

    # The parameter set of a post-quantum key from its identifier, as the curve above. A key
    # `cryptography` does not parse is still named by its OID (`openssl genpkey` 3.6 writes
    # ML-KEM and ML-DSA keys as seed and expanded key together by default, which
    # `cryptography` 50 refuses), and that OID names one set. Only where the file's identifiers name one set of
    # the family: two give none, as on a source line.
    sets: dict[str, set[str]] = {}
    for oid in {oid for blob in blobs for oid in _iter_oids(blob)}:
        said = pqc_set(oid)
        if said:
            sets.setdefault(said[0], set()).add(said[1])
    for item in algorithms:
        found = sets.get(item["algorithm"], set())
        if len(found) == 1 and "parameter_set" not in item:
            item["parameter_set"] = next(iter(found))
            item["description"] += (f"; parameter set {item['algorithm']}-"
                                    f"{item['parameter_set']} from its object identifier")

    # The size of an RSA key, from its public key (ZA-OPRAVYANE row 46). The smallest when
    # a file holds several, as for the curve above; all of them in the description.
    sizes = sorted(set().union(*(rsa_key_sizes(blob, n in pkcs1_public)
                                 for n, blob in enumerate(blobs))) if blobs else set())
    for item in algorithms:
        if item["algorithm"] == "RSA" and sizes and "key_size" not in item:
            item["key_size"] = sizes[0]
            item["description"] += (f"; modulus of {', '.join(map(str, sizes))} bits "
                                    f"from its public key")

    # Each parsed certificate, at its own line (release C). After the two passes above,
    # which set one file-wide curve and size: a certificate's are its own.
    for line_no, excerpt, cert, families in material["certificates"]:
        algorithms.extend(_certificate_rows(rel_path, line_no, excerpt, cert, families))

    # Row 1024: a PKCS#12 file that opened gave its certificates and lost its private key, which
    # anyone who has the file has too.
    opened = material["pkcs12_key"]
    if opened:
        keys.append({"path": rel_path, "line": 1, "type": "PKCS#12 private key",
                     "description": "private key material in a PKCS#12 file that opens without a password",
                     **opened})
        family = opened.get("key_algorithm")
        if family:
            record(family, f"{family} private key in a PKCS#12 file that opens without a password",
                   1, "PKCS#12 file")
            if algorithms[-1]["algorithm"] == family:
                algorithms[-1].update({k: opened[k] for k in ("key_size", "curve", "parameter_set") if k in opened})

    # PKCS#12. The wrapper is not encrypted even when everything inside it is, so
    # it still names its bags: a shrouded key bag means a private key is in the
    # file, and saying only that is more honest than saying nothing. Cryben's
    # benchmark-server.p12 is a claimed extension that produced neither a finding
    # nor a note -- the silent skip this scanner argues against, in this scanner.
    if not algorithms and not keys:
        wrapper = _iter_oids(raw)
        if wrapper & _PKCS12_KEY_BAGS:
            keys.append({
                "path": rel_path,
                "line": 1,
                "type": "PKCS#12 shrouded key bag",
                "description": ("private key material in a PKCS#12 key bag; the bag is "
                                "encrypted and was not decoded, so the algorithm is unknown"),
            })

    # PKCS#12's own algorithms, from the wrapper (see _PKCS12_PBE). After the key bag above,
    # which is said only when nothing else was. The SHA-1 identifier is named only in a file
    # that is PKCS#12 by its identifiers: there the bags are encrypted, and what is left in
    # clear is where the format names its MAC digest. Marked, so the file still counts as
    # not decoded: its contents were not read, only the wrapper.
    wrapper_oids = _iter_oids(raw)
    if wrapper_oids & _PKCS12_MARKERS:
        for oid in sorted(wrapper_oids & set(_PKCS12_PBE)):
            family, name = _PKCS12_PBE[oid]
            if family in seen:
                continue
            record(family, f"{family}: PKCS#12 bags encrypted with {name} ({oid}), named in "
                           f"the file's unencrypted wrapper", 1, oid, kind="reference")
            algorithms[-1]["pkcs12_wrapper"] = True
        if _SHA1_OID in wrapper_oids and "SHA1" not in seen:
            record("SHA1", f"SHA-1 object identifier {_SHA1_OID} in the unencrypted wrapper "
                           f"of a PKCS#12 file, where the format names its MAC digest",
                   1, _SHA1_OID, kind="reference")
            algorithms[-1]["pkcs12_wrapper"] = True

    return algorithms, keys


def is_undecoded(algorithms: list, keys: list) -> bool:
    """A claimed file that gave up nothing an algorithm can be named from. A PKCS#12
    wrapper's own encryption and MAC are not its contents."""
    return not [a for a in algorithms if not a.get("pkcs12_wrapper")] and not any(
        key.get("type") != "PKCS#12 shrouded key bag" for key in keys)
