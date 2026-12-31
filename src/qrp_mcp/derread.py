"""Row 1024: keys and certificates the installed `cryptography` refuses and the standards let one
read, so that what a file is said to hold does not depend on the library's version. The Rust engine
reads the same ones (eckey.rs and pki.rs).

EC keys: the structures of RFC 5915 (ECPrivateKey), RFC 5958 (PKCS#8) and RFC 5480
(SubjectPublicKeyInfo). `cryptography` 50 refuses a curve its OpenSSL no longer has, a private value
written without its leading zero octets (RFC 5915 section 3 asks for them; OpenSSL reads both) and
parameters that spell out a curve other than P-256, P-384 and P-521 (51 reads more of them).

Certificates: `cryptography` refuses a name whose SET is not in DER order, an ECDSA identifier with a
NULL after it (RFC 5758 3.2: the parameters MUST be absent), a DSA key whose parameters are its
issuer's (RFC 3279 2.3.2: then they are omitted), and gives no date for the year 0 of a
GeneralizedTime. All are in certificates that OpenSSL reads. Nothing else is mended.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

EC_PUBLIC_KEY = bytes.fromhex("2a8648ce3d0201")
# The curves the library loads and does arithmetic on: a key on one is asked of it, never assumed.
_CHECKED = {"P-256": "SECP256R1", "P-384": "SECP384R1", "P-521": "SECP521R1", "secp256k1": "SECP256K1",
            "secp192r1": "SECP192R1", "secp224r1": "SECP224R1", "brainpoolP256r1": "BrainpoolP256R1",
            "brainpoolP384r1": "BrainpoolP384R1", "brainpoolP512r1": "BrainpoolP512R1"}


class _Element:
    """One DER element: its tag, its contents and the whole of it."""

    def __init__(self, der: bytes, at: int, end: int) -> None:
        if at + 2 > end:
            raise ValueError("short")
        self.tag, size = der[at], der[at + 1]
        start = at + 2
        if size >= 0x80:
            count = size & 0x7F
            if not 1 <= count <= 3 or start + count > end:
                raise ValueError("length")
            size, start = int.from_bytes(der[start:start + count], "big"), start + count
        self.end = start + size
        if self.end > end:
            raise ValueError("short")
        self.body, self.whole = der[start:self.end], der[at:self.end]

    def parts(self, *tags: int) -> list["_Element"]:
        """The elements inside; ValueError where they do not begin with these tags."""
        found, at = [], 0
        while at < len(self.body):
            found.append(_Element(self.body, at, len(self.body)))
            at = found[-1].end
        if [e.tag for e in found[:len(tags)]] != list(tags):
            raise ValueError("structure")
        return found


def _whole(der: bytes, tag: int) -> _Element:
    element = _Element(der, 0, len(der))
    if element.tag != tag or element.end != len(der):
        raise ValueError("structure")
    return element


@cache
def _spelled() -> dict[tuple[int, ...], tuple[str, bytes, int]]:
    """(field, a, b, order) -> the curve's name, its base point compressed, and that point's y."""
    rows = json.loads((Path(__file__).parent / "data" / "curves.json").read_text(encoding="utf-8"))["curves"]
    return {(int(field, 16), int(a, 16), int(b, 16), int(order, 16)): (name, bytes.fromhex(base), int(y, 16))
            for name, field, a, b, base, y, order in rows}


def _name_of(field: int, equation: _Element, base: bytes, order: bytes) -> dict[str, str]:
    """The name of a curve by its parameters, whatever the installed `cryptography` names (50 and 51 differ, row 1160). All of
    them must be the curve's own: a curve with another base point is another one (CVE-2020-0601). The seed and the cofactor are
    left aside: the rest fixes the curve."""
    a, b = (int.from_bytes(e.body, "big") for e in equation.parts(0x04, 0x04)[:2])
    name, point, y = _spelled().get((field, a, b, int.from_bytes(order, "big")), ("", b"", 0))
    width = len(point) - 1
    whole = base[:1] in (b"\4", b"\6", b"\7") and base[1:] == point[1:] + y.to_bytes(max(width, 0), "big") \
        and base[:1] in (b"\4", bytes([point[0] + 4]))
    return {"curve": name} if name and (base == point or whole) else {}


def _curve(parameters: _Element) -> dict[str, Any]:
    """The curve and its size from ECParameters (RFC 3279 2.3.5): a name the table knows, or the size of the field where the
    curve is spelled out, with the name of a known curve that has these parameters."""
    from .certificates import CURVE_OIDS, _decode_oid
    if parameters.tag == 0x06:
        named = CURVE_OIDS.get(_decode_oid(parameters.body))
        return {"size": named[1], "curve": named[0]} if named else {}
    if parameters.tag != 0x30:
        raise ValueError("structure")
    _, field, equation, base, order = parameters.parts(0x02, 0x30, 0x30, 0x04, 0x02)[:5]
    kind, value = field.parts(0x06)[:2]
    if kind.body == bytes.fromhex("2a8648ce3d0101") and value.tag == 0x02:        # prime-field
        prime = int.from_bytes(value.body, "big")
        return {"size": prime.bit_length(), **_name_of(prime, equation, base.body, order.body)}
    if value.tag != 0x30:
        raise ValueError("structure")
    degree = int.from_bytes(value.parts(0x02)[0].body, "big")
    return {"size": degree, **_name_of(_polynomial(value, degree), equation, base.body, order.body)}


def _polynomial(field: _Element, degree: int) -> int:
    """The reduction polynomial of a binary field (X9.62: a trinomial or a pentanomial); 0 for another basis."""
    parts = field.parts(0x02)
    middle = parts[2:3] if len(parts) == 3 and parts[2].tag == 0x02 else parts[2].parts(0x02, 0x02, 0x02) if len(parts) == 3 and parts[2].tag == 0x30 else []
    powers = [int.from_bytes(e.body, "big") for e in middle]
    if not powers or degree > 1000 or any(not 0 < n < degree for n in powers):
        return 0
    return 1 << degree | 1 | sum(1 << n for n in powers)


def _point(bits: _Element, size: int | None) -> bytes:
    """A public point as SEC 1 2.3.3 writes it, of the length its curve gives."""
    point = bits.body[1:]
    width = ((size or 0) + 7) // 8
    lengths = {2: (1 + width,), 3: (1 + width,), 4: (1 + 2 * width,)}.get(point[0] if point else 0, ())
    if bits.body[:1] != b"\0" or not lengths or (size and len(point) not in lengths):
        raise ValueError("point")
    return point


def _private(der: bytes, given: _Element | None) -> dict[str, Any]:
    version, value, *rest = _whole(der, 0x30).parts(0x02, 0x04)
    if version.body != b"\1" or [e.tag for e in rest] not in ([], [0xA0], [0xA1], [0xA0, 0xA1]):
        raise ValueError("structure")
    inside = [_whole(e.body, e.body[0]) for e in rest if e.tag == 0xA0 and e.body]
    if given and inside and given.whole != inside[0].whole:
        raise ValueError("two curves")
    info = _curve(given or inside[0])
    public = [_whole(e.body, 0x03) for e in rest if e.tag == 0xA1]
    point = _point(public[0], info.get("size")) if public else None
    secret = int.from_bytes(value.body, "big")
    if not secret or (info.get("size") and secret.bit_length() > info["size"] + 1):
        raise ValueError("value")
    if info.get("curve") in _CHECKED:
        from cryptography.hazmat.primitives.asymmetric import ec
        computed = ec.derive_private_key(secret, _library_curve(info)).public_key().public_numbers()
        if point and _on_curve(info, point) != computed:
            raise ValueError("another key's point")
    return info


def _library_curve(info: dict[str, Any]) -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec
    return getattr(ec, _CHECKED[info["curve"]])()


def _on_curve(info: dict[str, Any], point: bytes) -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.EllipticCurvePublicKey.from_encoded_point(_library_curve(info), point).public_numbers()


def ec_key(der: bytes, public: bool) -> dict[str, Any]:
    """Family, size and curve of an EC key the library did not load; {} where it is not one."""
    try:
        outer = _whole(der, 0x30)
        if public:
            algorithm, bits = outer.parts(0x30, 0x03)
        elif outer.parts(0x02)[1].tag == 0x04:
            return {"algorithm": "EC", **_private(der, None)}
        else:
            version, algorithm, body, *rest = outer.parts(0x02, 0x30, 0x04)
            if version.body not in (b"\0", b"\1") or [e.tag for e in rest] not in ([], [0xA0], [0x81], [0xA0, 0x81]):
                return {}
        named, parameters = algorithm.parts(0x06)
        if named.body != EC_PUBLIC_KEY:
            return {}
        if not public:
            return {"algorithm": "EC", **_private(body.body, parameters)}
        info = _curve(parameters)
        point = _point(bits, info.get("size"))
        if info.get("curve") in _CHECKED:
            _on_curve(info, point)
        return {"algorithm": "EC", **info}
    except Exception:  # noqa: BLE001 -- never raises: the corpus is edge cases
        return {}


_ECDSA = (bytes.fromhex("2a8648ce3d0401"), bytes.fromhex("2a8648ce3d0403"))      # with-SHA1, with-SHA2 (its arc)
_NULL = b"\5\0"
_DSA = bytes.fromhex("2a8648ce380401")
_RSA = bytes.fromhex("300d06092a864886f70d0101010500")


def _tlv(tag: int, body: bytes) -> bytes:
    size = len(body)
    octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag]) + (bytes([size]) if size < 0x80 else bytes([0x80 | len(octets)]) + octets) + body


def _algorithm(element: _Element) -> bytes:
    named, *parameters = element.parts(0x06)
    if named.body.startswith(_ECDSA) and [p.whole for p in parameters] == [_NULL]:
        return _tlv(0x30, named.whole)
    return element.whole


class MendedCertificate:
    """A certificate the library loaded after `load_certificate` put it in DER: its bytes, its names
    in the order of the file and its signature are the file's, everything else the library's."""

    def __init__(self, der: bytes, mended: Any, tbs: bytes, names: list[Any], key: Any) -> None:
        self._der, self._mended, self.tbs_certificate_bytes = der, mended, tbs
        self.issuer, self.subject = names
        self._inherits = key is not None
        self.public_key_algorithm_oid = key or mended.public_key_algorithm_oid

    def __getattr__(self, name: str) -> Any:
        return getattr(self._mended, name)

    def public_bytes(self, encoding: Any) -> bytes:
        return self._der

    def public_key(self) -> Any:
        if self._inherits:
            raise ValueError("the key's parameters are in its issuer's certificate")
        return self._mended.public_key()

    def verify_directly_issued_by(self, issuer: Any) -> None:
        raise ValueError("the signed bytes are not the library's")


def load_certificate(der: bytes) -> Any:
    """`x509.load_der_x509_certificate`, and where that refuses, the same after the two repairs above."""
    from cryptography import x509
    try:
        return x509.load_der_x509_certificate(der)
    except ValueError:
        pass
    signed, algorithm, signature = _whole(der, 0x30).parts(0x30, 0x30, 0x03)
    parts = signed.parts()
    at = 1 if parts[0].tag == 0xA0 else 0
    new, orders = [p.whole for p in parts], []
    new[at + 1] = _algorithm(parts[at + 1])
    for n in (at + 2, at + 4):                                                   # issuer, subject
        name = []
        for rdn in parts[n].parts():
            attributes = [e.whole for e in rdn.parts()]
            order = sorted(range(len(attributes)), key=lambda i: attributes[i])
            orders.append([order.index(i) for i in range(len(attributes))])
            name.append(_tlv(rdn.tag, b"".join(attributes[i] for i in order)))
        new[n] = _tlv(parts[n].tag, b"".join(name))
    subject_algorithm, bits = parts[at + 5].parts(0x30, 0x03)
    inherits = [p.body for p in subject_algorithm.parts(0x06)] == [_DSA]
    if inherits:
        # Under another identifier, so that the rest is read; the key itself is not.
        new[at + 5] = _tlv(0x30, _RSA + bits.whole)
    mended = x509.load_der_x509_certificate(
        _tlv(0x30, _tlv(0x30, b"".join(new)) + _algorithm(algorithm) + signature.whole))
    names = [x509.Name([x509.RelativeDistinguishedName([list(rdn)[i] for i in orders.pop(0)])
                        for rdn in name.rdns]) for name in (mended.issuer, mended.subject)]
    return MendedCertificate(der, mended, signed.whole, names,
                             x509.ObjectIdentifier("1.2.840.10040.4.1") if inherits else None)


def _signed_parts(cert: Any) -> tuple[_Element, list[_Element]]:
    """The certificate's outer signature algorithm, and the elements of its signed part from the
    serial number on."""
    from cryptography.hazmat.primitives.serialization import Encoding
    signed, algorithm = _whole(cert.public_bytes(Encoding.DER), 0x30).parts(0x30, 0x30, 0x03)[:2]
    parts = signed.parts()
    return algorithm, parts[1:] if parts[0].tag == 0xA0 else parts


def same_algorithm_twice(cert: Any) -> bool:
    """RFC 5280 4.1.1.2: the signature algorithm outside the signed part is the one inside it."""
    algorithm, parts = _signed_parts(cert)
    return algorithm.whole == parts[1].whole


def subject_key(cert: Any) -> bytes:
    """The certificate's SubjectPublicKeyInfo as its bytes are."""
    return _signed_parts(cert)[1][5].whole


def validity(cert: Any) -> list[str]:
    """notBefore and notAfter as written, for a year (0) that `datetime` does not have."""
    said = []
    for moment in _signed_parts(cert)[1][3].parts():
        text = moment.body.decode("ascii")
        if moment.tag == 0x17:                          # UTCTime, RFC 5280 4.1.2.5.1
            text = ("20" if text[:2] < "50" else "19") + text
        if len(text) != 15 or not text[:14].isdigit() or text[14] != "Z":
            raise ValueError("time")
        said.append(f"{text[:4]}-{text[4:6]}-{text[6:8]}T{text[8:10]}:{text[10:12]}:{text[12:14]}Z")
    return said


def pkcs7_certificates(der: bytes) -> list[Any]:
    """The certificates of a PKCS#7 SignedData (RFC 2315 9.1), where the library refuses another of
    its fields (a digest it does not know, content of an unusual type)."""
    kind, content = _whole(der, 0x30).parts(0x06, 0xA0)
    if kind.body != bytes.fromhex("2a864886f70d010702"):
        raise ValueError("not signed data")
    signed = _whole(content.body, 0x30).parts(0x02, 0x31, 0x30, 0xA0)
    return [load_certificate(c.whole) for c in signed[3].parts()]


# A PKCS#12 file says how many rounds its keys take, and the library derives them all: a file of 2 KB
# can ask for minutes. Files in use ask for 2,000 to 600,000. As pkcs12.rs.
MOST_ROUNDS = 1_000_000


def refuse_costly_pkcs12(der: bytes, depth: int = 0) -> None:
    """ValueError where a count of rounds is over MOST_ROUNDS. In MacData, in the parameters of PBES1
    and in PBKDF2 it is the INTEGER right after the OCTET STRING of the salt. A count inside a part
    that is itself encrypted is not seen."""
    at, before = 0, 0
    while at < len(der) and depth < 32:
        try:
            element = _Element(der, at, len(der))
        except ValueError:
            return
        if element.tag == 0x02 and before == 0x04 and int.from_bytes(element.body, "big") > MOST_ROUNDS:
            raise ValueError("rounds")
        if element.tag & 0x20 or element.tag == 0x04:
            refuse_costly_pkcs12(element.body, depth + 1)
        at, before = element.end, element.tag
