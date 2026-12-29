"""Row 1024: keys the installed `cryptography` refuses and the standards let one
read, so that what a file is said to hold does not depend on the library's version. The Rust engine
reads the same ones (pki.rs).

EC keys: the structures of RFC 5915 (ECPrivateKey), RFC 5958 (PKCS#8) and RFC 5480
(SubjectPublicKeyInfo). `cryptography` 50 refuses a curve its OpenSSL no longer has, a private value
written without its leading zero octets (RFC 5915 section 3 asks for them; OpenSSL reads both) and
parameters that spell out a curve other than P-256, P-384 and P-521.
"""

from __future__ import annotations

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


def _curve(parameters: _Element) -> dict[str, Any]:
    """The curve and its size from ECParameters (RFC 3279 2.3.5): a name the table knows, or the
    size of the field where the curve is spelled out."""
    from .certificates import CURVE_OIDS, _CURVES, _decode_oid
    if parameters.tag == 0x06:
        named = CURVE_OIDS.get(_decode_oid(parameters.body))
        return {"size": named[1], "curve": named[0]} if named else {}
    if parameters.tag != 0x30:
        raise ValueError("structure")
    _, field, equation, base, _ = parameters.parts(0x02, 0x30, 0x30, 0x04, 0x02)[:5]
    kind, value = field.parts(0x06)[:2]
    if kind.body == bytes.fromhex("2a8648ce3d0101") and value.tag == 0x02:        # prime-field
        prime = int.from_bytes(value.body, "big")
        size = prime.bit_length()
        width, a = (size + 7) // 8, int.from_bytes(equation.parts(0x04, 0x04)[0].body, "big")
        for name, (p, its_a, gx, gy) in _CURVES.items():
            # The field, a and the base point fix b, and with it the curve.
            if (prime, a) == (p, its_a) and base.body == (b"\4" + gx.to_bytes(width, "big") + gy.to_bytes(width, "big")):
                return {"size": size, "curve": name}
        return {"size": size}
    if value.tag != 0x30:
        raise ValueError("structure")
    return {"size": int.from_bytes(value.parts(0x02)[0].body, "big")}             # its degree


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
