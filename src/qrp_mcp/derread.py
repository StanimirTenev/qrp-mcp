"""Row 1024: DER read by its structure, for what `cryptography` does not say. The Rust engine's is der.rs."""

from __future__ import annotations

from typing import Any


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
