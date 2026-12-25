"""What the CBOM describes, as the person says it: its type and its identifier (row 1014).

The scanner never guesses either. The rules are the PKI Consortium's Interface Disclosure
Baseline (pkic/cbom at 2ff95c8b, docs/methodology/profile-interface-disclosure.rules.json, P3
and P5): a product is identified by a package URL, a deployment, a service or a system by a tag
URI (RFC 4151). A type alone is accepted: P5 asks for the type on its own, and P3 lets a product
be identified by a manufacturer's part number instead, which these options do not carry.
"""

from __future__ import annotations

import re

TYPES = ("product", "deployment", "service", "system")
PREFIX = "pkic:profile:"

_CHAR = r"(?:[A-Za-z0-9._~!$&'()*+,;=:-]|%[0-9A-Fa-f]{2})"
# The package-url specification's form, in its canonical spelling: no `//` after `pkg:`, `@` in
# a namespace percent-encoded, a type and a name both present.
PURL = (rf"pkg:[A-Za-z][A-Za-z0-9.-]*(?:/{_CHAR}+)+(?:@{_CHAR}+)?"
        r"(?:\?[A-Za-z][A-Za-z0-9._-]*=(?:[A-Za-z0-9._~!$'()*+,;:@/?-]|%[0-9A-Fa-f]{2})+"
        r"(?:&[A-Za-z][A-Za-z0-9._-]*=(?:[A-Za-z0-9._~!$'()*+,;:@/?-]|%[0-9A-Fa-f]{2})+)*)?"
        rf"(?:#{_CHAR}+(?:/{_CHAR}+)*)?")
# RFC 4151 section 2.1: "tag:" authorityName "," date ":" specific [ "#" fragment ].
_DNS = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_SPECIFIC = r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*"
TAG = (rf"tag:(?:[A-Za-z0-9._-]+@)?{_DNS}(?:\.{_DNS})*,"
       r"[0-9]{4}(?:-(?:0[1-9]|1[0-2])(?:-(?:0[1-9]|[12][0-9]|3[01]))?)?:"
       rf"{_SPECIFIC}(?:#{_SPECIFIC})?")

_NEEDS_TYPE = ("a subject identifier needs a subject type (product, deployment, service or "
               "system): the type decides which form the identifier has")


def problem(kind: str | None, identifier: str | None) -> str | None:
    """Why this pair is refused, or None."""
    if kind is not None and kind not in TYPES:
        return f"subject type {kind!r} is not one of product, deployment, service, system"
    if identifier is None:
        return None
    if kind is None:
        return _NEEDS_TYPE
    if kind == "product":
        if not re.fullmatch(PURL, identifier):
            return (f"the identifier of a product is a package URL, such as "
                    f"pkg:generic/example@1.0; not one: {identifier!r}")
    elif not re.fullmatch(TAG, identifier):
        return (f"the identifier of a {kind} is a tag URI (RFC 4151), such as "
                f"tag:example.org,2026:{kind}/example; not one: {identifier!r}")
    return None


def fields(kind: str | None, identifier: str | None) -> dict:
    """What the pair adds to `metadata.component`; nothing without it."""
    if kind is None:
        return {}
    properties = [{"name": f"{PREFIX}subjectType", "value": kind}]
    if identifier is not None and kind != "product":
        properties.append({"name": f"{PREFIX}subjectIdentifier", "value": identifier})
    return {**({"purl": identifier} if identifier is not None and kind == "product" else {}),
            "properties": properties}
