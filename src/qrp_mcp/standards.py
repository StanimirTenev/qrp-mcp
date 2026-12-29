"""One name per variant of a hash, cipher, MAC or key derivation, and what the standards say of an
algorithm by its name: object identifier, classical strength, NIST category.

A row of symuse.py says `AES`, 256 bits, mode gcm; a reader of the CBOM who does not know our
properties needs `AES-256-GCM` (`variant`, `fields`). `describe` is one late pass over the finished
components, public-key and implied ones too: it adds what is absent and changes nothing that is
there. Everything is read from data/standards.json, with the source of each value;
crates/qrpscan/src/standards.rs is this file again and reads the same table.
"""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path
from typing import Any


@cache
def table() -> dict[str, Any]:
    return json.loads((Path(__file__).parent / "data" / "standards.json").read_text(encoding="utf-8"))


def _of(what: str, name: str) -> Any:
    """The value of the first pattern the whole name matches."""
    return next((v for k, v in table()[what].items() if re.fullmatch(k, name)), None)


def variant(row: dict[str, Any]) -> str:
    """`AES-256-GCM`, `3DES-CBC`, `HMAC-SHA-256`: what the row says, and no more."""
    t, name = table()["variants"], row["algorithm"]
    if name in t["digest_of"]:
        digest = row.get("digest")
        return t["digest_of"][name] + t["digests"].get(digest, digest) if digest else name
    if name in t["numbered_by"]:
        return t["numbered_by"][name] + row["bits"] if "bits" in row else name
    if name in t["unmoded"]:
        return name
    bits, mode = row.get("bits") if name in t["sized"] else None, row.get("mode")
    return "-".join(x for x in (name, bits, mode and t["names"].get(mode, mode.upper())) if x)


def fields(name: str, primitive: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """algorithmProperties of the component `name`, whose places are `rows`. A size, a mode or a
    padding is said only where every place says the same one."""
    t = table()["variants"]

    def same(key: str) -> str | None:
        said = {r.get(key) for r in rows}
        return said.pop() if len(said) == 1 else None

    mode, out = same("mode"), {"primitive": primitive}
    if primitive == "block-cipher" and mode in t["ae"]:
        out["primitive"] = "ae"
    number = re.fullmatch(t["numbered"], name)
    size = next(g for g in number.groups() if g) if number else _size(name) or (
        same("bits") if rows[0]["algorithm"] in t["sized"] else None)
    if size:
        out["parameterSetIdentifier"] = str(size)
    if mode:
        out["mode"] = t["modes"].get(mode, "other")
    if same("padding"):
        out["padding"] = same("padding")
    functions = t["functions"].get(out["primitive"])
    if functions:
        out["cryptoFunctions"] = list(functions)
    return out


def _size(name: str) -> int | None:
    return next((v for k, v in table()["variants"]["sizes"].items() if re.fullmatch(k, name)), None)


def describe(components: list[dict[str, Any]]) -> None:
    """The identifier and the levels of each algorithm component that has none, by its name."""
    t = table()
    for component in components:
        crypto = component.get("cryptoProperties") or {}
        if crypto.get("assetType") != "algorithm":
            continue
        name, said = component["name"], {}
        own = crypto["algorithmProperties"]
        for what, field in (("classical", "classicalSecurityLevel"), ("quantum", "nistQuantumSecurityLevel")):
            found = _of(what, name)
            if found and field not in own:
                own[field] = found[0]
                said[field] = t["sources"][found[1]]
        found = _of("oid", name)
        if found and "oid" not in crypto:
            crypto["oid"] = found[0]
            said["oid"] = t["sources"][found[1]]
        reason = _of("not_stated", name)
        if reason and "classicalSecurityLevel" not in own:
            said["not_stated"] = reason
        if said:
            component.setdefault("properties", []).append(
                {"name": "qrp:standard", "value": json.dumps(said)})
