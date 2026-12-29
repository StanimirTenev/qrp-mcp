"""The private keys in a Kubernetes Secret (M7, 0.63.0). Every value of a Secret's `data` is base64
(kubernetes.io/docs/concepts/configuration/secret: "The values for all keys in the data field have to be
base64-encoded strings"), so `tls.key` holds no PEM header a reader of the text can see. Each value is
decoded; one that is a private key -- PEM, OpenSSH, DER, a PKCS#12 store without a password -- makes a
row at its line. Neither the value nor what it decodes to is ever quoted.

`stringData` is written in clear: the PEM readers see it. The manifest is read by its indentation, so
a template or a file with several documents is read too. crates/qrpscan/src/k8ssecret.rs is this file."""

from __future__ import annotations

import base64
import json
import re
from typing import Any

SUFFIXES = (".yaml", ".yml", ".json")
BYTES = b"Secret"
_KIND = re.compile(r"([ \t]*(?:-[ \t]+)?)[\"']?kind[\"']?[ \t]*:[ \t]*[\"']?Secret[\"']?[ \t]*(?:#.*)?")
_ENTRY = re.compile(r"([ \t]*(?:-[ \t]+)?)[\"']?([\w./-]+)[\"']?[ \t]*:(?:[ \t]+(.*))?")
_BLOCK = re.compile(r"[|>][-+0-9]{0,2}")
# A placeholder: the frame of a key with nothing in it. No key, here as in a plain file.
_EMPTY_FRAME = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\s*-----END ")
_LONGEST, _SHORTEST = 1 << 20, 40


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _item(line: str, column: int) -> bool:
    """A list item's first line, whose mapping begins at this column: `- kind: Secret`."""
    at = _indent(line)
    return line[at:at + 2] == "- " and at < column


def _values(lines: list[str]) -> list[tuple[int, str, str]]:
    """(line, key, value) of the `data` of each Secret, by indentation."""
    out: list[tuple[int, str, str]] = []
    for at, line in enumerate(lines):
        m = _KIND.fullmatch(line) if "Secret" in line else None
        if not m:
            continue
        column = len(m.group(1))
        first = at
        while first > 0 and not _item(lines[first], column):
            above = lines[first - 1]
            if above.startswith("---") or above.strip(" \t") and _indent(above) < column and not _item(above, column):
                break
            first -= 1
        last = at + 1
        while last < len(lines) and not lines[last].startswith("---") and (
                not lines[last].strip(" \t") or _indent(lines[last]) >= column):
            last += 1
        n, inside = first, False
        while n < last:
            entry = _ENTRY.fullmatch(lines[n])
            number = n
            n += 1
            if not entry:
                continue
            deep, key, value = len(entry.group(1)), entry.group(2), (entry.group(3) or "").strip(" \t")
            if deep == column:
                inside = key == "data" and (not value or value.startswith("#"))
                continue
            if not inside or deep < column:
                continue
            value = value.removeprefix("!!binary").strip(" \t")
            if _BLOCK.fullmatch(value):
                parts = []
                while n < last and (not lines[n].strip(" \t") or _indent(lines[n]) > deep):
                    parts.append(lines[n].strip(" \t"))
                    n += 1
                value = "".join(parts)
            else:
                value = value.split(" #", 1)[0].strip(" \t\"'")
            out.append((number + 1, key, value))
    return out


def _json_values(text: str, lines: list[str]) -> list[tuple[int, str, str]] | None:
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return None
    out: list[tuple[int, str, str]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            data = node.get("data")
            if node.get("kind") == "Secret" and isinstance(data, dict):
                for key, value in data.items():
                    if isinstance(value, str) and len(value) >= _SHORTEST:
                        out.append((next((i for i, line in enumerate(lines, 1) if value in line), 1), key, value))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(doc)
    return out


def scan(rel_path: str, raw: bytes) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(the keys, what is a key or a store and did not open)."""
    from .certificates import _material, decode_text
    if BYTES not in raw or not rel_path.lower().endswith(SUFFIXES):
        return [], []
    text = decode_text(raw)
    lines = [line.rstrip("\r") for line in text.split("\n")]
    values = _json_values(text, lines) if rel_path.lower().endswith(".json") else None
    keys: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []
    for line, name, value in _values(lines) if values is None else values:
        if not _SHORTEST <= len(value) <= _LONGEST:
            continue
        try:
            inner = base64.b64decode(value, validate=True)
        except ValueError:
            continue
        try:
            found = _material(rel_path, inner)
        except Exception:  # noqa: BLE001 -- never raises: the value is anybody's bytes
            continue
        opened = [fields for _, fields in sorted(found["keys"].items())]
        if found["pkcs12_key"]:
            opened.append(found["pkcs12_key"])
        for fields in opened:
            if fields.get("key_unread") == "body_not_a_key" and _EMPTY_FRAME.search(inner):
                continue
            keys.append({"path": rel_path, "line": line, "type": "private key in a Kubernetes Secret",
                         "name": name[:60],
                         "description": "private key material: a base64 value of a Kubernetes Secret's data (`name`) "
                                        "decodes to a private key; its value is not quoted", **fields})
        for problem in found["problems"]:
            if problem.get("reason") not in ("not_parsed_as_certificate",):
                problems.append({**problem, "line": line})
    return keys, problems
