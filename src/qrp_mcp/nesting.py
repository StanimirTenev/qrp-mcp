"""How deeply a JSON or a property list may nest and still be decoded (S5).

A 60 KB JSON of 30,000 nested arrays, or a 15 KB plist of 1,000, ended the Python scan with a
RecursionError and no result; 50,000 levels of a plist overflowed the Rust engine's stack. Both
engines decode what nests up to LIMIT, which is what the Rust engine's JSON reader takes. A file
that nests deeper is named as not decoded, its lines are read by the line rules as before, and the
scan goes on.
"""
from __future__ import annotations

import itertools
import json
import re
from typing import Any

LIMIT = 127
# A string that nothing closes runs to the end.
_STRING = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\Z)', re.DOTALL)
_STEP = bytes.maketrans(b"[{]}", b"\x01\x01\xff\xff")
_NOT_A_BRACKET = bytes(b for b in range(256) if b not in b"[{]}")


def too_deep(text: str) -> bool:
    """Whether the brackets of a JSON text, those in its strings aside, nest past LIMIT."""
    if text.count("[") + text.count("{") <= LIMIT:
        return False
    steps = _STRING.sub(b"", text.encode("utf-8", "surrogatepass")).translate(None, _NOT_A_BRACKET)
    return max(itertools.accumulate(memoryview(steps.translate(_STEP)).cast("b")), default=0) > LIMIT


# How a JSON text of more than one level begins; not `[section]`, `[[bin]]` or `{{ .Values.a }}`.
_JSON = re.compile(r"[\ufeff \t\r\n]*(?:\[[\[ \t\r\n]*[\]{\"0-9-]|\{[ \t\r\n]*[\"}])")


def json_too_deep(text: str) -> bool:
    """Whether a file whatever its name is a JSON text that nests past LIMIT."""
    return _JSON.match(text) is not None and too_deep(text)


def loads(text: str) -> Any:
    """json.loads for the text of a scanned file; ValueError where it nests past LIMIT."""
    if too_deep(text):
        raise ValueError(f"nested more than {LIMIT} deep")
    return json.loads(text)
