"""A file name's suffix and stem, by one rule that does not depend on the interpreter.

`pathlib.PurePath.suffix` changed in Python 3.14: `dsset-example.com.` has the suffix `.` there
and none in 3.12, and `..x` has none there and `.x` in 3.12. The scan's output followed the
interpreter that ran it (found by the Rust port, round 4, 23.12.2026). This is the rule every
caller uses instead, as Python 3.12 has it (and qrpscan's `claim::suffix`): the suffix runs from
the last dot of the final component, when that dot is neither its first nor its last character;
the stem is the rest.
"""
from __future__ import annotations

from pathlib import PurePath


def suffix(path: object) -> str:
    """`PurePath(path).suffix` as Python 3.12 gives it, on every interpreter."""
    name = PurePath(path).name  # type: ignore[arg-type]
    i = name.rfind(".")
    return name[i:] if 0 < i < len(name) - 1 else ""


def stem(path: object) -> str:
    """`PurePath(path).stem` as Python 3.12 gives it, on every interpreter."""
    name = PurePath(path).name  # type: ignore[arg-type]
    i = name.rfind(".")
    return name[:i] if 0 < i < len(name) - 1 else name
