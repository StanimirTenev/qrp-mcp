"""Blocks between a BEGIN and an END marker, in one pass over the text.

`finditer` of `BEGIN (label)(.*?)END \\1` reads to the end of the text from every BEGIN that has no
END: a file of N such lines cost N times its size (row 1037: 165 KB of `-----BEGIN CERTIFICATE-----`
took 21 s, 660 KB over 300 s). Here the END markers are listed once, and the block's pattern is
tried only at a BEGIN whose END is there.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable, Iterator
from typing import Any


def closed(block: re.Pattern, begin: re.Pattern, end: re.Pattern, text: Any) -> Iterator[re.Match]:
    """What `block.finditer(text)` gives. `begin` and `end` are lookaheads (so that markers sharing
    their dashes are both seen) with the label in the group `label`, `begin`'s whole marker in
    `marker`."""
    last = {m["label"]: m.start() for m in end.finditer(text)}
    at = 0
    for opened in begin.finditer(text) if last else ():
        if opened.start() < at or last.get(opened["label"], -1) < opened.end("marker"):
            continue
        found = block.match(text, opened.start())
        if found:
            yield found
            at = found.end()


def line_finder(text: Any) -> Callable[[int], int]:
    """`text.count("\\n", 0, at) + 1`, without counting from the start for every block."""
    breaks: list[int] | None = None

    def line(at: int) -> int:
        nonlocal breaks
        if breaks is None:
            breaks = [m.start() for m in re.finditer("\n" if isinstance(text, str) else b"\n", text)]
        return bisect_left(breaks, at) + 1
    return line
