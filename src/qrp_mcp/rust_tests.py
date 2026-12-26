"""Rust code that is compiled only for tests, by its attributes (ZA-OPRAVYANE row 787).

A test in Rust sits in the file it tests: `#[cfg(test)] mod tests { ... }`. The path says nothing
of it, so every row inside counted as product code. Read from the Rust Reference:

* conditional compilation (reference/conditional-compilation.html): `test` is "enabled when
  compiling the test harness"; `all(...)` holds when every predicate holds, `any(...)` when one
  does, `not(...)` when its own does not. An item is test code where its `cfg` cannot hold without
  `test`: `cfg(test)`, `cfg(all(test, unix))`, `cfg(any(test, all(test, x)))` -- never
  `cfg(any(test, fuzzing))` or `cfg(not(test))`;
* the attribute stands on any item, statement, expression, field, variant or arm, or, as
  `#![cfg(test)]`, on the whole block or file that holds it;
* testing (reference/attributes/testing.html): a function under `#[test]` is compiled in test mode
  only; a macro of the same name in a crate (`#[tokio::test]`) and `#[bench]` make one;
* modules (reference/items/modules.html): `#[cfg(test)] mod tests;` takes the file `tests.rs` or
  `tests/mod.rs` with it.

A line is test code when all the code on it is inside such an item.
"""

from __future__ import annotations

import bisect
import re
from pathlib import Path
from typing import Any

RULE = ("; or, in a .rs file, a line inside an item compiled only for tests (#[cfg(test)] or "
        "another cfg that cannot hold without test, #[test], #[bench]), or a file whose mod "
        "declaration is such an item")

_TOKEN = re.compile(r"""//[^\n]*|/\*|\b(?:b|c)?r(\#*)"|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[^\n][^'\n]*|[^'\\\n])'""")
_COMMENT_EDGE = re.compile(r"/\*|\*/")
_ATTRIBUTE = re.compile(r"#(!?)[ \t\r\n]*\[")
_TEST_ATTRIBUTE = re.compile(r"\s*(?:unsafe\s*\(\s*)?(?:::\s*)?(?:[A-Za-z0-9_]+\s*::\s*)*(?:test|bench)\s*(?:\(|\)|\Z)")
_CFG = re.compile(r"\s*cfg\s*\(")
_ITEM = re.compile(
    r"\s*(?:pub\b(?:\s*\([^()]*\))?\s*)?(?:default\s+|async\s+|unsafe\s+|safe\s+|const\s+(?=unsafe\b|async\b|extern\b|fn\b)|"
    r"extern\s*(?:\"[^\"]*\"\s*)?(?=fn\b|unsafe\b|\{))*"
    r"(use|static|type|let|const|extern\s+crate|mod|fn|impl|struct|enum|union|trait|macro_rules|\{)(?![A-Za-z0-9_])")
_UNTIL_SEMICOLON = frozenset({"use", "static", "type", "let", "const"})
_MODULE = re.compile(r"\bmod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;")
_PREDICATE = re.compile(r"\s*(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*(\(|=)?")


def _blank(token: str) -> str:
    return re.sub(r"[^\n]", " ", token)


def code_of(text: str) -> str:
    """The text with its comments blanked and its strings and characters too, their quotes kept;
    same length, same lines."""
    out, at = [], 0
    while m := _TOKEN.search(text, at):
        start, end = m.span()
        out.append(text[at:start])
        token = m.group(0)
        if token == "/*":                               # block comments nest
            depth = 1
            while depth and (edge := _COMMENT_EDGE.search(text, end)):
                depth += 1 if edge.group(0) == "/*" else -1
                end = edge.end()
            end = len(text) if depth else end
            out.append(_blank(text[start:end]))
        elif token.startswith("//"):
            out.append(_blank(token))
        else:
            if m.group(1) is not None:                  # a raw string ends at its own hashes
                close = text.find('"' + m.group(1), end)
                end = len(text) if close < 0 else close + 1 + len(m.group(1))
            inside = _blank(text[start:end])
            out.append('"' + inside[1:-1] + '"' if len(inside) > 1 else inside)
        at = end
    return "".join(out) + text[at:]


def _closes(code: str, opener: int) -> int:
    """The position of the bracket that closes this one, or the end."""
    depth = 0
    for i in range(opener, len(code)):
        if code[i] in "([{":
            depth += 1
        elif code[i] in ")]}":
            depth -= 1
            if depth == 0:
                return i
    return len(code)


def _parts(text: str) -> list[str]:
    parts, depth, at = [], 0, 0
    for i, c in enumerate(text):
        depth += (c == "(") - (c == ")")
        if c == "," and depth == 0:
            parts.append(text[at:i])
            at = i + 1
    parts.append(text[at:])
    return [p for p in parts if p.strip()]


def needs_test(predicate: str, when: bool = True) -> bool:
    """Whether the predicate can be `when` only if `test` is set."""
    m = _PREDICATE.match(predicate)
    if m is None:
        return False
    name, then = m.group(1), m.group(2)
    if then != "(":
        return name == "test" and then is None and when
    inner = _parts(predicate[m.end():_closes(predicate, m.end() - 1)])
    if name == "not":
        return len(inner) == 1 and needs_test(inner[0], not when)
    if name not in ("all", "any") or not inner:
        return False
    # all() true and any() false bind every part; the other two leave open which.
    return (any if (name == "all") == when else all)(needs_test(p, when) for p in inner)


def _is_test(attribute: str) -> bool:
    m = _CFG.match(attribute)
    if m:
        return needs_test(attribute[m.end():_closes(attribute, m.end() - 1)])
    return bool(_TEST_ATTRIBUTE.match(attribute))


def _item_end(code: str, at: int) -> int:
    """The end of the item that starts here: its `;`, its closing brace, or, for a field, a
    variant or an arm, its comma."""
    m = _ITEM.match(code, at)
    kind = m.group(1) if m else ""
    i = at
    while i < len(code):
        c = code[i]
        if c in "([{":
            i = _closes(code, i)
            if c == "{" and kind not in _UNTIL_SEMICOLON and not kind.startswith("extern"):
                return min(i + 1, len(code))
        elif c in ")]}":
            return i
        elif c == ";" or (c == "," and not kind):
            return i + 1
        i += 1
    return len(code)


def test_spans(code: str) -> list[tuple[int, int]]:
    """The spans of the code that only a test build compiles, in order, not overlapping."""
    spans: list[tuple[int, int]] = []
    at = 0
    first: int | None = None                    # the first attribute on the item read
    test = False
    while m := _ATTRIBUTE.search(code, at):
        if first is not None and code[at:m.start()].strip():
            first, test = None, False
        close = _closes(code, m.end() - 1)
        found = _is_test(code[m.end():close])
        at = min(close + 1, len(code))
        if m.group(1):
            if found:                           # `#![cfg(test)]`: the block that holds it
                depth, start = 0, m.start()
                while start > 0 and depth >= 0:
                    start -= 1
                    depth += (code[start] in ")]}") - (code[start] in "([{")
                begin = 0 if depth >= 0 else start
                end = _closes(code, start) if depth < 0 else len(code)
                spans.append((begin, end))
                at = max(at, end)
            continue
        first = m.start() if first is None else first
        test = test or found
        if test and not _ATTRIBUTE.match(code[at:].lstrip()[:200]):
            end = _item_end(code, at)
            spans.append((first, end))
            at, first, test = max(at, end), None, False
    return spans


class _File:
    def __init__(self, text: str):
        self.code = code_of(text)
        self.spans = test_spans(self.code)
        self.starts = [0] + [m.end() for m in re.finditer("\n", self.code)]

    def test_line(self, line: int) -> bool:
        """Whether all the code on this line (from 1) is test code; a line of comments alone goes
        with the item around it."""
        if not self.spans or not 0 < line <= len(self.starts):
            return False
        start = self.starts[line - 1]
        end = self.starts[line] - 1 if line < len(self.starts) else len(self.code)
        inside = False
        for a, b in self.spans:
            if a < max(end, start + 1) and b > start:
                inside = True
                if self.code[start:max(a, start)].strip():
                    return False
                start = min(b, end)
        return inside and not self.code[start:end].strip()

    def test_module(self, name: str) -> bool:
        return any(m.group(1) == name and any(a <= m.start() < b for a, b in self.spans)
                   for m in _MODULE.finditer(self.code))

    def module(self, name: str) -> bool:
        return any(m.group(1) == name for m in _MODULE.finditer(self.code))


class RustTests:
    """Which lines of the .rs files read are test code by their attributes."""

    def __init__(self, root: Path, files_read: Any):
        self.root = root
        self.read = {p for p in files_read if p.endswith(".rs")}
        self._files: dict[str, _File | None] = {}
        self._whole: dict[str, bool] = {}

    def _file(self, rel: str) -> _File | None:
        if rel not in self._files:
            try:
                text = (self.root / rel).read_bytes().decode("utf-8", "replace")
            except OSError:
                self._files[rel] = None
            else:
                self._files[rel] = _File(text)
        return self._files[rel]

    def whole(self, rel: str) -> bool:
        """Whether the `mod name;` that brings this file in is a test item, or stands in a file
        that is itself one."""
        if rel in self._whole:
            return self._whole[rel]
        self._whole[rel] = False                        # a module that names itself: no
        parts = rel[:-3].split("/")
        if parts[-1] == "mod":
            parts.pop()
        if not parts or parts[-1] in ("lib", "main"):
            return False
        *folder, name = parts
        near = "/".join(folder)
        parents = [f"{near}/{n}.rs" if near else f"{n}.rs" for n in ("mod", "lib", "main")]
        if near:
            parents.append(near + ".rs")
        for parent in parents:
            if parent == rel or parent not in self.read or (f := self._file(parent)) is None:
                continue
            if f.test_module(name) or (f.module(name) and self.whole(parent)):
                self._whole[rel] = True
                break
        return self._whole[rel]

    def covers(self, rel: str, line: Any) -> bool:
        if rel not in self.read:
            return False
        if self.whole(rel):
            return True
        f = self._file(rel)
        return f is not None and isinstance(line, int) and f.test_line(line)

    def mark(self, rows: Any) -> None:
        """Set `in_test_code` on the rows that say they are not in test code and are."""
        for row in rows:
            if row.get("in_test_code") is False and self.covers(str(row.get("path")), row.get("line")):
                row["in_test_code"] = True
