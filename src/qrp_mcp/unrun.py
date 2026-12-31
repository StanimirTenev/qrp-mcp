"""Two places where a row said `use` and the file itself shows that the library is not reached there (W29, row 1165). `scan` asks
after `lowered`, and once more for the hash and cipher section. It only lowers; every row stays where it was.

* `cannot_run`: the body of `if False:` and `while False:` (and of 0), and what stands behind `return`, `raise`, `throw`, `break` or
  `continue` in the same block. Behind a jump the languages whose statements end in `;` are read, and Python; there a label, a
  `case`, a line of the preprocessor, and a function or a type (JavaScript lifts it out of the block) end the reading.
* `bound_again` (Python): a call of a name that is not the library's any more: a parameter (`def f(sha1, d): return sha1(d)`), or a
  name that is given another function before the call (`md5 = my_function`). A value that names the family, comes from an import or
  is made by a call settles nothing, and neither does a binding under a condition.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable
from typing import Any, NamedTuple

from . import pathname
from .declared import JS, _File
from .notuse import _LABEL_CODE, _hits
from .symuse import _call_end
from .unseen import _count

_SEMICOLONS = frozenset({".java", ".cs", ".php", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"}) | JS
_NEVER_PY = re.compile(r"(?:if|elif|while)(?:[ \t]*\([ \t]*(?:False|0)[ \t]*\)|[ \t]+(?:False|0))[ \t]*:")
_JUMP_PY = re.compile(r"(?:return|raise|break|continue)(?![A-Za-z0-9_])")
_NEVER = re.compile(r"(?<![A-Za-z0-9_.$#])(if|while)(?:[ \t]*\([ \t]*(?:false|0)[ \t]*\)|[ \t]+false)[ \t\r\n]*\{")
_JUMP = re.compile(r"(?<![A-Za-z0-9_.$])(?:return|throw|break|continue)(?![A-Za-z0-9_$])")
# What can be reached from elsewhere: a label, a `case`, a line of the preprocessor, a function or a type.
_REACHED = re.compile(r"(?m)(?<![A-Za-z0-9_$.])(?:case|default|function|fn|class|struct|impl|interface|enum|mod)(?![A-Za-z0-9_$])|^[ \t]*#"
                      r"|(?:^|[;{}])[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*:(?!:)")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DOTTED = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
_DEF = re.compile(r"(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(")
_CLASS = re.compile(r"class(?![A-Za-z0-9_])")
_GIVES = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=()\n]*)?=(?!=)[ \t]*")
_WALRUS = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*:=")
_IMPORTS = re.compile(r"(?:from|import)(?![A-Za-z0-9_])")
_BINDS = re.compile(r"(?:for|with|global|nonlocal|except|del|async)(?![A-Za-z0-9_])")
_MOST = 20000


class _Statement(NamedTuple):
    start: int
    end: int
    column: int
    owner: int                  # the statement of the function or the class it stands in, or -1


def _statements(f: _File) -> list[_Statement]:
    """Python's statements, a line or several that belong together."""
    out: list[_Statement] = []
    bare, depth, open_, holds = f.bare, 0, False, []
    inside = [a for a, _ in f.strings]
    for n, start in enumerate(f.starts):
        end = f.starts[n + 1] - 1 if n + 1 < len(f.starts) else len(bare)
        line = bare[start:end]
        at = bisect.bisect_left(inside, start) - 1
        if out and (depth > 0 or open_ or at >= 0 and f.strings[at][1] > start):
            out[-1] = out[-1]._replace(end=end)
        elif line.strip(" \t\r\f"):
            column = 0
            for c in line:
                if c not in " \t\f":
                    break
                column = column // 8 * 8 + 8 if c == "\t" else column + 1
            first = start + len(line) - len(line.lstrip(" \t\f"))
            while holds and out[holds[-1]].column >= column:
                holds.pop()
            out.append(_Statement(first, end, column, holds[-1] if holds else -1))
            if _DEF.match(bare, first) or _CLASS.match(bare, first):
                holds.append(len(out) - 1)
        else:
            continue
        depth = max(0, depth + sum(line.count(c) for c in "([{") - sum(line.count(c) for c in ")]}"))
        open_ = line.rstrip("\r").endswith("\\")
    return out


def _never_python(f: _File, all_: list[_Statement]) -> list[tuple[int, int]]:
    out, n = [], 0
    while n < len(all_):
        s = all_[n]
        never = _NEVER_PY.match(f.bare, s.start, s.end)
        if never and f.bare[never.end():s.end].strip(" \t\r\n"):
            out.append((never.end(), s.end))                            # if False: md5(x)
        elif never or _JUMP_PY.match(f.bare, s.start, s.end):
            last = n + 1
            while last < len(all_) and (all_[last].column > s.column or not never and all_[last].column == s.column):
                last += 1
            if last > n + 1:
                out.append((all_[n + 1].start, all_[last - 1].end))
                n = last - 1
        n += 1
    return out


def _never_braces(f: _File, ext: str) -> list[tuple[int, int]]:
    bare, out = f.bare, []
    closers: dict[int, int] = {}
    around: dict[int, int] = {}
    stack: list[int] = []
    places = f.brackets()[0]
    for i in places:
        if bare[i] in "([{":
            around[i] = stack[-1] if stack else -1
            stack.append(i)
        elif stack:
            closers[stack.pop()] = i
    for m in _NEVER.finditer(bare):
        brace, before = m.end() - 1, bare[:m.start()].rstrip(" \t\r\n")[-1:] if m[1] == "while" else ""
        close = closers.get(brace)
        if close is not None and before != "}" and not _REACHED.search(bare[brace + 1:close]):
            out.append((brace + 1, close))
    if ext not in _SEMICOLONS:
        return out
    for m in _JUMP.finditer(bare):
        at = m.start() - 1
        while at >= 0 and bare[at] in " \t\r\n":
            at -= 1
        if at < 0 or bare[at] not in ";{}":
            continue
        n, depth, end = bisect.bisect_left(places, m.end()), 0, -1
        i = m.end()
        while i < len(bare):                                            # to the `;` that ends the statement
            stop = places[n] if n < len(places) else len(bare)
            semi = bare.find(";", i, stop) if not depth else -1
            if semi >= 0:
                end = semi
                break
            if stop == len(bare):
                break
            depth += 1 if bare[stop] in "([{" else -1
            if depth < 0:
                break
            i, n = stop + 1, n + 1
        if end < 0:
            continue
        depth = 0
        while n < len(places) and depth >= 0:                           # to the brace that closes the block
            depth += 1 if bare[places[n]] in "([{" else -1
            n += 1
        if depth >= 0 or bare[places[n - 1]] != "}":
            continue
        reached = _REACHED.search(bare[end + 1:places[n - 1]])
        stop = end + 1 + reached.start() if reached else places[n - 1]
        if bare[end + 1:stop].strip(" \t\r\n"):
            out.append((end + 1, stop))
    return sorted(out)


class _Names:
    """What the names of a Python file are bound to, statement by statement."""

    def __init__(self, f: _File, all_: list[_Statement]):
        self.f, self.all, self.low = f, all_, f.text.lower()
        self.starts = [s.start for s in all_]
        self.imported: set[str] = set()
        self.bound: dict[tuple[int, str], list[tuple[int, str]]] = {}   # (the function or -1, a name) -> (statement, kind)
        for n, s in enumerate(all_):
            text = f.bare[s.start:s.end]
            if (d := _DEF.match(text)):
                self._bind(s.owner, d[1], n, "def")
            elif (g := _GIVES.match(text)):
                self._bind(s.owner, g[1], n, "value")
                for more in _GIVES.finditer(text, g.end()):             # a = b = c
                    self._bind(s.owner, more[1], n, "more")
            elif _IMPORTS.match(text):
                names = _NAME.findall(text)
                self.imported.update(names)
                for name in names:
                    self._bind(s.owner, name, n, "import")
            else:                                                       # a, b = ...; for a in ...: not followed
                head = text.split(":", 1)[0] if _BINDS.match(text) or _CLASS.match(text) else text.split("=", 1)[0] if "=" in text else ""
                if head and ("(" not in head or head[0] == "(" or _BINDS.match(text)):
                    for name in _NAME.findall(head):
                        self._bind(s.owner, name, n, "more")
            for w in _WALRUS.finditer(text):
                self._bind(s.owner, w[1], n, "more")

    def _bind(self, owner: int, name: str, n: int, kind: str) -> None:
        self.bound.setdefault((owner, name), []).append((n, kind))

    def _family(self, start: int, end: int, family: str) -> bool:
        return bool(_hits(self.f.text, self.low, start, end, family))

    def another(self, name: str, at: int, family: str, called: bool) -> bool:
        """Whether `name`, read at `at`, is certainly another function than the library's. `called`: the call is of the name
        itself, not of a member."""
        here = bisect.bisect_right(self.starts, at) - 1
        if here < 0:
            return False
        owner = self.all[here].owner
        if _DEF.match(self.f.bare, self.all[here].start) and _call_end(self.f.bare, self.f.bare.index("(", self.all[here].start)) <= at:
            owner = here                                                # def f(sha1, d): return sha1(d)
        later = False
        while True:
            is_function = owner >= 0 and _DEF.match(self.f.bare, self.all[owner].start) is not None
            if owner < 0 or is_function:
                found = self.bound.get((owner, name), [])
                if is_function:
                    given = self._parameter(owner, name)
                    if given is not None:
                        return called and not found and not self._family(*given, family) and not self._takes(given)
                if found:
                    return self._given(found, here, owner, family, later)
            if owner < 0:
                return False
            later, owner = later or is_function, self.all[owner].owner

    def _parameter(self, owner: int, name: str) -> tuple[int, int] | None:
        """Where the default of this parameter stands (empty where it has none), or None where the function has no such one."""
        bare = self.f.bare
        at = i = bare.index("(", self.all[owner].start) + 1
        depth = 0
        while i <= self.all[owner].end and i < len(bare):
            c = bare[i]
            if not depth and c in ",)":
                m = _NAME.search(bare, at, i)
                if m and m[0] == name:
                    equals = bare.find("=", m.end(), i)
                    return (equals + 1, i) if equals >= 0 else (i, i)
                at = i + 1
                if c == ")":
                    return None
            depth += (c in "([{") - (c in ")]}")
            i += 1
        return None

    def _takes(self, span: tuple[int, int]) -> bool:
        """Whether the default of a parameter is something that may be the library's: a name of an import, a call."""
        text = self.f.bare[span[0]:span[1]]
        return "(" in text or any(w in self.imported for w in _NAME.findall(text))

    def _given(self, found: list[tuple[int, str]], here: int, owner: int, family: str, later: bool) -> bool:
        """Whether the last binding before the call gives the name another function. Where the call runs later than its scope
        (`later`), a binding behind it counts too."""
        seen = [x for x in found if later or x[0] < here]
        last = max((n for n, kind in seen if kind == "value" and self.all[n].column == self._column(owner)), default=-1)
        if last < 0 or any(n > last for n, _ in seen):
            return False
        s = self.all[last]
        m = _GIVES.match(self.f.bare, s.start, s.end)
        start, end = m.end(), s.end                                     # type: ignore[union-attr]
        value = self.f.bare[start:end].strip(" \t\r\n")
        if self._family(start, end, family):
            return False
        if value.startswith("lambda"):
            return not any(w in self.imported for w in _NAME.findall(value))
        if not _DOTTED.fullmatch(value) or value in ("None", "True", "False"):
            return False
        head = value.split(".")[0]
        if head in self.imported:
            return False
        for (_, name), places in self.bound.items():
            if name == head:
                for n, kind in places:                                  # a function of the file that does not name the family
                    if kind != "def" or self._family(self.all[n].start, self._ends(n), family):
                        return False
        return True

    def _column(self, owner: int) -> int:
        if owner < 0:
            return 0
        return self.all[owner + 1].column if owner + 1 < len(self.all) else -1

    def _ends(self, n: int) -> int:
        last = n + 1
        while last < len(self.all) and self.all[last].column > self.all[n].column:
            last += 1
        return self.all[last - 1].end


class _Reader:
    """One file: where it cannot run, and which names are not the library's."""

    def __init__(self, text: str, ext: str):
        self.f = f = _File(text, ext)
        self.low, self.names = f.text.lower(), None
        if ext == ".py":
            all_ = _statements(f)
            self.dead = _never_python(f, all_)
            self.names = _Names(f, all_)
        else:
            self.dead = _never_braces(f, ext)

    def _is_dead(self, at: int) -> bool:
        return any(a <= at < b for a, b in self.dead)

    def says(self, line: int, family: str) -> str:
        if not 0 <= line < len(self.f.starts) or not self.dead and self.names is None:
            return ""
        start, end = self.f.span(line)
        hits = [h if h >= 0 else -1 - h for h in _hits(self.f.text, self.low, start, end, family)]
        text = self.f.bare[start:end]
        if self.dead:
            places = hits or [start + len(text) - len(text.lstrip(" \t\r\f"))]
            if all(self._is_dead(h) for h in places):
                return "cannot_run"
        if self.names and hits and all(self._is_another(h, family) for h in hits):
            return "bound_again"
        return ""

    def _is_another(self, at: int, family: str) -> bool:
        bare = self.f.bare
        start = end = at
        while start > 0 and (bare[start - 1].isalnum() or bare[start - 1] in "_."):
            start -= 1
        while end < len(bare) and (bare[end].isalnum() or bare[end] in "_."):
            end += 1
        name = bare[start:end]
        if not _DOTTED.fullmatch(name) or bare[end:end + 1] != "(" or bare[max(0, start - 4):start] == "def ":
            return False
        head, dot, _ = name.partition(".")
        return (not dot or head in self.names.imported) and self.names.another(head, start, family, not dot)     # type: ignore[union-attr]


def label(evidence: dict[str, list[dict[str, Any]]], counts: dict[str, Any], lines_of: Callable[[str], list[str] | None]) -> None:
    files: dict[str, _Reader | None] = {}
    changed = False
    for items in evidence.values():
        for row in items:
            if not isinstance(row, dict) or row.get("use") not in ("use", "not_established") or not isinstance(row.get("line"), int) or "path" not in row:
                continue
            path = row["path"]
            if path not in files:
                ext = pathname.suffix(path).lower()
                lines = lines_of(path) if ext in _LABEL_CODE and ext not in (".rb", ".rake") else None
                files[path] = _Reader("\n".join(lines), ext) if lines and max(map(len, lines)) <= _MOST else None
            reader = files[path]
            said = reader.says(row["line"] - 1, str(row.get("algorithm") or "")) if reader else ""
            if said:
                row["use"], row["use_reason"] = "mention", said
                row.pop("use_shown_by", None)
                changed = True
    if changed:
        _count(evidence, counts)
