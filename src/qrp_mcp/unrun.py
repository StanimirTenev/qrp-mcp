"""Two places where a row said `use` and the file itself shows that the library is not reached there (W29, row 1165). `scan` asks
after `lowered`, and once more for the hash and cipher section. It only lowers; every row stays where it was.

* `cannot_run`: the body of `if False:` and `while False:` (and of 0), and what stands behind `return`, `raise`, `throw`, `break` or
  `continue` in the same block. Behind a jump only Python, C#, Rust and PHP are read, and only as far as the statements are understood
  (`_Blocks`). In the others only `if (false) {` and `while (false) {` are: in JavaScript a line may or may not end a statement, in C
  a macro may hide a label or a brace, and a Java compiler refuses such code. Ruby and the shells are not read.
  Nothing is said of a file whose brackets do not pair, or that is a template or a page (`_uncertain`).
* `bound_again` (Python): a call of a name that is not the library's any more: one that is given another function before the call
  (`md5 = my_function`). A value that names the family, comes from an import, a parameter or an attribute (`self.impl`) or is made by
  a call settles nothing, and neither does a binding under a condition, one that stands behind the function with the call (the call
  may have run before it), or any in a file with `from x import *`.
* A parameter with the name of the library's function (`def f(md5, d): return md5(d)`) may be given it: `not_established`.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable
from typing import Any, NamedTuple

from . import literals, pathname
from .declared import JS, _File
from .notuse import _LABEL_CODE, _hits
from .symuse import _call_end
from .unseen import _count

_SEMICOLONS = frozenset({".cs", ".php", ".rs"})                         # where what stands behind a jump is read
# A template of another program, a merge not finished, a script of a page in a literal: lines of more than one program.
_TWO_PROGRAMS = re.compile(r"(?m)\{%|<%|\{\{#|<script|^<{7} ")
_NEVER_PY = re.compile(r"(?:if|elif|while)(?:[ \t]*\([ \t]*(?:False|0)[ \t]*\)|[ \t]+(?:False|0))[ \t]*:")
_JUMP_PY = re.compile(r"(?:return|raise|break|continue)(?![A-Za-z0-9_])")
_NEVER = re.compile(r"(?<![A-Za-z0-9_.$#])(if|while)(?:[ \t]*\([ \t]*(?:false|0)[ \t]*\)|[ \t]+false)[ \t\r\n]*\{")
_JUMP = re.compile(r"(?<![A-Za-z0-9_.$])(?:return|throw|break|continue)(?![A-Za-z0-9_$])")
# What can be reached from elsewhere, or is lifted out of its block: a `case`, a label, a line of the preprocessor, a function or
# a type; Rust's items; the words PHP closes a block with that has no braces. By the languages' references:
# C 6.8.1, C++ [stmt.label], C# 13.5 and 13.6.4 (local functions), ECMAScript 14.13 and 8.2 (hoisting), Rust Reference "Items"
# (a macro may make one), PHP manual "Alternative syntax for control structures", "goto" and "Functions".
_REACHED = re.compile(r"(?m)(?<![A-Za-z0-9_$.])(?:case|default|function|fn|class|struct|impl|interface|enum|mod|trait|union|record|namespace"
                      r"|template)(?![A-Za-z0-9_$])|^[ \t]*#")
_LABEL = re.compile(r"(?m)(?:^|[;{}])[ \t]*([A-Za-z_$][A-Za-z0-9_$]*)[ \t\r\n]*:(?!:)")
_REACHED_IN = {
    ".rs": re.compile(r"(?<![A-Za-z0-9_$.])(?:const|static|use|type|macro_rules|extern|pub)(?![A-Za-z0-9_$])|[A-Za-z0-9_][ \t]*![ \t\r\n]*[(\[{]"),
    ".php": re.compile(r"(?i)(?<![A-Za-z0-9_$>])(?:case|default|function|class|interface|trait|enum|else|elseif|endif|endwhile|endfor|endforeach|endswitch"
                       r"|enddeclare)(?![A-Za-z0-9_$])|\?>"),
}
_PAGE = re.compile(r"\?>[ \t\r\n]*[^ \t\r\n]")
_C = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"})
_MAY_HIDE = re.compile(r"(?m)(?<![A-Za-z0-9_])[A-Z][A-Z0-9_]+[ \t]*(?:\([^()\n]*\)[ \t]*)?(?:[:;]|\r?$)")     # a macro of C alone: `CASE_ALL;`
_DIRECTIVE = re.compile(r"(?m)^[ \t]*#(?:\\\r?\n|[^\n])*")
_INK = re.compile(r"[^\n]")
_BRACKET = re.compile(r"[()\[\]{}]")
_WORD = re.compile(r"[A-Za-z0-9_$]+")
_HEADS = frozenset("if while for foreach switch catch using lock fixed synchronized match with elseif".split())
_BARE_HEADS = frozenset("else do try finally unsafe checked unchecked loop".split())
_CARRIES_ON = frozenset("instanceof in as is and or xor".split())
_VALUE = frozenset(("=", ",", "(", ":", "?", "|", "&", "return", "throw"))     # a `{` behind it begins a value
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DOTTED = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
_DEF = re.compile(r"(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(")
_CLASS = re.compile(r"class(?![A-Za-z0-9_])")
_GIVES = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=()\n]*)?=(?!=)[ \t]*")
_ELSEWHERE = re.compile(r"(?:global|nonlocal)(?![A-Za-z0-9_])")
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


class _Blocks:
    """The brackets of a file in a language with braces, and the places in it that may be reached from elsewhere."""

    def __init__(self, bare: str, ext: str):
        self.bare, self.rust = bare, ext == ".rs"
        self.places = [m.start() for m in _BRACKET.finditer(bare)]
        self.around: list[int] = []                                     # behind each of them, the bracket open there, or -1
        self.closers: dict[int, int] = {}
        self.paired = True                                              # a literal read wrongly leaves a bracket without its other
        stack: list[int] = []
        for i in self.places:
            if bare[i] in "([{":
                stack.append(i)
            elif stack and bare[stack[-1]] + bare[i] in ("()", "[]", "{}"):
                self.closers[stack.pop()] = i
            else:
                self.paired = False
                return
            self.around.append(stack[-1] if stack else -1)
        self.paired = not stack
        self.reached = sorted([m.start(1) for m in _LABEL.finditer(bare)]
                              + [m.start() for p in (_REACHED, _REACHED_IN.get(ext)) if p for m in p.finditer(bare)])

    def block(self, at: int) -> int:
        """Where the block around this place closes, or -1."""
        n = bisect.bisect_left(self.places, at) - 1
        opener = self.around[n] if n >= 0 else -1
        return self.closers.get(opener, -1) if opener >= 0 and self.bare[opener] == "{" else -1

    def until(self, start: int, end: int) -> int:
        """The first place from `start` on that may be reached from elsewhere, or `end`."""
        n = bisect.bisect_left(self.reached, start)
        return min(end, self.reached[n]) if n < len(self.reached) else end

    def next(self, at: int) -> int:
        while at < len(self.bare) and self.bare[at] in " \t\r\n":
            at += 1
        return at

    def statement(self, start: int, end: int) -> int:
        """Behind the statement that begins at `start`, or -1 where it is none of those this reads: what ends in `;`, and a
        block, alone or of `if`, `for`, `try` and the like. A name with parameters and a body is a function that may be called
        from above: -1."""
        bare, i, asked = self.bare, start, 0
        before = callee = first = second = ""                           # `before`: the word or the sign in front; `callee`: of its `)`
        while i < end:
            c = bare[i]
            if c in " \t\r\n":
                i += 1
                continue
            m = _WORD.match(bare, i)
            if m:
                word = m[0]
                if before == ")" and callee and callee not in _HEADS and word not in _CARRIES_ON:
                    return -1
                if not before:
                    first = word
                elif before == first and not second:
                    second = word
                i, before = m.end(), word
            elif c in "([{":
                close = self.closers.get(i, end)
                if close >= end:
                    return -1
                if c == "{":
                    if not before or before == first and first in _BARE_HEADS or first in _HEADS or first == "else" and second == "if":
                        return close + 1
                    if before not in _VALUE:
                        return -1
                callee = before if c == "(" and _WORD.match(before) else ""
                i, before = close + 1, bare[close]
            elif c == ";":
                return i + 1
            elif c in ")]}":
                return -1
            elif c == '"':
                shut = bare.find('"', i + 1, end)
                i, before = (shut if shut >= 0 else i) + 1, c
            elif bare.startswith("=>", i):
                return -1
            elif bare.startswith("::", i):
                i, before = i + 2, "::"
            else:
                if c == "?":
                    asked += 1
                elif c == ":":
                    if not asked and first != "let":                    # `let x: T = f();`
                        return -1
                    asked = max(0, asked - 1)
                i, before = i + 1, c
        return end if self.rust else -1                                 # its last statement needs no `;`


def _uncertain(text: str, ext: str) -> bool:
    """Whether the brackets and lines of this file may be something else than they look."""
    return bool(_TWO_PROGRAMS.search(text) or ext in JS and ("</" in text or "/>" in text)          # the text of JSX
                or ext == ".inc" and "<?" in text or literals.knows(ext) and not literals.certain(text, ext))


def _never_braces(f: _File, ext: str) -> list[tuple[int, int]]:
    """Where a file cannot run. Behind a jump only what is understood is said to be dead: from the first statement `_Blocks`
    does not read, or that may be reached from elsewhere, everything is code again."""
    bare = literals.bare(f.text, ext)
    if ext == ".php" and _PAGE.search(bare):
        return []                                                       # a page of HTML between the code: its quotes and braces are text
    if ext in _C or ext == ".cs":
        bare = _DIRECTIVE.sub(lambda m: "#" + _INK.sub(" ", m[0][1:]), bare)
    b, out = _Blocks(bare, ext), []
    if not b.paired:
        return []
    for m in _NEVER.finditer(bare):
        brace, i = m.end() - 1, m.start() - 1
        while i >= 0 and bare[i] in " \t\r\n":
            i -= 1
        close = b.closers.get(brace)
        if close is not None and not (m[1] == "while" and i >= 0 and bare[i] == "}") and b.until(brace + 1, close) == close \
                and not (ext in _C and _MAY_HIDE.search(bare, brace + 1, close)):
            out.append((brace + 1, close))
    dead_to = -1
    for m in _JUMP.finditer(bare) if ext in _SEMICOLONS else ():
        i = m.start() - 1
        while i >= 0 and bare[i] in " \t\r\n":
            i -= 1
        if m.start() < dead_to or i < 0 or bare[i] not in ";{}" or bare[b.next(m.end()):b.next(m.end()) + 1] in ("=", ":", ".", ","):
            continue
        close = b.block(m.start())
        end = b.statement(m.start(), close)
        if end < 0:
            continue
        stop, i = b.until(end, close), b.next(end)
        while i < stop:
            behind = b.statement(i, stop)
            if behind < 0:
                break
            i = b.next(behind)
        dead_to = min(i, stop)
        if b.next(end) < dead_to:
            out.append((end, dead_to))
    return _together(out)


def _together(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if out and start <= out[-1][1]:
            out[-1] = out[-1][0], max(end, out[-1][1])
        else:
            out.append((start, end))
    return out


class _Names:
    """What the names of a Python file are bound to, statement by statement."""

    def __init__(self, f: _File, all_: list[_Statement]):
        self.f, self.all, self.low = f, all_, f.text.lower()
        self.starts = [s.start for s in all_]
        self.imported: set[str] = set()
        self.moved: set[str] = set()                                    # named by a `global` or `nonlocal`: bound from elsewhere too
        self.stars = False
        self.heads: set[str] | None = None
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
                self.stars = self.stars or "*" in text
                for name in names:
                    self._bind(s.owner, name, n, "import")
            else:                                                       # a, b = ...; for a in ...: not followed
                if _ELSEWHERE.match(text):
                    self.moved.update(_NAME.findall(text))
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

    def another(self, name: str, at: int, family: str, called: bool) -> str:
        """`bound_again` where `name`, read at `at`, is certainly another function than the library's, `open` where it is a
        parameter, else "". `called`: the call is of the name itself, not of a member."""
        here = bisect.bisect_right(self.starts, at) - 1
        if here < 0:
            return ""
        owner = self.all[here].owner
        if _DEF.match(self.f.bare, self.all[here].start) and _call_end(self.f.bare, self.f.bare.index("(", self.all[here].start)) <= at:
            owner = here                                                # def f(sha1, d): return sha1(d)
        before = here                                                   # a binding counts only in front of the function the call is in
        while True:
            is_function = owner >= 0 and _DEF.match(self.f.bare, self.all[owner].start) is not None
            if owner < 0 or is_function:
                found = self.bound.get((owner, name), [])
                if is_function:
                    given = self._parameter(owner, name)
                    if given is not None:
                        return "open" if called and not found and not self._family(*given, family) and not self._takes(given) else ""
                if found:
                    return "bound_again" if self._given(found, before, owner, family) else ""
            if owner < 0:
                return ""
            before, owner = owner, self.all[owner].owner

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

    def _given(self, found: list[tuple[int, str]], before: int, owner: int, family: str) -> bool:
        """Whether the last binding of a name in this scope gives it another function, and stands in front of the call."""
        last = max((n for n, kind in found if kind == "value" and n < before and self.all[n].column == self._column(owner)), default=-1)
        if last < 0 or self.stars or any(n > last for n, _ in found):
            return False
        s = self.all[last]
        m = _GIVES.match(self.f.bare, s.start, s.end)
        start, end = m.end(), s.end                                     # type: ignore[union-attr]
        value = self.f.bare[start:end].strip(" \t\r\n")
        if m[1] in self.moved or self._family(start, end, family):      # type: ignore[index]
            return False
        if value.startswith("lambda"):
            return "(" not in value and not any(w in self.imported for w in _NAME.findall(value))
        if not _NAME.fullmatch(value) or value in ("None", "True", "False") or value in self.imported or value in self.moved:
            return False
        if value in self._parameters():
            return False
        for (_, name), places in self.bound.items():
            if name == value:
                for n, kind in places:                                  # a function of the file that does not name the family
                    if kind != "def" or self._family(self.all[n].start, self._ends(n), family):
                        return False
        return True

    def _parameters(self) -> set[str]:
        """The names in the heads of the file's functions."""
        if self.heads is None:
            bare = self.f.bare
            heads = [bare.index("(", s.start) for s in self.all if _DEF.match(bare, s.start)]
            self.heads = {w for at in heads for w in _NAME.findall(bare, at, _call_end(bare, at))}
        return self.heads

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
        uncertain = _uncertain(f.text, ext)
        if ext == ".py":
            all_ = _statements(f)
            self.dead = _together(_never_python(f, all_)) if not uncertain and _Blocks(f.bare, ext).paired else []
            self.names = _Names(f, all_)
        else:
            self.dead = _never_braces(f, ext) if not uncertain else []

    def _is_dead(self, at: int) -> bool:
        n = bisect.bisect_right(self.dead, (at, len(self.f.text) + 1)) - 1
        return n >= 0 and at < self.dead[n][1]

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
        if self.names and hits:
            said = {self._is_another(h, family) for h in hits}
            return "" if "" in said else "open" if "open" in said else "bound_again"
        return ""

    def _is_another(self, at: int, family: str) -> str:
        bare = self.f.bare
        start = end = at
        while start > 0 and (bare[start - 1].isalnum() or bare[start - 1] in "_."):
            start -= 1
        while end < len(bare) and (bare[end].isalnum() or bare[end] in "_."):
            end += 1
        name = bare[start:end]
        if not _DOTTED.fullmatch(name) or bare[end:end + 1] != "(" or bare[max(0, start - 4):start] == "def ":
            return ""
        head, dot, _ = name.partition(".")
        return self.names.another(head, start, family, not dot) if not dot or head in self.names.imported else ""     # type: ignore[union-attr]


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
            if said == "open" and row["use"] == "use":
                row["use"], row["use_reason"] = "not_established", "unknown_function"
                row.pop("use_shown_by", None)
                changed = True
            elif said and said != "open":
                row["use"], row["use_reason"] = "mention", said
                row.pop("use_shown_by", None)
                changed = True
    if changed:
        _count(evidence, counts)
