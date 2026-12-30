"""What a name of a library is, followed to the call: the reading of the `exact` entries of `libcalls`.

`p256.sign(m, k)` names a family in the import only. An entry of `libcalls` marked `exact` gives the
library's documented operations as paths from its module: `functions` ("p256.sign", "sign.detached",
"PublicKey.RSA.generate"), `binds` (what makes an object that is no operation itself: "ec" of elliptic) and
`methods` (operations of an object that a function or a `binds` made). Here each name the file binds from
the module is followed, by scope, to the calls:

* an import in each of its forms, `require`, `import(...)`, a crate's own name;
* a variable, a name taken apart (`const { sign } = p256`), `this.x` and `self.x` given one library value,
  a type alias, and a parameter or a field whose type is the library's;
* not a name that a parameter, a declaration or a new value hides, and not `import type`.

A path that is no entry of the table is no operation: `p256.CURVE`, `p256.toString()`.

No regular expression here: the Rust twin (crates/qrpscan/src/libpaths.rs) reads the same bytes.
"""

from __future__ import annotations

from typing import Any, Iterable, NamedTuple

from .declared import _LONGEST_LINE as LONGEST_LINE, _File

_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_SPACE = " \t\r\n"
_DIGITS = "0123456789"
CALL = "()"
_DEEP = 12                      # names followed one through another, and calls in one chain
_MOST = 1000                    # names of the library in one file, and places of one name: more is generated code
# Words before a name that declare it as something of the file's own.
_OWN = {"js": frozenset(("function", "class", "interface", "enum", "namespace")),
        "py": frozenset(("def", "class", "for", "as", "global", "nonlocal", "del")),
        "go": frozenset(("func", "type")),
        "rs": frozenset(("fn", "struct", "enum", "trait", "mod", "union", "for"))}
_GIVEN = {"js": frozenset(("const", "let", "var", "import", "type")), "py": frozenset(),
          "go": frozenset(("var", "const")), "rs": frozenset(("let", "const", "static", "mut", "type"))}
_CONTROL = frozenset(("if", "while", "for", "switch", "with", "catch", "return", "match", "await", "typeof"))
_BEFORE_A_VALUE = frozenset(("await", "new", "mut", "try", "ref", "typeof", "async", "yield", "return"))


class Value(NamedTuple):
    module: str                 # the entry's module this comes from
    path: tuple[str, ...]       # from the module: names, and CALL for each call
    made: int                   # the `(` of the first call, whose arguments may name the curve; -1 for none


class Operation(NamedTuple):
    position: int               # of the name that is called
    opener: int                 # its `(`
    value: Value                # what is called, without this call


class _Event(NamedTuple):
    at: int
    lo: int
    hi: int
    value: int                  # where the value's expression starts, or -1
    member: str                 # the member taken of it, or ""
    typed: bool                 # the expression is a type, and the name an object of it
    declares: bool


class Reader:
    def __init__(self, text: str, ext: str, lang: str, modules: Iterable[str]):
        self.f, self.b, self.lang = (f := _File(text, ext)), f.bare, lang
        self.modules = sorted(set(modules), key=lambda m: (-len(m), m))
        self.roots: dict[str, Value] = {}
        self.heads: list[int] = []          # `require("m")`, `import("m")`
        self.skip: list[tuple[int, int]] = []       # the import statements
        self.known: dict[str, list[_Event]] = {}
        self.fields: dict[str, Value | None] = {}
        self.meant: dict[int, Value | None] = {}    # by the position of the event
        {"js": self._js, "py": self._py, "go": self._go, "rs": self._rs}[lang]()

    # -- characters ----------------------------------------------------------------------------

    def before(self, at: int) -> int:
        at -= 1
        while at >= 0 and self.b[at] in _SPACE:
            at -= 1
        return at

    def after(self, at: int) -> int:
        while at < len(self.b) and self.b[at] in _SPACE:
            at += 1
        return at

    def near(self, at: int) -> int:
        while at < len(self.b) and self.b[at] in " \t":
            at += 1
        return at

    def end(self, at: int) -> int:
        while at < len(self.b) and self.b[at] in _WORD:
            at += 1
        return at

    def word(self, at: int) -> str:
        return self.b[at:self.end(at)]

    def word_before(self, at: int) -> tuple[str, int]:
        """The word that ends before this position, over white space, and where it starts."""
        end = self.before(at) + 1
        start = end
        while start > 0 and self.b[start - 1] in _WORD:
            start -= 1
        return self.b[start:end], start

    def is_member(self, at: int) -> bool:
        """Whether the name here is a member of something: `x.name`, `x::name`, not `...name`."""
        p = self.before(at)
        if p < 0:
            return False
        if self.b[p] == ".":
            return self.b[max(0, p - 2):p] != ".."
        return self.b[p] == ":" and p > 0 and self.b[p - 1] == ":"

    # -- imports -------------------------------------------------------------------------------

    def _module(self, name: str, sep: str) -> tuple[str, tuple[str, ...]] | None:
        """(the entry's module, the path under it) of an imported module's name."""
        for m in self.modules:
            if name == m:
                return m, ()
            if name.startswith(m + sep) and self.lang != "go":
                rest = name[len(m) + len(sep):]
                return m, () if self.lang == "js" else tuple(p for p in rest.split(sep) if p)
        return None

    def _js(self) -> None:
        for a, b in self.f.strings:
            found = self._module(self.f.text[a + 1:b - 1], "/")
            if not found:
                continue
            module = Value(found[0], (), -1)
            p = self.before(a)
            if p >= 0 and self.b[p] == "(":
                head, start = self.word_before(p)
                if head in ("require", "import"):
                    self.heads.append(start)
                continue
            head, start = self.word_before(a)
            if head != "from":
                continue
            first = self._import_word(start)
            if first < 0:
                continue
            self.skip.append((first, b))
            self._clause(first + len("import"), start, module)

    def _import_word(self, at: int) -> int:
        """Where the `import` of the clause that ends here stands, or -1 (`export ... from`)."""
        i = at - 1
        while i >= 0 and (self.b[i] in _WORD or self.b[i] in _SPACE or self.b[i] in "{},*"):
            if i >= 5 and self.b[i - 5:i + 1] == "import" and (i < 6 or self.b[i - 6] not in _WORD) \
                    and self.b[i + 1:i + 2] not in _WORD:
                return i - 5
            i -= 1
        return -1

    def _clause(self, at: int, to: int, module: Value) -> None:
        inside, words = False, []

        def give() -> None:
            if words and words[0] != "type" or words == ["type"]:
                bound = words[-1]
                if words[0] == "*" or not inside or words[0] == "default":
                    self.roots[bound] = module
                else:
                    self.roots[bound] = module._replace(path=(words[0],))
            words.clear()

        i = self.after(at)
        if self.word(i) == "type" and self.word(self.after(i + 4)) != "from" and self.b[self.after(i + 4)] != ",":
            return                                                  # import type { p256 } from
        while i < to:
            c = self.b[i]
            if c in _WORD:
                words.append(self.word(i))
                i += len(words[-1])
                continue
            if c == "*":
                words.append("*")
            elif c in "{},":
                give()
                inside = c == "{" or inside and c != "}"
            i += 1
        give()

    def _py(self) -> None:
        f, b = self.f, self.b
        for first in ("import", "from"):
            for at in f.places(first):
                start, _ = f.span(f.line_of(at))
                lead = b[start:at].strip(" \t")
                if lead and lead[-1] not in ";:":
                    continue
                if first == "from":
                    i = self.near(at + 4)
                    j = i
                    while j < len(b) and (b[j] in _WORD or b[j] == "."):
                        j += 1
                    k = self.near(j)
                    found = self._module(b[i:j], ".")
                    if not found or self.word(k) != "import":
                        continue
                    k = self.near(k + 6)
                    end = f.closer(k) if b[k:k + 1] == "(" else self._line_end(k)
                    self.skip.append((at, end))
                    for part in b[k:end].strip("()").split(","):
                        words = part.replace("\\", " ").split()
                        if words and words[0] != "*":
                            self.roots[words[-1]] = Value(found[0], (*found[1], words[0]), -1)
                    continue
                k = at + 6
                end = self._line_end(k)
                for part in b[k:end].split(","):
                    words = part.split()
                    found = self._module(words[0], ".") if words else None
                    if not found:
                        continue
                    self.skip.append((at, end))
                    if len(words) == 3 and words[1] == "as":
                        self.roots[words[2]] = Value(found[0], found[1], -1)
                    elif len(words) == 1 and "." not in found[0]:
                        self.roots[found[0]] = Value(found[0], (), -1)

    def _line_end(self, at: int) -> int:
        """The end of the statement on this line, over a `\\` at a line's end."""
        while True:
            _, end = self.f.span(self.f.line_of(at))
            semicolon = self.b.find(";", at, end)
            if semicolon >= 0:
                return semicolon
            if not self.b[at:end].rstrip(" \t\r").endswith("\\") or end >= len(self.b):
                return end
            at = end + 1

    def _go(self) -> None:
        for a, b in self.f.strings:
            found = self._module(self.f.text[a + 1:b - 1], "/")
            if not found:
                continue
            start, _ = self.f.span(self.f.line_of(a))
            words = self.b[start:a].split()
            if words[:1] == ["import"]:
                words = words[1:]
            else:
                opener = self.f.opener(a)
                if opener < 0 or self.b[opener] != "(" or self.word_before(opener)[0] != "import":
                    continue
            if words[:1] == ["("]:
                words = words[1:]
            parts = found[0].split("/")
            last = parts[-1]
            if len(parts) > 1 and last[:1] == "v" and last[1:] and not last[1:].strip(_DIGITS):
                last = parts[-2]
            name = words[0] if words else last.replace("-", "_")
            self.skip.append((start, b))
            if name == ".":
                self.roots["."] = Value(found[0], (), -1)
            elif name != "_":
                self.roots[name] = Value(found[0], (), -1)

    def _rs(self) -> None:
        b = self.b
        for m in self.modules:
            self.roots.setdefault(m, Value(m, (), -1))
        for at in self.f.places("use"):
            p = self.before(at)
            if p >= 0 and b[p] not in ";{}])" and self.word_before(at)[0] != "pub":
                continue
            end = b.find(";", at)
            if end < 0:
                continue
            self.skip.append((at, end))
            self._tree(at + 3, end, (), 0)

    def _tree(self, at: int, to: int, prefix: tuple[str, ...], depth: int) -> None:
        """The leaves of a `use` tree."""
        i = at
        while i < to:
            path, words, j = list(prefix), [], i
            while j < to and self.b[j] != ",":
                if self.b[j] in _WORD:
                    words.append(self.word(j))
                    j += len(words[-1])
                    continue
                if self.b[j] == "{":
                    close = min(self.f.closer(j), to)
                    if depth < _DEEP:
                        self._tree(j + 1, close, (*prefix, *words), depth + 1)
                    words, j = [], close
                    path = []
                elif self.b[j] == "*":
                    self._star((*prefix, *words))
                    words, path = [], []
                j += 1
            if words:
                bound = words[-1]
                if len(words) > 2 and words[-2] == "as":
                    words = words[:-2]
                path += words
                if path[-1] == "self":
                    path.pop()
                    bound = path[-1] if bound == "self" and path else bound
                if path and path[0] in self.modules:
                    self.roots[bound] = Value(path[0], tuple(path[1:]), -1)
                elif bound in self.roots:
                    del self.roots[bound]
            i = j + 1

    def _star(self, path: tuple[str, ...]) -> None:
        if path and path[0] in self.modules:
            self.roots.setdefault("*" + "::".join(path), Value(path[0], path[1:], -1))

    # -- who a name is -------------------------------------------------------------------------

    def _around(self, at: int) -> tuple[int, int]:
        """The braces around this position, or the file; in Python the function."""
        if self.lang == "py":
            return self._function(at)
        o = self.f.opener(at)
        while o >= 0 and self.b[o] != "{":
            o = self.f.opener(o)
        return (o, self.f.closer(o)) if o >= 0 else (-1, len(self.b))

    def _function(self, at: int) -> tuple[int, int]:
        """Python: the innermost `def` that holds this position, by indentation."""
        f = self.f
        o = f.opener(at)
        while o >= 0:
            at, o = o, f.opener(o)
        n = f.line_of(at)
        start, end = f.span(n)
        text = self.b[start:end]
        depth = len(text) - len(text.lstrip(" \t"))
        while n > 0 and depth:
            n -= 1
            start, end = f.span(n)
            text = self.b[start:end]
            body = text.lstrip(" \t")
            here = len(text) - len(body)
            if not body.strip("\r") or here >= depth or f.opener(start) >= 0:
                continue
            depth = here
            if body.startswith(("def ", "async def ")):
                return start, self._body(n)
        return -1, len(self.b)

    def _body(self, line: int) -> int:
        """Python: where the block this line opens ends."""
        f = self.f
        start, _ = f.span(line)
        opener = self.b.find("(", start)
        last = f.line_of(min(f.closer(opener), len(self.b) - 1)) if opener >= 0 else line
        n = last + 1
        while n < len(f.starts):
            a, b = f.span(n)
            if self.b[a:b].strip(" \t\r"):
                break
            n += 1
        if n >= len(f.starts):
            return len(self.b)
        to = f.dedent(n)
        return f.starts[to] if to < len(f.starts) else len(self.b)

    def _parameter(self, at: int, end: int) -> tuple[int, int] | None:
        """The function whose parameter the name here is: where it starts and ends."""
        b, f = self.b, self.f
        nx = self.after(end)
        if self.lang == "js" and b[nx:nx + 2] == "=>":              # p256 => ...
            return at, self._arrow(nx + 2)
        if self.lang == "rs" and (b[self.before(at)] == "|" if self.before(at) >= 0 else False) and b[nx:nx + 1] in ("|", ",", ":"):
            _, stop = f.span(f.line_of(at))                         # |p256| ...
            brace = b.find("{", nx, stop)
            return at, f.closer(brace) if brace >= 0 else stop
        if self.lang == "py" and b[nx:nx + 1] in (",", ":", "="):
            start, _ = f.span(f.line_of(at))
            i = b.rfind("lambda", start, at)
            if i >= 0 and ":" not in b[i:at]:
                return i, f.span(f.line_of(at))[1]
        o = f.opener(at)
        while o >= 0 and b[o] in "{[" and self.lang == "js":        # function f({ p256 }) {
            if b[nx:nx + 1] == ":" and b[o] == "{":
                return None                                         # { p256: other }: the key, not the name
            up = f.opener(o)
            q = self.before(o)
            if up < 0 or q < 0 or b[q] not in "({[,:":
                return None
            o = up
        if o < 0 or b[o] != "(":
            return None
        q = self.before(at)
        close = f.closer(o)
        name, start = self.word_before(o)
        then = self.after(close + 1)
        if self.lang == "js":
            if name == "catch" and b[then:then + 1] == "{":
                return o, f.closer(then)
            if name in _CONTROL or b[q] not in "(,{[.:" and self.word_before(at)[0] not in ("private", "public", "protected", "readonly"):
                return None
            if b[then:then + 1] == ":":                             # f(p256: Curve): Promise<X> {
                while then < len(b) and b[then] not in ";{)}\n" and b[then:then + 2] != "=>":
                    then += 1
            if b[then:then + 2] == "=>":
                return o, self._arrow(then + 2)
            return (o, f.closer(then)) if b[then:then + 1] == "{" and b[nx:nx + 1] in (",", ")", ":", "=", "?", "}", "]") else None
        if self.lang == "py":
            if self.word_before(start)[0] != "def" or b[q] not in "(,*" or b[nx:nx + 1] not in (",", ")", ":", "="):
                return None
            return o, self._body(f.line_of(start))
        line, _ = f.span(f.line_of(o))
        keyword = "func" if self.lang == "go" else "fn"
        if self.lang == "rs" and b[nx:nx + 1] != ":" or b[q] not in "(," and self.word_before(at)[0] != "mut":
            return None
        if keyword not in b[line:o].replace("(", " ").replace("<", " ").split() and name != keyword:
            return None
        i = close + 1
        while i < len(b) and b[i] not in ";{":
            i = f.closer(i) + 1 if b[i] in "([" else i + 1
        return (o, f.closer(i)) if b[i:i + 1] == "{" else None

    def _arrow(self, at: int) -> int:
        at = self.after(at)
        if self.b[at:at + 1] == "{":
            return self.f.closer(at)
        while at < len(self.b) and self.b[at] not in ";,)]}":
            at = self.f.closer(at) + 1 if self.b[at] in "([{" else at + 1
        return at

    def _equals(self, at: int) -> int:
        """The position after the `=` that gives the name before this position its value, over a type; or -1."""
        b, i = self.b, self.after(at)
        if self.lang == "go":
            if b[i:i + 2] == ":=":
                return i + 2
            while i < len(b) and b[i] not in "=\n(){;:":
                i += 1
        elif b[i:i + 1] == ":" and b[i + 1:i + 2] != ":":
            depth = 0
            while i < len(b) and b[i] not in ";\n{)":
                depth += (b[i] in "<[") - (b[i] in ">]")
                if b[i] == "=" and depth <= 0:
                    break
                i += 1
        elif self.lang == "rs" and b[i:i + 1] == "<":
            return -1
        return i + 1 if b[i:i + 1] == "=" and b[i + 1:i + 2] not in ("=", ">", "~") else -1

    def _apart(self, at: int, end: int) -> _Event | None:
        """`const { sign, verify: check } = p256`, `const [a, b] = f()`, `let (sk, pk) = f();`."""
        b, f = self.b, self.f
        o = f.opener(at)
        if o < 0 or b[o] not in ("{[" if self.lang == "js" else "("):
            return None
        keyword, start = self.word_before(o)
        if keyword not in _GIVEN[self.lang] and not (self.lang == "rs" and keyword in ("Ok", "Some")):
            return None
        value = self._equals(f.closer(o) + 1)
        nx = self.after(end)
        if b[nx:nx + 1] == ":" and self.lang == "js":
            return None                                             # { sign: s }: `s` is the name
        member = ""
        if self.lang == "js":
            member = b[at:end]
            p = self.before(at)
            if b[o] == "[" or b[p] == ".":
                member, value = "", -1
            elif b[p] == ":":
                member = self.word_before(p)[0]
        return _Event(at, *self._around(start), value, member, False, True)

    def _tuple(self, at: int, end: int) -> int:
        """Python and Go: the position after the `=` of `a, b = f()`; or -1."""
        b = self.b
        start, stop = self.f.span(self.f.line_of(at))
        head = b[start:at].strip(" \t(")
        words = head.replace(",", " , ").split()
        if words[:1] == ["var"] and self.lang == "go":
            words = words[1:]
        if self.lang == "go" and words[:1] in (["if"], ["for"], ["switch"]):
            words = words[1:]
        if any((w == ",") != bool(n % 2) or w != "," and any(c not in _WORD for c in w) for n, w in enumerate(words)) or len(words) % 2:
            return -1
        i = end
        while i < stop and (b[i] in _WORD or b[i] in " \t,)"):
            i += 1
        if self.lang == "go":
            return i + 2 if b[i:i + 2] == ":=" else i + 1 if b[i:i + 1] == "=" and b[i + 1:i + 2] != "=" else -1
        if b[i:i + 1] == ":":
            return self._equals(end)
        return i + 1 if b[i:i + 1] == "=" and b[i + 1:i + 2] != "=" else -1

    def events(self, name: str) -> list[_Event]:
        """The places of the file that give this name a meaning, and where each holds."""
        if name not in self.known:
            self.known[name] = []
            found = [e for at in self.f.places(name)[:_MOST] if (e := self._event(name, at))]
            # A value given to a name that is declared elsewhere holds where the declaration does.
            for n, e in enumerate(found):
                if not e.declares:
                    held = [d for d in found if d.declares and d.lo < e.at < d.hi]
                    if held:
                        d = max(held, key=lambda d: d.lo)
                        found[n] = e._replace(lo=d.lo, hi=d.hi)
                    elif self.lang in ("js", "go"):
                        found[n] = e._replace(lo=-1, hi=len(self.b))
            self.known[name] = found
        return self.known[name]

    def _event(self, name: str, at: int) -> _Event | None:
        if self.is_member(at) or any(a <= at < z for a, z in self.skip):
            return None
        b, end = self.b, at + len(name)
        held = self._parameter(at, end)
        if held:
            nx = self.after(end)
            typed = nx + 1 if b[nx:nx + 1] == ":" and self.lang != "js" else nx if self.lang == "go" and b[nx:nx + 1] not in ("", ",", ")") else -1
            return _Event(at, *held, typed, "", True, True)
        said, start = self.word_before(at)
        if said in _GIVEN[self.lang]:
            if self.lang == "go" and self.f.line_of(start) != self.f.line_of(at):
                said = ""
            else:
                if said == "mut" and self.word_before(start)[0] != "let":
                    return None                                     # &mut p256
                value = self._equals(end)
                around = self._around(start)
                if value < 0 and self.lang == "go" and b[self.near(end):self.near(end) + 1] not in ("\n", "\r", ""):
                    return _Event(at, *around, self.near(end), "", True, True)      # var sk rsa.PrivateKey
                of = self.word(self.after(end))
                if of in ("of", "in") and self.lang == "js":        # for (const p256 of list) {
                    o = self.f.opener(at)
                    then = self.after(self.f.closer(o) + 1) if o >= 0 else -1
                    if then >= 0 and b[o] == "(" and b[then:then + 1] == "{":
                        around = o, self.f.closer(then)
                    return _Event(at, *around, -1, "", False, True)
                if value >= 0:
                    return _Event(at, *around, value, "", False, True)
                return _Event(at, *around, -2, "", False, True)     # let sk;
        if said in _OWN[self.lang]:
            if self.lang == "rs" and said == "for" and self.word(self.after(end)) != "in":
                return None                                         # impl Signer for Key
            return _Event(at, *self._around(start), -1, "", False, True)
        apart = self._apart(at, end)
        if apart:
            return apart
        if self.lang in ("py", "go"):
            opener = self.f.opener(at)
            if opener >= 0 and b[opener] == "(" and self.word_before(opener)[0]:
                return None                                         # f(key=value)
            if opener >= 0 and b[opener] == "[" or opener >= 0 and self.lang == "py" and b[opener] == "{":
                return None
            value = self._tuple(at, end)
            if value < 0:
                return None
            declares = self.lang == "py" or b[value - 2:value] == ":="
            return _Event(at, *self._around(at), value, "", False, declares)
        p = self.before(at)
        if p >= 0 and b[p] not in ";{})" and self.b[p + 1:at].count("\n") == 0:
            return None
        nx = self.after(end)
        if b[nx:nx + 1] == "=" and b[nx + 1:nx + 2] not in ("=", ">"):
            return _Event(at, *self._around(at), nx + 1, "", False, False)
        return None

    def who(self, name: str, at: int, deep: int = 0) -> Value | None:
        """What of the library the name is at this position."""
        if deep > _DEEP:
            return None
        held = [e for e in self.events(name) if e.lo < at < e.hi and e.at != at]
        if held:
            lo = max(e.lo for e in held)
            held = [e for e in held if e.lo == lo]
            given = [e for e in held if e.value != -2]
            earlier = [e for e in given if e.at < at]
            if not given:
                return None
            e = earlier[-1] if earlier else given[0]
            if not earlier and self.lang == "py":
                return self.roots.get(name) if lo < 0 else None
            if e.at in self.meant:
                return self.meant[e.at]
            self.meant[e.at] = None                                 # one that is given itself: nothing
            value = self.value(e.value, deep + 1) if e.value >= 0 else None
            if value and e.member:
                value = value._replace(path=(*value.path, e.member))
            if value and e.typed:
                value = value._replace(path=(*value.path, CALL))
            self.meant[e.at] = value
            return value
        if name in self.roots:
            return self.roots[name]
        for star, value in self.roots.items():
            if star[:1] in ("*", "."):
                return value._replace(path=(*value.path, name))
        return None

    def field(self, name: str, deep: int) -> Value | None:
        """What `this.name` or `self.name` holds, where every place that gives it a value gives a library's."""
        if name in self.fields:
            return self.fields[name]
        self.fields[name] = None
        out: list[Value | None] = []
        for at in self.f.places(name)[:_MOST]:
            end = at + len(name)
            p = self.before(at)
            nx = self.after(end)
            if p >= 0 and self.b[p] == "." and self.word_before(p)[0] in ("this", "self"):
                value = self._equals(end)
                if value >= 0:
                    out.append(self.value(value, deep + 1))
            elif self.lang == "rs" and self.b[nx:nx + 1] == ":" and self.b[nx + 1:nx + 2] != ":" and not self.is_member(at):
                o = self.f.opener(at)
                if o >= 0 and self.b[o] == "{" and self._struct(o):
                    value = self.value(nx + 1, deep + 1)
                    out.append(value._replace(path=(*value.path, CALL)) if value else None)
        if out and all(out):
            self.fields[name] = out[0]
        return self.fields[name]

    def _struct(self, opener: int) -> bool:
        head = opener
        while head > 0 and self.b[head - 1] not in ";{}":
            head -= 1
        return "struct" in self.b[head:opener].split()

    # -- what an expression is -----------------------------------------------------------------

    def value(self, at: int, deep: int) -> Value | None:
        """What of the library the expression that starts here is."""
        b = self.b
        while True:
            at = self.after(at)
            c = b[at:at + 1]
            if c and c in "(&*":
                at += 1
            elif c == "'" and self.lang == "rs":
                at = self.end(at + 1)
            elif self.word(at) in _BEFORE_A_VALUE:
                at = self.end(at)
            else:
                break
        found = self.chain(at, deep)
        if found is None:
            return None
        value, end = found
        after = self.after(end)
        while b[after:after + 1] == ")" and self.lang == "js":      # (await import("x")).p256
            go = self.after(after + 1)
            if b[go:go + 1] != "." :
                break
            value, end = self._members(value, after + 1, deep, None)
            after = self.after(end)
        return value

    def head(self, at: int, deep: int) -> tuple[Value, int] | None:
        """(what the name here is, where it ends)."""
        name = self.word(at)
        if not name:
            return None
        end = at + len(name)
        if at in self.heads:
            opener = self.after(end)
            text = self.f.text[self.after(opener + 1):self.f.closer(opener)]
            found = self._module(text.strip(_SPACE)[1:-1], "/")
            return (Value(found[0], (), -1), self.f.closer(opener) + 1) if found else None
        if name in ("this", "self") and self.b.startswith(".", self.after(end)):
            i = self.after(self.after(end) + 1)
            value = self.field(self.word(i), deep) if self.word(i) else None
            return (value, self.end(i)) if value else None
        value = self.who(name, at, deep)
        return (value, end) if value else None

    def chain(self, at: int, deep: int, calls: list[Operation] | None = None) -> tuple[Value, int] | None:
        found = self.head(at, deep)
        return self._members(found[0], found[1], deep, calls, at) if found else None

    def _members(self, value: Value, end: int, deep: int, calls: list[Operation] | None, at: int = -1) -> tuple[Value, int]:
        """The members and calls after a value: `.genKeyPair()`, `::<Sha256>::new(k)`, `?.sign(m)`."""
        b, last = self.b, at if at >= 0 else end
        while len(value.path) < 40:
            i = self.near(end) if self.lang in ("py", "go") else self.after(end)
            if self.lang == "rs" and b[i:i + 1] == "?":
                end = i + 1
                continue
            if self.lang == "js" and b[i:i + 1] == "!" and b[i + 1:i + 2] == ".":
                end = i + 1
                continue
            if self.lang in ("js", "rs") and (b[i:i + 1] == "<" or b[i:i + 3] == "::<"):
                close = self._generic(i + (b[i] == ":") * 2)
                if close < 0:
                    break
                end = close
                continue
            if b[i:i + 1] == "(":
                if self.f.line_of(i) != self.f.line_of(end) and self.lang not in ("rs", "js"):   # no `;` is put before a `(`
                    break
                if calls is not None:
                    calls.append(Operation(last, i, value))
                value = Value(value.module, (*value.path, CALL), i if value.made < 0 else value.made)
                end = self.f.closer(i) + 1
                continue
            step = 1 if b[i:i + 1] == "." else 2 if b[i:i + 2] in ("::", "?.") else 0
            if not step:
                break
            j = self.after(i + step)
            name = self.word(j)
            if not name:
                break
            last, end = j, j + len(name)
            if name != "default" and name != "await":
                value = value._replace(path=(*value.path, name))
        return value, end

    def _generic(self, at: int) -> int:
        """The position after the `>` that closes this `<`, where only types stand between; or -1."""
        depth = 0
        for i in range(at, min(len(self.b), at + 400)):
            c = self.b[i]
            if c == "<":
                depth += 1
            elif c == ">":
                depth -= self.b[i - 1] not in "-="
                if not depth:
                    return i + 1
            elif c in ";{}" or c in "+*/%":
                return -1
        return -1

    # -- all calls -----------------------------------------------------------------------------

    def operations(self) -> list[Operation]:
        """Every call on something of the library, with what is called."""
        out: list[Operation] = []
        names = [n for n in self.roots if n[:1] not in ("*", ".")]
        if any(n[:1] in ("*", ".") for n in self.roots):
            names += sorted(self._called())
        seen, starts = set(names), set()
        fields: set[str] = set()

        def read(at: int) -> None:
            if at in starts:
                return
            starts.add(at)
            found = self.chain(at, 0, out)
            if not found:
                return
            for target in self._targets(at):
                into = fields if target[:1] == "." else seen
                if target not in into:
                    into.add(target)
                    names.append(target)

        for at in self.heads:
            read(at)
        n = 0
        while n < len(names) and n < _MOST:
            name = names[n]
            n += 1
            field = name[:1] == "."
            for at in self.f.places(name.lstrip("."))[:_MOST]:
                if any(a <= at < z for a, z in self.skip):
                    continue
                if field:
                    p = self.before(at)
                    owner, start = self.word_before(p) if p >= 0 and self.b[p] == "." else ("", 0)
                    if owner in ("this", "self") and not self.is_member(start):
                        read(start)
                elif not self.is_member(at):
                    read(at)
                    self._typed(name, at, names, seen, fields)
        return sorted(set(out), key=lambda o: o.position)

    def _called(self) -> set[str]:
        """The names called with nothing before them: what `use x::*` and a dot import may give."""
        out = set()
        for i, c in enumerate(self.b):
            if c == "(":
                word, start = self.word_before(i)
                if word and not self.is_member(start):
                    out.add(word)
            elif c == ":" and self.b[i + 1:i + 2] == ":" and self.lang == "rs":
                word, start = self.word_before(i)
                if word and not self.is_member(start):
                    out.add(word)
        return out

    def _targets(self, at: int) -> list[str]:
        """The names that the expression around this position is given to; `.x` for `this.x`."""
        b = self.b
        i = at
        while True:
            p = self.before(i)
            if p < 0:
                return []
            if b[p] in "(&*":
                if b[p] == "(" and self.word_before(p)[0] and self.word_before(p)[0] not in _BEFORE_A_VALUE:
                    return []
                i = p
                continue
            word, start = self.word_before(i)
            if word in _BEFORE_A_VALUE and word != "return":
                i = start
                continue
            break
        if b[p] != "=" or b[p - 1:p] in ("=", "!", "<", ">", "+", "-", "|"):
            return []
        p -= b[p - 1:p] == ":"
        # Back to the start of the statement.
        start = p
        while start > 0 and b[start - 1] not in ";\n":
            start -= 1
        opener = self.f.opener(p)
        if self.before(p) >= 0 and b[self.before(p)] in "}])":      # names over several lines
            close = self.before(p)
            start = min(start, self.f.opener(close))
        elif opener >= start:
            start = opener + 1
        out, k = [], max(start, 0)
        while k < p:
            if b[k] in _WORD:
                word = self.word(k)
                q = self.before(k)
                if q >= 0 and b[q] == "." and self.word_before(q)[0] in ("this", "self"):
                    out.append("." + word)
                elif word not in ("const", "let", "var", "mut", "static", "export", "this", "self", "type") and (word != "pub" or self.lang != "rs"):
                    out.append(word)
                k += len(word)
            else:
                k += 1
        return out

    def _typed(self, name: str, at: int, names: list[str], seen: set[str], fields: set[str]) -> None:
        """A parameter, a variable or a field whose type is written here: `k: &SigningKey`, `k *rsa.PrivateKey`."""
        if self.lang == "js":
            return
        b, i, p = self.b, at, -1
        while i > 0:
            p = self.before(i)
            if p < 0:
                return
            if b[p] in "&*":
                i = p
                continue
            word, start = self.word_before(i)
            if word == "mut" or self.lang == "rs" and start > 0 and b[start - 1] == "'":
                i = start - (word != "mut")
                continue
            break
        if p < 0:
            return
        if b[p] == ":" and self.lang != "go":
            word, start = self.word_before(p)
        elif self.lang == "go" and b[p] in _WORD:
            word, start = self.word_before(i)
        else:
            return
        if not word or self.is_member(start):
            return
        if self.lang == "rs":
            o = self.f.opener(start)
            if o >= 0 and b[o] == "{" and self._struct(o):
                if "." + word not in fields:
                    fields.add("." + word)
                    names.append("." + word)
                return
        if word not in seen:
            seen.add(word)
            names.append(word)


def arguments(reader: Reader, opener: int) -> str:
    """The text between the brackets of a call, with its strings."""
    return reader.f.code[opener + 1:reader.f.closer(opener)]


def words(text: str) -> list[str]:
    """The words of an argument list: names, texts and numbers, `-` kept inside a word."""
    out, word = [], ""
    for c in text + " ":
        if c in _WORD or c == "-":
            word += c
        elif word:
            out.append(word.strip("-"))
            word = ""
    return out


def matches(lib: Any, value: Value) -> bool:
    """Whether calling this value is an operation of the entry."""
    if value.module not in lib.modules:
        return False
    path = value.path
    if CALL not in path:
        return ".".join(path) in lib.functions
    first = path.index(CALL)
    maker = ".".join(path[:first])
    if lib.lang == "go" and any(path[n + 1] != CALL for n in range(first + 1, len(path) - 1) if path[n] != CALL):
        return False                                # a field is something else: `key.D.Sign()` is big.Int's
    return path[-1] in lib.methods and (maker in lib.functions or any(maker == b or b and maker.startswith(b + ".") for b in lib.binds))


def found(lib: Any, reader: Reader, operation: Operation) -> tuple[str | None, int | None] | None:
    """(the curve, the size in bits) of a call that is an operation of the entry, or None."""
    value = operation.value
    if not matches(lib, value):
        return None
    curve = lib.curve
    size = None
    openers = [o for o in (operation.opener, value.made) if o >= 0]
    if lib.needs or lib.never:
        given = {w.lower() for o in openers for w in words(arguments(reader, o))}
        if lib.needs and not given & set(lib.needs) or given & set(lib.never):
            return None
    if lib.given:
        key = reader.value(value.made + 1, 0) if value.made >= 0 else None
        if key is None or key.module != value.module or CALL not in key.path or ".".join(key.path[:key.path.index(CALL)]) not in lib.given:
            return None
    if lib.curves:
        for opener in openers:
            named = [lib.curves[w.lower()] for w in words(arguments(reader, opener)) if w.lower() in lib.curves]
            if named:
                curve = named[0]
                break
    if lib.sized:
        for opener in openers:
            sizes = [int(w) for w in words(arguments(reader, opener)) if len(w) in (3, 4, 5) and not w.strip(_DIGITS) and 512 <= int(w) <= 16384]
            if sizes:
                size = sizes[0]
                break
    return curve, size
