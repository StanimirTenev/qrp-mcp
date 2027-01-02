"""Where a source file's strings, regular expressions and comments stand, read over the whole file.

`detectors._comment_spans` reads one line and knows `"` and `'`. A `/*` in a Go raw string, in a JavaScript template or
regular expression, or in a C++, Rust, C#, Kotlin, Java or PHP string of several lines opened a comment that is not there,
and every use behind it was read as its text (0.64.0, finding 1 of its review). `quiet` gives the same lines with those
characters blanked inside the literals, so that walk finds the comments of the language and no others.

Regular expression or division: a `/` begins an expression where a value is expected and after the `)` of `if`, `while`, `for`
and `with`, if it closes on its line and no `{ f(` stands in it, which is code between two slashes of JSX. After a `}` and after
`a!` both may be: an expression only where a quote, a `/*` or, with its last slash, a `//` stands in it and no call. A template
or a raw string that does not close is none.

No input stops a scan: where the reader itself fails, the file is read as it stands, and the document says so (`gave_up`).

The twin is crates/qrpscan/src/literals.rs, function by function."""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Iterator
from functools import lru_cache, wraps
from typing import Any, NamedTuple

_JS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"})
_LANG = {**dict.fromkeys(_JS, "js"), ".go": "go", ".rs": "rs", ".cs": "cs", ".java": "java", ".kt": "kt", ".kts": "kt", ".scala": "scala",
         ".sc": "scala", ".swift": "swift", ".php": "php", ".dart": "dart", ".groovy": "groovy", ".fs": "fs", ".fsx": "fs", **dict.fromkeys((".py", ".pyi", ".vy"), "py"), ".m": "c", ".mm": "c",
         **dict.fromkeys((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"), "c")}
_NESTS = frozenset({"rs", "swift", "kt", "scala", "dart"})              # a block comment inside another
_TRIPLE = frozenset({"cs", "java", "kt", "scala", "swift", "dart", "groovy", "fs", "py"})
_CHARACTER = frozenset({"c", "go", "rs", "cs", "java", "kt", "scala", "swift", "fs"})     # '...' holds one character
_OVER_LINES = frozenset({"rs", "php"})                                  # a plain string may run over lines
# Code in a string, each of two characters. Scala has it only behind a prefix, `s"${x}"`.
_INSIDE: dict[str, tuple[str, ...]] = {"kt": ("${",), "scala": ("${",), "groovy": ("${",), "dart": ("${",), "swift": ("\\(",), "php": ("{$", "${")}
_STOP = {lang: re.compile("[\"'" + ("#" if lang == "py" else "/") + ("`" if lang in ("js", "go", "kt", "scala", "swift", "php") else "") + ("(){}" if lang == "js" else "")
                          + ("#<?" if lang == "php" else "") + "]") for lang in set(_LANG.values())}
_CHAR = re.compile(r"'(?:\\[^\n][^'\n]{0,9}|[^'\\\n])'")
_BEFORE_A_VALUE = frozenset("return typeof case in of delete void throw new instanceof else do yield await".split())
_HEADS = frozenset(("if", "while", "for", "with"))
_HEREDOC = re.compile(r"<<<[ \t]*([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1\r?\n")
_NAME_ENDS = re.compile(r"[`\n]")
_DEEPEST = 200                  # templates inside templates
_PAGES = ("php", "c", "cs")     # whose literals with a page in them were read as code before there was this reader
_FAILS = 50                     # on one line: so many `/` that open no expression end the looking for one there, and so many `${` for code
_CODE = 1000                    # characters of code inside a string
_HAZARDS = re.compile(r"[\"'`\\#]|/(?=[/*])|\*(?=/)")
_MARKERS = re.compile(r"[\"'`/*\\#;]")
_MARK = re.compile(r"/[/*]")
_IN_EXPRESSION = re.compile(r"[\"'`/*\\#()\[\]{};]")
_QUOTE = re.compile(r"[\"'`\\]")
_QUOTE_JS = re.compile(r"[\"'`]|\\(?!\r?\n)")          # a string of JavaScript goes on behind a `\` at the end of its line
_QUOTES = re.compile(r"[\"'`]")
_INK = re.compile(r"[^\n]")


class Span(NamedTuple):
    start: int
    end: int
    kind: str                   # "c" a comment, "s" a string, "r" a regular expression, "u" a quote that does not close, to the end of its line
    special: bool               # not a plain "..." or '...' on one line


def _word(c: str) -> bool:
    return c.isalnum() or c in "_$" or c > "\x7f"


def _verbatim(text: str, at: int, lang: str) -> bool:
    """`@"..."` of C# and F#, whatever stands behind its first quote."""
    return lang in ("cs", "fs") and (text[at - 1:at] == "@" or lang == "cs" and text[at - 2:at] == "@$")


def _holds_a_call(body: str, in_braces: bool) -> bool:
    """Whether `f(` or `f (` stands in it, and with `in_braces` behind a `{` that has no backslash and is still open. The letter of
    `\\s(` is no name."""
    at, open_ = body.find("("), False
    if at < 0 or in_braces and "{" not in body:
        return False
    for i, c in enumerate(body):
        if c == "{":
            open_ = open_ or body[i - 1:i] != "\\"
        elif c == "}":
            open_ = False
        elif c == "(" and (open_ or not in_braces):
            while i and body[i - 1] in " \t":
                i -= 1
            if i and _word(body[i - 1]) and body[i - 2:i - 1] != "\\":
                return True
    return False


class _Walk:
    def __init__(self, text: str, lang: str):
        self.text, self.lang = text, lang
        self.out: list[Span] = []
        self.unclosed: dict[str, int] = {}                              # a closer -> from where on there is none
        self.nests = lang in _NESTS
        self.failed = (-1, 0)                                           # the end of a line, and how many expressions ran into it
        self.quotes = 0                                                 # the end of a run of quotes that opens no literal
        self.lost = (-1, 0)                                             # the same for code inside a string that does not close

    def find(self, closer: str, at: int) -> int:
        if at >= self.unclosed.get(closer, len(self.text) + 1):
            return -1
        found = self.text.find(closer, at)
        if found < 0:
            self.unclosed[closer] = at
        return found

    def put(self, start: int, end: int, kind: str, special: bool) -> int:
        self.out.append(Span(start, end, kind, special))
        return end

    def page(self, at: int, end: int, stop: int) -> int:
        """Over a literal of several lines whose text ends at `stop`. The text of a page is a literal; its scripts run in the
        browser and are code."""
        text, whole = self.text, at
        start = text.find("<script", at, stop)
        while start >= 0 and (code := text.find(">", start, stop)) >= 0:
            shut = text.find("</script", code, stop)
            if shut < 0 and text[whole] != "<":
                break
            self.put(at, code + 1, "s", True)
            if shut < 0:                                                # a heredoc: the next one may go on with the script
                return stop
            at, start = shut, text.find("<script", shut, stop)
        return self.put(at, end, "s", True)

    def comment(self, at: int) -> int:
        """Over the comment that opens at `at`."""
        text = self.text
        if text[at] == "#" or text[at + 1] == "/":
            end = text.find("\n", at)
            end = len(text) if end < 0 else end
            if self.lang == "php" and 0 <= (shut := text.find("?>", at, end)):
                end = shut
            return self.put(at, end, "c", False)
        if self.nests:
            i, deep = at + 2, 1
            while deep:
                close, inner = text.find("*/", i), text.find("/*", i)
                if close < 0:
                    self.nests = False                                  # not closed: read as if it did not nest
                    break
                if 0 <= inner < close:
                    i, deep = inner + 2, deep + 1
                else:
                    i, deep = close + 2, deep - 1
            else:
                return self.put(at, i, "c", False)
        end = self.find("*/", at + 2)
        return self.put(at, len(text) if end < 0 else end + 2, "c", False)

    def inside(self, at: int) -> tuple[str, ...]:
        """What opens code in the string whose quote is at `at`."""
        if self.text[at] != '"' or self.lang == "scala" and not (at and _word(self.text[at - 1])):
            return ()
        return _INSIDE.get(self.lang, ())

    def over(self, at: int, quote: str, lines: bool, inside: tuple[str, ...], deep: int = 0) -> int:
        """The end of the string whose quote is at `at`; -1 where it does not close on its line (or at all, with `lines`)."""
        text, i, n = self.text, at + 1, len(self.text)
        while i < n:
            c = text[i]
            if inside and deep < 3 and text.startswith(inside, i) and not (i < self.lost[0] and self.lost[1] >= _FAILS):
                end = self.code(i + 2, ")" if text[i + 1] == "(" else "}", deep)
                if end < 0 and i >= self.lost[0]:
                    eol = i + _CODE if self.lang == "php" else text.find("\n", i)     # as far as `code` looks
                    self.lost = (n if eol < 0 else eol), 0
                if end < 0:
                    self.lost = self.lost[0], self.lost[1] + 1
                i = end if end >= 0 else i + 2
            elif c == "\\":
                i += 3 if text[i + 1:i + 3] == "\r\n" else 2
            elif c == quote:
                return i + 1
            elif c == "\n" and not lines:
                return -1
            else:
                i += 1
        return -1

    def code(self, at: int, close: str, deep: int) -> int:
        """Behind the bracket that closes the code inside a string, on the same line but in PHP, or -1."""
        text, i, depth, open_ = self.text, at, 0, "(" if close == ")" else "{"
        while i < len(text) and i < at + _CODE and (text[i] != "\n" or self.lang == "php"):
            c = text[i]
            if c == close:
                if not depth:
                    return i + 1
                depth -= 1
            elif c == open_:
                depth += 1
            elif c == '"' or c == "'" and self.lang == "php":
                end = self.over(i, c, False, self.inside(i), deep + 1)
                if end < 0:
                    return -1
                i = end
                continue
            i += 1
        return -1

    def raw(self, at: int) -> int:
        """Over a literal of several lines or without escapes whose first quote is at `at`, or -1."""
        text, lang = self.text, self.lang
        if lang == "rs":
            i = at
            while i and text[i - 1] == "#":
                i -= 1
            if i and text[i - 1] == "r" and not (i > 1 and _word(text[i - 2]) and not (text[i - 2] in "bc" and not (i > 2 and _word(text[i - 3])))):
                end = self.find('"' + "#" * (at - i), at + 1)
                return end if end < 0 else end + 1 + at - i
            return -1
        if lang == "c":
            if at and text[at - 1] == "R" and (at < 2 or not _word(text[at - 2]) or text[at - 2] in "uUL8"):
                open_ = text.find("(", at, at + 18)
                if open_ >= 0 and not any(c in '"\\) \t\n' or c > "\x7f" for c in text[at + 1:open_]):
                    closer = ")" + text[at + 1:open_] + '"'
                    end = self.find(closer, open_)
                    return end if end < 0 else end + len(closer)
            return -1
        if lang == "swift" and at and text[at - 1] == "#":
            i = at
            while i and text[i - 1] == "#":
                i -= 1
            three = '"""' if text.startswith('"""', at) else '"'
            line = text.find("\n", at)
            if len(three) == 3 and text.find('"' + "#" * (at - i), at + 2, line if line >= 0 else len(text)) >= 0:
                three = '"'                                             # #"""#: closed on its own line, a string that holds a quote
            closer = three + "#" * (at - i)
            end = self.find(closer, at + len(three))
            return -1 if end < 0 or three == '"' and "\n" in text[at:end] else end + len(closer)
        if at and _verbatim(text, at, lang):
            i = at + 1
            while True:
                i = self.find('"', i)
                if i < 0 or text[i + 1:i + 2] != '"':
                    return i if i < 0 else i + 1
                i += 2
        quote = text[at]
        if lang in _TRIPLE and text.startswith(quote * 3, at) and (quote == '"' or lang in ("dart", "groovy", "py")):
            size = 3
            while lang == "cs" and at >= self.quotes and text[at + size:at + size + 1] == quote:
                size += 1
            if at < self.quotes:
                return -1
            closer, i = quote * size, at + size
            while True:
                i = self.find(closer, i)
                if i < 0:
                    self.quotes = at + size
                    return -1
                back = i
                while back > at + size and text[back - 1] == "\\":
                    back -= 1
                if (i - back) % 2 and lang in ("java", "swift", "dart", "groovy", "fs", "py"):
                    i += 1                                              # an escaped quote
                    continue
                i += size
                while lang in ("kt", "scala") and text[i:i + 1] == quote:
                    i += 1                                              # a quote at the end of the text
                return i
        return -1

    def string(self, at: int) -> int:
        """Over the string or the character at `at`, or past a quote that opens none."""
        text, lang, c = self.text, self.lang, self.text[at]
        end = self.raw(at) if c == '"' or lang in ("dart", "groovy", "py") else -1
        if end >= 0 and lang in _PAGES and "\n" in text[at:end]:
            return self.page(at, end, end - 1)
        if end >= 0:
            return self.put(at, end, "s", True)
        if c == "'" and lang in _CHARACTER:
            m = _CHAR.match(text, at)
            if not m or at and _word(text[at - 1]) and text[at - 1] not in "uUL8b":       # 1'000, a lifetime, don't
                return at + 1
            return self.put(at, m.end(), "s", False)
        over = lang in _OVER_LINES and '"' + c not in self.unclosed
        end = self.over(at, c, over, self.inside(at))
        if end < 0 and over:
            self.unclosed['"' + c] = at
            end = self.over(at, c, False, ())
        if c == "`" and end < 0:
            return at + 1
        if end >= 0 and lang == "php" and "\n" in text[at:end]:
            return self.page(at, end, end - 1)
        if end >= 0:
            return self.put(at, end, "s", "\n" in text[at:end] or '"' in text[at + 1:end - 1])
        end = text.find("\n", at)
        return self.put(at, len(text) if end < 0 else end, "u", False)

    def back(self, at: int) -> tuple[int, bool]:
        """The last character before `at` that is no comment, or -1, and whether it ends a literal."""
        i, k = at - 1, len(self.out) - 1
        while i >= 0:
            if self.text[i] in " \t\r\n":
                i -= 1
            elif k >= 0 and self.out[k].end == i + 1 and self.out[k].kind == "c":
                i, k = self.out[k].start - 1, k - 1
            else:
                break
        return i, k >= 0 and self.out[k].end == i + 1

    def expects(self, end: int) -> bool:
        """Whether the word that ends at `end` stands before a value, `return` and the like."""
        start = end
        while start and _word(self.text[start - 1]):
            start -= 1
        return self.text[start:end] in _BEFORE_A_VALUE and not (start and self.text[start - 1] == ".")

    def expression(self, at: int, head: bool) -> int:
        """The end of the regular expression that opens at `at`, or -1 for a division. `head`: the `)` before it closes the
        condition of a statement."""
        text, doubt = self.text, False
        i, literal = self.back(at)
        if i >= 0:
            c = text[i]
            if literal or c == "]" or c == ")" and not head \
                    or c in "+-" and i and text[i - 1] == c or c == "<" and i == at - 1 or c == "}" and text[at + 1:at + 2] == ">":
                return -1
            if _word(c) and not self.expects(i + 1):
                return -1
            doubt = c == "}" or c == "!" and i > 0 and (_word(text[i - 1]) and not self.expects(i) or text[i - 1] in ")]")
        if at < self.failed[0] and self.failed[1] >= _FAILS:
            return -1
        i, inside, n = at + 1, False, len(text)
        while i < n and text[i] != "\n":
            c = text[i]
            if c == "\\":
                i += 1
            elif c == "[":
                inside = True
            elif c == "]":
                inside = False
            elif c == "/" and not inside:
                body = text[at + 1:i + 1]
                if _holds_a_call(body, not doubt) or doubt and not (_QUOTES.search(body) or _MARK.search(body)):
                    return -1
                return i + 1
            i += 1
        self.failed = (i, self.failed[1] + 1 if i == self.failed[0] else 1)
        return -1


def _heredoc(w: _Walk, at: int) -> int:
    m = _HEREDOC.match(w.text, at)
    if not m or "<<<" + m[2] in w.unclosed:
        return at + 1
    i = m.end() - 1                                                     # at the end of a line
    while i >= 0:
        j = i + 1
        while w.text[j:j + 1] in (" ", "\t") and w.text[j:j + 1]:
            j += 1
        if w.text.startswith(m[2], j) and not _word(w.text[j + len(m[2]):j + len(m[2]) + 1] or " "):
            return w.page(at, j + len(m[2]), j)
        i = w.text.find("\n", j)
    w.unclosed["<<<" + m[2]] = at
    return at + 1


def _read(text: str, lang: str, templates_to: int) -> tuple[list[Span], int]:
    """The spans, and where the first template stands that does not close (or -1). No template opens from `templates_to` on."""
    w, stop, i, n = _Walk(text, lang), _STOP[lang], 0, len(text)
    rounds: list[bool] = []                                             # JavaScript: whether a `(` follows `if` or the like
    head = False
    braces: list[int] = []                                              # the templates around: each the count of `{` open in its code
    opened: list[int] = []
    html = lang == "php"
    while i < n:
        if html:
            i = text.find("<?", i)
            if i < 0:
                break
            i, html = i + 2, False
        m = stop.search(text, i)
        if not m:
            break
        i = m.start()
        c, two = text[i], text[i:i + 2]
        if two in ("//", "/*"):
            i = w.comment(i)
        elif c == "`":
            if lang == "js":
                if i >= templates_to or len(opened) >= _DEEPEST:
                    i += 1
                    continue
                opened.append(i)
                i, more = _template(w, i, i + 1)
                if i < 0:
                    return w.out, opened[0]
                if more:
                    braces.append(0)
                else:
                    opened.pop()
            elif lang == "go":
                end = w.find("`", i + 1)
                i = w.put(i, end + 1, "s", True) if end >= 0 else i + 1
            elif lang == "php":                                         # a command of the shell
                i = w.string(i)
            else:                                                       # a name in backticks
                m = _NAME_ENDS.search(text, i + 1)
                i = w.put(i, m.end(), "s", True) if m and m[0] == "`" else i + 1
        elif c in "\"'":
            i = w.string(i)
        elif c == "/":
            end = w.expression(i, head) if lang in ("js", "groovy") else -1
            i = w.put(i, end, "r", True) if end >= 0 else i + 1
        elif lang == "py":
            i = w.comment(i)
        elif lang == "php":
            if c == "#" and two != "#[":
                i = w.comment(i)
            elif c == "<":
                i = _heredoc(w, i)
            elif two == "?>":
                i, html = i + 2, True
            else:
                i += 1
        elif c == "(":
            at, literal = w.back(i)
            start = at + 1
            while start and _word(text[start - 1]):
                start -= 1
            rounds.append(not literal and text[start:at + 1] in _HEADS and not (start and text[start - 1] == "."))
            i += 1
        elif c == ")":
            head = rounds.pop() if rounds else False
            i += 1
        elif c == "{":
            if braces:
                braces[-1] += 1
            i += 1
        else:                                                           # }
            if braces and not braces[-1]:
                i, more = _template(w, i, i + 1)
                if i < 0:
                    return w.out, opened[0]
                if not more:
                    braces.pop()
                    opened.pop()
                continue
            if braces:
                braces[-1] -= 1
            i += 1
    return w.out, opened[0] if opened else -1


def _template(w: _Walk, start: int, at: int) -> tuple[int, bool]:
    """Over the text of a template: behind its `${` (True) or its backtick, or (-1, False)."""
    text, n = w.text, len(w.text)
    i = at
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "`":
            return w.put(start, i + 1, "s", True), False
        elif c == "$" and text[i + 1:i + 2] == "{":
            return w.put(start, i + 2, "s", True), True
        else:
            i += 1
    return -1, False


_FAILED = threading.local()
GAVE_UP = "A pass over the files already read could not tell the strings and comments of a file from its code, and read it as it stands."


def take_gave_up() -> bool:
    """Whether the reader failed on a file since this was last asked."""
    gave, _FAILED.gave_up = getattr(_FAILED, "gave_up", False), False
    return gave


def _never_stops(instead: Callable[..., Any]) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """What a function of this module gives where it fails: `instead` of its arguments."""
    def wrap(read: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(read)
        def guarded(*args: Any) -> Any:
            try:
                return read(*args)
            except Exception:                                           # whatever it is, it costs this file its literals only
                _FAILED.gave_up = True
                return instead(*args)
        return guarded
    return wrap


@lru_cache(maxsize=16)
def spans(text: str, ext: str) -> tuple[Span, ...]:
    """The comments, strings and regular expressions of a file, in order. Of a template each part between its code is one."""
    lang = _LANG.get(ext)
    if lang is None:
        return ()
    out, bad = _read(text, lang, len(text))
    if bad >= 0:
        out, _ = _read(text, lang, bad)
    return tuple(out)


@_never_stops(lambda text, ext: False)
def certain(text: str, ext: str) -> bool:
    """Whether every quote of the file closes."""
    return all(s.kind != "u" for s in spans(text, ext))


@_never_stops(lambda lines, ext: lines)
def quiet(lines: list[str], ext: str) -> list[str]:
    """The lines with what could open a comment or a string blanked inside the literals; `lines` itself where that changes
    nothing. Of a literal that runs on into the next line only `/*` is: what stands behind it on the line is its own text."""
    if ext not in _LANG:
        return lines
    text = "\n".join(lines)
    out = _blanked(text, ext, False)
    return lines if out is text else out.split("\n")


@_never_stops(lambda text, ext: text)
def plain(text: str, ext: str) -> str:
    """The same for a reader of the whole text that knows "...", '...' and `...`, over lines too: a literal it would end too
    early or too late (`@"C:\\"`, `r#"a"b"#`, a heredoc) is one of these, and a regular expression holds no quote or bracket."""
    return text if _LANG.get(ext) in (None, "py") else _blanked(text, ext, True)


@lru_cache(maxsize=16)
def _blanked(text: str, ext: str, whole: bool) -> str:
    out, at = [], 0
    for start, end, kind, special in spans(text, ext):
        if kind == "c" or not (special or not whole and _MARK.search(text, start, end)):
            continue
        part, quote = text[start:end], text[start]
        if kind == "r":
            part = "/" + _IN_EXPRESSION.sub(" ", part[1:-1]) + "/"
        elif whole:
            tail = part[len(part.rstrip("#")):]                         # r#"..."# stays one: what is made here is read again
            part = part[:len(part) - len(tail)]
            if quote in "`}" or quote != "<" and part[-1] != ">" and not _QUOTE.search(part, 1, len(part) - 1):
                continue                                                # a reader of strings reads it
            triple = part.startswith(quote * 3) and part.endswith(quote * 3) and len(part) > 5
            part = (_QUOTE_JS if ext in _JS else _QUOTE).sub(" ", part[1:-1])
            if quote != "<" and triple and not _verbatim(text, start, _LANG[ext]):
                part = ' @"' + part[2:-2] + '  "' if ext == ".cs" else quote * 3 + part[2:-2] + quote * 3
            else:
                part = '"' + part + '"'
            part += tail
        elif "\n" in part:
            head, _, tail = part.rpartition("\n")
            if head.startswith(quote * 3) and quote in "\"'":           # a reader that knows no """ sees a quote left open
                head = "  " + head[2:]
            part = head.replace("/*", "  ") + "\n" + _MARKERS.sub(" ", tail)
        elif kind == "u":
            part = quote + _HAZARDS.sub(" ", part[1:])
        else:                                                           # `r#"a"#` is "a  " here
            part = quote + _HAZARDS.sub(" ", part[1:-1]) + (quote if quote in "\"'" else " " if quote == "<" else part[-1])
        out += [text[at:start], part]
        at = end
    return "".join([*out, text[at:]]) if at else text


@_never_stops(lambda text, ext, pattern: [m.span() for m in pattern.finditer(text)])
def tokens(text: str, ext: str, pattern: re.Pattern[str]) -> list[tuple[int, int]]:
    """Where the strings and comments stand that `pattern` finds, and the literals over several lines or with no escapes, which
    it does not know: a string each. Of JavaScript, whose templates it knows, only what it finds: `plain` comes before it."""
    return list(_tokens(text, ext, pattern))


def _tokens(text: str, ext: str, pattern: re.Pattern[str]) -> Iterator[tuple[int, int]]:
    at = 0
    if ext not in _JS and ext not in (".go", ".py"):
        for start, end, kind, special in spans(text, ext):
            if kind != "s" or not special:
                continue
            if text[start - 1:start] == "#":                            # r#"..."# begins at its r, #"..."# of Swift at its quote
                if ext == ".rs":
                    i = start
                    while i and text[i - 1] == "#":
                        i -= 1
                    start = i - 1 if i and text[i - 1] == "r" else start            # `#"` of a macro is no raw string
                elif ext == ".swift" and text[start] == '"':
                    end = text.rindex('"', start, end) + 1
            for m in pattern.finditer(text, at, start):
                yield m.span()
            yield start, end
            at = end
    for m in pattern.finditer(text, at):
        yield m.span()


@_never_stops(lambda text, ext: text)
def without_comments(text: str, ext: str) -> str:
    out, at = [], 0
    for start, end, kind, _ in spans(text, ext):
        if kind == "c":
            out += [text[at:start], _INK.sub(" ", text[start:end])]
            at = end
    return "".join([*out, text[at:]])


def knows(ext: str) -> bool:
    return ext in _LANG


@_never_stops(lambda text, ext: (text, text))
def views(text: str, ext: str) -> tuple[str, str]:
    """The text without its comments and without what its literals hold, and without its comments alone."""
    out, at = [], 0
    for start, end, kind, _ in spans(text, ext):
        last = end if kind in "cu" or text[start] == "<" else end - 1
        first = start if kind == "c" else start + 1
        out += [text[at:first], _INK.sub(" ", text[first:last])]
        at = last
    return "".join([*out, text[at:]]), without_comments(text, ext)


@_never_stops(lambda text, ext: text)
@lru_cache(maxsize=4)
def bare(text: str, ext: str) -> str:
    """The text with its comments and the contents of its literals blanked."""
    out, at = [], 0
    for start, end, kind, _ in spans(text, ext):
        if kind != "u":
            empty = _INK.sub(" ", text[start:end])
            out += [text[at:start], empty if kind == "c" else '"' + empty[1:-1] + '"']
            at = end
    return "".join([*out, text[at:]])
