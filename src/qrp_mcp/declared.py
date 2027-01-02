"""A post-quantum name that is only declared or shown (ZA-OPRAVYANE rows 1017 and 892).

`display_label = "ML-KEM-768"` alone in a tree read as `pqc_ready`: preproc.mark_offered knew an
UPPERCASE constant and a C declaration only. This pass reads the rest of the lines that name a
post-quantum algorithm in a string and use it nowhere:

* `declared_only` -- a variable, of any case, whose whole right-hand side is one string literal and
  whose name no file the scan read refers to, except on a line that only prints or logs it;
* `display_text`  -- the value of a display key (`label`, `title`, `help` ...) in a dict, a JSON
  object or a keyword argument;
* `word_list`     -- an element of a list whose name selects no algorithm and that no file reads.

"Reads" has three exceptions, and one of them each way: a print or log call counts as showing only
where it goes to the console (`print(..., file=f)` writes a configuration); a list of words may be
tested for membership, and any list looped over by a loop that only prints; a display key read back
in a call that selects (`KeyEncapsulation(row["label"])`) makes every such value a use.

What the text cannot decide stays a use: an attribute or a class field (`self.alg = ...`,
`algorithm = "..."` in a class body: a base class or a framework may read it), a parameter's
default, a name that occurs anywhere else outside a comment, a list under a name that selects
(`groups`, `kems`), a list the code reads under a name that says nothing.

Everything is read on the file folded to ASCII (one character for one), so the Rust twin
(crates/qrpscan/src/declared.rs) works with the same positions and the same classes.
"""

from __future__ import annotations

import bisect
import re
from pathlib import Path
from typing import Any
from . import literals, pathname

DISPLAY_KEYS = frozenset({
    "label", "title", "caption", "description", "tooltip", "placeholder", "help", "helptext",
    "message", "text", "displayname", "displaylabel"})
# A name holding one of these may select an algorithm; matched anywhere in it (`supported_groups`,
# `kexAlgs`), and wide on purpose: what it catches stays a use.
_SELECTS = re.compile(
    r"(?i)alg|kem|kex|group|curve|cipher|suite|sig|scheme|mechanism|key|crypt|pq|tls|ssl|ssh|hash|"
    r"hybrid|support|enabl|allow|accept|prefer|default|profile|provider|offer|proposal|param|"
    r"method|exchange|encaps|select|choice|option|config|setting|polic")
# A list of words or of texts, whatever else its name holds (`keywords`).
_WORDS = re.compile(r"(?i)(?:words?|vocab|vocabulary|labels|titles|captions|descriptions|messages)\Z")

_DQ = r'"(?:\\[\s\S]|[^"\\\n])*"'
_SQ = r"'(?:\\[\s\S]|[^'\\\n])*'"
_TRIPLE = r'"""[\s\S]*?"""'
_BLOCK = r"/\*[\s\S]*?\*/"
_TOKENS = {
    "py": re.compile(_TRIPLE + r"|'''[\s\S]*?'''|" + _DQ + "|" + _SQ + r"|#[^\n]*"),
    "rb": re.compile(_DQ + "|" + _SQ + r"|#[^\n]*"),
    "php": re.compile(_DQ + "|" + _SQ + r"|//[^\n]*|#[^\n]*|" + _BLOCK),
    "js": re.compile(_DQ + "|" + _SQ + r"|`(?:\\[\s\S]|[^`\\])*`|//[^\n]*|" + _BLOCK),
    "go": re.compile(_DQ + r"|'(?:\\[^\n][^'\n]{0,8}|[^'\\\n])'|`[^`]*`|//[^\n]*|" + _BLOCK),
    "c": re.compile(r'r#+"[\s\S]*?"#+|' + _TRIPLE + "|" + _DQ
                    + r"|'(?:\\[^\n][^'\n]{0,8}|[^'\\\n])'|//[^\n]*|" + _BLOCK),
    "json": re.compile(_DQ),
}
JS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"})
_TOKENS_OF = {".py": "py", ".rb": "rb", ".rake": "rb", ".php": "php", ".go": "go", ".json": "json",
              **dict.fromkeys(JS, "js")}
_C_LIKE = frozenset({".java", ".kt", ".kts", ".scala", ".cs", ".swift", ".rs", ".c", ".h", ".cc",
                     ".cpp", ".cxx", ".hpp", ".hh", ".inc"})

# The start of a statement that declares a name, up to its `=`: group 1 is the name. Where a bare
# `x = ...` declares nothing (every language but Python, Ruby and PHP) a keyword or a type is needed.
_N = r"([A-Za-z_][A-Za-z0-9_]*)"
_TYPED = r"(?:[ \t]*:[ \t]*[^=\n]*?)?[ \t]*="
_DECLARES = {
    "py": re.compile(r"^[ \t]*" + _N + _TYPED),
    "rb": re.compile(r"^[ \t]*" + _N + r"[ \t]*="),
    "php": re.compile(r"^[ \t]*(?:<\?php[ \t]+)?(?:(?:(?:public|private|protected|final)[ \t]+)*const"
                      r"[ \t]+(?:string[ \t]+)?|\$)" + _N + r"[ \t]*="),
    "js": re.compile(r"^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+" + _N + _TYPED),
    "go": re.compile(r"^[ \t]*(?:var[ \t]+|const[ \t]+|)" + _N
                     + r"[ \t]*(?:[ \t](?:\[\])?string[ \t]*)?:?="),
    "val": re.compile(r"^[ \t]*(?:[a-z]+[ \t]+)*(?:val|var|let)[ \t]+" + _N + _TYPED),
    "rs": re.compile(r"^[ \t]*(?:pub(?:\([a-z]+\))?[ \t]+)?(?:let[ \t]+mut|let|const|static)[ \t]+"
                     + _N + _TYPED),
    "typed": re.compile(r"^[ \t]*(?:[A-Za-z_][A-Za-z0-9_.:<>,?]*(?:\[\])?[ \t*&]+)+" + _N
                        + r"(?:\[[0-9]*\])?[ \t]*="),
}
_DECLARES_OF = {".py": "py", ".rb": "rb", ".rake": "rb", ".php": "php", **dict.fromkeys(JS, "js"), ".go": "go",
                ".kt": "val", ".kts": "val", ".scala": "val", ".swift": "val",
                ".rs": "rs"}
_BLOCK_WORD = frozenset({"else", "try", "finally", "except"})     # `else: alg = "ML-KEM-768"`
_NOT_A_TYPE = re.compile(r"^[ \t]*(?:return|else|case|throw|goto|new|delete|using)\b")
_GO_DECLARES = re.compile(r"^[ \t]*(?:var|const)[ \t]|:=\Z")
_STATIC = re.compile(r"\b(?:static|const|constexpr)\b")
# The languages whose statements declare fields and variables alike, and the head of a type.
_FIELDS = frozenset({".java", ".cs", ".kt", ".kts", ".scala", ".swift"})
_CLASS = re.compile(r"\b(?:class|interface|struct|record|enum|object|trait|extension|actor|protocol)"
                    r"[ \t\r\n]+[A-Za-z_]|\bobject[ \t\r\n]*\Z")
_STRING_PREFIX = re.compile(r"[ \t]*&?(?:[rRbBuU]{0,2}|@|L|u8)\Z")
_LIST_PREFIX = re.compile(
    r"[ \t]*(?:&|vec!|array|\[\][ \t]*string|new[ \t]*[A-Za-z]*[ \t]*\[\][ \t]*|"
    r"(?:List|Set|Arrays|Seq|Array)(?:\.(?:of|asList))?|(?:list|set|array)Of|)[ \t]*\Z")
_KEY_COLON = re.compile(r"(?:^|[({,\[\n])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t\r\n]*\Z")
_KEY_EQUALS = re.compile(r"(?:^|[({,\n])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*\Z")
_KEY_SYMBOL = re.compile(r"(?:^|[({,\[\n])[ \t]*:([A-Za-z_][A-Za-z0-9_]*)[ \t]*=>[ \t\r\n]*\Z")
_KEY_SEPARATOR = re.compile(r"[ \t\r\n]*(?::|=>)[ \t\r\n]*\Z")
RUBY = (".rb", ".rake")
_COLON_LANGUAGES = JS | {".rb", ".rake", ".swift", ".rs", ".go", ".php", ".cs"}
_EQUALS_LANGUAGES = frozenset({".py", ".kt", ".kts", ".scala", ".cs"})
_CALLEE = re.compile(r"([A-Za-z0-9_.:$]+)[ \t]*\Z")
_DEFINES_FUNCTION = re.compile(r"\b(?:def|fun|fn|func|function|class)[ \t]+[A-Za-z0-9_.]+[ \t]*\Z")
_BRACKET = re.compile(r"[()\[\]{}]")
_PY_BLOCK = re.compile(r"[ \t]*(?:async[ \t]+)?(class|def)\b")

# A line that is one print or log call of names and literals, no call nested in it.
_ITEM = (r"(?:[A-Za-z_]+=)?(?:[fFrRbBuU$@]{0,2}(?:" + _DQ + "|" + _SQ + r"|`[^`\n]*`)"
         r"|[$&*]?[A-Za-z0-9_]+(?:(?:\.|->|::)[A-Za-z0-9_]+)*)")
_ARGS = r"[ \t]*" + _ITEM + r"(?:[ \t]*(?:,|\+|\.|%|<<)[ \t]*" + _ITEM + r")*[ \t]*"
_PRINTS = re.compile(
    r"^[ \t]*(?:(?:(?:(?:self|this)(?:\.|->))?_?(?:log|logger|logging|LOG|LOGGER|Log|Logger|console|"
    r"tracing|slog|klog|glog)[ \t]*(?:\.|::|->)[ \t]*"
    r"(?:(?:trace|debug|info|notice|warn|warning|error|critical|fatal|exception|log|print)(?:f|ln)?|"
    r"(?:Log)?(?:Trace|Debug|Info|Information|Warn|Warning|Error|Critical|Fatal|Print)(?:f|ln)?|"
    r"[vdiwe])!?|"
    r"(?:print|println|eprint|eprintln|info|warn|error|debug|trace)!|"
    r"print|println|printf|puts|echo|NSLog|printk|syslog|"
    r"fmt\.(?:Print|Println|Printf)|System\.(?:out|err)\.print(?:ln|f)?|Console\.Write(?:Line)?)"
    r"[ \t]*\(" + _ARGS + r"\)"
    r"|(?:fprintf|fmt\.Fprint(?:f|ln)?)[ \t]*\([ \t]*(?:stderr|stdout|os\.Stderr|os\.Stdout)[ \t]*,"
    + _ARGS + r"\)"
    r"|(?:puts|print|echo)[ \t]+" + _ARGS + r")[ \t]*;?[ \t\r]*\Z")
_CALL_IN_A_TEMPLATE = re.compile(r"\{[^}\n]*\(|\\\([^)\n]*\(")

# Where a print goes elsewhere than the console: its `file=`, and a file that moves its own output.
_FILE_ARGUMENT = re.compile(r"\bfile[ \t]*=[ \t]*([A-Za-z0-9_.]*)")
_CONSOLE = frozenset({"sys.stdout", "sys.stderr", "sys.__stdout__", "sys.__stderr__", "stdout",
                      "stderr", "None"})
_REDIRECTS = re.compile(
    r"\bredirect_std(?:out|err)\b|\bsys\.std(?:out|err)[ \t]*=[^=]|\$std(?:out|err)[ \t]*=[^=]|"
    r"(?:\$stdout|\$stderr|STDOUT|STDERR)\.reopen|\bSystem\.set(?:Out|Err)\b|"
    r"\bConsole\.(?:SetOut|SetError|withOut|withErr)\b|\bfreopen[ \t]*\(|\bdup2[ \t]*\(|"
    r"\bob_start[ \t]*\(|\bprintWriter[ \t]*\(|\bos\.Std(?:out|err)[ \t]*=[^=]|\blog\.SetOutput\b|"
    r"\bconsole(?:\.log)?[ \t]*=[^=]")

# What reads a list without using an element: a membership test (of a list of words), a loop.
_IN = re.compile(r"\bin[ \t]+\Z")
_FOR_WORD = re.compile(r"\bfor\b")
_IN_WORD = re.compile(r"\bin\b")
_IN_LANGUAGES = frozenset({".py", ".kt", ".kts"})
_MEMBER_CALL = re.compile(r"\.(?:includes|contains|Contains|include\?|member\?|indexOf|IndexOf)[ \t]*\(")
_MEMBER_OF = re.compile(r"(?:\bslices\.Contains[ \t]*\([ \t]*|\bin_array[ \t]*\([^()\n]*,[ \t]*\$)\Z")
_LOOP = re.compile(r"[ \t]*for(?:each)?[ \t]*\(?[A-Za-z0-9_$,&*<>:=.\[\] \t]*"
                   r"(?:\b(?:in|of|range)[ \t]|:|<-)[ \t]*&?\Z")
_LOOP_AFTER = re.compile(r"(?:\.iter\(\))?[ \t]*\)?[ \t]*([{:])")
_LOOP_PHP = re.compile(r"[ \t]*foreach[ \t]*\([ \t]*\$\Z")
_LOOP_PHP_AFTER = re.compile(r"[ \t]+as[ \t]+[A-Za-z0-9_$&=> \t]+\)[ \t]*(\{)")
# `row.get("label")`, `cfg.getString("label")`, `row.fetch(:label)`: a key read by a call.
_GETS = re.compile(r"(?i)(?:get[a-z_]*|opt[a-z]*|fetch|dig|value|path|at)[ \t]*\Z")
_RUBY_CALL = re.compile(r"[ \t]*(?:@?[a-z_][A-Za-z0-9_]*[ \t]*=[ \t]*)?([A-Za-z0-9_.:]+)[ \t]+[^ \t=({]")
_DEFINE = re.compile(r"[ \t]*#[ \t]*(?:define|undef|ifdef|ifndef)[ \t]+([A-Za-z_][A-Za-z0-9_]*)")

# Component files the scan does not read (Vue, Svelte, Astro): a name in one is a reference.
UNREAD_COMPONENTS = frozenset({".vue", ".svelte", ".astro"})
_PROSE = frozenset({".md", ".rst", ".adoc"})
_LONGEST_LINE = 20_000      # a longer line (minified code) is not read: what it names stays a use
_NO_WORD = {c: " " for c in range(128) if not (chr(c).isalnum() or chr(c) in "_$")}


_NESTED = re.compile(r"\$\{[^`}]*`")
_DEEPEST = 8


def whole_templates(text: str, code: bool = False) -> str:
    """JavaScript with the backticks of a template inside a template (`${links ? `, or ...` : ''}`) blanked, so the
    outer one is a single string: read as the end of it, they turned every string and all code after them round.
    The same text where nothing is nested, and from a template that does not close on. With `code`, for a reader that
    takes what the outer one interpolates as code, the words of the inner ones are blanked too, and what they
    interpolate stays."""
    if not _NESTED.search(text):
        return text
    inner: list[int] = []
    at = 0
    while m := _TOKENS["js"].search(text, at):
        at = m.end()
        if text[m.start()] == "`" and "${" in m.group(0):
            found: list[int] = []
            end = _template(text, m.start(), found, 0, code)
            if end < 0:
                break
            inner += found
            at = end
    if not inner:
        return text
    out = list(text)
    for i in inner:
        out[i] = "\n" if out[i] == "\n" else " "
    return "".join(out)


def _template(text: str, at: int, inner: list[int], deep: int, words: bool) -> int:
    """The end of the template that opens at `at`, or -1; in `inner` the backticks of those inside it and, with `words`,
    what they hold beside code."""
    i = at + 1
    while i < len(text):
        c = text[i]
        if words and deep and c != "`":
            inner += range(i, min(len(text), i + 1 + (c == "\\" or text[i:i + 2] == "${")))
        if c == "\\":
            i += 2
        elif c == "`":
            return i + 1
        elif c == "$" and text[i + 1:i + 2] == "{":
            i, depth = i + 2, 0
            while i < len(text):
                c = text[i]
                if c == "}" and not depth:
                    break
                depth += (c == "{") - (c == "}")
                if c in "\"'":
                    end = i + 1
                    while end < len(text) and text[end] not in (c, "\n"):
                        end += 2 if text[end] == "\\" else 1
                    if text[end:end + 1] == c:
                        i = end
                elif c == "`":
                    end = _template(text, i, inner, deep + 1, words) if deep < _DEEPEST else -1
                    if end < 0:
                        return -1
                    inner += [i, end - 1]
                    i = end - 1
                i += 1
            if words and deep and i < len(text):
                inner.append(i)
            i += 1
        else:
            i += 1
    return -1


def folded(text: str) -> str:
    """ASCII, each other character as `_`: the text that `_File` takes the names of a file from, so a name is looked for in this."""
    return text if text.isascii() else re.sub(r"[^\x00-\x7f]", "_", text)


def holds_name(name: str, text: str, raw: str) -> bool:
    """Whether the folded `text` holds the name. `_` is looked for as it is written: the `ρ` of `a.ρ` is folded to it."""
    return name in (text if name.strip("_") else raw)


class _File:
    """A file folded to ASCII, with its strings and comments, its brackets and its lines."""

    def __init__(self, text: str, suffix: str):
        self.ext = suffix
        self.text = folded(text)
        kind = _TOKENS_OF.get(suffix) or ("c" if suffix in _C_LIKE else None)
        self.kind = kind
        if kind == "js":
            self.text = whole_templates(literals.plain(self.text, suffix))
        self.strings: list[tuple[int, int]] = []    # with their quotes
        code, bare, at = [], [], 0                  # comments blanked; strings blanked too
        for start, end in literals.tokens(self.text, suffix, _TOKENS[kind]) if kind else ():
            token = self.text[start:end]
            between = self.text[at:start]
            blank = _blank(token)
            if token[0] in "\"'`r<":
                self.strings.append((start, end))
                code += [between, token]
                bare += [between, token[0], blank[1:-1], token[-1]]
            else:
                code += [between, blank]
                bare += [between, blank]
            at = end
        self.code = "".join(code) + self.text[at:]
        self.bare = "".join(bare) + self.text[at:]
        self.starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        self._moves: bool | None = None
        self._brackets: tuple[list[int], list[int]] | None = None
        self._closers: dict[int, int] = {}
        self._words: dict[str, list[int]] | None = None
        self._ends: list[int] | None = None

    @property
    def moves_output(self) -> bool:
        """Whether the file sends its output elsewhere. Asked of few files, so not looked for in every one."""
        if self._moves is None:
            self._moves = bool(_REDIRECTS.search(self.code))
        return self._moves

    def line_of(self, position: int) -> int:
        """The 0-based line of a position."""
        return bisect.bisect_right(self.starts, position) - 1

    def span(self, line: int) -> tuple[int, int]:
        """A 0-based line's start and end, without its newline."""
        end = self.starts[line + 1] - 1 if line + 1 < len(self.starts) else len(self.text)
        return self.starts[line], end

    def opener(self, position: int) -> int:
        """The position of the bracket open around this one, or -1."""
        places, tops = self.brackets()
        i = bisect.bisect_left(places, position) - 1
        return tops[i] if i >= 0 else -1

    def closer(self, opener: int) -> int:
        """The position of the bracket that closes this one, or the end of the file."""
        places, tops = self.brackets()
        if opener in self._closers:
            return self._closers[opener]
        i = bisect.bisect_left(places, opener)
        around = tops[i - 1] if i else -1
        for j in range(i + 1, len(places)):
            if tops[j] == around:
                return places[j]
        return len(self.bare)

    def brackets(self) -> tuple[list[int], list[int]]:
        """Each bracket's position, and the position of the one open after it (or -1)."""
        if self._brackets is None:
            places, tops, stack = [], [], []
            for m in _BRACKET.finditer(self.bare):
                if m.group(0) in "([{":
                    stack.append(m.start())
                elif stack:
                    self._closers[stack.pop()] = m.start()
                places.append(m.start())
                tops.append(stack[-1] if stack else -1)
            self._closers.update(dict.fromkeys(stack, len(self.bare)))
            self._brackets = places, tops
        return self._brackets

    def places(self, word: str) -> list[int]:
        """The positions where the code holds this word as one of its own. The file is read once for all its
        words: a pass that asks for the name on each of 20,000 lines stays linear."""
        if self._words is None:
            self._words = {}
            text, at = self.bare.translate(_NO_WORD), 0
            for w in text.split(" "):
                if w:
                    self._words.setdefault(w, []).append(at)
                at += len(w) + 1
        return self._words.get(word, [])

    def strings_from(self, start: int, end: int) -> list[tuple[int, int]]:
        """The string literals that begin between these two positions."""
        return self.strings[bisect.bisect_left(self.strings, (start, 0)):bisect.bisect_left(self.strings, (end, 0))]

    def dedent(self, line: int) -> int:
        """The first line after this one (which has code) that stands further left, or the number of lines."""
        if self._ends is None:
            self._ends, open_lines = [len(self.starts)] * len(self.starts), []
            for n in range(len(self.starts)):
                start, end = self.span(n)
                text = self.bare[start:end]
                indent = len(text) - len(text.lstrip(" \t"))
                if text.strip(" \t\r\n"):
                    while open_lines and open_lines[-1][1] > indent:
                        self._ends[open_lines.pop()[0]] = n
                    open_lines.append((n, indent))
        return self._ends[line]

    def string_at(self, position: int) -> tuple[int, int] | None:
        """The string literal this position is in."""
        i = bisect.bisect_right(self.strings, (position, len(self.text))) - 1
        return self.strings[i] if i >= 0 and position < self.strings[i][1] else None

    def only_prints(self, start: int, end: int) -> bool:
        """Whether this text is one print or log call to the console, with no call nested in it."""
        text = self.code[start:end]
        return bool(not self.moves_output and _PRINTS.match(text)
                    and not _CALL_IN_A_TEMPLATE.search(text)
                    and all(m.group(1) in _CONSOLE
                            for m in _FILE_ARGUMENT.finditer(self.bare[start:end])))

    def next_char(self, position: int) -> str:
        """The next character of code that is not white space, or the empty string."""
        for i in range(position, len(self.bare)):
            if self.bare[i] not in " \t\r\n":
                return self.bare[i]
        return ""

    def previous_char(self, position: int) -> str:
        """The character of code before this position that is not white space."""
        for i in range(position - 1, -1, -1):
            if self.bare[i] not in " \t\r\n":
                return self.bare[i]
        return ""

    def declares(self, line: int) -> tuple[str, int, int] | None:
        """(name, its position, the position after the `=`) where the line declares a name."""
        start, end = self.span(line)
        text = self.bare[start:end]
        kind = _DECLARES_OF.get(self.ext) or ("typed" if self.ext in _C_LIKE else None)
        if kind == "typed" and (m := _DEFINE.match(text)):
            return m.group(1), start + m.start(1), start + m.end()
        m = _DECLARES[kind].match(text) if kind else None
        if m is None or text[m.end():m.end() + 1] in ("=", "~", ">"):
            return None
        if kind == "py" and m.group(1) in _BLOCK_WORD:
            return None
        if kind == "typed" and _NOT_A_TYPE.match(text):
            return None
        if kind == "go" and not _GO_DECLARES.search(m.group(0)):
            return None
        return m.group(1), start + m.start(1), start + m.end()

    def in_a_class(self, position: int) -> bool:
        """Whether a statement here is an instance or class attribute, not a variable."""
        line = self.line_of(position)
        if self.ext == ".py":
            start, end = self.span(line)
            text = self.bare[start:end]
            indent = len(text) - len(text.lstrip(" \t"))
            while indent and line:
                line -= 1
                start, end = self.span(line)
                text = self.bare[start:end]
                body = text.lstrip(" \t")
                if not body.strip(" \t\r") or len(text) - len(body) >= indent:
                    continue
                m = _PY_BLOCK.match(text)
                if m:
                    return m.group(1) == "class"
                indent = len(text) - len(body)
            return False
        opener = self.opener(position)
        if self.ext not in _FIELDS or opener < 0 or self.bare[opener] != "{":
            return False
        head = max(self.bare.rfind(c, 0, opener) for c in ";{}") + 1
        start, _ = self.span(line)
        return bool(_CLASS.search(self.bare[head:opener])
                    and not _STATIC.search(self.bare[start:position]))

    def at_statement(self, line: int) -> bool:
        """Whether the line starts a statement: not inside a call's or a list's brackets."""
        opener = self.opener(self.starts[line])
        return opener < 0 or self.bare[opener] == "{"


def _blank(token: str) -> str:
    return re.sub(r"[^\n]", " ", token)


def _display_value(f: _File, k: int) -> str | None:
    """The display key string number `k` is the whole value of."""
    start, end = f.strings[k]
    if f.next_char(end) not in tuple(",)}]"):
        return None
    if k:
        a, b = f.strings[k - 1]
        key = f.text[a:b].strip("\"'`")
        if (_KEY_SEPARATOR.match(f.bare[b:start]) and _display_key(key)
                and f.previous_char(a) in tuple("{,[(")):
            shown = f.bare[f.opener(start)] == "{" or f.ext in (".rb", ".rake", ".php", ".swift")
            return key if shown else None
    before = f.bare[max(0, start - 200):start]
    m = _KEY_COLON.search(before) if f.ext in _COLON_LANGUAGES else None
    if m is None and f.ext in _EQUALS_LANGUAGES:
        m = _KEY_EQUALS.search(before)
    if m is None and f.ext in RUBY:
        m = _KEY_SYMBOL.search(before)
    opener = f.opener(start)
    if m is None or not _display_key(m.group(1)) or opener < 0:
        return None
    if f.bare[opener] == "(":
        head = f.bare[max(0, opener - 200):opener]
        callee = _CALLEE.search(head)
        # A key's label handed to a function that makes the key, and a parameter's default.
        shown = (callee and not _SELECTS.search(callee.group(1))
                 and not _DEFINES_FUNCTION.search(head))
    else:
        shown = f.bare[opener] == "{" and not (f.ext in _EQUALS_LANGUAGES and f.ext != ".cs")
    return m.group(1) if shown else None


def _display_key(name: str) -> bool:
    return name.replace("_", "").replace("-", "").lower() in DISPLAY_KEYS


def _list_name(f: _File, k: int) -> tuple[str, str] | None:
    """The name of the plain list string number `k` is an element of, where that name selects no
    algorithm, and what it is: `words` or `list`."""
    start, end = f.strings[k]
    opener = f.opener(start)
    if opener < 0 or f.next_char(end) not in tuple(",)}]"):
        return None
    if f.previous_char(start) not in tuple("([{,"):
        return None
    line = f.line_of(opener)
    found = f.declares(line)
    if (found is None or found[2] > opener or not _LIST_PREFIX.match(f.bare[found[2]:opener])
            or not f.at_statement(line) or f.in_a_class(found[1])):
        return None
    if _WORDS.search(found[0]):
        return found[0], "words"
    return None if _SELECTS.search(found[0]) else (found[0], "list")


def _declared_name(f: _File, line: int, inside: list[int]) -> str | None:
    """The variable the line declares, where its whole right-hand side is one string literal."""
    found = f.declares(line)
    if found is None or len(inside) != 1:
        return None
    name, at, after = found
    start, end = f.strings[inside[0]]
    if start < after or not _STRING_PREFIX.match(f.bare[after:start]):
        return None
    rest = f.bare[end:f.span(line)[1]].strip(" \t\r")
    if rest not in ("", ";"):
        return None
    if not rest and (f.ext in _C_LIKE and f.ext not in (".kt", ".kts", ".scala", ".swift")
                     or f.ext == ".php" or f.next_char(end) in tuple(".,+?:%&|*/<>=)]")):
        return None
    if not f.at_statement(line) or f.in_a_class(at):
        return None
    return name


def _refers(f: _File, name: str, kind: str) -> bool:
    """Whether the file reads this name: anywhere but in a comment, where it is declared, or on a
    line that only prints or logs it. A string that holds it counts (`getattr(cfg, "kem_alg")`).
    A list (`list`, `words`) may also be looped over to print it, one of `words` tested for
    membership."""
    for m in re.finditer(r"(?<![A-Za-z0-9_])" + name + r"(?![A-Za-z0-9_])", f.code):
        line = f.line_of(m.start())
        start, end = f.span(line)
        if end - start > _LONGEST_LINE:
            return True
        found = f.declares(line)
        if found and found[1] == m.start():
            continue
        if f.only_prints(start, end) and f.at_statement(line):
            continue
        if kind == "words" and _tests_membership(f, start, m.start(), m.end()):
            continue
        if kind != "var" and _loop_only_prints(f, line, m.start(), m.end()):
            continue
        return True
    return False


def _tests_membership(f: _File, start: int, at: int, after: int) -> bool:
    before = f.bare[start:at]
    if _MEMBER_CALL.match(f.bare[after:after + 40]) or _MEMBER_OF.search(before):
        return True
    if (f.ext not in _IN_LANGUAGES or not _IN.search(before)
            or f.next_char(after) in tuple("[.(+|&-*%")):
        return False
    # `for w in words` is a loop; `for t in ts if t not in words` tests.
    loops = [m.end() for m in _FOR_WORD.finditer(before)]
    return not loops or len(_IN_WORD.findall(before[loops[-1]:])) > 1


def _loop_only_prints(f: _File, line: int, at: int, after: int) -> bool:
    """Whether this is the list of a `for` loop whose body only prints."""
    start, end = f.span(line)
    before, rest = f.bare[start:at], f.bare[after:end]
    if f.ext == ".php":
        m = _LOOP_PHP_AFTER.match(rest) if _LOOP_PHP.match(before) else None
    else:
        m = _LOOP_AFTER.match(rest) if _LOOP.match(before) else None
    if m is None or (m.group(1) == ":") != (f.ext == ".py"):
        return False
    body = after + m.end()
    parts: list[tuple[int, int]] = []
    if f.ext != ".py":
        close, at = f.closer(body - 1), body
        for i in range(body, close):
            if f.bare[i] in "\n;":
                parts.append((at, i))
                at = i + 1
        parts.append((at, close))
    elif f.code[body:end].strip(" \t\r"):
        parts.append((body, end))
    else:
        indent = len(before) - len(before.lstrip(" \t"))
        while line + 1 < len(f.starts):
            line += 1
            start, end = f.span(line)
            text = f.code[start:end]
            if text.strip(" \t\r"):
                if len(text) - len(text.lstrip(" \t")) <= indent:
                    break
                parts.append((start, end))
    return all(f.only_prints(a, b) for a, b in parts if f.code[a:b].strip(" \t\r"))


def _selects_with(f: _File, key: str) -> bool:
    """Whether the file reads this display key back in a call that selects:
    `KeyEncapsulation(row["label"])`, `Kem.create(row.label)`, `encaps(cfg.get("label"))`."""
    if f.kind in (None, "json"):
        return False
    for m in re.finditer("(?i)" + re.escape(key), f.code):
        a, b = m.span()
        if f.code[b:b + 1].isalnum() or f.code[b:b + 1] == "_":
            continue
        string = f.string_at(a)
        if string is None:
            symbol = f.ext in RUBY and f.code[a - 1:a] == ":"
            if not symbol:
                before = f.code[max(0, a - 4):a].lower()
                a -= 4 if before == "get_" else 3 if before.endswith("get") else 0
                if f.code[a - 1:a] != "." and f.code[max(0, a - 2):a] != "->":
                    continue
                place = a
            first, last = a - 1, b
        else:
            symbol = True
            first, last = string
            if (a, b) != (first + 1, last - 1):
                continue
        if symbol:
            place = f.opener(first)
            if place < 0 or f.previous_char(first) != f.bare[place]:
                continue
            if f.bare[place] == "[":
                if (f.next_char(last) != "]"
                        or not (f.previous_char(place).isalnum() or f.previous_char(place) in tuple("_)]"))):
                    continue
            elif f.bare[place] != "(" or not _GETS.search(f.bare[max(0, place - 60):place]):
                continue
        opener = f.opener(place)
        while opener >= 0:
            if f.bare[opener] == "(":
                callee = _CALLEE.search(f.bare[max(0, opener - 200):opener])
                if callee and _SELECTS.search(callee.group(1)):
                    return True
            opener = f.opener(opener)
        if f.ext in RUBY:
            m = _RUBY_CALL.match(f.bare[f.starts[f.line_of(place)]:place])
            if m and _SELECTS.search(m.group(1)):
                return True
    return False


def _patterns(algorithm: str) -> list[re.Pattern]:
    from .detectors import ALGORITHM_PATTERNS
    return [pattern for name, _, pattern in ALGORITHM_PATTERNS if name == algorithm]


def value_names(text: str, line: int, algorithm: str) -> bool:
    """Whether a string literal that is the value or the default of an annotated Python name on
    this line (from 1) names the algorithm: `alg: str = "ML-KEM-768"`, not `k: "MLKEM768Key"`."""
    f = _File(text, ".py")
    if not 0 < line <= len(f.starts):
        return False
    start, end = f.span(line - 1)
    for a, b in f.strings:
        if not start <= a < end or b > end:
            continue
        at = a
        while at > start and f.bare[at - 1] in "rRbBuUfF":
            at -= 1
        while f.previous_char(at) != "=" and at >= 0:
            at = f.opener(at)
        if at >= 0 and any(p.search(f.text[a:b]) for p in _patterns(algorithm)):
            return True
    return False


def mark(repo_path: Path, by_file: dict[str, list[dict[str, Any]]], texts: dict[str, str],
         constants: list[tuple[dict[str, Any], str, str, bool]], scan_result: dict[str, Any]) -> None:
    """Set `offered` on the rows (by file) whose line only declares or shows the algorithm, and on
    the `constants` (row, file, name, whether its own file is still to be read) that no file reads.
    `texts` holds the text of each of those files."""
    # row, file, shape, the names that must not be read with their kind, the display keys,
    # whether the row's own file counts
    wait: list[tuple[dict[str, Any], str, str, set[tuple[str, str]], set[str], bool]] = [
        (item, path, "constant", {(folded(name), "var")}, set(), own) for item, path, name, own in constants]
    files: dict[str, _File] = {}
    for path in {path for _, path, _, _ in constants} - set(by_file):
        files[path] = _File(texts[path], pathname.suffix(path).lower())
    for path, items in by_file.items():
        f = files[path] = _File(texts[path], pathname.suffix(path).lower())
        begins = [s for s, _ in f.strings]
        for item in items:
            line = item["line"] - 1
            if not 0 <= line < len(f.starts):
                continue
            start, end = f.span(line)
            if end - start > _LONGEST_LINE:
                continue
            inside = [k for k in range(bisect.bisect_left(begins, start),
                                       bisect.bisect_left(begins, end)) if f.strings[k][1] <= end]
            if not inside:
                continue
            name = _declared_name(f, line, inside)
            if name:
                wait.append((item, path, "declared_only", {(name, "var")}, set(), True))
                continue
            keys: set[str] = set()
            names: set[tuple[str, str]] = set()
            whole = left = f.code[start:end]
            for k in inside:
                a, b = f.strings[k]
                key = _display_value(f, k)
                if key:
                    keys.add(key.lower())
                else:
                    of = _list_name(f, k)
                    if of is None:
                        continue
                    names.add(of)
                left = left[:a - start] + " " * (b - a) + left[b - start:]
            if left == whole:
                continue
            # What is left of the line must not name the algorithm (`"value": "ML-KEM-768"`).
            patterns = _patterns(item["algorithm"])
            if (any(p.search(left) for p in patterns)
                    or not any(p.search(whole) for p in patterns)):
                continue
            wait.append((item, path, "display_text" if keys else "word_list", names, keys, True))
    names = {name for *_, names, _, _ in wait for name in names}
    keys = {key for *_, keys, _ in wait for key in keys}
    if not names and not keys:
        return
    read: dict[tuple[str, str], set[str]] = {}                   # name -> files that read it
    selects: set[str] = set()                                    # display keys read to select
    unread = [p for p in scan_result.get("files_skipped") or []
              if pathname.suffix(p).lower() in UNREAD_COMPONENTS]
    for path in {**dict.fromkeys(files), **dict.fromkeys(scan_result.get("files_read") or []),
                 **dict.fromkeys(unread)}:
        suffix = pathname.suffix(path).lower()
        if suffix in _PROSE:
            continue
        f = files.get(path)
        if f is None:
            try:
                raw = (repo_path / path).read_bytes()
            except OSError:
                continue
            raw = raw.replace(b"\0", b"")               # UTF-16
            written = raw.decode("utf-8", "replace")
            text = folded(written)
            lowered = text.lower() if keys else ""
            if not any(holds_name(name, text, written) for name, _ in names) and not any(key in lowered for key in keys):
                continue
            f = _File(text, suffix)
        for name in names:
            if name[0] in f.code and _refers(f, *name):
                read.setdefault(name, set()).add(path)
        selects |= {key for key in keys - selects if _selects_with(f, key)}
    for item, path, shape, names, keys, own in wait:
        if keys & selects or any(read.get(name, set()) - (set() if own else {path}) for name in names):
            continue
        item.setdefault("offered", shape)
