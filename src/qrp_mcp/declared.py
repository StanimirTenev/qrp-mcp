"""A post-quantum name that is only declared or shown (ZA-OPRAVYANE rows 1017 and 892).

`display_label = "ML-KEM-768"` alone in a tree read as `pqc_ready`: preproc.mark_offered knew an
UPPERCASE constant and a C declaration only. This pass reads the rest of the lines that name a
post-quantum algorithm in a string and use it nowhere:

* `declared_only` -- a variable, of any case, whose whole right-hand side is one string literal and
  whose name no file the scan read refers to, except on a line that only prints or logs it;
* `display_text`  -- the value of a display key (`label`, `title`, `help` ...) in a dict, a JSON
  object or a keyword argument;
* `word_list`     -- an element of a list whose name selects no algorithm.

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
from . import pathname

DISPLAY_KEYS = frozenset({
    "label", "title", "caption", "description", "tooltip", "placeholder", "help", "helptext",
    "message", "text", "displayname", "displaylabel"})
# A name holding one of these may select an algorithm; matched anywhere in it (`supported_groups`,
# `kexAlgs`), and wide on purpose: what it catches stays a use.
_SELECTS = re.compile(
    r"(?i)alg|kem|kex|group|curve|cipher|suite|sig|scheme|mechanism|key|crypt|pq|tls|ssl|ssh|hash|"
    r"hybrid|support|enabl|allow|accept|prefer|default|profile|provider|offer|proposal|param|"
    r"method|exchange|encaps|select|choice|option|config|setting|polic")
# A list of words or of texts, whether or not the code reads it.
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
_TOKENS_OF = {".py": "py", ".rb": "rb", ".php": "php", ".js": "js", ".mjs": "js", ".ts": "js",
              ".go": "go", ".json": "json"}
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
_DECLARES_OF = {".py": "py", ".rb": "rb", ".php": "php", ".js": "js", ".mjs": "js", ".ts": "js",
                ".go": "go", ".kt": "val", ".kts": "val", ".scala": "val", ".swift": "val",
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
_COLON_LANGUAGES = frozenset({".js", ".mjs", ".ts", ".rb", ".swift", ".rs", ".go", ".php", ".cs"})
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

_PROSE = frozenset({".md", ".rst", ".adoc"})
_LONGEST_LINE = 20_000      # a longer line (minified code) is not read: what it names stays a use


class _File:
    """A file folded to ASCII, with its strings and comments, its brackets and its lines."""

    def __init__(self, text: str, suffix: str):
        self.ext = suffix
        self.text = text if text.isascii() else re.sub(r"[^\x00-\x7f]", "_", text)
        kind = _TOKENS_OF.get(suffix) or ("c" if suffix in _C_LIKE else None)
        self.kind = kind
        self.strings: list[tuple[int, int]] = []    # with their quotes
        code, bare, at = [], [], 0                  # comments blanked; strings blanked too
        for m in _TOKENS[kind].finditer(self.text) if kind else ():
            start, end = m.span()
            token = m.group(0)
            between = self.text[at:start]
            blank = _blank(token)
            if token[0] in "\"'`r":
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
        self._brackets: tuple[list[int], list[int]] | None = None

    def line_of(self, position: int) -> int:
        """The 0-based line of a position."""
        return bisect.bisect_right(self.starts, position) - 1

    def span(self, line: int) -> tuple[int, int]:
        """A 0-based line's start and end, without its newline."""
        end = self.starts[line + 1] - 1 if line + 1 < len(self.starts) else len(self.text)
        return self.starts[line], end

    def opener(self, position: int) -> int:
        """The position of the bracket open around this one, or -1."""
        if self._brackets is None:
            places, tops, stack = [], [], []
            for m in _BRACKET.finditer(self.bare):
                if m.group(0) in "([{":
                    stack.append(m.start())
                elif stack:
                    stack.pop()
                places.append(m.start())
                tops.append(stack[-1] if stack else -1)
            self._brackets = places, tops
        places, tops = self._brackets
        i = bisect.bisect_left(places, position) - 1
        return tops[i] if i >= 0 else -1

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


def _display_value(f: _File, k: int) -> bool:
    """Whether string number `k` is the whole value of a display key."""
    start, end = f.strings[k]
    if f.next_char(end) not in tuple(",)}]"):
        return False
    if k:
        a, b = f.strings[k - 1]
        if (_KEY_SEPARATOR.match(f.bare[b:start])
                and _display_key(f.text[a:b].strip("\"'`"))
                and f.previous_char(a) in tuple("{,[(")):
            return f.bare[f.opener(start)] == "{" or f.ext in (".rb", ".php", ".swift")
    before = f.bare[max(0, start - 200):start]
    m = _KEY_COLON.search(before) if f.ext in _COLON_LANGUAGES else None
    if m is None and f.ext in _EQUALS_LANGUAGES:
        m = _KEY_EQUALS.search(before)
    if m is None and f.ext == ".rb":
        m = _KEY_SYMBOL.search(before)
    opener = f.opener(start)
    if m is None or not _display_key(m.group(1)) or opener < 0:
        return False
    if f.bare[opener] == "(":
        head = f.bare[max(0, opener - 200):opener]
        callee = _CALLEE.search(head)
        # A key's label handed to a function that makes the key, and a parameter's default.
        return bool(callee and not _SELECTS.search(callee.group(1))
                    and not _DEFINES_FUNCTION.search(head))
    return f.bare[opener] == "{" and not (f.ext in _EQUALS_LANGUAGES and f.ext != ".cs")


def _display_key(name: str) -> bool:
    return name.replace("_", "").replace("-", "").lower() in DISPLAY_KEYS


def _list_name(f: _File, k: int) -> str | None:
    """The name of the plain list string number `k` is an element of, where that name selects no
    algorithm."""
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
    return found[0] if _WORDS.search(found[0]) or not _SELECTS.search(found[0]) else None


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


def _refers(f: _File, name: str) -> bool:
    """Whether the file reads this name: anywhere but in a comment, where it is declared, or on a
    line that only prints or logs it. A string that holds it counts (`getattr(cfg, "kem_alg")`)."""
    for m in re.finditer(r"(?<![A-Za-z0-9_])" + name + r"(?![A-Za-z0-9_])", f.code):
        line = f.line_of(m.start())
        start, end = f.span(line)
        if end - start > _LONGEST_LINE:
            return True
        found = f.declares(line)
        if found and found[1] == m.start():
            continue
        text = f.code[start:end]
        if _PRINTS.match(text) and not _CALL_IN_A_TEMPLATE.search(text) and f.at_statement(line):
            continue
        return True
    return False


def _patterns(algorithm: str) -> list[re.Pattern]:
    from .detectors import ALGORITHM_PATTERNS
    return [pattern for name, _, pattern in ALGORITHM_PATTERNS if name == algorithm]


def mark(repo_path: Path, by_file: dict[str, list[dict[str, Any]]], texts: dict[str, str],
         files_read: list[str]) -> None:
    """Set `offered` on the rows (by file) whose line only declares or shows the algorithm.
    `texts` holds the text of each of those files."""
    wait: list[tuple[dict[str, Any], str, str, set[str]]] = []   # row, path, shape, names
    files: dict[str, _File] = {}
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
                wait.append((item, path, "declared_only", {name}))
                continue
            shown, names, left = 0, set(), f.code[start:end]
            whole = left
            for k in inside:
                a, b = f.strings[k]
                if _display_value(f, k):
                    shown += 1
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
            names = {n for n in names if not _WORDS.search(n)}
            wait.append((item, path, "display_text" if shown else "word_list", names))
    wanted = {(path, name) for _, path, _, names in wait for name in names}
    read = {(path, name) for path, name in wanted if _refers(files[path], name)}
    open_names = {name for path, name in wanted - read}
    elsewhere: dict[str, set[str]] = {}                          # name -> files that read it
    for path in files_read if open_names else ():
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
            if not any(name.encode() in raw for name in open_names):
                continue
            f = _File(raw.decode("utf-8", "replace"), suffix)
        for name in open_names:
            if name in f.code and _refers(f, name):
                elsewhere.setdefault(name, set()).add(path)
    for item, path, shape, names in wait:
        if not any((path, name) in read or elsewhere.get(name) for name in names):
            item.setdefault("offered", shape)
