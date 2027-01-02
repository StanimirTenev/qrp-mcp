"""What a function of the scanned tree does, read from its body (ZA-OPRAVYANE row 1031, third part).

`notuse` takes a name for an operation from its words: `rsa_sign(...)`. Such a word is no proof, so
`Tree.says` asks where the call goes:

* to a library the scanner's own tables name (data/operation_roots.json): `use`;
* to a function or a macro of the tree: its body is read, and the bodies of the functions of the tree it
  calls, three deep. One that reaches a call of such a library is a `use`; one that computes itself, on bits
  or modulo a number (the implementation of an algorithm), is `own`; one that was read whole and does
  neither is `idle`; where definitions differ, or something in it cannot be followed, `open`;
* anywhere else: `open`.

C and C++, Go, Rust, Java, C#, JavaScript and TypeScript, Python and Kotlin. The definitions of all files are found
in one pass, once. A function on a line of more than 2,000 characters (a minified file) has no body here: `open`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, NamedTuple

from .literals import plain

ROOTS = json.loads((Path(__file__).with_name("data") / "operation_roots.json").read_text(encoding="utf-8"))
_LANG = {".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c", ".inc": "c",
         ".go": "go", ".rs": "rs", ".java": "java", ".cs": "cs", ".py": "py", ".kt": "kt", ".kts": "kt",
         **dict.fromkeys((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"), "js")}
_DEEP, _MOST, _LONGEST, _MINIFIED = 3, 40, 60_000, 2_000
_HEAD = re.compile(r"\)[ \t\r\n]*(?:(?:const|noexcept|override|final|throws[^{};()]*)[ \t\r\n]*)*\{")
_DEFINE = re.compile(r"(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_][A-Za-z0-9_]*)")
_GO = re.compile(r"(?m)^func[ \t]*(?:\([^()\n]*\)[ \t]*)?([A-Za-z_][A-Za-z0-9_]*)")
_RS = re.compile(r"\bfn[ \t]+([A-Za-z_][A-Za-z0-9_]*)", re.A)
_PY = re.compile(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)")
_KT = re.compile(r"\bfun[ \t]+(?:<[^<>\n]*>[ \t]+)?(?:[A-Za-z_][A-Za-z0-9_.<>?, ]*\.)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(")
_JS_HEAD = re.compile(r"\)[ \t\r\n]*(?::[^{}();=\n]*)?\{")
_JS_GIVEN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*[:=][ \t]*(?:async[ \t]+)?function\b[ \t]*\*?[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*)?[ \t]*\Z")
_JS_ARROW = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*[:=][ \t\r\n]*(?:async[ \t]+)?(?:\([^()]*\)|[A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=;(){}\n]*)?=>")
_JS_IMPORT = re.compile(r"""(?m)^[ \t]*(?:import|export)[ \t]+(?:type[ \t]+)?([^'"`;()=]*?)[ \t\r\n]*\bfrom[ \t]*['"]([^'"\n]+)['"]""")
_JS_REQUIRE = re.compile(r"""\b(?:const|let|var|import)[ \t]+([A-Za-z_][A-Za-z0-9_]*|\{[^{}]*\})[ \t]*=[ \t]*(?:await[ \t]+import|(?:[A-Za-z_][A-Za-z0-9_]*[ \t]*\([ \t]*)?require)[ \t]*\([ \t]*['"]([^'"\n]+)['"]""")
_PY_FROM = re.compile(r"(?m)^[ \t]*from[ \t]+([A-Za-z0-9_.]+)[ \t]+import[ \t]+(\([^()]*\)|[^\n#;(]+)")
_PY_IMPORT = re.compile(r"(?m)^[ \t]*import[ \t]+([A-Za-z0-9_., \t]+)")
_KT_IMPORT = re.compile(r"(?m)^[ \t]*import[ \t]+([A-Za-z0-9_.]+)\.([A-Za-z0-9_]+|\*)(?:[ \t]+as[ \t]+([A-Za-z0-9_]+))?[ \t]*;?[ \t]*$")
_CLASS = re.compile(r"\b(?:class|object|interface)[ \t]+([A-Za-z_][A-Za-z0-9_]*)", re.A)
_GO_IMPORT = re.compile(r'(?m)^[ \t]*(?:import[ \t]+)?(?:([A-Za-z0-9_.]+)[ \t]+)?"([^"\n]+)"')
_RS_USE = re.compile(r"(?m)^[ \t]*(?:pub(?:\([a-z]+\))?[ \t]+)?use[ \t]+(?:::)?([A-Za-z0-9_]+)([^;]*);")
_JAVA_IMPORT = re.compile(r"(?m)^[ \t]*import[ \t]+(?:static[ \t]+)?([A-Za-z0-9_.]+)\.([A-Za-z0-9_]+|\*)[ \t]*;")
_RS_TYPE = re.compile(r"\b(?:struct|enum|union|trait|type|for|impl(?:<[^<>{};]*>)?)[ \t]+([A-Za-z_][A-Za-z0-9_]*)", re.A)
_BUILDS = re.compile(r"[A-Za-z0-9_\]]\{|\bnew\b|\breturn[ \t]+[|{(]*func\b", re.A)
_NAMED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_SPACE = " \t\r\n"
_NO_CALL = frozenset("""if for while switch catch foreach using lock synchronized fixed return sizeof defined match loop else do func fn
new delete throw typeof alignof decltype and or not in case go defer select static_cast reinterpret_cast const_cast dynamic_cast""".split())
_GO_BUILT_IN = frozenset("""append cap clear close complex copy delete imag len make max min new panic print println real recover string
byte rune error bool int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 uintptr float32 float64""".split())
# What the language itself brings and that is no cryptography, in the languages where every function may be a method.
_BUILT_IN = {
    "py": frozenset("""abs all any ascii bin bool bytearray bytes callable chr dict divmod enumerate filter float format frozenset getattr
hasattr hex id int isinstance issubclass iter len list map max memoryview min next object oct ord print range repr reversed round set
setattr slice sorted str sum super tuple type vars zip if while for return assert not and or in is lambda with except elif yield await del raise
else pow""".split()),
    "js": frozenset("""parseInt parseFloat isNaN isFinite String Number Boolean BigInt Symbol Array Object Uint8Array Error TypeError RangeError
require super await yield async of typeof void encodeURIComponent decodeURIComponent atob btoa""".split()),
    "kt": frozenset("""println print require requireNotNull check checkNotNull error listOf mutableListOf arrayOf setOf mapOf byteArrayOf intArrayOf
ByteArray IntArray String when lazy super this init""".split()),
}
_BUILT_IN_HEADS = {"js": frozenset({"Math", "JSON", "Object", "Array", "Number", "String", "console"}), "py": frozenset(), "kt": frozenset()}
_DEFINES = frozenset({"def", "function", "fun", "class"})
_TYPED = ("rs", "js", "py", "kt")          # a type's functions are looked for in the files that define the type
# Modular exponentiation by the language's own big numbers.
_POWERS = ("modpow", "powm", "modexp", "expmod", "exptmod")
_WITH_A_KEY = ("sign", "verif", "crypt", "exchange", "derive", "encaps", "decaps", "unwrap")
_NO_KEYS = ("hashlib", "hmac", "secrets")          # libraries without keys: an object of theirs signs nothing

def _unversioned(path: str) -> str:
    """A Go module's path without its major version: github.com/golang-jwt/jwt/v5."""
    parts = path.split("/")
    return "/".join(p for i, p in enumerate(parts) if not (i and p[:1] == "v" and p[1:].isdigit()))


_PREFIXES = tuple(ROOTS["c_prefixes"])
_C_NAMES, _GO_PATHS, _CRATES = frozenset(ROOTS["c_names"]), frozenset(_unversioned(p) for p in ROOTS["go"]), frozenset(ROOTS["rust"])
_GO_LAST = frozenset(p.rsplit("/", 1)[-1] for p in _GO_PATHS) - {"", "crypto", "go", "rand", "auth"}
_GO_PARENTS = tuple(p for p in ROOTS["go"] if p.endswith("/"))
_PACKAGES, _CLASSES = tuple(ROOTS["java"]), frozenset(ROOTS["java_classes"])
_CS_CLASSES = frozenset(ROOTS["cs_classes"])
_CS_NAMES = frozenset(ROOTS["cs_names"])
_FAMILIES = frozenset(ROOTS["families"])
_PY_ROOTS, _JS_ROOTS, _JS_GLOBALS = tuple(ROOTS["python"]), tuple(ROOTS["js"]), frozenset(ROOTS["js_globals"])


def _named_after(name: str) -> bool:
    """Whether a package is named after an algorithm: ed25519_dalek, p256, go-rsa."""
    return any(w in _FAMILIES for w in name.lower().replace("-", "_").split("_"))


def definitions(text: str, lang: str) -> list[tuple[str, int]]:
    """(name, where its parameters or a macro's text begin) of every definition, in one pass."""
    if lang in ("go", "rs", "py"):
        return [(m.group(1), m.end()) for m in {"go": _GO, "rs": _RS, "py": _PY}[lang].finditer(text)]
    if lang == "kt":
        return [(m.group(1), m.end() - 1) for m in _KT.finditer(text)]
    out = []
    if lang == "js":
        out = [(m.group(1), m.end()) for m in _JS_ARROW.finditer(text)]
    for m in (_JS_HEAD if lang == "js" else _HEAD).finditer(text):
        i, depth, stop = m.start(), 0, max(0, m.start() - 3000)
        while i >= stop:
            c = text[i]
            if c == ")":
                depth += 1
            elif c == "(":
                depth -= 1
                if not depth:
                    break
            elif c in ";{}":
                i = -1
                break
            i -= 1
        if i < stop:
            continue
        end = i
        while end and text[end - 1] in _SPACE:
            end -= 1
        start = end
        while start and text[start - 1] in _WORD:
            start -= 1
        name = text[start:end]
        if lang == "js" and (name in ("", "function") or name == "async"):
            given = _JS_GIVEN.search(text, max(0, end - 200), end)          # exports.sign = function (key) {
            name = given.group(1) if given else ""
        elif lang == "js" and text[max(0, start - 12):start].rstrip(" \t*").endswith("function"):
            given = _JS_GIVEN.search(text, max(0, start - 200), end)        # sign: function sign2(key) {: both names
            if given and given.group(1) != name:
                out.append((given.group(1), i))
        if name and not name[0].isdigit() and name not in _NO_CALL and not (
                lang == "c" and text[text.rfind("\n", 0, start) + 1:start].lstrip(" \t")[:1] == "#"):      # #if AT_LEAST(1, 1) and a block
            out.append((name, i))
    if lang == "c":
        out += [(m.group(1), m.end()) for m in _DEFINE.finditer(text)]
    return out


_PLAIN_CODE = re.compile(r"[A-Za-z0-9_ \t\r\n().,;:=+*&|<>!?%^~\[\]-]+")


def code_of(text: str, at: int, lang: str, macro: bool) -> str | None:
    """The body that begins after `at`, its strings and comments blanked, or None where there is none."""
    if lang == "py":
        return _python(text, at)
    out: list[str] = []
    i, depth, round_, began, size = at, 0, 0, macro, len(text)
    short = lang == "js" and text[at - 2:at] == "=>"                     # x => y(x), and Kotlin's fun f(x) = y(x)
    if short:
        while text[i:i + 1] in (" ", "\t", "\r", "\n") and text[i:i + 1]:
            i += 1
        short, began = text[i:i + 1] != "{", text[i:i + 1] != "{"
    if macro and text[i:i + 1] == "(":                                  # over the parameters
        i = text.find(")", i) + 1
        if not i:
            return None
    while i < size and len(out) < _LONGEST:
        c, two = text[i], text[i:i + 2]
        if two == "//":
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        if two == "/*":
            i = text.find("*/", i + 2) + 2
            if i < 2:
                break
            out.append(" ")
            continue
        if c == "#" and lang == "c" and not macro and not text[text.rfind("\n", 0, i) + 1:i].strip(" \t"):
            i = text.find("\n", i)                                      # #if AT_LEAST(1, 1): no call of the body
            if i < 0:
                break
            continue
        if c == "/" and lang == "js" and _regular(text, i):
            i = _over_regular(text, i)
            out.append('"')
            continue
        if short:
            if c in ";," and depth <= 0 or c in ")]}" and depth <= 0 or c == "\n" and depth <= 0 and _ends(text, i, out):
                return "".join(out)
            depth += (c in "([{") - (c in ")]}")
        if c == "\n" and macro:
            back = i - 1
            while back > at and text[back] == "\r":
                back -= 1
            if text[back] != "\\":
                return "".join(out)
        if c in "\"`" or c == "'" and (text[i + 1:i + 2] == "\\" or text[i + 2:i + 3] == "'"):
            from_ = i
            if lang == "kt" and text[i:i + 3] == '"""':
                i = text.find('"""', i + 3) + 3
                if i < 3:
                    break
            else:
                i += 1
                while i < size and text[i] != c:
                    i += 2 if text[i] == "\\" and (c != "`" or lang == "js") else 1
                i += 1
            out.append('$"' if lang in ("js", "kt") and "${" in text[from_:i] else '"')      # `${sign(x)}`: a call that is not read
            continue
        if not macro:
            if not began:
                round_ += (c == "(") - (c == ")")
                if lang == "kt" and round_ <= 0 and c == "=":
                    began = short = True
                    i += 1
                    continue
                if lang == "kt" and round_ <= 0 and c == "\n" and text[i:i + 200].lstrip(_SPACE)[:1] not in ("{", "=", ":"):
                    return None                                         # an interface's function
                if c in ";}" and round_ <= 0 or c == "\n" and lang == "go" and round_ <= 0:
                    return None                                         # a declaration
                if c == "{" and round_ <= 0:
                    began, depth = True, 1
                i += 1
                continue
            if not short:
                depth += (c == "{") - (c == "}")
                if not depth:
                    return "".join(out)
        out.append(c)
        i += 1
        if began and not macro and not short:                           # over what no rule above looks at, a character a time in `out`
            plain = _PLAIN_CODE.match(text, i, i + _LONGEST - len(out))
            if plain:
                out += plain.group(0)
                i = plain.end()
    return "".join(out) if (macro or short) and i >= size else None


def _regular(text: str, at: int) -> bool:
    """Whether the `/` begins a regular expression of JavaScript: where a value is expected."""
    i = at - 1
    while i >= 0 and text[i] in " \t":
        i -= 1
    return i < 0 or text[i] in "=(,:[!&|?{};\n" or text[max(0, i - 5):i + 1] == "return"


def _over_regular(text: str, at: int) -> int:
    i, inside = at + 1, False
    while i < len(text) and text[i] != "\n":
        c = text[i]
        if c == "\\":
            i += 1
        elif c == "[":
            inside = True
        elif c == "]":
            inside = False
        elif c == "/" and not inside:
            return i + 1
        i += 1
    return at + 1


def _ends(text: str, at: int, out: list[str]) -> bool:
    """Whether the expression ends with this line: nothing before the line's end or after it carries on."""
    before = "".join(out[-40:]).rstrip(_SPACE)
    return bool(before) and before[-1] not in "=(,+-*/&|?:<>{[" and text[at:at + 200].lstrip(_SPACE)[:1] not in tuple(".?:&|+-*/{=")


def _python(text: str, at: int) -> str | None:
    """The body of the `def` whose parameters begin at `at`, its strings and comments blanked."""
    out: list[str] = []
    line = text.rfind("\n", 0, at) + 1
    indent = len(text[line:at]) - len(text[line:at].lstrip(" \t"))
    i, depth, began, size, first = at, 0, False, len(text), True
    while i < size and len(out) < _LONGEST:
        c = text[i]
        if c == "#":
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        if c in "\"'":
            close = c * 3 if text[i:i + 3] == c * 3 else c
            mark = text[max(0, i - 2):i].lower()
            from_ = i
            i += len(close)
            while i < size and text[i:i + len(close)] != close and (len(close) == 3 or text[i] != "\n"):
                i += 2 if text[i] == "\\" else 1
            i += len(close)
            if began:
                out.append('$"' if "f" in mark and "(" in text[from_:i] else '"')                # f"{sign(x)}": a call that is not read
            continue
        depth += (c in "([{") - (c in ")]}")
        if c == "\n" and depth <= 0 and began:
            j = i + 1
            while True:                                                 # the next line that says something
                k = j
                while text[k:k + 1] in (" ", "\t") and text[k:k + 1]:
                    k += 1
                if text[k:k + 1] not in ("\n", "\r", "#"):
                    break
                j = text.find("\n", k) + 1
                if not j:
                    return "".join(out)
            if k >= size or k - j <= indent or not first:
                return "".join(out)
        if not began:
            if c == ":" and depth <= 0:
                began = True
                first = text[i + 1:i + 300].split("\n")[0].split("#")[0].strip(" \t\r") == ""      # def f(x): return y
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out) if began and i >= size else None


def calls(code: str) -> tuple[list[list[str]], bool]:
    """The calls of a body as the parts of their names, and whether one goes through a pointer."""
    out, pointer = [], False
    for at in range(len(code)):
        if code[at] != "(":
            continue
        end = at
        while end and code[end - 1] in _SPACE:
            end -= 1
        if end and code[end - 1] == "!":
            end -= 1
        if end and code[end - 1] == ">" and code[max(0, end - 2):end - 1] not in ("-", "="):          # name<T>(
            back, depth = end, 0
            while back and end - back < 200 and code[back - 1] not in ";{}":
                back -= 1
                depth += (code[back] == ">") - (code[back] == "<")
                if not depth:
                    break
            if code[back] == "<":
                end = back - 2 if code[max(0, back - 2):back] == "::" else back
        if end and code[end - 1] == ")":
            back, depth = end, 0
            while back and end - back < 200:
                back -= 1
                depth += (code[back] == ")") - (code[back] == "(")
                if not depth:
                    break
            pointer |= code[back:back + 2] == "(*" and code[back + 2:end - 1].strip(_SPACE)[-1:] not in ("*", "")
            continue
        parts: list[str] = []
        while end:
            start = end
            while start and code[start - 1] in _WORD:
                start -= 1
            if start == end or code[start].isdigit():
                break
            parts.insert(0, code[start:end])
            if code[max(0, start - 1):start] == ".":
                end = start - 1
                if code[max(0, end - 1):end] == ")":                    # ecdh.P256().GenerateKey(
                    back, depth = end, 0
                    while back and end - back < 200:
                        back -= 1
                        depth += (code[back] == ")") - (code[back] == "(")
                        if not depth:
                            break
                    end = back
            elif code[max(0, start - 2):start] in ("::", "->"):
                end = start - 2
            else:
                break
        if parts and parts[-1] not in _NO_CALL and not (len(parts) == 1 and code[max(0, start - 12):start].rstrip(_SPACE + "*").endswith(_DEFINE_WORDS)
                                                          and _last_word(code, start) in _DEFINES):
            out.append(parts)
    return out, pointer


_DEFINE_WORDS = tuple(sorted(_DEFINES))


def _last_word(code: str, end: int) -> str:
    while end and code[end - 1] in " \t\r\n*":
        end -= 1
    start = end
    while start and code[start - 1] in _WORD:
        start -= 1
    return code[start:end]


def computes(code: str, lang: str = "c") -> bool:
    """Whether a body works on bits or modulo a number: two such operators or more."""
    n = 0
    if lang == "py":
        code = code.replace('" %', '" ')                               # "%s" % x: a text that is filled in
        n += 2 * len(_PY_POWER.findall(code))
    elif lang == "kt":
        n += sum(w in ("xor", "shl", "shr", "ushr") for w in _NAMED.findall(code))
    for i, c in enumerate(code):
        if c == "^" or c == "%":
            n += 1
        elif c in "<>" and code[i + 1:i + 2] == c and code[i - 1:i] != c:
            at = i + 2
            while code[at:at + 1] in (" ", "=", ">") and code[at:at + 1]:
                at += 1
            n += code[at:at + 1].isdigit()
    return n > 1


_PY_POWER = re.compile(r"(?<![A-Za-z0-9_.])pow\((?:[^(),]|\([^()]*\))*,(?:[^(),]|\([^()]*\))*,")      # pow(m, e, n)


def _compares(code: str) -> bool:
    return any(two in code for two in ("==", "!=", "<=", ">=", "&&", "||"))


def _writes(code: str) -> bool:
    """Whether a body fills what it was given: `p->a = x`, `out[i] = x`, `*p = x`, or copies into it."""
    for i, c in enumerate(code):
        if c != "=" or code[i + 1:i + 2] == "=" or code[i - 1:i] in ("=", "!", "<", ">"):
            continue
        start = i
        while start and code[start - 1] not in ";{}(,\n":
            start -= 1
        left = code[start:i].strip(_SPACE + "+-*/|&^%")
        if left[-1:] == "]" and " " not in left.split("[")[0] or "->" in left or "." in left or code[start:i].strip(_SPACE)[:1] == "*":
            return True
    return "memcpy" in code or "memset" in code or "memmove" in code


class _Read(NamedTuple):
    """What one body says itself: whether it calls an operation of a library, computes on numbers, or leaves something open;
    and the functions of the tree it calls, which are asked next."""
    operates: bool
    own: bool = False
    unsettled: bool = False
    asks: list[tuple[list[str], str]] = []


class Tree:
    """The functions of the files that were read. `verb` says what a name's words mean (`notuse._verb`)."""

    def __init__(self, files: list[str], text_of: Callable[[str], str | None], verb: Callable[[list[str], str], str]):
        self.files, self.text_of, self.verb = files, text_of, verb
        self.index: dict[str, dict[str, list[tuple[str, int, bool]]]] | None = None
        self.types: dict[str, set[str]] = {}
        self.said: dict[tuple[str, str, str, str, int], str] = {}
        self.mixed: set[tuple[str, str, str, str, int]] = set()
        self.imports: dict[str, Any] = {}
        self.kept: dict[str, str] = {}
        self.bared: dict[str, str] = {}
        self.read: dict[tuple[str, int, str, bool], _Read | None] = {}
        self.python: list[str] | None = None

    def text(self, path: str) -> str:
        if path not in self.kept:
            if len(self.kept) > 64:
                self.kept.clear()
            self.kept[path] = plain(self.text_of(path) or "", "." + path.rsplit(".", 1)[-1].lower())
        return self.kept[path]

    def bare(self, path: str) -> str:
        """The text with its strings and comments blanked: a word there is no type (`["rc4"]`)."""
        if path not in self.bared:
            from .declared import _File
            if len(self.bared) > 64:
                self.bared.clear()
            self.bared[path] = _File(self.text(path), "." + path.rsplit(".", 1)[-1].lower()).bare
        return self.bared[path]

    def defined(self, lang: str, name: str) -> list[tuple[str, int, bool]]:
        if self.index is None:
            self.index = {}
            for path in self.files:
                of = _LANG.get("." + path.rsplit(".", 1)[-1].lower())
                text = self.text(path) if of else None
                if text:
                    if of in _TYPED:
                        for m in (_RS_TYPE if of == "rs" else _CLASS).finditer(text):
                            self.types.setdefault(m.group(1), set()).add(path)
                    into = self.index.setdefault(of, {})                # type: ignore[arg-type]
                    for word, at in definitions(text, of):              # type: ignore[arg-type]
                        if of in ("js", "py", "kt") and _minified(text, at):
                            continue
                        into.setdefault(word, []).append((path, at, of == "c" and (text[at:at + 1] != "(" or _macro(text, at, len(word)))))
        return self.index.get(lang, {}).get(name, [])

    def where(self, parts: list[str], path: str, lang: str) -> tuple[str, list[tuple[str, int, bool]]]:
        """The definitions a call can reach, and what chose them: Go's by the package, the others' by the type it is made on."""
        name, found = parts[-1], self.defined(lang, parts[-1])
        if not found or lang == "c":
            return "", found
        head = parts[-2] if len(parts) > 1 else ""
        if lang == "go":
            package = path.rpartition("/")[0] if not head else self._imported(path, lang).get(parts[0]) if len(parts) == 2 else None
            if package is None:
                return "", found                                        # a method: any type's
            if head:
                last = _unversioned(package).rsplit("/", 1)[-1]
                return package, [d for d in found if "." in package.split("/")[0] and d[0].rpartition("/")[0].rsplit("/", 1)[-1] == last]
            return package, [d for d in found if name not in _GO_BUILT_IN and d[0].rpartition("/")[0] == package]
        if lang in ("js", "py"):
            return self._module(parts, path, lang, found)
        if head[:1].isupper() and lang not in _TYPED:
            return head, [d for d in found if d[0].rsplit("/", 1)[-1].rsplit(".", 1)[0] == head]
        if head == "Self":
            return head + path, [d for d in found if d[0] == path]
        if head[:1].isupper():
            return head, [d for d in found if d[0] in self.types.get(head, ())]
        return "", found

    def _module(self, parts: list[str], path: str, lang: str, found: list[tuple[str, int, bool]]) -> tuple[str, list[tuple[str, int, bool]]]:
        """Python and JavaScript: the definitions in the module a name is imported from, in this file, or of the class."""
        head = parts[0]
        module = self._imported(path, lang).get(head)
        if module is not None:
            last = _module_name(module, head if lang == "py" else "", len(parts) > 1)
            near = [d for d in found if _stem(d[0]) in last]
            if near or lang == "js" and module[:1] not in (".", "@", "~", "#", "/") or lang == "py" and module[:1] != "." \
                    and not any(p.startswith(module.split(".")[0] + "/") or "/" + module.split(".")[0] + "/" in p for p in self._of_python()):
                return module, near                                     # a package from outside has no definition here
            return module, found
        if len(parts) > 1 and parts[-2] in ("self", "this", "cls"):
            here = [d for d in found if d[0] == path]
            return "", here or found
        if len(parts) > 1 and parts[-2][:1].isupper():
            return parts[-2], [d for d in found if d[0] in self.types.get(parts[-2], ())]
        if len(parts) == 1:                                             # not imported: this file's, or nobody's we can see
            return path, [d for d in found if d[0] == path]
        return "", found

    def _of_python(self) -> list[str]:
        if self.python is None:
            self.python = [p for p in self.files if p.endswith(".py")]
        return self.python

    def harmless(self, parts: list[str], path: str, lang: str) -> bool:
        """Go's own functions and the packages it comes with that are no cryptography: `len(x)`, `fmt.Errorf`."""
        if lang in _BUILT_IN:
            return parts[-1] in _BUILT_IN[lang] if len(parts) == 1 else parts[0] in _BUILT_IN_HEADS[lang]
        if lang != "go":
            return False
        if len(parts) == 1:
            return parts[0] in _GO_BUILT_IN
        package = self._imported(path, lang).get(parts[0])
        return package is not None and "." not in package.split("/")[0] and package.split("/")[0] != "crypto"

    # -- a known library ------------------------------------------------------------------------

    def _imported(self, path: str, lang: str) -> Any:
        if path not in self.imports:
            text = self.text(path)
            found: Any = {}
            if lang == "go":
                for m in _GO_IMPORT.finditer(text):
                    parts = m.group(2).split("/")
                    last = parts[-2] if len(parts) > 1 and parts[-1][:1] == "v" and parts[-1][1:].isdigit() else parts[-1]
                    found[m.group(1) or last] = m.group(2)
            elif lang == "rs":
                for m in _RS_USE.finditer(text):
                    for word in _NAMED.findall(m.group(2)):
                        found[word] = m.group(1)
            elif lang == "java":
                for m in _JAVA_IMPORT.finditer(text):
                    found.setdefault(m.group(2), []).append(m.group(1))
            elif lang == "kt":
                for m in _KT_IMPORT.finditer(text):
                    found.setdefault(m.group(3) or m.group(2), []).append(m.group(1))
            elif lang == "py":
                for m in _PY_FROM.finditer(text):
                    for name, alias in _names(m.group(2).strip("()")):
                        found[alias or name] = m.group(1) + ("" if m.group(1)[-1:] == "." else ".") + name
                for m in _PY_IMPORT.finditer(text):
                    for name, alias in _names(m.group(1)):
                        found[alias or name.split(".")[0]] = name if alias else name.split(".")[0]
            elif lang == "js":
                for m in [*_JS_IMPORT.finditer(text), *_JS_REQUIRE.finditer(text)]:
                    for name, alias in _names(m.group(1).replace("{", ",").replace("}", ",").replace(":", " as ")):
                        found[alias or name] = m.group(2)
            self.imports[path] = found
        return self.imports[path]

    def _head_known(self, head: str, path: str, lang: str) -> bool:
        """Whether a package, a crate or a class is one of a known library, as this file imports it."""
        found = self._imported(path, lang)
        if lang == "go":
            whole = found.get(head)
            if whole is None:                                           # a file that shows no import of it
                return head in _GO_LAST or _named_after(head) and head == head.lower()
            whole = None if whole is None else _unversioned(whole)
            return whole is not None and (whole in _GO_PATHS or whole.startswith(_GO_PARENTS)
                                          or "." in whole.split("/")[0] and _named_after(whole.rsplit("/", 1)[-1]))
        if lang == "rs":
            crate = found.get(head, head)
            return crate in _CRATES or crate not in ("crate", "self", "super") and _named_after(crate) and not self.defined("rs", crate) \
                and (head in found or head != head.upper() and head == head.lower())
        if lang == "py":
            return self._of_library(found.get(head), _PY_ROOTS, ".")
        if lang == "js":
            return self._of_library(found.get(head), _JS_ROOTS, "/") if head in found else head in _JS_GLOBALS
        if lang in ("java", "kt"):
            return any(p == r or p.startswith(r + ".") for p in found.get(head, []) for r in _PACKAGES) \
                or head in _CLASSES and head not in found
        return head in _CS_CLASSES

    def import_of(self, name: str, path: str) -> str:
        """Python: what the file imports under this name, in full, or the empty string."""
        return str(self._imported(path, "py").get(name) or "")

    @staticmethod
    def _of_library(module: str | None, roots: tuple[str, ...], by: str) -> bool:
        module = (module or "").removeprefix("node:")
        return any(module == r or module.startswith(r + by) for r in roots)

    def known(self, parts: list[str], path: str, lang: str) -> bool:
        if lang == "c":
            return parts[-1] in _C_NAMES or parts[-1].startswith(_PREFIXES)
        if lang == "cs" and parts[-1] in _CS_NAMES:
            return True
        if len(parts) == 1 and lang in ("go", "rs", "py", "js") and parts[0] not in self._imported(path, lang):
            return False                                                # rsa(...): a function of that name, no package
        heads = parts[:1] if lang == "go" or len(parts) == 1 else parts[:-1]      # Builder::from_sha1_bytes: the call itself is no crate
        if any(self._head_known(p, path, lang) for p in heads):
            return True
        if len(parts) < 2:
            return False
        # A variable: what the file declares it as, or what it is given.
        holder = parts[-2]
        key = path + "\0" + holder
        if key not in self.imports:
            text = self.bare(path)
            types: set[str] = set()
            at = text.find(holder)
            while at >= 0:
                end = at + len(holder)
                if text[at - 1:at] not in _WORD and text[end:end + 1] not in _WORD:
                    types |= set(_types_beside(text, at, end, lang))
                at = text.find(holder, end)
            self.imports[key] = any(self._head_known(t, path, lang) for t in sorted(types))
        return self.imports[key]

    # -- a function of the tree -----------------------------------------------------------------

    def says(self, parts: list[str], path: str, ext: str) -> str:
        """`use`, `own`, `idle` or `open` for a call whose name says that it operates; `` for another language."""
        lang = _LANG.get(ext)
        if lang is None:
            return ""
        known = self.known(parts, path, lang)
        if known and (lang != "c" or parts[-1] in _C_NAMES or not self.defined(lang, parts[-1])):
            return "use"
        said = self.body(parts, path, lang, _DEEP)
        if not said and not known and self._of_the_import(parts, path, lang):
            return "use"
        return "use" if known and said == "open" else "open" if known and said == "idle" else said or "open"

    def of_own_package(self, parts: list[str], path: str, ext: str) -> str:
        """Go: what the function does where the import is a folder of this tree that defines it (`ourecdsa` for
        `example.com/me/jwk/ecdsa`), or the empty string: the last part of a path is no proof of a library."""
        whole = self._imported(path, "go").get(parts[0]) if ext == ".go" and len(parts) > 1 else None
        if whole and any("/" in d[0] and whole.endswith("/" + d[0].rsplit("/", 1)[0]) for d in self.defined("go", parts[-1])):
            return self.body(parts, path, "go", _DEEP)
        return ""

    def own(self, parts: list[str], path: str, ext: str) -> str:
        """The same for a name that the calling file defines: no library is asked."""
        lang = _LANG.get(ext)
        return (self.body(parts, path, lang, _DEEP) if lang else "") or "open"

    def _of_the_import(self, parts: list[str], path: str, lang: str) -> bool:
        """Python and JavaScript write no types: `rsa_key.sign(data)` in a file that imports a known library with keys, where
        the tree has no function of that name, is that library's."""
        if lang not in ("py", "js") or len(parts) < 2 or not any(w in parts[-1].lower() for w in _WITH_A_KEY):
            return False
        of = self._imported(path, lang)
        return parts[0] not in of and any(m.split(".")[0] not in _NO_KEYS and self._of_library(m, *((_PY_ROOTS, ".") if lang == "py" else (_JS_ROOTS, "/")))
                                          for m in of.values() if isinstance(m, str))

    def reaches(self, parts: list[str], path: str, ext: str) -> bool:
        """Whether a call whose name says nothing is a function of the tree that reaches a known operation."""
        lang = _LANG.get(ext)
        if lang is None or self.known(parts, path, lang) or self.body(parts, path, lang, _DEEP) != "use":
            return False
        chose, found = self.where(parts, path, lang)
        return self._key(lang, parts[-1], path, chose, found, _DEEP) not in self.mixed

    @staticmethod
    def _key(lang: str, name: str, path: str, chose: str, found: list[tuple[str, int, bool]], deep: int) -> tuple[str, str, str, str, int]:
        """The file counts only where it holds a definition of its own: the same answer whichever file asks first."""
        return lang, name, path if any(d[0] == path for d in found) else "", chose, deep

    def body(self, parts: list[str], path: str, lang: str, deep: int) -> str:
        """What the definitions of this name do, or the empty string where the tree has none."""
        name = parts[-1]
        chose, found = self.where(parts, path, lang)
        if not found:
            return ""
        here = [d for d in found if d[0] == path]
        key = self._key(lang, name, path, chose, found, deep)
        if key in self.said:
            return self.said[key]
        said = set()
        for where, at, macro in (here or found)[:_MOST]:
            read = self._read(where, at, lang, macro)
            if read is not None:
                said.add(self._reads(read, where, lang, deep))
        # One library's build of it operates and another's cannot be followed: no two disagree. One that does nothing does.
        answer = "open" if not said or "idle" in said and len(said) > 1 or len(here or found) > _MOST else \
            next(s for s in ("use", "own", "open", "idle") if s in said)
        self.said[key] = answer
        if answer == "use" and len(said) > 1:                           # enough for a name that says it operates, not for another
            self.mixed.add(key)
        return answer

    def _operates(self, parts: list[str], verb: str, path: str, lang: str) -> bool:
        """Whether a call is an operation of a known library."""
        if lang == "c" and parts[-1] in _C_NAMES:
            return verb == "use" or not verb and not parts[-1].lower().split("get", 1)[0].endswith("_") and "_get" not in parts[-1].lower()
        return (verb == "use" or not verb and lang != "c" and _computes_by_name(parts[-1])) and self.known(parts, path, lang) \
            and (lang != "c" or not self.defined(lang, parts[-1]))

    def _read(self, where: str, at: int, lang: str, macro: bool) -> _Read | None:
        """What one body says itself, before the functions it calls are asked: read once, whatever the depth."""
        key = where, at, lang, macro
        if key not in self.read:
            text = self.text(where)
            code = code_of(text, at, lang, macro)
            self.read[key] = None if code is None else self._itself(code, where, lang, "" if macro else text[at:at + 600].split("{")[0])
        return self.read[key]

    def _itself(self, code: str, path: str, lang: str, given: str) -> _Read:
        made, unsettled = calls(code)
        unsettled |= lang in ("js", "kt", "py") and "$" in code
        if not made:
            word = code.strip(_SPACE + "();\\")
            if word and all(c in _WORD for c in word) and not word[0].isdigit() and (self.defined(lang, word) or self.known([word], path, lang)):
                made = [[word]]                                         # #define a_sign b_sign
        own = computes(code, lang)
        settled = 0
        for parts in made:
            if self._operates(parts, self.verb(parts, lang), path, lang):
                return _Read(True)
            if any(p in parts[-1].replace("_", "").lower() for p in _POWERS):
                own = True
        asks: list[tuple[list[str], str]] = []
        for parts in made:
            verb = self.verb(parts, lang)
            if verb in ("log", "free", "compare") or self.harmless(parts, path, lang):
                continue
            settled += 1
            if not self.where(parts, path, lang)[1]:
                # ctx->compress(...), gen(...): a pointer, a method of another class, a function that was given
                unsettled |= verb == "use" or len(parts) > 1 or lang != "c" or parts[0] in _NAMED.findall(given)
                continue
            asks.append((parts, verb))
        if lang in ("js", "py", "kt") and not settled and not _compares(code):
            unsettled = True                                            # raise NotImplementedError(): others say what it does
        if lang != "c" and _BUILDS.search(code):
            unsettled = True                                            # return &rsaKeyGen{bits}: what it makes operates later
        return _Read(False, own, unsettled or _writes(code) or not made and not _compares(code), asks)

    def _reads(self, read: _Read, path: str, lang: str, deep: int) -> str:
        if read.operates:
            return "use"
        own, unsettled = read.own, read.unsettled
        for parts, verb in read.asks:
            if not deep:
                unsettled = True
                break
            said = self.body(parts, path, lang, deep - 1)
            method = len(parts) > 1 and lang != "rs"
            if said == "use" and (verb == "use" or not method):
                return "use"
            if said == "own" and (verb == "use" or not method):
                own = True
            elif said != "idle":
                unsettled = True
        return "own" if own else "open" if unsettled else "idle"


def _minified(text: str, at: int) -> bool:
    far = _MINIFIED + 1                                                 # no line's end within reach is answer enough
    start, end = text.rfind("\n", max(0, at - far), at), text.find("\n", at, at + far)
    return (end if end >= 0 else min(len(text), at + far)) - (start + 1 if start >= 0 else max(0, at - far)) > _MINIFIED


def _stem(path: str) -> str:
    """The module a file is: its name, or its folder's where the file only stands for it."""
    parts = path.split("/")
    name = parts[-1].split(".")[0]
    return parts[-2] if name in ("__init__", "index") and len(parts) > 1 else name


def _module_name(module: str, name: str, member: bool) -> tuple[str, ...]:
    """The last part of a module's name; Python's `from a import b` may name the module b or a function of a."""
    if name:
        parts = module.strip(".").split(".")
        return (parts[-1],) if member and len(parts) < 2 else tuple(parts[-2:])
    last = module.rstrip("/").rsplit("/", 1)[-1]
    return (last.split(".")[0],)


def _names(text: str) -> list[tuple[str, str]]:
    """`a, b as c` -> (a, ""), (b, c)."""
    out = []
    for piece in text.replace("\\", " ").split(","):
        words = [w for w in piece.split("#")[0].split() if w not in ("type", "*", "default")]
        if len(words) == 1 and words[0].replace(".", "_").replace("$", "_").isidentifier():
            out.append((words[0], ""))
        elif len(words) > 1 and "as" in words[:2]:
            out.append((words[0], words[-1]))                           # * as c, default as c: words[0] is `as`
    return out


# A function of a library named after what it computes: hashlib.sha256(x), sha1.Sum(x), jwt.encode(...).
_COMPUTED = re.compile(r"(?:sha_?\d|md[245]$|sha3|blake|ripemd|sum\d*$|hmac|pbkdf2|scrypt|bcrypt|hkdf|argon2)", re.A)


def _computes_by_name(name: str) -> bool:
    return _COMPUTED.match(name.lower()) is not None


def _macro(text: str, at: int, length: int) -> bool:
    """Whether the definition whose parameters begin at `at` is a macro's: `#define name(`."""
    line = text[text.rfind("\n", 0, at) + 1:at - length].strip(" \t")
    return line.startswith("#") and line[1:].strip(" \t") == "define"


def _types_beside(text: str, at: int, end: int, lang: str) -> list[str]:
    """The names that may be a variable's type: `Signature s`, `s rsa.PublicKey`, `s: &RsaKey`, `s = rsa.New(`."""
    out = []
    before = text[max(0, at - 80):at].rstrip(" \t")
    if lang in ("java", "cs") and before[-1:] in _WORD | {">", "?", "]"} and before[-1:]:
        start = len(before.rstrip(">?[]"))
        head = before[:start]
        back = len(head)
        while back and head[back - 1] in _WORD:
            back -= 1
        out.append(head[back:])
    line_end = text.find("\n", end)
    after = text[end:line_end if line_end >= 0 else len(text)][:200]
    rest = after.lstrip(" \t")
    if lang == "go" and after[:1] in (" ", "\t") and rest[:1] in _WORD | {"*"} and rest[:1]:
        out += _NAMED.findall(rest)[:1]
    if lang == "rs" and rest[:1] == ":" and rest[1:2] != ":":
        out += [w for w in _NAMED.findall(rest) if w not in ("mut", "dyn", "impl")][:2]
    if lang in ("js", "py", "kt") and rest[:1] == ":" and rest[1:2] != ":":
        out += _NAMED.findall(rest.split("=")[0])[:3]
    eq = after.find("=")
    if eq >= 0 and after[eq + 1:eq + 2] != "=" and "(" not in after[:eq] and after[eq - 1:eq] not in ("!", "<", ">"):
        out += [w for w in _NAMED.findall(after[eq + 1:]) if w not in ("new", "await", "mut")][:2]
    return out
