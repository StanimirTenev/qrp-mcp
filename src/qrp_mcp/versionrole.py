"""Whether a protocol version named in code sets anything (row 1074).

`if (v == TLS1_VERSION)` was a row "TLS 1.0 is named here", counted as switched on. The line rules
of assets.scan_protocols and the calls of protover.py read names; this says of each name on a line
of code where it stands. It sets nothing as

  an operand of a comparison, a member of a list something is looked up in, a bit that is tested;
  a `case` label, a `when`, the pattern of a match arm;
  a row of a table of names: a version beside, or as the key or the value of, its own name;
  what a log, an exception or an assertion says;
  a comment after the code, the prototype of a method function.

(A line that starts with `#` is no setting for the line rules already.)

Everything else stays a row: an argument of any other function, an assignment, a returned value, a
list with no lookup beside it. The operators, labels and calls are those of each language's
reference: C 6.5.8-6.5.10, 6.8.1; Java SE 14.11, 15.20-15.22; Go "Comparison operators",
"Switch statements"; Python 6.10, 8.6; Rust "match expressions"; Kotlin "when"; C# "switch
expression"; the calls are strcmp(3), java.lang.String.equals, strings.EqualFold, JUnit, unittest,
GoogleTest, cmocka and their like. The twin is crates/qrpscan/src/versionrole.rs."""

from __future__ import annotations

import re
from typing import Any

from . import assets
from .declared import _LONGEST_LINE, _File

_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_SPACE = " \t\r\n"
_FAT_ARM, _THIN_ARM = (".rs", ".scala", ".cs"), (".kt", ".kts", ".java")
_HASHES = (".rb", ".rake", ".php")
_COMPARES = frozenset("""strcmp strncmp strcasecmp strncasecmp stricmp strcmpi equals equalsignorecase contentequals equal notequal
equalfold eql compare compareto comparetoignorecase contains containskey includes include member indexof has hasprefix hassuffix
startswith endswith ismember inarray assertin assertnotin assertthat expect tobe toequal tostrictequal tocontain strictequal
notstrictequal deepequal deepstrictequal matches""".split())
_ASSERTS = ("assert", "expect", "test", "debugassert")
_ASSERTED = ("eq", "ne", "lt", "le", "gt", "ge", "equal", "equals", "same")
_LOGS = frozenset("""print println eprint eprintln fprint fprintln puts perror syslog nslog printk log debug info warn warning error
fatal trace notice critical errorf infof warnf debugf fatalf tracef logf panic panicf die fail skip""".split())
_TITLES = frozenset("it test describe context scenario".split())
_HOLDERS = frozenset("of aslist listof setof arrayof set list tuple frozenset vec array hashset".split())
_CONTROL = frozenset("if while for foreach switch match when unless until elif elsif catch return and or not in else case".split())
_SAYS = frozenset("raise throw puts echo print".split())
_NAME = re.compile(r"^[-+!]?(?:no[_-]?)?(?:(?:d?tls|ssl)[ _-]?v?[0-9]?|v?[0-9])(?:[._-]?[0-9])?$", re.I)


def reads(ext: str) -> bool:
    return ext != ".json" and _File("", ext).kind is not None


def set_here(f: _File, number: int, line: str) -> str:
    """The line with each version name that sets nothing left blank."""
    start, end = f.span(number - 1)
    out = line
    if end - start > _LONGEST_LINE:
        return out
    for a, b in assets.version_spans(f.text[start:end]):
        if _sets_nothing(f, start + a, start + b):
            out = out[:a] + " " * (b - a) + out[b:]
    return out


def _before(bare: str, at: int) -> int:
    at -= 1
    while at >= 0 and bare[at] in _SPACE:
        at -= 1
    return at


def _after(bare: str, at: int) -> int:
    while at < len(bare) and bare[at] in _SPACE:
        at += 1
    return at


def _chain(bare: str, a: int, b: int) -> tuple[int, int]:
    """The dotted name around [a, b)."""
    while a:
        if bare[a - 1] in _WORD or bare[a - 1] == ".":
            a -= 1
        elif bare[max(0, a - 2):a] in ("::", "->"):
            a -= 2
        else:
            break
    while b < len(bare):
        if bare[b] in _WORD or bare[b] == "." and bare[b + 1:b + 2].isalpha() and not _called(bare, b + 1):
            b += 1
        elif bare[b:b + 2] in ("::", "->") and bare[b + 2:b + 3].isalpha():
            b += 2
        else:
            break
    return a, b


def _called(bare: str, at: int) -> bool:
    while at < len(bare) and bare[at] in _WORD:
        at += 1
    return bare[at:at + 1] in ("(", "?")


def _word_before(bare: str, at: int) -> tuple[str, int]:
    """The word that ends before this position, and where it starts."""
    end = _before(bare, at) + 1
    start = end
    while start and bare[start - 1] in _WORD:
        start -= 1
    return bare[start:end], start


def _flat(name: str) -> str:
    return name.lower().replace("_", "")


def _callee(bare: str, opener: int) -> tuple[str, int]:
    """The last part of the name a parenthesis calls, and where the whole name starts; "" without one."""
    end = _before(bare, opener) + 1
    if end and bare[end - 1] in "!?":
        end -= 1
    start = end
    while start and bare[start - 1] in _WORD:
        start -= 1
    return bare[start:end], _chain(bare, start, start)[0] if start < end else end


def _split(text: str) -> list[str]:
    return "".join(c if c in _WORD else " " for c in text).split()


def _head(bare: str, at: int) -> str:
    """The statement up to this position."""
    start = at
    while start and bare[start - 1] not in ";{}":
        start -= 1
    return bare[start:at]


def _lone_colon(text: str) -> bool:
    return ":" in text.replace("::", "")


def _label(bare: str, a: int, ext: str) -> bool:
    head = _head(bare, a)
    word = "when" if ext in (".rb", ".rake") else "case"
    at = head.rfind(word)
    while at >= 0 and (head[at - 1:at] and head[at - 1] in _WORD or head[at + 4:at + 5] and head[at + 4] in _WORD):
        at = head.rfind(word, 0, at)
    if at < 0:
        return False
    said = head[at + 4:]
    above = said.rpartition("\n")[0].rstrip(_SPACE)
    return ("\n" not in said or above[-1:] in (",", "|", "")) and not (
        _lone_colon(said) or "=>" in said or "->" in said or "then" in _split(said))


def _arm(f: _File, n: int) -> bool:
    bare, ext = f.bare, f.ext
    if ext not in _FAT_ARM + _THIN_ARM:
        return False
    while ext in (".rs", ".scala") and bare[n:n + 1] == ")":
        n = _after(bare, n + 1)
    sep = "|" if ext in _FAT_ARM else ","
    while bare[n:n + 1] == sep and bare[n + 1:n + 2] != sep:
        n = _after(bare, n + 1)
        to = _chain(bare, n, n)[1]
        if to == n:
            return False
        n = _after(bare, min(f.closer(to) + 1, len(bare)) if bare[to:to + 1] == "(" else to)
        while ext in (".rs", ".scala") and bare[n:n + 1] == ")":
            n = _after(bare, n + 1)
    return bare[n:n + 2] == ("=>" if ext in _FAT_ARM else "->")


def _compared(bare: str, a: int, b: int, ext: str, whole: bool) -> bool:
    p, n = _before(bare, a), _after(bare, b)
    left, right = bare[max(0, p - 1):p + 1], bare[n:n + 2]
    word, at = _word_before(bare, a)
    if word == "in" and "for" not in _split(bare[bare.rfind("\n", 0, at) + 1:at]):
        return True
    if right[:1] == ".":
        to = n + 1
        while to < len(bare) and bare[to] in _WORD:
            to += 1
        if bare[to:to + 1] in ("(", "?") and _flat(bare[n + 1:to]) in _COMPARES:
            return True                                     # "TLSv1".equals(v), ["TLSv1"].includes(v)
    if not whole:
        return False
    if left in ("==", "!=", "=~", "<=", ">=") or right in ("==", "!=", "=~", "<=", ">=") or word in ("is", "instanceof"):
        return True
    if _split(bare[n:n + 11])[:1] in (["in"], ["is"], ["instanceof"]) and right[:1] in _WORD or bare[n:n + 7] == "not in ":
        return True
    # A lone < or >: not a shift, an arrow, nor the brackets of a type.
    if left[-1:] == "<" and left != "<<" and right[:1] not in (">", ","):
        return True
    if left[-1:] == ">" and left[:1] not in ("-", "=", ">", "?"):
        i = p - 1
        while i >= 0 and bare[i] not in ";{}()<":
            i -= 1
        if i < 0 or bare[i] != "<":
            return True
    if right[:1] in ("<", ">") and right[:1] and right not in ("<<", ">>") and left[-1:] not in ("<", ","):
        return True
    # A bit that is tested: `options & SSL_OP_NO_TLSv1`. A reference (`&TLS12`) has no value on its left.
    before = _before(bare, p)
    if left[-1:] == "&" and left != "&&" and before >= 0 and bare[before] in _WORD | {")", "]"}:
        return _word_before(bare, p)[0] not in ("return", "in", "mut")
    return right[:1] == "&" and right not in ("&&", "&=")


def _quote(bare: str, at: int) -> bool:
    return bare[at:at + 1] in ("\"", "'", "`")


def _named(f: _File, a: int, b: int) -> bool:
    """Whether [a, b) is a version's name: a string that says it, or a constant."""
    a, b = _after(f.bare, a), _before(f.bare, b) + 1
    if a >= b:
        return False
    if _quote(f.bare, a):
        return f.bare[b - 1] == f.bare[a] and b - a > 2 and bool(_NAME.match(f.text[a + 1:b - 1]))
    return all(c in _WORD or c in ".:>-" for c in f.bare[a:b]) and "_method" not in f.bare[a:b] and (
        bool(assets.version_spans(f.text[a:b])) or bool(_NAME.match(f.text[a:b])))


def _of_a_table(f: _File, a: int, b: int, opener: int) -> bool:
    bare, string = f.bare, _quote(f.bare, a)
    p, n = _before(bare, a), _after(bare, b)
    kind = bare[opener] if opener >= 0 else ""
    close = f.closer(opener) if opener >= 0 else len(bare)
    if kind == "[" and p == opener and n == close:          # [TLS1_VERSION] = "TLSv1", names[TLS1_VERSION] = "TLSv1"
        to = _after(bare, close + 1)
        return bare[to:to + 1] == "=" and _quote(bare, _after(bare, to + 1)) and not string
    if string and bare[p:p + 1] == "=":                     # ... and the name on its right
        to = _before(bare, p)
        if bare[to:to + 1] == "]" and _named(f, bare.rfind("[", 0, to) + 1, to):
            return True
    if not kind:
        return False
    piece = p
    while piece > opener and bare[piece] not in ",;{}([?":
        piece -= 1
    if bare[n:n + 1] == ":" and bare[n + 1:n + 2] != ":" and bare[piece:piece + 1] != "?" or bare[n:n + 2] == "=>" and f.ext in _HASHES:
        return _quote(bare, _after(bare, n + (1 if bare[n] == ":" else 2)))
    if bare[p:p + 1] == ":" and bare[max(0, p - 1)] != ":" and bare[piece:piece + 1] != "?":
        return _named(f, piece + 1, p)
    if bare[max(0, p - 1):p + 1] == "=>" and f.ext in _HASHES:
        return _named(f, piece + 1, p - 1)
    # A row of a table: { TLS1_VERSION, "TLSv1" }. A method function in one is called through it.
    if "_method" in bare[a:b] or kind == "[" or kind == "(" and _callee(bare, opener)[0] or bare[p] not in "{(," or bare[n:n + 1] not in (",", "}", ")"):
        return False
    at = opener + 1
    for i in [*(i for i in range(opener + 1, close) if bare[i] == "," and f.opener(i) == opener), close]:
        first = _after(bare, at)
        if not at <= a < i and _named(f, at, i) and _quote(bare, first) != string:
            return True
        at = i + 1
    return False


def _sets_nothing(f: _File, a: int, b: int) -> bool:
    bare, ext = f.bare, f.ext
    literal = f.string_at(a)
    if literal is None and f.code[a] in _SPACE:
        return True                                         # a comment after the code
    a, b = literal or _chain(bare, a, b)
    if ext in (".rb", ".rake") and bare[max(0, a - 1):a] == ":":
        a -= 1                                              # :TLSv1
    if literal is None and bare[b:b + 1] == "(":            # TLSv1_method(), and its prototype
        close = f.closer(b)
        if bare[b + 1:close].strip(_SPACE) == "void":
            return True
        b = min(close + 1, len(bare))
    if _label(bare, a, ext) or _arm(f, _after(bare, b)) or _of_a_table(f, a, b, f.opener(a)):
        return True
    whole = True
    for _ in range(8):
        if _compared(bare, a, b, ext, whole):
            return True
        opener = f.opener(a)
        if opener < 0:
            break
        close = f.closer(opener)
        alone = _before(bare, a) == opener and _after(bare, b) == close
        if bare[opener] == "(":
            name, at = _callee(bare, opener)
            flat = _flat(name)
            if name and name not in _CONTROL:
                if flat in _COMPARES or flat in _LOGS or flat.endswith("printf") and "sprintf" not in flat and "nprintf" not in flat:
                    return True
                if flat.startswith(_ASSERTS) and flat.endswith(_ASSERTED):
                    return True
                if flat in _TITLES and literal and " " in f.text[literal[0]:literal[1]]:
                    return True
                word, start = _word_before(bare, at)
                if word in ("raise", "throw") or word == "new" and _word_before(bare, start)[0] == "throw":
                    return True
                if flat not in _HOLDERS:
                    return False
                opener, alone = at, False
            elif name and name not in ("return", "and", "or", "not", "in"):
                return False                                # the condition itself: nothing is compared with the name
        elif bare[opener] == "{":
            p = _before(bare, opener)
            if bare[p:p + 1] not in ("=", "(", ",", "[", "{", "]") and _word_before(bare, opener)[0] != "in":
                break                                       # the braces of a block
            alone = False
        else:
            alone = False
        whole = whole and alone
        a, b = opener, min(close + 1, len(bare))
    first = _split(_head(bare, a).rpartition("\n")[2])[:1]
    return bool(first) and first[0] in _SAYS


def rows(f: _File, number: int, line: str, found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`found`, the protocol rows of a line of code, without the versions that set nothing there."""
    kept = set_here(f, number, line)
    return found if kept == line else assets.scan_protocols(kept)
