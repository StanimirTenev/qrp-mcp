"""The C preprocessor state of a line (ZA-OPRAVYANE row 910, batch 0.59.0 K1 part 1).

`#undef MBEDTLS_LMS_C` (esp-idf), `#define WOLF_CONF_KYBER 0` (wolfSSL), a line under `#if 0` and
one under `#if defined(CONFIG_CMS_REQUIRE_HYBRID_PQC)` that no configuration in the tree turns on
(SWUpdate) gave the same `declaration` as an active `#define`, and made the tree read PQC ready.

A light pass, not a preprocessor: no `#include` is followed and no macro is expanded. Each row in a
C or C++ file gets one of

* `active`      -- the line is compiled as far as this pass can tell: outside every condition, or
                   under conditions it evaluates true (`#if 1`; `#ifdef X` / `defined(X)` where the
                   tree sets X; `#ifndef X` where nothing outside X's own `#ifndef X` defines it --
                   an include guard, `#ifndef OPENSSL_NO_RSA`);
* `conditional` -- under `#ifdef X` / `defined(X)` where nothing in the tree sets X (a builder can
                   still pass -DX; the files cannot show whether one does), or under a condition
                   this pass does not evaluate (`#if X == 1`, a version comparison);
* `off`         -- `#undef X`, `#define X 0`, or a line under `#if 0` / the `#else` of `#if 1`.

"Set in the tree" is read from the files the scan read or skipped by type, as row 183 reads its
gate: an active `#define X` (not `0`, not under `#if 0`), `#cmakedefine X`, `-DX` on a build line
(not `=0`/`OFF`; in a Makefile not under `ifdef V` / `ifeq ($(V),y)` where V is not set),
`AC_DEFINE(X`, a CMake `add_compile_definitions` / `target_compile_definitions` / `option(X … ON)`
/ `set(X ON)`, `CONFIG_X=y|m|1|"…"` in a Kconfig output or project configuration (`=n`, `# … is not
set` and `#CONFIG_X=y` do not set it), and a Kconfig `config X` with an unconditional `default y`.
"""

from __future__ import annotations

import functools
import re
from pathlib import Path
from typing import Any
from . import declared, pathname

ACTIVE, CONDITIONAL, OFF = "active", "conditional", "off"

C_FAMILY = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"})

_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_DIRECTIVE_M = re.compile(r"^[ \t]*#[ \t]*([a-z]+)\b((?:[^\n\\]|\\[^\n]|\\\n)*)", re.M)
# Row 974: a C integer literal as the compiler reads it -- `0x`/`0X` hex, `0b` binary, a leading
# `0` octal (`0644`, `00`), decimal, any u/l suffix, in parentheses. Anything else (`08`, `0x`, an
# expression, another macro, a run of thousands of digits) is None: the value is not determined,
# and the scan goes on. 0.59.1 handed `0644` to int(x, 0) and stopped the whole scan (exit 2).
_C_INT = re.compile(r"\(*\s*(?:0[xX]([0-9A-Fa-f]+)|0[bB]([01]+)|(0[0-7]*)|([1-9][0-9]*))[uUlL]*\s*\)*")


def c_int(text: str) -> int | None:
    """The value of a C integer literal, or None where `text` is not one."""
    text = text.strip()
    m = _C_INT.fullmatch(text) if len(text) <= 80 else None
    if m is None:
        return None
    hexa, binary, octal, decimal = m.groups()
    if hexa:
        return int(hexa, 16)
    if binary:
        return int(binary, 2)
    return int(octal, 8) if octal else int(decimal)
# A switch set off by its value is a decimal zero (`#define X 0`, `00`, `0UL`); a hex zero is a code
# (`#define CKK_RSA 0x00000000UL`), not a switch (row 974 kept it so).
_ZERO = re.compile(r"^\(*\s*0+[uUlL]*\s*\)*$")
_TOKEN = re.compile(r"\s*(?:(\d\w*)|([A-Za-z_]\w*)|(&&|\|\||==|!=|<=|>=|<<|>>|[!()<>+\-*/%&|^~?:,]))")


def _code(text: str) -> str:
    """The file with its comments blanked, newlines kept. Strings are not tokenised (a light
    pass: matching every string literal cost wolfSSL seconds); a `//` starts a comment wherever
    it is, and a `/*` inside a string literal is taken for a comment."""
    return _COMMENT.sub(lambda m: "\n" * m.group(0).count("\n") if m.group(0)[1] == "*" else "",
                        text)


def _directives(text: str) -> list[tuple[int, int, str, str, str]]:
    """(first line, last line, word, rest, the directive's text) of each directive, with
    backslash continuations joined; 1-based lines."""
    # Line numbers from the blanked text: comments were replaced by their newlines only.
    code = _code(text)
    out, line, at = [], 1, 0
    for m in _DIRECTIVE_M.finditer(code):
        line += code.count("\n", at, m.start())
        at = m.start()
        body = m.group(0)
        rest = m.group(2).replace("\\\n", " ")
        out.append((line, line + body.count("\n"), m.group(1), rest,
                    " ".join(body.replace("\\\n", " ").split())))
    return out


# -- conditions ------------------------------------------------------------------------------
# A node: ("num", int) | ("def", name) | ("macro", name) | ("unk",) | ("not", node) | ("and", a, b)
# | ("or", a, b). ("macro", name) is a bare name, `#if USE_LEGACY`: its value is the one the same
# file gives it (row 959, `_file_values`), undecided otherwise.

def _parse(expr: str) -> Any:
    tokens: list[str] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN.match(expr, pos)
        if not m:
            if expr[pos:].strip():
                return ("unk",)
            break
        tokens.append(m.group(1) or m.group(2) or m.group(3))
        pos = m.end()
    at = [0]

    def peek() -> str | None:
        return tokens[at[0]] if at[0] < len(tokens) else None

    def take() -> str | None:
        t = peek()
        at[0] += 1
        return t

    def skip_rest() -> None:
        # A comparison or arithmetic: unknown, up to the next && / || / unmatched ).
        depth = 0
        while peek() is not None:
            t = peek()
            if depth == 0 and t in ("&&", "||", ")"):
                return
            depth += t == "("
            depth -= t == ")"
            take()

    def primary() -> Any:
        t = take()
        if t is None:
            raise ValueError
        if t == "!":
            return ("not", primary())
        if t == "(":
            node = or_expr()
            if take() != ")":
                raise ValueError
        elif t == "defined":
            if peek() == "(":
                take()
                name = take()
                if take() != ")":
                    raise ValueError
            else:
                name = take()
            if not name or not re.match(r"[A-Za-z_]\w*$", name):
                raise ValueError
            node = ("def", name)
        elif t[0].isdigit():
            number = c_int(t)
            node = ("unk",) if number is None else ("num", number)
        elif re.match(r"[A-Za-z_]\w*$", t):
            node = ("macro", t)
        else:
            node = ("unk",)
        if peek() not in (None, "&&", "||", ")"):
            skip_rest()
            node = ("unk",)
        return node

    def and_expr() -> Any:
        node = primary()
        while peek() == "&&":
            take()
            node = ("and", node, primary())
        return node

    def or_expr() -> Any:
        node = and_expr()
        while peek() == "||":
            take()
            node = ("or", node, and_expr())
        return node

    try:
        node = or_expr()
        return node if peek() is None else ("unk",)
    except (ValueError, RecursionError):
        return ("unk",)


def _names(node: Any, into: set[str]) -> None:
    if node[0] == "def":
        into.add(node[1])
    elif node[0] == "not":
        _names(node[1], into)
    elif node[0] in ("and", "or"):
        _names(node[1], into)
        _names(node[2], into)


def _and3(values: list[bool | None]) -> bool | None:
    return False if False in values else None if None in values else True


def _or3(values: list[bool | None]) -> bool | None:
    return True if True in values else None if None in values else False


def _eval(node: Any, sets: tuple[set[str], set[str]], negated: bool = False,
          at: int = 0) -> bool | None:
    """Three-valued: True, False, or None (not decided here). `sets` is (set anywhere, set
    outside its own `#ifndef X`). `defined(X)` is true where the tree sets X and undecided where
    it does not; `!defined(X)` is true unless X is set outside its own guard, undecided then.
    A bare name is its value where the file fixes one before line `at` (row 959, the fourth
    element of `sets`), undecided otherwise."""
    kind = node[0]
    if kind == "num":
        return (node[1] == 0) if negated else (node[1] != 0)
    if kind == "macro":
        fixed = sets[3].get(node[1]) if len(sets) > 3 else None
        if fixed is None or fixed[1] >= at:
            return None
        return (fixed[0] == 0) if negated else (fixed[0] != 0)
    if kind == "def":
        if negated:
            # Row 835: a `*_NO_<ALG>` switch the tree defines unconditionally -- libxmlsec1's
            # `#ifndef XMLSEC_NO_MLDSA` / `#define XMLSEC_NO_MLDSA 1`, a default, not an include
            # guard -- leaves out what `#ifndef XMLSEC_NO_MLDSA` guards.
            if len(sets) > 2 and node[1] in sets[2]:
                return False
            return None if node[1] in sets[1] else True
        return True if node[1] in sets[0] else None
    if kind == "not":
        return _eval(node[1], sets, not negated, at)
    if kind in ("and", "or"):
        a, b = _eval(node[1], sets, negated, at), _eval(node[2], sets, negated, at)
        return _and3([a, b]) if (kind == "and") != negated else _or3([a, b])
    return None


# A frame: (line, directive text, earlier branches' conditions, this branch's condition or None
# for #else). Immutable, so a snapshot of the stack is a tuple of frames.
def _branch(frame: tuple, sets: tuple[set[str], set[str]]) -> bool | None:
    line, _text, earlier, current = frame
    values = [_eval(c, sets, negated=True, at=line) for c in earlier]
    if current is not None:
        values.append(_eval(current, sets, at=line))
    return _and3(values)


@functools.lru_cache(maxsize=65536)
def _condition(word: str, rest: str) -> Any:
    rest = rest.strip()
    if word in ("ifdef", "elifdef"):
        name = rest.split()[0] if rest.split() else ""
        return ("def", name) if re.match(r"[A-Za-z_]\w*$", name) else ("unk",)
    if word in ("ifndef", "elifndef"):
        name = rest.split()[0] if rest.split() else ""
        return ("not", ("def", name)) if re.match(r"[A-Za-z_]\w*$", name) else ("unk",)
    return _parse(rest)


def _walk(text: str, wanted: set[int]):
    """Yield (first, last, word, rest, stack) for each directive and each line in `wanted`;
    `stack` is the snapshot that applies to the line (for #if/#elif/#else the branch it opens;
    for #endif the outer one)."""
    stack: list[tuple] = []
    pending = sorted(wanted)
    i = 0
    for first, last, word, rest, shown in _directives(text):
        while i < len(pending) and pending[i] < first:
            yield pending[i], pending[i], "", "", tuple(stack)
            i += 1
        while i < len(pending) and pending[i] <= last:
            i += 1
        if word in ("if", "ifdef", "ifndef"):
            stack.append((first, shown, (), _condition(word, rest)))
        elif word in ("elif", "elifdef", "elifndef") and stack:
            _l, _t, earlier, current = stack[-1]
            stack[-1] = (first, shown, earlier + ((current,) if current is not None else ()),
                         _condition(word, rest))
        elif word == "else" and stack:
            _l, _t, earlier, current = stack[-1]
            stack[-1] = (first, shown, earlier + ((current,) if current is not None else ()), None)
        elif word == "endif" and stack:
            stack.pop()
        yield first, last, word, rest, tuple(stack)
    for n in pending[i:]:
        yield n, n, "", "", tuple(stack)


def _state(stack: tuple, sets: tuple[set[str], set[str]]) -> tuple[str, str | None]:
    unknown = None
    for frame in stack:
        value = _branch(frame, sets)
        if value is False:
            return OFF, f"{frame[0]}: {frame[1][:160]}"
        if value is None and unknown is None:
            unknown = f"{frame[0]}: {frame[1][:160]}"
    return (CONDITIONAL, unknown) if unknown else (ACTIVE, None)


# Row 959: `#define USE_LEGACY 0` then `#if USE_LEGACY` -- the same file fixes the value, and the
# line under it is off (a `1` makes it active). The value counts where every `#define` of the name
# in the file is a number, the numbers agree, none is under a condition other than the name's own
# `#ifndef` (the file's default, as row 835 reads `#ifndef XMLSEC_NO_MLDSA`) and the file never
# `#undef`s it. Kept with the first such line: a `#if` above the `#define` is not decided by it.
# A default under its own `#ifndef` decides only where nothing else in the tree sets the name
# (0.59.1 read `#ifndef CONFIG_X / #define CONFIG_X 0` as off beside `CONFIG_X=y` in an sdkconfig
# or `add_compile_definitions(CONFIG_X=1)`); a builder's `-DX=1` outside the files is not seen.


def _file_values(defines: list[tuple[int, str, str, tuple]]) -> dict[str, tuple[int, int, bool]]:
    """{name: (value, line of its first `#define`, whether a `#define` of it sits under its own
    `#ifndef`)} from the file's `#define`/`#undef` directives, given as (line, word, rest, stack)."""
    seen: dict[str, tuple[int, int, bool] | None] = {}
    empty: tuple[set[str], set[str], set[str]] = (set(), set(), set())
    for line, word, rest, stack in defines:
        parts = rest.strip().split(None, 1)
        if not parts or "(" in parts[0]:
            continue
        name = parts[0]
        if word == "undef":
            seen[name] = None
            continue
        number = c_int(parts[1]) if len(parts) == 2 else None
        own = tuple(f for f in stack if f[3] != ("not", ("def", name)))
        if number is None or _state(own, empty)[0] != ACTIVE:
            seen[name] = None
            continue
        guarded = len(own) != len(stack)
        if name in seen and (seen[name] is None or seen[name][0] != number):
            seen[name] = None
        elif name not in seen:
            seen[name] = (number, line, guarded)
        elif guarded:
            seen[name] = (seen[name][0], seen[name][1], True)
    return {name: fixed for name, fixed in seen.items() if fixed is not None}


def _self_off(word: str, rest: str) -> bool:
    if word == "undef":
        return True
    if word == "define":
        parts = rest.strip().split(None, 1)
        return (len(parts) == 2 and "(" not in parts[0] and bool(_ZERO.match(parts[1].strip())))
    return False


# -- what the tree sets ----------------------------------------------------------------------

_KCONFIG_VALUE = re.compile(r"^\s*(CONFIG_\w+)\s*=\s*(\S.*?)\s*$")
_MAKE_FILE = re.compile(r"^(?:GNUmakefile|[Mm]akefile(?:\.\w+)?|.*\.mk)$")
_MAKE_COND = re.compile(r"^\s*(ifdef|ifndef|ifeq|ifneq|else|endif)\b(.*)$")
_MAKE_GATE = re.compile(r"^\s*(?:ifdef\s+(\w+)|ifeq\s*\(\s*\$\((\w+)\)\s*,\s*y\s*\)|"
                        r"ifeq\s*\(\s*y\s*,\s*\$\((\w+)\)\s*\)|ifneq\s*\(\s*\$\((\w+)\)\s*,\s*\))\s*$")
_WORD = re.compile(r"[A-Za-z_]\w*")
_WORD_B = re.compile(rb"[A-Za-z_]\w*")
_DEFINED_B = re.compile(rb"#[ \t]*(?:define|cmakedefine01|cmakedefine)[ \t]+([A-Za-z_]\w*)")
_DEFINER_HINT = re.compile(r"-D|AC_DEFINE|cmakedefine|_definitions|option\s*\(|set\s*\(",
                           re.IGNORECASE)
_DEFINER_HINT_B = re.compile(_DEFINER_HINT.pattern.encode(), re.IGNORECASE)
_OFF_VALUE = re.compile(r"^(?:0+|OFF|FALSE|NO|N)$", re.IGNORECASE)
# A switch whose name says it leaves something out (`XMLSEC_NO_MLDSA`, `OPENSSL_NO_RSA`).
_NO_SWITCH = re.compile(r"(?:^|_)NO_")


def _kconfig_sets(repo_path: Path, files: list[str]) -> set[str]:
    """CONFIG_X set to y/m/1/a string in a Kconfig output or project configuration, and CONFIG_X
    of a Kconfig `config X` with an unconditional `default y`."""
    out: set[str] = set()
    for rel in files:
        name = rel.rsplit("/", 1)[-1]
        kconfig = name.startswith("Kconfig")
        if not (kconfig or name == ".config" or name.endswith(("defconfig", ".config", ".conf"))
                or name.startswith("sdkconfig")):
            continue
        try:
            data = (repo_path / rel).read_bytes()
        except OSError:
            continue
        if b"CONFIG_" not in data and not kconfig:
            continue
        current = None
        for line in data.decode("utf-8", "replace").splitlines():
            if kconfig:
                m = re.match(r"^\s*(?:menu)?config\s+(\w+)\s*$", line)
                if m:
                    current = m.group(1)
                elif current and re.match(r"^\s*default\s+y\s*$", line):
                    out.add("CONFIG_" + current)
                continue
            m = _KCONFIG_VALUE.match(line)
            if m and m.group(2).strip('"') and m.group(2) not in ("n", "0"):
                out.add(m.group(1))
    return out


def _tree_sets(repo_path: Path, files: list[str], wanted: set[str]
               ) -> tuple[set[str], set[str], dict[str, set[str]]]:
    """(set anywhere, set outside its own `#ifndef X`, and the `*_NO_*` switches a C file defines
    with no condition but their own `#ifndef X`, with the files that do) for the names in
    `wanted`. Only that file's own guards are read as off by such a define: one example
    configuration's `#define WOLFSSL_NO_ML_KEM` does not build the whole tree without ML-KEM."""
    kconfig = _kconfig_sets(repo_path, files)
    anywhere = {n for n in wanted if n in kconfig}
    outside = set(anywhere)
    definite: dict[str, set[str]] = {}
    if not wanted - anywhere:
        return anywhere, outside, definite
    # Names are looked up in a set of the file's words: one alternation of hundreds of names
    # searched line by line cost wolfSSL 120 s.
    left = wanted - anywhere
    left_b = {n.encode() for n in left}
    empty: tuple[set[str], set[str], set[str]] = (set(), set(), set())
    for rel in files:
        try:
            data = (repo_path / rel).read_bytes()
        except OSError:
            continue
        name = rel.rsplit("/", 1)[-1]
        suffix = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
        c_file = suffix in C_FAMILY or name.endswith(".h.in")
        if c_file:
            if not left_b.intersection(_DEFINED_B.findall(data)):
                continue
        elif not _DEFINER_HINT_B.search(data) or not left_b.intersection(_WORD_B.findall(data)):
            continue
        text = data.decode("utf-8", "replace")
        if c_file:
            for _f, _l, word, rest, stack in _walk(text, set()):
                if word not in ("define", "cmakedefine", "cmakedefine01"):
                    continue
                parts = rest.strip().split(None, 1)
                macro = parts[0].split("(")[0] if parts else ""
                if macro not in wanted:
                    continue
                if word == "define" and _self_off(word, rest):
                    continue
                if _state(stack, empty)[0] == OFF:
                    continue
                anywhere.add(macro)
                if not any(f[3] == ("not", ("def", macro)) for f in stack):
                    outside.add(macro)
                if (_NO_SWITCH.search(macro) and _state(
                        tuple(f for f in stack if f[3] != ("not", ("def", macro))), empty)[0] == ACTIVE):
                    definite.setdefault(macro, set()).add(rel)
            continue
        make = bool(_MAKE_FILE.match(name))
        gates: list[str | None] = []
        for line in text.splitlines():
            stripped = line.strip()
            if make:
                c = _MAKE_COND.match(line)
                if c:
                    if c.group(1) == "endif":
                        if gates:
                            gates.pop()
                    elif c.group(1) == "else":
                        if gates:
                            gates[-1] = None
                    else:
                        g = _MAKE_GATE.match(line)
                        gates.append(next((x for x in g.groups() if x), None) if g else None)
                    continue
            if stripped.startswith("#") and not re.match(r"#\s*cmakedefine", stripped):
                continue
            if not _DEFINER_HINT.search(line):
                continue
            here = left.intersection(_WORD.findall(line))
            if not here:
                continue
            if make and any(g and g not in kconfig for g in gates):
                continue
            for macro in here:
                m = re.escape(macro)
                d = re.search(r"-D\s*" + m + r"\b(?:=(\S+))?", line)
                if d and not (d.group(1) and _OFF_VALUE.match(d.group(1).strip("\"'),;"))):
                    pass
                elif (re.search(r"AC_DEFINE(?:_UNQUOTED)?\(\s*\[?" + m + r"\b", line)
                      or re.search(r"#\s*cmakedefine(?:01)?\s+" + m + r"\b", line)
                      or re.search(r"(?:add_compile_definitions|target_compile_definitions)\s*\(.*\b"
                                   + m + r"\b", line)
                      or re.search(r"(?:cmake_dependent_option|option)\s*\(\s*" + m + r"\b.*\bON\b",
                                   line)
                      or re.search(r"\bset\s*\(\s*" + m + r"\s+(?:ON|1|TRUE|YES)\b", line,
                                   re.IGNORECASE)):
                    pass
                else:
                    continue
                anywhere.add(macro)
                outside.add(macro)
    return anywhere, outside, definite


# -- Kconfig and CMake (batch 0.59.0 K1 part 2) ----------------------------------------------

_KCONFIG_BLOCK = re.compile(r"^\s*(?:menu)?config\s+(\w+)\s*$")
_KCONFIG_END = re.compile(r"^\s*(?:config|menuconfig|menu|endmenu|choice|endchoice|if|endif|source|"
                          r"rsource|osource|orsource|comment|mainmenu)\b")
_KCONFIG_TYPE = re.compile(r"^\s*(bool|tristate|int|hex|string|def_bool|def_tristate)\b\s*(.*)$")
_KCONFIG_DEFAULT = re.compile(r"^\s*default\s+(\"[^\"]*\"|\S+)(?:\s+if\s+(.+?))?\s*$")


def is_kconfig(path: str) -> bool:
    return path.rsplit("/", 1)[-1].startswith("Kconfig")


def is_cmake(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name == "CMakeLists.txt" or name.lower().endswith(".cmake")


def _kconfig_value(value: str, condition: str | None, kconfig: set[str]) -> bool | None:
    """A `default VALUE [if COND]` of a bool: True, False, or None (decided by a builder)."""
    def symbol(word: str) -> bool | None:
        word = word.strip()
        if word in ("y", "m"):
            return True
        if word == "n":
            return False
        if re.fullmatch(r"!?\s*\w+", word):
            name = word.lstrip("!").strip()
            on = True if "CONFIG_" + name in kconfig else None
            return (None if on else True) if word.startswith("!") else on
        return None
    value_on = symbol(value)
    if not condition:
        return value_on
    cond = symbol(condition)
    if value_on is False:
        return False
    if cond is True:
        return value_on
    return None


def _kconfig_states(text: str, wanted: set[int], kconfig: set[str]) -> dict[int, tuple[str, str | None]]:
    """For the lines in `wanted`, the state of the `config` block each sits in: `active` with an
    unconditional `default y` (or the symbol set to y in a configuration in the tree, or a type
    that is not bool), `off` with only `default n`, `conditional` otherwise -- no default (n, unless
    a builder or a `select` turns it on) or `default y if …` that this pass cannot decide. A line
    outside every `config` block keeps no state. `depends on` is not judged."""
    lines = text.splitlines()
    blocks: list[tuple[int, int, str]] = []
    current: tuple[int, str] | None = None
    for n, line in enumerate(lines, start=1):
        m = _KCONFIG_BLOCK.match(line)
        if m or (current and _KCONFIG_END.match(line)):
            if current:
                blocks.append((current[0], n - 1, current[1]))
            current = (n, m.group(1)) if m else None
    if current:
        blocks.append((current[0], len(lines), current[1]))
    out: dict[int, tuple[str, str | None]] = {}
    for first, last, name in blocks:
        here = [n for n in wanted if first <= n <= last]
        if not here:
            continue
        kind, values = None, []
        for n in range(first, last + 1):
            line = lines[n - 1]
            t = _KCONFIG_TYPE.match(line)
            if t:
                kind = t.group(1)
                if kind.startswith("def_"):
                    d = re.match(r"(\S+)(?:\s+if\s+(.+?))?\s*$", t.group(2))
                    if d:
                        values.append((n, _kconfig_value(d.group(1), d.group(2), kconfig)))
                continue
            d = _KCONFIG_DEFAULT.match(line)
            if d:
                values.append((n, _kconfig_value(d.group(1), d.group(2), kconfig)))
        if kind not in (None, "bool", "tristate", "def_bool", "def_tristate"):
            state, gate = ACTIVE, None
        elif any(v is True for _, v in values) or "CONFIG_" + name in kconfig:
            state, gate = ACTIVE, None
        elif any(v is None for _, v in values):
            n = next(n for n, v in values if v is None)
            state, gate = CONDITIONAL, f"{n}: {lines[n - 1].strip()[:160]}"
        elif values:
            n = values[0][0]
            state, gate = OFF, f"{n}: {lines[n - 1].strip()[:160]}"
        else:
            state, gate = CONDITIONAL, f"{first}: config {name} (no default: n unless set)"
        # A `depends on` / `visible if` expression names the options this one needs; it builds
        # none of them (sdk-nrf Kconfig.psa.nordic:31-46, `depends on … PSA_WANT_ALG_ML_DSA` of a
        # promptless `default y` symbol).
        dependency: set[int] = set()
        k = first
        while k <= last:
            if re.match(r"^\s*(?:depends\s+on|visible\s+if)\b", lines[k - 1]):
                start = k
                while lines[k - 1].rstrip().endswith("\\") and k < last:
                    k += 1
                dependency.update(range(start, k + 1))
                dep_gate = f"{start}: {lines[start - 1].strip()[:150]} (a dependency, not built by it)"
            k += 1
        for n in here:
            out[n] = (CONDITIONAL, dep_gate) if n in dependency else (state, gate)
    return out


_CMAKE_IF = re.compile(r"^\s*(if|elseif|else|endif)\s*\((.*)$", re.IGNORECASE)
_CMAKE_TRUE = re.compile(r"^(?:ON|YES|TRUE|Y|[1-9]\d*)$", re.IGNORECASE)
_CMAKE_FALSE = re.compile(r"^(?:OFF|NO|FALSE|N|0|IGNORE|NOTFOUND|\w*-NOTFOUND)?$", re.IGNORECASE)


def _cmake_condition(cond: str, sets: set[str]) -> bool | None:
    """`if(X)`, `if(NOT X)`, `if(${X})`, a constant: decided; anything else undecided."""
    words = cond.split()
    negate = bool(words) and words[0].upper() == "NOT"
    if negate:
        words = words[1:]
    if len(words) != 1:
        return None
    word = words[0]
    m = re.fullmatch(r"\$\{(\w+)\}|(\w+)", word)
    if _CMAKE_TRUE.match(word):
        value: bool | None = True
    elif m is None:
        return None
    elif _CMAKE_FALSE.match(word) and m.group(2):
        value = False
    else:
        value = True if (m.group(1) or m.group(2)) in sets else None
    if value is None:
        return None
    return not value if negate else value


def _cmake_states(text: str, wanted: set[int], sets: set[str]) -> dict[int, tuple[str, str | None]]:
    """The state of each line in `wanted` under CMake's `if()` / `elseif()` / `else()`: off in a
    branch decided false, conditional in one this pass cannot decide (`if(CONFIG_X)` with X set
    nowhere in the tree: esp-pqc's CROSS, `default n`), active otherwise."""
    lines = text.splitlines()
    stack: list[tuple[int, str, list[bool | None], bool | None]] = []
    out: dict[int, tuple[str, str | None]] = {}
    n = 0
    while n < len(lines):
        line = lines[n]
        m = _CMAKE_IF.match(line)
        if m:
            word, rest = m.group(1).lower(), m.group(2)
            start = n
            while rest.count("(") + 1 > rest.count(")") and n + 1 < len(lines):
                n += 1
                rest += " " + lines[n]
            cond = rest.rsplit(")", 1)[0]
            shown = " ".join(" ".join(lines[start:n + 1]).split())[:160]
            if word == "if":
                stack.append((start + 1, shown, [], _cmake_condition(cond, sets)))
            elif stack and word == "elseif":
                first, _s, earlier, current = stack[-1]
                stack[-1] = (start + 1, shown, earlier + [current], _cmake_condition(cond, sets))
            elif stack and word == "else":
                first, _s, earlier, current = stack[-1]
                stack[-1] = (start + 1, shown, earlier + [current], True)
            elif stack and word == "endif":
                stack.pop()
            for k in range(start + 1, n + 2):
                if k in wanted:
                    out[k] = _cmake_state(stack if word != "endif" else stack)
            n += 1
            continue
        if n + 1 in wanted:
            out[n + 1] = _cmake_state(stack)
        n += 1
    return out


def _cmake_state(stack: list[tuple[int, str, list[bool | None], bool | None]]
                 ) -> tuple[str, str | None]:
    unknown = None
    for line, shown, earlier, current in stack:
        values = [None if v is None else not v for v in earlier] + [current]
        value = False if False in values else None if None in values else True
        if value is False:
            return OFF, f"{line}: {shown}"
        if value is None and unknown is None:
            unknown = f"{line}: {shown}"
    return (CONDITIONAL, unknown) if unknown else (ACTIVE, None)


_CMAKE_NAME = re.compile(r"\$\{(\w+)\}|\b([A-Za-z_]\w*)\b")


# -- the pass --------------------------------------------------------------------------------

def mark(repo_path: Path, scan_result: dict[str, Any]) -> None:
    """Set `build_state` on every row in a C or C++ file, a Kconfig file or a CMake file that is
    neither a comment nor a ban, and `build_gate` (the deciding directive, `line: text`) where the
    state is not active. A ban that switches the line's own macro off (`#undef X`, `#define X 0`)
    is marked `off` too."""
    by_file: dict[str, list[dict[str, Any]]] = {}
    other: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result.get("source_code_findings") or []:
        path = str(item.get("path", ""))
        if item.get("evidence_kind") == "comment" or not isinstance(item.get("line"), int):
            continue
        if pathname.suffix(path).lower() in C_FAMILY:
            by_file.setdefault(path, []).append(item)
        elif item.get("evidence_kind") != "ban" and (is_kconfig(path) or is_cmake(path)):
            other.setdefault(path, []).append(item)
    if not by_file and not other:
        return
    seen: dict[str, dict[int, tuple[tuple, str | None]]] = {}
    values: dict[str, dict[str, tuple[int, int, bool]]] = {}
    wanted: set[str] = set()
    texts: dict[str, str] = {}
    for path, items in {**by_file, **other}.items():
        try:
            texts[path] = (repo_path / path).read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
    # Row 974: a file this pass cannot read leaves its rows without a state (as before the pass
    # existed) and is named with the class of the error, never its message (it may quote the
    # file); the scan of every other file goes on.
    not_read: list[dict[str, str]] = []
    for path, items in by_file.items():
        if path not in texts:
            continue
        lines = {i["line"] for i in items}
        at: dict[int, tuple[tuple, str | None]] = {}
        defines: list[tuple[int, str, str, tuple]] = []
        try:
            for first, last, word, rest, stack in _walk(texts[path], lines):
                if word in ("define", "undef"):
                    defines.append((first, word, rest, stack))
                for n in range(first, last + 1):
                    if n in lines:
                        at[n] = (stack, f"{first}: #{word} {rest.strip()}"[:170]
                                 if _self_off(word, rest) else None)
                        for frame in stack:
                            for c in (*frame[2], frame[3]):
                                if c is not None:
                                    _names(c, wanted)
            fixed_here = _file_values(defines)
        except Exception as error:  # noqa: BLE001 -- one file must not end the scan
            not_read.append({"path": path, "error": type(error).__name__})
            continue
        seen[path] = at
        values[path] = fixed_here
        wanted.update(n for n, fixed in values[path].items() if fixed[2])
    if not_read:
        scan_result["build_state_not_read"] = not_read
    cmake_words: set[str] = set()
    for path in other:
        if is_cmake(path) and path in texts:
            for line in texts[path].splitlines():
                m = _CMAKE_IF.match(line)
                if m:
                    cmake_words.update(a or b for a, b in _CMAKE_NAME.findall(m.group(2)))
    files = sorted(set(scan_result.get("files_read") or []) | set(scan_result.get("files_skipped") or []))
    want = wanted | cmake_words
    sets = _tree_sets(repo_path, files, want) if want else (set(), set(), {})
    for path, items in by_file.items():
        at = seen.get(path, {})
        here = (sets[0], sets[1], {n for n, where in sets[2].items() if path in where},
                {n: fixed[:2] for n, fixed in values.get(path, {}).items()
                 if not (fixed[2] and n in sets[1])})
        for item in items:
            if item["line"] not in at:
                continue
            stack, self_off = at[item["line"]]
            if item.get("evidence_kind") == "ban" and not self_off:
                continue
            state, gate = (OFF, self_off) if self_off else _state(stack, here)
            item["build_state"] = state
            if gate:
                item["build_gate"] = gate
    if not other:
        return
    kconfig = _kconfig_sets(repo_path, files)
    for path, items in other.items():
        if path not in texts:
            continue
        lines = {i["line"] for i in items}
        try:
            states = (_kconfig_states(texts[path], lines, kconfig) if is_kconfig(path)
                      else _cmake_states(texts[path], lines, sets[0] | kconfig))
        except Exception as error:  # noqa: BLE001 -- one file must not end the scan
            not_read.append({"path": path, "error": type(error).__name__})
            scan_result["build_state_not_read"] = not_read
            continue
        for item in items:
            if item["line"] in states:
                state, gate = states[item["line"]]
                item["build_state"] = state
                if gate:
                    item["build_gate"] = gate


# -- offered, not used (batch 0.59.0 K1 part 2, rows 851, 852, 892) ---------------------------
# "Available is not ready": a post-quantum name the tree offers -- a constant naming it, a C
# function declared or defined for it at file scope, a parameter set the standard does not have
# -- is not a use of it. Each such row says `offered` (the shape), and a family whose every
# active row is offered is available, not ready (scan.py). What a line USES stays a use: a call
# inside a function body, a build switch (`#define WOLFSSL_HAVE_MLKEM`, `#define PSA_WANT_… 1`,
# Kconfig `default y`, sdkconfig `=y`), a configuration value.
OFFERED_SHAPES = {
    "constant": "a constant naming it (`#define CKM_ML_KEM 0x…`, `static final String X = …` "
                "that no file read refers to)",
    "file_scope": "a C declaration at file scope: a prototype, an enum or struct member, a forward "
                  "declaration, a table entry, a function-like macro",
    "function_header": "the header line of a C function definition (what it offers; its body says "
                       "what it uses)",
    "parameter_set_not_in_standard": "a parameter set FIPS 203/204 do not define (`ML-KEM-9999`)",
    # Rows 1017 and 892 (declared.py).
    "declared_only": "a variable set to one string literal that no file read refers to, or only a "
                     "print or log call (`display_label = \"ML-KEM-768\"`)",
    "display_text": "the value of a display key (`label`, `title`, `help` ...)",
    "word_list": "an element of a list whose name selects no algorithm (`words`, `stopwords`)",
}

_STRINGS = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])\'')
_DEFINE_VALUE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)(\(?)(?:[ \t]+(.*?))?\s*$")
_SWITCH_VALUE = re.compile(r"^\(*\s*1[uUlL]*\s*\)*$")
_FUNC_HEAD = re.compile(r"\)\s*(?:const|noexcept|override|final|volatile|throw\s*\(\s*\)|&&?|\s)*"
                        r"(?:->\s*[\w:<>*&\s]+)?$")
_DATA_HEAD = re.compile(r"(?:=|\benum\b[^;{}]*|\[\s*\])\s*$")
_SCOPE_HEAD = re.compile(r"(?:\bextern\s*\"C\"|\bnamespace\b[^;{}]*|\b(?:class|struct|union)\b[^;{}=()]*)$")
# Languages whose constant definitions are read as offers (a Makefile or shell variable is a
# setting, not this).
_CONST_LANGUAGES = declared.JS | {".java", ".kt", ".kts", ".scala", ".cs", ".go", ".py", ".swift",
                                  ".rs", ".php", ".rb", ".rake"}
_HEADERS = frozenset({".h", ".hpp", ".hh", ".hxx"})
_CALL_STATEMENT = re.compile(r"^\s*(?:[\w.\->\[\]*]+\s*=\s*)?(?:return\s+)?[A-Za-z_][\w.\->]*\s*\(")
_PARAM_SET = re.compile(r"(?i)\bML-?(KEM|DSA)[-_]?(\d{2,})\b")
_STANDARD_SETS = {"KEM": {"512", "768", "1024"}, "DSA": {"44", "65", "87"}}
_CONST_DEF = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|final|const|readonly|export|override|"
    r"sealed|let|val)\s+)+(?:[\w<>\[\],.?]+\s+)?([A-Z][A-Z0-9_]*)\s*[:=]\s*(?!=)"
    r"|^([A-Z][A-Z0-9_]*)\s*=\s*[\"'A-Za-z_]")


def _c_body_lines(text: str) -> tuple[set[int], dict[int, bool]]:
    """(lines that start inside a C function body or open one with code after the `{`, the
    directive lines with whether each is at file scope). Braces are counted on the first branch of
    each `#if` only, with comments and string literals blanked."""
    code = _STRINGS.sub(lambda m: " " * len(m.group(0)), _code(text))
    body: set[int] = set()
    directive_at_file: dict[int, bool] = {}
    stack: list[str] = []
    skip: list[bool] = []
    head = ""
    for n, line in enumerate(code.split("\n"), start=1):
        in_func = "func" in stack
        if in_func:
            body.add(n)
        d = re.match(r"^\s*#\s*(\w+)", line)
        if d:
            word = d.group(1)
            if word in ("if", "ifdef", "ifndef"):
                skip.append(False)
            elif word in ("elif", "else", "elifdef", "elifndef") and skip:
                skip[-1] = True
            elif word == "endif" and skip:
                skip.pop()
            directive_at_file[n] = not stack
            continue
        if any(skip):
            continue
        for i, ch in enumerate(line):
            if ch == "{":
                h = head.strip()
                if "func" in stack:
                    kind = "func"
                elif stack and stack[-1] == "data":
                    kind = "data"
                elif _SCOPE_HEAD.search(h):
                    kind = "scope"
                elif _DATA_HEAD.search(h):
                    kind = "data"
                elif _FUNC_HEAD.search(h):
                    kind = "func"
                else:
                    kind = "data"
                stack.append(kind)
                head = ""
                if kind == "func" and not in_func and line[i + 1:].strip().strip("}").strip():
                    body.add(n)
            elif ch == "}":
                if stack:
                    stack.pop()
                head = ""
            elif ch == ";":
                head = ""
            else:
                head += ch
        head += " "
        if len(head) > 2000:
            head = head[-2000:]
    return body, directive_at_file


def mark_offered(repo_path: Path, scan_result: dict[str, Any], names: set[str]) -> None:
    """Set `offered` on the active rows of these detector names whose line only offers the
    algorithm (OFFERED_SHAPES)."""
    by_file: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result.get("source_code_findings") or []:
        if (item.get("algorithm") in names and isinstance(item.get("line"), int)
                and item.get("evidence_kind") not in ("comment", "ban")
                and item.get("build_state", ACTIVE) == ACTIVE):
            by_file.setdefault(str(item.get("path", "")), []).append(item)
    undecided: dict[str, list[dict[str, Any]]] = {}    # what declared.py reads, by file
    # A constant other files may read: row, file, name, whether its own file is still to be read.
    constants: list[tuple[dict[str, Any], str, str, bool]] = []
    texts: dict[str, str] = {}
    for path, items in by_file.items():
        try:
            text = (repo_path / path).read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        lines = text.split("\n")
        suffix = pathname.suffix(path).lower()
        c_file = suffix in C_FAMILY
        body: set[int] | None = None
        for item in items:
            n = item["line"]
            if not 0 < n <= len(lines):
                continue
            line = lines[n - 1]
            shape = None
            named: tuple[str, bool] | None = None
            sets = _PARAM_SET.findall(line)
            if sets and all(num not in _STANDARD_SETS[kind.upper()] for kind, num in sets):
                shape = "parameter_set_not_in_standard"
            elif c_file:
                d = _DEFINE_VALUE.match(_COMMENT.sub("", line))
                if d:
                    value = (d.group(3) or "").strip()
                    if d.group(2):
                        shape = "file_scope"
                    elif value and not _SWITCH_VALUE.match(value):
                        shape = "constant"
                        # A number is an identifier of the API; a string is what is chosen by name.
                        if value.startswith('"'):
                            named = d.group(1), True
                elif not line.lstrip().startswith("#"):
                    if body is None:
                        body = _c_body_lines(text)[0]
                    # A statement that starts with a call or an assignment from one
                    # (`mike_keypair(pk, sk);`, a fixture's one line) is not a declaration.
                    # In a header no statement runs: `ULONGDEF(CK_SLH_DSA_PARAMETER_SET_TYPE);`
                    # (strongSwan pkcs11.h) is a macro declaring a type.
                    if n not in body and (suffix in _HEADERS or not _CALL_STATEMENT.match(line)):
                        shape = "file_scope"
                        # The line that opens a function's body names what it offers.
                        nxt = "\n".join(lines[n - 1:n + 2])
                        if re.search(r"\)\s*\{|\)\s*\n\s*\{", nxt) and not line.rstrip().endswith(";"):
                            shape = "function_header"
            elif suffix in _CONST_LANGUAGES:
                m = _CONST_DEF.match(line)
                if m and m.group(2) and suffix != ".py":
                    m = None
                if m:
                    name = m.group(1) or m.group(2)
                    if len(re.findall(r"\b" + re.escape(name) + r"\b", text)) == 1:
                        shape, named = "constant", (name, False)
            if shape and named and not item.get("offered"):
                constants.append((item, path, *named))
                texts[path] = text
            elif shape:
                item.setdefault("offered", shape)
            elif not item.get("offered") and (c_file or suffix in _CONST_LANGUAGES
                                              or suffix == ".json"):
                undecided.setdefault(path, []).append(item)
                texts[path] = text
    if undecided or constants:
        declared.mark(repo_path, undecided, texts, constants, scan_result)


# Row 960: a PKCS#11 constant's definition -- `#define CKM_RSA_PKCS 0x00000001UL`, `CKK_EC = 3,`,
# `public static final long CKM_ECDSA = 0x1041L;`, `pub const CKM_RSA_PKCS: CK_MECHANISM_TYPE = 1;`,
# `CKM_RSA_PKCS = 0x00000001` -- names a mechanism, key type, attribute or parameter set the API
# offers; it uses none. Every family, not only a post-quantum one (rows 851/852 had only those):
# the row says `offered: constant`, and what passes the constant to a C_* call stays a use.
_PKCS11_CONST_DEF = re.compile(
    r"^\s*(?:#\s*define\s+CK[A-Z]_\w+[ \t]+\S"
    r"|(?:(?:public|private|protected|internal|static|final|const|readonly|export|pub|let|var|val)"
    r"\s+)*(?:[\w<>\[\].]+\s+)?CK[A-Z]_\w+\s*(?::\s*[\w:<>]+\s*)?=(?!=)\s*\S)")


def mark_pkcs11_constants(repo_path: Path, scan_result: dict[str, Any]) -> None:
    """Set `offered: constant` on the active rows whose line defines a PKCS#11 constant."""
    by_file: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result.get("source_code_findings") or []:
        if (item.get("evidence_kind") not in ("comment", "ban") and not item.get("offered")
                and item.get("build_state", ACTIVE) == ACTIVE and isinstance(item.get("line"), int)
                and "CK" in str(item.get("excerpt") or "")):
            by_file.setdefault(str(item.get("path", "")), []).append(item)
    for path, items in by_file.items():
        try:
            lines = (repo_path / path).read_bytes().decode("utf-8", "replace").split("\n")
        except OSError:
            continue
        for item in items:
            n = item["line"]
            if 0 < n <= len(lines) and _PKCS11_CONST_DEF.match(lines[n - 1]):
                item["offered"] = "constant"
