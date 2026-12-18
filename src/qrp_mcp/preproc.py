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

ACTIVE, CONDITIONAL, OFF = "active", "conditional", "off"

C_FAMILY = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"})

_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_DIRECTIVE_M = re.compile(r"^[ \t]*#[ \t]*([a-z]+)\b((?:[^\n\\]|\\[^\n]|\\\n)*)", re.M)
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
# A node: ("num", int) | ("def", name) | ("unk",) | ("not", node) | ("and", a, b) | ("or", a, b)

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
            try:
                node = ("num", int(t.rstrip("uUlL"), 0))
            except ValueError:
                node = ("unk",)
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


def _eval(node: Any, sets: tuple[set[str], set[str]], negated: bool = False) -> bool | None:
    """Three-valued: True, False, or None (not decided here). `sets` is (set anywhere, set
    outside its own `#ifndef X`). `defined(X)` is true where the tree sets X and undecided where
    it does not; `!defined(X)` is true unless X is set outside its own guard, undecided then."""
    kind = node[0]
    if kind == "num":
        return (node[1] == 0) if negated else (node[1] != 0)
    if kind == "def":
        if negated:
            return None if node[1] in sets[1] else True
        return True if node[1] in sets[0] else None
    if kind == "not":
        return _eval(node[1], sets, not negated)
    if kind in ("and", "or"):
        a, b = _eval(node[1], sets, negated), _eval(node[2], sets, negated)
        return _and3([a, b]) if (kind == "and") != negated else _or3([a, b])
    return None


# A frame: (line, directive text, earlier branches' conditions, this branch's condition or None
# for #else). Immutable, so a snapshot of the stack is a tuple of frames.
def _branch(frame: tuple, sets: tuple[set[str], set[str]]) -> bool | None:
    _line, _text, earlier, current = frame
    values = [_eval(c, sets, negated=True) for c in earlier]
    if current is not None:
        values.append(_eval(current, sets))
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
               ) -> tuple[set[str], set[str]]:
    """(set anywhere, set outside its own `#ifndef X`) for the names in `wanted`."""
    kconfig = _kconfig_sets(repo_path, files)
    anywhere = {n for n in wanted if n in kconfig}
    outside = set(anywhere)
    if not wanted - anywhere:
        return anywhere, outside
    # Names are looked up in a set of the file's words: one alternation of hundreds of names
    # searched line by line cost wolfSSL 120 s.
    left = wanted - anywhere
    left_b = {n.encode() for n in left}
    empty: tuple[set[str], set[str]] = (set(), set())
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
    return anywhere, outside


# -- the pass --------------------------------------------------------------------------------

def mark(repo_path: Path, scan_result: dict[str, Any]) -> None:
    """Set `build_state` on every row in a C or C++ file that is neither a comment nor a ban,
    and `build_gate` (the deciding directive, `line: text`) where the state is not active."""
    by_file: dict[str, list[dict[str, Any]]] = {}
    for item in scan_result.get("source_code_findings") or []:
        path = str(item.get("path", ""))
        if (item.get("evidence_kind") in ("comment", "ban") or not isinstance(item.get("line"), int)
                or Path(path).suffix.lower() not in C_FAMILY):
            continue
        by_file.setdefault(path, []).append(item)
    if not by_file:
        return
    seen: dict[str, dict[int, tuple[tuple, str | None]]] = {}
    wanted: set[str] = set()
    for path, items in by_file.items():
        try:
            text = (repo_path / path).read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        lines = {i["line"] for i in items}
        at: dict[int, tuple[tuple, str | None]] = {}
        for first, last, word, rest, stack in _walk(text, lines):
            for n in range(first, last + 1):
                if n in lines:
                    at[n] = (stack, f"{first}: #{word} {rest.strip()}"[:170]
                             if _self_off(word, rest) else None)
                    for frame in stack:
                        for c in (*frame[2], frame[3]):
                            if c is not None:
                                _names(c, wanted)
        seen[path] = at
    files = sorted(set(scan_result.get("files_read") or []) | set(scan_result.get("files_skipped") or []))
    sets = _tree_sets(repo_path, files, wanted) if wanted else (set(), set())
    for path, items in by_file.items():
        at = seen.get(path, {})
        for item in items:
            if item["line"] not in at:
                continue
            stack, self_off = at[item["line"]]
            state, gate = (OFF, self_off) if self_off else _state(stack, sets)
            item["build_state"] = state
            if gate:
                item["build_gate"] = gate
