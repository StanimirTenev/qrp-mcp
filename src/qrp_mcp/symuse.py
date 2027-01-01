"""The --symmetric module: hashes, MACs, ciphers, key derivation, password hashing and random
generators, each place proven. Off by default; it adds a section and moves nothing of the core.

A row needs two proofs: the name resolves through the file's own imports to a library name of the
table (data/symuse.json), and it stands where a program computes or selects: called, assigned,
passed. The rules, and every pattern this reader uses, are in that one table;
crates/qrpscan/src/symuse.rs is this file again, function by function, reading the same table.

One lexer reads every language: it blanks comments and the insides of strings. The text is first
made ASCII, one character for one (`_ascii`), so a place is the same number in both engines.
The module opens no file: the core hands it the text (`read`) and its generator rows.
"""

from __future__ import annotations

import bisect
import heapq
import json
import re
import sys
from collections.abc import Callable, Iterable
from functools import cache
from pathlib import Path
from typing import Any

from . import detectors, pathname, standards
from .declared import whole_templates
from .literals import plain

Row = dict[str, Any]
Span = tuple[int, int]


@cache
def table() -> dict[str, Any]:
    return json.loads((Path(__file__).parent / "data" / "symuse.json").read_text(encoding="utf-8"))


@cache
def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.S)


def _p(name: str) -> re.Pattern[str]:
    return _rx(table()["places"][name])


# --- One algorithm from one whole name: "aes-256-gcm", "HmacSHA256", "AES/CBC/PKCS5Padding" ------

@cache
def _forms() -> list[tuple[re.Pattern[str], str]]:
    names = table()["names"]
    out = []
    for pattern, algorithm in names["forms"]:
        for key, value in names["macros"].items():
            pattern = pattern.replace("{" + key + "}", value)
        out.append((_rx(pattern), algorithm))
    return out


@cache
def _hash_name(s: str) -> str | None:
    for pattern, name in table()["names"]["hashes"]:
        m = _rx(pattern).fullmatch(s)
        if m:
            return name.replace("$1", m[1]) if "$1" in name else name
    return None


@cache
def named(text: str) -> dict[str, str] | None:
    """The algorithm a whole name says, or None. A public-key name is None: not this section's."""
    names = table()["names"]
    s = _rx(names["strip"]).sub("", text.lower())
    for t in (s, _rx(names["tail"]).sub("", s)):
        algorithm = _hash_name(t)
        if algorithm:
            return {"algorithm": algorithm}
        for rx, algorithm in _forms():
            m = rx.fullmatch(t)
            if m:
                g = m.groupdict()
                digest = g.get("digest") and _hash_name(g["digest"])
                bits = g.get("b1") or g.get("b2")
                return {"algorithm": algorithm, **({"digest": digest} if digest else {}),
                        **({"mode": g["mode"]} if g.get("mode") else {}),
                        **({"padding": g["pad"]} if g.get("pad") else {}),
                        **({"bits": bits} if bits else {})}
    return None


@cache
def kind(algorithm: str) -> str:
    return next(k for k, rx in table()["names"]["kinds"] if _rx(rx).fullmatch(algorithm))


# --- The rules ------------------------------------------------------------------------------------

@cache
def _rules(lang: str) -> list[tuple[re.Pattern[str], str, str, dict[str, str]]]:
    """(key, key as written, algorithm, flags) of a language, in the table's order."""
    out = []
    for key, value in table()["languages"][lang]["rules"].items():
        algorithm, *flags = value.split(" | ")
        pattern = key.replace(".", r"\.").replace("(|", "(?:|").replace("{}", r"(?P<alg>\w+?)")
        out.append((_rx(pattern), key, algorithm,
                    {f.partition("=")[0]: f.partition("=")[2] for f in flags}))
    return out


@cache
def _look(lang: str, name: str) -> tuple[str, dict[str, str], dict[str, str]] | None:
    """(what the arguments must name or "", the algorithm, the flags) for a resolved name."""
    for rx, _, value, flags in _rules(lang):
        m = rx.fullmatch(name)
        if not m:
            continue
        if "$" in flags.get("mode", ""):
            mode = (m[int(flags["mode"][1:])] or "").lower()
            flags = {**flags, "mode": table()["modes"].get(mode, mode)}
        if value.startswith("@"):
            return value, {}, flags
        part = m.groupdict().get("alg") or (m[1] if "$1" in value else "") or ""
        said = value.replace("{}", part).replace("$1", part)
        found = named(said)
        if not found:
            if said != value:
                continue
            found = {"algorithm": value}
        return "", found, flags
    return None


# --- The text -------------------------------------------------------------------------------------

def _ascii(text: str) -> str:
    """One ASCII character for each character: places are the same in characters and in bytes."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _rx(r"[^\t\n\x0b\x0c\x20-\x7e]").sub("\x01", text)


def _spaces(s: str) -> str:
    return _rx(r"[^\n]").sub(" ", s)


def _lexed(text: str, spec: dict[str, Any]) -> tuple[str, str, list[tuple[int, int]]]:
    """(`code`: comments and the insides of strings blanked; `said`: comments blanked; the
    strings). Same length, same lines. What a string interpolates is code."""
    code, said, strings, last = [], [], [], 0
    prefix, inter = spec.get("inter") or (None, None)
    for m in _rx(spec["blank"]).finditer(text):
        s, a = m[0], m.start()
        code.append(text[last:a])
        said.append(text[last:a])
        last = m.end()
        if not s:
            continue
        if m["c"] is not None:
            code.append(_spaces(s))
            said.append(_spaces(s))
            continue
        blank = s[0] + _spaces(s[1:-1]) + s[-1] if len(s) > 1 else s
        if prefix and _rx(prefix).match(s):
            for i in _rx(inter).finditer(s, 1, len(s) - 1):
                blank = blank[:i.start()] + i[0] + blank[i.end():]
        code.append(blank)
        said.append(s)
        strings.append((a, last))
    code.append(text[last:])
    said.append(text[last:])
    return "".join(code), "".join(said), strings


def _joined(lang: str, code: str, said: str, strings: list[tuple[int, int]]) -> tuple[str, list[tuple[int, int]]]:
    """`said` and the strings, with the literals that stand together (`"sha" "384"`, `"sha" + "384"`) as the one name they
    are, in the same length. A literal that is only a part of a name (`"sha" + bits`) says no name: its inside is blanked."""
    t = table()["joined"]
    spec, literal, out, spans, last = t[lang], _rx(t["literal"]), [], [], 0
    if "op" not in spec:
        return said, strings
    n = 0
    while n < len(strings):
        first, end = strings[n]
        parts = [literal.fullmatch(said, first, end)]
        while parts[-1] and n + len(parts) < len(strings):
            a, b = strings[n + len(parts)]
            more = literal.fullmatch(said, a, b)
            if not more or not _together(spec, code, end, a):
                break
            parts.append(more)
            end = b
        n += len(parts)
        if not parts[0]:
            spans.append((first, end))
            continue
        whole = "".join(m[3] for m in parts)
        if not any(named(x) for x in (whole, *(m[3] for m in parts))):
            spans += [m.span() for m in parts]
        elif not named(whole) or _is_a_part(lang, spec, code, first, end) and not _is_a_family(whole, spec, code, first):
            spans += [m.span() for m in parts]
            family = parts[0][3][:4].lower() == "hmac" and not _behind(spec, code, first)       # "HmacSHA" + bits: an HMAC
            for m in parts:
                if family and m is parts[0]:
                    out += [said[last:m.start(3) + 4], m[2], " " * (len(m[3]) - 4)]
                    last = m.end()
                elif named(m[3]):
                    out += [said[last:m.start(3)], "\x01" * len(m[3])]
                    last = m.end(3)
        elif len(parts) > 1:
            text = said[first:parts[0].end(3)] + whole[len(parts[0][3]):] + parts[0][2]
            lines = said.count("\n", first, end)
            out += [said[last:first], text, "\n" * lines, " " * (end - first - len(text) - lines)]
            spans.append((first, first + len(text)))
            last = end
        else:
            spans.append((first, end))
    return "".join(out) + said[last:], spans


def _together(spec: dict[str, str], code: str, end: int, start: int) -> bool:
    """Whether two literals are one: `"a" + "b"`, or side by side where the language joins those."""
    between = code[end:start].replace("\\\n", " ")
    if between.strip():
        return _rx(rf"\s*{spec['op']}\s*").fullmatch(between) is not None
    beside = spec.get("beside")
    return beside == "any" or beside is not None and ("\n" not in between or beside == "bracket" and bool(_around(code, end)))


def _is_a_family(name: str, spec: dict[str, str], code: str, start: int) -> bool:
    """`"aes-" + bits + "-gcm"`: AES, whatever follows. Not `"des-"`, which also begins `des-ede3`, and no hash: `"sha-"`."""
    said = named(name)
    return said is not None and name[-1] in "-_/" and kind(said["algorithm"]) == "cipher" and said["algorithm"] != "DES" \
        and not _behind(spec, code, start)


def _behind(spec: dict[str, str], code: str, start: int) -> bool:
    """Whether something is joined in front of what starts here."""
    return _rx(rf"{spec['op']}=?\s*\Z").search(code[max(0, start - 40):start]) is not None


def _is_a_part(lang: str, spec: dict[str, str], code: str, start: int, end: int) -> bool:
    """Whether the literal is joined to something that is no literal."""
    while _rx(r"(?:\A|[^\w)\]>\s])\s*\(\s*\Z").search(code[max(0, start - 20):start]) and _rx(r"\s*\)").match(code, end):
        start, end = code.rindex("(", 0, start), code.index(")", end) + 1
    before = code[max(0, start - 40):start]
    return _rx(rf"{spec['op']}=?\s*\Z").search(before) is not None or _rx(rf"\s*{spec['op']}").match(code, end) is not None \
        or _rx(table()["joined"]["then"]).match(code, end) is not None and lang not in ("PHP", "Perl") \
        or spec.get("beside") == "any" and (_rx(r"\s*[A-Za-z_]\w*").match(code, end) is not None
                                            or _rx(r"\b[A-Z_][A-Z0-9_]+\s+\Z").search(before) is not None)


def _call_end(code: str, at: int, limit: int = 1500) -> int:
    """The end of the bracket that opens at `at` (its own closing bracket, or the limit)."""
    depth, end = 0, min(len(code), at + limit)
    for i in range(at, end):
        if code[i] in "([{":
            depth += 1
        elif code[i] in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
    return end


def _around(code: str, at: int, limit: int = 2000) -> list[int]:
    """The brackets open at `at`, the innermost first."""
    out, depth = [], 0
    for i in range(at - 1, max(-1, at - limit), -1):
        if code[i] in ")]}":
            depth += 1
        elif code[i] in "([{":
            if depth:
                depth -= 1
            else:
                out.append(i)
                if len(out) == 5:
                    break
    return out


def _callee(code: str, bracket: int) -> str:
    m = _rx(r"([A-Za-z_]\w*)[ \t]*(?:<[^()<>]*>)?[ \t]*\Z").search(code[max(0, bracket - 60):bracket])
    return m[1] if m and code[bracket] == "(" else ""


def _bodies(code: str) -> list[tuple[int, int]]:
    """C: the spans inside braces, `extern "C" {` and `namespace x {` aside."""
    code = _rx(r"\b(?:extern\s*\"[^\"]*\"|namespace(?:\s+[\w:]+)?)\s*\{").sub(
        lambda m: " " * len(m[0]), code)
    depth, spans, start = 0, [], 0
    for m in _rx(r"[{}]").finditer(code):
        if m[0] == "{":
            depth += 1
            start = m.start() if depth == 1 else start
        elif depth:
            depth -= 1
            if not depth:
                spans.append((start, m.start()))
    return [*spans, (start, len(code))] if depth else spans


# --- Imports: local name -> the name it was imported from; the statements are blanked -------------

def _imports(style: str, code: str, said: str) -> tuple[dict[str, str], str]:
    out: dict[str, str] = {}
    spans: list[tuple[int, int]] = []

    def star(package: str) -> None:
        out["*"] = out.get("*", "") + package + " "

    if style == "python":
        for m in _rx(r"(?m)^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import[ \t]*(\([^)]*\)|(?:[^\n\\]|\\\n)*)"
                     r"|import[ \t]+((?:[^\n\\]|\\\n)*))").finditer(code):
            spans.append(m.span())
            for part in _rx(r"[()\\\n;]").sub(" ", m[2] or m[3] or "").split(","):
                w = part.split()
                if not w or (m[1] or "").startswith("."):
                    continue
                local = w[2] if len(w) > 2 and w[1] == "as" else ""
                if m[1] and w[0] == "*":
                    star(m[1])
                elif m[1]:
                    out[local or w[0]] = m[1] + "." + w[0]
                else:
                    head = w[0].split(".")[0]
                    out[local or head] = w[0] if local else head
    elif style == "go":
        for m in _rx(r"(?m)^import\s*(?:\(([^)]*)\)|([^\n(]+))").finditer(said):
            spans.append(m.span())
            for i in _rx(r"(?:^|\n)\s*(?:([\w.]+)\s+)?\"([\w./-]+)\"").finditer(m[1] or m[2]):
                last = _rx(r"/v\d+\Z").sub("", i[2]).rsplit("/", 1)[-1]
                out[i[1] or last.removesuffix("-simd")] = i[2]
    elif style == "js":
        out.update({"crypto": "crypto", "subtle": "crypto.subtle", "CryptoJS": "crypto-js"})
        for m in _rx(r"\b(?:import|export)\s+([^;'\"()=]+?)\s+from\s*['\"]([^'\"\n]+)['\"]|"
                     r"\b(?:const|let|var)\s+([\w$]+|\{[^}]*\})\s*=\s*(?:await\s+)?(?:\w+\()?"
                     r"(?:require|import)\(\s*['\"]([^'\"\n]+)['\"]\s*\)(?!\s*\.)").finditer(said):
            spans.append(m.span())
            what, module = m[1] or m[3], (m[2] or m[4]).removeprefix("node:")
            braces = _rx(r"\{([^}]*)\}").search(what)
            for part in braces[1].split(",") if braces else ():
                names = _rx(r"\s+as\s+|\s*:\s*").split(part.strip())
                if names[0]:
                    out[names[-1]] = f"{module}.{names[0]}"
            whole = _rx(r"(?:\*\s+as\s+)?([\w$]+)").match(what)
            if whole and whole[1] != "type":
                out[whole[1]] = module
        # require('crypto').createHash(...): the call stands as the module's name, padded.
        for m in _rx(r"\brequire\(\s*['\"](?:node:)?(crypto|bcrypt|bcryptjs|argon2)['\"]\s*\)(?=\s*\.)"
                     ).finditer(said):
            out.setdefault(m[1], m[1])
            code = code[:m.start()] + m[1].ljust(len(m[0])) + code[m.end():]
    elif style in ("java", "cs"):
        word = r"import(?:\s+static)?" if style == "java" else r"(?:global\s+)?using"
        for m in _rx(rf"(?m)^[ \t]*{word}[ \t]+(?:(\w+)[ \t]*=[ \t]*)?([\w.]+?)(\.\*)?[ \t]*"
                     r"(?:as[ \t]+(\w+)[ \t]*)?;?[ \t]*$").finditer(code):
            spans.append(m.span())
            if m[3] or (style == "cs" and not m[1]):
                star(m[2])
            else:
                out[m[1] or m[4] or m[2].rsplit(".", 1)[-1]] = m[2]
    elif style == "rust":
        for m in _rx(r"\buse\s+([^;]+);").finditer(code):
            spans.append(m.span())
            for local, path in _rust_use(m[1], ""):
                out[local] = path
        for m in _rx(r"([A-Za-z_]\w*)\s*::").finditer(code):
            if m[1] in _crates():
                out.setdefault(m[1], m[1])
    elif style == "php":
        for m in _rx(r"(?m)^[ \t]*use[ \t]+\\?([\w\\]+)(?:[ \t]+as[ \t]+(\w+))?[ \t]*;").finditer(code):
            spans.append(m.span())
            path = m[1].replace("\\", ".")
            out[m[2] or path.rsplit(".", 1)[-1]] = path
    elif style == "perl":
        for m in _rx(r"(?m)^[ \t]*use[ \t]+([A-Z]\w*(?:::\w+)*)\b([^;]*);").finditer(said):
            spans.append(m.span())
            for w in _rx(r"[A-Za-z_]\w*").findall(m[2]):
                if w != "qw":
                    out[w] = m[1].replace("::", ".") + "." + w
    elif style == "swift":
        for m in _rx(r"(?m)^[ \t]*(?:@\w+[ \t]+)*(?:\w+[ \t]+)?import[ \t]+(?:struct[ \t]+|enum[ \t]+)?(CryptoKit|Crypto)\b[^\n;]*"
                     ).finditer(code):
            spans.append(m.span())
            out[m[1]] = "CryptoKit"                  # swift-crypto's `Crypto` is the same API
    for a, b in spans:
        code = code[:a] + _spaces(code[a:b]) + code[b:]
    return out, code


@cache
def _first(key: str) -> list[str]:
    """The first part of a key: `(md5|sha1).{}` gives both."""
    m = _rx(r"\(+([\w|]+)|(\w+)").match(key)
    return (m[1] or m[2]).split("|") if m else []


@cache
def _crates() -> frozenset[str]:
    return frozenset(c for key in table()["languages"]["Rust"]["rules"] for c in _first(key))


def _rust_use(tree: str, prefix: str) -> list[tuple[str, str]]:
    tree = tree.strip()
    m = _rx(r"((?:\w+\s*::\s*)*)\{(.*)\}\Z").match(tree)
    if m:
        parts, depth, start = [], 0, 0
        for i, c in enumerate(m[2] + ","):
            depth += (c == "{") - (c == "}")
            if c == "," and depth == 0:
                parts.append(m[2][start:i])
                start = i + 1
        base = prefix + _rx(r"\s").sub("", m[1]).replace("::", ".")
        return [x for p in parts if p.strip() for x in _rust_use(p, base)]
    m = _rx(r"([\w:\s]+?)(?:\s+as\s+(\w+))?\Z").match(tree)
    if not m:
        return []
    path = (prefix + _rx(r"\s").sub("", m[1]).replace("::", ".")).removesuffix(".self")
    return [(m[2] or path.rsplit(".", 1)[-1], path)]


@cache
def _in_package(lang: str, package: str, head: str) -> bool:
    """Whether the table names `head` in the package: for `import p.*` and `using p`."""
    for _, key, _, _ in _rules(lang):
        if key.startswith(package + "."):
            rest = key[len(package) + 1:]
            if rest.startswith("{}") or any(head.startswith(f) for f in _first(rest)):
                return True
    return False


def _resolved(lang: str, name: str, imports: dict[str, str]) -> list[str]:
    style = table()["languages"][lang]["imports"]
    if not style:
        return [name.removeprefix("::")]
    head, dot, rest = name.partition(".")
    if head in imports:
        q = imports[head] + dot + rest
        if style == "js":
            q = _rx(r"^crypto\.webcrypto\b").sub("crypto", q).replace(".default.", ".")
            q = q.removesuffix(".default")
        return [q]
    if style == "perl":
        return [name] if dot else []
    if style == "swift":
        return ["CryptoKit." + name] if imports else []
    if style == "js":
        return [rest] if head in ("window", "globalThis", "self", "global") else []
    if style == "php":
        return [name if dot else name.lower()]
    out = [p + "." + name for p in imports.get("*", "").split() if _in_package(lang, p, head)]
    return out + ([name] if style in ("java", "cs") and "." in rest else [])


# --- What the arguments name -----------------------------------------------------------------------

def _constants(code: str, said: str, strings: list[tuple[int, int]]) -> dict[str, str]:
    """The names bound to a string that is wholly an algorithm's name, and to nothing else in the
    file: neither another value nor a parameter."""
    found: dict[str, set[str]] = {}
    for a, b in strings:
        m = _p("value").fullmatch(said, a, b)
        if m and named(m[1]):
            line = said[max(0, a - 80):a]
            to = _p("given").search(line)
            if to and not to[3] and (_rx(r"\([^()\n]*\Z").search(line) or (
                    line.rstrip().endswith("=") and _rx(r"[ \t]*,").match(said, b))):
                continue                             # f(algo="sha1"): an argument, not a constant
            if to:
                found.setdefault(to[1] or to[2] or to[3], set()).add(m[1])
    out = {}
    for name, values in sorted(found.items()):
        if len(values) == 1 and not _bound_elsewhere(name, code, said):
            out[name] = next(iter(values))
    return out


def _bound_elsewhere(name: str, code: str, said: str) -> bool:
    if _rx(rf"\b(?:String|string|str|auto|char|CharSequence)\b\??[ \t*&]*\$?{name}\s*[,)]").search(code):
        return True
    if _rx(rf"\b(?:def|function|func|fn|fun)\b[^\n{{;]*[(,][ \t]*[$&]*{name}[ \t]*(?::[^,)=\n]*)?(?:[,)]|=)"
           ).search(code):
        return True
    for m in _rx(rf"\b{name}[ \t]*(?:(?::[ \t]*[\w.<>&' ]+)?(?::=|=(?![=>]))|:(?![=:]))[ \t]*").finditer(code):
        value = _rx(r"[\"'`]([^\"'`\n]*)[\"'`]").match(said, m.end())
        if not value or not named(value[1]):
            return True
    return _rx(rf"\b{name}[ \t]*(?:\+|\.)=").search(code) is not None              # alg = "sha"; alg += bits


def _flat(raw: str, code: str) -> str:
    """The arguments themselves: what stands in the brackets of a nested call is blanked."""
    out, depth = [], 0
    for r, c in zip(raw, code):
        if c == ")":
            depth -= 1
        out.append(r if depth < 2 or r == "\n" else " ")
        if c == "(":
            depth += 1
    return "".join(out)


def _arguments(code: str, start: int, end: int) -> list[tuple[str, int, int]]:
    """(keyword or "", start, end) of each argument between two places: inside the brackets, or up to where the
    statement of a call without brackets ends."""
    out, depth, a = [], 0, start
    for i in range(start, end + 1):
        c = code[i] if i < end else ""
        if c and c in "([{":
            depth += 1
        elif c and c in ")]}" and depth:
            depth -= 1
        elif not c or not depth and c in ",)]};":
            if code[a:i].strip():
                k = _rx(r"\s*:?(\w+)\s*(?:=>|=(?![=~])|(?<!\?):(?!:))\s*").match(code, a, i)
                out.append((k[1] if k else "", k.end() if k else a, i))
            a = i + 1
            if c != ",":
                break
    return out


@cache
def _chosen(lang: str, symbol: str) -> str | None:
    """Which arguments of this call choose the algorithm: the table's `chosen`. "" for none; None where it does not say."""
    for key, by in table()["chosen"][lang].items():
        if _rx(key.replace(".", r"\.").replace("(|", "(?:|")).fullmatch(symbol):
            return by
    return None


def _choosing(lang: str, symbol: str, code: str, start: int, end: int) -> tuple[list[Span], list[Span]]:
    """(the arguments that choose the algorithm, the others) of the call whose arguments stand between two places."""
    given = _arguments(code, start, end)
    spread = table()["joined"][lang].get("spread")
    unsure = next((n for n, (_, a, b) in enumerate(given) if spread and _rx(rf"\s*{spread}").match(code, a, b)), len(given))
    by = []
    for one in (_chosen(lang, symbol) or "").split(","):
        place, _, word = one.partition("|")
        n = len(given) - 1 if place == "-1" else int(place or len(given))
        if n < unsure and not given[n][0]:
            by.append(n)
        else:
            by += [i for i, g in enumerate(given) if word and g[0] == word][:1]
    return [given[n][1:] for n in by], [g[1:] for n, g in enumerate(given) if n not in by and n < unsure]


def _open(found: dict[str, str]) -> bool:
    """Whether a rule says only the kind of the algorithm: an argument of the call may still choose it."""
    return "digest" not in found and _rx(table()["chosen"]["given"]["open"]).fullmatch(found["algorithm"]) is not None


def _fits(algorithm: str, wanted: str) -> bool:
    k = kind(algorithm)
    return not wanted or k == wanted or {k, wanted} == {"kdf", "password"}


def _from_arguments(raw: str, spec: dict[str, Any], constants: dict[str, str], wanted: str, op: str | None
                    ) -> tuple[dict[str, str] | None, list[str]]:
    """(the algorithm the arguments name, the identifiers that may hold it)."""
    if _p("public_key").search(raw):
        return None, []                              # a public-key name: the other rules' work
    said: list[tuple[int, dict[str, str]]] = []
    for m in _p("word").finditer(raw):
        found = named(m[1])
        if found:
            said.append((m.start(), {**found, "named": m[1]}))
    if spec.get("arg"):
        for m in _rx(spec["arg"]).finditer(raw):
            found = named(spec.get("arg_prefix", "") + m[1])
            if found:
                said.append((m.start(), found))
    said.sort(key=lambda x: x[0])
    # A name that is joined to something else holds a part of a name.
    bare = _rx(r"[\"'`][^\"'`\n]*[\"'`]").sub('""', raw)
    names = [m[0] for m in _rx(r"[A-Za-z_]\w*").finditer(bare) if not (op and (
        _rx(rf"{op}\s*[$&]*\Z").search(bare[:m.start()]) or _rx(rf"\s*{op}").match(bare, m.end())))]
    if not said:
        said = [(0, {**named(constants[n]), "named": constants[n]}) for n in names if n in constants]
    if wanted == "hash":                             # PBKDF2(..., KeyDerivationPrf.HMACSHA256)
        said = [(at, {**f, "algorithm": f["digest"]} if "digest" in f else f) for at, f in said]
    fits = [f for _, f in said if _fits(f["algorithm"], wanted)]
    if not fits:
        return None, names
    first = next((f for f in fits if not wanted and kind(f["algorithm"]) in ("mac", "kdf")), fits[0])
    if kind(first["algorithm"]) in ("mac", "kdf") and "digest" not in first:
        digest = next((f["algorithm"] for _, f in said if kind(f["algorithm"]) == "hash"), None)
        first = {**first, **({"digest": digest} if digest else {})}
    return dict(first), names


# --- What a name holds -----------------------------------------------------------------------------
#
# The length of a key and the digest of a MAC are often in a name: `k := make([]byte, 32)`,
# `h = hashlib.sha256`. The patterns are the table's `held`; its `about` is the rule.

def _h(name: str) -> re.Pattern[str]:
    return _rx(table()["held"][name])


@cache
def _held_rules(lang: str, what: str) -> list[tuple[re.Pattern[str], Any]]:
    """`key`, `calls` or `members` of a language: (the library name, what it says)."""
    return [(_rx(key.replace(".", r"\.").replace("(|", "(?:|")), value)
            for key, value in table()["held"]["languages"][lang].get(what, {}).items()]


def _held_rule(lang: str, what: str, name: str) -> Any:
    return next((value for rx, value in _held_rules(lang, what) if rx.fullmatch(name)), None)


def _word_at(code: str, name: str, start: int, end: int) -> list[int]:
    """Where `name` stands as a whole word."""
    out, at = [], code.find(name, start, end)
    while at >= 0:
        a, b = code[at - 1:at], code[at + len(name):at + len(name) + 1]
        if not (a.isalnum() or a in ("_", "$")) and not (b.isalnum() or b in ("_", "$")):
            out.append(at)
        at = code.find(name, at + 1, end)
    return out


class _Held:
    """The names of one file. `code` and `said` are the lexed text, `hits` the rows found in it."""

    def __init__(self, lang: str, code: str, said: str, imports: dict[str, str], hits: list[Row]):
        self.lang, self.code, self.said, self.imports, self.hits = lang, code, said, imports, hits
        self.spec = table()["held"]["languages"][lang]
        self.known: list[tuple[int, int, int]] | None = None
        self.read: dict[tuple[str, int, int, bool], list[Span] | None] = {}

    # The functions: (start of the head, start of the body, end).
    def functions(self) -> list[tuple[int, int, int]]:
        if self.known is None:
            scope = self.spec.get("scope", "braces")
            self.known = [] if scope == "none" else self.indented() if scope == "indent" \
                else self.braced(scope == "func")
        return self.known

    def indented(self, opens: str = r"(?m)^([ \t]*)(?:async[ \t]+)?def\b[^(\n]*") -> list[tuple[int, int, int]]:
        code, out = self.code, []
        for m in _rx(opens).finditer(code):
            body = _call_end(code, m.end()) if code[m.end():m.end() + 1] == "(" else m.end()
            at, end = code.find("\n", body) + 1, len(code)
            while 0 < at < len(code):
                stop = code.find("\n", at)
                line = code[at:stop if stop >= 0 else len(code)]
                if line.strip() and len(line) - len(line.lstrip()) <= len(m[1]):
                    end = at
                    break
                at = stop + 1
            out.append((m.start(), body, end))
        return out

    def braced(self, keyword: bool) -> list[tuple[int, int, int]]:
        code, out, open_at = self.code, [], []
        for m in _rx(r"[{}]").finditer(code):
            if m[0] == "{":
                open_at.append(m.start())
            elif open_at:
                body = open_at.pop()
                head = self.head(body)
                said = code[head:body]
                if _h("function").search(said) or not keyword and "(" in said \
                        and not _h("control").match(said):
                    out.append((head, body, m.end()))
        return sorted(out)

    def head(self, body: int) -> int:
        """Where the statement that opens this brace begins."""
        depth, at = 0, body
        while at > max(0, body - 600):
            c = self.code[at - 1]
            if c in ")]" or depth and c == "}":
                depth += 1
            elif c in "([" or depth and c == "{":
                if not depth:
                    break
                depth -= 1
            elif not depth and c in ";{}":
                break
            at -= 1
        return at

    def around(self, at: int) -> list[tuple[int, int, int]]:
        """The functions `at` is in, the innermost first."""
        return [f for f in reversed(self.functions()) if f[0] <= at < f[2]]

    def values(self, name: str, at: int) -> list[Span] | None:
        """What is assigned to `name` as it is seen at `at`; None where that is not certain."""
        if name.startswith(("this.", "self.")):
            return self.assigned(name[5:], 0, len(self.code), True) or None
        for head, body, end in self.around(at):
            if _word_at(self.code, name, max(head, self.code.find("(", head, body)), body):
                return None                              # a parameter
            got = self.assigned(name, body, end, False)
            if got is None or got:
                return got
        return self.assigned(name, 0, len(self.code), True) or None

    def assigned(self, name: str, start: int, end: int, own: bool) -> list[Span] | None:
        asked = name, start, end, own
        if asked not in self.read:
            self.read[asked] = self._assigned(*asked)                   # 3,000 calls on one name ask the same
        return self.read[asked]

    def _assigned(self, name: str, start: int, end: int, own: bool) -> list[Span] | None:
        code, out = self.code, []
        for at in _word_at(code, name, start, end):
            left, after = code[code.rfind("\n", 0, at) + 1:at], at + len(name)
            if left.rstrip().endswith((".", "->", "::", "?.")) \
                    and not (own and _h("own").search(left)):
                continue
            declared = "declared" in self.spec and _rx(self.spec["declared"]).search(left) \
                and _rx(self.spec["declared_as"]).match(code, after)
            m = declared or _h("assigned").match(code, after) or _h("several").match(code, after)
            if self.lang == "Python" and m:
                bracket = _around(code, at)
                if bracket and code[bracket[0]] == "(" and ":=" not in m[0]:
                    continue                             # f(key=...): an argument
            if _h("changed").match(code, after) or _h("changed_before").search(left) and (
                    m or not left.rstrip().endswith(",")) or _h("loop_before").search(left) \
                    and _h("loop_after").match(code, after) \
                    or "pointer" in self.spec and _rx(self.spec["pointer"]).search(left):
                return None
            if m:
                out.append((m.end(), self.expression(m.end())))
        return out

    def expression(self, start: int) -> int:
        """The end of the expression that starts here."""
        code, depth = self.code, 0
        for i in range(start, min(len(code), start + 600)):
            c = code[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if not depth:
                    return i
                depth -= 1
            elif not depth and (c in ";," or c == "\n" and not _rx(r"\s*\.").match(code, i)):
                return i
        return min(len(code), start + 600)

    def trim(self, a: int, b: int) -> Span:
        lead = _rx(r"\s*(?:await\s+)?").match(self.code, a, b)
        return lead.end(), len(self.code[:b].rstrip()) if self.code[a:b].strip() else lead.end()

    def number(self, a: int, b: int, at: int, deep: int = 0) -> int | None:
        a, b = self.trim(a, b)
        text = self.said[a:b]
        if _h("number").fullmatch(text):
            n, by = [*map(int, _rx(r"\d+").findall(text)), 1][:2]
            return n * by if "*" in text else n // by if by else None
        m = _rx(r"([A-Za-z_$][\w$]*)(?:[ \t]*(\*|//?)[ \t]*(\d{1,6}))?").fullmatch(text)
        if not m or deep > 3:
            return None
        got = {self.number(x, y, x, deep + 1) for x, y in self.values(m[1], at) or ()}
        value, by = got.pop() if len(got) == 1 else None, int(m[3] or 1)
        return None if value is None or not by else value * by if m[2] == "*" else value // by

    def arguments(self, bracket: int, end: int) -> list[tuple[str, int, int]]:
        """(keyword or "", start, end) of each argument of the call whose bracket opens here."""
        out, depth, start = [], 0, bracket + 1
        for i in range(bracket + 1, end):
            c = self.code[i]
            if c in "([{":
                depth += 1
            elif c in ")]}" and depth:
                depth -= 1
            elif c == "," and not depth or i == end - 1:
                if self.code[start:i].strip():
                    k = _rx(r"\s*(\w+)\s*(?:=(?!=)|:(?!:))\s*").match(self.code, start, i)
                    out.append((k[1] if k else "", k.end() if k else start, i))
                start = i + 1
        return out

    def argument(self, bracket: int, end: int, wanted: str) -> Span | None:
        """`0`, `0|key` (a place, then a keyword) or `1/2` (the second of exactly two)."""
        place, _, word = wanted.partition("|")
        place, _, count = place.partition("/")
        args = self.arguments(bracket, end)
        if count and len(args) != int(count):
            return None
        if place and int(place) < len(args) and not args[int(place)][0]:
            return args[int(place)][1:]
        return next(((a, b) for k, a, b in args if word and k == word), None)

    def size(self, a: int, b: int, at: int, deep: int = 0) -> int | None:
        """The length in bits of what the expression gives, where the code says it."""
        a, b = self.trim(a, b)
        text = self.said[a:b]
        if deep > 5 or not text:
            return None
        if _rx(r"(?:(?:this|self)\.)?[A-Za-z_$][\w$]*").fullmatch(text):
            got = {self.size(x, y, x, deep + 1) for x, y in self.values(text, at) or ()}
            return got.pop() if len(got) == 1 else None
        for pattern, what in self.spec.get("forms", ()):
            m = _rx(pattern).fullmatch(self.said, a, b)
            if m:
                return self.told(what, m.span(1) if m.re.groups else (a, b), at, deep)
        m = _rx(r"(?:new\s+)?([\w$]+(?:\s*\??\.\s*[\w$]+)*)\s*\(").match(self.code, a, b)
        if not m or _call_end(self.code, m.end() - 1) != b:
            return None
        name = _rx(r"[\s?]").sub("", m[1])
        for symbol in _resolved(self.lang, name, self.imports):
            for what in (_held_rule(self.lang, "calls", symbol) or "").split(","):
                if what.startswith("="):
                    return int(what[1:])
                if what == "written":
                    m2 = _rx(table()["languages"][self.lang]["bits"]).search(
                        _flat(self.said[m.end() - 1:b], self.code[m.end() - 1:b]))
                    return int(m2[1]) if m2 else None
                kind_, _, place = what.partition(":")
                found = self.argument(m.end() - 1, b, place) if place else None
                if found:
                    return self.told(kind_, found, at, deep)
        return None

    def told(self, what: str, span: Span, at: int, deep: int) -> int | None:
        text = self.said[span[0]:span[1]]
        if what.startswith("="):
            return int(what[1:])
        if what in ("bytes", "bits"):
            n = self.number(*span, at)
            return None if n is None else n * 8 if what == "bytes" else n
        if what in ("text", "hex"):
            return None if "\x01" in text else len(text) * (8 if what == "text" else 4)
        if what == "made":                               # kg.generateKey(): what kg was made to give
            made = {h.get("bits") for x, _ in self.values(text, at) or () for h in self.hits if h["at"] == x}
            return int(next(iter(made))) if len(made) == 1 and None not in made else None
        return self.size(*span, at, deep + 1)

    def members(self, row: Row, of: list[Any]) -> dict[str, str]:
        """What is set on the object this row makes: `aes.KeySize = 256`, `c.init(mode, key)`."""
        code = self.code
        out: dict[str, set[Any]] = {}
        name = _made_as(code, row["at"])
        places: list[tuple[int, int, bool]] = []
        opened = _rx(r"\s*\{").match(code, row["stop"])
        if opened:                                       # new AesManaged() { KeySize = 256 }
            places.append((opened.end() - 1, _call_end(code, opened.end() - 1), False))
        if name:
            if len(self.values(name, row["at"]) or ()) != 1:
                return {}
            inside = next((f for f in self.around(row["at"]) if self.assigned(name, f[1], f[2], False)), None)
            places += [(at + len(name), 0, True) for at in _word_at(
                code, name, *(inside[1:] if inside else (0, len(code))))]
        for pattern, what, place in of:
            got: set[Any] = set()
            for start, stop, dotted in places:
                found = [_rx(pattern).match(code, start)] if dotted else list(
                    _rx(pattern.replace(r"\.", r"\b", 1)).finditer(code, start, stop))
                for m in (m for m in found if m):
                    span = (m.end(), self.expression(m.end())) if place == "=" else self.argument(
                        m.end() - 1, _call_end(code, m.end() - 1), place)
                    if span is None:
                        got.add(None)
                    elif what in ("bits", "key"):
                        got.add(self.number(*span, m.start()) if what == "bits" else self.size(*span, m.start()))
                    else:
                        v = _rx(self.spec[what]).fullmatch(self.said, *self.trim(*span))
                        got.add(v[1].lower() if v else None)
            field = "bits" if what == "key" else what
            if got:
                out.setdefault(field, set()).update(got)
        return {k: str(next(iter(v))) for k, v in out.items() if len(v) == 1 and None not in v}

    def describe(self, row: Row) -> None:
        """The length, mode and padding the code says elsewhere than in the call."""
        if kind(row["algorithm"]) != "cipher" or row["how"] != "call" or not self.spec:
            return
        lengths = table()["held"]["sizes"].get(row["algorithm"], "").split()
        said: dict[str, str] = {}
        of = _held_rule(self.lang, "members", row["symbol"])
        if of:
            said = self.members(row, of)
        where = _held_rule(self.lang, "key", row["symbol"])
        bracket = self.code.find("(", row["at"], row["stop"])
        if where and bracket >= 0:
            span = self.argument(bracket, row["stop"], where)
            size = self.size(*span, row["at"]) if span else None
            if size:
                said["bits"] = str(size)
        through = "" if "mode" in row or "mode" in said else self.through(row)
        if through:
            said["mode"] = through
        mode = row.get("mode") or said.get("mode")
        if "bits" in said and mode == table()["held"]["halved"]:
            said["bits"] = str(int(said["bits"]) // 2)   # XTS: two keys in one
        for key, value in said.items():
            if key not in row and (key != "bits" or value in lengths and mode != "siv") \
                    and (key != "mode" or named("aes" + value)):
                row[key] = value

    def through(self, row: Row) -> str:
        """The mode of a cipher that is kept in a field: `self.alg = AES(key)`, `Cipher(self.alg, modes.CBC(iv))` in any method.
        Only where the class gives the field nothing else, no other place touches it, and every `Cipher` of it has the same mode."""
        code, of = self.code, self.spec.get("field")
        if not of or not _rx(of[0]).fullmatch(row["symbol"]):
            return ""
        made = _rx(r"(?m)^[ \t]*self\.(\w+)(?:[ \t]*:[ \t]*[\w.]+)?[ \t]*=[ \t]*\Z").search(code[code.rfind("\n", 0, row["at"]) + 1:row["at"]])
        classes = self.indented(r"(?m)^([ \t]*)class\b[^(:\n]*") if made else []
        inside = [c for c in classes if c[0] <= row["at"] < c[2]]
        if not made or not inside:
            return ""
        name, home, modes = made[1], inside[-1], set()
        for at in _word_at(code, name, 0, len(code)):
            past = at + len(name)
            here = [c for c in classes if c[0] <= at < c[2]][-1:]
            if code[at - 1:at] != ".":
                around = self.around(at)
                if here == [home] and not (around and around[0][0] > home[0]) and _rx(r"[ \t]*(?::[^=\n]*)?=(?!=)").match(code, past):
                    return ""                                # `alg = ...` in the body of the class
                continue
            own = _rx(r"\bself\.\Z").search(code[max(0, at - 6):at])
            if here != [home]:
                if own and here and _rx(rf"(?m)^[ \t]*self\.{name}[ \t]*=(?!=)").search(code, here[0][1], here[0][2]):
                    continue                                 # another class with a field of that name
                return ""
            if not own:
                return ""
            if code.rfind("\n", 0, at) == code.rfind("\n", 0, row["at"]) and at < row["at"] \
                    or _rx(r"\.(?:block_size|key_size|name)\b").match(code, past):
                continue
            bracket = _around(code, at)[:1]
            called = _rx(r"[A-Za-z_][\w.]*\Z").search(code[:bracket[0]]) if bracket and code[bracket[0]] == "(" else None
            if not called or not _rx(r"\s*(?:algorithm\s*=\s*)?self\.").fullmatch(code[bracket[0] + 1:at]) \
                    or not any(_rx(of[1]).fullmatch(q) for q in _resolved(self.lang, called[0], self.imports)):
                return ""
            m = _rx(table()["languages"][self.lang]["after"]).match(code, past)
            if not m:
                return ""
            modes.add(m[1].lower())
        return modes.pop() if len(modes) == 1 else ""

    def only_in(self, row: Row, calls: list[Row]) -> bool:
        """Whether what this row makes is handed to these calls and to nothing else."""
        name = _made_as(self.code, row["at"])
        inside = next((f for f in self.around(row["at"]) if self.assigned(name, f[1], f[2], False)), None)
        return bool(name and inside) and all(
            at < row["at"] and "\n" not in self.code[at:row["at"]]
            or any(h["at"] < at < h["stop"] for h in calls)
            or _rx(r"\s*\.\s*BlockSize\b").match(self.code, at + len(name))
            for at in _word_at(self.code, name, *inside[1:]))

    def given(self, row: Row) -> list[Span]:
        """The arguments of the methods that only take data, called on the object this row makes: in the chain behind the
        call (`createHmac('sha256', k).update('sha1')`), or on the name it is given to and to nothing else."""
        if row["how"] != "call" or kind(row["algorithm"]) not in ("hash", "mac", "cipher"):
            return []
        spec, out, starts = table()["chosen"]["given"], [], [row["past"]]
        name = _made_as(self.code, row["at"])
        if name:
            line = self.code[self.code.rfind("\n", 0, row["at"]) + 1:row["at"]]
            own = _rx(rf"\b((?:this|self)\s*\.\s*){re.escape(name)}\b").search(line)
            whole = ("self." if own else "") + name
            for at in _word_at(self.code, name, row["past"], len(self.code)):
                before = self.code[max(0, at - 20):at]
                right = _h("own").search(before) if own else not before.rstrip().endswith((".", "->", "::"))
                if right and _p("method").match(self.code, at + len(name)) \
                        and [a for a, _ in self.values(whole, at) or ()] == [self.start(row["at"])]:
                    starts.append(at + len(name))
        for at in starts:
            m = _p("method").match(self.code, at)
            while m and _rx(f"(?:{spec[self.lang]})").fullmatch(m[1]) or m and _rx(spec["objects"]).fullmatch(m[1]):
                end = _call_end(self.code, m.end() - 1)
                if _rx(spec[self.lang]).fullmatch(m[1]):
                    out += [g[1:] for g in _arguments(self.code, m.end(), end - 1)]
                m = _p("method").match(self.code, end) if _rx(spec["objects"]).fullmatch(m[1]) else None
        return out

    def start(self, at: int) -> int:
        """Where the expression that begins with the call at `at` begins: before `new` and `await`."""
        return at - len(_rx(r"(?:await\s+)?(?:new\s+)?\\?\Z").search(self.code[max(0, at - 80):at])[0])

    def digest(self, row: Row) -> None:
        """The digest handed to a MAC or a key derivation by a name."""
        if "digest" in row or kind(row["algorithm"]) not in ("mac", "kdf") or row["how"] != "call":
            return
        found = set()
        for a, b in row.get("by", ()):
            a, b = self.trim(a, b)
            if _rx(r"[$&]*(?:(?:this|self)\.)?[A-Za-z_][\w$]*").fullmatch(self.code, a, b):
                found.add(self.hash(self.code[a:b].lstrip("&"), a))
        found.discard(None)
        if len(found) == 1:
            row["digest"] = found.pop()

    def hash(self, name: str, at: int, deep: int = 0) -> str | None:
        got = set()
        for a, b in self.values(name, at) or ():
            a, b = self.trim(a, b)
            text = self.said[a:b].strip()
            word = _p("value").fullmatch(text)
            f = named(word[1]) if word else None
            value = f and (f.get("digest") or f["algorithm"])
            if not word:
                value = next((h["algorithm"] for h in self.hits if a <= h["at"] < b == h["stop"]
                              and self.code[a:h["at"]].strip(" &") in ("", "new") and "names" not in h
                              and not _computed(h)), None)
            got.add(value if value and kind(value) == "hash" else None)
        return got.pop() if len(got) == 1 else None


def _made_as(code: str, at: int) -> str:
    """The name a call's result is given to."""
    m = _rx(r"([A-Za-z_$][\w$]*)(?:\s*,\s*\w+)?(?:[ \t]*:[ \t]*[\w.<>]+)?\s*:?=\s*(?:await\s+)?(?:new\s+)?\Z").search(
        code[code.rfind("\n", 0, at) + 1:at])
    return m[1] if m else ""


# --- One file ----------------------------------------------------------------------------------------

def _head(name: str) -> str:
    return _rx(r"\w*").match(name)[0]


def _selected(code: str, start: int, end: int, before: str, spec: dict[str, Any],
              flags: dict[str, str]) -> bool:
    """A name that is not called: handed on, never where a type or a table of names may stand."""
    if not _p("selected_after").search(before) or not _p("selected_before").match(code, end):
        return False
    around = _around(code, start)
    if not around:
        return not _rx(r":\s*&?\Z").search(before)
    at = around[0]
    keyed = bool(_p("key").search(before))
    if code[at] == "{":
        if ("id" in flags or spec.get("braces")) and not keyed:
            return False
    elif code[at] == "[":
        if "id" in flags or _rx(r"[\w\])]\s*\Z").search(code[max(0, at - 20):at]):
            return False
    else:
        asked = next((c for b in around for c in [_callee(code, b)] if c or code[b] != "("), "")
        if _rx(table()["places"]["asks"]).fullmatch(asked):
            return False
        if _rx(r"\b(?:class|def|fn|func|function)\s+\w+\s*\Z").search(code[max(0, at - 60):at]) \
                and not _rx(r"=\s*\Z").search(before):
            return False
        if _rx(r":\s*&?\Z").search(before):
            return False
    return code[at] == "{" or not _rx(r":\s*&?\Z").search(before)


def _own_role(algorithm: str) -> str:
    roles = table()["roles"]
    return roles["algorithms"].get(algorithm) or roles["kinds"].get(kind(algorithm), "not established")


def _role(row: Row, flags: dict[str, str], code: str, arguments: str, line: str) -> None:
    """From the API, the function it is handed to, or a registered name on the line; never from a
    variable's name."""
    roles = table()["roles"]
    for pattern, role in roles["arguments"]:
        m = _rx(pattern).search(arguments)
        if m:
            row["role"], row["role_basis"] = role, _rx(r"\s").sub("", m[0])
            return
    k = kind(row["algorithm"])
    if k == "hash" and "role" not in flags:
        for bracket in _around(code, row["at"]) if code else ():
            to = _callee(code, bracket)
            for pattern, role in roles["passed_to"]:
                if to and _rx(pattern).fullmatch(to):
                    row["role"], row["role_basis"] = role, f"passed to {to}()"
                    return
        for pattern, role in roles["line"]:
            m = _rx("(?i)" + pattern).search(line)
            if m:
                row["role"], row["role_basis"] = role, f"named {m[0]}"
                return
        row["role"], row["role_basis"] = "not established", "the code does not say"
        return
    row["role"] = flags.get("role") or _own_role(row["algorithm"])
    row["role_basis"] = "the setting" if row["how"] == "configured" else "the function called"


# --- A definition is not a call; a name the file defines is its own ----------------------------------

class _Declared:
    """Which `name(` of one file are definitions or declarations of that name, and which names the file defines
    itself. The grammar of a language is the table's `defines`, `own` and `explains`."""

    def __init__(self, lang: str, code: str, said: str):
        spec = table()["languages"][lang]
        self.code, self.said, self.of = code, said, spec.get("defines")
        self.own_, self.explains = spec.get("own", ()), spec.get("explains")
        self.braces: tuple[list[int], list[int]] | None = None
        self.types: dict[int, bool] = {}
        self.names: dict[str, bool] = {}

    def brace(self, at: int) -> int:
        """The innermost `{` open at `at`, or -1."""
        if self.braces is None:
            places, inner, open_at = [], [], []
            for m in _rx(r"[{}]").finditer(self.code):
                if m[0] == "{":
                    open_at.append(m.start())
                elif open_at:
                    open_at.pop()
                places.append(m.end())
                inner.append(open_at[-1] if open_at else -1)
            self.braces = places, inner
        n = bisect.bisect_right(self.braces[0], at)
        return self.braces[1][n - 1] if n else -1

    def head(self, at: int) -> int:
        """Where the statement or the member of a type that `at` is in begins; -1 inside round or square brackets."""
        code, depth, lines = self.code, 0, "lines" in self.of
        for i in range(at - 1, max(-1, at - 600), -1):
            c = code[i]
            if c in ")]" or c == "}" and depth:
                depth += 1
            elif c in "([{":
                if not depth:
                    return i + 1 if c == "{" else -1
                depth -= 1
            elif not depth and (c in ";}" or lines and c in ",\n"):
                return i + 1
        return max(0, at - 599)

    def type_(self, brace: int) -> bool:
        """Whether this `{` opens a class, a struct or an interface."""
        if brace not in self.types:
            text = self.code[max(0, brace - 600):brace]
            text = text[max(text.rfind(";"), text.rfind("}")) + 1:]
            self.types[brace] = brace >= 0 and _rx(self.of["type_head"]).search(
                _p("attributes").sub(" ", text)) is not None
        return self.types[brace]

    def defines(self, start: int, bracket: int, suffix: str) -> bool:
        """Whether the name at `start`, whose `(` is at `bracket`, is defined or declared here, not called."""
        of, code = self.of, self.code
        if not of:
            return False
        begins = self.head(start)
        if begins < 0:
            return False
        head, close = code[begins:start], _call_end(code, bracket)
        if "label" in of:
            head = _rx(of["label"]).sub("", head)
        if "typed" in of and _rx(of["typed"]).search(head):
            return True
        if "tail" in of and suffix in of.get("tail_in", suffix).split() and not _rx(of["not_head"]).search(head) \
                and _rx(of["tail"]).match(code, close):
            return True
        if "given" in of and _rx(of["given"]).search(head) and not _rx(of["not_head"]).search(head) \
                and _rx(of["parameters"]).fullmatch(code, bracket, close):
            return True
        if "member" not in of or not _rx(of["member"]).fullmatch(_p("attributes").sub(" ", head)) \
                or "not_before" in of and _rx(of["not_before"]).search(code[max(0, begins - 80):begins]):
            return False
        return "member_tail" in of and _rx(of["member_tail"]).match(code, close) is not None \
            or self.type_(self.brace(start))

    def own(self, name: str) -> bool:
        """Whether the file itself defines the function or the class `name`, and shows no library that brings it."""
        if name not in self.names:
            self.names[name] = self._own(name)
        return self.names[name]

    def _own(self, name: str) -> bool:
        if not self.own_ or self.explains and _rx(self.explains).search(self.said):
            return False
        if any(_rx(p.replace("{name}", re.escape(name))).search(self.said) for p in self.own_):
            return True
        if "body" not in (self.of or ()):
            return False
        for m in _rx(rf"\b{re.escape(name)}\s*\(").finditer(self.code):
            if self.brace(m.start()) < 0 and _rx(self.of["body"]).match(self.code, _call_end(self.code, m.end() - 1)):
                return True
        return False


def _line_of(text: str, at: int) -> str:
    end = text.find("\n", at)
    return text[text.rfind("\n", 0, at) + 1:end if end >= 0 else len(text)]


def _source(lang: str, suffix: str, code: str, said: str, constants: dict[str, str],
            data: list[Span] | None = None) -> list[Row]:
    """The names of the table in a using position. `data` collects the arguments that choose nothing. A row that waits for a constant of another file
    holds `names`; `general` is its name where none is found ("" = no row then)."""
    spec = table()["languages"][lang]
    imports, code = _imports(spec["imports"], code, said)
    if spec["imports"] in ("python", "go", "rust") and not imports:
        return []
    bodies = None
    if spec.get("bodies"):
        code = _rx(r"(?m)^[ \t]*#(?:\\\n|[^\n])*").sub(lambda m: _spaces(m[0]), code)
        bodies = _bodies(code)
    declared = _Declared(lang, code, said)
    alias = {m[1]: m[2] for m in _rx(r"\btype\s+(\w+)(?:<[^=]*>)?\s*=\s*([^;]+);").finditer(code)
             } if lang == "Rust" else {}
    words = frozenset(table()["places"]["words"].split())
    op = table()["joined"][lang].get("op")
    only = _rx(spec["only"]) if "only" in spec else None
    # Without a star import a name counts only where its head was imported.
    known = {*imports, *alias} if spec["imports"] in ("python", "go", "rust") and "*" not in imports else None
    hits: list[Row] = []
    for m in _rx(spec["name"]).finditer(code):
        name, start, end = m[0], m.start(), m.end()
        if only and not only.match(name):
            continue
        if known is not None and _head(name) not in known:
            continue
        if _rx(r"(?:[\w.$]|->|::)\Z").search(code[max(0, start - 2):start]):
            continue
        generic = ""
        if lang == "Rust":
            head = _rx(r"\w+").match(name)[0]
            whole = alias.get(head, head).strip() + name[len(head):]
            g = _rx(r"<\s*(?:[\w:]*::)?(\w+)\s*[<>,]").search(
                whole + "".join(alias.get(w, "") for w in _rx(r"[A-Za-z_]\w*").findall(name[len(head):])))
            generic = g[1] if g else ""
            name = _rx(r"\s").sub("", _rx(r"(?:::\s*)?<.*?>+").sub("", whole)).replace("::", ".")
        elif lang == "Swift":
            g = _rx(r"<\s*(?:\w+\s*\.\s*)*(\w+)\s*>").search(name)
            generic = g[1] if g else ""
            name = _rx(r"\s|<[^<>]*>").sub("", name)
        elif lang == "Perl":
            if _rx(r"\s*=>").match(code, end) or _rx(r"\bsub\s+\Z").search(code[max(0, start - 20):start]) \
                    or code[max(0, start - 1):start] == "{" and code[end:end + 1] == "}":
                continue                             # a key of a hash, or a definition
            name = _rx(r"\s").sub("", name).replace("::", ".").replace("->", ".")
        elif lang == "PHP":
            name = name.removeprefix("\\").replace("::", ".").replace("\\", ".")
        elif lang == "Ruby":
            name = _rx(r"[\s&]").sub("", name)
        else:
            name = _rx(r"[\s?]").sub("", name)
        found, symbol = None, ""
        for symbol in _resolved(lang, name, imports):
            found = _look(lang, symbol)
            if found:
                break
        if not found:
            continue
        by_argument, algorithm, flags = found
        call = _p("called").match(code, end)
        called = call is not None
        if bodies is not None and not any(a < start < b for a, b in bodies):
            continue
        after = _call_end(code, call.end() - 1) if call else end
        if call and not generic and lang == "Rust":
            g = _rx(r"<\s*(?:[\w:]*::)?(\w+)").search(call[0])
            generic = g[1] if g else ""
        if spec.get("line_args"):                    # Ruby: a method is called with or without ()
            if "." not in name and lang != "Perl":
                continue
            # Perl: `Digest::SHA` alone is a package's name; a call has brackets, an arrow or `new`.
            if lang == "Perl" and "::" in m[0] and "->" not in m[0] and not call \
                    and not _p("new").search(code[max(0, start - 80):start]):
                continue
            called = True
            if not call:
                after = code.find("\n", end) if "\n" in code[end:] else len(code)
        before = code[max(0, start - 80):start]
        same_line = before[before.rfind("\n") + 1:]
        if _p("not_after").search(same_line) or _p("not_before").match(code, after):
            continue
        # `md == EVP_sha256()` asks which one it is; `hash('sha256', y) === x`, `HMAC(..) != NULL` compute.
        if (not called or bodies is not None and _rx(r"\(\s*\)").match(code, call.end() - 1)) and (_p("equal_before").search(before)
                                                   or _p("equal_after").match(code, after)):
            continue
        new = _p("new").search(before) is not None
        if "new" in flags and not (called and (new or suffix in spec.get("bare_new", "").split())):
            continue
        if called and not new and lang not in ("Ruby", "Perl", "Swift"):
            d = _p("declared").search(same_line)
            if d and d[1] not in words or call and declared.defines(start, call.end() - 1, suffix):
                continue
        if not called:
            alone = "id" in flags or "value" in flags
            if by_argument or "call" in flags or not alone and spec.get("select") != ".*":
                continue
            if lang == "Rust" and not _rx(spec["select"]).fullmatch(symbol):
                continue
            if not _selected(code, start, end, before, spec, flags):
                continue
        raw = said[end:after]
        flat = raw if spec.get("line_args") else _flat(raw, code[end:after])
        row: Row = {"at": start, "stop": after, "past": after if call else end, "symbol": symbol,
                    "how": "call" if called else "selected"}
        by, others = _choosing(lang, symbol, code, *((call.end(), after - 1) if call else (end, after))) if called else ([], [])
        row["by"], row["others"] = by, others
        choice = "(" + ",".join(flat[a - end:b - end] for a, b in by) + ")"
        if data is not None and _chosen(lang, symbol) is not None:
            data += others
        elif data is not None and called and not by_argument and not _open(algorithm):
            data += [g[1:] for g in _arguments(code, *((call.end(), after - 1) if call else (end, after)))]    # hashlib.sha256(b"md5")
        if by_argument == "@generic":
            inner = named(generic)
            row.update(inner if inner and kind(inner["algorithm"]) == "cipher"
                       else {"algorithm": "block cipher"})
        elif "empty" in flags and (not call or not flat.strip("() \t\n")):
            row["algorithm"] = flags["empty"]        # what the library takes where nothing is said
        elif by_argument:
            wanted = by_argument[1:]
            got, names = _from_arguments(choice, spec, constants, wanted, op)
            if got:
                row.update(got)
            else:
                if _p("public_key").search(choice):
                    continue
                general = table()["names"]["general"].get(wanted, "")
                row.update({"names": names, "wanted": wanted, "general": general,
                            "algorithm": general or "hash"})
        else:
            row.update(algorithm)
        k = kind(row["algorithm"])
        if k in ("mac", "kdf") and "digest" not in row:
            got, names = _from_arguments(choice, spec, constants, "hash", op)
            d = named(generic) if generic else None
            for f in (d, got):
                if f and "digest" not in row and kind(f["algorithm"]) == "hash":
                    row["digest"] = f["algorithm"]
        if k == "cipher":
            if flags.get("mode"):
                row["mode"] = flags["mode"]
            if called and "mode" not in row and "mode" in spec:
                g = _rx(spec["mode"]).search(flat)
                g2 = _rx(spec["after"]).match(code, after) if "after" in spec else None
                mode = (next((x for x in g.groups() if x), "") if g else g2[1] if g2 else "").lower()
                if named("aes" + mode) and mode:
                    row["mode"] = mode
        if called and "bits" in spec and "bits" not in row and (k == "cipher" or row["algorithm"] == "SHA-2"):
            g = _rx(spec["bits"]).search(flat)
            if g:
                row["bits"] = g[1]
        _role(row, flags, code, flat, _line_of(said, start))
        if called and _defined_here(lang, name, imports, declared):
            row["defined_here"] = True
        hits.append(row)
    held = _Held(lang, code, said, imports, hits)
    if data is not None:
        for h in hits:
            data += held.given(h)
    for h in hits:
        held.describe(h)
    out = _absorb(_ciphers(hits, code, held))
    for h in out:
        held.digest(h)
    return out


def _defined_here(lang: str, name: str, imports: dict[str, str], declared: _Declared) -> bool:
    """Whether the called name is the file's own: no import names it, and the file defines it. A package that is
    imported whole (`import static p.*`) gives way to it (JLS 6.4.1; C# 7.8; Python binds the last one)."""
    head = _rx(r"(?:::)?(\w+)").match(name)[1]
    style = table()["languages"][lang]["imports"]
    if lang == "Ruby":
        return all(declared.own(part) for part in name.partition(".")[0].removeprefix("::").split("::"))
    if head in imports and not (style == "rust" and imports[head] == head) or not style and "::" in name:
        return False
    return declared.own(head)


def _ciphers(hits: list[Row], code: str, held: _Held) -> list[Row]:
    """`NewGCM(block)` is the cipher `block` was made of: the one constructed inside it, or the one
    its argument was assigned from, above in the file. Neither: "block cipher". The key length goes
    from the cipher to the mode, and the mode to the cipher, only where `block` is that one value."""
    gone = []
    given: dict[int, list[Row]] = {}
    for n, h in enumerate(hits):
        if h["algorithm"] != "block cipher":
            continue
        inside = [x for x in hits if h["at"] < x["at"] < h["stop"] and kind(x["algorithm"]) == "cipher"]
        if inside:
            if "mode" in h:
                inside[-1].setdefault("mode", h["mode"])
            gone.append(n)
            continue
        names = _rx(r"[A-Za-z_]\w*").findall(code[h["at"]:h["stop"]])[1:]
        for x in reversed(hits[:n]):
            line = code[code.rfind("\n", 0, x["at"]) + 1:x["at"]]
            to = _rx(r"([A-Za-z_]\w*)(?:\s*,\s*\w+)?\s*:?=\s*(?:new\s+)?\Z").search(line)
            if to and to[1] in names and kind(x["algorithm"]) == "cipher" and x["algorithm"] != "block cipher":
                h["algorithm"] = x["algorithm"]
                if [a for a, _ in held.values(to[1], h["at"]) or ()] == [x["at"]]:
                    if "bits" in x:
                        h["bits"] = x["bits"]
                    given.setdefault(x["at"], []).append(h)
                break
    for x in hits:
        modes = {h.get("mode") for h in given.get(x["at"], ())}
        if len(modes) == 1 and "mode" not in x and None not in modes and held.only_in(x, given[x["at"]]):
            x["mode"] = modes.pop()
    return [h for n, h in enumerate(hits) if n not in gone]


def _holders(hits: list[Row]) -> dict[int, Row]:
    """For each hit inside the call of a MAC or a key derivation, the last such in `hits`. In the
    order of the text, so that a file of 8,000 calls is not 8,000 times 8,000 questions."""
    keyed = sorted((p["at"], n) for n, p in enumerate(hits) if kind(p["algorithm"]) in ("mac", "kdf"))
    if not keyed:
        return {}
    out: dict[int, Row] = {}
    open_: list[int] = []       # a heap, the last in `hits` on top
    k = 0
    for at, n in sorted((h["at"], n) for n, h in enumerate(hits)):
        while k < len(keyed) and keyed[k][0] < at:
            heapq.heappush(open_, -keyed[k][1])
            k += 1
        while open_ and hits[-open_[0]]["stop"] <= at:
            heapq.heappop(open_)
        if open_:
            out[n] = hits[-open_[0]]
    return out


def _computed(h: Row) -> bool:
    """A digest that is computed here, not one handed on."""
    return h["how"] == "call" and _rx(table()["computes"]).fullmatch(h["symbol"]) is not None


def _absorb(hits: list[Row]) -> list[Row]:
    """The digest handed to a MAC or a key derivation is its parameter, not a row; a hash that is
    itself computed there (`hmac.New(sha256.New, sha256.Sum256(k))`) stays one."""
    out = []
    holders = _holders(hits)
    for n, h in enumerate(hits):
        inside = holders.get(n)
        if inside and kind(h["algorithm"]) == "hash" and "names" not in h and not _computed(h) \
                and not any(a <= h["at"] < b for a, b in inside.get("others", ())):     # hmac.new(k, f(md5), sha256)
            inside.setdefault("digest", h["algorithm"])
            continue
        out.append(h)
    return out


# --- Configuration, SQL, registered SSH names -----------------------------------------------------

def _config(text: str) -> list[Row]:
    """A key that asks for an algorithm, and a value that is wholly one (or a list of them)."""
    rows, at = [], 0
    for line in text.split("\n"):
        m = _rx(table()["config"]["setting"]).search(line) if len(line) <= 400 else None
        if m:
            values = [v.strip(" +^-") for v in _rx(r"[,:]").split(m[2]) if v.strip()]
            found = [(v, named(v)) for v in values]
            if found and all(f for _, f in found):
                rows += [{"at": at, "symbol": f"setting {m[1]}", "how": "configured", "named": v, **f}
                         for v, f in found]
        at += len(line) + 1
    return rows


def _sql_possible(text: str) -> bool:
    low = text.lower()
    return any(w in low for w in table()["sql"]["hint"].split()) \
        and _rx(table()["sql"]["call"]).search(text) is not None


def _sql(said: str, strings: list[tuple[int, int]] | None) -> list[Row]:
    """The functions of PostgreSQL, pgcrypto and MySQL, in a .sql file or in a string that is SQL."""
    spec, rows = table()["sql"], []
    if not _sql_possible(said):
        return []
    for a, b in [(0, len(said))] if strings is None else strings:
        part = said[a:b]
        if strings is not None and not _rx(spec["statement"]).search(part):
            continue
        for m in _rx(spec["call"]).finditer(part):
            salt = (m[5] or "").lower()
            word = m[2] or m[3] or m[4] or {"bf": "bcrypt", "md5": "MD5"}[salt]
            found = named(word)
            function = _rx(r"\w+").match(m[1])[0].lower()
            if found and function == "hmac":
                found = {"algorithm": "HMAC", "digest": found["algorithm"]}
            if found:
                rows.append({"at": a + m.start(1), "how": "call", "symbol": "SQL " + function, **found})
    return rows


def _ssh_names(said: str, code: str) -> list[Row]:
    """The registered SSH names of ciphers and MACs, quoted whole, where a value stands."""
    spec, rows = table()["ssh"], []
    for m in _rx(spec["name"]).finditer(said):
        before, after = code[max(0, m.start() - 80):m.start()], code[m.end():m.end() + 20]
        if (_rx(spec["after"]).search(before) and _rx(spec["before"]).match(after)
                and not _rx(spec["not_after"]).search(before)
                and not _rx(spec["not_before"]).match(after)):
            rows.append({"at": m.start(), "how": "configured", "symbol": "registered SSH name",
                         "named": m[1], **named(m[1])})
    return rows


# --- The section ----------------------------------------------------------------------------------

@cache
def _suffixes() -> dict[str, str]:
    t = table()
    out = {s: lang for lang, spec in t["languages"].items() for s in spec["suffixes"].split()}
    out.update({s: "SQL" for s in t["sql"]["suffixes"].split()})
    out.update({s: "config" for s in t["config"]["suffixes"].split()})
    return out


def _language(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1]
    lang = _suffixes().get(pathname.suffix(path).lower())
    if lang is None and (name.startswith(".env") or name in table()["config"]["names"].split()):
        return "config"
    return lang


def _file(path: str, lang: str, raw: str) -> tuple[list[Row], dict[str, str]]:
    """The rows of one file, with their line, and the constants it gives."""
    text = _ascii(raw)
    constants: dict[str, str] = {}
    if lang == "config":
        said = text
        rows = [] if _rx(table()["config"]["not"]).search(path) else _config(text)
    elif lang == "SQL":
        said = _rx(table()["sql"]["blank"]).sub(lambda m: _spaces(m[0]), text)
        rows = _sql(said, None)
    else:
        spec = table()["languages"][lang]
        if "skip" in spec and _rx(spec["skip"]).search(path):
            return [], constants                     # declarations only
        hinted = _rx(spec["hint"]).search(text) is not None
        if not hinted and not _sql_possible(text) \
                and not any(named(m[1]) for m in _p("value").finditer(text)):
            return [], constants                     # no word of the table: nothing to read
        text = plain(text, pathname.suffix(path).lower())
        if lang == "JS":
            text = whole_templates(text, code=True)
        code, said, strings = _lexed(text, spec)
        whole, pieces = _joined(lang, code, said, strings)
        constants = _constants(code, whole, pieces)
        rows = _source(lang, pathname.suffix(path).lower(), code, whole, constants) \
            if hinted else []
        rows += _sql(said, strings) + _ssh_names(said, code)
    line, last = 1, 0
    for row in sorted(rows, key=lambda r: r["at"]):
        line += text.count("\n", last, row["at"])
        last = row["at"]
        row["line"] = line
        if "role" not in row:
            _role(row, {}, "", "", _line_of(said, row["at"]))
    return rows, constants


def data_strings(path: str, raw: str) -> list[Span]:
    """The strings of a program that are the key, the message, the salt or the data of a call of the table's `chosen`: by
    themselves, in a list, or in a call that only turns a text into bytes. For the rows of the core, whatever `--symmetric`."""
    lang = _language(path)
    if lang not in table()["languages"]:
        return []
    spec, text = table()["languages"][lang], _ascii(raw)
    if "skip" in spec and _rx(spec["skip"]).search(path) or not _rx(spec["hint"]).search(text):
        return []
    text = plain(text, pathname.suffix(path).lower())
    code, said, strings = _lexed(whole_templates(text, code=True) if lang == "JS" else text, spec)
    data: list[Span] = []
    _source(lang, pathname.suffix(path).lower(), code, said, {}, data)
    wraps, says, out = _rx(table()["chosen"]["wraps"]), _rx(table()["chosen"]["says"]), []
    for a, b in data:
        for s, e in strings:
            if a <= s and e <= b and not says.search(text[max(a, s - 40):s]) and all(at < a or code[at] != "(" or wraps.fullmatch(_callee(code, at) or "str")
                                         for at in _around(code, s)):
                out.append((s, e))
    return out


def _one(rows: list[Row]) -> Row:
    """One place of one algorithm. What two names on the line say differently (`aes128-ctr,
    aes256-ctr`) is said of neither; `variants` has them all."""
    row, several = dict(rows[0]), False
    if not all("defined_here" in r for r in rows):
        row.pop("defined_here", None)
    for k in ("digest", "bits", "mode", "padding"):
        said = {r[k] for r in rows if k in r}
        row.pop(k, None)
        if len(said) == 1:
            row[k] = said.pop()
        several = several or len(said) > 1 and k != "padding"
    if several:
        row["variants"] = sorted({standards.variant(r) for r in rows})
    return row


def section(files_read: list[str], read: Callable[[str], str | None] | Path,
            generators: Iterable[Row] = ()) -> dict[str, Any]:
    """The `symmetric` section: one row per proven place (path, line, algorithm). `read` gives the
    text of a path (the core's reader, detectors.text_reader, for a directory); `generators` are
    the core's own rows of named random generators (randomness.section)."""
    if isinstance(read, Path):
        read = detectors.text_reader(read)
    t = table()
    waiting: list[Row] = []
    everywhere: dict[str, set[str]] = {}
    not_read: dict[str, int] = {}
    failed: list[str] = []
    for path in files_read:
        lang = _language(path)
        if lang is None:
            other = t["no_table"].get(pathname.suffix(path).lower())
            if other:
                not_read[other] = not_read.get(other, 0) + 1
            continue
        raw = read(path)
        if raw is None:
            continue
        try:
            rows, constants = _file(path, lang, raw)
        except Exception as exc:  # noqa: BLE001 -- one file, never the others (S5)
            print(f"qrp-mcp: {path} could not be read for the symmetric section "
                  f"({type(exc).__name__}); the scan goes on", file=sys.stderr)
            failed.append(path)
            continue
        for key, value in constants.items():
            everywhere.setdefault(key, set()).add(value)
        waiting += [{"path": path, **row} for row in rows]
    for g in generators:
        if g.get("class") == "csprng" and not g.get("drbg_family"):
            waiting.append({"path": g["path"], "line": g["line"], "algorithm": "CSPRNG",
                            "symbol": g["api"], "how": "call", "role": "random numbers",
                            "role_basis": "the function called"})
    unresolved: list[Row] = []
    seen: dict[tuple, list[Row]] = {}
    for row in waiting:
        if "names" in row:
            # A constant of another file, where its name stands for one algorithm in the whole tree.
            value = next((next(iter(everywhere[n])) for n in row["names"] if len(n) > 3
                          and n.upper() == n and len(everywhere.get(n, ())) == 1), None)
            f = named(value) if value else None
            if f and _fits(f["algorithm"], row["wanted"]):
                row = {**row, **f, "named": value}
                if kind(f["algorithm"]) != "hash":
                    row.update(role=_own_role(f["algorithm"]), role_basis="the function called")
            else:
                unresolved.append({"path": row["path"], "line": row["line"], "symbol": row["symbol"]})
                if not row["general"]:
                    continue
        seen.setdefault((row["path"], row["line"], row["algorithm"]), []).append(row)
    places = [{"path": r["path"], "line": r["line"], "kind": kind(r["algorithm"]),
               **{k: r[k] for k in ("algorithm", "digest", "bits", "mode", "padding", "named",
                                    "variants", "symbol", "how", "defined_here", "role", "role_basis") if k in r},
               "in_test_code": detectors.in_test_code(r["path"])}
              for r in (_one(rows) for _, rows in sorted(seen.items(), key=lambda x: x[0]))]
    unresolved.sort(key=lambda r: (r["path"], r["line"], r["symbol"]))
    return {"meaning": t["meaning"], "count": len(places), "places": places,
            "algorithm_not_established": unresolved,
            "not_read": {"languages_without_a_table": dict(sorted(not_read.items())),
                         "what": t["not_read"], **({"files_that_failed": failed} if failed else {})}}
