"""A family that is only imported, defined or passed on in a file: saying "not used" needs proof.

`notuse.label` reads each row in its own place. An import, a constant, a macro, an entry of an enum or
a table and a name passed on are rightly no use, but each of them feeds one, and where no row of the
family in the file is a use, nobody saw what it feeds: `use ed25519_dalek::SigningKey;` with
`SigningKey::generate(&mut rng)`, which spells no family. Such a row was a mention, and an algorithm
the program runs on left the inventory without a word. Here, over the finished rows:

* only the rows of a family with no `use` and no `not_established` in the file are looked at. For EC a
  use of ECDSA or ECDH is one, for EdDSA one of Ed25519 or Ed448: the general name of the same key;
* a row that is an import, a definition, a macro, an entry or a name passed on becomes
  `not_established`, with the reason `consumer_not_seen`;
* unless the name it gives was followed and nothing refers to it: no line of its own file and, for a
  definition, no other file read. What refers to it on a line whose own row says what happens there
  (it compares, prints, frees, asks for a size) was seen. Then the answer stays;
* an import that names the family in its module and gives an operation the file then calls is a use:
  `from pqcrypto.kem.ml_kem_768 import generate_keypair` (or `import *`) with `generate_keypair()`;
* a name that cannot be followed proves nothing: `import *`, a Go dot import, a C header, a value given
  to an enum's constructor.

Comments, bans, comparisons, text and lines left out of the build stay what they are. No regular
expression here: the Rust twin (crates/qrpscan/src/unseen.rs) reads the same bytes.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Iterator

from . import pathname
from .declared import _C_LIKE, _LONGEST_LINE, _TOKENS_OF, JS, _File, folded, holds_name

_BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
REASON = "consumer_not_seen"
_CODE = frozenset(_TOKENS_OF) - {".json"} | _C_LIKE | {".cxx"}
_C = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"})
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_SPACE = " \t\r\n"
# The general name of a key, and the names its operations are read under.
_COVERED_BY = {"EC": ("ECDSA", "ECDH"), "EdDSA": ("Ed25519", "Ed448")}
# A line whose row says this was read to its end: what stands there is no operation.
_SEEN = frozenset({"comparison", "text", "ban", "build", "free", "accessor", "test_name", "file_name"})
_IMPORTS = frozenset({"import", "from", "use", "using", "require", "require_once", "include", "require_relative"})
# The operations of a module that is one algorithm, as its import gives them (`_flat`).
_CALLED = frozenset("""keypair keygen newkeys generatekeypair generatekeys generatekey generateprivatekey sign signdetached verify
verifydetached encapsulate decapsulate encaps decaps encrypt decrypt""".split())
_AS_WRITTEN = ("generate_keypair", "keypair", "encapsulate", "decapsulate", "encaps", "decaps", "sign", "verify", "encrypt", "decrypt")
_LANGUAGE = {**dict.fromkeys(JS, "js"), **dict.fromkeys(_C, "c"), ".kt": "java", ".kts": "java", ".java": "java",
             ".scala": "java", ".rake": ".rb"}


def _words(text: str) -> list[tuple[str, int, int]]:
    """(word, start, end) of each word."""
    out, at = [], -1
    for i, c in enumerate(text):
        if c in _WORD:
            if at < 0:
                at = i
        elif at >= 0:
            out.append((text[at:i], at, i))
            at = -1
    if at >= 0:
        out.append((text[at:], at, len(text)))
    return out


def _flat(name: str) -> str:
    return "".join(c for c in name if c not in "_-$ ./").lower()


def _references(f: _File, name: str) -> Iterator[int]:
    """The 0-based lines whose code holds this name as a word of its own."""
    return (f.line_of(i) for i in f.places(name))


def _qualified(f: _File, name: str) -> bool:
    """Whether the file reads this name of another one: `Algs.RS`, `algs::RS`."""
    return any(i > len(mark) and f.bare.startswith(mark, i - len(mark)) and f.bare[i - len(mark) - 1] in _WORD
               for i in f.places(name) for mark in (".", "::"))


def _statement(f: _File, line: int, ext: str) -> tuple[int, int, int] | None:
    """(start, end, the position of its first word) of the import statement this line is in, or None."""
    start, end = f.span(line)
    first = _words(f.bare[start:end])[:2]
    head = first[0][0] if first else ""
    if head in ("pub", "export", "global", "public") and len(first) > 1 and first[1][0] in _IMPORTS:
        head = first[1][0]
    if head in _IMPORTS:
        at = start
    elif ext in JS and "require" in [w for w, _, _ in _words(f.bare[start:end])]:
        at = start
    else:
        # A line inside the brackets of one: `import (`, `from x import (`, `use x::{`, `import {`.
        opener = f.opener(start)
        around = opener
        while around >= 0:                                      # use a::{b::{c}}: the outermost
            opener, around = around, f.opener(around)
        if opener < 0:
            return None
        at = f.span(f.line_of(opener))[0]
        words = [w for w, _, _ in _words(f.bare[at:opener])]
        if not (words[:1] and words[0] in _IMPORTS or len(words) > 1 and words[0] in ("pub", "export") and words[1] in _IMPORTS
                or ext in JS and words[:1] and words[0] in ("const", "let", "var") and "require" in f.bare[f.closer(opener):f.closer(opener) + 40]):
            return None
        end = f.span(f.line_of(f.closer(opener)))[1] if f.closer(opener) < len(f.bare) else len(f.bare)
        return at, end, at
    opener = next((i for i in range(at, end) if f.bare[i] in "({"), -1)
    if opener >= 0 and f.closer(opener) < len(f.bare):
        end = max(end, f.span(f.line_of(f.closer(opener)))[1])
    return at, end, at


def _bound(f: _File, line: int, ext: str, said: tuple[int, int, int], family: str) -> list[str] | None:
    """The names an import line gives the file, or None where it names nothing that can be followed."""
    start, end = f.span(line)
    at, stop, _ = said
    if ext in _C or ext in (".rb", ".rake", ".swift", ".cs"):
        return None
    if ext == ".go":
        string = next(iter(f.strings_from(start, end)), None)
        if string is None:
            return None
        before = f.bare[start:string[0]]
        words = [w for w, _, _ in _words(before) if w != "import"]
        if words:
            return None if words[0] == "_" else [words[0]]
        if "." in before:
            return None                                         # . "crypto/md5": every name of the package
        parts = f.text[string[0] + 1:string[1] - 1].split("/")
        while len(parts) > 1 and parts[-1][:1] == "v" and parts[-1][1:].isdigit():
            parts.pop()                                         # secp256k1/v4
        name = parts[-1].split(".")[0]
        return [w for w, _, _ in _words(name)]                  # go-jose: go, jose
    text = f.bare[at:stop]
    if "*" in text:
        return None
    if ext == ".rs" and text.lstrip(" \t").startswith("pub") or ext in JS and text.lstrip(" \t").startswith("export"):
        return None                                             # given on to other files
    found: list[tuple[str, int, str]] = []                      # a name, its position, the name it had there
    words = _words(text)
    if ext == ".py":
        come = next((i for i, w in enumerate(words) if w[0] == "import"), -1)
        plain = bool(words) and words[0][0] == "import"
        i = come + 1
        while i < len(words):
            word, a, b = words[i]
            if i + 2 < len(words) and words[i + 1][0] == "as":
                found.append((words[i + 2][0], at + words[i + 2][1], word))
                i += 3
                continue
            if plain and text[b:b + 1] == ".":                  # import a.b: the file says a.b
                found.append((word, at + a, word))
                while text[b:b + 1] == "." and i + 1 < len(words):
                    i += 1
                    b = words[i][2]
                if i + 2 < len(words) and words[i + 1][0] == "as":
                    found[-1] = (words[i + 2][0], at + words[i + 2][1], words[i][0])
                    i += 2
            else:
                found.append((word, at + a, word))
            i += 1
    elif ext == ".rs":
        for i, (word, a, b) in enumerate(words):
            if text[b:b + 2] == "::" or word in ("use", "as", "crate", "super") or i + 1 < len(words) and words[i + 1][0] == "as":
                continue
            if word == "self":
                k = a - 1
                while k >= 0 and text[k] in " \t\r\n:{,":
                    k -= 1
                word = next((w for w, _, e in words if e == k + 1), word)
            found.append((word, at + a, words[i - 2][0] if i > 1 and words[i - 1][0] == "as" else word))
    elif ext in JS:
        for i, (word, a, _) in enumerate(words):
            if word in ("import", "from", "require", "const", "let", "var", "type", "as", "await", "default") or i + 1 < len(words) and words[i + 1][0] == "as":
                continue
            rest = text[words[i][2]:].lstrip(_SPACE)
            if rest[:1] == ":":
                continue                                        # { sign: s } = require(...)
            before = words[i - 1][0] if i and text[words[i - 1][2]:a].strip(_SPACE) == ":" else word
            found.append((word, at + a, words[i - 2][0] if i > 1 and words[i - 1][0] == "as" else before))
    else:                                                       # import a.b.C; use A\B\C as D;
        if words:
            found.append((words[-1][0], at + words[-1][1], words[-3][0] if len(words) > 2 and words[-2][0] == "as" else words[-1][0]))
    here = [x for x in found if start <= x[1] < end] or found
    names = [x[0] for x in here if _flat(family) in _flat(x[0]) or _flat(family) in _flat(x[2])] or [x[0] for x in here]
    return names or None


def _enum(f: _File, position: int) -> tuple[str, int] | None:
    """The name of the enum this position stands directly in, and the line it is declared on."""
    opener = f.opener(position)
    if opener < 0 or f.bare[opener] != "{":
        return None
    head = max(f.bare.rfind(c, 0, opener) for c in ";{}") + 1
    words = [w for w, _, _ in _words(f.bare[head:opener])]
    if "enum" not in words:
        return None
    after = [w for w in words[words.index("enum") + 1:] if w not in ("class", "struct")]
    return after[0] if after else "", f.line_of(opener)


def _table(f: _File, position: int) -> str | None:
    """The name of the variable whose value the brackets around this position are."""
    opener = f.opener(position)
    while opener >= 0:
        given = f.declares(f.line_of(opener))
        if given and given[2] <= opener:
            return given[0]
        if f.bare[opener] == "(":
            return None
        opener = f.opener(opener)
    return None


def _material(f: _File, line: int) -> bool:
    """Whether the value given on this line is a key or a prime itself: a PEM, or a long run of base64 or hex.
    Such a constant is what a program carries, whoever reads it."""
    start, end = f.span(line)
    if end - start > _LONGEST_LINE:
        return False
    if f.bare[start:end].rstrip(_SPACE)[-1:] in ("=", "(") and line + 1 < len(f.starts):
        end = f.span(line + 1)[1]                               # the value stands on the next line
    for a, b in f.strings_from(start, end):
        text = f.text[a:b].strip("\"'`").replace("\\n", " ")
        words = text.split()
        # The string is the run and nothing else, or holds an SSH key: ssh-rsa AAAAB3NzaC1yc2E... (RFC 4253 6.6)
        if "-----BEGIN " in text or any(len(w) >= 40 and not w.strip(_BASE64) and (len(words) == 1 or w.startswith("AAAA")) for w in words):
            return True
    return False


def _given(f: _File, line: int, ext: str, family: str, row: dict[str, Any]) -> tuple[list[str] | None, bool] | None:
    """What a row gives on: (its names, whether other files may read them), names being None where they
    cannot be followed. None: the row is no import, definition, entry or name passed on."""
    reason = row["use_reason"]
    start, end = f.span(line)
    first = start + len(f.bare[start:end]) - len(f.bare[start:end].lstrip(" \t"))
    if reason == "passed_on":
        return None, False
    if reason == "declaration":
        said = _statement(f, line, ext)
        if said:
            return _bound(f, line, ext, said, family), False
        head = f.bare[first:end]
        if head.startswith("#") and "include" in head[:12]:
            return None, False
        given = f.declares(line)
        return ([given[0]], True) if given else None
    if reason in ("constant", "type"):
        enum = _enum(f, first)
        if enum is not None:
            words = _words(f.bare[first:end])
            if not words:
                return None
            word, _, to = words[0]
            if _LANGUAGE.get(ext, ext) == "java" and f.bare[first + to:first + to + 1] == "(":
                return None, False                              # FAST("MD5"): given to the constructor
            return [n for n in (word, enum[0]) if n], True
    if reason in ("constant", "type"):                          # const RS256 = "RS256", in a class too
        if _material(f, line):
            return None, False
        given = f.declares(line)
        return ([given[0]], True) if given else None
    if reason == "table":
        given = f.declares(line)
        name = given[0] if given else _table(f, first)
        return ([name], True) if name else (None, False)
    return None


def _calls_what_it_imports(f: _File, line: int, ext: str, family: str) -> bool:
    """`use pqcrypto_mlkem::mlkem768::{keypair, encapsulate};` and `keypair()` further on."""
    if not 0 <= line < len(f.starts) or f.span(line)[1] - f.span(line)[0] > _LONGEST_LINE:
        return False
    said = _statement(f, line, ext)
    if said is None:
        return False
    names = _bound(f, line, ext, said, family)
    if names is None and ext == ".py" and "import *" in f.bare[said[0]:said[1]]:
        names = _AS_WRITTEN
    return any(f.bare.startswith("(", i + len(name)) and not said[0] <= i < said[1] and f.bare[max(0, i - 1):i] not in (".", ":")
               and not f.bare[max(0, i - 9):i].endswith(("def ", "fn ", "func ", "function "))
               for name in names or () if _flat(name) in _CALLED for i in f.places(name))


def settle(evidence: dict[str, list[dict[str, Any]]], counts: dict[str, Any], files_read: list[str],
           lines_of: Callable[[str], list[str] | None]) -> None:
    """Take back the mentions whose consumer nobody saw, and count `use_counts` again."""
    groups: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for items in evidence.values():
        for row in items:
            if isinstance(row, dict) and "path" in row and row.get("algorithm") and isinstance(row.get("line"), int) \
                    and pathname.suffix(row["path"]).lower() in _CODE:
                groups.setdefault(row["path"], {}).setdefault(row["algorithm"], []).append(row)
    files: dict[str, _File | None] = {}

    def read(path: str) -> _File | None:
        if path not in files:
            lines = lines_of(path)
            files[path] = _File("\n".join(lines), pathname.suffix(path).lower()) if lines is not None else None
        return files[path]

    # Set at the end: whether EC is covered by ECDSA is read from the labels as they came.
    now: list[dict[str, Any]] = []
    uses: list[dict[str, Any]] = []
    waits: list[tuple[dict[str, Any], str, list[str]]] = []
    for path, families in groups.items():
        ext = pathname.suffix(path).lower()
        for family, rows in families.items():
            given_by = [r for r in rows if r["use_reason"] in ("declaration", "defines_an_operation") and not r.get("banned")
                        and r.get("evidence_kind") not in ("comment", "ban") and r.get("build_state") != "off"]
            if given_by and not any(r.get("use") == "use" for r in rows) and (f := read(path)) is not None:
                uses += [r for r in given_by if _calls_what_it_imports(f, r["line"] - 1, ext, family)]
            near = [r for k in _COVERED_BY.get(family, ()) for r in families.get(k, ())]
            if any(r.get("use") != "mention" for r in rows + near):
                continue
            open_rows = [r for r in rows if not r.get("banned") and r.get("evidence_kind") not in ("comment", "ban")
                         and r.get("build_state") != "off"
                         and r["use_reason"] in ("declaration", "constant", "type", "table", "passed_on")]
            f = read(path) if open_rows else None
            if f is None:
                continue
            seen = {r["line"] - 1 for r in rows if r["use_reason"] in _SEEN or r.get("evidence_kind") in ("comment", "ban")}
            for row in open_rows:
                line = row["line"] - 1
                if not 0 <= line < len(f.starts) or f.span(line)[1] - f.span(line)[0] > _LONGEST_LINE:
                    continue
                given = _given(f, line, ext, family, row)
                if given is None:
                    continue
                names, abroad = given
                own = {line}
                if row["use_reason"] in ("constant", "type"):
                    enum = _enum(f, f.span(line)[0])
                    own |= {enum[1]} if enum else set()
                if row["use_reason"] == "table":                    # NAMES = {: the line that gives the name
                    around = f.opener(f.span(line)[0])
                    while around >= 0:
                        own.add(f.line_of(around))
                        around = f.opener(around)
                if row["use_reason"] == "declaration" and (said := _statement(f, line, ext)):
                    own = set(range(f.line_of(said[0]), f.line_of(said[1]) + 1))
                if names is None or any(n not in own and n not in seen for name in names for n in _references(f, name)):
                    now.append(row)
                elif abroad:
                    waits.append((row, path, names))
    if waits:
        now += _abroad(waits, files, files_read, lines_of)
    for row in now:
        row["use"], row["use_reason"] = "not_established", REASON
    for row in uses:
        row["use"], row["use_reason"] = "use", "operation"
    if now or uses:
        _count(evidence, counts)


def _abroad(waits: list[tuple[dict[str, Any], str, list[str]]], files: dict[str, _File | None],
            files_read: list[str], lines_of: Callable[[str], list[str] | None]) -> list[dict[str, Any]]:
    """The rows whose name no line of their own file refers to, and another file read does."""
    wanted = {name for _, _, names in waits for name in names}
    readers: dict[str, set[str]] = {}                           # name -> the languages' files that refer to it
    for path in files_read:
        ext = pathname.suffix(path).lower()
        if ext not in _CODE:
            continue
        f = files.get(path)
        here: Iterable[str] = wanted
        if f is None:
            lines = lines_of(path)
            if lines is None:
                continue
            raw = "\n".join(lines)
            text = folded(raw)
            here = [n for n in wanted if holds_name(n, text, raw)]
            if not here:
                continue
            f = _File(text, ext)
        for name in here:
            # A short name may be another's: read only where it is written with its owner's, or in C,
            # where a macro and a global have one name everywhere.
            if f.places(name) if len(name) >= 8 or ext in _C and len(name) >= 4 else _qualified(f, name):
                readers.setdefault(name, set()).add(path)
    out = []
    for row, path, names in waits:
        mine = pathname.suffix(path).lower()
        if any(_LANGUAGE.get(e, e) == _LANGUAGE.get(mine, mine) for n in names for p in readers.get(n, ()) if p != path
               for e in (pathname.suffix(p).lower(),)):
            out.append(row)
    return out


def _count(evidence: dict[str, list[dict[str, Any]]], counts: dict[str, Any]) -> None:
    totals = {"use": 0, "mention": 0, "not_established": 0}
    reasons: dict[str, dict[str, int]] = {}
    for items in evidence.values():
        for row in items:
            if isinstance(row, dict) and "path" in row:
                totals[row["use"]] += 1
                if row["use"] != "use":
                    part = reasons.setdefault(row["use"], {})
                    part[row["use_reason"]] = part.get(row["use_reason"], 0) + 1
    counts["occurrences"] = totals
    counts["reasons"] = {k: dict(sorted(v.items())) for k, v in sorted(reasons.items())}
