"""An algorithm that stands in the brackets of a documented call, or in what the call is made on.

The general reading of `notuse` knows a call by the words of its name; `JWT.encode(p, k, 'RS256')`,
`schemes.ByName("X25519MLKEM768")` and `new R(1024)` say nothing by theirs. Here the library's own
documentation says it (data/plain_calls.json): the function, where its algorithm stands, and the import
or the name that shows the library is meant.

* JavaScript, Python and Go: the names are followed from the import by scope (`libpaths.Reader`);
* `made`: a scheme chosen by a name counts where the code then makes a key or works with it;
* Java and Kotlin, Ruby, PHP, C#: the owner's name, in a file that names the library;
* `loaded`: a public key or parameters written as PEM and handed to a loader in the same file.

`uses` gives places, each with the text that must name a row's family. A row there is a use; no row is
made here but Tink's template names. No regular expression: the Rust twin (crates/qrpscan/src/plain.rs)
reads the same bytes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, NamedTuple

from . import libpaths
from .declared import _LONGEST_LINE, _File
from .notuse import _hits, _Places
from .unseen import _LANGUAGE

TABLE = json.loads((Path(__file__).with_name("data") / "plain_calls.json").read_text(encoding="utf-8"))
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_SPACE = " \t\r\n"
_READER = {**dict.fromkeys((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"), "js"), ".py": "py", ".go": "go"}
EXTENSIONS = frozenset(_READER) | {".java", ".kt", ".kts", ".rb", ".rake", ".php", ".cs"}
_CRYPTOGRAPHY = "System.Security.Cryptography."


class Place(NamedTuple):
    start: int                  # where the row must stand
    end: int
    said: tuple[int, int] | None        # the text that names the family, where it is elsewhere
    families: tuple[str, ...]           # or the families the call itself means


def _back(b: str, at: int) -> int:
    """The position of the character of code before this one, or -1."""
    at -= 1
    while at >= 0 and b[at] in _SPACE:
        at -= 1
    return at


def _next(b: str, at: int) -> int:
    while at < len(b) and b[at] in _SPACE:
        at += 1
    return at


def _word_to(b: str, end: int) -> int:
    """Where the word that ends here starts."""
    while end > 0 and b[end - 1] in _WORD:
        end -= 1
    return end


def _owner(b: str, start: int) -> str:
    """The name before the `.` or `::` in front of this one, or the empty string."""
    p = _back(b, start)
    if p >= 0 and b[p] == ".":
        end = _back(b, p) + 1
    elif p > 0 and b[p - 1:p + 1] == "::":
        end = _back(b, p - 1) + 1
    else:
        return ""
    return b[_word_to(b, end):end]


def _pieces(f: _File, a: int, b: int) -> list[tuple[int, int]]:
    """The arguments between two positions, without the space around them."""
    out, at, i = [], a, a
    while i <= b:
        if i == b or f.bare[i] == ",":
            x, y = _next(f.bare, at), i
            while y > x and f.bare[y - 1] in _SPACE:
                y -= 1
            if x < y:
                out.append((x, y))
            at = i + 1
        elif f.bare[i] in "([{":
            i = min(f.closer(i), b - 1)
        i += 1
    return out


def _keyed(f: _File, a: int, b: int) -> tuple[str, int] | None:
    """(the key, where its value starts) of `algorithm: x`, `algorithm=x`, `'alg' => x`, `:algorithm => x`."""
    t, i = f.bare, a
    if t[i] == ":":
        i += 1
    if t[i:i + 1] in ("'", '"'):
        string = f.string_at(i)
        if string is None or string[1] > b:
            return None
        key, i = f.text[string[0] + 1:string[1] - 1], string[1]
    else:
        end = i
        while end < b and t[end] in _WORD:
            end += 1
        key, i = t[i:end], end
    i = _next(t, i)
    if not key or i >= b:
        return None
    if t[i:i + 2] == "=>":
        return key, _next(t, i + 2)
    if t[i] == ":" and t[i + 1:i + 2] != ":" or t[i] == "=" and t[i + 1:i + 2] not in ("=", "~"):
        return key, _next(t, i + 1)
    return None


def _given(f: _File, a: int, b: int, at: int, keys: list[str], inside: int) -> list[tuple[int, int]]:
    """The arguments that say the algorithm: number `at`, one under a key, one under a key of object `inside`."""
    out = []
    for n, (x, y) in enumerate(_pieces(f, a, b)):
        if f.bare[x] in "{[" and n == inside:
            for i, j in _pieces(f, x + 1, min(f.closer(x), y)):
                named = _keyed(f, i, j)
                if named and named[0] in keys:
                    out.append((named[1], j))
            continue
        named = _keyed(f, x, y)
        if named and named[0] in keys:
            out.append((named[1], y))
        elif n == at and named is None and f.bare[x] != "{":
            out.append((x, y))
    # A value that is compared chooses; it is not the algorithm.
    return [(x, y) for x, y in out if "==" not in f.bare[x:y] and "!=" not in f.bare[x:y]]


def _matches(pattern: str, path: tuple[str, ...]) -> bool:
    first, star, last = pattern.partition(".*.")
    return len(path) > 2 and path[0] == first and path[-1] == last if star else ".".join(path) == pattern


def _read(text: str, ext: str) -> tuple[_File, list[Place]]:
    lang = _READER[ext]
    entries = [e for e in TABLE["reader"][lang] if any(m in text for m in e[0])]
    made = [e for e in TABLE["made"] if any(m in text for m in e[0])] if lang == "go" else []
    if not entries and not made:
        return _File("", ext), []
    reader = libpaths.Reader(text, ext, lang, [m for e in entries + made for m in e[0]])
    f, out = reader.f, []
    for o in reader.operations():
        path = o.value.path
        for modules, functions in entries:
            if o.value.module in modules:
                for pattern, (at, keys, inside) in functions.items():
                    if _matches(pattern, path):
                        out += [Place(x, y, None, ()) for x, y in _given(f, o.opener + 1, f.closer(o.opener), at, keys, inside)]
        for modules, methods in made:
            if o.value.module in modules and len(path) == 3 and path[1] == libpaths.CALL and path[2] in methods and o.value.made >= 0:
                out.append(Place(_word_to(f.bare, _back(f.bare, o.value.made) + 1), f.closer(o.value.made), None, ()))
    return f, out


def _java(f: _File) -> list[Place]:
    b, out = f.bare, []
    for owner, name, needs, at, families in TABLE["java"]:
        if needs not in b:
            continue
        for i in f.places(name):
            opener = _next(b, i + len(name))
            if b[opener:opener + 1] != "(" or owner and _owner(b, i) != owner or not owner and _back(b, i) >= 0 and b[_back(b, i)] != ".":
                continue
            for n, (x, y) in enumerate(_pieces(f, opener + 1, f.closer(opener))):
                if at in (-1, n) and "==" not in b[x:y] and (not families or b[x] == '"' and f.string_at(x) == (x, y)):
                    out.append(Place(x, y, None, tuple(families)))
    if "io.jsonwebtoken" in b:
        for i in f.places("keyPair"):                                   # Jwts.SIG.ES384.keyPair()
            if b[_next(b, i + 7):_next(b, i + 7) + 1] == "(" and (named := _owner(b, i)):
                start = b.rfind(named, 0, i)
                if _owner(b, start) == "SIG":
                    out.append(Place(start, i, None, ()))
    if f.ext != ".java" and "org.bouncycastle" in b:                    # Kotlin makes an object without `new`
        for i in f.places("import"):
            _, end = f.span(f.line_of(i))
            path = b[i + 6:end].strip(_SPACE + ";")
            name = path.rpartition(".")[2]
            if not path.startswith("org.bouncycastle."):
                continue
            names = [name] if name != "*" else sorted({b[_word_to(b, _back(b, o) + 1):_back(b, o) + 1] for o in f.brackets()[0] if b[o] == "("}) \
                if path in ("org.bouncycastle.crypto.generators.*", "org.bouncycastle.crypto.agreement.*", "org.bouncycastle.crypto.signers.*",
                            "org.bouncycastle.crypto.engines.*") else []
            for name in names:
                if not name.endswith(tuple(TABLE["bouncy_castle"])) or _declared(f, name):
                    continue
                for at in f.places(name):
                    before = _back(b, at)
                    if b[at + len(name):at + len(name) + 1] == "(" and (before < 0 or b[before] not in ".:"):
                        out.append(Place(at, at + len(name), None, ()))
    return out


def _declared(f: _File, name: str) -> bool:
    """Whether the file has a class or a function of its own with this name."""
    b = f.bare
    return any(b[_word_to(b, _back(b, i) + 1):_back(b, i) + 1] in ("class", "object", "interface", "fun", "module", "enum") for i in f.places(name))


def _dotnet(f: _File) -> list[Place]:
    """`using R = System.Security.Cryptography.RSA;`, then `new R(1024)`, `R.Create()`."""
    b, out = f.bare, []
    for i in f.places("using"):
        end = b.find(";", i)
        head, eq, path = b[i + 5:end].partition("=") if end >= 0 else ("", "", "")
        alias, path = head.strip(_SPACE), path.strip(_SPACE).removeprefix("global::")
        if not eq or not alias or set(alias) - _WORD or not path.startswith(_CRYPTOGRAPHY) or path[len(_CRYPTOGRAPHY):] not in TABLE["dotnet"]:
            continue
        to = _back(b, end) + 1
        said = (to - (len(path) - len(_CRYPTOGRAPHY)), to)
        for at in f.places(alias):
            before, after = _back(b, at), _next(b, at + len(alias))
            if at < end or before >= 0 and b[before] == ".":
                continue
            new = b[_word_to(b, before + 1):before + 1] == "new" and b[after:after + 1] in ("(", "{")
            if b[after:after + 1] == ".":
                k = _next(b, after + 1)
                j = k
                while j < len(b) and b[j] in _WORD:
                    j += 1
                new = b[k:j] in TABLE["dotnet_makes"] and b[_next(b, j):_next(b, j) + 1] == "("
            if new:
                out.append(Place(at, after, said, ()))
    return out


def _bare_end(f: _File, at: int) -> int:
    """Ruby: the end of the arguments of a call without brackets."""
    b = f.bare
    while at < len(b) and b[at] not in ")]};":
        if b[at] in "([{":
            at = f.closer(at)
        elif b[at] == "\n" and b[_back(b, at)] != ",":
            break
        at += 1
    return min(at, len(b))


def _ruby(f: _File) -> list[Place]:
    b, out = f.bare, []
    if _declared(f, "JWT"):
        return out
    for i in f.places("JWT"):
        before = _back(b, i)
        if before >= 0 and b[before] in ".:" and b[max(0, i - 2):i] != "::" or _owner(b, i) or b[i + 3:i + 4] != ".":
            continue
        name = next((n for n in ("encode", "decode") if b.startswith(n, i + 4) and b[i + 10:i + 11] in (" ", "(")), "")
        if not name:
            continue
        a = i + 11
        end = f.closer(i + 10) if b[i + 10] == "(" else _bare_end(f, a)
        at, keys, inside = (2, ["algorithm"], -1) if name == "encode" else (-1, ["algorithm", "algorithms"], 3)
        out += [Place(x, y, None, ()) for x, y in _given(f, a, end, at, keys, inside)]
    return out


def _php(f: _File) -> list[Place]:
    b, out = f.bare, []
    if "Firebase\\JWT" not in b:
        return out
    for name in ("encode", "decode"):
        for i in f.places(name):
            opener = _next(b, i + 6)
            if _owner(b, i) == "JWT" and b[opener:opener + 1] == "(":
                out += [Place(x, y, None, ()) for x, y in _given(f, opener + 1, f.closer(opener), 2, [], -1)]
    known = any(b[max(0, i - 13):i] == "Firebase\\JWT\\" or "Firebase\\JWT\\{" in b[f.span(f.line_of(i))[0]:i] for i in f.places("Key"))
    for i in f.places("Key") if known else ():
        opener = _next(b, i + 3)
        start = i
        while start > 0 and (b[start - 1] in _WORD or b[start - 1] == "\\"):
            start -= 1
        if b[opener:opener + 1] == "(" and b[_word_to(b, _back(b, start) + 1):_back(b, start) + 1] == "new":
            out += [Place(x, y, None, ()) for x, y in _given(f, opener + 1, f.closer(opener), 1, [], -1)]
    return out


class Uses:
    """The documented calls of one file."""

    def __init__(self, text: str, ext: str):
        self.places: list[Place] = []
        self.f = _File("", ext)
        if ext not in EXTENSIONS or max(map(len, text.split("\n"))) > _LONGEST_LINE:
            return
        if ext in _READER:
            self.f, self.places = _read(text, ext)
        else:
            self.f = _File(text, ext)
            self.places = {".cs": _dotnet, ".php": _php, ".rb": _ruby, ".rake": _ruby}.get(ext, _java)(self.f)
        self.low = self.f.text.lower()

    def holds(self, line: int, family: str) -> bool:
        """Whether a documented call on this line (from 1) works with the family."""
        if not self.places or not 0 < line <= len(self.f.starts):
            return False
        start, end = self.f.span(line - 1)
        for p in self.places:
            a, b = max(start, p.start), min(end, p.end)
            if a >= b:
                continue
            if p.families:
                if family in p.families:
                    return True
                continue
            a, b = p.said or (a, b)
            if any(h >= 0 for h in _hits(self.f.text, self.low, a, b, family)):
                return True
        return False


# ---- a key written in the source -------------------------------------------------------------

def _loader(f: _File, position: int, lang: str) -> bool:
    """Whether what stands here is handed to a loader, itself or as bytes."""
    b, opener = f.bare, f.opener(position)
    for _ in range(6):
        if opener < 0 or b[opener] == "[":
            return False
        if b[opener] == "{":                                            # createPublicKey({ key: PEM })
            before = _back(b, position)
            if lang != "js" or b[before] != ":" or b[_word_to(b, _back(b, before) + 1):_back(b, before) + 1] != "key":
                return False
        else:
            end = _back(b, opener) + 1
            start = _word_to(b, end)
            name, owner = b[start:end], _owner(b, start)
            for of, loads in TABLE["loaders"].get(lang, ()):
                if name == loads and (not of or of == owner):
                    return (name != "BIO_new_mem_buf" or "PEM_read_bio_" in b) and not _declared(f, name)
            if name not in TABLE["wrappers"]:
                return False
        position, opener = opener, f.opener(opener)
    return False


def _grouped(f: _File, line: int, quote: int) -> tuple[str, int] | None:
    """The name Go gives a string in a group: `const (` and on its own line `pub = "..."`."""
    b, start = f.bare, f.span(line)[0]
    opener = f.opener(start)
    if f.ext != ".go" or quote < start or opener < 0 or b[opener] != "(":
        return None
    word = _back(b, opener) + 1
    own = end = _next(b, start)
    while end < quote and b[end] in _WORD:
        end += 1
    if b[_word_to(b, word):word] not in ("const", "var") or end == own or "," in b[end:quote] or b[_back(b, quote)] != "=":
        return None
    return b[own:end], own


def loaded(f: _File, line: int, whole: _Places) -> bool:
    """Whether the PEM block that begins on this line (from 0) is handed to a loader of the same file."""
    lang = _LANGUAGE.get(f.ext, f.ext)
    start, end = f.span(line)
    begin = f.text.find("-----BEGIN ", start, end)
    if begin < 0:
        return False
    string = f.string_at(begin)
    # Rust's and C#'s strings may go over lines, which the reader of strings does not follow.
    quote = string[0] if string else begin - 1 if begin and f.text[begin - 1] in "\"'`" else -1
    if quote >= 0:
        if _loader(f, quote, lang):
            return True
        p = _back(f.bare, quote)
        while p >= 0 and f.bare[p] in _WORD and p > quote - 3:          # b"""...
            p -= 1
        at = f.line_of(max(p, 0))
    elif lang == ".rb" and line and "<<" in f.bare[f.span(line - 1)[0]:start]:      # PEM = <<~KEY
        at = line - 1
    else:
        return False
    given = f.declares(at) or _grouped(f, at, quote)
    if not given:
        return False
    name, own = given[:2]
    scope = whole.scope(own)
    low, high = (scope[1], scope[2]) if scope[0] == "function" else (-1, len(f.bare))
    return any(i != own and low <= i < high and not whole.hidden(spelled, i) and _loader(f, i, lang)
               for spelled in ((name, "$" + name) if lang == ".php" else (name,)) for i in f.places(spelled))


# ---- Tink's templates by name ----------------------------------------------------------------
# developers.google.com/tink/key-type-...: KeyTemplates.get("RSA_SSA_PSS_3072_SHA256_F4").
_TINK = (("ECDSA_P", "ECDSA"), ("RSA_SSA_", "RSA"), ("ED25519", "Ed25519"), ("ECIES_P", "ECIES"), ("DHKEM_X25519", "X25519"))


def templates(findings: list[dict[str, Any]], lines: list[str], rel_path: str, ext: str, in_test_code) -> list[dict[str, Any]]:
    """The rows of `KeysetHandle.generateNew(KeyTemplates.get("..."))` whose name the pattern table leaves out."""
    if ext not in (".java", ".kt", ".kts") or not any("generateNew" in x for x in lines) or not any("com.google.crypto.tink" in x for x in lines):
        return findings
    f = _File("\n".join(lines), ext)
    have = {(r["line"], r["algorithm"]) for r in findings}
    out = []
    for i in f.places("generateNew"):
        opener = _next(f.bare, i + 11)
        if _owner(f.bare, i) != "KeysetHandle" or f.bare[opener:opener + 1] != "(":
            continue
        for a, b in f.strings_from(opener, f.closer(opener)):
            line = f.line_of(a) + 1
            for prefix, family in _TINK:
                if f.text.startswith(prefix, a + 1) and (line, family) not in have:
                    have.add((line, family))
                    out.append({"path": rel_path, "line": line, "algorithm": family, "description": f"{family} usage (a Tink key template)",
                                "excerpt": lines[line - 1].strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)})
    return sorted(findings + out, key=lambda r: r["line"]) if out else findings
