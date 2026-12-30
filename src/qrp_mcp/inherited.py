"""An algorithm handed to the constructor of the class above: `super(pass, "PBEWithMD5AndDES")`.

`notuse` reads the call and finds no operation in the word `super`. Here the class it goes to is read, where the tree
has it: the parameter that takes the text, the field that parameter is kept in, and a call of the Java Cryptography
Architecture that is given one of them (`SecretKeyFactory.getInstance(mAlgorithm)`). Then the row is a use. Java only,
one class up; a parent with two files of its name, or with two constructors of as many parameters, is left as it is.

And an algorithm kept under a name of its class or file and handed to a library of web tokens by that name:
`const ALG = 'RS256';` with `JWT::encode($p, $k, self::ALG)` (_TOKENS_TAKE: firebase/php-jwt, jjwt, Microsoft.IdentityModel,
jsonwebtoken, each as its documentation gives the call); or in the dictionary a Django settings file keeps for them.
No regular expression: the Rust twin (crates/qrpscan/src/inherited.rs) reads the same bytes."""

from __future__ import annotations

from typing import Any, Callable

from . import pathname
from .declared import _LONGEST_LINE, _File
from .unseen import _table

# Java Security Standard Algorithm Names: the classes whose getInstance takes the name of an algorithm.
_JCA = ("Cipher", "SecretKeyFactory", "KeyGenerator", "KeyPairGenerator", "KeyFactory", "KeyAgreement", "Signature", "MessageDigest", "Mac",
        "AlgorithmParameters", "AlgorithmParameterGenerator", "KEM")
# By language: what the file must hold, and the calls whose brackets take the algorithm.
_TOKENS_TAKE = {".php": ("JWT", ("encode", "decode", "Key")), ".java": ("io.jsonwebtoken", ("signWith",)),
                ".cs": ("SigningCredentials", ("SigningCredentials",)),
                **dict.fromkeys((".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"), ("jsonwebtoken", ("sign", "verify")))}
# Simple JWT, django-rest-framework-jwt, django-graphql-jwt: the settings their documentation names.
_SETTINGS = ("SIMPLE_JWT", "JWT_AUTH", "GRAPHQL_JWT")
_KEPT = ("field", "consumer_not_seen", "table", "type", "not_settled", "constant")
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_SPACE = " \t\r\n"


def _words(text: str) -> list[str]:
    return "".join(c if c in _WORD else " " for c in text).split()


def _parts(f: _File, opener: int) -> list[tuple[int, int]]:
    """What the commas between these brackets part."""
    end, out, start, i = f.closer(opener), [], opener + 1, opener + 1
    while i < end:
        c = f.bare[i]
        if c in "([{":
            i = f.closer(i)
        elif c == ",":
            out.append((start, i))
            start = i + 1
        i += 1
    return [*out, (start, end)] if f.bare[opener + 1:end].strip(_SPACE) else []


def _parent(f: _File, at: int) -> str:
    """The class that the class around this place extends."""
    opener = f.opener(at)
    while opener >= 0:
        if f.bare[opener] == "{":
            head = f.bare[max(f.bare.rfind(c, 0, opener) for c in ";{}") + 1:opener].split("<")
            words = _words(" ".join([head[0], *(part.rpartition(">")[2] for part in head[1:])]))
            if "class" in words:
                return words[words.index("extends") + 1] if "extends" in words[:-1] else ""
        opener = f.opener(opener)
    return ""


def _reaches(f: _File, name: str, count: int, position: int) -> bool:
    """Whether the constructor of `name` with so many parameters gives this one to the JCA."""
    found = []
    for at in f.places(name):
        opener = at + len(name)
        while f.bare[opener:opener + 1] in _SPACE and opener < len(f.bare):
            opener += 1
        if f.bare[opener:opener + 1] != "(" or _words(f.bare[max(0, at - 40):at])[-1:] == ["new"]:
            continue
        given, end = _parts(f, opener), f.closer(opener) + 1
        body = f.bare.find("{", end)
        if len(given) == count and body >= 0 and not set(f.bare[end:body]) & set(";=("):
            found.append((given, body))
    if len(found) != 1:
        return False
    given, body = found[0]
    parameter = _words(f.bare[given[position][0]:given[position][1]])[-1:]
    if not parameter:
        return False
    inside = f.bare[body + 1:f.closer(body)]
    held = {name for statement in inside.split(";") if statement.count("=") == 1 for left, _, right in [statement.partition("=")]
            if _words(right) == parameter for name in _words(left)[-1:]}
    return any(_given_to_jca(f, name, (body, f.closer(body)) if name in parameter and name not in held else (0, len(f.bare)))
               for name in {*held, *parameter})


def _given_to_jca(f: _File, name: str, where: tuple[int, int]) -> bool:
    for at in f.places(name):
        opener = f.opener(at)
        if not where[0] <= at < where[1] or opener < 0 or f.bare[opener] != "(" or not f.bare[:opener].rstrip(_SPACE).endswith("getInstance"):
            continue
        if _words(f.bare[opener + 1:at + len(name)]) in ([name], ["this", name]) \
                and _words(f.bare[max(0, opener - 80):opener])[-2:-1] and _words(f.bare[max(0, opener - 80):opener])[-2] in _JCA:
            return True
    return False


def _handed_on(f: _File, line: int, takes: tuple[str, ...]) -> bool:
    """Whether the name this line gives its value to stands in the brackets of such a call, or in a list there."""
    start, end = f.span(line)
    left, sign, _ = f.bare[start:end].partition("=")
    name = _words(left.partition(":")[0])[-1:]
    if not sign or not name:
        return False
    for at in [*f.places(name[0]), *(f.places(name[0][1:]) if name[0][0] == "$" else ())]:     # $alg, and $this->alg
        opener = f.opener(at)
        if opener >= 0 and f.bare[opener] == "[":
            opener = f.opener(opener)
        if not start <= at < end and opener >= 0 and f.bare[opener] == "(" and f.bare[:opener].rstrip(_SPACE)[-1:] in _WORD \
                and _words(f.bare[max(0, opener - 40):opener])[-1:][0] in takes:
            return True
    return False


def label(evidence: dict[str, list[dict[str, Any]]], files_read: list[str], lines_of: Callable[[str], list[str] | None]) -> None:
    files: dict[str, _File | None] = {}

    def read(path: str) -> _File | None:
        if path not in files:
            lines = lines_of(path)
            files[path] = _File("\n".join(lines), pathname.suffix(path).lower()) if lines is not None else None
        return files[path]

    for row in evidence.get("source_code") or ():
        ext = pathname.suffix(str(row.get("path"))).lower()
        if row.get("use") == "use" or row.get("evidence_kind") in ("comment", "ban") or row.get("banned") or row.get("build_state") == "off" or ext != ".py" and ext not in _TOKENS_TAKE or not isinstance(row.get("line"), int):
            continue
        f, line = read(row["path"]), row["line"] - 1
        if f is None or not 0 <= line < len(f.starts) or f.span(line)[1] - f.span(line)[0] > _LONGEST_LINE:
            continue
        if ext == ".py":
            text = f.text[f.span(line)[0]:f.span(line)[1]].partition(":")[0]
            if row.get("use_reason") in _KEPT and "ALGORITHM" in text and "JWT" in f.bare and _table(f, f.span(line)[0]) in _SETTINGS:
                row["use"], row["use_reason"] = "use", "setting"
            continue
        needs, takes = _TOKENS_TAKE[ext]
        if row.get("use_reason") in _KEPT and needs in f.text and _handed_on(f, line, takes):
            row["use"], row["use_reason"] = "use", "constant_of_an_operation"
            continue
        start, end = f.span(line)
        for a, b in f.strings_from(start, end) if ext == ".java" and row["use"] == "not_established" else ():
            opener = f.opener(a)
            if opener < 0 or f.bare[opener] != "(" or _words(f.bare[max(0, opener - 40):opener])[-1:] != ["super"]:
                continue
            parent = _parent(f, opener)
            above = [p for p in files_read if parent and (p == parent + ".java" or p.endswith("/" + parent + ".java"))]
            given = _parts(f, opener)
            position = next((i for i, (x, y) in enumerate(given) if f.bare[x:y].strip(_SPACE + '"') == "" and x <= a and b <= y), -1)
            if len(above) == 1 and position >= 0 and (of := read(above[0])) is not None and _reaches(of, parent, len(given), position):
                row["use"], row["use_reason"] = "use", "argument_of_an_operation"
