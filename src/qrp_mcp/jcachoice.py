"""A JCA getInstance call whose algorithm the file does not settle (row 1025).

`KeyPairGenerator.getInstance(LABELS[i])` with `LABELS = {"RSA", "EC"}` generates a key pair of one
of the two, and gave no row at all. KeyPairGenerator, KeyFactory, KeyAgreement and Signature are
public-key classes whatever the name (Java Security Standard Algorithm Names), so the call is a row
of NOT_SETTLED -- the classifier reads it as `unknown`, no family is picked -- with the names the
file shows it can take in `possible_algorithms`, where it shows any. A Cipher is mostly symmetric:
it has a row only where one of its visible names is a family the scan reports.

The names come from what the argument is bound to in the same file: the variable's or constant's
initialiser (an array, List.of, a ternary) and later assignments, the collection a for loop walks,
or the literals a method's callers pass. Another file's values are not read. A call on a line that
already has a row, and a name read from the environment or a property (chosen_outside_files), are
left alone.
"""

from __future__ import annotations

import re
from typing import Any

NOT_SETTLED = "public-key algorithm not settled by the file"
# The rows of a public-key operation whose algorithm no file names (unnamed.py); the second is libcalls' PK_NOT_NAMED.
UNNAMED = frozenset({NOT_SETTLED, "public-key signature, key family not settled by the file"})
_EXT = {".java", ".kt", ".kts"}
_CALL = re.compile(r"\b(KeyPairGenerator|KeyFactory|KeyAgreement|Signature|Cipher)\s*\.\s*getInstance\s*\(")
_LITERAL = re.compile(r'"([^"\\\n]*)"')
_NAME = re.compile(r"^(?:this\.)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]|\.get\([^()]*\))?$")
_OUTSIDE = re.compile(r"\bgetenv\b|\bgetProperty\b")
# `SHA256withRSA`, `DESede/CBC/PKCS5Padding`
_WITH = re.compile(r"^[A-Za-z0-9-]+with[A-Za-z0-9-]+(?:andMGF1)?$|^[A-Za-z0-9_-]+/[A-Za-z0-9_]+/[A-Za-z0-9_-]+$", re.IGNORECASE)
_DOES = {"KeyPairGenerator": "generates a key pair", "KeyFactory": "reads a key", "KeyAgreement": "agrees on a key",
         "Signature": "signs or verifies", "Cipher": "encrypts or decrypts"}


def _without_comments(text: str) -> str:
    """The text with comments blanked, strings and line ends kept."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join("\n" if ch == "\n" else " " for ch in text[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _expression(text: str, start: int, ends: str) -> str:
    """From `start` to the first of `ends` outside brackets and strings, 4000 characters at most."""
    depth, i, stop = 0, start, min(len(text), start + 4000)
    while i < stop:
        c = text[i]
        if c == '"':
            i += 1
            while i < stop and text[i] != '"' and text[i] != "\n":
                i += 2 if text[i] == "\\" else 1
        elif depth == 0 and c in ends:
            break
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        i += 1
    return text[start:min(i, stop)].strip()


def _values(expression: str, text: str, at: int, ends: str, depth: int = 0) -> list[str]:
    """The algorithm names an expression shows, in the order they stand; "" for one read outside
    the files."""
    from .indirection import _is_algorithm_name
    if _OUTSIDE.search(expression):
        return [""]
    shown = [v for v in _LITERAL.findall(expression) if _WITH.match(v) or _is_algorithm_name(v)]
    named = _NAME.match(expression)
    if shown or not named or depth > 3:
        return shown
    name = re.escape(named.group(1))
    bound: list[tuple[int, str]] = []       # (position, expression) where the name is declared
    for m in re.finditer(rf"[\w>\]?]\s+{name}\s*(?:\[\s*\]\s*)?(?::\s*[\w<>?]+\s*)?=(?!=)", text):
        bound.append((m.end(), _expression(text, m.end(), ends)))
    for m in re.finditer(rf"\bfor\s*\(\s*(?:final\s+)?(?:[\w<>]+\s+)?{name}\s*(?::|\bin\b)", text):
        bound.append((m.end(), _expression(text, m.end(), "")))
    for m in re.finditer(rf"\b(\w+)\s*\(([^()]*(?:\bString\s+{name}\b|\b{name}\s*:\s*String\b)[^()]*)\)", text):
        if m.group(1) in ("for", "if", "while", "switch", "catch", "try"):
            continue
        params = [re.search(rf"\b{name}\b", p) is not None for p in m.group(2).split(",")]
        passed = []
        for call in re.finditer(rf"(?<!\w){re.escape(m.group(1))}\s*\(([^()]*)\)", text):
            args = call.group(1).split(",")
            if call.start() != m.start() and params.index(True) < len(args):
                passed.append(args[params.index(True)].strip())
        bound.append((m.end(), ", ".join(passed) if all(_LITERAL.fullmatch(a) for a in passed) else ""))
    before = [b for b in bound if b[0] < at]
    chosen = [max(before)] if before else bound[:1]
    if chosen:
        for m in re.finditer(rf"(?:^|[;{{}})]|\bthis\.)\s*{name}\s*=(?!=)", text, re.MULTILINE):
            if m.end() < at and m.end() > chosen[0][0]:
                chosen.append((m.end(), _expression(text, m.end(), ends)))
    out: list[str] = []
    for position, rhs in chosen:
        out += [v for v in _values(rhs, text, min(position, at), ends, depth + 1) if v not in out]
    return out


def calls(findings: list[dict[str, Any]], lines: list[str], rel_path: str, ext: str,
          in_test_code) -> list[dict[str, Any]]:
    """The rows of the calls the file does not settle; `findings` are the rows already made."""
    from .detectors import _JCA_NAME_FAMILY
    if ext not in _EXT or not any("getInstance" in line for line in lines):
        return []
    text = _without_comments("\n".join(lines))
    ends = ";" if ext == ".java" else ";\n"
    held = {f["line"] for f in findings if f.get("evidence_kind") != "comment"}
    out = []
    for m in _CALL.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        argument = _expression(text, m.end(), ",")
        # The argument may stand on the next line, and its row with it.
        last = text.count("\n", 0, text.index(argument, m.end()) + len(argument)) + 1
        if not held.isdisjoint(range(line, last + 1)) or not argument or not _LITERAL.sub("", argument).strip(" +\n\t"):
            continue
        possible = _values(argument, text, m.start(), ends)
        if "" in possible:
            continue
        kind = m.group(1)
        if kind == "Cipher" and not any(_JCA_NAME_FAMILY.get(v.split("/")[0].upper()) for v in possible):
            continue
        held.add(line)
        which = (f"one of {', '.join(possible)} in this file; which one is not established" if len(possible) > 1
                 else f"{possible[0]} in this file, or another; not established" if possible
                 else "not established")
        item = {"path": rel_path, "line": line, "algorithm": NOT_SETTLED,
                "description": f"{kind}.getInstance {_DOES[kind]}; the algorithm is {which}",
                "excerpt": lines[line - 1].strip()[:200], "evidence_kind": "call",
                "in_test_code": in_test_code(rel_path)}
        if possible:
            item["possible_algorithms"] = possible
        out.append(item)
    return out
