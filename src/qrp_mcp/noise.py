"""A Noise protocol name handed to a call is a key establishment with X25519 or X448 (W25).

The Noise Protocol Framework, revision 34, section 8 (https://noiseprotocol.org/noise.html): "Noise_" and four sections
joined by underscores -- the handshake pattern with its modifiers, the DH functions, the cipher functions, the hash
functions -- 255 bytes at most: `Noise_XXfallback+psk0_25519_AESGCM_SHA256`. The DH section `25519` is X25519 and `448` is
X448 (section 12). The name must be the whole string, and stand in the brackets of a call, be asked for a value itself
(`"Noise_...".parse()`), or be bound to a name that this file hands on so. Printing, logging, raising, testing and comparing are
no handshake; neither is a comment or a sentence. A DH section with several names (`25519+Kyber1024`) or another curve has no
row: what it would be is not in the specification.

No regular expression: the Rust twin (crates/qrpscan/src/noise.rs) reads the same bytes."""

from __future__ import annotations

import re
from typing import Any

from .keyuse import _BY_SUFFIX, _WORD, _closer, _defines, blanked

CALLED = " (a Noise protocol name handed to a call)"            # what notuse.py knows such a row by
_DH = {"25519": "X25519", "448": "X448"}
_UPPER, _LOWER, _DIGIT = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"
_BACK = 2000
_ASKED = ".parse"
# The words of a call that takes a name and makes no handshake of it.
_TELLS = frozenset("""print println eprintln eprint printf fprintf sprintf snprintf format fmt puts echo write writeln log logf logger warn warning
error errorf err info debug debugf trace fatal fatalf panic raise throw exception bail expect assert equal equals eq is ne compare strcmp strncmp
strcasecmp memcmp cmp starts startswith ends endswith contains includes index indexof match matches test describe it bench should to be console
message msg text label title help describes""".split())
_NO_CALL = frozenset("if while for switch match return catch case when and or not in sizeof typeof".split())


def family(name: str) -> str | None:
    """X25519 or X448 where the text is a whole protocol name with that one DH function."""
    parts = name.split("_")
    if len(name) > 255 or len(parts) != 5 or parts[0] != "Noise" or parts[2] not in _DH:
        return None
    pattern = parts[1]
    base = len(pattern) - len(pattern.lstrip(_UPPER + _DIGIT))
    modifiers = pattern[base:].split("+") if pattern[base:] else []
    if not base or pattern[0] not in _UPPER or not all(m and m[0] in _LOWER and not m.strip(_LOWER + _DIGIT) for m in modifiers):
        return None
    allowed = _UPPER + _LOWER + _DIGIT + "/+"
    return _DH[parts[2]] if all(p and not p.strip(allowed) for p in parts[3:]) else None


def _tells(name: str) -> bool:
    from .offers import _parts                          # detectors imports this module
    return not _TELLS.isdisjoint(_parts(name))


def _callee(code: str, opener: int) -> tuple[str, int]:
    """The name before a bracket and where it starts; a macro's `!` and a generic's `<...>` are passed over."""
    i = opener
    while i and code[i - 1] in " \t!":
        i -= 1
    if i and code[i - 1] == ">":
        depth = 0
        while i and opener - i < 200:
            i -= 1
            depth += (code[i] == ">") - (code[i] == "<")
            if not depth:
                break
        while i and code[i - 1] in " \t:":
            i -= 1
    end = i
    while i and code[i - 1] in _WORD:
        i -= 1
    return code[i:end], i


def _handed(code: str, start: int, end: int, ext: str) -> bool:
    """Whether what stands from `start` to `end` is handed to a call that could make a handshake."""
    asked = code.startswith(_ASKED, end) and code[end + len(_ASKED):end + len(_ASKED) + 1] in ("(", ":")
    depth, i = 0, start
    while i and start - i < _BACK:
        i -= 1
        c = code[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth:
                depth -= 1
                continue
            if c == "[":
                continue
            if c == "{":
                break
            name, at = _callee(code, i)
            if not name:
                continue                                # brackets around a value
            if name in _NO_CALL:
                break
            if _tells(name) or _defines(code, at, _closer(code, i), ext):
                return False
            # `log.info(x)` and `console.log(x)`: the owner tells too.
            owner = _callee(code, at - 1)[0] if at and code[at - 1] == "." else ""
            return not _tells(owner)
        elif c == ";" and not depth:
            break
    return asked


def _bound(code: str, start: int) -> str | None:
    """The name a statement binds to what starts here: `const P: &str = "..."`, `P = "..."`, `#define P "..."`."""
    head = code[code.rfind("\n", 0, start) + 1:start].rstrip(" \t&*")
    if head.lstrip(" \t").startswith("#define") or head.lstrip(" \t").startswith("# define"):
        words = head.split()
        return words[-1] if len(words) > 1 and not set(words[-1]) - _WORD else None
    if not head.endswith("=") or head[-2:-1] in ("=", "!", "<", ">", "+"):
        return None
    left = head[:-1].rstrip(" \t:").split(":")[0].split("=")[0].rstrip()
    i = len(left)
    while i and left[i - 1] in _WORD:
        i -= 1
    name = left[i:]
    return name if name and "(" not in left[:i] and name[0] not in _DIGIT else None


def calls(findings: list[dict[str, Any]], lines: list[str], rel_path: str, ext: str, in_test_code) -> list[dict[str, Any]]:
    """A row for each line whose protocol name is handed to a call; `findings` are the rows already made."""
    language = _BY_SUFFIX.get(ext)
    if language is None or not any("Noise_" in line for line in lines):
        return []
    code, words = blanked(re.sub(r"[^\x00-\x7f]", "?", "\n".join(lines)), language["comment"], ext in (".py", ".swift", ".kt", ".kts"),
                          language["name"] in ("C", "Rust", "Java", "C#", "Swift"))
    held = {(f["line"], f["algorithm"]) for f in findings if f.get("evidence_kind") not in _NOT_ROWS}
    out: list[dict[str, Any]] = []
    at = words.find("Noise_")
    while at >= 0:
        end = at
        while end < len(words) and (words[end] in _WORD or words[end] in "+/"):
            end += 1
        name, quote = words[at:end], words[at - 1:at]
        found = family(name) if quote and quote in "\"'`" and words[end:end + 1] == quote else None
        if found:
            start = at - 1
            while start and code[start - 1] in "bBr#" and code[start - 2:start - 1] not in _WORD | {""}:       # b"...", r"..."
                start -= 1
            handed = _handed(code, start, end + 1, ext)
            if not handed and (bound := _bound(code, start)):
                handed = _handed_on(code, bound, end, ext)
            line = words.count("\n", 0, at) + 1
            if handed and (line, found) not in held:
                held.add((line, found))
                out.append({"path": rel_path, "line": line, "algorithm": found,
                            "description": f"{found} is the key agreement of {name}" + CALLED,
                            "excerpt": lines[line - 1].strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)})
        at = words.find("Noise_", max(end, at + 1))
    return out


_NOT_ROWS = ("comment", "ban", "identifier")


def _handed_on(code: str, name: str, after: int, ext: str) -> bool:
    """Whether a word of the code that is this name, after its binding, is handed to a call."""
    i = code.find(name, after)
    while i >= 0:
        j = i + len(name)
        if code[i - 1:i] not in _WORD and code[j:j + 1] not in _WORD and _handed(code, i, j, ext):
            return True
        i = code.find(name, j)
    return False
