"""Calls that work with a key where the key decides the algorithm, and documented calls of a known family (W18).

`openssl_sign($d, $s, $key, OPENSSL_ALGO_SHA256)` signs, and names a hash and no family; `tls.LoadX509KeyPair`
loads a private key of whatever type the file holds. Such a call is a row of jcachoice's NOT_SETTLED, as a JCA
call without a settled algorithm is; its description says what the call does, loading apart from signing. Where
the documentation, a constant in the brackets or the one type the file names settles the family, the row has it.
The calls are in data/key_calls.json, with the pages they come from; the Rust twin (keyuse.rs) reads the same bytes.

A row that already stands on the call keeps its family: the call it is of is documented, so its description says
so (DOCUMENTED) and notuse calls it a use. A definition, a prototype, a string and a comment are no call, and a
method counts only on a name the file binds to a key.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import literals
from .jcachoice import NOT_SETTLED

TABLE = json.loads((Path(__file__).with_name("data") / "key_calls.json").read_text(encoding="utf-8"))
DOCUMENTED = " (a documented call with a key)"          # what notuse.py knows such a call by
SETTING = " (a documented setting for a private key)"
_LONGEST = 4000
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_PUBLIC_KEY = frozenset(TABLE["public_key"]) | {NOT_SETTLED, "public-key signature, key family not settled by the file"}
_BY_SUFFIX = {s: language for language in TABLE["languages"] for s in language["suffixes"]}
_CALLS = ("call", "registry_name")
_WORDS_BEFORE_A_CALL = frozenset("""return else case await throw not and or in if yield do go defer new try echo print unless while until when
then endif assert elif match is unsafe co_return co_await""".split())
# Languages whose statements end with the line: a word on the line above is no type of what follows.
_NEW_LINE_ENDS = frozenset((".go", ".py", ".rb", ".rake", ".swift", ".kt", ".kts", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"))
_SETTING = re.compile(r"^[ \t]*(" + "|".join(s["key"] for s in TABLE["settings"]) + r")[ \t]*(?:=[ \t]*|[ \t])[\"']?[^\s\"';#=]")


@lru_cache(maxsize=4096)
def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def blanked(text: str, marks: str, triple: bool, characters: bool) -> tuple[str, str]:
    """The text without its comments, and without what its strings say either; every character keeps its place."""
    code, words = list(text), list(text)
    i, n = 0, len(text)

    def blank(into: list[str], a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if text[k] != "\n":
                into[k] = " "

    while i < n:
        c = text[i]
        if c == "#" and "#" in marks and text[i + 1:i + 2] != "[" or c == "/" and "/" in marks and text[i + 1:i + 2] == "/":
            end = text.find("\n", i)
            end = n if end < 0 else end
        elif c == "/" and "/" in marks and text[i + 1:i + 2] == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
        elif c in "\"'`":
            if characters and c == "'" and not (text[i + 1:i + 2] == "\\" or text[i + 2:i + 3] == "'"):
                i += 1                                  # a lifetime, or a digit's separator
                continue
            close = c * 3 if triple and text[i:i + 3] == c * 3 else c
            j = i + len(close)
            while j < n and not text.startswith(close, j) and (len(close) == 3 or c == "`" or text[j] != "\n"):
                j += 2 if text[j] == "\\" else 1
            blank(code, i + len(close), j)
            i = min(n, j + len(close)) if j < n and text[j] != "\n" or len(close) == 3 else j
            continue
        else:
            i += 1
            continue
        blank(code, i, end)
        blank(words, i, end)
        i = end
    return "".join(code), "".join(words)


def texts(lines: list[str], ext: str, language: dict[str, Any]) -> tuple[str, str]:
    """`blanked` of a file, in ASCII; where `literals.py` knows the language, its literals are the ones read there."""
    text = re.sub(r"[^\x00-\x7f]", "?", "\n".join(lines))
    if ext != ".py" and literals.knows(ext):
        return literals.views(text, ext)
    return blanked(text, language["comment"], ext in (".py", ".swift", ".kt", ".kts"), language["name"] in ("C", "Rust", "Java", "C#", "Swift"))


def _closer(code: str, opener: int) -> int:
    """The position of the bracket that closes this one, _LONGEST characters away at most; else the end of the line."""
    depth = 0
    for i in range(opener, min(len(code), opener + _LONGEST)):
        if code[i] in "([{":
            depth += 1
        elif code[i] in ")]}":
            depth -= 1
            if not depth:
                return i
    end = code.find("\n", opener)
    return len(code) if end < 0 else end


def _arguments(code: str, a: int, b: int) -> int:
    """How many arguments stand between two positions."""
    depth, count = 0, 0
    given = False
    for c in code[a:b]:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and not depth:
            count += given
            given = False
        elif c not in " \t\r\n":
            given = True
    return count + given


def _defines(code: str, start: int, closer: int, ext: str) -> bool:
    """Whether the name is being defined or declared here, not called."""
    after = closer + 1
    while after < len(code) and code[after] in " \t\r\n":
        after += 1
    if code[after:after + 1] == "{" and ext not in (".go", ".swift", ".rs", ".rb", ".rake"):
        return True
    if code[start:start + 1] == ".":
        return False
    i = start
    while i and code[i - 1] in " \t*&":
        i -= 1
    if i and code[i - 1] == "\n" and ext not in _NEW_LINE_ENDS:
        back = i - 1
        while back and code[back - 1] in " \t\r\n":
            back -= 1
        line = code[code.rfind("\n", 0, back) + 1:back]
        if line.lstrip(" \t")[:1] == "#":
            return False
        i = back
    end = i
    while i and code[i - 1] in _WORD:
        i -= 1
    word = code[i:end]
    if word.lower() == "php" and code[max(0, i - 2):i] == "<?":
        return False                                    # <?php openssl_sign(...): the opening tag
    return bool(word) and not word[0].isdigit() and word not in _WORDS_BEFORE_A_CALL


def _names(clause: str) -> dict[str, str]:
    """`a, b: c, utils: { d }`, `a, b as c` -> {bound name: exported name}."""
    out = {}
    for part in _rx(r"(\w+)\s*:\s*\{").sub("", clause).replace("{", "").replace("}", "").split(","):
        m = _rx(r"\s*(?:type\s+)?([\w$]+)(?:\s*:\s*|\s+as\s+)?([\w$]+)?\s*(?:=[^,]*)?$").match(part)
        if m:
            out[m.group(2) or m.group(1)] = m.group(1)
    return out


def _bound(entry: dict[str, Any], words: str, ext: str) -> str | None:
    """The pattern of a call of the entry's functions, under the names this file binds the module to."""
    module, names, space = entry["from"], entry["names"], entry.get("space")
    aliases, own = set(), set()
    wanted = names.split("|")
    if ext == ".go":
        for m in _rx(r'(?m)^[ \t]*(?:import[ \t]+)?(?:([\w.]+)[ \t]+)?"(' + module + r')"').finditer(words):
            last = [p for p in m.group(2).split("/") if not _rx(r"v\d+\Z").match(p)][-1]
            alias = m.group(1) or last
            if alias not in ("_", "."):
                aliases.add(re.escape(alias))
    elif ext == ".rs":
        aliases.add(module)
        for m in _rx(rf"\buse\s+(?:{module})\s+as\s+(\w+)\s*;").finditer(words):
            aliases.add(m.group(1))
        for m in _rx(rf"\buse\s+(?:{module})::([^;]*);").finditer(words):
            for bound, name in _names(m.group(1).rpartition("::")[2] if "{" not in m.group(1) else m.group(1)).items():
                for whole in names.split("|"):
                    if whole == name:
                        own.add(bound)
                    elif whole.startswith(name + "::"):
                        own.add(bound + whole[len(name):])
        if not _rx(rf"\b(?:{module})\b").search(words):
            return None
        return rf"(?<![\w.:])(?:(?:{'|'.join(sorted(aliases))})::(?:{names}){''.join('|' + o for o in sorted(own))})\s*\("
    else:
        q = r"[\"'](?:" + module + r")[\"']"
        for m in _rx(rf"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*{q}\s*\)|"
                     rf"\bimport\s+(?:[\w$]+\s*,\s*)?(?:\*\s*as\s+)?([\w$]+)(?:\s*,\s*\{{[^}}]*\}})?\s+from\s+{q}").finditer(words):
            aliases.add(re.escape(m.group(1) or m.group(2)))
        for m in _rx(rf"\b(?:const|let|var)\s*(\{{[^=;]*\}})\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*{q}\s*\)|"
                     rf"\bimport\s+(?:[\w$]+\s*,\s*)?(\{{[^}}]*\}})\s+from\s+{q}").finditer(words):
            for bound, name in _names(m.group(1) or m.group(2)).items():
                if space and name == space:
                    own.add(re.escape(bound) + rf"\s*\.\s*(?:{names})")
                elif name and name in wanted:
                    own.add(re.escape(bound))
    ways = [rf"(?:{'|'.join(sorted(aliases))})" + (rf"\s*\.\s*{space}" if space else "") + rf"\s*\.\s*(?:{names})"] if aliases else []
    if aliases and names.startswith("|"):
        ways.append(rf"(?:{'|'.join(sorted(aliases))})")
    ways += sorted(own)
    return rf"(?<![\w$.])(?:{'|'.join(ways)})\s*(?:<[^>()]*>\s*)?\(" if ways else None


def _receivers(entry: dict[str, Any], code: str) -> str | None:
    """The pattern of a call of the entry's methods on a name that a typed declaration or an assignment binds."""
    names = {m.group(1) for m in _rx(entry["typed"]).finditer(code)} if "typed" in entry else set()
    for m in _rx(entry["assigned"]).finditer(code):
        head = code[max(code.rfind("\n", 0, m.start()), code.rfind(";", 0, m.start()), code.rfind("{", 0, m.start())) + 1:m.start()]
        given = _rx(r"(?:^|[\s(@.])([A-Za-z_$][\w$]*)(?:\s*,\s*[\w$]+)*\s*(?::[^=]*)?:?=(?![=>~])").search(head)
        if given and "(" not in head[given.end():]:
            names.add(given.group(1))
    names -= {"_", "err"}
    return (rf"(?<![\w$])(?:{'|'.join(re.escape(n) for n in sorted(names))})\s*!?\??\.\s*(?:{entry['methods']})\s*\(" if names else None)


def _family(entry: dict[str, Any], given: str, count: int, code: str) -> str | None:
    if "family" in entry:
        return entry["family"]
    for pattern, family in entry.get("beside", ()):
        if _rx(pattern).search(given):
            return family
    if "fewer" in entry and count < entry["fewer"][0]:
        return entry["fewer"][1]
    named = {family for pattern, family in entry.get("file", ()) if _rx(pattern).search(code)}
    return named.pop() if len(named) == 1 else None


def calls(findings: list[dict[str, Any]], lines: list[str], rel_path: str, ext: str, in_test_code) -> list[dict[str, Any]]:
    """The rows of the documented calls that have none; `findings`, the rows already made, are told where they stand on one."""
    language = _BY_SUFFIX.get(ext)
    if language is None or not any(h in line for line in lines for h in language["hints"]) or rel_path.endswith((".d.ts", ".d.mts", ".d.cts")):
        return []
    # One ASCII character for each character: the Rust twin counts bytes.
    code, words = texts(lines, ext, language)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)
    on_line: dict[int, list[dict[str, Any]]] = {}
    for f in findings:
        on_line.setdefault(f["line"], []).append(f)
    out: list[dict[str, Any]] = []
    for entry in language["calls"]:
        if "needs" in entry and not _rx(entry["needs"]).search(words) or "unless" in entry and _rx(entry["unless"]).search(words):
            continue
        pattern = entry.get("call") or (_bound(entry, words, ext) if "from" in entry else _receivers(entry, code))
        if not pattern:
            continue
        line = 0
        # What an `args` pattern of the table looks at stands in a string: it is asked of `words`, the call of `code`.
        for m in _rx(pattern).finditer(code):
            opener = m.end() - 1
            has_brackets = code[opener:opener + 1] == "("
            closer = _closer(code, opener) if has_brackets else (code + "\n").index("\n", m.end())
            given = words[m.end():closer]
            if _defines(code, m.start(), closer, ext) or "args" in entry and not _rx(entry["args"]).search(given) or (
                    "not_args" in entry and _rx(entry["not_args"]).search(given)):
                continue
            while starts[line + 1] <= m.start():
                line += 1
            last = line
            while starts[last + 1] <= min(closer, len(code) - 1):
                last += 1
            held = [f for n in range(line + 1, last + 2) for f in on_line.get(n, ())
                    if f["algorithm"] in _PUBLIC_KEY and f.get("evidence_kind") in _CALLS]
            family = _family(entry, given, _arguments(code, m.end(), closer), code)
            takes = entry.get("takes", (family,) if family else ())
            told = [f for f in held if f["algorithm"] in takes or entry.get("with_args") and f["algorithm"] != NOT_SETTLED]
            for f in told:
                if DOCUMENTED not in f["description"]:
                    f["description"] += DOCUMENTED
            if told or held and not family and not entry.get("beside_others"):
                continue
            name = " ".join(code[m.start():m.end()].split()).rstrip("( ").lstrip(".\\ ")
            item = {"path": rel_path, "line": line + 1, "algorithm": family or NOT_SETTLED,
                    "description": f"{name} {entry['does']}" + ("" if family else "; the algorithm is the key's, not established") + DOCUMENTED,
                    "excerpt": lines[line].strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)}
            out.append(item)
            on_line.setdefault(line + 1, []).append(item)
    return sorted(out, key=lambda f: f["line"])


def settled(findings: list[dict[str, Any]], more: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings without the calls `more` gives a family to: `SSL_CTX_set1_groups(ctx, nids, 2)`, once the array is read."""
    known = {(f["path"], f["line"]) for f in more if f["algorithm"] in _PUBLIC_KEY and f["algorithm"] != NOT_SETTLED}
    return [f for f in findings if f["algorithm"] != NOT_SETTLED or (f["path"], f["line"]) not in known or DOCUMENTED not in f["description"]]


def settings(findings: list[dict[str, Any]], lines: list[str], rel_path: str, in_test_code) -> list[dict[str, Any]]:
    """The rows of a server's settings that name its private key's file."""
    held = {f["line"] for f in findings if f["algorithm"] in _PUBLIC_KEY and f.get("evidence_kind") not in ("comment", "ban", "identifier")}
    out = []
    for n, line in enumerate(lines, 1):
        m = _SETTING.match(line) if "ey" in line and n not in held else None
        if m:
            out.append({"path": rel_path, "line": n, "algorithm": NOT_SETTLED,
                        "description": f"{m.group(1)} names the private key of a TLS server or client; the algorithm is the key's, not established" + SETTING,
                        "excerpt": line.strip()[:200], "evidence_kind": "declaration", "in_test_code": in_test_code(rel_path)})
    return out
