"""Library calls hidden by a language's own spelling: Perl's Digest::*, Crypt::OpenSSL::RSA and
Crypt::PK::*, Swift's CryptoKit (S4, 0.63.0). `md5_hex($x)` after `use Digest::MD5 qw(md5_hex)`,
`Digest::SHA->new(1)`, `$pk->generate_key(128)` and `Insecure.MD5.hash(data:)` name a family the
pattern table does not see, or sees and cannot tell from a word.

The libraries are in one table, data/filecalls.json, which crates/qrpscan/src/filecalls.rs reads
too; that file is this one again, function by function."""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path
from typing import Any

from . import registry
from .literals import quiet

CALLED = " called through "        # what notuse.py knows a proven call by
_RECEIVER = r"\$\w+(?:\s*->\s*\{\s*[\"']?\w+[\"']?\s*\})?"


@cache
def _languages() -> dict[str, dict[str, Any]]:
    table = json.loads((Path(__file__).parent / "data" / "filecalls.json").read_text(encoding="utf-8"))
    return {suffix: lang for lang in table["languages"] for suffix in lang["suffixes"]}


@cache
def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _lexed(line: str, comment: str) -> tuple[str, list[tuple[int, int]]]:
    """The line without its comment, and where its strings stand."""
    strings, i = [], 0
    while i < len(line):
        c = line[i]
        if line.startswith(comment, i) and (comment != "#" or i == 0 or line[i - 1] in " \t;})"):
            return line[:i], strings
        if c in "\"'" and not (c == "'" and i and (line[i - 1].isalnum() or line[i - 1] in "_&$")):
            j = i + 1
            while j < len(line) and line[j] != c:
                j += 2 if line[j] == "\\" else 1
            if j < len(line):
                strings.append((i, j + 1))
                i = j
        i += 1
    return line, strings


def _code_lines(lines: list[str], lang: dict[str, Any]) -> list[tuple[str, list[tuple[int, int]]]]:
    """Each line's code; documentation (POD, what follows __END__) and block comments are empty."""
    out: list[tuple[str, list[tuple[int, int]]]] = []
    perl, inside = lang["comment"] == "#", False
    for line in lines if perl else quiet(lines, ".swift"):
        if perl:
            if line.startswith(("__END__", "__DATA__")):
                break
            if inside or re.match(r"=[A-Za-z]", line):
                inside = not line.startswith("=cut")
                out.append(("", []))
                continue
        elif inside or line.lstrip().startswith("/*"):
            inside = "*/" not in line
            out.append(("", []))
            continue
        out.append(_lexed(line, lang["comment"]))
    return out + [("", [])] * (len(lines) - len(out))


def _statement(code: list[tuple[str, list[tuple[int, int]]]], at: int) -> str:
    text = ""
    for line, _ in code[at:at + 20]:
        text += line + " "
        if ";" in line:
            break
    return text.split(";", 1)[0]


def _imports_to(code: list[tuple[str, list[tuple[int, int]]]]) -> dict[int, int]:
    """Where the `use Module qw(...);` of a line ends: the names in it are imported, not called."""
    out: dict[int, int] = {}
    for n, (line, _) in enumerate(code):
        if _rx(r"\s*(?:use|no)\s+(?!constant\b)[A-Za-z]").match(line):
            for at in range(n, min(n + 20, len(code))):
                end = code[at][0].find(";")
                out[at] = end if end >= 0 else len(code[at][0])
                if end >= 0:
                    break
    return out


def _number(word: str, text: str) -> int | None:
    """A number, or the one number the file gives this name."""
    from .detectors import fold_sizes
    word = fold_sizes(word.strip(), every=True)
    if word.isdecimal() and word.isascii() and len(word) < 7:
        return int(word)
    if re.fullmatch(r"\$\w+", word):
        given = re.findall(re.escape(word) + r"\s*=(?![=~>])\s*([^;]*);", text)
    elif re.fullmatch(r"[A-Z]\w*", word):
        given = re.findall(rf"\buse\s+constant\s+{word}\s*=>\s*([^;]*);", text)
    else:
        return None
    value = fold_sizes(given[0].strip(), every=True) if len(given) == 1 else ""
    return int(value) if value.isdecimal() and value.isascii() and len(value) < 7 else None


def _size(after: str, spec: dict[str, int], text: str) -> int | None:
    m = _rx(r"\s*\(([^()]*)").match(after)
    arguments = m.group(1).split(",") if m and m.group(1).strip() else []
    if not arguments:
        return spec.get("default")
    if spec["arg"] >= len(arguments):
        return None
    group = _rx(r"\s*[\"']ike(\d{3,5})[\"']\s*").fullmatch(arguments[spec["arg"]])   # Crypt::PK::DH: 'ike2048'
    value = int(group.group(1)) if group else (_number(arguments[spec["arg"]], text) or 0) * spec["unit"]
    return value if value in registry._SIZES else None


def calls(findings: list[dict[str, Any]], lines: list[str], rel_path: str, ext: str,
          in_test_code) -> list[dict[str, Any]]:
    lang = _languages().get(ext)
    if lang is None or not any(h in line for line in lines for h in lang["hint"]):
        return findings
    code = _code_lines(lines, lang)
    text = "\n".join(line for line, _ in code)
    imports_to = _imports_to(code)
    # (line, family) -> (the library, the size); an import only where nothing is called there.
    found: dict[tuple[int, str], tuple[str, int | None]] = {}
    imported: dict[tuple[int, str], str] = {}

    def in_code(n: int, at: int) -> bool:
        line, strings = code[n]
        return not any(a < at < b and lang["interpolates"] not in line[a:at] for a, b in strings)

    for lib in lang["libraries"]:
        family = lib["family"]
        module = lib.get("module") or lib.get("from")
        if "needs" in lib and not _rx(lib["needs"]).search(text):
            continue
        patterns = [(_rx(p), False) for p in lib.get("calls", ())]
        if module and module in text:
            names: set[str] = set()
            for n, (line, _) in enumerate(code):
                if _rx(rf"\s*use\s+{module}\b(?!::)").match(line):
                    names |= set(_rx(r"\w+").findall(_statement(code, n)))
                    if "module" in lib:
                        imported.setdefault((n, family), lib["what"])
            wanted = [f for f in lib.get("functions", "").split("|") if f in names]
            if wanted:
                patterns.append((_rx(rf"(?<![\w:$@%>\-&])(?<!sub )&?(?:{'|'.join(wanted)})\b(?=\s*[(\$@\"'&\w\\])(?!\s*(?:=>|x?=[^~=]))"), False))
        owner = lib.get("class") or lib.get("receiver")
        if owner:
            if owner not in text:
                continue
            made = rf"(?:(?<![\w:$]){owner}\s*->\s*(?:new\w*|generate_key)\b|\bnew\s+{owner}\b(?!::))"
            if "class" in lib:
                patterns.append((_rx(made), "size" in lib))
            held = {m.group(1) for line, _ in code for m in _rx(rf"({_RECEIVER})\s*=\s*{made}").finditer(line)}
            for name in sorted(held):
                patterns.append((_rx(rf"(?<![\w\\]){re.escape(name)}\s*->\s*(?:{lib['methods']})\b"), "size" in lib))
        for rx, sized in patterns:
            for n, (line, _) in enumerate(code):
                for m in rx.finditer(line):
                    if m.start() < imports_to.get(n, 0) or not in_code(n, m.start()):
                        continue
                    size = None
                    if sized:
                        at = line.find("generate_key", m.start())
                        size = _size(line[at + 12:], lib["size"], text) if at >= 0 else None
                    before = found.get((n, family))
                    if before is None:
                        found[(n, family)] = (lib["what"], size)
                    elif size and (before[1] is None or size < before[1]):
                        found[(n, family)] = (before[0], size)
    if not found and not imported:
        return findings
    held_rows: dict[tuple[int, str], dict[str, Any]] = {}
    for f in findings:
        held_rows.setdefault((f["line"] - 1, f["algorithm"]), f)
    added: list[dict[str, Any]] = []
    for (n, family), (what, size) in found.items():
        row = held_rows.get((n, family))
        if row is None:
            row = {"path": rel_path, "line": n + 1, "algorithm": family, "description": "",
                   "excerpt": lines[n].strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)}
            added.append(row)
        elif row.get("evidence_kind") == "ban":
            continue
        row["description"] = f"{family}{CALLED}{what}"
        row["evidence_kind"] = "call"
        row.pop("not_a_use_rule", None)
        if size and row.get("key_size") in (None, "undetermined"):
            row["key_size"] = size
    for (n, family), what in imported.items():
        if (n, family) not in found and (n, family) not in held_rows:
            added.append({"path": rel_path, "line": n + 1, "algorithm": family,
                          "description": f"{family} usage ({what}, which this file imports)",
                          "excerpt": lines[n].strip()[:200], "evidence_kind": "import",
                          "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings
