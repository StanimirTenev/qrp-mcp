"""A call written over several lines says what it says on one (row 1016).

The rules read a line at a time. `KeyPairGenerator.getInstance(` over `"RSA")` was joined for one
bare string under an open parenthesis (row 424, detectors._split_call_names); a name with its other
arguments, a size on the line below, a chain broken at its dots were not. Here every statement of a
file whose parentheses or dots run over up to _LONGEST lines is put on its first line, the others
left empty, and the file is read a second time. What that adds is kept: a row for a family no line of the
statement gave, and, where one row of it did, what the whole call says of it -- a use where the line
alone was a word, its size, curve, set, role. A longer statement (a block given to a call) is read
from its next line, so what is inside it is still joined.

Where a line of the statement says something the whole call does not (another size, another curve),
the rows stay as they were read, and a comment or a ban stays one. The twin is crates/qrpscan/src/statements.rs."""

from __future__ import annotations

import re
from typing import Any

from .literals import quiet

# Languages whose statements run on inside parentheses; and those that run on at a dot.

_PARENS = frozenset((".py", ".go", ".js", ".ts", ".java", ".rb", ".rake", ".php", ".c", ".cpp", ".cs", ".h", ".hpp", ".hh", ".cc",
                     ".cxx", ".ps1", ".psm1", ".sol", ".rs", ".vy", ".circom", ".kt", ".mjs", ".cjs", ".mts",
                     ".cts", ".tsx", ".jsx", ".swift", ".scala", ".vb", ".kts"))
_DOTS = frozenset((".java", ".kt", ".kts", ".scala", ".cs", ".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".tsx", ".jsx",
                   ".rs", ".rb", ".rake", ".php", ".swift", ".go"))
_HASH = frozenset((".py", ".rb", ".rake", ".vy", ".ps1", ".psm1"))
_LONGEST = 12
_HASHES = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`|#.*')
_SLASHES = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`|//.*|/\*.*?(?:\*/|$)')
_QUOTES = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')
_CONTINUES = re.compile(r"\s*(?:\?\.|&?\.|->)\s*[A-Za-z_]")
_GO_BLOCK = re.compile(r"\s*(?:import|const|var|type)\s*\(")   # declarations, each on a line of its own
# A function's definition or prototype: its parameters are names, and no call.
_DEFINES = re.compile(
    r"\s*(?:(?:pub|export|default|async|private|public|protected|static|internal|override|suspend|unsafe)(?:\([^()]*\))?\s+)*"
    r"(?:def|func|function|fn|fun|class|struct|interface|trait|enum|sub)\b"
    r"|\s*(?!(?:return|else|new|throw|await|yield|case|raise|in|not|and|or|go|defer|print|puts|assert|delete|echo|from|import|Dim|co_await)\b)"
    r"(?:[A-Za-z_][\w:<>,.\[\]]*[\s*&]+)+[A-Za-z_~][\w:~]*\s*\(")
_KEPT = frozenset(("call", "registry_name"))
# A line inside a call, read alone: a word, or (a string on a line of its own) a Go import.
_WEAK = frozenset(("declaration", "reference", "identifier", "import"))


# A condition compares names: `key_type != TLS_CURVE448` on a line of it is no call.
_CONDITION = re.compile(r"\s*(?:\}\s*)?(?:else\s+)?(?:if|elif|elsif|unless|while|for|foreach|switch)\b")
_COMPARED = re.compile(r"[=!]=")
# A named argument or an entry says what it is for (`tooltip="ML-KEM-768"`, `helpText: ...`), and stays the word it was read as.
_NAMED_ARGUMENT = re.compile(r"\s*[\"']?\w+[\"']?\s*(?:=>|=(?!=)|:(?!:))\s*[\"']")


def shown(line: str, ext: str, told: str | None = None) -> str:
    """The line without its comment. `told`: the line as `literals.quiet` gives it with the others of its file."""
    if ext == ".vb" or not ("#" in line if ext in _HASH else "/" in line):
        return line
    told = quiet([line], ext)[0] if told is None else told
    out, at = "", 0
    for m in (_HASHES if ext in _HASH else _SLASHES).finditer(told):
        if m.group(0)[0] in "#/":
            out, at = out + line[at:m.start()], m.end()
    return out + line[at:]


def groups(lines: list[str], ext: str) -> list[tuple[int, int]]:
    """(first, last), 0-based, of each statement written over several lines."""
    if ext not in _PARENS:
        return []
    from . import detectors
    lines = detectors._opened(lines, ext)    # rows 1136, 1137
    told = quiet(lines, ext)                 # what a literal holds opens no comment and no parenthesis
    out: list[tuple[int, int]] = []
    depth = [0] * len(lines)
    empty = [False] * len(lines)
    joins = [False] * len(lines)             # this line goes on from the one above at a dot
    for i, line in enumerate(lines):
        if ("(" in line or ")" in line) and not (ext == ".go" and _GO_BLOCK.match(line)):
            bare = shown(told[i], ext, told[i])
            if '"' in bare or "'" in bare or "`" in bare:
                bare = _QUOTES.sub("", bare)
            depth[i] = bare.count("(") - bare.count(")")
        stripped = line.strip()
        empty[i] = not stripped or stripped[0] in "*#" or stripped[:2] == "//"
        if ext in _DOTS and i and stripped:
            joins[i] = (bool(_CONTINUES.match(line)) if ext != ".go" else lines[i - 1].rstrip().endswith("."))
    i = 0
    while i < len(lines):
        if empty[i] or not (depth[i] > 0 or (i + 1 < len(lines) and joins[i + 1])):
            i += 1
            continue
        open_, last, j = 0, i, i
        while j < len(lines) and j < i + _LONGEST:
            open_ += depth[j]
            last = j
            if open_ <= 0 and not (j + 1 < len(lines) and joins[j + 1]):
                break
            j += 1
        else:
            i += 1
            continue
        # `func f() { g(` and `def f(): g(`: the open call is in the body.
        body = "{" in lines[i] or "):" in lines[i]
        if last > i and (body or not _DEFINES.match(lines[i])):
            out.append((i, last))
        i = last + 1
    return out


def joined(lines: list[str], span: tuple[int, int], ext: str) -> str:
    text = shown(lines[span[0]], ext).rstrip()
    for line in lines[span[0] + 1:span[1] + 1]:
        part = shown(line, ext).strip()
        if part:
            text += ("" if text[-1:] in "(.[" or part[0] in ").],;" or _CONTINUES.match(part) else " ") + part
    return text


def _says(item: dict[str, Any]) -> dict[str, Any]:
    """What a row says beside its family: the fields read from it here and, later, from its text."""
    from . import detectors, remediation
    row = dict(item)
    detectors._tag_parameter_sets([row])
    detectors._acme_key_sizes([row])
    detectors._tag_curves([row])
    said = {k: row[k] for k in ("parameter_set", "curve", "key_size") if row.get(k) not in (None, "undetermined")}
    if remediation.role_of(row) not in (None, "undetermined"):
        said["role"] = remediation.role_of(row)
    if remediation.operation_of(row):
        said["operation"] = remediation.operation_of(row)
    return said


def whole_lines(lines: list[str], ext: str) -> tuple[list[str], list[tuple[int, int]]]:
    """The file with each statement of several lines on its first line, and where they were."""
    spans = groups(lines, ext)
    out = list(lines) if spans else lines
    for first, last in spans:
        out[first:last + 1] = [joined(lines, (first, last), ext)] + [""] * (last - first)
    return out, spans


def read(findings: list[dict[str, Any]], lines: list[str], ext: str, scan) -> list[dict[str, Any]]:
    """`findings` with what the statements of several lines add. `scan(lines)` reads the file with
    each of them on its first line."""
    from . import assets
    rewritten, spans = whole_lines(lines, ext)
    if not spans:
        return findings
    at = {first + 1: (first, last) for first, last in spans}
    by_line: dict[int, list[int]] = {}
    for n, f in enumerate(findings):
        by_line.setdefault(f["line"], []).append(n)
    out = list(findings)
    added = []
    for item in scan(rewritten):
        # What a cipher string strikes out is said too, where no line of the call says it (row 1015).
        struck = (item.get("evidence_kind") == "ban" and item["line"] in at
                  and assets._cipher_setting(rewritten[item["line"] - 1]))
        if item.get("evidence_kind") not in _KEPT and not struck:
            continue
        # A line of its own is read again for what the rest of the file, joined, says of it (an
        # import whose names are in parentheses).
        span = at.get(item["line"], (item["line"] - 1, item["line"] - 1))
        note = " (the call is written over several lines)" if span[1] > span[0] else ""
        held = [n for line in range(span[0] + 1, span[1] + 2) for n in by_line.get(line, ())
                if findings[n]["algorithm"] == item["algorithm"]]
        if not held:
            added.append({**item, "description": item["description"] + note})
            continue
        if struck:
            continue
        rows = [n for n in held if findings[n].get("evidence_kind") in _KEPT | _WEAK]
        uses = [n for n in rows if findings[n]["evidence_kind"] in _KEPT]
        if not rows or not note and (len(held) > 1 or not uses):
            continue
        own_line = findings[uses[0] if uses else rows[0]]["line"]
        own = lines[own_line - 1]
        if not uses and note and (own_line > span[0] + 1 and _NAMED_ARGUMENT.match(own) or
                                  _CONDITION.match(lines[span[0]]) and _COMPARED.search(own)):
            continue
        if uses and note and _CONTINUES.match(own) and own.count("(") == own.count(")") and "(" in lines[own_line - 2]:
            continue                        # a later link of a chain: a call of its own
        now, said = _says(item), [_says(findings[n]) for n in rows]
        n = uses[0] if uses else rows[0]
        if any(now.get(k) != v for one in said for k, v in one.items()):
            if not uses:                    # the line says more than the call: a use all the same
                out[n] = {**findings[n], "evidence_kind": item["evidence_kind"]}
        elif not uses or len(now) > len(_says(findings[n])):
            out[n] = {**item, "line": findings[n]["line"], "description": item["description"] + note}
    return sorted(out + added, key=lambda f: f["line"]) if added else out
