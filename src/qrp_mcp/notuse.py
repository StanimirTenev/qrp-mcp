"""An algorithm's word in a list, a description or a name is not a use (ZA-OPRAVYANE rows 1019, 778).

`declared` keeps a post-quantum name that is only shown out of readiness; the classical word beside
it stayed a use: `stopwords = ["and", "ecdsa"]` was ECDSA, high. Read here, with declared's own
reading of a file (`_File`, the display keys, the lists of words, what reads them back):

* `display_text`: the value of a key whose value is written for a person -- in code and JSON a
  display key of `declared` (not `text`), in Terraform `description`, `error_message`, `title`,
  `display_name`, `comment` (Terraform, "Input Variables" and "Custom Conditions": both are shown to
  the user of the module), in YAML and TOML the title and description keys;
* `word_list`: an element of a list of words (`stopwords`, `keywords`, `labels`), under a variable,
  a key, or a YAML or TOML key, that nothing reads but a membership test or a print;
* `name_of_a_text`: a variable whose value is a plain text that names no algorithm
  (`rsaToken = "user-session"`), one that holds a PEM marker alone and is only compared, and a
  function's text parameter that goes only to a symmetric or a print call
  (`fn helper(rsa_config: &str)`).

A row is closed only where the scanner itself no longer gives it once these texts and names are
blanked: what else the line says keeps it (`help="RSA or EC", default="RSA"`). An allow-list
(`algorithms=["ES256"]`, `HostKeyAlgorithms`) has no such name and is not touched.
"""

from __future__ import annotations

import bisect
import re
from pathlib import Path
from typing import Any, Callable

from . import pathname
from .declared import (_DEFINES_FUNCTION, _LONGEST_LINE, _PROSE, _SELECTS, _TOKENS_OF, _C_LIKE, _WORDS,
                       _File, _display_value, _declared_name, _list_name, _refers, _selects_with)

_HCL = frozenset({".tf", ".tfvars", ".hcl"})
# No key of a C literal has a value: `_display_value` answers none there.
_C = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"})
_DATA = frozenset({".yaml", ".yml", ".toml"})
_HCL_TEXT = re.compile(
    r'(?:^|[{;])[ \t]*(?:description|error_message|title|display_name|comment)[ \t]*=[ \t]*'
    r'(?:("(?:\\.|[^"\\])*")|<<-?[ \t]*([A-Za-z_][A-Za-z0-9_]*))')
_DATA_TEXT = re.compile(
    r"""^[ \t]*(?:-[ \t]+)?["']?(?:title|caption|description|tooltip|placeholder|help|help_?[tT]ext|"""
    r"""display_?[nN]ame)["']?[ \t]*[:=][ \t]*([^ \t|>].*)$""")
_DATA_LIST = re.compile(r"""^[ \t]*(?:-[ \t]+)?["']?([A-Za-z0-9_.-]+)["']?[ \t]*[:=][ \t]*\[(.*)$""")
_DATA_KEY = re.compile(r"""^([ \t]*)(?:-[ \t]+)?["']?([A-Za-z0-9_.-]+)["']?[ \t]*:[ \t]*(?:#.*)?$""")
_DATA_ITEM = re.compile(r"^([ \t]*)-[ \t]+(.*)$")
_KEY_OF_A_LIST = re.compile(r"""(?:["']([A-Za-z0-9_-]+)["']|([A-Za-z_][A-Za-z0-9_]*))[ \t]*(?::|=>|=)[ \t\r\n]*\Z""")

# Cheap words asked of the row's line, and of the file for a list, before the file is read whole.
_MAY_SHOW = re.compile(r"(?i)label|title|caption|description|tooltip|placeholder|help|message|display|"
                       r"error_message|comment")
_MAY_LIST = re.compile(r"""(?i)(?:words?|vocab|vocabulary|labels|titles|captions|descriptions|messages)["']?[ \t]*(?::|=)""")
_MAY_NAME = re.compile(r"""=[ \t]*&?["'`][^"'`]*["'`][ \t]*;?[ \t\r]*$|\([^()]*\b(?:str|string|String)\b""")

# A text that says something to a person or is an identifier of the program's own: no path, no
# number, no run long enough for a key, a digest or base64.
_PLAIN = re.compile(r"(?=.*[a-z])[A-Za-z0-9 _.,:;'!?()-]{1,200}\Z")
# A text that names an algorithm is no plain text, whatever its variable is called: an SSH client's
# `const SSH_ED25519 = 'ssh-ed25519'` is what its code chooses by.
_NAMES_ONE = re.compile(r"(?i)(?:^|[^a-z])(?:rsa|dsa|ecdsa|ecdh|eddsa|dhe|ecdhe|diffie|elgamal|gost|ed25519|ed448|x25519|x448|curve25519|curve448|nistp|nistk|secp|sect|prime256|brainpool|p-?(?:256|384|521)|(?:rs|es|ps)(?:256|384|512)|ml-?(?:kem|dsa)|slh|kem|kyber|dilithium|falcon|fn-?dsa|sphincs|xmss|frodo|hqc|mceliece|ntru|sntrup|bike)|(?:^|[^a-z])(?:dh|ec|ecc|lms|hss|sm2|sm9)(?:[^a-z]|$)")
_RUN = re.compile(r"[A-Za-z0-9]{24,}|\.[A-Za-z0-9]{2,5}\Z")
_MARKER = re.compile(r"-----(?:BEGIN|END) [A-Z0-9 ]+-----(?:\\[rn])*\Z")
# A name that says it holds key material or a setting of the algorithm keeps its row.
_HOLDS = re.compile(r"(?i)key|priv|pub|pem|der|path|file|pass|secret|bits|size|len|curve|cert|oid|alg|kem|"
                    r"kex|cipher|scheme|hash|sig|mode|pad|type|kind|method|suite|param|group|jwk|url|uri")
_PARAMETERS = {
    ".rs": re.compile(r"(?:^|[(,])[ \t]*(?:mut[ \t]+)?([a-z_][a-z0-9_]*)[ \t]*:[ \t]*(?:&(?:'[a-z_]+[ \t]+)?str|&?String)[ \t]*(?=[,)]|$)"),
    ".go": re.compile(r"(?:^|[(,])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]+string[ \t]*(?=[,)]|$)"),
    ".py": re.compile(r"(?:^|[(,])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*str[ \t]*(?=[,)]|$)"),
    ".ts": re.compile(r"(?:^|[(,])[ \t]*([A-Za-z_$][A-Za-z0-9_$]*)\??[ \t]*:[ \t]*string[ \t]*(?=[,)]|$)"),
}
_PARAMETERS.update({".tsx": _PARAMETERS[".ts"], ".mts": _PARAMETERS[".ts"], ".cts": _PARAMETERS[".ts"]})
_CALLEE = re.compile(r"([A-Za-z0-9_.:$]+)!?[ \t]*\Z")
_HARMLESS = re.compile(r"(?i)hmac|hash|sha[0-9]|md5|blake|print|format|debug|trace|(?:^|[.:_])(?:log|info|warn|error)\Z")
_COMPARES = re.compile(r"(?i)(?:starts_?with|ends_?with|hasprefix|hassuffix|includes|contains|indexof|"
                       r"equals|strn?cmp|memcmp|strstr|bytes\.equal)\Z")
_EQUALS_AFTER = re.compile(r"[ \t]*[!=]==?")
_EQUALS_BEFORE = re.compile(r"[!=]==?[ \t]*\Z")
_MODULE_LINE = re.compile(r"[ \t]*(?:export[ \t]*\{|import\b|module\.exports)")


class _Texts:
    """What one file shows and names: spans to blank, with what must not read them elsewhere."""

    def __init__(self, text: str, ext: str, rows: list[tuple[int, str]]):
        self.f = _File(text, ext)
        # start, end, the rule, names and keys that must not be read back, may close a PQC row
        self.spans: list[tuple[int, int, str, tuple[str, str] | None, str | None, bool]] = []
        lines = sorted({line for line, _ in rows if 0 <= line < len(self.f.starts)})
        lines = [n for n in lines if self.f.span(n)[1] - self.f.span(n)[0] <= _LONGEST_LINE]
        if ext in _HCL:
            self._terraform()
        elif ext in _DATA:
            for n in lines:
                self._data(n)
        else:
            for n in lines:
                self._code(n)

    def _terraform(self) -> None:
        f, ends = self.f, -1
        for n in range(len(f.starts)):
            start, end = f.span(n)
            if start < ends:
                continue
            for m in _HCL_TEXT.finditer(f.text[start:end]):
                if m.group(1):
                    if "${" not in m.group(1):
                        self.spans.append((start + m.start(1) + 1, start + m.end(1) - 1,
                                           "display_text", None, None, True))
                    continue
                close = re.compile(r"^[ \t]*" + m.group(2) + r"[ \t\r]*$", re.M).search(f.text, end)
                ends = close.start() if close else len(f.text)
                if "${" not in f.text[end:ends]:
                    self.spans.append((end, ends, "display_text", None, None, True))

    def _data(self, n: int) -> None:
        f = self.f
        start, end = f.span(n)
        text = f.text[start:end]
        m = _DATA_TEXT.match(text)
        if m:
            self.spans.append((start + m.start(1), end, "display_text", None, None, False))
            return
        m = _DATA_LIST.match(text)
        if m:
            if _WORDS.search(m.group(1)):
                self.spans.append((start + m.start(2), end, "word_list", None, m.group(1).lower(), False))
            return
        item = _DATA_ITEM.match(text) if f.ext != ".toml" else None
        for up in range(n - 1, max(-1, n - 2000), -1):
            a, b = f.span(up)
            line = f.text[a:b]
            if f.ext == ".toml" or item is None:
                opens = _DATA_LIST.match(line)
                if opens and "]" not in opens.group(2) and _WORDS.search(opens.group(1)):
                    self.spans.append((start, end, "word_list", None, opens.group(1).lower(), False))
                if opens or "=" in line or "]" in line or ":" in line:
                    return
                continue
            key = _DATA_KEY.match(line)
            if key and len(key.group(1)) <= len(item.group(1)):
                if _WORDS.search(key.group(2)):
                    self.spans.append((start + item.start(2), end, "word_list", None,
                                       key.group(2).lower(), False))
                return
            other = _DATA_ITEM.match(line)
            if line.strip(" \t\r") and not (other and len(other.group(1)) == len(item.group(1))) \
                    and not line.lstrip(" \t").startswith("#"):
                return

    def _code(self, n: int) -> None:
        f = self.f
        start, end = f.span(n)
        inside = [k for k in range(bisect.bisect_left(f.strings, (start, 0)),
                                   bisect.bisect_left(f.strings, (end, 0))) if f.strings[k][1] <= end]
        name = _declared_name(f, n, inside)
        if name:
            a, b = f.strings[inside[0]]
            value = f.text[a:b].strip("\"'`")
            marker = bool(_MARKER.match(value))
            plain = (_PLAIN.match(value) and not _RUN.search(value) and not _HOLDS.search(name)
                     and not _NAMES_ONE.search(value))
            if marker or plain:
                self._name(name, "marker" if marker else "text")
            return
        for k in inside:
            a, b = f.strings[k]
            key = _display_value(f, k)
            if key:
                if key.lower() != "text":
                    self.spans.append((a + 1, b - 1, "display_text", None, key.lower(), False))
                continue
            of = _list_name(f, k)
            if of and of[1] == "words":
                self.spans.append((a + 1, b - 1, "word_list", of, None, False))
            elif of is None:
                opener = f.opener(a)
                if (opener >= 0 and f.bare[opener] == "[" and f.next_char(b) in (",", "]")
                        and f.previous_char(a) in ("[", ",")):
                    m = _KEY_OF_A_LIST.search(f.code[max(0, opener - 200):opener])
                    key = m and (m.group(1) or m.group(2))
                    if key and m.group(0).rstrip(" \t\r\n")[-1] != "=" and _WORDS.search(key):
                        self.spans.append((a + 1, b - 1, "word_list", None, key.lower(), False))
        parameters = _PARAMETERS.get(f.ext)
        for m in parameters.finditer(f.bare[start:end]) if parameters else ():
            at = start + m.start(1)
            opener = f.opener(at)
            if (opener >= 0 and f.bare[opener] == "("
                    and _DEFINES_FUNCTION.search(f.bare[max(0, opener - 200):opener])
                    and not _HOLDS.search(m.group(1))):
                self._name(m.group(1), "parameter")

    def _name(self, name: str, kind: str) -> None:
        """Blank the name wherever it stands, if every read of it is one its kind allows."""
        f = self.f
        places = []
        for m in re.finditer(r"(?<![A-Za-z0-9_$])" + re.escape(name) + r"(?![A-Za-z0-9_$])", f.code):
            a, b = m.span()
            string = f.string_at(a)
            if string and f.text[string[0]] != "`":
                continue
            places.append((a, b, "name_of_a_text", None, None, True))
            line = f.line_of(a)
            start, end = f.span(line)
            found = f.declares(line)
            if found and found[1] == a:
                continue
            opener = f.opener(a)
            head = f.bare[max(0, opener - 200):opener] if opener >= 0 else ""
            if kind == "parameter" and opener >= 0 and _DEFINES_FUNCTION.search(head):
                continue
            if f.only_prints(start, end):
                continue
            callee = _CALLEE.search(head) if opener >= 0 and f.bare[opener] == "(" else None
            if kind == "parameter":
                if not (callee and _HARMLESS.search(callee.group(1))):
                    return
            elif kind == "marker":
                if not (callee and _COMPARES.search(callee.group(1)) or _MODULE_LINE.match(f.bare[start:end])
                        or _EQUALS_AFTER.match(f.bare[b:end]) or _EQUALS_BEFORE.search(f.bare[start:a])):
                    return
            else:
                while opener >= 0:
                    callee = _CALLEE.search(f.bare[max(0, opener - 200):opener]) if f.bare[opener] == "(" else None
                    if callee and _SELECTS.search(callee.group(1)) and not _HARMLESS.search(callee.group(1)):
                        return
                    opener = f.opener(opener)
        self.spans.extend(places)


def _candidate(ext: str, line: str, lists: bool) -> bool:
    if ext in _HCL:
        return True
    return bool(lists or (ext not in _C and _MAY_SHOW.search(line)) or (ext not in _DATA and _MAY_NAME.search(line)))


def mark(repo_path: Path, rows: list[dict[str, Any]], files_read: list[str], files_skipped: list[str],
         post_quantum: Any, rescan: Callable[[str, list[str]], set[tuple[int, str]]],
         lines_of: Callable[[str], list[str] | None]) -> None:
    """Close (`comment`, with the rule) the rows whose algorithm only such a text or name says.
    `rescan` gives the (line, algorithm) the detectors find in a file with these lines."""
    by_file: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        ext = pathname.suffix(row["path"]).lower()
        if (row.get("evidence_kind") not in ("comment", "ban") and row.get("algorithm")
                and (ext in _HCL or ext in _DATA or ext in _TOKENS_OF or ext in _C_LIKE)):
            by_file.setdefault(row["path"], []).append(row)
    texts: dict[str, tuple[_Texts, list[str]]] = {}
    for path, items in by_file.items():
        lines = lines_of(path)
        if lines is None:
            continue
        ext = pathname.suffix(path).lower()
        lists = any(_MAY_LIST.search(line) for line in lines)
        if not any(0 < i["line"] <= len(lines) and _candidate(ext, lines[i["line"] - 1], lists)
                   for i in items):
            continue
        t = _Texts("\n".join(lines), ext, [(i["line"] - 1, i["algorithm"]) for i in items])
        if t.spans:
            texts[path] = t, lines
    names = {s[3] for t, _ in texts.values() for s in t.spans if s[3]}
    keys = {s[4] for t, _ in texts.values() for s in t.spans if s[4]}
    read: set[tuple[str, str]] = set()
    selects: set[str] = set()
    if names or keys:
        for path in {**dict.fromkeys(files_read), **dict.fromkeys(
                p for p in files_skipped if pathname.suffix(p).lower() in (".vue", ".svelte", ".astro"))}:
            suffix = pathname.suffix(path).lower()
            if suffix in _PROSE:
                continue
            try:
                raw = (repo_path / path).read_bytes().replace(b"\0", b"")
            except OSError:
                continue
            lowered = raw.lower()
            if (not any(n.encode() in raw for n, _ in names)
                    and not any(k.encode() in lowered for k in keys)):
                continue
            f = _File(raw.decode("utf-8", "replace"), suffix)
            read |= {n for n in names - read if n[0] in f.code and _refers(f, *n)}
            selects |= {k for k in keys - selects if _selects_with(f, k)}
    for path, (t, lines) in texts.items():
        spans = [s for s in t.spans if s[3] not in read and s[4] not in selects]
        if not spans:
            continue
        text = t.f.text
        rules: dict[int, list[tuple[str, bool]]] = {}
        for a, b, rule, _, _, pqc in spans:
            text = text[:a] + re.sub(r"[^\n]", "x" if rule == "name_of_a_text" else " ", text[a:b]) + text[b:]
            for line in range(t.f.line_of(a), t.f.line_of(max(a, b - 1)) + 1):
                rules.setdefault(line + 1, []).append((rule, pqc))
        found = [i for i in by_file[path] if i["line"] in rules]
        if not found:
            continue
        without = rescan(path, text.split("\n"))
        before = rescan(path, lines)
        for item in found:
            place = (item["line"], item["algorithm"])
            rule = next((r for r, pqc in rules[item["line"]]
                         if pqc or item["algorithm"] not in post_quantum), None)
            if rule and place in before and place not in without:
                item["evidence_kind"] = "comment"
                item["not_a_use_rule"] = rule
