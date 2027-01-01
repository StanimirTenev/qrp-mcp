"""Five places where a row said `use` and the line shows that this algorithm does nothing there (W26, W28, W29). `scan` asks after
`proven`, and once more for the hash and cipher section. It only lowers; every row stays where it was.

* A name in the key, the message, the salt or the data of a call whose algorithm another argument chooses, or its type:
  `hmac.digest(b"abc", b"md5", "sha384")`. The table `chosen` of data/symuse.json says which argument that is. The row is
  text where every word of the family on the line stands in such a string.

* Triple DES beside DES: `DES_ede3_cbc_encrypt(..., (DES_cblock *)iv, DES_ENCRYPT)` (openssl/des.h). The types and the
  flags of that header are named after DES, and the operation is 3DES. The DES row is a mention where every word of DES on
  the line is that function or stands in its brackets, and the call has its own 3DES row.
* libsecp256k1: a structure of its headers without a value (`secp256k1_ecdsa_signature()`), and a context, which holds no
  key (`secp256k1_context_create`). Nothing is signed there; the call that signs has its own row.
* A command line in a string counts where the string goes to something that runs it, directly or through a variable of the
  file. In a message it is text; handed to a function that the file does not explain, returned, or kept under a name that
  the file never reads, it is not established: another file may run it.
* `"git_blob_algorithm": "git_sha1"` beside `"git_blob_sha": "0fcf450e..."` in a JSON object says how Git computed the id that
  is recorded there. Git computed it; the line configures nothing. Without the id beside it the row stays as it was.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from itertools import accumulate
from typing import Any

from . import pathname, symuse
from .declared import _LONGEST_LINE
from .notuse import _CONTROL, _ERRORS, _ITERATES, _LABEL_CODE, _SCRIPT, _WORD, _assigns, _hits, _Places, _split, _words_of
from .proven import REASON
from .unseen import _count

_TRIPLE = re.compile(r"(?i)_?des_(?:ecb3|ede2|ede3)_[a-z0-9_]+\Z")
_OF_DES = re.compile(r"(?i)(?:\A|_)des(?:\Z|_)")
# include/secp256k1.h, _recovery.h, _extrakeys.h, _schnorrsig.h and _musig.h: every `typedef struct`.
_STRUCTURES = frozenset("secp256k1_" + s for s in """context scratch_space pubkey ecdsa_signature ecdsa_recoverable_signature xonly_pubkey keypair
schnorrsig_extraparams musig_keyagg_cache musig_secnonce musig_pubnonce musig_aggnonce musig_session musig_partial_sig""".split())
_CONTEXTS = frozenset(("secp256k1_context_create", "secp256k1_context_preallocated_create"))
_OF_SECP = ("secp256k1", "ecdsa", "schnorr")

_RUNS = frozenset("""exec execute executes exe system popen spawn run runs runner shell subprocess process command commands cmd sh bash zsh powershell pwsh
sudo ssh invoke launch call check_output getoutput getstatusoutput combinedoutput args arg passthru proc_open eval openssl keytool gpg""".split())
_CARRIES = frozenset("""sprintf format f string str strings bytes vec list array arrays aslist listof arrayof of split shlex splitn fields join concat quote trim
strip replace dedent trimindent trimmargin from into append push add extend echo tostring to_string ok some box""".split())
_BINDS = frozenset("const var let val".split())
_LOOP = frozenset("for foreach let const var val auto final in of as each range mut string str".split())
_ADDS = frozenset("append push add extend".split())
_ARGUMENTS = (".arguments", ".args")          # ProcessStartInfo.Arguments, Process.arguments of Foundation, Cmd.Args of Go
_SAYS = frozenset("throw raise print puts echo die panic warn fail assert if elif elsif unless while case when".split())     # statements without brackets
_AS_ARGUMENT = frozenset(("argument_of_an_operation", "argument", "option", "key_of_an_operation", "not_settled"))   # said of a name handed to a call
_MEMBER = re.compile(r'[ \t]*"([^"\\]*)"[ \t]*:[ \t]*"([^"\\]*)"[ \t]*,?[ \t\r]*')
_GIT_OBJECT = re.compile(r"(?:\A|[^a-z])git[_. -]?(blob|commit|tree|tag|object)")
_OF_ITS_ID = re.compile(r"(?:[_. -]?(?:object|id|hash))*[_. -]?(?:algorithm|algo|hash|type|format)")       # not `git_commit_signature_hash`
_GIT_HASH = re.compile(r"(?:git[_-]?)?sha-?(1|256)")
_HEX = re.compile(r"[0-9a-f]+")
_DEEP = 4
_AT_MOST = 200
_BLANK = " \t\r\n"


def _tokens(p: _Places, start: int, end: int) -> list[tuple[int, int]]:
    """The names of the code between two positions, without strings and comments."""
    out, i = [], start
    while i < end:
        j = i
        while j < end and p.bare[j] in _WORD:
            j += 1
        if j > i:
            out.append((i, j))
        i = j + 1
    return out


def _is_triple(p: _Places, start: int, end: int, threes: set[int]) -> bool:
    """Whether every word of DES on this line belongs to a call of triple DES that has its own row."""
    found = False
    for a, b in _tokens(p, start, end):
        name = p.bare[a:b]
        if not _OF_DES.search(name):
            continue
        called = p.char(p.after(b)) == "("
        if _TRIPLE.match(name) and called:
            at = a
        elif called:
            return False
        else:
            at, opener = -1, p.f.opener(a)
            while opener >= 0 and at < 0 and p.bare[opener] == "(":
                name_of = p.callee(opener)
                if name_of and _TRIPLE.match(p.segments(*name_of)[-1]):
                    at = name_of[0]
                opener = p.f.opener(opener)
        if at < 0 or p.f.line_of(at) + 1 not in threes:
            return False
        found = True
    return found


def _is_empty_secp(p: _Places, start: int, end: int) -> bool:
    """Whether the line only makes a context or a structure without a value."""
    found = False
    for a, b in _tokens(p, start, end):
        name = p.bare[a:b]
        if not any(s in name.lower() for s in _OF_SECP):
            continue
        n = p.after(b)
        if name in _CONTEXTS:
            found = True
        elif name in _STRUCTURES:
            if p.bare[n:n + 2] == "::" and p.bare[n + 2:n + 5] == "new":
                n = p.after(n + 5)
            if p.char(n) in ("(", "{") and p.char(n):
                if p.bare[n + 1:p.close(n)].strip(" \t\r\n"):
                    return False
                found = True
        elif p.char(n) in ("(", ".", "-") and p.char(n) or p.bare[n:n + 2] == "::":
            return False                                                # something else of the library, or of an object named after it
    return found


def _is_run(p: _Places, called: tuple[int, int]) -> bool:
    segments = p.segments(*called)
    last = segments[-1]
    return bool(set(_words_of(last)) & _RUNS) or last.lower() in _RUNS or [s.lower() for s in segments[-2:]] == ["process", "start"]     # .NET


def _kind(p: _Places, at: int, opener: int) -> str:
    """What the brackets around a value do with it: `runs`, `text`, `on` (the value goes further out), `stop` or `unknown`."""
    c = p.bare[opener]
    if c == "[":
        return "on"
    if c == "{":
        if p.block(opener) != "literal":
            return "stop"
        return "unknown" if p.key(opener, at) else "on"
    called = p.callee(opener)
    if called is None:
        return "on"
    last = p.segments(*called)[-1]
    if last.lower() in _CONTROL | _BINDS:
        return "stop"
    if last.lower() in _CARRIES:
        return "on"
    does = p.does(*called)
    if does in ("log", "compare") or set(_words_of(last)) & _ERRORS or p.ext == ".go" and p.bare[called[0]:called[1]] in ("t.Run", "b.Run"):
        return "text"
    return "runs" if _is_run(p, called) else "text" if does == "test" else "unknown"


def _bound_to(p: _Places, at: int) -> list[str]:
    """The names a value that starts here is given to: by an assignment, or by the loop that goes over it."""
    statement = p.statement(at)
    if p.first_word(statement) in ("for", "foreach"):
        stop = statement
        while stop < len(p.bare) and p.bare[stop] not in "{\n":
            stop += 1
        return sorted({w for w in _split(p.bare[statement:stop]) if w.lower() not in _LOOP and not w[0].isdigit()})
    head = p.bare[statement:at]
    equals = _assigns(head)
    if equals < 0:
        return []
    left = head[:equals].rstrip(" \t\r\n:+.?|")
    colon = left.find(":")
    if colon >= 0 and left[colon:colon + 2] != "::":
        left = left[:colon]                                             # msg: str = ..., let make: &str = ...
    words = _split(left)
    return words[-1:]


def _given_back(p: _Places, at: int) -> list[str]:
    """The name of the function that returns what stands here: `def key_cmd():`, `func keyCmd() string {`."""
    what, start, _ = p.scope(at)
    if what != "function":
        return []
    begin, end = (start, p.header_end(start)) if p.ext == ".py" else (p.statement(p.before(start)), start)
    for i in range(begin, end):
        if p.bare[i] == "(" and (word := p.word_before(i)) and word not in ("func", "function", "fn", "def", "fun"):
            return [word]
    return []


def _sent(p: _Places, at: int, seen: set[str], depth: int) -> str:
    """Where the value that starts at `at` goes: `runs`, `unknown` or `text`."""
    onto: list[str] = []
    for _ in range(16):
        if p.word_before(at).lower() in _RUNS:
            return "runs"                                               # system "openssl ...": a call without brackets
        opener = p.f.opener(at)
        if opener < 0:
            break
        kind = _kind(p, at, opener)
        if kind == "stop":
            break
        if kind != "on":
            return kind
        called = p.callee(opener) if p.bare[opener] == "(" else None
        at = called[0] if called else opener
        if called and len(of := p.segments(*called)) > 1 and of[-1].lower() in _ADDS:
            onto = [of[-2]]                                             # cmds.append("openssl ..."): read on where the list is read
    head = p.bare[p.statement(at):at]
    equals = _assigns(head)
    if equals >= 0 and head[:equals].rstrip(_BLANK).lower().endswith(_ARGUMENTS):
        return "runs"
    best, names, first = "text", onto + _bound_to(p, at), p.first_word(p.statement(at))
    if first == "return" or not names and not depth and first.lower() not in _SAYS:
        best, names = "unknown", names + _given_back(p, at)             # the last value of a function in Rust and Ruby too
    if depth < _DEEP:
        for name in names:
            if name not in seen:
                seen.add(name)
                said = _of_variable(p, name, seen, depth + 1)
                if said == "runs":
                    return said
                best = said if said == "unknown" else best
    return best


def _is_given(p: _Places, n: int) -> bool:
    """Whether the name that ends before `n` gets its value here: `cmd = `, `cmd := `, `cmd: str = `, `hint string = `."""
    while p.char(n) in _WORD - {""} or p.char(n) in tuple(" \t:&<>[]*'?|"):
        n += 1
    return p.char(n) == "=" and p.char(n + 1) not in ("=", ">", "~") and p.char(n - 1) not in ("<", ">", "!")


def _of_variable(p: _Places, name: str, seen: set[str], depth: int) -> str:
    """What the places of the file that read this variable do with it, in the code and between the marks of a string."""
    best, count, read = "text", 0, False
    i = p.f.text.find(name)
    while i >= 0 and count < _AT_MOST:
        j = i + len(name)
        whole = (i == 0 or p.f.text[i - 1] not in _WORD) and p.f.text[j:j + 1] not in _WORD - {""}
        string = p.f.string_at(i) if whole else None
        said = ""
        if string:
            if name[:1] == "$" or p.f.text[i - 1] in "${":
                said, read = _of_a_string(p, *string, seen, depth), True
        elif whole and p.bare[i:j] == name:
            count += 1
            start, end = p.chain(i)
            last, n = p.segments(start, end)[-1], p.after(end)
            step = _is_given(p, n)
            read = read or not step
            if p.char(n) == "(" and end > j and _is_run(p, (start, end)):
                said = "runs"                                           # cmd.execute()
            elif p.char(n) == "(" and end > j and last in _ITERATES:
                inside = [c for k in range(n + 1, p.close(n)) if p.bare[k] == "(" and (c := p.callee(k))]
                said = "runs" if any(_is_run(p, c) for c in inside) else "unknown"      # steps.forEach(s => execSync(s))
            elif not step:
                said = _sent(p, start, seen, depth)
        if said == "runs":
            return said
        best = said if said == "unknown" else best
        i = p.f.text.find(name, j)
    return best if read else "unknown"


def _of_a_string(p: _Places, a: int, b: int, seen: set[str], depth: int) -> str:
    value = p.f.text[a:b]
    if value.lstrip("rbfuRBFU@$#\"'`").startswith("!") and "#!" in value[:12]:
        return "runs"                                                   # the text of a script
    if value[:1] == "`" and (p.ext in (".rb", ".rake", ".php", ".pl", ".pm") or p.f.text[max(0, a - 1):a] == "$"):
        return "runs"                                                   # `openssl ...` of Ruby and PHP, $`...` of zx
    n = p.after(b)
    while p.char(n) == ".":
        method = p.after(n + 1)
        end = method
        while end < len(p.bare) and p.bare[end] in _WORD:
            end += 1
        opener = p.after(end)
        if p.char(opener) != "(":
            break
        if end > method and _is_run(p, (method, end)):
            return "runs"                                               # "openssl ...".execute()
        n = p.after(p.close(opener) + 1)
    return _sent(p, a, seen, depth)


def _of_command(p: _Places, start: int, end: int, family: str) -> tuple[str, str] | None:
    """The label of a command line that nothing runs, or None."""
    hits = [h for h in _hits(p.f.text, p.low, start, end, family) if h >= 0]
    strings = sorted({s for h in hits if (s := p.f.string_at(h))} if hits else {s for s in p.f.strings if s[0] < end and s[1] > start})
    if not strings or any(p.f.string_at(h) is None and p.f.code[h] not in " \t" for h in hits):
        return None
    said = {_of_a_string(p, a, b, set(), 0) for a, b in strings}
    if "runs" in said:
        return None
    return ("not_established", REASON) if "unknown" in said else ("mention", "text")


def _is_data(text: str, low: str, data: list[tuple[int, int]], start: int, end: int, family: str) -> bool:
    """Whether every word of the family on the line stands in a string that is a key, a message or data."""
    hits = [h for h in _hits(text, low, start, end, family) if h >= 0]
    return bool(hits) and all(any(a <= h < b for a, b in data) for h in hits)


def _is_recorded_id(lines: list[str], line: int) -> bool:
    """Whether a member of a JSON object names the hash of a Git object whose id is another member of that object."""
    said = _MEMBER.fullmatch(lines[line].lower())
    of, by = (_GIT_OBJECT.search(said[1]), _GIT_HASH.fullmatch(said[2])) if said else (None, None)
    if not of or not by or not _OF_ITS_ID.fullmatch(said[1], of.end()):
        return False
    for step in (-1, 1):
        depth, k = 0, line + step
        while 0 <= k < len(lines) and abs(k - line) <= 60:
            low = lines[k].lower()
            m = _MEMBER.fullmatch(low) if depth == 0 else None
            if m:
                there = _GIT_OBJECT.search(m[1])
                if there and there[1] == of[1] and _HEX.fullmatch(m[2]) and len(m[2]) == (40 if by[1] == "1" else 64):
                    return True
            else:
                depth += (low.count("{") + low.count("[") - low.count("}") - low.count("]")) * step
                if depth < 0:
                    break
            k += step
    return False


def label(evidence: dict[str, list[dict[str, Any]]], counts: dict[str, Any], lines_of: Callable[[str], list[str] | None]) -> None:
    files: dict[str, _Places] = {}
    data: dict[str, tuple[str, str, list[int], list[tuple[int, int]]]] = {}
    changed = False
    for category, items in evidence.items():
        threes: dict[str, set[int]] = {}
        for row in items:
            if isinstance(row, dict) and row.get("algorithm") == "3DES" and row.get("use") == "use" and isinstance(row.get("line"), int):
                threes.setdefault(row["path"], set()).add(row["line"])
        for row in items:
            if category == "source_code" and isinstance(row, dict) and row.get("use_reason") in _AS_ARGUMENT and row.get("use") != "mention" \
                    and "; read through " not in str(row.get("description") or "") and isinstance(row.get("line"), int):
                path, line = row["path"], row["line"] - 1
                if path not in data:
                    lines = lines_of(path) or []
                    text = symuse._ascii("\n".join(lines))
                    data[path] = (text, text.lower(), [0, *accumulate(len(x) + 1 for x in lines)], symuse.data_strings(path, text))
                text, low, starts, spans = data[path]
                if spans and 0 <= line < len(starts) - 1 and _is_data(text, low, spans, starts[line], starts[line + 1] - 1, str(row.get("algorithm") or "")):
                    row["use"], row["use_reason"] = "mention", "text"
                    row.pop("use_shown_by", None)
                    changed = True
                    continue
            if not isinstance(row, dict) or row.get("use") != "use" or not isinstance(row.get("line"), int) or "path" not in row:
                continue
            path, line, family = row["path"], row["line"] - 1, str(row.get("algorithm") or "")
            if row.get("use_reason") == "setting" and pathname.suffix(path).lower() == ".json":
                lines = lines_of(path) or []
                if 0 <= line < len(lines) and len(lines[line]) <= _LONGEST_LINE and _is_recorded_id(lines, line):
                    row["use"], row["use_reason"] = "mention", "recorded_id"
                    row.pop("use_shown_by", None)
                    changed = True
                continue
            command = row.get("use_reason") == "command"
            if not (command or family in ("ECDSA", "Schnorr") or family == "DES" and path in threes):
                continue
            ext = pathname.suffix(path).lower()
            if ext not in _LABEL_CODE or ext == ".json" or ext in _SCRIPT:
                continue
            lines = lines_of(path)
            if lines is None or not 0 <= line < len(lines) or len(lines[line]) > _LONGEST_LINE or not command and family != "DES" and "secp256k1_" not in lines[line]:
                continue
            if path not in files:
                files[path] = _Places("\n".join(lines), ext, path)
            p = files[path]
            start, end = p.f.span(line)
            if command:
                less = _of_command(p, start, end, family)
            elif family == "DES":
                less = ("mention", "wrong_family") if _is_triple(p, start, end, threes[path]) else None
            else:
                less = ("mention", "type") if _is_empty_secp(p, start, end) else None
            if less:
                row["use"], row["use_reason"] = less
                row.pop("use_shown_by", None)
                changed = True
    if changed:
        _count(evidence, counts)
