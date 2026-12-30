"""A row that says `use` must be a use of the algorithm it names (W16). What the other readings call a use, or leave open, is
looked at once more, and only ever lowered:

* `library_arithmetic`, `library_bytes`, `another_algorithm`: a helper of a cryptography library that was copied into the
  tree. The library's name in front of a function is not the algorithm of the function: `secp256k1_sha256_finalize` is
  SHA-256, `uECC_vli_modMult` one multiplication, `secp256k1_ecdsa_signature_load` reads two numbers. Field, limb and point
  arithmetic, and turning a key or a signature into bytes or back, use no key: they are a mention, in every library.
* `method_table`, `extra_data`: `RSA_meth_new`, `EC_KEY_METHOD_get_sign`, `RSA_get_ex_new_index`, `EC_KEY_set_ex_data`: a table
  of functions, or data kept beside a key, is prepared or read; nothing is signed.
* `declaration`: a prototype of `arc4random`, or its own definition, in the section of hashes and ciphers.
* `unsigned_token`: `{ alg: "RS256" }` written as JSON where nothing signs; `stored`: a `keyType` in a record that is kept,
  found or removed; `text`: the word that ends a block of text; `test_data`: a certificate in a record or a text of a test;
  `settings_object`: a property that returns the settings; `lookup`: a name looked up in a table of names.
* `file_name`: a path of a source file in the settings of another tool (.rubocop_todo.yml, codecov.yml).
* `number` (`numbers`, before the inventory is made): `ed448c02` in a table of hexadecimal numbers is no name.

Where a family has no other row in the tree that is a use or open, what the first two points lower stays `not_established`:
the implementation is there, and who calls it was not seen. No regular expression: the Rust twin
(crates/qrpscan/src/narrowed.rs) reads the same bytes, and the same table (data/crypto_libraries.json)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from . import kept, pathname, remediation
from .declared import _LONGEST_LINE
from .notuse import _CPP, _LABEL_CODE, _hits, _Places, _verb, _words_of
from .unseen import _COVERED_BY, _count

TABLE = json.loads((Path(__file__).with_name("data") / "crypto_libraries.json").read_text(encoding="utf-8"))
_W = {kind: frozenset(words) for kind, words in TABLE["words"].items()}
_LIBRARIES = [(prefix, frozenset(x["operations"])) for x in TABLE["libraries"] for prefix in x["prefixes"]]
_HELPERS = frozenset(name for x in TABLE["libraries"] for name in x.get("helpers", ()))
_CURVES = tuple(TABLE["named_after_a_curve"])
_TABLES, _METHODS = tuple(TABLE["method_tables"]), frozenset(TABLE["methods"])
_PUBLIC_KEY = frozenset("RSA DSA ECDSA ECDH EC DH Ed25519 Ed448 EdDSA X25519 X448 ML-KEM ML-DSA SLH-DSA Falcon FN-DSA Schnorr".split())
_OF_A_LIBRARY = frozenset({"library_arithmetic", "library_bytes", "another_algorithm", "method_table", "extra_data"})
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_HEX = frozenset("0123456789abcdefABCDEF")
_JSON = frozenset("stringify dumps json_encode writeValueAsString toJson to_json encodeToString Marshal".split())
_SIGNS = frozenset("sign signer signed signature encrypt mac hmac".split())
_STORES = frozenset("add append save store put insert upsert remove delete find lookup match compare filter record".split())
_MAKES = frozenset("generate gen create make new import sign verify derive issue key keys keygen keypair".split())
_SETTINGS = frozenset("settings options config configuration".split())
_NAMES = frozenset("name names alias aliases nid nids oid oids label labels".split())
_SOURCE = (".rb", ".py", ".go", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs",
           ".php", ".swift", ".scala", ".m", ".sol", ".ex", ".pl", ".lua")
_SETTINGS_OF_TOOLS = frozenset({".yml", ".yaml", ".toml", ".json", ".ini", ".cfg", ".properties", ".xml", ".conf", ""})


def _bare(word: str) -> str:
    return word.rstrip("0123456789")


def of_name(name: str, ext: str) -> str:
    """What a function of a library does by its name: `operation`, one of the reasons above, or `` where it is no
    library's or the name does not say."""
    if ext in _CPP:
        if name.startswith(_TABLES) or name in _METHODS:
            return "method_table"
        if "_ex_data" in name or "_ex_new_index" in name:
            return "extra_data"
        if name in _HELPERS:
            return "library_bytes"
    curve = False
    found = max((x for x in _LIBRARIES if name.startswith(x[0])), key=lambda x: len(x[0]), default=None)
    if found is None:
        curve = ext in _CPP and name.startswith(_CURVES)
        if not curve:
            words = _words_of(name) if ext in _CPP else []
            return "method_table" if words and words[-1] in ("method", "methods", "meth") and not set(words) & _W["operates"] else ""
        rest = name
    else:
        rest = name[len(found[0]):]
        if rest in found[1] or name in found[1] or name.split("_", 1)[-1] in found[1]:
            return "operation"
    words = _words_of(rest)
    said, plain = set(words), {_bare(w) for w in words if w not in _W["hash"]}
    if plain & _W["field"]:
        return "library_arithmetic"
    if said & _W["operates"] and not said & {"rfc6979", "prf"}:
        return "operation"
    if said & _W["hash"]:
        return "another_algorithm"
    if said & _W["bytes"] and not curve:
        return "library_bytes"
    if (said | plain) & _W["arithmetic"]:
        return "library_arithmetic"
    return ""


def _calls(p: _Places, start: int, end: int) -> list[tuple[int, int, int]]:
    """(start, end, the bracket) of the name of each call on the line."""
    out, at = [], p.bare.find("(", start, end)
    while at >= 0:
        called = p.callee(at)
        if called and called[0] >= 0:
            out.append((*called, at))
        at = p.bare.find("(", at + 1, end)
    return out


def _of_a_library(p: _Places, start: int, end: int) -> str:
    """The reason, where every call on the line that does anything is a helper."""
    reason = ""
    for a, b, opener in _calls(p, start, end):
        segments = p.segments(a, b)
        name = segments[-1]
        said = of_name(name, p.ext)
        if said in _OF_A_LIBRARY:
            if said == "method_table" and p.char(p.after(p.close(opener) + 1)) == "(":     # `RSA_meth_get_priv_enc(m)(...)` calls what it gets
                return ""
            if not p.defines(a, b, opener):
                reason = reason or said
        elif said == "operation" or name != name.upper() and _verb(segments, p.ext) == "use":
            return ""
    return reason


def _around(p: _Places, at: int) -> list[str]:
    """The names of the calls this position stands in, the nearest first."""
    out, opener = [], p.f.opener(at)
    while opener >= 0:
        if p.bare[opener] == "(":
            called = p.callee(opener)
            if called:
                out.append(p.segments(*called)[-1])
        elif p.bare[opener] == "{" and p.block(opener) != "literal":
            break
        opener = p.f.opener(opener)
    return out


def _key_at(p: _Places, start: int, end: int, key: str) -> int:
    """Where the line writes this key, `alg:`, `"alg":`, `'alg' =>`, or -1."""
    text = p.f.text
    at = text.find(key, start, end)
    while at >= 0:
        n = at + len(key)
        if text[at - 1:at] not in _WORD or at == start:
            if text[n:n + 1] in ("'", '"'):
                n += 1
            while n < end and text[n] in " \t":
                n += 1
            if text[n:n + 1] == ":" or text[n:n + 2] == "=>":
                return at
        at = text.find(key, at + 1, end)
    return -1


def _signs(p: _Places) -> bool:
    """Whether the file calls anything that signs."""
    at = p.bare.find("(")
    while at >= 0:
        i = at
        while i > 0 and p.bare[i - 1] in _WORD:
            i -= 1
        if i < at and set(_words_of(p.bare[i:at])) & _SIGNS:
            return True
        at = p.bare.find("(", at + 1)
    return False


def _ends_a_text(p: _Places, line: int, start: int, end: int, family: str) -> bool:
    """`<<~DH_KEY` and the line that ends it: the word is where the text begins and ends."""
    text = p.f.text
    word = text[start:end].strip(" \t\r;,)")
    if word and all(c in _WORD for c in word):
        for n in range(line - 1, max(-1, line - 500), -1):
            a, b = p.f.span(n)
            if _heredoc(text[a:b], word) >= 0:
                return True
        return False
    hits = _hits(text, p.low, start, end, family)
    for i, h in enumerate(hits):
        if h < 0:
            return False
        a = h
        while a > start and text[a - 1] in _WORD:
            a -= 1
        b = h
        while b < end and text[b] in _WORD:
            b += 1
        if _heredoc(text[start:end], text[a:b]) != a - start:
            return False
    return bool(hits)


def _heredoc(line: str, word: str) -> int:
    """Where `word` stands as the name of a text that begins on this line, or -1."""
    at = line.find("<<")
    while at >= 0:
        i = at + 2
        while i < len(line) and line[i] in "<~-'\" ":
            i += 1
        if line.startswith(word, i) and line[i + len(word):i + len(word) + 1] not in _WORD:
            return i
        at = line.find("<<", at + 2)
    return -1


def _returns_settings(p: _Places, start: int, end: int) -> bool:
    """`IRsaOptions Rsa => new DefaultRsaOptions(...)`: the property hands on the settings and does nothing with them."""
    found = False
    for a, b, _ in _calls(p, start, end):
        segments = p.segments(a, b)
        if p.word_before(a) == "new":
            before = p.before(p.before(a) - 2)                          # over the word `new`
            returned = p.bare[max(0, before - 1):before + 1] == "=>" or p.word_before(before + 1) == "return"
            if not returned or _words_of(segments[-1])[-1:] == [] or _words_of(segments[-1])[-1] not in _SETTINGS:
                return False
            found = True
        elif _verb(segments, p.ext) == "use":
            return False
    return found


def _looked_up(p: _Places, start: int, end: int, family: str) -> bool:
    """`EC::CurveNames[group]`: every word of the family names the table of names that is read."""
    hits = [h for h in _hits(p.f.text, p.low, start, end, family) if h >= 0]
    for h in hits:
        if p.f.string_at(h):
            return False
        a, b = p.chain(h)
        words = _words_of(p.segments(a, b)[-1])
        if p.char(b) != "[" or not p.segments(a, b)[-1][:1].isupper() or not set(words) & _NAMES:
            return False
    return bool(hits)


def _kept_in_a_test(p: _Places, start: int, end: int) -> tuple[str, str] | None:
    """A certificate in a test that is a field of a record, or a piece of a longer text, and that no call takes."""
    at = p.f.text.find("-----BEGIN ", start, end)
    if at < 0:
        return None
    string = p.f.string_at(at)
    first = string[0] if string else max(p.f.text.rfind('"', start, at), p.f.text.rfind("'", start, at))
    if first < 0:
        first = at
    before = p.f.text[first:at]
    said = ""
    if before.strip("\"'`<~-\n\r \t") and "\n" not in before:
        said = "test_data"
    else:
        i = p.before(first)
        if p.char(i) == ":" or p.bare[max(0, i - 1):i + 1] == "=>":
            said = "field"
    return ("not_established", said) if said and not _handed_on(p, first) else None


def _handed_on(p: _Places, first: int) -> bool:
    """`text = "..."` and `callback(text)`: the text, or the record it is in, stands in a call, or its name does, in this file."""
    if _around(p, first):
        return True
    opener = p.f.opener(first)
    while opener >= 0 and (p.bare[opener] == "[" or p.bare[opener] == "{" and p.block(opener) == "literal"):
        first, opener = opener, p.f.opener(opener)
    i = p.before(first)
    name = p.word_before(i) if p.char(i) == "=" else ""
    at = p.bare.find(name) if name else -1
    while at >= 0:
        if p.bare[at - 1:at] not in _WORD and p.bare[at + len(name):at + len(name) + 1] not in _WORD and _around(p, at):
            return True
        at = p.bare.find(name, at + 1)
    return False


def _of_code(p: _Places, row: dict[str, Any], line: int) -> tuple[str, str] | None:
    start, end = p.f.span(line)
    family, reason = row["algorithm"], row.get("use_reason")
    if family in _PUBLIC_KEY and (said := _of_a_library(p, start, end)):
        return "mention", said
    if reason in ("constant_of_an_operation", "consumer_not_seen") and _looked_up(p, start, end, family):
        return "mention", "lookup"
    if row["use"] != "use":
        return None
    if row.get("certificate"):
        return row.get("in_test_code") and _kept_in_a_test(p, start, end) or kept.of_code(p, row, line)
    if reason == "option":
        at = _key_at(p, start, end, "alg")
        if at >= 0 and any(name in _JSON for name in _around(p, at)) and not _signs(p):
            return "mention" if row.get("in_test_code") else "not_established", "unsigned_token"
        for key in ("keyType", "key_type"):
            at = _key_at(p, start, end, key)
            if at >= 0 and (around := _around(p, at)):
                words = set(_words_of(around[0]))
                if words & _STORES and not words & _MAKES:
                    return "mention", "stored"
    if p.ext in (".rb", ".rake", ".php") and _ends_a_text(p, line, start, end, family):
        return "mention", "text"
    if p.ext in (".cs", ".java", ".kt", ".ts") and reason == "creates" and _returns_settings(p, start, end):
        return "mention", "settings_object"
    return kept.of_code(p, row, line) if family in _PUBLIC_KEY else None


def _is_file_name(line: str, family: str) -> bool:
    """Whether the line names the family in the path of a source file alone: `- 'src/hash/sha1_block.rb'`."""
    low = line.lower()
    hits = [h for h in _hits(line, low, 0, len(line), family) if h >= 0]
    for h in hits:
        a, b = h, h
        while a > 0 and line[a - 1] not in " \t\"',:=[]{}<>":
            a -= 1
        while b < len(line) and line[b] not in " \t\"',:=[]{}<>\r\n":
            b += 1
        path = line[a:b].replace("\\.", ".").rstrip("$)")
        if "/" not in path or not (path.lower().endswith(_SOURCE) or "*" in path):
            return False
    return bool(hits)


def label(evidence: dict[str, list[dict[str, Any]]], counts: dict[str, Any],
          lines_of: Callable[[str], list[str] | None]) -> None:
    """Lower the rows that are no use of their family, and count `use_counts` again."""
    texts: dict[str, list[str] | None] = {}
    files: dict[str, _Places] = {}
    lowered: list[dict[str, Any]] = []
    moves: list[tuple[str, dict[str, Any], int, str, str]] = []
    changed = False
    for category in ("source_code", "iac"):
        for row in evidence.get(category) or ():
            if row.get("use") not in ("use", "not_established") or not row.get("algorithm") or not isinstance(row.get("line"), int):
                continue
            path = row["path"]
            if path not in texts:
                texts[path] = lines_of(path)
            lines, line = texts[path], row["line"] - 1
            if lines is None or not 0 <= line < len(lines) or len(lines[line]) > _LONGEST_LINE:
                continue
            ext = pathname.suffix(path).lower()
            if ext not in _LABEL_CODE or ext == ".json":
                if ext in _SETTINGS_OF_TOOLS and row.get("use_reason") in ("not_settled", "setting") and _is_file_name(lines[line], row["algorithm"]):
                    row["use"], row["use_reason"] = "mention", "file_name"
                    changed = True
                elif row["use"] == "use" and (row["algorithm"] in _PUBLIC_KEY or row.get("certificate")) and (said := kept.of_data(path, ext, lines, line, row)):
                    row["use"], row["use_reason"] = said
                    changed = True
                continue
            if path not in files:
                files[path] = _Places("\n".join(lines), ext, path)
            said = _of_code(files[path], row, line)
            if (said is None or said == ("not_established", "key_material")) and row["use"] == "use" and row["algorithm"] in _PUBLIC_KEY and (there := kept.moved(files[path], row, line)):
                said = "mention", "constant"
                moves.append((category, row, *there, lines[there[0]].strip()[:200]))
            if said:
                row["use"], row["use_reason"] = said
                changed = True
                if said[1] in _OF_A_LIBRARY:
                    lowered.append(row)
    for move in moves:
        _to_its_use(evidence, *move)
    if lowered:
        _not_lost(evidence, lowered)
    if changed:
        _count(evidence, counts)


def _to_its_use(evidence: dict[str, list[dict[str, Any]]], category: str, row: dict[str, Any], line: int, name: str, text: str, path: str = "") -> None:
    """The line that hands the constant to an operation is the use: its own row, or one more behind the constant's."""
    rows, path = evidence[category], path or row["path"]
    said = {"use": "use", "use_reason": "constant_of_an_operation"}
    row["used_at"] = f"{path}:{line + 1}"
    there = [r for r in rows if r.get("path") == path and r.get("line") == line + 1 and r.get("algorithm") == row["algorithm"]
             and r.get("evidence_kind") not in ("comment", "ban")]
    if not there:
        new = {**{k: v for k, v in row.items() if k not in ("operation", "used_at") and not k.startswith("certificate") and (path == row["path"] or not k.startswith("owners"))},
               "path": path, "line": line + 1, "excerpt": text, **said}
        own = {"role": remediation.role_of(new), "operation": remediation.operation_of(new)}        # of its own line, not of the constant's
        rows.insert(next(i for i, r in enumerate(rows) if r is row) + 1, {
            **new, "description": f"{row.get('description')}; read through the constant {name}", **{k: v for k, v in own.items() if v}})
    elif not any(r.get("use") == "use" for r in there):
        there[0].update(said)


def _not_lost(evidence: dict[str, list[dict[str, Any]]], lowered: list[dict[str, Any]]) -> None:
    open_ = {row["algorithm"] for items in evidence.values() for row in items
             if isinstance(row, dict) and row.get("algorithm") and row.get("use") in ("use", "not_established")}
    for row in lowered:
        family = row["algorithm"]
        if family not in open_ and not any(k in open_ for k in _COVERED_BY.get(family, ())):
            row["use"] = "not_established"


def declarations(section: dict[str, Any], lines_of: Callable[[str], list[str] | None]) -> None:
    """`uint32_t arc4random(void);` and the body of it are no call: the rows of the hash and cipher section."""
    files: dict[str, _Places | None] = {}
    changed = False
    for row in section["places"]:
        ext = pathname.suffix(row["path"]).lower()
        if row.get("use") != "use" or row.get("how") != "call" or ext not in _CPP or not isinstance(row.get("line"), int):
            continue
        path = row["path"]
        if path not in files:
            lines = lines_of(path)
            files[path] = _Places("\n".join(lines), ext, path) if lines is not None else None
        p = files[path]
        if p is None or not 0 < row["line"] <= len(p.f.starts):
            continue
        start, end = p.f.span(row["line"] - 1)
        if end - start > _LONGEST_LINE:
            continue
        name = str(row.get("symbol") or "")
        # `member` is for classes, and a body after `struct config *new(void)` can look like one
        said = [p.defines(a, b, opener) and not p.member(a) for a, b, opener in _calls(p, start, end) if p.segments(a, b)[-1] == name]
        if said and all(said):
            row["use"], row["use_reason"] = "mention", "declaration"
            changed = True
    if changed:
        _count({"symmetric": section["places"]}, section["use_counts"])


def is_number(line: str, at: int, name: str) -> bool:
    """Whether the letters at `at` are digits of a hexadecimal number: `ed448c02` between others, `0xed25519a`, a digest."""
    a, b = at, at + len(name)
    while a > 0 and line[a - 1] in _WORD:
        a -= 1
    while b < len(line) and line[b] in _WORD:
        b += 1
    run = line[a:b]
    if run[:2] in ("0x", "0X"):
        return all(c in _HEX or c in "_uUlL" for c in run[2:])
    if len(run) == len(name) or not all(c in _HEX for c in run) or run != run.lower() and run != run.upper():
        return False
    before = line[a - 1:a]
    if before == "#" or line[max(0, a - 2):a] == "\\x" or len(run) >= 16 or b < len(line) and line[b] == "-" and len(run) == 8:
        return True
    others, i = 0, 0
    while i < len(line):
        if line[i] not in _WORD:
            i += 1
            continue
        j = i
        while j < len(line) and line[j] in _WORD:
            j += 1
        word = line[i:j]
        others += i != a and len(word) >= 5 and all(c in _HEX for c in word) and any(c.isdigit() for c in word)
        i = j
    left = run[:at - a] + run[at - a + len(name):]
    alone = before in ("", "'", '"', "`", " ") and line[b:b + 1] in ("", "'", '"', "`", "\r")
    return others >= 2 or alone and any(c in "0123456789" for c in left)


def numbers(rows: list[dict[str, Any]], lines_of: Callable[[str], list[str] | None]) -> None:
    """Take a family out of a line that spells it only inside hexadecimal numbers. Ed25519 and Ed448 are the names whose
    letters are all such digits; the row stays, as one that names nothing."""
    texts: dict[str, list[str] | None] = {}
    for row in rows:
        name = {"Ed25519": "ed25519", "Ed448": "ed448"}.get(str(row.get("algorithm")))
        if name is None or row.get("evidence_kind") in ("comment", "ban") or not isinstance(row.get("line"), int):
            continue
        if row["path"] not in texts:
            texts[row["path"]] = lines_of(row["path"])
        lines = texts[row["path"]]
        if lines is None or not 0 < row["line"] <= len(lines) or len(lines[row["line"] - 1]) > _LONGEST_LINE:
            continue
        line = lines[row["line"] - 1]
        low = line.lower()
        at, found = low.find(name), []
        while at >= 0:
            found.append(is_number(line, at, name))
            at = low.find(name, at + 1)
        if found and all(found) and "eddsa" not in low:
            row["evidence_kind"], row["not_a_use_rule"] = "comment", "number"
