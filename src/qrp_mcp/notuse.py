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
  (`fn helper(rsa_config: &str)`);
* `place_code`: a quoted code of two or three letters, also after a country's (`'KZG'`, `"FR-RC4"`), in a
  table with at least twenty others of the same form that are no word of cryptography.

A row is closed only where the scanner itself no longer gives it once these texts and names are
blanked: what else the line says keeps it (`help="RSA or EC", default="RSA"`). An allow-list
(`algorithms=["ES256"]`, `HostKeyAlgorithms`) has no such name and is not touched.
"""

from __future__ import annotations

import bisect
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

from . import filecalls, keyuse, noise, pathname, symuse
from .bodies import Tree
from .declared import (_DEFINES_FUNCTION, _LONGEST_LINE, _PROSE, _SELECTS, _TOKENS_OF, _C_LIKE, _WORDS,
                       _File, _display_value, _declared_name, _list_name, _refers, _selects_with, folded, holds_name)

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

# An airport, a place, a country or a unit by its short code (`('KZG', 'KZG (Kitzingen)')`, `"FR-RC4"`): a text that is
# only such a code, in a table of them. The table decides, not the word: this many other codes of the same length and
# place, few of them a word of cryptography.
_CODE = re.compile(r"""(["'])((?:[A-Z]{2}[- ])?[A-Z0-9]{2,3})\1""")
_CODES_NEAR = 120               # lines looked at on each side
_CODES_LEAST = 20
_CODES_LIMIT = 4000             # of one window: a longer one is decided by its first
_CRYPTO_CODES = frozenset("""3DE AEA AES ARC BLS CBC CCM CFB CHA CMS CRL CSR CTR DER DES DH DHE DSA DSS EAX EC ECB ECC ENC
ES2 ES3 ES5 GCM GOS HKD HMA HQC HSS IKE JWE JWK JWS JWT KDF KEM KEX KEY KW KZG LMS MAC MD MD2 MD4 MD5 NTR OCB OFB OID OKP PBE PEM PGP
PKI PRF PS2 PS3 PS5 PSK PSS RC2 RC4 RC5 RC6 RNG RS1 RS2 RS3 RS5 RSA SHA SIG SIV SM2 SM3 SM4 SM9 SRP SSH SSL TLS X25 X44 XOF
XTS""".split())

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
        if ext not in _HCL:
            for n in lines:
                self._place_codes(n)

    def _line_codes(self, n: int) -> list[tuple[int, int, str, tuple[int, str, str, str]]]:
        """Each text of a line that is only a short code: start, end, its last part, and its form -- length, the
        separator, what stands before it in its brackets or list, and what follows."""
        start, end = self.f.span(n)
        text = self.f.text[start:end]
        out = []
        for m in _CODE.finditer(text):
            code = m.group(2)
            split = len(code) > 3
            head = text[:m.start()]
            lead = head[max(map(head.rfind, ",([{")) + 1:].strip(" \t")
            if lead and (lead[-1] not in ":=>-" or lead[-2:] == "=="):      # `case "RC4":`, `mode == "RC4"`: a choice
                continue
            follows = text[m.end():].lstrip(" \t\r")[:1]
            out.append((start + m.start(2), start + m.end(2), code[3:] if split else code,
                        (len(code), code[2] if split else "", lead, "," if follows in ("", ")", "]", "}") else follows)))
        return out

    def _place_codes(self, n: int) -> None:
        here = [c for c in self._line_codes(n) if c[2] in _CRYPTO_CODES]
        if not here:
            return
        f = self.f
        near: list[tuple[int, int, str, tuple[int, str, str, str]]] = []
        for k in range(max(0, n - _CODES_NEAR), min(len(f.starts), n + _CODES_NEAR + 1)):
            if f.span(k)[1] - f.span(k)[0] <= _LONGEST_LINE and len(near) < _CODES_LIMIT:
                near += self._line_codes(k)
        start, end = f.span(n)
        for a, b, _, form in here:
            others = {f.text[x:y] for x, y, _, other in near if other == form}
            crypto = {w for w in others if w[-3:].lstrip("- ") in _CRYPTO_CODES}
            if len(others) - len(crypto) < _CODES_LEAST or len(crypto) * 5 > len(others):
                continue
            self.spans.append((a, b, "place_code", None, None, True))
            # The label that begins with the code: `KZG (Kitzingen, Bavaria, DE)`.
            code = f.text[a:b]
            for m in re.finditer(r"""(["'])""" + re.escape(code) + r"(?= [^A-Za-z0-9])", f.text[start:end]):
                self.spans.append((start + m.end() - len(code), start + m.end(), "place_code", None, None, True))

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
    return bool(lists or _CODE.search(line) or (ext not in _C and _MAY_SHOW.search(line)) or (ext not in _DATA and _MAY_NAME.search(line)))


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
            written = raw.decode("utf-8", "replace")
            text = folded(written)
            lowered = text.lower()
            if not any(holds_name(n, text, written) for n, _ in names) and not any(k in lowered for k in keys):
                continue
            f = _File(text, suffix)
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


# -- Row 1031: use or mention -----------------------------------------------------------------
# Every located row says `use` (use, mention, not_established) and `use_reason`. The rows, their
# `evidence_kind` and all that is counted from them stay as they are; the two fields are added last.
# A row is (line, family), so each word of the family on the line is read in its own place and the
# strongest reading wins: use, then not_established, then mention. What the grammar does not
# settle is `not_established`. No regular expression here: the Rust twin compares the same bytes.

_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_SPACE = " \t\r\n"
_SOMETHING = re.compile(r"[^ \t\r\n]")
_Said = tuple[str, str]
_LABEL_CODE = frozenset(_TOKENS_OF) - {".json"} | _C_LIKE
_CPP = _C | {".cxx"}

# Words of a name (`_words_of`). What a function does is read from the words of its last segment.
_OPERATES = frozenset("""generate gen newkeys keygen genkey keypair create make new build init setup begin start prepare load read parse
import from open decode unmarshal sign signs signer signing signature verify verifies verifier verification check validate encrypt
encryptor decrypt decryptor encipher decipher seal unseal wrap unwrap encapsulate decapsulate encapsulation decapsulation encaps decaps derive agree agreement
exchange compute shared digest hash hmac mac update final finalize hexdigest instance recover
connect accept handshake negotiate issue request multiply scalarmult mult prove""".split())
_BEGINS = frozenset("generate gen keygen create make new load read parse import from decode unmarshal sign verify encrypt decrypt derive".split())
_TEXT_TYPES = frozenset("buffer string bytes array uint8array bigint list set vec integer stringbuilder encoding utf8 path".split())
# A constant with such a name is a text of the program's own, whatever it is handed to.
_TEXT_NAME = frozenset("label info context prefix suffix domain magic header message msg banner title name desc description usage help".split())
_MEASURES = frozenset("len length size sizes bytes max min count num offset magic prefix bits exponent multiplier rows columns dimension rounds iterations shift modulus".split())
# A key's check, a point or a message is no operation of its own.
_DESCRIBES = frozenset("desc descriptor method ops impl vtable".split())
_CHECKS = frozenset("validate check ensure valid".split())
_PARTS = frozenset("""point block message msg packet event args attribute attributes value parms session record entry serializer deserializer
comparator formatter listener request response reply converter factory info""".split())
# What a key or a value is written out as; a table's entry; the owner of a lookup by name or number.
_EXPORTS = frozenset("export serialize marshal".split())
_FORMS = frozenset("blob bytes string str der pem hex json jwk jwks bin mpint slice base64 array buffer oid nid name text".split())
_RECORDS = frozenset("mechanism mechanisms descriptor entry attribute attributes capability capabilities info".split())
_CHOSEN_BY = frozenset("curve curves scheme schemes suite attributes attribute".split())
# An object that only names an algorithm or holds its parameters: `RSA_SignMechanism(...)`, `MlDsaConstants mode(m)`.
_ONLY_NAMES = frozenset("constants mechanism mechanisms oid identifier algorithm algorithms".split())
_ONLY_NAMES_CPP = _ONLY_NAMES | frozenset("parameters params mode info traits".split())
_LOOKUPS = frozenset("from try parse create of new get value for by lookup find".split())
_NUMBERED = frozenset("msg message packet".split())
_CONVERTS = frozenset("algorithm algorithms alg type kind name id oid identifier".split())
_ITERATES = frozenset("forEach shift pop map each iter stream entries items values keys filter some every flatMap each_with_index".split())
_FACTORY = frozenset("signer cipher digest generator mac hash hasher encryptor decryptor verifier".split())
_PICKS = frozenset("supported best default allowed preferred available expected valid known requested".split())
_KEY_WORDS = frozenset("key keys priv pub private public sk pk signer keypair pkey".split())
_KEYED = frozenset("sign verify encrypt decrypt derive agree exchange encapsulate decapsulate encaps decaps wrap unwrap seal".split())
_FREES = frozenset("free destroy clear cleanup zero zeroize zeroise wipe dispose release delete cleanse memzero erase drop close".split())
_ACCESSES = frozenset("""size len length bits bytes name names string str tostring pem der hex type kind id curve params equals equal
eq format clone copy describe info label comment fingerprint marshal serialize export dump dumps print is has supports supported public
to text display repr index count hashcode json""".split())
_SETS = frozenset("algorithm algorithms cipher ciphers ciphersuites curve curves group groups padding scheme sigalgs".split())
_COMPARE_CALLS = frozenset("""strcmp strncmp strcasecmp strncasecmp stricmp memcmp strstr equals equalsignorecase compare compareto
startswith endswith hasprefix hassuffix includes contains indexof has isinstance assertequal assertequals assert assertthat asserttrue
assertfalse assertin asserteq assertne expect expected toequal tobe toequals tostrictequal tocontain tomatch match matches equal notequal
ismember inarray member assertisinstance issubclass require qcompare qverify haskey eq arrayequal streq strictequal deepequal
deepstrictequal containskey should equalfold hasattr assertsame containsstring""".split())
_LOGS = frozenset("""log debug info warn warning error err fatal trace print printf println eprintln eprint fprintf sprintf snprintf
format puts echo panic bail throw raise exception write_line writeline logger console errorf infof debugf warnf fatalf fprintln sprint
errornew strerror perror syslog nslog critical notice die abort usage help message msg describe todo unimplemented unreachable
anyhow ensure write writeln""".split())
_TESTS = frozenset("it describe test context specify run subtest displayname suite scenario xit fit feature".split())
_HOLDERS = frozenset("""of aslist list set array vec arrayof listof setof mapof freeze byte bytes str string some ok box borrowed owned rc arc map dict
tuple frozenset sorted hashset hashmap hashtable ordereddict slice text sizeof offsetof literal entry pair toarray into
newhashset immutablelist immutableset buildlist maketuple makepair forwardastuple""".split())
_CONTAINS = frozenset("push append add insert extend put concat join unshift addall emplace pushback emplaceback".split())
_MAKES_ONE = frozenset("make_unique make_shared make_optional unique_ptr shared_ptr allocate_shared emplace new".split())
_CHOOSES = frozenset("""alg algs algo algos algorithm algorithms curve curves cipher ciphers ciphersuite ciphersuites suites kex kem kems
hash digest digestmod kdf prf hmac mac macs padding scheme schemes mechanism group groups keytype crv kty signature sigalg sigalgs
serverhostkey hostkeyalgorithms signingmethod type method""".split())
_OPTION = frozenset("""alg algs algo algorithm algorithms curve namedcurve cipher ciphers ciphersuites kex kem digestmod padding prf kdf
crv kty serverhostkey signaturealgorithm signaturealgorithms sigalg sigalgs keyalgorithm hostkeyalgorithms kexalgorithms
curvepreferences publickeyalgorithm keytype signingmethod signingalgorithm keyspec customermasterkeyspec""".split())
# The members of a Web Crypto algorithm that no other `{ name: ... }` has (W3C, RsaHashedKeyGenParams, EcKeyGenParams).
_WEB_CRYPTO = ("namedCurve", "modulusLength", "publicExponent", "hash")
_SHOWN = frozenset("desc description name title label help message text caption tooltip placeholder comment reason summary note usage".split())
_TYPE_WORD = frozenset("class struct enum interface trait type typedef record object namespace module mod package impl union protocol extension actor".split())
_FUNCTION_WORD = frozenset("def fn func fun function sub".split())
_CONTROL = frozenset("if while for foreach switch match when unless until elif elsif else catch return and or not in do guard loop with".split())
_NOT_TYPE = frozenset("""return else case throw goto new delete using not and or in is if while await yield move defer go typeof assert do
extends implements instanceof as throws raise sizeof print echo when from import""".split())
_MODIFIERS = frozenset("""pub public private protected internal static final const constexpr inline extern virtual abstract async unsafe
override open export default readonly sealed synchronized native external suspend explicit friend mut volatile crate super let var val
auto partial""".split())
_ERRORS = frozenset("error exception err errors exceptions failure".split())
_COMMANDS = ("openssl ", "ssh-keygen", "keytool ", "gpg ", "certtool", "cosign ", "cfssl", "certbot", "-newkey", "genrsa",
             "ssh-keyscan", "dnssec-keygen", "New-SelfSignedCertificate", "minisign", "easyrsa", "step ca", "step certificate")
# The names under which a configuration file chooses, beside _OPTION: openssl.cnf's req section, ipsec.conf, the KMS
# of a cloud provider, and the operations themselves (`"signing": "ECDSA-P256"`).
_SETTING = frozenset("""defaultmd defaultbits ike esp ah phase2alg customermasterkeyspec keyspec signing sign signature tokensignature
encryption encrypt keyexchange keyagreement policy securitypolicy ppk""".split())
# Files of directives, one on a line, and the words their lists stand under (nginx, Apache, HAProxy, OpenVPN, sshd).
_DIRECTIVES = frozenset({".conf", ".cfg", ".cnf", ".ovpn", ".ini", ".vhost"})
# Swift, whose types say what is made, and the languages no lexer here reads: only the operation written out, as CryptoKit, Security and Solidity document it.
_DOCUMENTED = {
    ".swift": ("signing.privatekey(", "signing.publickey(", "keyagreement.privatekey(", "keyagreement.publickey(", ".signature(for:",
               "isvalidsignature(", "sharedsecretfromkeyagreement(", "seckeycreaterandomkey(", "seckeycreatesignature(",
               "seckeyverifysignature(", "ksecattrkeytype as string: ksecattrkeytype"),
    # AWS KMS, the request a key is made, used or agreed with; russh, the hash an RSA key signs the login with (RFC 8332).
    ".java": (".keyspec(keyspec.", ".signingalgorithm(signingalgorithmspec.", ".encryptionalgorithm(encryptionalgorithmspec.",
              ".keyagreementalgorithm(keyagreementalgorithmspec."),
    ".cs": ("keyspec = keyspec.", "signingalgorithm = signingalgorithmspec.", "encryptionalgorithm = encryptionalgorithmspec.",
            "keyagreementalgorithm = keyagreementalgorithmspec."),
    # jsonwebtoken's Header::new and Validation::new; ssh-key's PrivateKey::random.
    ".rs": (".best_supported_rsa_hash()", "header::new(algorithm::", "validation::new(algorithm::", "privatekey::random("),
    ".php": ("private_key_type' => openssl_keytype_", 'private_key_type" => openssl_keytype_'),        # openssl_pkey_new
    ".sol": ("ecrecover(", "ecdsa.recover(", "ecdsa.tryrecover(", "p256.verify"),
    ".vy": ("ecrecover(",)}
_DOCUMENTED[".kt"] = _DOCUMENTED[".java"]
_STORES = frozenset({".p12", ".pfx", ".jks", ".jceks", ".keystore", ".der", ".crl", ".p7b", ".cer", ".crt"})
_CODE_WITHOUT_LEXER = frozenset({".groovy", ".gradle", ".sol", ".vy", ".move", ".cairo", ".circom"})
_NAMED_LISTS = frozenset("curves groups sigalgs ciphers macs kexalgorithms integrity authentication".split())
_LOADS_FILE = ("tune.ssl.default-dh-param", "hostcertificate", "hostkey", "identityfile", "ssl_certificate", "sslcertificate", "keyfile", "certfile",
               "tls_cert", "tls_key", "privatekey", "private_key", "kexalgorithms", "pubkeyaccepted", "ciphers", "ssl_ciphers",
               "ssl_ecdh_curve", "ssl_groups", "tlsecdhcurves", "ssl_protocols", "hostkeyalgorithms", "ciphersuites", "ssl.keystore", "macs", "casignaturealgorithms", "kexalgorithm", "ssl_conf_command")
_SCRIPT = frozenset({".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".ksh", ".fish"})

# The spellings of a family, lower case. A spelling of four letters or fewer must begin or end a word
# of the name (`universal` holds no RSA); a longer one may stand anywhere.
_SPELLED = {
    "RSA": ("rsa", "rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "pkcs1", "pkcs_1", "pss", "oaep",
            "publicencrypt", "privatedecrypt", "privateencrypt", "publicdecrypt", "1.2.840.113549.1.1"),
    "DSA": ("dsa", "dss"),
    "Schnorr": ("schnorr", "frost_core"),
    "ECDSA": ("ecdsa", "es256", "es384", "es512", "nistp", "p256", "p384", "p521", "secp256", "prime256", "ecc", "ec"),
    "ECDH": ("ecdh", "ecies", "x9_62", "nistp", "p256", "p384", "p521", "ec"),
    "EC": ("ec", "ecc", "ecdsa", "ecdh", "ecies", "nistp", "p256", "p384", "p521", "secp", "prime256", "brainpool", "sect", "elliptic",
           "es256", "es384", "es512", "1.3.132.0", "1.2.840.10045"),
    "DH": ("dh", "dhe", "diffie", "hellman", "modp", "ffdhe"),
    "Ed25519": ("ed25519", "eddsa", "1.3.101.112"), "Ed448": ("ed448", "eddsa"), "EdDSA": ("eddsa", "ed25519", "ed448"),
    "X25519": ("x25519", "curve25519", "cv25519", "1.3.101.110", "crypto_box", "cryptobox"), "X448": ("x448", "curve448"),
    "ML-KEM": ("mlkem", "ml_kem", "ml-kem", "kyber"), "ML-DSA": ("mldsa", "ml_dsa", "ml-dsa", "dilithium"),
    "SLH-DSA": ("slhdsa", "slh_dsa", "slh-dsa", "sphincs"),
    "SHA1": ("sha1", "sha-1", "sha_1", "ssha"), "MD5": ("md5",), "MD4": ("md4",), "MD2": ("md2",),
    "RC4": ("rc4", "arcfour", "arc4"), "RC2": ("rc2",), "DES": ("des",),
    "3DES": ("3des", "tripledes", "triple_des", "triple-des", "desede", "des_ede", "des-ede", "des3", "des_3"),
    "NTRU": ("ntru", "sntrup"),
    "Pairing": ("pairing", "bls12", "bn254", "bn256", "altbn", "miller"), "BLS": ("bls",),
}


@lru_cache(maxsize=1 << 16)
def _words_of(name: str) -> list[str]:
    """(Kept for the next caller: read it, do not change it.) `getInstance` -> get, instance; `EVP_PKEY_get1_RSA` -> evp, pkey, get, rsa; `X25519Identity`."""
    out, at = [], 0
    for i in range(1, len(name) + 1):
        if i < len(name):
            a, b = name[i - 1], name[i]
            cut = (b == "_" or a == "_" or b == "$" or (a.islower() or a.isdigit()) and b.isupper()
                   or a.isupper() and b.isupper() and i + 1 < len(name) and name[i + 1].islower())
            if not cut:
                continue
        word = name[at:i].strip("_$").lower()
        if word:
            out.append(word)
            if word in ("get0", "get1", "set0", "set1"):
                out.append(word[:3])
        at = i
    return out


def _flat(name: str) -> str:
    return name.replace("_", "").replace("-", "").replace("$", "").lower()


def _number(word: str) -> bool:
    """Whether a name's last word is a number's format: u64, be32, storage."""
    return word == "storage" or word != word.rstrip("0123456789") and word.rstrip("0123456789") in ("u", "i", "int", "uint", "signed", "unsigned", "be", "le")


def _verb(segments: list[str], ext: str) -> str:
    return _verb_of(tuple(segments), ext)


@lru_cache(maxsize=1 << 16)
def _verb_of(segments: tuple[str, ...], ext: str) -> str:
    """`use`, `free`, `accessor`, `cast`, `compare`, `log`, `test`, `holder`, `contain` or `` of
    the function with this name."""
    last = segments[-1]
    flat, words = _flat(last), _words_of(last)
    if not words:
        return ""
    if flat.endswith(("getdigestbyname", "getcipherbyname", "getdiffiehellman", "fingerprintlegacymd5")) \
            or last in ("X25519", "X448") and ext in _CPP:          # BoringSSL's X25519(shared, private, peer)
        return "use"                                                # EVP_get_digestbyname("sha1"): the hash an operation is given
    if flat in ("opensslpkeygetpublic", "opensslpkeygetprivate", "opensslgetpublickey", "opensslgetprivatekey"):
        return "use"                                                # PHP: reads the key out of its PEM, no field of an object
    if flat in ("rsaencode", "rsadecode"):
        return "use"                                                # m^e mod n under another word: its body says it
    if words[0] == "log" and len(words) > 1 and words[1] not in ("in", "on"):
        return "log"                                                # log_build_warn_hmac(log, WINPR_MD_MD5)
    if last.upper() == last and ext in _CPP and not set(words) & (_OPERATES - {"begin", "start", "open", "setup", "issue", "request", "update",
                                                                                "final", "check", "import", "load", "init"}) and set(words) & _OPERATES:
        return ""                                                   # LIST_BEGIN(...), PROVIDE_INIT(...): a macro that only opens something
    if words[-1] in ("padding", "option", "options", "arg", "args") and words[0] in ("parse", "read", "load"):
        return ""                                                   # parse_rsa_padding(arg)
    if words[-1] == "update" and len(words) > 1 and words[-2] in ("group", "groups", "algo", "algos", "list", "state", "config", "settings"):
        return ""
    if "wrap" in words and set(words) & {"private", "pkey"} and "un" not in words:
        return "cast"                                               # wrapRsaPrivateKey(asn1): a key put in another envelope
    if ext in _CPP and len(words) > 2 and words[-2] == "from" and words[-1] in ("str", "string", "chars") \
            and not set(words) & (_KEY_WORDS | {"create", "new", "parse", "load"}):
        return "holder"                                             # chunk_from_str("nistp521")
    if words[-1] == "ptr" and last.upper() == last and ext in _CPP:
        return "cast"                                               # CK_ECDH1_DERIVE_PARAMS_PTR(p)->pPublicData
    if flat in _LOGS or len(segments) > 1 and _flat(segments[-2]) in ("log", "logger", "logging", "console", "slog", "klog", "tracing", "fmt"):
        return "log"
    if flat in _COMPARE_CALLS or words[0] in ("assert", "expect"):
        return "compare"
    if flat in _TESTS:
        return "test"
    if set(words) & _ERRORS:
        return "log"
    if flat in _HOLDERS:
        return "holder"
    if flat in _CONTAINS:
        return "contain"
    if len(segments) > 1 and flat in ("from", "valueof", "getbytes") and _flat(segments[-2]) in _TEXT_TYPES:
        return "holder"
    if len(segments) > 1 and _words_of(segments[-2])[-1:] and _words_of(segments[-2])[-1] in _CONVERTS and (last[:1].isupper() or words[0] == "new"):
        return "holder"                                             # KeyAlgorithm::MlDsa(...), ObjectIdentifier::new_unwrap("1.3.101.112")
    if ext in _CPP and (last in ("begin", "end") or words[-1] == "convert" or _number(words[-1]) and ("from" in words or "read" in words)):
        return "cast"                                               # out.begin(), signature_convert(...), scalar_from_u64(...), read_be32(...)
    if ext in _CPP and ("from" in words and set(words[:words.index("from")]) & {"pub", "pubkey"} or "keypair" in words) \
            and words[-1] in ("pub", "pubkey") and not set(words) & (_KEYED | (_BEGINS - {"from"})):
        return "accessor"                                           # xonly_pubkey_from_pubkey(...), keypair_xonly_pub(...)
    if ext in _CPP and words[-1] == "verify" and words[-2:-1] and words[-2] in ("seckey", "privkey"):
        return ""                                                   # ec_seckey_verify(key): whether a number is a key
    # Row 1031, second round: what turns a key into bytes, a name into an identifier, or a type into its neighbour.
    keyed = max([i for i, w in enumerate(words) if w in _KEYED] or [-1])
    if any(w in _EXPORTS and i > keyed for i, w in enumerate(words)):
        return "accessor"                                           # sign_export_private_key(...)
    written = words[0] in _KEYED and not set(words) & (_KEY_WORDS | {"signature"})      # encryptMD5ToString(data): it encrypts, and writes the result
    if any(w == "to" and i and i > keyed and words[i + 1:i + 2] and words[i + 1] in _FORMS for i, w in enumerate(words)) and not written:
        return "accessor"                                           # ed25519_signature_to_blob(sig)
    if any(w in ("from", "into", "as") and words[i - 1] in ("type", "types", "nid", "oid", "id", "alg", "algorithm", "name", "kind")
           for i, w in enumerate(words) if i):
        return "cast"                                               # types_from_17_35(...), nid_from_name(...)
    if ext in _CPP and words[-2:] == ["sig", "new"]:
        return ""                                                   # ECDSA_SIG_new(): room for a signature
    if words[-2:] == ["get", "signature"] and ext in (".swift", ".kt", ".ts", ".js", ".py"):
        return ""                                                   # key_record_get_signature(r): reads one, or signs
    if "get" in words[1:] and words[-1] in _KEY_WORDS and not set(words[words.index("get", 1):]) & (_KEYED | {"generate", "gen", "load"}):
        return "accessor"                                           # dh_keypair_get_keys(...)
    if words[-1] in ("oid", "nid", "id") and len(words) > 1 and keyed < 0 and not set(words) & (_BEGINS | {"new", "by", "for", "with", "set", "get"}):
        return ""                                                   # rsa_hash_alg_oid(...)
    if words[-1] in _RECORDS and "register" in words:
        return ""
    if flat.startswith("extend"):
        return "contain"
    if words[0] in ("match", "matches", "compare") and keyed < 0:
        return "compare"
    if ext == ".go" and segments[0] in ("io", "binary", "bufio", "bytes"):
        return ""
    if ext in (".go", "go") and len(segments) > 1 and last[:3] == "Sum" and last[3:].isdigit() | (last == "Sum"):
        return "use"                                                # sha1.Sum(data), sha256.Sum256(data)
    if ext == ".go" and words[0] == "from" and "key" in words and not set(words) & (_FORMS | {"raw", "seed", "pkcs1", "pkcs8"}):
        return "cast"                                               # fromRsaPublicKey(key): a key written as a JWK
    if words[-1] in _RECORDS and set(words) & {"new", "create", "make", "build", "add", "register", "init"} and keyed < 0:
        return ""                                                   # new_mechanism(CKM_RSA_PKCS, ...): an entry of a table
    if words[-1] in _CONVERTS and len(words) > 1 and words[-2] not in ("by", "from", "for", "with", "new", "set") \
            and words[0] in ("load", "read", "parse", "decode", "import", "lookup", "find") and keyed < 0:
        return ""
    if len(segments) > 1 and words[0] in _LOOKUPS and segments[-2][:1].isupper():
        owner = _words_of(segments[-2])
        if owner[-1] in _CHOSEN_BY or owner[-2:] == ["parameter", "set"] or "instance" not in words and owner[-1] in _ONLY_NAMES_CPP:
            return ""                                               # EcCurve::from_oid(oid), RsaAttributes::parse(...)
    if ext == ".go" and words[0] == "new" and words[-1] in _CONVERTS and len(words) > 2 and keyed < 0:
        return ""                                                   # NewSignatureAlgorithm("ES256"): a name of the library's own table
    if words[-1] in ("bits", "bitlen", "len", "length", "size") and "set" not in words \
            and (words[0] not in _BEGINS or set(words) & {"min", "max", "default"}) or "get" in words and set(words) & {"min", "max"}:
        return "accessor"                                           # keygen_min_bits(PGP_PKA_RSA), ecdsa_get_min_hash(curve)
    if words[-1] == "key" and "check" in words:
        return ""                                                   # EC_KEY_check_key(key)
    if words[-1] in ("flag", "flags") and "set" in words:
        return ""                                                   # EC_GROUP_set_asn1_flag(...): how a key is written
    if words[0] in _BEGINS:
        return "use"
    if "validate" in words and not set(words) & (_KEYED | {"signature", "signatures", "mac"}):
        return ""
    if words[0] in _CHECKS and not set(words) & (_KEYED | {"signature", "signatures", "mac"}):
        return ""
    if words[-1] in _CONVERTS and last[:1].isupper() and ext == ".go" and words[0] not in ("get", "set", "with") and not set(words) & _KEYED:
        return "holder"                                             # SignatureAlgorithm("PS256"): a conversion
    if "instance" in words or flat in ("setalgorithm", "setsignaturealgorithm", "withalgorithm"):
        return "use"
    if words[0] in _FREES or words[-1] in _FREES or set(words) & {"cleanup", "free", "destroy", "close"}:
        return "free"
    if "get0" in words and not set(words) & _KEYED:
        return "accessor"
    if "set" in words and set(words) & {"key", "keys", "private", "public", "algorithm", "cipher", "ciphers", "curve", "curves", "group",
                                        "groups", "ciphersuites", "sigalgs", "scheme", "kex", "padding", "md", "keygen"}:
        return "use"
    if flat in ("cast", "staticcast", "reinterpretcast", "dynamiccast", "constcast"):
        return "cast"
    if "get" in words and ("evp" in words or "pkey" in words) or words[0] == "as":
        return "cast"
    if words[0] == "get" and words[-1] in _FACTORY and len(segments) > 1:
        return "use"
    if words[0] == "set":
        return ""
    if words[0] in ("to", "is", "has", "supports") or words[-1] in _ACCESSES and not set(words) & (_KEYED | _BEGINS):
        return "accessor"
    if set(words) & _PICKS and not set(words) & (_KEYED | _BEGINS):
        return ""
    if set(words) & _OPERATES and not (words[0] == "get" and not set(words) & _KEYED):
        return "use"
    if words[-1] in _ACCESSES:
        return "accessor"
    return ""


_PADDINGS = frozenset("cryptography.hazmat.primitives.asymmetric.padding." + n for n in ("PKCS1v15", "PSS", "OAEP"))


class _Places:
    """One source file, read for the place each word stands in."""

    def __init__(self, text: str, ext: str, path: str = "", tree: Tree | None = None):
        self.f = f = _File(text, ext)
        self.path, self.tree, self.doubted = path, tree, False
        self.ext, self.bare, self.code = ext, f.bare, f.code
        self.low = f.text.lower()
        self.starts_at: dict[int, int] = {}
        self.blocks: dict[int, str] = {}
        self.pair: dict[int, int] = {}
        self.ends: dict[int, int] = {}                                  # Python: the line of a definition -> where it ends
        stack: list[int] = []
        for i in f.brackets()[0]:
            if f.bare[i] in "([{":
                stack.append(i)
            elif stack:
                self.pair[stack.pop()] = i

    def close(self, opener: int) -> int:
        return self.pair.get(opener, len(self.bare))

    def before(self, at: int) -> int:
        """The position of the character of code before this one, or -1."""
        at -= 1
        while at >= 0 and self.bare[at] in _SPACE:
            at -= 1
        return at

    def after(self, at: int) -> int:
        found = _SOMETHING.search(self.bare, at)
        return found.start() if found else max(at, len(self.bare))

    def char(self, at: int) -> str:
        return self.bare[at] if 0 <= at < len(self.bare) else ""

    def word_before(self, at: int) -> str:
        """The word that ends before this position, over white space."""
        end = self.before(at) + 1
        start = end
        while start > 0 and self.bare[start - 1] in _WORD:
            start -= 1
        return self.bare[start:end]

    def chain(self, at: int) -> tuple[int, int]:
        """The qualified name this position is in: `Botan::RSA_PrivateKey`, `rsa.GenerateKey`."""
        b, start, end = self.bare, at, at
        while start > 0:
            c = b[start - 1]
            if c in _WORD:
                start -= 1
            elif c == "." and start > 2 and (b[start - 2] in _WORD or b[start - 2] in "?!" and b[start - 3] in _WORD):
                start -= 1 if b[start - 2] in _WORD else 2
            elif b[max(0, start - 2):start] in ("::", "->") and start > 2 and b[start - 3] in _WORD:
                start -= 2
            else:
                break
        while end < len(b):
            c = b[end]
            if c in _WORD:
                end += 1
                continue
            go = end if c in ".:-?!" else self.after(end)
            if go != end and self.ext in (".py", ".go", ".rb", ".rake"):
                break
            step = 1 if b[go:go + 1] == "." else 2 if b[go:go + 2] in ("::", "->", "?.", "!.") else 0
            if not step or b[go + step:go + step + 1] not in _WORD or not b[go + step:go + step + 1]:
                break
            end = go + step
        return start, end

    def segments(self, start: int, end: int) -> list[str]:
        out, at = [], start
        for i in range(start, end + 1):
            if i == end or self.bare[i] not in _WORD:
                if i > at:
                    out.append(self.bare[at:i])
                at = i + 1
        return out or [""]

    def callee(self, opener: int) -> tuple[int, int] | None:
        """The name called by this `(`, over a macro's `!` and type arguments."""
        at = self.before(opener)
        if self.char(at) == "!":
            at -= 1
        if self.char(at) == ">" and self.char(at - 1) not in ("-", "="):
            depth = 0
            while at >= 0:
                c = self.bare[at]
                depth += (c == ">") - (c == "<")
                if depth == 0 or c in ";{}":
                    break
                at -= 1
            at = self.before(at)
            while self.char(at) == ":":
                at -= 1
        if self.char(at) not in _WORD or at < 0:
            return None
        return self.chain(at)

    def statement(self, at: int) -> int:
        if at not in self.starts_at:
            self.starts_at[at] = self._statement(at)
        return self.starts_at[at]

    def _statement(self, at: int) -> int:
        """Where the statement around this position starts: after `;`, a brace or, where lines end
        statements, the line's start outside brackets."""
        opener = self.f.opener(at)
        floor = opener + 1
        i = at
        while i > floor:
            c = self.bare[i - 1]
            if c == ";":
                break
            if c in "{}" and (c == "{" or not self.char(self.after(i)) in tuple(".,)")):
                break
            if c == "\n" and self.ext in (".py", ".go", ".rb", ".rake", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
                                          ".mts", ".cts", ".kt", ".kts", ".scala", ".swift"):
                before = self.char(self.before(i - 1))
                if before not in tuple("=,+|&.(?:") or before == ":" and self.ext == ".py":
                    if self.char(self.after(i)) not in tuple(".?|&"):
                        break
            i -= 1
        return self.after(i)

    def first_word(self, at: int) -> str:
        """The first word of a statement after its modifiers: `pub(crate) enum` -> enum."""
        for _ in range(12):
            at = self.after(at)
            if self.char(at) == "#" and self.char(at + 1) == "[":       # #[derive(Debug)]
                at = self.close(at + 1) + 1
                continue
            if self.char(at) in "@#" and self.char(at):
                while at < len(self.bare) and self.bare[at] not in "\n(":
                    at += 1
                if self.char(at) in ("(", "["):
                    at = self.close(at) + 1
                continue
            end = at
            while end < len(self.bare) and self.bare[end] in _WORD:
                end += 1
            word = self.bare[at:end]
            if word not in _MODIFIERS or not word:
                return word
            at = end
            if self.char(at) == "(":
                at = self.close(at) + 1
        return ""

    def block(self, opener: int) -> str:
        if opener not in self.blocks:
            self.blocks[opener] = self._block(opener)
        return self.blocks[opener]

    def _block(self, opener: int) -> str:
        """What a `{` opens: `enum`, `type`, `function`, `control`, `scope` or `literal`."""
        at = self.before(opener)
        c = self.char(at)
        opened = self.f.opener(at) if c == ")" else -1                  # switch (type) {: from its start, not from inside
        start = self.statement(opened if opened > 0 else at if at > 0 else 0)
        first = self.first_word(start)
        if self.ext in _CPP and c in _WORD and "namespace" in _split(self.bare[start:opener])[-2:]:
            return "scope"                                              # BSSL_NAMESPACE_BEGIN, and below it `namespace {`
        if first in _TYPE_WORD and (first != "object" or self.ext in (".kt", ".kts", ".scala", ".sc")) or first == "template":   # object F() { in C#
            head = _split(self.bare[start:opener])
            if "=" in self.bare[start:opener] and "enum" not in head:
                return "literal"
            if "(" in self.bare[start:opener] and first not in _TYPE_WORD:
                return "function"
            return "enum" if "enum" in head else "scope" if first in ("namespace", "module", "mod", "package") else "type"
        if first in _FUNCTION_WORD:
            return "function"
        if c == "" or at < 0:
            return "scope"
        if c == ")":
            opened = self.f.opener(at)
            name = self.callee(opened) if opened >= 0 else None
            word = self.segments(*name)[-1] if name else ""
            return "control" if word in _CONTROL else "function"
        if c == ">" and self.char(at - 1) == "=":
            return "function"
        if first in ("extern",) or self.f.previous_char(opener) == '"':
            return "scope"
        word = self.word_before(opener)
        if word in _CONTROL | {"else", "try", "finally", "do", "unsafe", "loop", "default", "async", "move"} and word != "return":
            return "control"
        if first in _CONTROL and first != "return" and c in _WORD:
            return "control"
        if word in ("const", "noexcept", "override", "final"):
            return "function"
        if c in ("|",) and self.ext == ".rs":
            return "function"
        if self.ext == ".java" and first == "" or c in ";{}":
            return "scope"
        if "throws" in _split(self.bare[start:opener]):
            return "function"
        return "literal"

    def in_function(self, at: int) -> bool:
        opener = self.f.opener(at)
        while opener >= 0:
            if self.bare[opener] == "{":
                what = self.block(opener)
                if what == "function":
                    return True
                if what in ("type", "enum"):
                    return False
            opener = self.f.opener(opener)
        return False

    def scope(self, at: int) -> tuple[str, int, int]:
        """What holds the statement at this position: `function` or `type` with where it begins and ends, or nothing."""
        if self.ext == ".py":
            f = self.f
            n = f.line_of(self.statement(at))
            depth = self._indent(n)
            while n > 0 and depth:
                n -= 1
                here = self._indent(n)
                if here is None or here >= depth or f.opener(f.span(n)[0]) >= 0:
                    continue
                depth = here
                a, b = f.span(n)
                word = self.first_word(a + here)
                if word in ("def", "class"):
                    if n in self.ends:
                        return "function" if word == "def" else "type", a, self.ends[n]
                    last = n + 1
                    while last < len(f.starts) and ((i := self._indent(last)) is None or i > here or f.opener(f.span(last)[0]) >= 0):
                        last += 1
                    self.ends[n] = f.span(last - 1)[1]
                    return "function" if word == "def" else "type", a, self.ends[n]
            return "", 0, len(self.bare)
        opener = self.f.opener(at)
        while opener >= 0:
            if self.bare[opener] == "{":
                what = self.block(opener)
                if what in ("function", "type", "enum"):
                    return "function" if what == "function" else "type", opener, self.close(opener)
            opener = self.f.opener(opener)
        return "", 0, len(self.bare)

    def _indent(self, n: int) -> int | None:
        a, b = self.f.span(n)
        line = self.bare[a:b]
        return len(line) - len(line.lstrip(" \t")) if line.strip(_SPACE) else None

    def hidden(self, name: str, at: int) -> bool:
        """Whether a parameter of the function around has this name: what stands here is not the constant."""
        what, start, _ = self.scope(at)
        if what != "function":
            return False
        head = self.bare[start:self.header_end(start)] if self.ext == ".py" else self.bare[self.statement(self.before(start)):start]
        return name in _split(head)

    # -- what a call does ----------------------------------------------------------------------

    def does(self, start: int, end: int) -> str:
        """`_verb` of the name, where the call goes somewhere that is known to operate: a library of the
        scanner's tables or a function of the tree whose body does. `idle`: its body was read and does
        nothing; `open`: only the name says that it operates."""
        segments = self.segments(start, end)
        verb = _verb(segments, self.ext)
        if verb == "use" and self.names_only(segments[-1]):
            return ""                                                   # RSA_SignMechanism(CKM_RSA_PKCS): what it holds is used elsewhere, or not
        if verb != "use" or self.tree is None:
            return verb
        said = self.tree.says(self.holder(start) + segments, self.path, self.ext)
        if said == "open" and "set" in _words_of(segments[-1]) and set(_words_of(segments[-1])) & _SETS:
            return verb                                                 # setAlgorithm("..."): a setting says it itself
        self.doubted |= said in ("idle", "open")
        return said if said in ("idle", "open") else "use"

    def names_only(self, name: str) -> bool:
        """Whether the call only makes an object that holds a name or parameters."""
        return self.ext in _CPP | {".py", ".cs", ".kt", ".kts"} and name[:1].isupper() and name != name.upper() \
            and _words_of(name)[-1:] != [] and _words_of(name)[-1] in (_ONLY_NAMES_CPP if self.ext in _CPP else _ONLY_NAMES)

    def holder(self, start: int) -> list[str]:
        """What a call is made on, where the name alone does not show it: `ecdh.P256().GenerateKey`, `Groth16::<C>::prove`."""
        out: list[str] = []
        for _ in range(4):
            at = start - 1
            if self.char(at) == "." or self.char(at) == ":" and self.char(at - 1) == ":":
                at -= 1 if self.char(at) == "." else 2
            at = self.before(at + 1)
            c = self.char(at)
            if at < 0 or at == self.before(start) or c not in (")", ">"):
                break
            if c == ")":
                name = self.callee(self.f.opener(at))
            else:
                depth = 0
                while at >= 0 and self.bare[at] not in ";{}":
                    depth += (self.bare[at] == ">") - (self.bare[at] == "<")
                    if not depth:
                        break
                    at -= 1
                at = self.before(at)
                while self.char(at) == ":":
                    at -= 1
                name = self.chain(at) if at >= 0 and self.char(at) in _WORD else None
            if name is None:
                break
            out = self.segments(*name) + out
            start = name[0]
        return out

    def called(self, name: tuple[int, int]) -> str:
        """What a function named after an algorithm does: `sha1(...)`, `rsa(...)`."""
        said = self.tree.says(self.segments(*name), self.path, self.ext) if self.tree is not None else ""
        self.doubted |= said in ("idle", "open")
        return said if said in ("idle", "open") else "use"

    # -- where an expression goes --------------------------------------------------------------

    def goes(self, a: int, b: int, names: list[tuple[str, int]] | None, depth: int = 0) -> _Said:
        """Where the value written at [a, b) goes. A name it is given to is added to `names`."""
        f = self.f
        if depth > 12:
            return "not_established", "not_settled"
        p, n = self.before(a), self.after(b)
        while self.char(p) in ("&", "*") and self.char(p - 1) != self.char(p):
            p = self.before(p)
        two, next2 = self.bare[max(0, p - 1):p + 1], self.bare[n:n + 2]
        if two in ("==", "!=", "=~", "<>") or next2 in ("==", "!=", "=~", "<>"):
            return "mention", "comparison"
        word = self.word_before(a)
        if word == "in" and ((before := _split(self.bare[self.statement(a):a]))[:1] == ["for"] or "for" in before[-4:-1]):     # x for x in (A, B)
            return "not_established", "table"
        if word in ("case", "when"):
            return self.branch(b, names)
        if word in ("instanceof", "is", "isa") or word == "in" and self.ext == ".py":
            return "mention", "comparison"
        if self.char(n) == "." and self.char(n + 1) in _WORD and self.char(n + 1):              # "ssh-rsa".equals(t), [...].freeze
            to = self.chain(n + 1)
            does = self.does(n + 1, to[1])
            if does == "compare":
                return "mention", "comparison"
            if self.bare[n + 1:to[1]] in _ITERATES:
                return "not_established", "table"
            if self.char(to[1]) == "(":
                return self.goes(a, self.close(to[1]) + 1, names, depth + 1) if does in ("holder", "accessor") else ("not_established", "argument")
            if does == "holder":
                return self.goes(a, to[1], names, depth + 1)
        following = self.chain(n) if self.char(n) in _WORD and self.char(n) else (n, n)
        if self.bare[following[0]:following[1]] in ("in", "is", "instanceof") and self.ext in (".py", *JS_OR_KT):
            return "mention", "comparison"
        if self.arm(a, b):
            return self.branch(b, names)
        opener = f.opener(a)
        kind = self.bare[opener] if opener >= 0 else ""
        if kind == "(" and not (self.ext == ".go" and self.word_before(opener) in ("const", "var")):
            return self.argument(opener, a, b, names, depth)
        if kind == "[" and self.char(self.before(opener)) in _WORD | {")", "]"} and self.word_before(opener) not in _NOT_TYPE \
                and self.char(self.before(opener)) and not (self.ext == ".go" and self.char(self.close(opener) + 1) in _WORD):
            if self.ext not in (".rb", ".rake") or self.before(opener) == opener - 1:
                to = self.close(opener) + 1
                if self.ext in _CPP and (self.char(to) == "." or self.bare[to:to + 2] == "->") and self.bare[a:b] == self.bare[a:b].upper():
                    if self.char(self.after(self.chain(to + (1 if self.char(to) == "." else 2))[1])) != "(":
                        return "mention", "lookup"                      # el[KEYEL_RSA_N].len: a part of a key, by its number
                return "not_established", "lookup"
        if kind == "[" or kind == "{" and self.block(opener) == "literal":
            return self.element(opener, a, b, names, depth)
        if kind == "{" and self.block(opener) == "enum":
            return "mention", "type"
        # A statement of its own: what is it given to?
        start = self.statement(a)
        head = self.bare[start:a]
        words = _split(head)
        if words and words[0] in ("case", "when", "default") and ":" not in head and "=>" not in head:
            return self.branch(b, names)
        if "return" in words[:2] or self.ext in (".rs", ".rb", ".rake", ".kt", ".scala") and not head.strip(_SPACE) and self.char(n) == "}":
            return "not_established", "returned"
        eq = _assigns(head)
        if eq >= 0:
            left = head[:eq].rstrip(" \t:?+|")
            name = left
            while name and name[-1] not in _WORD:
                name = name[:-1] if name[-1] in "[]>0123456789 \t" else ""
            i = len(name)
            while i and name[i - 1] in _WORD:
                i -= 1
            whole, name = name, name[i:]
            typed = _split(left)
            if self.ext in (".rs", ".py", ".kt", ".kts", ".scala", ".swift", *JS_ONLY) and ":" in left:
                before = left.split(":", 1)[0]
                if self.ext == ".py" and _split(before)[:1] and _split(before)[0] in _CONTROL | {"try", "finally"}:
                    before = left.rsplit(":", 1)[1]                      # if x: alg = "..."
                name = (_split(before) or [name])[-1]
                whole = before
            if i and whole[:i].rstrip(_SPACE)[-1:] in (".", ">") and self.ext != ".java" or whole.lstrip(_SPACE).startswith(("this.", "self.", "@")):
                if _flat(name) in _OPTION:
                    return "not_established", "field"
                return "not_established", "field"
            plain = [w for w in _split(left[left.rfind(")") + 1:]) if w not in _CONTROL]       # if (...) name = "x"
            if depth == 0 and name and names is not None and len(plain) == 1 and not (self.ext in _CPP and _words_of(name)[-1:] == ["type"]) and self.ext in _CPP | {".java", ".cs", *JS_ONLY} and self.in_function(a):
                names.append((name, 0))                                 # hash = "sha-1": declared elsewhere, `label` asks who reads it
                return "mention", "assigned"
            if name and names is not None and not (self.ext in _CPP and _words_of(name)[-1:] == ["type"]) and (_words_of(name)[-1:] and _words_of(name)[-1] in _OPTION | _CHOOSES or name.lower() in _TEXT_NAME):
                names.append((name, 0))
                return "mention", "assigned"                            # algorithm = "...": who reads it, or not settled
            if set(_words_of(name)) & _TEXT_NAME and not (_words_of(name)[-1] in ("name", "names") and set(_words_of(name)) & _CHOOSES) \
                    or _words_of(name)[-1:] and _words_of(name)[-1] in _MEASURES:
                return "mention", "constant"
            if name and self.ext in _CPP and _words_of(name)[-1:] == ["type"]:
                return "not_established", "field"                       # key_type = KEY_RSA: says what the key is
            if name and names is not None:
                names.append((name, len(typed)))
                return "mention", "assigned" if set(_words_of(name)) & _PICKS else "constant"      # _preferred_pubkeys = (...)
            return "not_established", "not_settled"
        if words and words[0] in ("for", "foreach"):
            return "not_established", "table"
        if words and words[0] in _CONTROL and words[0] != "return":
            return "mention", "passed_on"
        return "not_established", "not_settled"

    def arm(self, a: int, b: int) -> bool:
        """Whether [a, b) is in the pattern of a match arm or a `case` label."""
        n = self.after(b)
        opener = self.f.opener(a)
        while opener >= 0 and self.bare[opener] == "(" and self.ext in (".rs", ".scala"):   # Some(Alg::X) =>
            n = self.after(self.close(opener) + 1)
            opener = self.f.opener(opener)
        if self.ext in (".rs", ".php", ".cs", ".scala", ".kt", ".kts", ".java") and opener >= 0 and self.bare[opener] == "{":
            arrow = "->" if self.ext in (".kt", ".kts", ".java") else "=>"
            i, limit = n, min(len(self.bare), n + 600)
            while i < limit:
                c = self.bare[i]
                if self.bare[i:i + 2] == arrow:
                    head = self.bare[max(opener + 1, self.arm_start(a, opener)):a]
                    return arrow not in head and ";" not in head
                if c in "([{":
                    i = self.close(i) + 1
                    continue
                if c in ";)]}" or c == "=" and self.bare[i + 1:i + 2] not in ("=", ">"):
                    break
                if c == "," and self.ext == ".rs":
                    break
                i += 1
        start = self.statement(a)
        head = self.bare[start:a]
        words = _split(head)
        return bool(words) and words[0] in ("case", "when") and not _colon(head) and "=>" not in head and "->" not in head \
            and (self.ext not in (".rb", ".rake") or "\n" not in head.strip(_SPACE) and "then" not in words)

    def branch(self, b: int, names: list[tuple[str, int]] | None) -> _Said:
        """A `case` label or a match arm: what its branch does. `names` is None where only a name is read."""
        if names is None or self.ext not in _CPP | {".java", ".cs", ".go", ".php", ".js", ".ts", ".tsx", ".mjs", ".rs"}:
            return "mention", "comparison"
        around = self.f.opener(b)
        while around >= 0 and self.bare[around] != "{":
            around = self.f.opener(around)
        if around < 0:
            return "mention", "comparison"
        i, close, ends = b, self.close(around), 0
        while i < close:                                                # over the label and the labels it shares the branch with
            c = self.bare[i]
            if c in "([{":
                i = self.close(i) + 1
                continue
            two = self.bare[i:i + 2]
            if two == "::":
                i += 2
                continue
            if c == ":" or two in ("=>", "->"):
                i = self.after(i + (1 if c == ":" else 2))
                ends = i
                if c == ":" and self.bare[i:i + 5] in ("case ", "case(", "case\t"):
                    continue
                break
            if c in ";}":
                break
            i += 1
        if not ends:
            return "mention", "comparison"
        found = False
        while i < close:
            c = self.bare[i]
            if c == "(":
                called = self.callee(i)
                if called and called[0] >= ends and self.segments(*called)[-1] not in _CONTROL and not _raised(self, called[0]) and (
                        self.does(*called) == "use" or self.word_before(called[0]) == "new" and self.does(*called) not in ("log", "holder")):
                    found = True
            if c in _WORD and self.bare[i - 1] not in _WORD:
                word = _split(self.bare[i:i + 9])[0]
                if word in ("case", "default", "break") and self.f.opener(i) == around:
                    break
            if c == "," and self.ext in (".rs", ".php") and self.f.opener(i) == around:
                break
            i += 1
        return ("not_established", "branch") if found else ("mention", "comparison")

    def arm_start(self, a: int, opener: int) -> int:
        i = a
        while i > opener + 1 and self.bare[i - 1] not in ",;{}":
            i -= 1
        return i

    def argument(self, opener: int, a: int, b: int, names: list[tuple[str, int]] | None, depth: int) -> _Said:
        called = self.callee(opener)
        if called and self.bare[called[0]:called[1]] == "case":         # case (self::HMAC_SHA1):
            return self.branch(self.close(opener) + 1, names)
        if called is None or self.segments(*called)[-1] in _CONTROL:
            word = self.segments(*called)[-1] if called else ""
            if word in ("if", "while", "switch", "match", "when", "elif", "unless"):
                return "mention", "passed_on"
            return self.goes(opener, self.close(opener) + 1, names, depth + 1)
        if self.defines(called[0], called[1], opener):
            if self.char(self.before(a)) == "=":
                return "not_established", "default"                     # def f(alg="ML-KEM-768"): the caller decides
            return "mention", "declaration"
        does = self.does(*(self.object(called[0]) or called))
        if self.ext in _CPP and self.bare[called[0]:called[1]].startswith("ENUM"):
            return "mention", "table"                                   # ENUM_BEGIN(cipher_names, FIRST, LAST, "RSA", ...): names of numbers
        if self.ext == ".go" and self.bare[called[0]:called[1]] in ("new", "make"):
            return "not_established", "creates"                         # new(dsa.PrivateKey): filled later
        made = _words_of(self.segments(*called)[-1])
        if self.word_before(called[0]) == "new" and made and made[-1] in _CONVERTS:       # new SignatureAlgorithm(JCA_ML_DSA_65)
            return self.goes(called[0], self.close(opener) + 1, names, depth + 1)
        if does in ("", "accessor") and self.word_before(called[0]) == "new":
            return "not_established", "argument"
        key = self.key(opener, a)
        if key and _flat(key) in _SHOWN and does != "use":
            return ("not_established", "table") if self.shown_is_read(key, a) else ("mention", "text")
        if does == "use":
            return "use", "argument_of_an_operation"
        if does == "test" and self.char(a) not in ('"', "'", "`"):
            return "not_established", "argument"
        if does in ("compare", "log", "test", "free"):
            return "mention", {"compare": "comparison", "log": "text", "test": "test_name", "free": "free"}[does]
        if key and _flat(key) in _OPTION:
            return "use", "option"
        around = self.f.opener(called[0])
        if around >= 0 and self.bare[around] == "{" and self.block(around) == "enum":
            return "mention", "type"
        if does not in ("holder", "idle", "open") and _flat(self.segments(*called)[-1]) in _ALGORITHM_CALLS and self.called(called) == "use":
            return "use", "argument_of_an_operation"
        if does in ("idle", "open") and self.takes_a_padding(a, b, called):
            return "use", "argument_of_an_operation"
        if does == "idle":
            return "mention", "body_does_not_operate"
        if does == "holder":
            return self.goes(called[0], self.close(opener) + 1, names, depth + 1)
        if does == "contain":
            return "not_established", "passed_on"
        if does in ("accessor", "cast"):
            return "mention", does
        return "not_established", "argument"

    def takes_a_padding(self, a: int, b: int, called: tuple[int, int]) -> bool:
        """Python: `self._key.sign(m, _PADDING, h)` in a `sign` of the file's own, where `_PADDING = padding.PKCS1v15()` stands once,
        outside of any function: only a key of pyca/cryptography takes such an object, so the call is not the file's own `sign`."""
        name, parts = self.bare[a:b], self.segments(*called)
        if self.ext != ".py" or self.tree is None or len(parts) < 2 or parts[-1] not in ("sign", "verify", "encrypt", "decrypt") \
                or parts[-2] in ("self", "cls", "super") or not name or set(name) - _WORD or self.hidden(name, a):
            return False
        given, i = -1, self.bare.find(name)
        while i >= 0:
            j = i + len(name)
            if self.char(i - 1) not in _WORD | {"."} and self.char(j) not in _WORD | {""}:
                opener = self.f.opener(i)
                if opener < 0:
                    if given >= 0 or self.statement(i) != i or self.char(self.after(j)) != "=" or self.scope(i)[0]:
                        return False                                    # another value, or one that only a function gives
                    given = self.after(self.after(j) + 1)
                elif self.word_before(i) == "for" or self.bare[opener] == "(" and self.callee(opener) is None:
                    return False
            i = self.bare.find(name, j)
        if given < 0:
            return False
        made = self.segments(*self.chain(given))
        whole = self.tree.import_of(made[0], self.path)
        return self.char(self.after(self.chain(given)[1])) == "(" and ".".join([whole, *made[1:]]) in _PADDINGS

    def shown_is_read(self, key: str, a: int) -> bool:
        """Whether the value under a label may choose something: the file reads the label back
        (`row["label"]`, `row.label`, `row.getLabel()`), or the table is given to other files."""
        if self.first_word(self.statement(a)) == "export" or _split(self.bare[self.statement(a):a])[:1] == ["export"]:
            return True
        opener = self.f.opener(a)
        if opener >= 0 and _split(self.bare[self.statement(opener):opener])[:1] == ["export"]:
            return True
        text, want = self.low, key.lower()
        i = text.find(want)
        while i >= 0:
            j = i + len(want)
            if text[i - 1:i] in ("'", '"') and text[j:j + 1] == text[i - 1]:
                before = self.before(i - 1)
                if self.char(before) == "[" and self.char(before - 1) in _WORD | {")", "]"} and self.char(before - 1):
                    return True
                if self.char(before) == "(" and self.bare[max(0, before - 4):before] in (".get", "etch"):
                    return True
            elif text[i - 2:i] == "[:" and text[j:j + 1] == "]":
                return True
            elif (text[i - 1:i] == "." or text[i - 2:i] == "->" or text[i - 4:i] == ".get") and self.char(i) in _WORD and self.char(i) \
                    and self.char(j) not in _WORD and self.char(self.after(j)) not in ("=", ":"):
                return True
            i = text.find(want, j)
        return False

    def key(self, opener: int, a: int) -> str:
        """The key or the keyword the value at `a` is written under, or the empty string."""
        i = self.before(a)
        if self.char(i) == ">" and self.char(i - 1) == "=":
            i = self.before(i - 1)
        elif self.char(i) in (":", "=") and self.char(i - 1) not in ("=", "!", ":", "<", ">"):
            colon = self.char(i) == ":"
            i = self.before(i)
            string = self.f.string_at(i) if i >= 0 else None
            if colon and self.char(self.before(string[0] if string else self.chain(i)[0])) == "?":
                return ""                                               # alg: x ? "a" : "b"
        else:
            return ""
        if i <= opener:
            return ""
        string = self.f.string_at(i)
        if string:
            return self.f.text[string[0] + 1:string[1] - 1]
        end = i + 1
        while i >= 0 and self.bare[i] in _WORD:
            i -= 1
        return self.bare[i + 1:end]

    def element(self, opener: int, a: int, b: int, names: list[tuple[str, int]] | None, depth: int) -> _Said:
        """An element, a key or a value of a list, a dict or a composite literal."""
        n = self.after(b)
        if self.char(n) == ":" and self.char(n + 1) != ":" or self.bare[n:n + 2] == "=>":
            return "mention", "table"                                   # the key of a table
        key = self.key(opener, a)
        if key and _flat(key) in _SHOWN:
            if _flat(key) == "name" and self.goes(opener, self.close(opener) + 1, None, depth + 1)[0] == "use":
                return "use", "option"                                  # generateKey({ name: "RSA-OAEP" })
            if _flat(key) == "name" and self.ext in JS_ONLY and self.f.places("subtle") and any(
                    opener < i < self.close(opener) for w in _WEB_CRYPTO for i in self.f.places(w)):
                return "use", "option"                                  # { name: "ECDSA", namedCurve: "P-256" }, beside crypto.subtle
            if _flat(key) == "name" and self.ext in JS_ONLY or self.shown_is_read(key, a):
                return "not_established", "table"
            return "mention", "test_name" if _flat(key) in ("desc", "name", "title", "description") else "text"
        start = opener
        if self.bare[opener] == "{" and self.char(self.before(opener)) in _WORD | {"]", ">"}:    # Type{...}, []string{...}
            at = self.before(opener)
            if self.char(at) in _WORD:
                start = self.chain(at)[0]
                at = self.before(start)
            while self.char(at) == "]" or self.char(at) == "*":
                at = self.f.opener(at) if self.char(at) == "]" else at
                start = at
                at = self.before(at)
        given: list[tuple[str, int]] = []
        verdict, reason = self.goes(start, self.close(opener) + 1, given, depth + 1)
        chooses = bool(key) and _flat(key) in _OPTION and (verdict == "use" or _flat(key) not in ("crv", "kty"))
        if verdict == "use" and (not key or chooses or _flat(key) in _CHOOSES):
            return "use", "option"
        if chooses and start < opener and self.char(start) in _WORD and reason in ("constant", "table", "assigned", "choices"):   # Certificate{Algorithm: X}
            return "use", "option"
        if chooses and reason in ("argument", "returned", "field", "passed_on"):
            return "use", "option"
        if names is not None:
            names.extend(given)
        if verdict == "mention" and reason in ("constant", "assigned"):
            return "mention", "choices" if reason == "assigned" or chooses else "table"
        if verdict == "use":
            return "not_established", "option"
        return verdict, reason

    # -- a name that is declared ---------------------------------------------------------------

    def defines(self, start: int, end: int, opener: int) -> bool:
        """Whether `name(` is a function's own definition or prototype, not a call."""
        first = self.first_word(self.statement(start))
        before = self.word_before(start)
        if before in _FUNCTION_WORD:
            return True
        if first in ("func",) and self.ext == ".go":
            header = self.statement(start)
            brace = self.bare.find("{", header)
            return start < brace if brace >= 0 else False
        if self.ext in (".py", ".rb", ".rake", ".go", ".rs", ".php", ".kt", ".kts", ".scala", ".swift"):
            return False
        close = self.close(opener)
        n = self.after(close + 1)
        if self.ext in JS_ONLY:
            return self.char(n) == "{" and before not in _NOT_TYPE and self.char(self.before(start)) in ("{", "}", ";", "") \
                and self.segments(start, end)[-1] not in _CONTROL
        p = self.char(self.before(start))
        typed = p in _WORD and p != "" and before not in _NOT_TYPE and not before.isdigit() \
            or p in ("*", "&", ">", "]") and p != "" and self.bare[max(0, self.before(start) - 1):self.before(start) + 1] not in ("=>", "->") \
            or p == "?" and self.ext == ".cs" and self.char(self.before(start) - 1) in _WORD and not self.in_function(start)    # string? Sign(...)
        if not typed:
            return self.member(start)
        tail = self.first_after(n)
        inside = self.in_function(start)
        if tail == "{" and not inside:
            return True
        if inside:
            return self.parameters(opener)
        return tail in (";", "{", "") and not self.values(opener) or self.parameters(opener) or tail not in (";", "{", "=", ":")

    def object(self, start: int) -> tuple[int, int] | None:
        """The type, where the name is an object declared in a body with its arguments: `Attribute type(value)`."""
        if self.ext not in _CPP:
            return None
        at = self.before(start)
        if self.char(at) not in _WORD or at < 0 or self.word_before(start) in _NOT_TYPE | _CONTROL | {"const"} or "\n" in self.bare[at:start] \
                or not self.in_function(start):
            return None
        return self.chain(at)

    def member(self, start: int) -> bool:
        """Whether the name stands where a class body declares a constructor or a destructor, or is
        the class's own outside it: `Key::Key(...)`, `~Key()`."""
        if self.ext not in _CPP | {".java", ".cs"}:
            return False
        if self.char(self.before(start)) == "~" and self.char(start).isupper():
            return True
        parts = self.segments(*self.chain(start))
        if self.ext in _CPP and len(parts) > 1 and parts[-1] == parts[-2] and not self.in_function(start):
            return True
        opener = self.f.opener(start)
        if opener < 0 or self.bare[opener] != "{" or self.block(opener) != "type":
            return False
        head = self.bare[self.statement(start):start]
        return all(c in _WORD or c in " \t\r\n:~" for c in head) and set(_split(head)) <= _MODIFIERS

    def first_after(self, n: int) -> str:
        for _ in range(8):
            c = self.char(n)
            if c in _WORD and c:
                end = n
                while self.char(end) in _WORD and self.char(end):
                    end += 1
                if self.bare[n:end] == "throws":
                    while self.char(end) not in ("{", ";", ""):
                        end += 1
                n = self.after(end)
                if self.char(n) == "(":
                    n = self.after(self.close(n) + 1)
                continue
            return c
        return self.char(n)

    def pieces(self, opener: int) -> list[str]:
        out, at, i, close = [], opener + 1, opener + 1, self.close(opener)
        while i < close:
            if self.bare[i] in "([{":
                i = self.close(i) + 1
                continue
            if self.bare[i] == ",":
                out.append(self.bare[at:i])
                at = i + 1
            i += 1
        out.append(self.bare[at:close])
        return [p.strip(_SPACE) for p in out]

    def parameters(self, opener: int) -> bool:
        """Whether what is in the brackets declares parameters: `const Key& k, int n`."""
        pieces = self.pieces(opener)
        if pieces == [""]:
            return False
        for piece in pieces:
            words = _split(piece)
            if piece in ("void", "..."):
                continue
            if len(words) < 2 or '"' in piece or "(" in piece or words[0].isdigit() or words[0] in _NOT_TYPE:
                return False
            if any(c in piece for c in "+-/.") and "->" in piece:
                return False
        return True

    def values(self, opener: int) -> bool:
        """Whether an argument can only be a value: a number, a string, a dereference, a call."""
        for piece in self.pieces(opener):
            words = _split(piece)
            if piece[:1] in ("*", '"', "&", "-") or words and words[0].isdigit() or "(" in piece:
                return True
        return False


def _raised(p: _Places, at: int) -> bool:
    """Whether the call only raises: `throw new X(...)`."""
    return p.word_before(at) in ("throw", "raise") or p.word_before(at) == "new" and p.word_before(p.before(at) - 2) == "throw"


JS_ONLY = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
JS_OR_KT = (*JS_ONLY, ".kt", ".kts", ".java", ".php", ".cs")


def _split(text: str) -> list[str]:
    """The words of a piece of code."""
    out, at = [], -1
    for i, c in enumerate(text):
        if c in _WORD:
            if at < 0:
                at = i
        elif at >= 0:
            out.append(text[at:i])
            at = -1
    if at >= 0:
        out.append(text[at:])
    return out


def _assigns(head: str) -> int:
    """The position of the assignment's `=` in the text before a value, or -1."""
    depth = 0
    for i in range(len(head) - 1, -1, -1):
        c = head[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            depth -= 1
        elif c == "=" and depth == 0 and head[i + 1:i + 2] not in ("=", ">", "~") and head[max(0, i - 1):i] not in ("=", "!", "<", ">"):
            return i
    return -1


def _colon(head: str) -> bool:
    """Whether a `case` label's own colon is in this text (`::` is none)."""
    i = 0
    while i < len(head):
        if head[i] == ":":
            if head[i + 1:i + 2] != ":":
                return True
            i += 1
        i += 1
    return False


def _hits(text: str, low: str, start: int, end: int, family: str) -> list[int]:
    """Where a spelling of the family stands in this part of the text; negative (-1 - position)
    where it is a neighbour's name (the DES of TripleDES)."""
    out: list[int] = []
    spellings = _SPELLED.get(family, (family.lower(), family.lower().replace("-", ""), family.lower().replace("-", "_")))
    if family == "Schnorr" and any(low.find(x, start, end) >= 0 for x in ("secp256k1sha256", "frost_core::")):
        spellings += ("secp256k1",)                                     # FROST's ciphersuite: the curve's name is the scheme's here
    elif family == "ElGamal":
        spellings += ("secp256k1_mpt.h",)                               # mpt-crypto's header (row 1106)
    for spelled in spellings:
        at = low.find(spelled, start, end)
        while at >= 0:
            to = at + len(spelled)
            if spelled == "hellman" and low[max(0, at - 7):at].rstrip("-_ ").endswith("diffie"):
                pass                                                    # read with its first half
            elif len(spelled) > 4 or _word_edge(text, at) or _word_edge(text, to):
                if family == "DSA" and (low[max(0, at - 3):at] == "red" or low[at:to + 12].startswith(("dsadigestsigner", "dsaencoding")) and low.find("ecdsa", start, end) >= 0) \
                        or family == "DH" and low[max(0, at - 10):at].rstrip("_-").endswith(("x25519", "x448", "curve25519", "ec")):
                    out.append(-1 - at)
                elif family == "DSA" and low[max(0, at - 2):at] in ("ec", "ed", "ml") or family == "DSA" and low[max(0, at - 1):at] in ("_", "-") \
                        and low[max(0, at - 4):at - 1].endswith(("ml", "slh", "fn")):
                    pass
                elif family == "DES" and _triple(low, at, to):
                    out.append(-1 - at)
                elif family == "DES" and low[to:to + 1].isalpha() and text[to:to + 1] == low[to:to + 1] and low[to:to + 3] not in ("cbc", "ecb", "key"):
                    pass
                elif spelled == "ec" and not (_word_edge(text, at) and _word_edge(text, to)):
                    pass
                else:
                    out.append(at)
            at = low.find(spelled, at + 1, end)
    return sorted(set(out))


def _lowered(text: str) -> str:
    """Lower case, a character for each of the text's, so that a place in one is a place in the other (`\u0130` alone gives two)."""
    return text.replace("\u0130", "i").lower()


def _word_edge(text: str, at: int) -> bool:
    if at <= 0 or at >= len(text):
        return True
    a, b = text[at - 1], text[at]
    return not a.isalnum() or not b.isalnum() or a.isdigit() != b.isdigit() or a.islower() and b.isupper() \
        or a.isupper() and b.isupper() and text[at + 1:at + 2].islower()


def _triple(low: str, at: int, to: int) -> bool:
    """Whether the `des` at [at, to) is 3DES's: `3des`, `triple_des`, `desede`, `des-ede3`, `des3`."""
    before, after = low[max(0, at - 7):at], low[to:to + 4]
    return (before.endswith(("3", "3-", "3_", "triple", "triple_", "triple-", "triple "))
            or after.startswith(("ede", "_ede", "-ede", "3", "_3")))


def _random_text(value: str) -> bool:
    """A string that is no language's words and no algorithm's name: a fixture of random characters."""
    if len(value) < 24:
        return False
    odd = sum(1 for c in value if not (c.isalnum() or c in " _.,:;/+=-()'\\\n"))
    return odd * 8 > len(value)


_CALLED = re.compile(r"[A-Za-z0-9_]*([ \t\r\n]*)\([ \t\r\n]*(?:[^) \t\r\n]|\Z)")
_BY_NAME = frozenset("""hashbytes standard_hash digest hmac hash crypt_hash get_digest create_digest hash_hmac encrypt decrypt encrypt_iv decrypt_iv
gen_salt encryptbykey asymmetric_sign asymmetric_verify create_asymmetric_priv_key create_asymmetric_pub_key""".split())
_KEY_BEFORE = re.compile(r"[A-Za-z0-9_]+\Z")
_LISTED = frozenset(("values", "in", "enum", "set"))
_SQL_OPTION = frozenset(("algorithm", "algo", "password_encryption", "encryption"))


def _in_lines(p: _Places, a: int, b: int, at: int) -> _Said | None:
    """`"INSERT INTO users VALUES\n  (1, MD5('x'))"`: what a string over several lines calls, a database computes. Whether the text is SQL is not
    asked: a statement is made of parts. Only for the strings of which 0.63.0 said so: PHP, `@"` of C#, `"` of Rust and `R"(` of C++."""
    text, before = p.f.text, p.f.text[max(0, a - 2):a]
    if text.find("\n", a, b) < 0 or not (p.ext == ".php" or p.ext == ".rs" and text[a] == '"' or p.ext in _CPP and before[-1:] == "R"
                                         or p.ext == ".cs" and (text[a:a + 3] != '"""' or "@" in before)):
        return None
    line = text[max(a, text.rfind("\n", 0, at) + 1):at].lstrip(_SPACE)
    noted = line.rfind("/*")
    if noted >= 0 and "*/" not in line[noted:] and line[noted + 2:noted + 3] != "!" and (noted == 0 or line[noted + 2:noted + 3] == " ") \
            and text.find("*/", at, b) >= 0:
        return None                                                     # /* MD5(a) */, but not /*! MD5(a) */, which MySQL runs
    called = _CALLED.match(text, at, text.rfind(")", at, b) if p.ext in _CPP else b - 1 if text[b - 1] in "'\"" else b)
    if called:
        # "RSA (2048 bits)" is a sentence, MD5 (x) is a call: where a space stands between them, PHP alone was said to call.
        return ("not_established", "argument") if called[1] and p.ext != ".php" else ("use", "operation")
    start = at
    while start > a and text[start - 1] in _WORD:
        start -= 1
    if text[max(a, start - 12):start].lower() == "dbms_crypto.":
        return "use", "operation"                                       # DBMS_CRYPTO.HMAC_MD5
    opens = at
    while opens > max(a + 1, at - 60) and (text[opens - 1] in _WORD or text[opens - 1] in "=-,:/"):
        opens -= 1
    opens -= 1                                                          # HASHBYTES('MD5', x), pgp_sym_encrypt(x, k, 'cipher-algo=3des')
    mark = text[opens] if opens > a and text[opens] in "'\"" else ""
    head = text[max(a, (opens if mark else start) - 300):opens if mark else start].rstrip(_SPACE)
    given = head.endswith("=")
    key = _KEY_BEFORE.search(head[:-1].rstrip(_SPACE) if given else head)
    if given and key and key[0].lower() in _SQL_OPTION or not given and mark and key and key[0].lower() == "using" \
            or text[max(a, start - 5):start].lower() == "algo=":
        return "not_established", "option"                              # WITH ALGORITHM = RSA_2048, ENCRYPT USING '3DES168'
    if not mark:
        return None
    depth, quoted, inside = 0, False, False
    for i in range(opens - 1, max(a, opens - 2000), -1):
        if text[i] == mark:
            quoted = not quoted
        elif quoted:
            continue
        elif text[i] == ";":
            break
        elif text[i] == ")":
            depth += 1
        elif text[i] == "(" and depth:
            depth -= 1
        elif text[i] == "(":
            start = end = a + len(text[a:i].rstrip(_SPACE))
            while start > a and text[start - 1] in _WORD:
                start -= 1
            name = text[start:end].lower()
            if name in _BY_NAME:
                return ("not_established", "argument") if end < i and p.ext != ".php" else ("use", "operation")
            if name in _LISTED:
                return None
            inside = inside or bool(name)
    return ("not_established", "argument") if inside else None


def _of_string(p: _Places, a: int, b: int, names: list[tuple[str, int]], at: int) -> _Said:
    f = p.f
    value = f.text[a + 1:b - 1]
    if "\n" in value:                                                  # CONF = """ssl_ciphers AES128-SHA; ...
        line = p.low[p.low.rfind("\n", 0, at) + 1:b].lstrip(" \t")
        if any(line.startswith(k) and line[len(k):len(k) + 1] in (" ", "=", ":", "\t") for k in _LOADS_FILE):
            return "not_established", "option"
    if _random_text(value):
        return "mention", "text"
    trimmed = value.strip(_SPACE)
    opener = f.opener(a)
    if f.ext == ".py" and f.text[a:a + 3] in ('"""', "'''"):
        return "mention", "text"
    line_head = p.bare[p.statement(a):a].strip(_SPACE)
    if p.ext in _CPP | {".inc"} and line_head.startswith("#"):
        if _split(line_head)[:1] == ["define"] and len(_split(line_head)) == 2:
            names.append((_split(line_head)[1], 1))
        return "mention", "declaration" if "include" in line_head else "constant"
    if p.ext == ".go" and (opener >= 0 and p.word_before(opener) == "import" or p.first_word(p.statement(a)) == "import"):
        return "mention", "declaration"                                 # import x "crypto/ecdsa"
    said = p.goes(a, b, names)
    if any(c in trimmed for c in _SPACE):
        if trimmed.split()[1].startswith("AAAA") and len(trimmed.split()[1]) > 40:
            return "use", "key_material"                                # "ecdsa-sha2-nistp256 AAAAE2VjZHNh...": a public key
        if said[0] == "use" and trimmed[:1] == "{":
            return "use", "key_material"                                # from_jwk('{"kty": "RSA", ...}')
        if any(command in value and value[value.index(command) + len(command):][:1] != "$" for command in _COMMANDS) and said[1] not in ("text", "comparison"):
            return "use", "command"
        if said[0] == "use" and said[1] == "argument_of_an_operation" and len(trimmed.split()) <= 3 and opener >= 0:
            return said
        return "mention", said[1] if said[1] in ("comparison", "test_name") else "text"
    if any(k in value.lower() for k in ("algorithms=", "ciphers=")) and said[0] != "mention":
        return "use", "option"
    if value.rsplit(".", 1)[-1].lower() in ("pub", "pem", "key", "crt", "cer", "der", "p12", "pfx", "jks", "go", "py", "js", "c", "h"):
        return ("mention", "file_name") if said[0] != "use" else ("not_established", "file_name")
    return said


def _of_name(p: _Places, at: int, family: str, names: list[tuple[str, int]], in_test: bool) -> _Said:
    f = p.f
    start, end = p.chain(at)
    segments = p.segments(start, end)
    # The last segment that holds the word; and whether the family is only the package of another one.
    held = max([i for i, s in enumerate(segments) if _hits(s, s.lower(), 0, len(s), family)] or [0])
    last = segments[-1]
    if family in ("EC", "ECDH", "ECDSA") and held < len(segments) - 1 and "25519" in last and "25519" not in segments[held]:
        return "mention", "wrong_family"
    line_start, _ = f.span(f.line_of(at))
    text = p.bare[line_start:at]
    if text.lstrip(" \t").startswith("#") and p.ext in _CPP | {".inc", ".cs"}:
        words = _split(text)
        directive = words[0] if words else ""
        if directive in ("if", "ifdef", "ifndef", "elif", "undef"):
            return "mention", "build"
        if directive in ("include", "import", "pragma", "error", "warning"):
            return "mention", "declaration"
        if directive == "define" and (len(words) == 1 or len(words) == 2 and words[1] and text.endswith(words[1])):
            return "mention", "constant"
        if directive == "define" and _renames(p, line_start):
            return "mention", "declaration"
        if directive == "define" and p.char(p.after(end)) != "(" and f.opener(at) == f.opener(line_start):
            if len(words) == 2 and not set(_words_of(words[1])) & _NUMBERED:
                names.append((words[1], 1))
            return "mention", "constant"
    if p.ext in _CPP:
        above = line_start
        while above > 1 and p.char(above - 2) == "\\":          # the second line of a macro
            above = p.bare.rfind("\n", 0, above - 1) + 1
        if above < line_start and _split(p.bare[above:line_start])[:1] == ["define"] and _renames(p, above):
            return "mention", "declaration"
    statement = p.statement(at)
    first = p.first_word(statement)
    head = p.bare[statement:start]
    if first in ("import", "from", "use", "using", "package", "require", "include") and (first != "use" or p.ext in (".rs", ".php")) and "{" not in head.split("import")[0]:
        if not (first == "using" and ("(" in head or "=" in p.bare[statement:p.header_end(statement) + 1])) and not (first in ("require", "include") and "(" in head):
            return "mention", "declaration"
    before = p.word_before(start)
    n = p.after(end)
    around = f.opener(at)
    if around >= 0 and p.first_word(p.statement(around)) in (("import", "from", "use", "require_once") if p.ext in (".rs", ".php") else
                                                             ("import", "from")) and not (
            p.ext in JS_ONLY and "=" in p.bare[p.statement(around):around]):
        return "mention", "declaration"                                 # import ( ... ), from x import ( ... ), use x::{ ... }
    if before in _TYPE_WORD or before in _FUNCTION_WORD:
        return "mention", _named(p, start, before, last, in_test)
    if first in _FUNCTION_WORD and (p.ext != ".py" or ":" not in head or f.opener(at) >= 0):
        brace = p.header_end(statement)
        if start < brace:
            return "mention", "declaration"
    if first in ("class", "interface", "impl", "struct", "trait", "typedef", "type", "enum", "extension") and start < p.header_end(statement):
        return "mention", "type"
    # make_unique<X>(...), new Foo<X>(...)
    if p.ext in _CPP:
        q = n
        while p.char(q) in ("*", "&") and p.char(q):
            q = p.after(q + 1)
        if q > n and p.char(q) == ">":
            n = q                                                       # dynamic_cast<const RsaMaterial *>(&sig)
    if p.char(n) in (">", ",") and p.char(n + 1) != "=":
        i = start
        while i > statement and p.bare[i - 1] not in ";{}<":
            i -= 1
        close = n
        while close < len(p.bare) and p.bare[close] not in ">;{}(":
            close += 1
        if p.char(i - 1) == "<" and p.char(close) == ">":
            maker = p.segments(*p.chain(p.before(i - 1)))[-1] if p.char(p.before(i - 1)) in _WORD else ""
            if p.char(p.after(close + 1)) == "(":
                if maker.endswith("_cast"):
                    return "mention", "cast"
                if maker in _MAKES_ONE:
                    return "not_established" if _words_of(last)[-1:] and _words_of(last)[-1] in _PARTS | _ONLY_NAMES_CPP else "use", "creates"
                if set(_words_of(maker)) & _KEYED or p.does(*p.chain(p.before(i - 1))) == "use":
                    return "use", "argument_of_an_operation"
            called = p.chain(p.after(close + 1) + 2) if p.bare[p.after(close + 1):p.after(close + 1) + 2] == "::" else None
            if called and p.char(p.after(called[1])) == "(" and p.does(called[0], called[1]) == "use":
                return "use", "argument_of_an_operation"                # Groth16::<Bls12_381>::prove(&pk, c)
            return "mention", "type"
    if p.char(n) == "<" and p.ext in (".rs", ".java", ".cs", ".kt", ".cpp", ".hpp", ".h", ".cc", ".ts"):
        depth, i = 0, n
        while i < len(p.bare) and p.bare[i] not in ";{}":
            depth += (p.bare[i] == "<") - (p.bare[i] == ">")
            i += 1
            if depth == 0:
                break
        n = p.after(i) if depth == 0 else n
        if p.bare[n:n + 2] == "::":
            n = p.after(p.chain(n + 2)[1])
            last = p.segments(*p.chain(p.before(n)))[-1]
    if p.char(n) == "!" and p.char(n + 1) == "(":
        n += 1
    if set(_words_of(last)) & _ERRORS and held == len(segments) - 1:
        return "mention", "type"
    if p.char(n) == "(":
        return _of_call(p, start, end, n, held, segments, family, names, in_test)
    if p.ext in (".rb", ".rake") and len(segments) > 1 and verb_of_ruby(segments, p.does(start, end)):
        return "use", "operation"                                       # Digest::MD5.new: Ruby calls without brackets
    if p.ext in (".rb", ".rake") and p.char(n) in _WORD | {'"', "'", ":"} and p.char(n) and f.line_of(n) == f.line_of(end - 1) \
            and p.does(start, end) == "use" and n > end:
        return "use", "operation"
    # A C++ or C# object built with arguments: Type name(args) or Type name{args}.
    q = n
    while p.char(q) in ("*", "&") and p.char(q):
        q = p.after(q + 1)
    if p.ext in _CPP | {".java", ".cs", ".php"} and p.char(q) in _WORD and p.char(q) and q > end:
        to = p.chain(q)[1]
        word = p.bare[q:to]
        at_open = p.after(to)
        if word not in _NOT_TYPE | _CONTROL:
            if p.char(at_open) in ("(", "{") and p.char(at_open) and q == n and p.ext in _CPP:
                args = p.pieces(at_open)
                if args != [""] and not p.parameters(at_open) and (p.in_function(start) or p.char(p.after(p.close(at_open) + 1)) != "{") and (p.in_function(start) or p.values(at_open)):
                    return "not_established" if _words_of(last)[-1:] and _words_of(last)[-1] in _PARTS | _ONLY_NAMES_CPP else "use", "creates"
                return "mention", "declaration"
            return "mention", "type"
    if before == "new":
        return "not_established" if p.char(n) == "[" else "use", "creates"             # new PrimeInfo[n]: an empty array
    if p.ext in _CPP and p.bare[n:n + 2] == "::" and p.char(n + 2) == "~":
        return "mention", "declaration"
    if p.ext == ".go" and p.char(n) == ")" and p.bare[max(0, start - 3):start].endswith((".(", ".(*")):
        return "mention", "cast"
    if before == "as":
        return "mention", "cast"
    if p.char(p.before(start)) in ("(", "*") and p.char(p.after(n)) in (")", "*") and p.ext in _CPP | {".java", ".cs"}:
        i = p.f.opener(at)
        if i >= 0 and p.bare[i] == "(" and p.callee(i) is None and not p.bare[i + 1:p.close(i)].strip(" \t*&" + "".join(_WORD) + ".:"):
            following = p.char(p.after(p.close(i) + 1))
            if following in _WORD | {"(", "&", "*"} and following:
                return _of_cast(p, i)
    c = p.char(p.before(start))
    if c in (":", ">") and p.char(start - 2) != ":" and _typed_here(p, start, statement) or c == ":" and p.char(start - 3) != ":" and _in_a_header(p, start):
        return "mention", "type"
    if p.ext == ".go" and p.char(n) == "{":
        said = p.goes(start, p.close(n) + 1, None)
        return ("mention", "type") if said[1] in ("constant", "comparison") and "_" in _split(head)[:2] else (
            said if said[0] == "mention" and said[1] == "comparison" else ("not_established", "creates"))
    opener = f.opener(at)
    if opener >= 0 and p.bare[opener] == "{":
        what = p.block(opener)
        if what == "enum" or what == "type":
            return "mention", "type"
    # Given a value here: `rsaKey = ...`, `rsa_key: ...`
    if p.char(n) == "=" and p.char(n + 1) not in ("=", ">", "~") or p.bare[n:n + 2] == ":=":
        after = p.after(n + (1 if p.char(n) == "=" else 2))
        i, stop = after, min(len(p.bare), after + 400)
        while i < stop and p.bare[i] not in ";\n":
            if p.bare[i] == "(":
                name = p.callee(i)
                if name and name[0] >= after and p.does(*name) == "use":
                    return "not_established", "result_kept_under_the_name"
            i += 1
        return "mention", "constant" if last.isupper() or before in ("const", "final") else "passed_on"
    if p.ext in (".ts", ".tsx", ".mts", ".cts", ".kt", ".rs") and p.char(n) == ":" and p.char(n + 1) != ":" and opener >= 0 and p.bare[opener] == "(" \
            and p.word_before(start) == "" and p.char(p.before(start)) in ("(", ","):
        return "mention", "declaration"                                 # New(kyber_signature: Bytes): a parameter
    if p.char(n) == ":" and p.char(n + 1) != ":" and (opener < 0 or p.bare[opener] == "{" and p.block(opener) == "literal"):
        return "mention", "table"
    verb = "" if last == "INSTANCE" else p.does(start, end)               # KeyConverter.INSTANCE: an object, not a call
    said = p.goes(start, end, names)
    if set(_words_of(last)) & _MEASURES or last.endswith(("BYTES", "LEN", "LENGTH", "SIZE")):
        if said[0] == "use":
            return "not_established", "size"
        names.clear()
        return "mention", said[1] if said[1] in ("comparison", "table", "build") else "constant"
    constant = last != last.lower() and (last.upper() == last or last[:1].isupper() or len(segments) > 1)
    if last.upper() == last and set(_words_of(last)) & _NUMBERED:
        names.clear()
        return "mention", said[1] if said[1] in ("comparison", "table") else "constant"     # SSH2_MSG_KEX_ECDH_INIT
    if p.ext in _CPP and not constant and said[1] in ("argument", "argument_of_an_operation") and _words_of(last)[-1:] \
            and _words_of(last)[-1] in _DESCRIBES:
        return "not_established", "argument"                            # register_cipher(&des3_desc)
    if said[0] == "use":
        called = p.callee(opener) if opener >= 0 and p.bare[opener] == "(" else None
        value = p.ext in _CPP and _words_of(last)[-1:] and _words_of(last)[-1] in ("digest", "hash", "signature", "mac") and not _is_function(p, last)
        if constant or verb == "use" and not value or len(segments) > 1 and (
                p.ext not in _CPP or called and set(_words_of(p.segments(*called)[-1])) & _KEYED):
            return said
        words = set(_words_of(last))
        if len(segments) > 1 and words & _KEY_WORDS:
            return "not_established", "argument"                        # read_binary(&x, session->curve25519_privkey)
        if called and set(_words_of(p.segments(*called)[-1])) & _KEYED and words & _KEY_WORDS:
            return "use", "key_of_an_operation"
        if len(segments) > 1:
            return "not_established", "argument"                        # hash_update(&hashes->md5_sha1, data)
        if words == {family.lower()} or last.lower() in ("rsa", "ec", "ecdsa", "ed25519", "x25519", "dh", "dsa"):
            return "not_established", "passed_on"
        return "mention", "passed_on"
    if verb == "use" and said[1] in ("table", "argument", "constant", "option", "returned", "field") and (len(segments) > 1 or _is_function(p, last)):
        return ("use", "function_of_a_table") if said[1] == "table" and _table_called(p, start) else (
            ("use", "callback") if said[1] == "argument" else ("not_established", "function_value"))
    if p.ext in _CPP and p.char(p.before(start)) == "&" and said[0] == "mention" and said[1] in ("table", "argument", "constant"):
        return "not_established", "function_value"                      # &sha1_done in a table of functions
    if said[1] == "argument" and not constant:
        if len(segments) == 1 and (holds := _holds_a_running_one(p, last, start, family)):
            if holds == "finished":
                return "mention", "passed_on"                           # setAttribute("id", md5ForLink): the hash was made above
            return "use", "object_of_an_operation"                      # save(sha1io): what is written to it is hashed
        if set(_words_of(last)) & _KEY_WORDS or last.lower() == family.lower():
            return "not_established", "argument"
        return "mention", "passed_on"
    if names and p.ext in _CPP | {".go"} and _record(p, start):
        names.clear()
        return "not_established", "table"                               # {TLS_RSA_WITH_RC4_128_SHA, 16, 20, rsaKA, cipherRC4}
    if not constant and said[1] in ("constant", "assigned"):
        names[:] = [(n, _WEAK) for n, _ in names]                       # params = (rsa_flag,): what the name holds is not shown
    if not constant and names and said[1] in ("constant", "assigned") and p.ext in _CPP | {".java", ".cs", ".go"}:
        names.clear()                                                   # loc = &crypto->curve25519_pubkey: a value carried on
        return "not_established" if p.ext == ".go" and len(segments) == 1 else "mention", "passed_on"
    if said[1] in ("not_settled",):
        return ("mention", "passed_on") if not constant else said
    return said


def _of_cast(p: _Places, opener: int) -> _Said:
    """`verify(sig, (ecc_key*)key)`: the cast says which key the operation takes; `((RsaKey *)k)->load(d)`: which it loads."""
    around = p.f.opener(opener)
    if around < 0 or p.bare[around] != "(":
        return "mention", "cast"
    called = p.callee(around)
    if called is not None:
        operates = p.segments(*called)[-1] not in _CONTROL and not p.defines(called[0], called[1], around) and p.does(*called) == "use"
        return ("use", "key_of_an_operation") if operates else ("mention", "cast")
    n = p.close(around) + 1
    n += 2 if p.bare[n:n + 2] == "->" else 1 if p.char(n) == "." else 0
    if n > p.close(around) + 1 and p.char(n) in _WORD and p.char(n):
        end = p.chain(n)[1]
        if p.char(end) == "(" and _verb(p.segments(n, end), p.ext) == "use":
            return "not_established", "cast"
    return "mention", "cast"


_WEAK = -1              # a name whose reader settles nothing: the row does not show the algorithm that it holds


def _renames(p: _Places, line_start: int) -> bool:
    """Whether a macro only gives a call another name: `#define rsa_new(a, b) lib_rsa_new(a, b)`. Its body
    is one call and every argument of it is a parameter of the macro."""
    at = p.bare.find("define", line_start) + 6
    name = p.after(at)
    opener = p.chain(name)[1]
    if p.char(opener) != "(":
        return False
    given = set(p.pieces(opener))
    start = p.after(p.close(opener) + 1)
    while p.char(start) in ("(", "\\", " ", "\t", "\n") and p.char(start):
        start += 1
    if p.char(start) not in _WORD or not p.char(start):
        return False
    called = p.chain(start)[1]
    if p.char(p.after(called)) != "(":
        return False
    opener = p.after(called)
    rest = p.bare[p.close(opener) + 1:]
    rest = rest[:rest.find("\n")] if "\n" in rest else rest
    return not rest.strip(" \t\r);") and all(x.strip(" \t\r\n\\()") in given for x in p.pieces(opener))


def _empty(p: _Places, name: str, opener: int) -> bool:
    """Whether the object made here is no key and no operation: a message, a point, parameters to be filled in, a copy."""
    word = _words_of(name)[-1:]
    given = p.pieces(opener)
    return bool(word) and (word[0] in _PARTS or word[0] in (_ONLY_NAMES_CPP if p.ext in _CPP else _ONLY_NAMES) or word[0] == "material" and bool(set(_words_of(name)) & {"sig", "enc", "signature", "encrypted"}) or word[0] in ("param", "params", "parameter", "parameters") and given == [""]
                           or p.ext in _CPP and len(given) == 1 and "*this" in given[0])


def _record(p: _Places, at: int) -> bool:
    """Whether the name is in a row of a table of records: `{ {A, 16, f}, {B, 32, g} }`, values without keys."""
    opener = p.f.opener(at)
    around = p.f.opener(opener) if opener >= 0 and p.bare[opener] == "{" else -1
    return around >= 0 and p.bare[around] == "{" and p.block(around) == "literal" and len(p.pieces(opener)) >= 4 and not p.key(opener, at)


def verb_of_ruby(segments: list[str], does: str) -> bool:
    """`Digest::MD5.new`, `OpenSSL::PKey::RSA.generate`: a method of a constant, called."""
    return segments[-1][:1].islower() and segments[-2][:1].isupper() and (does == "use" or segments[-1] == "file" and "Digest" in segments)


def _is_function(p: _Places, name: str) -> bool:
    for word in ("def ", "fn ", "func ", "function ", "fun "):
        if word + name in p.bare:
            return True
    return name + "(" in p.bare


def _table_called(p: _Places, at: int) -> bool:
    """Whether the table the value stands in is called through: `SIGN[alg](key)`, `SIGN.get(alg)(key)`."""
    opener = p.f.opener(at)
    while opener >= 0:
        names: list[tuple[str, int]] = []
        p.goes(opener, p.close(opener) + 1, names)
        for name, _ in names:
            i = p.bare.find(name)
            while i >= 0:
                j = i + len(name)
                if (i == 0 or p.bare[i - 1] not in _WORD) and p.char(j) not in _WORD:
                    k = j
                    if p.bare[k:k + 5] in (".get(",):
                        k = p.close(k + 4) + 1
                    elif p.char(k) == "[":
                        k = p.close(k) + 1
                    if k > j and (p.char(k) == "(" or p.bare[k:k + 5] in (".call",)):
                        return True
                    if k > j:
                        return True if _assigns(p.bare[p.statement(i):i]) >= 0 else False
                    if p.char(j) == ".":
                        return True
                i = p.bare.find(name, j)
        opener = p.f.opener(opener)
    return False


def _in_a_header(p: _Places, start: int) -> bool:
    """`class Request(val curve: Curve)`, `private constructor(val curve: Curve)`: Kotlin's primary constructor."""
    opener = p.f.opener(start)
    called = p.callee(opener) if p.ext in (".kt", ".kts") and opener >= 0 and p.bare[opener] == "(" else None
    return bool(called) and (p.word_before(called[0]) == "class" or p.segments(*called)[-1] == "constructor")


def _typed_here(p: _Places, start: int, statement: int) -> bool:
    """`name: Type` of a parameter, a field or a variable; not a key's value."""
    if p.ext not in (".rs", ".ts", ".tsx", ".kt", ".kts", ".scala", ".swift", ".py", ".php", ".mts", ".cts"):
        return False
    i = p.before(start)
    if p.char(i) == ">":
        return p.char(i - 1) == "-"
    opener = p.f.opener(start)
    if opener >= 0 and p.bare[opener] == "(":
        called = p.callee(opener)
        return bool(called) and p.word_before(called[0]) in _FUNCTION_WORD or _in_a_header(p, start)
    if opener >= 0 and p.bare[opener] == "{" and p.block(opener) == "literal" or opener >= 0 and p.bare[opener] == "[":
        return False
    return p.first_word(statement) not in ("case", "default", "if", "else", "return")


def _named(p: _Places, start: int, word: str, name: str, in_test: bool) -> str:
    words = _words_of(name)
    above = p.bare[max(0, p.statement(start) - 120):start]
    if in_test and ("test" in words or "tests" in words or "[test" in above or "rstest" in above or "@Test" in above) or words[:1] == ["test"]:
        return "test_name"
    return "type" if word in _TYPE_WORD else "declaration"


def _of_call(p: _Places, start: int, end: int, opener: int, held: int, segments: list[str], family: str,
             names: list[tuple[str, int]], in_test: bool) -> _Said:
    f, last = p.f, segments[-1]
    if p.arm(start, p.close(opener) + 1):
        return p.branch(p.close(opener) + 1, names)
    around = f.opener(start)
    if around >= 0 and p.bare[around] == "{" and p.block(around) == "enum":
        return "mention", "type"
    if p.defines(start, end, opener):
        return "mention", "test_name" if in_test and "test" in _words_of(last) else "declaration"
    if held == len(segments) - 1 and _own_function(p, start, segments):
        return "mention", "own_function"
    before = p.word_before(start)
    does = p.does(*(p.object(start) or (start, end)))
    if family == "Pairing" and _flat(last) in ("pair", "pairing", "pairingcheck", "millerloop", "finalexponentiation", "multimillerloop"):
        return "use", "operation"
    if does == "log" and set(_words_of(last)) & _ERRORS:
        return "mention", "type"
    if before == "new":
        return "not_established" if _empty(p, last, opener) else "use", "creates"
    if held == len(segments) - 1 and p.names_only(last):
        return "not_established", "creates"
    if last in ("begin", "end") and p.pieces(opener) == [""] and p.ext in _CPP:
        return "not_established", "unknown_function"
    if p.ext in _CPP and does == "use" and last == last.upper() and _words_of(last)[-1:] == ["verify"] and len(p.pieces(opener)) == 1:
        return "not_established", "unknown_function"                    # FE_VERIFY(r): one argument, no signature
    if does == "use" and p.ext in _CPP and held == len(segments) - 1 and p.pieces(opener) == [""] and _hits(last, last.lower(), 0, len(last), family)[-1:] \
            and last.lower().endswith(_words_of(last)[-1]) and _hits(_words_of(last)[-1], _words_of(last)[-1], 0, len(_words_of(last)[-1]), family):
        said = p.goes(start, p.close(opener) + 1, names)                # evp_aes_128_cbc_hmac_sha1(): which one, not that it runs
        return said if said[0] == "use" else ("not_established", "function_value")
    if does == "use" or "tocurve25519" in _flat(last) or "tox25519" in _flat(last):
        return "use", "operation"
    if does == "idle":
        return "mention", "body_does_not_operate"
    if does == "open":
        return "not_established", "unknown_function"
    if does == "compare":
        return "mention", "comparison"
    if does in ("free", "accessor", "cast"):
        taker = p.callee(around) if around >= 0 and p.bare[around] == "(" and does != "free" else None
        if taker and p.segments(*taker)[-1] not in _CONTROL and not p.defines(taker[0], taker[1], around) and (
                (said := p.does(*taker)) in ("use", "open") or does == "cast" and said == ""):
            return "not_established", "argument"                        # deserialize(kyber_key.as_slice())
        return "mention", does
    if does == "log":
        return "mention", "text"
    after = p.after(p.close(opener) + 1)
    if does == "contain" and len(segments) == 2 and held == 0 and _declared_as_one(p, segments[0], family):
        return "use", "operation"                                       # MD5 md; md.add(data, size): no list
    if does in ("holder", "contain", "test"):
        if does == "holder" and p.char(after) == "." and p.char(after + 1) in _WORD and p.char(after + 1):
            chained = p.chain(after + 1)
            if p.char(p.after(chained[1])) == "(" and p.does(after + 1, chained[1]) == "use":
                return "use", "operation"                               # Curve.from_name("P-256").generate()
        if does == "holder" and p.goes(start, p.close(opener) + 1, None)[0] == "use":
            return "not_established", "argument"
        return "mention", "passed_on"
    if held == len(segments) - 1:
        if p.char(after) == "." and p.char(after + 1) in _WORD:                   # MLKEM768().NewPrivateKey(
            chained = p.chain(after + 1)
            if p.char(p.after(chained[1])) == "(" and p.does(after + 1, chained[1]) == "use":
                return "use", "operation"
        if p.pieces(opener) == [""]:                                              # ecdh.P256(), hashes.SHA256()
            said = p.goes(start, p.close(opener) + 1, names)
            return said if said[1] != "constant" else ("not_established", "constant")
        bare_name = last.lower().replace("_", "")
        if p.ext == ".rs" and len(segments) > 1 and last[:1].isupper():           # Scheme::RSA_PSS(0): a variant with a value
            said = p.goes(start, p.close(opener) + 1, names)
            return said if said[0] == "use" else ("not_established", "creates")
        if (bare_name in _ALGORITHM_CALLS or last[:1].isupper() and p.ext not in _CPP | {".go", ".cs"}) and p.called((start, end)) == "use":
            return "use", "operation" if bare_name in _ALGORITHM_CALLS else "creates"
    if does == "" and held == len(segments) - 1 and not set(_words_of(last)) & _CHECKS and p.tree is not None and p.tree.reaches(p.segments(start, end), p.path, p.ext):
        return "use", "body_operates"
    return "not_established", "unknown_function"


def _declared_as_one(p: _Places, name: str, family: str) -> bool:
    """Whether the file declares the name as an object of the hash's own class: `MD5 digestMd5;`, `SHA1 sha1 = ...`."""
    if family not in _RUNS or p.ext not in _CPP | {".java", ".cs"}:
        return False
    i = p.bare.find(name)
    while i >= 0:
        j = i + len(name)
        if (i == 0 or p.bare[i - 1] not in _WORD) and p.char(j) not in _WORD and p.char(p.after(j)) in (";", "=", ",", "(", "{"):
            word = p.word_before(i)
            if word != name and word.upper() == family:
                return True
        i = p.bare.find(name, j)
    return False


_ALGORITHM_CALLS = frozenset("""rsa dsa ecdsa ecdh dh ed25519 ed448 x25519 x448 sha1 sha256 sha384 sha512 md5 md4 md2 des des3 tripledes
rc4 arc4 arcfour rc2 aes dhkem hkdf pbkdf2 scrypt p256 p384 p521 secp256r1 secp256k1 mlkem mldsa pss oaep scalarmult rsapss sha1sum pairing""".split())


_NOBLE_CALLED = "(a call into @noble/"            # 0.63.0, M13: read through its import by libcalls
_JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
# Languages in which a bare name never reaches a method of the class.
_METHOD_APART = _JS + (".py", ".php", ".rs", ".go")
_OWN_OBJECT = frozenset(("self", "this", "$this", "Self", "static"))


def _own_function(p: _Places, start: int, segments: list[str]) -> bool:
    """M10 (0.63.0): the call names an algorithm, and the function of that name is the file's own:
    it is defined here, with its body, and the file imports no other of the name. What the body does
    is read at the body."""
    name = segments[-1]
    if name.lower().replace("_", "") not in _ALGORITHM_CALLS \
            or not (len(segments) == 1 or len(segments) == 2 and segments[0] in _OWN_OBJECT):
        return False
    found, i = False, p.bare.find(name)
    while i >= 0:
        j = i + len(name)
        if i != start and p.char(i - 1) not in _WORD | {"$"} and p.char(j) not in _WORD or i == 0 and p.char(j) not in _WORD:
            if p.first_word(p.statement(i)) in ("import", "from", "use", "using"):
                return False
            found = found or _defined_here(p, i, j, len(segments) == 2)
        i = p.bare.find(name, j)
    return found


def _defined_here(p: _Places, start: int, end: int, on_object: bool) -> bool:
    """Whether a function with a body is defined at this name; for a call on `self`, a method."""
    n, before = p.after(end), p.word_before(start)
    if p.ext in _JS and before in ("const", "let", "var") and p.char(n) == "=":
        n = p.after(n + 1)
        if p.bare[n:n + 6] == "async ":
            n = p.after(n + 6)
        arrow = p.after(p.close(n) + 1) if p.char(n) == "(" else p.after(p.chain(n)[1])
        return not on_object and (p.bare[n:n + 8] == "function" or p.bare[arrow:arrow + 2] == "=>")
    if p.char(n) != "(":
        return False
    receiver = p.ext == ".go" and before == "" and p.first_word(p.statement(start)) == "func" and p.defines(start, end, n)
    if before not in _FUNCTION_WORD and not receiver and not p.defines(start, end, n):
        return False
    at = _header_end(p, p.close(n) + 1)
    body = p.char(at) == "{" or p.ext in (".py", ".rb", ".rake") or p.char(at) == "=" and p.ext in (".kt", ".kts", ".scala")
    if not body or p.ext not in _METHOD_APART:
        return body
    return on_object == (receiver or before not in _FUNCTION_WORD or _in_class(p, start))


def _in_class(p: _Places, start: int) -> bool:
    """Whether the definition here stands in the body of a class."""
    if p.ext != ".py":
        opener = p.f.opener(start)
        return opener >= 0 and bool(set(_split(p.bare[p.statement(opener):opener])) & {"class", "impl", "trait", "interface"})
    line = p.bare.rfind("\n", 0, start) + 1
    deep = len(p.bare[line:start]) - len(p.bare[line:start].lstrip(" \t"))
    while line > 0 and deep > 0:
        above = p.bare.rfind("\n", 0, line - 1) + 1
        text = p.bare[above:line - 1]
        here = len(text) - len(text.lstrip(" \t"))
        if text.strip(" \t\r") and here < deep:
            deep = here
            word = text.strip(" \t").split(" ", 1)[0]
            if word in ("class", "def", "async"):
                return word == "class"
        line = above
    return False


def _header_end(self: _Places, statement: int) -> int:
    """Where the body of the definition that starts here begins."""
    i = statement
    while i < len(self.bare):
        c = self.bare[i]
        if c in "([":
            i = self.close(i) + 1
            continue
        if c == "{" or c == ";" or c == ":" and self.ext == ".py" or c == "=" and self.ext != ".py" and self.char(i + 1) != ">":
            return i
        if c == "\n" and self.ext in (".rb", ".rake"):
            return i
        i += 1
    return i


_Places.header_end = _header_end        # type: ignore[attr-defined]


def _of_symmetric(p: _Places | None, start: int, end: int, row: dict[str, Any], names: list[tuple[str, int]]) -> _Said:
    """A row of the hash and cipher section (`symuse`), whose name is already resolved to a library. A call computes;
    a name that stands for a value is read in its place, as a public-key name is."""
    if p is None:
        return "not_established", "not_settled"
    said: list[tuple[_Said, list[tuple[str, int]]]] = []
    if row["how"] == "configured":                                      # "aes128-ctr", quoted whole
        word = str(row.get("named") or "").lower()
        at = p.low.find(word, start, end) if word else -1
        while at >= 0:
            string = p.f.string_at(at)
            if string:
                given: list[tuple[str, int]] = []
                said.append((_of_string(p, *string, given, at), given))
            at = p.low.find(word, at + 1, end)
    else:
        word = (_split(str(row["symbol"])) or [""])[-1]
        at = p.bare.find(word, start, end) if word else -1
        while at >= 0:
            if (at == 0 or p.bare[at - 1] not in _WORD) and p.char(at + len(word)) not in _WORD | {""}:
                given = []
                here = p.goes(*p.chain(at), None)
                if here[0] != "use":
                    here = _of_name(p, at, word, given, bool(row.get("in_test_code")))
                if here[0] != "use" and any(_called(p, n) for n, _ in given):
                    here, given = ("use", "callback"), []               # digest = hashlib.sha256, then digest(data)
                said.append((here, given))
            at = p.bare.find(word, at + 1, end)
    if not said:
        return "not_established", "not_settled"
    best, given = min(said, key=lambda x: _RANK[x[0][0]])
    if best[0] == "mention" and best[1] in ("constant", "table", "assigned", "choices", "passed_on"):
        names += given
        if row["how"] == "selected":                                    # {"sha256": sha256}: the function itself, whoever calls it
            return "not_established", best[1] if given else "function_value"
    return best


def _of_own(p: _Places, start: int, end: int, row: dict[str, Any]) -> _Said:
    """A call of the hash section whose name the file defines itself: the project's own code. Its body is read, as for a
    public-key name: one that reaches a library or computes is a use, one that does neither is none."""
    word = (_split(str(row["symbol"])) or [""])[-1]
    at = p.bare.find(word, start, end) if word else -1
    said: set[str] = set()
    while at >= 0:
        if (at == 0 or p.bare[at - 1] not in _WORD) and p.char(at + len(word)) not in _WORD | {""}:
            a, b = p.chain(at)
            if p.word_before(a) == "new":
                return "use", "creates"
            said.add(p.tree.own(p.segments(a, b), p.path, p.ext) if p.tree is not None else "open")
        at = p.bare.find(word, at + 1, end)
    if said & {"use", "own"}:
        return "use", "operation"
    return ("mention", "body_does_not_operate") if said == {"idle"} else ("not_established", "unknown_function")


def _called(p: _Places, name: str) -> bool:
    """Whether the file calls what this name holds."""
    i = p.bare.find(name + "(")
    while i >= 0:
        if (i == 0 or p.bare[i - 1] not in _WORD) and p.word_before(i) not in _FUNCTION_WORD:
            return True
        i = p.bare.find(name + "(", i + 1)
    return False


# .NET types that only hold a key's numbers: made, but nothing is computed (as `new ECPoint()` in C#).
_HOLDS_NUMBERS = ("parameters", "ecpoint")


def _calls_dotnet(line: str, family: str) -> str:
    """PowerShell: `[Namespace.Type]::Method(arguments)` whose type or arguments are of the family:
    "command", "creates" where the type only holds numbers, or ""."""
    holds = False
    low, at = _lowered(line), line.find("]::")
    made = low.find("new-object ")                                      # New-Object Namespace.Type 1024
    if made >= 0 and family and not low.lstrip(" \t").startswith(("write-", "echo ")) \
            and any(h >= 0 for h in _hits(line, low, made, len(line), family)):
        kind = low[made + 11:].split()
        if not any(word.endswith(_HOLDS_NUMBERS) for word in kind[:2]):
            return "command"
        holds = True
    while at >= 0:
        end = at + 3
        while end < len(line) and line[end] in _WORD:
            end += 1
        start, close = line.rfind("[", 0, at), line.find(")", end)
        if end > at + 3 and line[end:end + 1] == "(" and start >= 0 and family \
                and any(h >= 0 for h in _hits(line, low, start, len(line) if close < 0 else close, family)):
            if line[at + 3:end].lower() != "new" or not line[:at].lower().endswith(_HOLDS_NUMBERS):
                return "command"
            holds = True
        at = line.find("]::", end)
    return "creates" if holds else ""


# The commands that compute a hash, by family (coreutils, BSD md5(1), perl's shasum, certutil, Get-FileHash, openssl-dgst).
_HASH_TOOLS = {"MD5": ("md5sum", "gmd5sum", "md5"), "SHA1": ("sha1sum", "gsha1sum", "sha1"), "MD4": (), "MD2": ()}
_BEFORE_A_COMMAND = frozenset("if then do else elif while until time exec command sudo env xargs nohup run shell call ! - { & -exec run: script: cmd:".split())
_WITH_OPTIONS = frozenset({"sudo", "env", "xargs"})
_CERTUTIL = ("md2", "md4", "md5", "sha1", "sha256", "sha384", "sha512")


def _hashes_here(low: str, family: str, script: bool) -> bool:
    """Whether a line of a script runs a command that computes a hash of this family, whatever it does with the result:
    `if echo "$sum  $f" | md5sum -c`, `[ "$(openssl dgst -md5 f)" = "$x" ]`, `certutil -hashfile f MD5 | find "%x%"`."""
    if family not in _HASH_TOOLS or low.startswith(("#", "::", "rem ")):
        return False
    name = family.lower()
    if not low.lstrip("@").startswith(("echo ", "write-host \"", "write-host '", "write-output \"")):
        at = low.find("certutil")
        while at >= 0:
            words = [w.strip("\"'^") for w in _until(low, at, "|&)").split()]
            for option in ("-hashfile", "/hashfile"):
                if option in words:
                    given = [w for w in words[words.index(option) + 2:] if w in _CERTUTIL]
                    if given[-1:] == [name] or not given and name == "sha1":        # SHA1 where none is said
                        return True
            at = low.find("certutil", at + 1)
        at = low.find("get-filehash")
        while at >= 0:
            words = _until(low, at, "|;").split()
            for i, w in enumerate(words[:-1]):
                if len(w) > 1 and "-algorithm".startswith(w) and words[i + 1].strip("\"'").split(")")[0].strip("\"'") == name:
                    return True
            at = low.find("get-filehash", at + 1)
        at = low.find("cryptography." + name)
        if at >= 0:
            rest = low[at + 13 + len(name):]
            made = rest.startswith(("cryptoserviceprovider", "managed", "cng"))
            if rest.startswith(("]::create(", "]::hashdata(")) or made and ("new-object " in low[:at] or "]::new(" in rest):
                return True
    return _runs_a_hash(low, name, _HASH_TOOLS[family], script)


def _until(text: str, at: int, ends: str) -> str:
    end = at
    while end < len(text) and text[end] not in ends:
        end += 1
    return text[at:end]


def _runs_a_hash(low: str, name: str, tools: tuple[str, ...], script: bool) -> bool:
    """The shell's grammar, as far as a command's first word needs it: quotes, `$(...)`, backticks, `|`, `&&`, `;`."""
    inside: list[str] = []
    first, passing, openssl, piped, i, size = True, False, False, False, 0, len(low)
    while i < size:
        c, two = low[i], low[i:i + 2]
        if two == "$(" or c == "`" and inside[-1:] != ["`"]:
            inside.append(")" if c == "$" else "`")
            first, passing, openssl, piped = True, False, False, False
            i += 2 if c == "$" else 1
        elif inside[-1:] == ['"']:
            if c == '"':
                inside.pop()
                first = False
            i += 2 if c == "\\" else 1
        elif c == '"':
            inside.append(c)
            i += 1
        elif c == "\\":
            i += 2
        elif c == "'":
            end = low.find("'", i + 1)
            first, i = False, end + 1 if end >= 0 else size
        elif c == "`" or c == ")" and inside[-1:] == [")"]:
            inside.pop()
            first, openssl = False, False
            i += 1
        elif c in ";|&()\n":
            first, passing, openssl, piped = True, False, False, two[0] == "|" and two != "||"
            i += 1
        elif c in "<>":
            while i < size and low[i] in "<>&= \t":
                i += 1
            while i < size and low[i] not in " \t;|&()<>\"'`\n":
                i += 1
        elif c in " \t\r":
            i += 1
        elif c == "#" and (i == 0 or low[i - 1] in " \t"):
            return False
        else:
            end = i
            while end < size and low[end] not in " \t\r;|&()<>\"'`\n" and low[end:end + 2] != "$(":
                end += 1
            word, i = low[i:end], max(end, i + 1)
            if openssl and word.lstrip("-") == name:
                return True
            if not first:
                continue
            word = word.lstrip("@") if len(word) > 1 else word
            if word in _BEFORE_A_COMMAND or word == "":
                passing = word in _WITH_OPTIONS
                continue
            if passing and (word[0] == "-" or word.isdigit()) or "=" in word[1:]:
                continue
            first, passing = False, False
            word = word.rsplit("/", 1)[-1]
            after = i
            while after < size and low[after] in " \t":
                after += 1
            following = low[after:after + 1]
            if word in tools and following not in ("(", "=") and low[after:after + 2] not in (":=", "?=", "+=") \
                    and not (following == ")" and not inside):          # md5sum() {, md5) in a `case`
                if word != name or script and (piped or following not in ("", ";", "|", "&")):
                    return True
            options = _until(low, i, ";|&)").split()
            if word == "openssl":
                openssl = True
            elif word == "shasum" and name == "sha1" and ("-a" not in options or options[options.index("-a") + 1:][:1] == ["1"]) \
                    and not any(o[:2] == "-a" and o[2:] not in ("", "1") or o.startswith("--algorithm") for o in options):
                return True
            elif word in ("digest", "cksum") and "-a" in options and options[options.index("-a") + 1:][:1] == [name]:
                return True
    return False


def _only_file_names(low: str, family: str) -> bool:
    """Whether a hash is named by the ending of files alone: `-Filter *.sha1`, `for f in *.md5; do`."""
    found = False
    for word in _SPELLED.get(family, ()) if family in _HASH_TOOLS else ():
        at = low.find(word)
        while at >= 0:
            end = at + len(word)
            if at < 2 or low[at - 1] != "." or low[at - 2] not in _WORD | {"*", "}", ")", "]", "?"} or low[end:end + 1] in _WORD or low[end:end + 1] == ".":
                return False
            found = True
            at = low.find(word, end)
    return found


# The words the names of algorithms, groups, curves and cipher suites are made of. A word of a value that holds one of _NAME_PARTS
# (`nistp384`, `NONEwithRSA`) or is one of _NAME_WORDS belongs to such a name; any other is a word of somebody's own (`demo-mldsa-precheck`).
_NAME_PARTS = tuple(sorted(set("""crypt sign asymmetric symmetric diffie hellman group exchange curve edwards montgomery brainpool secp sect nist prime
kyber mlkem mldsa slhdsa dilithium falcon sphincs simple robust haraka shake frodo bike mceliece classic ntru sntrup hqc mayo snova hawk faest
sdith mqom ryde mirath hybrid composite prehash draft ecdsa eddsa ecdh ecies ecmqv ecgdsa eckcdsa hmac cmac gmac poly chacha salsa keccak ripemd
whirlpool blake camellia aria seed blowfish twofish serpent desede arcfour pkcs oaep padding with schnorr elgamal xmss hash digest policy rsa dsa
sha aes mgf ssl tls strength webauthn cert anon export null default algorithm gnutls mbedtls openpgp jose cose kdf kem agreement format
compsig deswrap descbc bitrc esdh dhpublicnumber verificationkey haetae smaug aimer xwing anddes tripledes ephem ffdhe oakley cipher
gostr ecpublickey elliptic pairing ctidh rainbow gcmsiv gcmkw""".split())))
_NAME_WORDS = frozenset("""ec ecc ecp ecb cbc ctr gcm ccm cfb ofb xts siv eax ocb wrap ed dh dhe edh dhu des ede bf rc md sm mac kex ml slh fn dss psk srp
alg sig oqs kw kwp prf modp esn ike esp ah pq fips ext fs res etm sk nr cvc lms hss lm ots mt cng cms no ansi iso ietf rfc gost sike sidh csidh esk
ssk pk ph ke enc auth low high medium all raw plain det detached none pure plus small fast calg nid evp and or idea cast cross perk uov pss id
ripe umac tiger des3 bp frp hkdf ossl ssh hsm
system security wing level padded hps hrss rsdp rsdpg balanced ov is ip ii iii iv pkc skc pc pcf kdhe kedh adh adss keyx sf dp external software cat gf stfl short
es rs ps hs bls bn altbn arc box core cv frost miller triple git gss gex hpke direct esb ibs legacy pbes aead pgp spki kt eccsi chinese kmac sp secg ckm ckk ckd ckg tpm tcg nsec
dl if modn drbg xof wap wsg idm ecid pnb tnb cnt imit mike ecvrf mtc round qr dhx fernet experimental info iana dir ae by""".split())
_OF_NAME = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-./@{}$")


@lru_cache(maxsize=1)
def _official() -> tuple[frozenset[str], tuple[str, ...]]:
    """The constants of data/official_names.json in small letters, and the beginnings of those whose rest is open (`gss-group1-sha1-*`)."""
    table = json.loads((Path(__file__).parent / "data" / "official_names.json").read_text(encoding="utf-8"))
    names = [n.lower() for s in table["sources"] for n in s["names"]]
    return frozenset(n for n in names if not n.endswith("*")), tuple(n[:-1] for n in names if n.endswith("*"))


def _is_official(item: str) -> bool:
    """Whether the value is the constant of a standard or a vendor, with or without what it is a member of: `kms.KeySpec.ECC_SECG_P256K1`."""
    names, begun = _official()
    last = item.rsplit("/", 1)[-1].rsplit(".", 1)[-1]
    return last in names or last.startswith(begun)


def _is_a_name(low: str, family: str) -> bool:
    """Whether every word of the family in the value of this line stands inside a name that somebody chose: `group: demo-mldsa-precheck`,
    `org.mldsa.demo`. A word beside it that is part of no algorithm's name says so, and so does a piece that is put in (`${{ x }}-mldsa`)."""
    given = min((x for x in (low.find(":"), low.find("=")) if x > 0), default=0)
    hits = [h for h in _hits(low, low, 0, len(low), family) if h >= 0]
    if not hits or hits[0] < given:
        return False                                                    # ppk = insist: the key itself names it
    for hit in hits:
        start = end = hit
        while start > given and low[start - 1] in _OF_NAME:
            start -= 1
        while end < len(low) and low[end] in _OF_NAME:
            end += 1
        item = low[start:end].partition("@")[0]                         # hmac-sha1-etm@openssh.com
        if low[end:end + 1] == "(" or hit >= start + len(item) or _is_official(item):
            return False
        if any(x in item for x in ("}-", "}_", "}.", "}/", "-{", "_{", ".{", "/{", "-$", "_$", ".$", "/$")):
            continue
        words = "".join(c if "a" <= c <= "z" else " " for c in item)
        if not any(_is_own(w) for w in words.split()):
            return False
    return True


def _is_own(word: str) -> bool:
    return len(word) > 1 and word not in _NAME_WORDS and not any(part in word for part in _NAME_PARTS)


_WORKFLOW = re.compile(r"(?:^|/)\.(?:github|gitea|forgejo)/workflows/[^/]+\.ya?ml$")
_KEY = re.compile(r"[ \t]*(?:\{[ \t]*)?[\"']?([A-Za-z0-9_-]+)[\"']?[ \t]*:(?:[ \t]|$)")


def _workflow_label(path: str, lines: list[str], at: int) -> _Said | None:
    """What a line of a GitHub workflow says that only labels it: `concurrency` and its `group` take any text (GitHub Docs, "Workflow
    syntax", `concurrency` and `jobs.<job_id>.concurrency`), and so does the `name` of the workflow or a job. By the key, not the words."""
    if not _WORKFLOW.search(path):
        return None
    keys: list[str] = []
    column = None
    for n in range(at, -1, -1):
        line = lines[n]
        bare = line.lstrip(" \t")
        if not bare or bare[0] == "#":
            continue
        here = len(line) - len(bare)
        if column is None or here < column:
            m = _KEY.match(line)
            if m is None and column is not None:
                return None                                             # a step: `- name: x`
            keys.insert(0, m[1] if m else "")
            column = here
            if here == 0:
                break
    inner = keys[2:] if keys[0] == "jobs" else keys
    if inner[:1] == ["concurrency"]:
        return "not_established", "not_settled"
    return ("mention", "text") if inner == ["name"] else None


def _of_setting(path: str, ext: str, line: str, row: dict[str, Any]) -> _Said:
    """A row of a file that is no source code: a setting, a command, a list of files."""
    low, name = line.lower().strip(" \t\r\n"), path.rsplit("/", 1)[-1].lower()
    kind = row.get("evidence_kind")
    if any(c.lower() in low and low[low.index(c.lower()) + len(c):][:1] != "$" for c in _COMMANDS) and not low.startswith(("echo ", "#", "description", "help", "message(")):
        return "use", "command"
    if (ext in _SCRIPT or ext in (".yml", ".yaml", ".mk", ".am", ".ac", ".m4") or "." not in name
            or name.startswith(("makefile", "gnumakefile", "configure", "dockerfile", "containerfile"))) \
            and _hashes_here(low, str(row.get("algorithm") or ""), ext in _SCRIPT):
        return "use", "command"
    if ext in _SCRIPT and _only_file_names(low, str(row.get("algorithm") or "")):
        return "mention", "file_name"
    if low.startswith(("ssh-", "ecdsa-sha2-", "sk-ssh-")) and " aaaa" in low or str(row.get("excerpt", "")).startswith("OpenPGP "):
        return "use", "key_material"
    if ext == ".zone" and any(w in ("RRSIG", "DNSKEY", "CDNSKEY") for w in line.split()[:6]):
        return "use", "key_material"                                    # a signature or a key that is published
    for k in _LOADS_FILE:
        at = low.find(k)
        if at >= 0 and low[at + len(k):at + len(k) + 1] in (" ", "=", ":", "\t", '"') and (at == 0 or low[at - 1] not in _WORD):
            return "use", "setting"
    if low.startswith("config_") and low[low.find("="):] in ("=y", "=m"):
        return "not_established", "build"                               # built in: what calls it is not said here
    if name.startswith(("makefile", "gnumakefile")) or ext == ".mk":
        head, sign, value = low.partition("=")
        if sign and value.strip(" \t") and _flat(head.strip(" \t:?+")) in ("scheme", "kem", "alg", "algorithm", "sigalg"):
            return "not_established", "build"                           # SCHEME = crypto_kem/ml-kem-512/m4fspeed: the scheme that is built
    if name == "cargo.toml" or low.startswith("config_") and "=" in low or name.startswith(("makefile", "cmakelists", "configure", "meson")) or ext in (".mk", ".am", ".cmake", ".inc", ".ac", ".m4"):
        return "mention", "build"
    if ext in (".ps1", ".psm1") and (called := _calls_dotnet(line, str(row.get("algorithm") or ""))):
        return ("use" if called == "command" else "not_established"), called
    if ext in _SCRIPT:
        if " == " in line or " = " in line and "[" in line or low.startswith("case ") or low.endswith((")", ";;")) and "(" not in low or "-eq " in low:
            return "mention", "comparison"
        if low.startswith("if (") and "sizeof" in low:                  # a C program written by the script
            return "mention", "comparison"
        if low.startswith(("echo ", "printf ", "log", "write-host")):
            return "mention", "text"
        return ("use", "command") if kind == "call" else ("not_established", "not_settled")
    if ext in (".md", ".rst", ".adoc", ".txt", ".html", ".xml") and kind != "declaration":
        return "not_established", "not_settled"
    if '"enum"' in low or low.startswith("enum:"):
        return "mention", "table"
    if ext in _STORES:
        return "use", "key_material"                                    # what the store or the certificate itself is locked or signed with
    if low.startswith("-----begin ") or "opcfoundation.org/ua/securitypolicy#" in low:
        return "use", "key_material" if low[0] == "-" else "setting"    # OPC 10000-7: the URI names the policy that is offered
    if row.get("ike_group"):                                            # set dhgrp 20: read by the reader of that device's grammar
        return "use", "setting"
    if _is_a_name(low, str(row.get("algorithm") or "")):
        key = _flat(low[:min((x for x in (low.find(":"), low.find("=")) if x > 0), default=0)].strip(" \t\"'-").rsplit(".", 1)[-1])
        held = key == "name" and "alias/" in low                         # the alias of a key that is held
        return ("mention", "text") if key in _SHOWN and not held else ("not_established", "not_settled")
    if ext in _DIRECTIVES or "." not in name:
        # `bind :443 ssl curves X25519MLKEM768`, `proxy_ssl_conf_command Groups X25519`: words and no sign between them.
        hit = min((h for h in _hits(line, _lowered(line), 0, len(line), str(row.get("algorithm") or "")) if h >= 0), default=0)
        said = line[:hit].lower().split()
        if said and said[0][:1] not in ("#", ";", "/", "!") and any(
                w in _OPTION or w in _SETTING or w in _NAMED_LISTS for token in said for w in token.replace("_", " ").replace("-", " ").split()):
            return "use", "setting"
    for at in sorted(low.find(sep) for sep in (":", "=")):          # the first of them: Groups = X25519MLKEM768:X25519
        if at > 0:
            key = _flat(low[:at].strip(" \t\"'-").rsplit(".", 1)[-1])
            if key == "name" and "alias/" in low:                       # the alias of a key that is held
                return "not_established", "not_settled"
            if key in _SHOWN:
                return "mention", "text"
            if low[at + 1:].strip(" \t\"',[{") and ext not in _CODE_WITHOUT_LEXER and (key in _SETTING or any(w in _SETTING for w in _split(low[:at].replace("_", " ").replace("-", " ")))):
                return "use", "setting"
            if key.endswith("proposals"):                               # esp_proposals = aes128-sha256-modp3072
                return "use", "setting"
            if low[at + 1:].strip(" \t\"',[{") and (key in _OPTION or key in _CHOOSES or any(w in _OPTION for w in _split(low[:at].replace("_", " ").replace("-", " ")))):
                return "use", "setting"
            break
    return "not_established", "not_settled"


_TLS_CONSTANT = re.compile(r"(?<![A-Za-z0-9_])D?TLS1[A-Z0-9_]*_VERSION(?![A-Za-z0-9_])")
_RANK = {"use": 0, "not_established": 1, "mention": 2}
# What a category of evidence is, where it is no line of code.
_CATEGORY = {"embedded_keys": ("use", "key_material"), "weak_keys": ("use", "key_material"), "tls_groups": ("use", "setting"),
             "ssh_kex": ("use", "setting"), "ike_proposals": ("use", "setting"), "static_rsa_kex": ("use", "setting"),
             "protocols": ("use", "setting"), "fips_provider": ("use", "setting"),
             "dependencies": ("mention", "declaration"), "library_support": ("not_established", "not_settled")}


def _decide(p: _Places | None, path: str, lines: list[str], row: dict[str, Any]) -> tuple[_Said, list[tuple[str, int]]]:
    """The one decision, by what the called functions do. A name that is no proof of a use is no proof of a
    mention either: only a body that was read makes one of a row that its name called more."""
    if p is None or p.tree is None:
        return _by_place(p, path, lines, row)
    p.doubted = False
    said, names = _by_place(p, path, lines, row)
    if said[0] != "mention" or said[1] == "body_does_not_operate" or not p.doubted:
        return said, names
    tree, p.tree = p.tree, None
    by_name, _ = _by_place(p, path, lines, row)
    p.tree = tree
    if by_name[0] == "mention":
        return said, names
    return ("not_established", by_name[1] if by_name[0] != "use" else "unknown_function"), []


def _by_place(p: _Places | None, path: str, lines: list[str], row: dict[str, Any]) -> tuple[_Said, list[tuple[str, int]]]:
    """What this row's words do on their line, and the names their value is given to."""
    kind, line = row.get("evidence_kind"), row.get("line")
    if row.get("banned") or kind == "ban" and p is None:
        return ("mention", "ban"), []
    if kind == "ban":
        # A denial word near the line closed the row; the line itself may still operate.
        said, _ = _by_place(p, path, lines, {**row, "evidence_kind": None})
        return ("not_established" if said[0] == "use" else "mention", "ban"), []
    if row.get("family_named_by"):                                      # a call that runs, of a family only a comment or a name says
        return ("not_established", "not_settled"), []
    if kind == "comment":
        return ("mention", "text"), []
    if row.get("certificate"):
        return ("use", "key_material"), []
    if kind == "import":
        return ("mention", "declaration"), []
    if str(row.get("excerpt") or "").startswith("OpenPGP ") and " packet, algorithm " in str(row["excerpt"]):
        return ("use", "key_material"), []                              # a key block, in whatever file it stands
    if str(row.get("description") or "").startswith("WireGuard [") or keyuse.SETTING in str(row.get("description") or ""):
        return ("use", "setting"), []
    resolved = "how" in row and "symbol" in row                         # a row of the hash and cipher section
    own = resolved and bool(row.get("defined_here"))
    if resolved and not own and (row["how"] == "call" or str(row["symbol"]).startswith("setting ")):
        return ("use", "operation" if row["how"] == "call" else "setting"), []
    if not isinstance(line, int) or not 0 < line <= len(lines):
        return ("not_established", "not_settled"), []
    if any(x in str(row.get("description") or "") for x in (filecalls.CALLED, _NOBLE_CALLED, keyuse.DOCUMENTED, noise.CALLED)):              # S4 (0.63.0): proven by its import
        return ("use", "operation"), []
    ext = pathname.suffix(path).lower()
    if resolved and p is None:
        return ("not_established", "not_settled"), []
    if ext in _DOCUMENTED and any(call in lines[line - 1].lower() for call in _DOCUMENTED[ext]):
        return ("use", "operation"), []
    if p is None:
        if label := _workflow_label(path, lines, line - 1):
            return label, []
        return _of_setting(path, ext, lines[line - 1], row), []
    f = p.f
    start, end = f.span(line - 1)
    family = str(row.get("algorithm") or "")
    if not family or end - start > _LONGEST_LINE:
        return ("not_established", "not_settled"), []
    if own:
        return _of_own(p, start, end, row), []
    if resolved:
        given: list[tuple[str, int]] = []
        return _of_symmetric(p, start, end, row, given), given
    hits = _hits(f.text, p.low, start, end, family)
    if hits and all(h < 0 for h in hits):
        return ("mention", "wrong_family"), []
    # S2 (0.63.0): a call read through an alias is judged by that call, not by a word beside it: the
    # comment or the variable's name of `rsa_key = Keys.generate(1024)  # RSA`.
    alias = str(row.get("description") or "").partition("; read through the alias ")[2].partition(" ")[0]
    if alias and kind == "call":
        at = p.bare.find("(", start, end)
        while at >= 0:
            called = p.callee(at)
            if called and p.segments(*called)[0] == alias and p.does(*called) not in ("accessor", "free", "cast", "compare", "log") \
                    and not p.defines(called[0], called[1], at):
                own_code = p.tree.of_own_package(p.segments(*called), path, ext) if p.tree is not None else ""
                return {"idle": ("mention", "body_does_not_operate"),
                        "open": ("not_established", "unknown_function")}.get(own_code, ("use", "operation")), []
            at = p.bare.find("(", at + 1, end)
    said: list[tuple[_Said, list[tuple[str, int]]]] = []
    done: set[tuple[int, int]] = set()
    for at in hits:
        if at < 0:
            continue
        names: list[tuple[str, int]] = []
        string = f.string_at(at)
        if string:
            if called := _in_lines(p, *string, at):
                said.append((called, names))
                continue
            if string in done:
                continue
            done.add(string)
            said.append((_of_string(p, *string, names, at), names))
        elif f.code[at] in _SPACE and f.text[at] not in _SPACE:
            if "; read through " in str(row.get("description") or ""):
                continue                                                 # the row is the call's, not the comment's
            said.append((("mention", "text"), names))                    # in a comment
        else:
            chain = p.chain(at)
            if chain in done:
                continue
            done.add(chain)
            said.append((_of_name(p, at, family, names, bool(row.get("in_test_code"))), names))
    if not said:
        # The line spells no word of the family: the call itself is the evidence.
        strings = [s for s in f.strings if s[0] < end and s[1] > start]
        if strings and all(_random_text(f.text[a + 1:b - 1]) for a, b in strings if b - a > 8) and any(b - a > 26 for a, b in strings):
            return ("mention", "text"), []
        at = p.bare.find("(", start, end)
        while at >= 0:
            called = p.callee(at)
            if called and p.does(*called) == "use" and not p.defines(called[0], called[1], at):
                return ("use", "operation"), []
            at = p.bare.find("(", at + 1, end)
        return ("not_established", "not_settled"), []
    best = min(range(len(said)), key=lambda i: (_RANK[said[i][0][0]], said[i][0][1] == "passed_on", said[i][0][1] not in ("assigned", "choices")))
    if said[best][0][0] != "use" and said[best][0][1] not in ("declaration", "test_name"):     # fun sha1(key: K) = ...: a definition
        below = _value_below(p, start, end, family, said[best][0][0], bool(row.get("in_test_code"))) or _key_to_load(p, start, end, said[best][0])
        if below:
            return below, []
    if said[best][0] == ("not_established", "returned") and ext == ".go" and "packet.PubKeyAlgo" in f.bare[start:end] \
            and "packet.Config{" in f.bare and "openpgp.NewEntity(" in f.bare:
        return ("use", "option"), []                                    # Config.Algorithm: the algorithm of the key NewEntity makes
    if said[best][0][0] == "mention" and said[best][0][1] in _ELSEWHERE and _operates_here(p, start, end):
        return ("not_established", "operation_beside_the_name"), []
    if said[best][0] == ("mention", "passed_on") and "-----BEGIN " in f.text[start:end] \
            and f.text[start:end].rstrip(" \t\r\\n+\"'`").endswith("-----"):
        return ("not_established", "operation_beside_the_name"), []     # rsaRoot = `-----BEGIN CERTIFICATE-----
    given = [n for s, names in said if s[1] in ("constant", "table", "assigned", "choices") for n in names]
    return said[best][0], given if said[best][0][0] == "mention" else []


# Reasons that say where the word stands, not that the line does nothing.
_ELSEWHERE = frozenset({"comparison", "passed_on", "text", "cast", "type", "accessor", "constant"})


def _value_below(p: _Places, start: int, end: int, family: str, verdict: str, in_test: bool) -> _Said | None:
    """`RsaKey k =` with its value on the next lines: the statement is read as if it stood on one line. None where the
    line opens no such value, or the value says nothing more."""
    last = p.before(end)
    while p.char(last) == "\\" and last > start:
        last = p.before(last)
    if last < start:
        return None
    if p.char(last) == "=":
        if p.char(last - 1) in tuple("=!<>"):
            return None
        at = p.after(end)
    else:
        at = p.after(end)
        if p.char(at) != "=" or p.char(at + 1) in ("=", ">", "~") or p.char(last) in tuple(";{}"):
            return None
        at = p.after(at + 1)
    lines = p.ext in (".py", ".go", ".rb", ".rake", ".kt", ".kts", ".scala", ".swift", *JS_ONLY)
    i, stop = at, min(len(p.bare), at + 1000)
    while i < stop and p.bare[i] not in ";,{)]}":
        if p.bare[i] in "([":
            i = p.close(i)
        elif p.bare[i] == "\n" and lines and p.char(p.before(i)) not in tuple("=,+|&.(?:\\") and p.char(p.after(i)) not in tuple(".?|&"):
            break
        i += 1
    stop = min(i, stop)
    for hit in _hits(p.f.text, p.low, at, stop, family):
        if hit < 0 or p.f.code[hit] in _SPACE and p.f.text[hit] not in _SPACE:
            continue
        opener = p.f.opener(hit)
        while opener >= at and p.bare[opener] != "{":
            opener = p.f.opener(opener)
        if opener >= at:
            continue                                                    # in the body of a function that is the value
        string = p.f.string_at(hit)
        said = _of_string(p, *string, [], hit) if string else _of_name(p, hit, family, [], in_test)
        if said[0] == "use":
            return said
    return ("not_established", "operation_beside_the_name") if verdict == "mention" and _operates_here(p, at, stop) else None


def _key_to_load(p: _Places, start: int, end: int, said: _Said) -> _Said | None:
    """`rsaSpec = new PKCS8EncodedKeySpec(der)`: an encoded key (java.security.spec), where the file shows that a key
    factory loads it: in the same statement, or under its name in the same function."""
    if said[1] not in ("passed_on", "constant", "argument") or p.ext not in (".java", ".kt", ".kts", ".scala", ".groovy"):
        return None
    at = p.bare.find("KeySpec(", start, end)
    if at < 0:
        return None
    made = p.chain(at)
    names: list[tuple[str, int]] = []
    if p.goes(made[0], p.close(at + 7) + 1, names)[0] == "use":
        return "use", "key_of_an_operation"
    scope = p.scope(at)
    if scope[0] == "function" and any(_read_as(p, n, scope) == "use" and not _given_twice(p, n, scope) for n, _ in names):
        return "use", "key_of_an_operation"
    return None


# The families whose object works on what it is handed: a hash that runs, a cipher.
_RUNS = frozenset({"MD2", "MD4", "MD5", "SHA1", "RC2", "RC4", "DES", "3DES"})
_ENDED = frozenset("digest hexdigest base64digest sum final finalize dofinal hex tostring base64 encode compute encrypt decrypt size length len".split())


# A function whose name holds one of these makes the object of a hash; one of PHP's gives the finished value (php.net, `hash`).
_MAKERS = frozenset("""new create make init get start open context ctx hasher digester writer reader stream state builder factory engine
algorithm provider object instance update""".split())
_GIVES_THE_HASH = frozenset(("hash", "hash_file"))
_TYPE_IS_CALLED = (".py", ".rb", ".rake", ".kt", ".kts", ".swift", ".scala", ".rs")     # an object is made without `new`


def _finished(p: _Places, value: int, stop: int, family: str) -> bool:
    """Whether the whole value is one call of a function named after the hash, with what it hashes: `md5(text)`,
    `CryptoJS.MD5(text)`, `hash_file("md5", $path)`. hashlib.md5(data) gives an object, as a type does."""
    if p.bare[value:value + 6] == "await ":
        value = p.after(value + 5)
    a, b = p.chain(value)
    opener = p.after(b)
    if a != value or p.char(opener) != "(" or p.after(p.close(opener) + 1) < p.before(stop) + 1 or not p.f.text[opener + 1:p.close(opener)].strip(_SPACE):
        return False
    segments = p.segments(a, b)
    last = segments[-1]
    if p.ext == ".php" and last.lower() in _GIVES_THE_HASH:
        return True
    if set(_words_of(last)) & _MAKERS or "hashlib" in segments or p.ext in _TYPE_IS_CALLED and last[:1].isupper() \
            or p.ext == ".py" and last.lower() == family.lower():
        return False
    return any(h >= 0 for h in _hits(last, last.lower(), 0, len(last), family))


def _holds_a_running_one(p: _Places, name: str, at: int, family: str) -> str:
    """`running` where this name was given, in the same function, the object of a hash or a cipher, not its result:
    `sha1io = Writer(hashlib.sha1())`, then `save(sha1io)`. `finished` where it was given the result by a call that
    could be taken for one that makes the object, or the empty string."""
    scope = p.scope(at)
    if family not in _RUNS or scope[0] == "type" or _given_twice(p, name, scope):
        return ""
    i = p.bare.find(name, scope[1], at)
    while i >= 0:
        j = i + len(name)
        if (i == 0 or p.bare[i - 1] not in _WORD | {"."}) and p.char(j) not in _WORD:
            n = p.after(j)
            step = 2 if p.bare[n:n + 2] == ":=" else 1 if p.char(n) == "=" and p.char(n + 1) not in ("=", ">", "~") else 0
            if step:
                value = p.after(n + step)
                stop = value
                while stop < at and p.bare[stop] not in ";\n{":
                    stop = p.close(stop) + 1 if p.bare[stop] in "([" else stop + 1
                k = p.bare.find("(", value, stop)
                while k >= 0:
                    called = p.callee(k)
                    if called and _flat(p.segments(*called)[-1]) in _ENDED:
                        return ""
                    k = p.bare.find("(", k + 1, stop)
                if not any(h >= 0 and _makes_one(p, h, family) for h in _hits(p.f.text, p.low, value, min(stop, len(p.bare)), family)):
                    return ""
                return "finished" if _finished(p, value, stop, family) else "running"
        i = p.bare.find(name, j, at)
    return ""


def _makes_one(p: _Places, at: int, family: str) -> bool:
    """Whether the word at `at` is in a call that makes the object: `hashlib.sha1()`, `createHash('sha1')`."""
    string = p.f.string_at(at)
    if string:
        return _of_string(p, *string, [], at)[0] == "use"
    name = p.chain(at)
    return p.char(p.after(name[1])) == "(" and (p.called(name) == "use" or _of_name(p, at, family, [], False)[0] == "use")


def _operates_here(p: _Places, start: int, end: int) -> bool:
    """Whether the line signs, verifies, encrypts, derives or generates, whatever it names."""
    at = p.bare.find("(", start, end)
    while at >= 0:
        called = p.callee(at)
        if called and set(_words_of(p.segments(*called)[-1])) & (_KEYED | {"generate", "keygen", "genkey", "load", "parse", "import", "from", "prepare"}) \
                and p.does(*called) == "use" and not p.defines(called[0], called[1], at):
            return True
        at = p.bare.find("(", at + 1, end)
    return False


def _same(p: _Places, name: str, i: int, scope: tuple[str, int, int] | None) -> bool:
    """Whether the name at `i` can be the constant: `scope` holds its definition, None where that is another file."""
    member = p.char(i - 1) == "."
    if p.ext == ".rs" and p.bare[max(0, i - 2):i] == "::" and p.word_before(i - 2)[:1].isupper() and (scope is None or scope[0] != "type"):
        return p.word_before(i - 2) == "Self"                           # NamedGroup::MLKEM768 is not the static MLKEM768
    if scope is not None and scope[0] == "function":
        return scope[1] <= i <= scope[2] and not member
    if scope is not None and scope[0] == "type" and p.ext == ".py":     # a class's own name is read as self.name
        return p.scope(i)[:2] == scope[:2] if not member else scope[1] <= i <= scope[2] \
            or p.word_before(i - 1) in _split(p.bare[scope[1]:p.header_end(scope[1])])[1:2]
    return member or not p.hidden(name, i)


def _read_as(p: _Places, name: str, scope: tuple[str, int, int] | None = None, where: list[int] | None = None) -> str:
    """How a file reads this name: `use` in an operation, `option` in a setting, `not_established` in a call it does not
    know, or the empty string. The place of the use or the option is added to `where`."""
    here = scope is not None and scope[0] == "function"
    stop = scope[2] + 1 if here and scope else len(p.bare)
    found, i = "", p.bare.find(name, scope[1] if here and scope else 0, stop)
    while i >= 0:
        j = i + len(name)
        if (i == 0 or p.bare[i - 1] not in _WORD) and p.char(j) not in _WORD | {""} and _same(p, name, i, scope):
            start, end = p.chain(i)
            if p.char(j) == "." and p.bare[j + 1:p.chain(j + 1)[1]] in _ITERATES | {"get", "at", "first", "last"}:
                found, end = "not_established", j
            n = p.after(end)
            if not (p.char(n) == "=" and p.char(n + 1) not in ("=", ">")) and p.char(n) != "(":
                if p.char(n) == "[":
                    end = p.close(n) + 1
                said = p.goes(start, end, None)
                if said[0] == "use" and p.ext in _CPP and p.char(p.before(start)) == "&":
                    found = "not_established"                           # sign(..., &size): filled by the call
                elif said[0] == "use":
                    if where is not None:
                        where.append(start)
                    return "option" if said[1] == "option" else "use"
                opener = p.f.opener(start)
                called = p.callee(opener) if opener >= 0 and p.bare[opener] == "(" else None
                if said == ("mention", "comparison") and p.word_before(i) not in ("const", "define"):
                    found = found or "compared"
                if said == ("not_established", "argument") or p.word_before(start) in ("of", "in", "range") \
                        or called and p.segments(*called)[-1] in ("for", "foreach"):
                    found = "not_established"
        i = p.bare.find(name, j, stop)
    return found


def _in_switch(p: _Places, line: int) -> bool:
    """Whether the line stands in a branch of a `switch`: each branch gives the name its value for its own case."""
    opener = p.f.opener(p.f.span(line - 1)[1] - 1)
    while opener >= 0 and p.bare[opener] != "{":
        opener = p.f.opener(opener)
    return opener >= 0 and p.first_word(p.statement(opener)) == "switch"


def _given_twice(p: _Places, name: str, scope: tuple[str, int, int] = ("", 0, 1 << 60)) -> bool:
    """Whether the file, or the function, gives this name more than one value: which one an operation reads is not settled."""
    times, i = 0, p.bare.find(name, scope[1])
    while 0 <= i <= scope[2]:
        j = i + len(name)
        if (i == 0 or p.bare[i - 1] not in _WORD) and p.char(j) not in _WORD | {""}:
            n = p.after(j)
            times += p.char(n) == "=" and p.char(n + 1) not in ("=", ">", "~")
        i = p.bare.find(name, j)
    return times > 1


def _read_again(p: _Places, name: str, scope: tuple[str, int, int]) -> bool:
    """Whether the function reads the name anywhere but where it gives it a value."""
    i = p.bare.find(name, scope[1], scope[2])
    while i >= 0:
        j = i + len(name)
        if p.char(i - 1) not in _WORD and p.char(j) not in _WORD | {""}:
            n = p.after(j)
            if p.char(n) not in ("=", ";") or p.bare[n:n + 2] == "==":
                return True
        i = p.bare.find(name, j, scope[2])
    return False


# What the rule that made a row has read already, by a piece of its description: a listener's policy, a recipient's key,
# a call of a contract's library. The place says nothing more, or only a name that nobody resolved.
_READ_BY_THE_RULE = (
    ("AWS ELB TLS policy ", "setting"),
    ("OPC UA SecurityPolicy ", "setting"),
    ("Hyperledger Fabric BCCSP ", "setting"),
    ("FortiOS additional key exchange id", "setting"),
    ("named by an age recipient", "key_material"),
    (" strong-name ", "key_material"),
    ("the P256VERIFY precompile", "operation"),
    ("(OpenZeppelin's ", "operation"),
    ("(Vyper's ", "operation"),
    ("(circomlib's ", "operation"),
    ("(a call into the VRF library ", "operation"),
)


def _by_its_rule(said: _Said, row: dict[str, Any], lines: list[str], ext: str) -> _Said:
    if said[0] != "not_established" or said[1] not in ("not_settled", "argument", "unknown_function"):
        return said
    description, at = str(row.get("description") or ""), row.get("line")
    for piece, reason in _READ_BY_THE_RULE:
        if piece in description:
            return "use", reason
    if not isinstance(at, int) or not 0 < at <= len(lines):
        return said
    # { type: "public-key", alg: -257 }: what a WebAuthn server asks the authenticator for (PublicKeyCredentialParameters)
    if " named by the COSE algorithm identifier " in description and "public-key" in lines[at - 1] + str(row.get("excerpt")) \
            and not any(w in lines[at - 1] or w in str(row.get("excerpt")) for w in ("assert", "expect")):      # a call over lines
        return "use", "option"
    if ext in (".yaml", ".yml") and lines[at - 1].lstrip(" \t").startswith("- ") and _chosen_in_a_list(lines, at - 1):
        return "use", "setting"
    return said


def _chosen_in_a_list(lines: list[str], at: int) -> bool:
    """Whether the list this YAML item stands in is the value of a key that chooses: `cipher_suites:`, `ecdh_curves:`."""
    indent = len(lines[at]) - len(lines[at].lstrip(" \t"))
    for i in range(at - 1, max(-1, at - 200), -1):
        line = lines[i].strip(" \t\r\n")
        here = len(lines[i]) - len(lines[i].lstrip(" \t"))
        if not line or line.startswith("#") or line.startswith("- ") and here == indent or here > indent:
            continue
        key = line.removeprefix("- ").strip("\"' ").lower()
        return key.endswith(":") and any(w in _OPTION or w in ("curves", "groups", "suites", "sigalgs", "macs") for w in
                                         _split(key.replace("_", " ").replace("-", " ")))
    return False


def label(evidence: dict[str, list[dict[str, Any]]], files_read: list[str],
          lines_of: Callable[[str], list[str] | None], tree: Tree | None = None) -> dict[str, Any]:
    """Set `use` and `use_reason` on every located row, and give the counts. `tree` is `functions_of` the same files,
    where the caller has more than one section to label."""
    by_file: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for category, items in evidence.items():
        for row in items:
            if isinstance(row, dict) and "path" in row:
                by_file.setdefault(row["path"], []).append((category, row))
    places: dict[str, _Places | None] = {}
    tree = tree or functions_of(files_read, lines_of)
    waits: list[tuple[dict[str, Any], str, list[tuple[str, int]]]] = []
    for path, items in by_file.items():
        ext = pathname.suffix(path).lower()
        lines = lines_of(path) if any(c in ("source_code", "iac", "ci_pipeline") or c == "symmetric" and (r["how"] != "call" or r.get("defined_here"))
                                      or c == "protocols" and ext in _C for c, r in items) else None
        p = None
        if lines is not None and ext in _LABEL_CODE:
            p = _Places("\n".join(lines), ext, path, tree)
        places[path] = p
        for category, row in items:
            if category in _CATEGORY:
                said, names = (("mention", "ban") if row.get("banned") or row.get("evidence_kind") == "ban" else
                               ("mention", "text") if row.get("evidence_kind") == "comment" else
                               ("not_established", "table") if category in ("tls_groups", "protocols") and ext in _C and p is not None and _in_a_record(p, row)
                               else _CATEGORY[category]), []
            else:
                said, names = _decide(p, path, lines or [], row)
                said = _by_its_rule(said, row, lines or [], ext)
            row["use"], row["use_reason"] = said
            if names:
                waits.append((row, path, names))
    _follow(waits, places, files_read, lines_of, tree)
    for items in by_file.values():
        for _, row in items:
            if row["use_reason"] == "choices":                          # groups = ["..."]: a list that chooses, no reader found
                row["use"], row["use_reason"] = "not_established", "table"
            if row["use_reason"] == "assigned":                         # no reader found: the file does not settle it
                row["use"], row["use_reason"] = "not_established", "field"
    _only_defined(by_file)
    counts: dict[str, dict[str, int]] = {}
    totals = {"use": 0, "mention": 0, "not_established": 0}
    for items in by_file.values():
        for _, row in items:
            totals[row["use"]] += 1
            if row["use"] != "use":
                part = counts.setdefault(row["use"], {})
                part[row["use_reason"]] = part.get(row["use_reason"], 0) + 1
    return {"meaning": USE_MEANING, "occurrences": totals,
            "reasons": {k: dict(sorted(v.items())) for k, v in sorted(counts.items())}}


def _in_a_record(p: _Places, row: dict[str, Any]) -> bool:
    """Whether the group or the TLS version stands in a row of a C table, `{NID_X25519, SSL_GROUP_X25519, "X25519"},`: what is
    known of a group, not a list that is offered. The braces of a member's value, `.groups = {...}`, are no such row, nor are those
    of an argument, `f(c, {...})`, or of a block, which holds a `;`."""
    start, end = p.f.span(row["line"] - 1)
    at = p.bare.find(row["group"], start, end) if row.get("group") else next((m.start() for m in _TLS_CONSTANT.finditer(p.bare, start, end)), -1)
    opener = p.f.opener(at) if at >= 0 else -1
    return opener >= 0 and p.bare[opener] == "{" and p.char(p.before(opener)) in ("{", ",") and p.char(p.f.opener(opener)) == "{" \
        and p.bare.find(";", opener, p.close(opener)) < 0


def functions_of(files_read: list[str], lines_of: Callable[[str], list[str] | None]) -> Tree:
    """The functions of the tree, whose bodies the labels read."""
    return Tree(files_read, lambda path: _text(lines_of(path)), _verb)


def label_symmetric(section: dict[str, Any], files_read: list[str], lines_of: Callable[[str], list[str] | None],
                    tree: Tree | None = None) -> None:
    """The same label on the rows of the hash and cipher section, after they are made; the counts beside them."""
    section["use_counts"] = label({"symmetric": section["places"]}, files_read, lines_of, tree)


def settle_by_symmetric(result: dict[str, Any]) -> None:
    """`hasher = hashlib.md5()`: the core reads a name given to a variable and does not settle it; the hash section has
    resolved the call to its library. What the section calls a use decides, for the row of the same line and
    algorithm: also `show("legacy", EVP_md5(), data)`, a method chosen here and run by what it is handed to."""
    computed = {(r["path"], r["line"], name): r["use_reason"] for r in result["symmetric"]["places"]
                if r["use"] == "use"
                for name in (r["algorithm"], *(("AES-ECB",) if r.get("mode") == "ecb" else ()))}
    counts = result["use_counts"]
    for row in result["evidence"].get("source_code") or ():
        reason = computed.get((row["path"], row["line"], row.get("algorithm")))
        if reason is None or row.get("use") != "not_established":
            continue
        part = counts["reasons"]["not_established"]
        part[row["use_reason"]] -= 1
        if not part[row["use_reason"]]:
            del part[row["use_reason"]]
        if not part:
            del counts["reasons"]["not_established"]
        counts["occurrences"]["not_established"] -= 1
        counts["occurrences"]["use"] += 1
        row["use"], row["use_reason"] = "use", reason
        for f in result["findings"]:
            if row["algorithm"] in (f["raw_value"], f["algorithm_family"]):
                f["use_counts"]["not_established"] -= 1
                f["use_counts"]["use"] += 1


USE_MEANING = ("use: the code creates, loads or agrees a key, signs, verifies, encrypts, decrypts, hashes or derives, or a "
               "setting selects the algorithm; mention: the line names it and does none of these, `use_reason` says what "
               "it does instead; not_established: the file does not settle it")


def _text(lines: list[str] | None) -> str | None:
    return None if lines is None else "\n".join(lines)


def _follow(waits: list[tuple[dict[str, Any], str, list[tuple[str, int]]]], places: dict[str, _Places | None],
            files_read: list[str], lines_of: Callable[[str], list[str] | None], tree: Tree) -> None:
    """A constant or a table is a use where a call that operates reads its name, in its own file or,
    for a name of eight letters or more, in another."""
    read: dict[str, str] = {}
    wanted: set[str] = set()
    short: set[str] = set()
    weak: list[bool] = []
    known: dict[tuple[str, str, str, int, int], tuple[str, bool]] = {}
    for row, path, given in waits:
        p, names = places[path], [n for n, _ in given]
        scope = p.scope(p.f.span(row["line"] - 1)[1] - 1)              # type: ignore[union-attr]
        reads = {}
        for n in names:
            key = (path, n, *scope)
            if key not in known:
                r = _read_as(p, n, scope)                               # type: ignore[arg-type]
                known[key] = r, bool(r) and _given_twice(p, n, scope if scope[0] == "function" else ("", 0, 1 << 60))    # type: ignore[arg-type]
            reads[n] = known[key]
        if scope[0] == "function":                                      # an unknown reader settles nothing
            said = {r and ("not_established" if twice and not _in_switch(p, row["line"]) else r)        # type: ignore[arg-type]
                    or ("not_established" if _read_again(p, n, scope) else "") for n, (r, twice) in reads.items()}      # type: ignore[arg-type]
        else:
            said = {"not_established" if twice else r for r, twice in reads.values()}
        held = any(k == _WEAK for _, k in given)
        _settle(row, {r and "not_established" for r in said} if held else said)
        # A class's own name that another file reads of some object: whose it is, is not shown.
        weak.append(held or scope[0] == "type" and any(n != n.upper() for n in names))
        if row["use"] != "use" and scope[0] != "function":
            wanted |= {n for n in names if len(n) >= 6}
            short |= {n for n in names if len(n) < 6}
    if not wanted and not short:
        return
    for path in files_read:
        ext = pathname.suffix(path).lower()
        if ext in (".vue", ".svelte", ".astro"):                                  # a component: its text shows who reads the name, not how
            for n in _named_in("\n".join(lines_of(path) or []), wanted):
                read[n] = max("not_established", read.get(n, ""), key=_READ.index)
            continue
        if ext not in _LABEL_CODE:
            continue
        p = places.get(path)
        if p is None:
            lines = lines_of(path)
            if lines is None:
                continue
            text = folded("\n".join(lines))
            if not any(n in text for n in wanted) and not any("." + n in text for n in short):
                continue
            p = _Places(text, ext, path, tree)
        for n in short:
            if not read.get(n) and _qualified(p, n) and (n.strip("_") or _BLANK.search("\n".join(lines_of(path) or []))):
                read[n] = "not_established"                             # for w in a.words: a short name, written with its module's
        for n in wanted:
            if read.get(n) != "option" and n in p.bare and not _gives(p, n):
                said = _read_as(p, n)
                if said and said != "compared" and len(n) < 8:
                    said = "not_established"                            # a short name may be another's
                if said:
                    read[n] = max(said, read.get(n, said), key=_READ.index)
    for (row, _, given), held in zip(waits, weak):
        if row["use"] == "use":
            continue
        said = {read.get(n, "") for n, _ in given}
        _settle(row, {r and "not_established" for r in said} if held else said)


_READ = ("", "compared", "not_established", "use", "option")


def _gives(p: _Places, name: str) -> bool:
    """Whether the file gives this name a value of its own, `ALGORITHM = "ED25519"`: what it reads is that one, not the
    constant of another file. Not `f(ALGORITHM=x)` and not a member of something, `a.ALGORITHM = x`."""
    i = p.bare.find(name)
    while i >= 0:
        j = i + len(name)
        if p.char(i - 1) not in _WORD | {"."} and p.char(j) not in _WORD | {""}:
            n = p.after(j)
            if p.char(n) == "=" and p.char(n + 1) not in ("=", ">", "~") and (p.f.opener(i) < 0 or p.bare[p.f.opener(i)] != "("):
                return True
        i = p.bare.find(name, j)
    return False


_BLANK = re.compile(r"\._+(?![0-9A-Za-z_\x80-\U0010ffff])")           # `a._` as it is written: `a.ρ` is folded to it


def _qualified(p: _Places, name: str) -> bool:
    """Whether the file reads this name of another module: `a.words`, where `a` begins with a small letter."""
    i = p.bare.find("." + name)
    while i >= 0:
        if p.char(i + 1 + len(name)) not in _WORD | {"("} and p.char(i - 1) in _WORD and p.word_before(i)[:1].islower() \
                and p.word_before(i) not in ("self", "this") and p.char(p.after(i + 1 + len(name))) != "=":
            return True
        i = p.bare.find("." + name, i + 1)
    return False


def _named_in(text: str, names: set[str]) -> set[str]:
    return names & set(_split(text))


def _settle(row: dict[str, Any], said: set[str]) -> None:
    """What the reads of a constant's name say of it. An operation that reads a table takes one of its
    names; only a setting (`algorithms=ALGS`) takes them all."""
    if "option" in said or "use" in said and row["use_reason"] in ("constant", "assigned"):
        row["use"], row["use_reason"] = "use", "constant_of_an_operation"
    elif said - {"", "compared"} or "compared" in said and row["use_reason"] == "constant" and row.get("evidence_kind") != "identifier":
        row["use"], row["use_reason"] = "not_established", row["use_reason"]     # compared: the name chooses a branch


def _only_defined(by_file: dict[str, list[tuple[str, dict[str, Any]]]]) -> None:
    """A function named after an operation of the family, in a file with no other line of it that is
    a use: its body may do the operation under another name, so the file does not settle it."""
    for items in by_file.values():
        rows = [r for c, r in items if c == "source_code"]
        used = {r.get("algorithm") for r in rows if r["use"] != "mention"}
        for row in rows:
            if row["use_reason"] == "declaration" and row.get("evidence_kind") != "import" and row.get("algorithm") not in used:
                if set(w for part in _split(str(row.get("excerpt", ""))) for w in _words_of(part)) & (_KEYED | {"generate", "keygen", "gen"}):
                    if "{" in str(row.get("excerpt", "")) or str(row.get("excerpt", "")).rstrip().endswith(":"):
                        row["use"], row["use_reason"] = "not_established", "defines_an_operation"
