"""Ruby's OpenSSL gem, read as an operation (row 1018): a key made, loaded, signed with, verified
with or agreed with through `OpenSSL::PKey`.

The pattern table reads `OpenSSL::PKey::RSA` where it is written out. What the gem documents and the
table did not read: `PKey.generate_key`, `generate_parameters` and `new_raw_*_key` with the
algorithm's name (any case, over several lines, or through a constant, a hash, a list looped over or
a parameter of this file), the module under another name (`include OpenSSL`, `PK = OpenSSL::PKey`),
and the calls made on a key: `sign`, `verify`, `derive`, `dh_compute_key`, `dsa_sign_asn1`.

Sources: github.com/ruby/openssl at e3c236b9a19dbd95814aa631e79f8ddc67f098f4,
ext/openssl/ossl_pkey*.c and lib/openssl/pkey.rb (the text of docs.ruby-lang.org), and OpenSSL's
EVP_PKEY-RSA(7), -DSA(7), -DH(7), -EC(7), -X25519(7), -ML-KEM(7), -ML-DSA(7), -SLH-DSA(7) for the
names and options `generate_key` hands to it.

A call on a key takes the family of the key: the variable, attribute or method of this file it was
made or loaded into. Where no line of the file says it (`PKey.read(pem).sign(...)`), no family is
said. The methods one key type alone has say it themselves: `dsa_sign_asn1` and `dh_compute_key`
are PKey::EC's (ECDSA and ECDH), `syssign` PKey::DSA's, `sign_pss` and `public_encrypt` PKey::RSA's.

RbNaCl (libsodium) is read the same way: github.com/RubyCrypto/rbnacl at
5204e97f5e788a5774441a67de4959427f2075f7, lib/rbnacl.rb and the files it names. PrivateKey, PublicKey,
Box, SealedBox, SimpleBox and GroupElement are X25519; SigningKey and VerifyKey Ed25519. SecretBox
and the hashes name no public key.

The twin is crates/qrpscan/src/rubypkey.rs, with the same regular expressions."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from typing import Any

EXT = (".rb", ".rake")

# EVP_PKEY names, folded: "Algorithm names are case insensitive" (OpenSSL, crypto(7), ALGORITHM
# FETCHING). DHX is X9.42 DH and RSA-PSS an RSA key restricted to PSS (EVP_PKEY-DH, -RSA).
_FAMILY = {"rsa": "RSA", "rsa-pss": "RSA", "rsassa-pss": "RSA", "rsaencryption": "RSA", "dsa": "DSA", "dh": "DH", "dhx": "DH",
           "ec": "EC", "sm2": "SM2", "x25519": "X25519", "x448": "X448", "ed25519": "Ed25519",
           "ed448": "Ed448"}
_PQ_NAME = re.compile(r"(?i)(ML-?KEM|ML-?DSA|SLH-DSA)-?(512|768|1024|44|65|87|(?:SHA2|SHAKE)-(?:128|192|256)[sf])")
_NIST = {"256": "P-256", "384": "P-384", "521": "P-521"}

_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|#.*')
_HEREDOC = re.compile(r"<<[~-]?([\"'`]?)([A-Z]\w*)\1")
_STRING = r"(?:\"[^\"#\\]*\"|'[^'\\]*')"
_NAME = r"(?:@{0,2}[A-Za-z_]\w*)"

_INCLUDE = re.compile(r"(?m)^[ \t]*(?:include|extend)[ \t(]+(?:::)?OpenSSL(::PKey)?\b(?!::)")
_MODULE_ALIAS = re.compile(r"(?<![\w.:@])([A-Za-z_]\w*)[ \t]*=[ \t]*(?:::)?OpenSSL(::PKey)?(?:::(RSA|DSA|DH|EC))?[ \t]*(?:\n|;|$)")
_NACL_CLASS = r"(?:(PrivateKey|PublicKey|Box|SealedBox|(?:SimpleBox|RandomNonceBox)(?=\s*\.\s*from_keypair)|GroupElement|GroupElements::Curve25519|Boxes::Sealed|Boxes::Curve25519XSalsa20Poly1305(?:::(?:PrivateKey|PublicKey))?)|SigningKey|VerifyKey|Signatures::Ed25519::(?:SigningKey|VerifyKey))"
_NACL_MODULE = re.compile(r"(?<![\w.:@])([A-Z]\w*)[ \t]*=[ \t]*(?:::)?RbNaCl[ \t]*(?:\n|;|$)")
_NACL_INCLUDE = re.compile(r"(?m)^[ \t]*(?:include|extend)[ \t(]+(?:::)?RbNaCl\b(?!::)")
_NACL_METHODS = r"(new|generate|from_keypair|from_private_key|from_public_key|base)"
_UNIQUE = {"dsa_sign_asn1": ("ECDSA", "sign"), "dsa_verify_asn1": ("ECDSA", "verify"),
           "dh_compute_key": ("ECDH", "derive"), "syssign": ("DSA", "sign"), "sysverify": ("DSA", "verify"),
           "sign_pss": ("RSA", "sign"), "verify_pss": ("RSA", "verify"),
           "public_encrypt": ("RSA", "encrypt"), "private_decrypt": ("RSA", "decrypt"),
           "private_encrypt": ("RSA", "sign"), "public_decrypt": ("RSA", "verify")}
_SIGNS = {"sign": "sign", "sign_raw": "sign", "verify": "verify", "verify_raw": "verify", "verify_recover": "verify",
          "sign_attached": "sign", "verify_attached": "verify"}
_OTHER = {"derive": "derive", "compute_key": "derive", "encapsulate": "encapsulate", "decapsulate": "decapsulate",
          "encrypt": "encrypt", "decrypt": "decrypt", "generate_key!": "keygen", "generate_key": "keygen",
          "box": "encrypt", "open": "decrypt", "mult": "derive"}      # RbNaCl
_METHODS = "|".join(sorted((*_UNIQUE, *_SIGNS, *_OTHER), key=lambda w: (-len(w), w)))
_CALL_ON = re.compile(rf"(?<![\w.:@$])((?:self\.)?{_NAME})\s*&?\.\s*({_METHODS})(?![\w?!=:]|\s*=[^=~>])")
_CHAINED = re.compile(rf"\s*&?\.\s*({_METHODS})(?![\w?!=:]|\s*=[^=~>])")
_UNIQUE_CALL = re.compile(rf"\.\s*({'|'.join(_UNIQUE)})[ \t]*[(\w@\"']")
# OpenSSL::X509::Certificate#sign(key, digest), Request#sign, CRL#sign, and #verify(key).
_X509_SIGN = re.compile(rf"\.\s*(sign|verify)[ \t]*[( ][ \t]*({_NAME})[ \t]*(?=[,)\n])")
# The ones that take the certificate first: PKCS7.sign(cert, key, data), OCSP::Request#sign and
# OCSP::BasicResponse#sign(cert, key); and Timestamp::Factory#create_timestamp(key, cert, request).
_SIGN_WITH = (re.compile(rf"\.\s*(sign)[ \t]*[( ]\s*(?:[^(),\n]|\([^()\n]*\))+,\s*({_NAME})\s*(?=[,)\n])"),
              re.compile(rf"\.\s*(create_timestamp)[ \t]*[( ]\s*({_NAME})\s*(?=,)"))
_ASSIGNED_TO = re.compile(rf"({_NAME})[ \t]*(?:\|\|)?=(?:\s*{_NAME}[ \t]*=)?\s*$")
_ALSO_ASSIGNED_TO = re.compile(rf"({_NAME})[ \t]*(?:\|\|)?=\s*({_NAME})[ \t]*(?:\|\|)?=\s*$")
_DEF = re.compile(r"(?m)^[ \t]*(?:private[ \t]+|public[ \t]+|protected[ \t]+)?def[ \t]+(?:self\.)?([A-Za-z_]\w*[?!]?)[ \t]*(\([^()]*\)|[^\n(;=]*)")
_RETURNED = re.compile(r"def[ \t]+(?:self\.)?([A-Za-z_]\w*[?!]?)(?:[ \t]*\([^()]*\))?[ \t]*(?:=|\n|;)\s*(?:return[ \t]+)?(?:@{1,2}\w+[ \t]*(?:\|\|)?=[ \t]*)?$")
_ENDS = re.compile(r"\s*(?:;\s*)?end\b|[ \t]*\n")
_COPY = re.compile(rf"(?m)(?<![\w.:@$]){_NAME}[ \t]*(?:\|\|)?=[ \t]*(?:self\.)?{_NAME}(?:\.(?:public_key|verify_key|dup|clone))?[ \t]*(?:$|;)")
_ATTR = re.compile(r"attr_(?:reader|accessor)[ \t(]+([^\n]*)")
_CHAIN_OF = re.compile(r"(?s)\A\s*(:?" + _NAME + r"|" + _STRING + r")((?:\s*&?\.\s*(?:to_s|to_str|upcase|downcase|freeze|dup|strip))*)\s*\Z")
_INTEGER = re.compile(r"\A\s*(\d[\d_]*)\s*\Z")
_OPTION_SIZE = re.compile(r"(?:rsa_keygen_bits|dsa_paramgen_bits|dh_paramgen_prime_len)[\"']?\s*(?:=>|:)\s*[\"']?(\w+)")
_OPTION_CURVE = re.compile(rf"ec_paramgen_curve[\"']?\s*(?:=>|:)\s*({_STRING}|{_NAME})")
_OPTION_GROUP = re.compile(r"(?:dh_param|group)[\"']?\s*(?:=>|:)\s*[\"'](?:ffdhe|modp_)(\d{4})[\"']")
_EACH = re.compile(r"\.\s*(?:each|map|flat_map|to_h|each_with_index|each_with_object\([^()\n]*\)|to_h)\s*(?:do|\{)\s*\|\s*\(?\s*([a-z_]\w*)")
_WORDS = re.compile(r"%[wi][\[({]([^\])}]*)[\])}]")
_WORDS_ALONE = ("identifier", "import", "declaration", "reference")
_SIZES = {512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 7680, 8192, 15360, 16384}


def _mask(lines: list[str]) -> tuple[str, str]:
    """(code, bare), ASCII and of one length: the comments and here-documents blanked, and in
    `bare` the strings' contents too."""
    code, bare = [], []
    until = None
    block = False
    for raw in lines:
        line = "".join(c if " " <= c <= "~" or c == "\t" else "?" for c in raw)
        if block or line.startswith("=begin"):
            block = not line.startswith("=end")
            code.append(" " * len(line))
            bare.append(" " * len(line))
            continue
        if until is not None:
            if line.strip() == until:
                until = None
            code.append(" " * len(line))
            bare.append(" " * len(line))
            continue
        if line.rstrip() == "__END__":
            break
        shown = _TOKEN.sub(lambda m: " " * len(m.group(0)) if m.group(0)[0] == "#" else m.group(0), line)
        code.append(shown)
        bare.append(_TOKEN.sub(lambda m: '"' + " " * (len(m.group(0)) - 2) + '"', shown))
        m = _HEREDOC.search(shown)
        if m:
            until = m.group(2)
    return "\n".join(code), "\n".join(bare)


def _arguments(bare: str, at: int) -> tuple[int, int, list[tuple[int, int]]]:
    """(start, end after the call, spans of its arguments) for the call whose name ends at `at`:
    in parentheses, or a command call to the end of its line."""
    i = at
    while i < len(bare) and bare[i] in " \t":
        i += 1
    paren = i < len(bare) and bare[i] == "("
    if not paren and (i == at or i >= len(bare) or bare[i] in "\n;.}])&|=+*/?:,"):
        return at, at, []
    i += paren
    start, depth, spans = i, 0, []
    while i < len(bare):
        c = bare[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c == "," and depth == 0:
            spans.append((start, i))
            start = i + 1
        elif not paren and depth == 0 and (c == ";" or (c == "\n" and bare[start:i].strip())
                                           or re.match(r" (?:if|unless|do|rescue|and|or)\b", bare[i:i + 8])):
            break
        i += 1
    if bare[start:i].strip():
        spans.append((start, i))
    return at, min(len(bare), i + paren), spans


class _File:
    def __init__(self, lines: list[str]) -> None:
        self.code, self.bare = _mask(lines)
        self.starts = [0] + [m.end() for m in re.finditer("\n", self.code)]
        self.defs = [(m.start(), m.group(1), [p.strip() for p in m.group(2).strip().strip("()").split(",")])
                     for m in _DEF.finditer(self.bare)]
        self.def_starts = [d[0] for d in self.defs]
        self.keys: dict[tuple[int, str], set[tuple]] = {}

    def line(self, at: int) -> int:
        return bisect_right(self.starts, at)

    def scope(self, name: str, at: int) -> tuple[int, str]:
        """A local belongs to the method around it; a constant or an instance variable to the file."""
        local = name[0].islower() or name[0] == "_"
        return (bisect_right(self.def_starts, at) if local else -1, name)

    # -- values --------------------------------------------------------------------------------

    def values(self, a: int, b: int, depth: int = 0) -> list[str]:
        """The strings an expression can be, as far as this file writes them."""
        text = self.code[a:b]
        if depth > 4 or not text.strip():
            return []
        m = _CHAIN_OF.match(text)
        if m:
            head, chain = m.group(1), m.group(2)
            if head[0] in "\"'":
                found = [head[1:-1]]
            elif head[0] == ":":
                found = [head[1:]] if "to_s" in chain else []
            else:
                found = self.assigned(head, a, depth + 1)
            return [v.upper() for v in found] if "upcase" in chain else found
        choice = re.match(rf"(?s)[^?\n]*[^\w?]\?\s*({_STRING}|{_NAME})\s*:\s*({_STRING}|{_NAME})\s*\Z", text)
        if choice:
            return (self.values(a + choice.start(1), a + choice.end(1), depth + 1)
                    + self.values(a + choice.start(2), a + choice.end(2), depth + 1))
        table = re.match(rf"(?s)\s*({_NAME})\s*(?:\[|\.\s*(?:fetch|dig)\s*\()(.*)\Z", text)
        if table:
            return self.table(table.group(1), table.group(2), a, depth + 1)
        return []

    def _assignments(self, name: str, at: int):
        """(start, end) of each value this file gives the name where `at` can see it."""
        want = self.scope(name, at)
        for m in re.finditer(rf"(?<![\w.:@$]){re.escape(name)}[ \t]*(?:\|\|)?=(?![=~>])[ \t]*", self.bare):
            if self.scope(name, m.start()) == want:
                yield m.end(), self._expression_end(m.end())

    def _expression_end(self, at: int) -> int:
        depth = 0
        for i in range(at, len(self.bare)):
            c = self.bare[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    return i
            elif depth == 0 and (c in ";," or (c == "\n" and self.bare[at:i].strip())):
                return i
        return len(self.bare)

    def table(self, name: str, key: str, at: int, depth: int) -> list[str]:
        """The strings of a hash or a list this file writes out; one, where a literal key picks it."""
        out = []
        for a, b in self._assignments(name, at):
            body = self.code[a:b]
            if body[:1] not in ("{", "[", "%"):
                continue
            picked = re.match(rf"\s*(?::(\w+)|({_STRING}))\s*[\])]", key)
            if picked:
                word = re.escape(picked.group(1) or picked.group(2)[1:-1])
                one = re.search(rf"(?<!\w){word}[\"']?\s*(?:=>|:)\s*({_STRING})", body)
                if one:
                    out.append(one.group(1)[1:-1])
                continue
            out += self.strings(body)
        return out

    @staticmethod
    def strings(body: str) -> list[str]:
        return [s[1:-1] for s in re.findall(_STRING, body)] + [w for ws in _WORDS.findall(body) for w in ws.split()]

    def assigned(self, name: str, at: int, depth: int) -> list[str]:
        out = []
        for a, b in self._assignments(name, at):
            out += self.values(a, b, depth)
        place = bisect_right(self.def_starts, at) - 1
        if place >= 0:
            out += self.passed(self.defs[place], name, depth)
        for m in _EACH.finditer(self.bare):
            if m.group(1) == name and m.start() < at and self.scope(name, m.start()) == self.scope(name, at):
                first = self.code.rfind("\n", 0, m.start()) + 1
                before = self.code[first:m.start()]
                head = re.search(rf"({_NAME})\s*\Z", before)
                out += self.strings(before) or (self.table(head.group(1), "", at, depth) if head else [])
        for m in re.finditer(rf"def[ \t]+(?:self\.)?{re.escape(name)}(?:\(\))?[ \t]*(?:=|\n|;)\s*(?:return[ \t]+)?({_STRING})(?:\.freeze)?\s*(?:end\b|\n)",
                             self.code) if name[0].islower() else ():
            out.append(m.group(1)[1:-1])
        return list(dict.fromkeys(out))

    def passed(self, method: tuple, name: str, depth: int) -> list[str]:
        """What the parameter `name` of the method defaults to and is called with in this file."""
        out = []
        for a, b in self.arguments_for(method, name):
            out += self.values(a, b, depth)
        return out

    def arguments_for(self, method: tuple, name: str):
        start, called, params = method
        position = -1
        for i, p in enumerate(params):
            m = re.match(rf"[*&]*{re.escape(name)}\s*(:|=|\Z)", p)
            if m:
                position, keyword = i, m.group(1) == ":"
        if position < 0:
            return
        if called == "initialize":
            called = "new"
        for m in re.finditer(rf"(?<![\w:@$]){re.escape(called)}(?![\w?!])", self.bare):
            if re.search(r"def[ \t]+(?:self\.)?\Z", self.bare[max(0, m.start() - 20):m.start()]):
                continue
            spans = _arguments(self.bare, m.end())[2]
            if keyword:
                for a, b in spans:
                    k = re.match(rf"\s*{re.escape(name)}:\s*", self.code[a:b])
                    if k:
                        yield a + k.end(), b
            elif position < len(spans):
                yield spans[position]

    def integer(self, a: int, b: int) -> int | None:
        m = _INTEGER.match(self.code[a:b])
        if m:
            return int(m.group(1).replace("_", ""))
        name = re.match(rf"\A\s*({_NAME})\s*\Z", self.code[a:b])
        if name:
            found = {self.code[x:y].strip().replace("_", "") for x, y in self._assignments(name.group(1), a)}
            if len(found) == 1:
                value = found.pop()
                return int(value) if value.isdecimal() else None
        return None

    # -- keys ----------------------------------------------------------------------------------

    def bind(self, name: str, at: int, key: tuple) -> bool:
        held = self.keys.setdefault(self.scope(name.removeprefix("self."), at), set())
        if key in held:
            return False
        held.add(key)
        return True

    def key(self, name: str, at: int) -> tuple | None:
        """(family, size, curve) of the key the name holds, where every line that sets it agrees."""
        name = name.removeprefix("self.")
        held = self.keys.get(self.scope(name, at)) or self.keys.get((-2, name)) or set()
        families = {k[0] for k in held}
        if len(families) != 1:
            return None
        sizes, curves = {k[1] for k in held}, {k[2] for k in held}
        return (families.pop(), sizes.pop() if len(sizes) == 1 else None,
                curves.pop() if len(curves) == 1 else None)


def _families(names: list[str]) -> list[tuple[str, str | None]]:
    out = []
    for name in names:
        folded = name.strip().lower()
        m = _PQ_NAME.fullmatch(name.strip())
        if folded in _FAMILY:
            out.append((_FAMILY[folded], None))
        elif m:
            family = {"MLKEM": "ML-KEM", "MLDSA": "ML-DSA", "SLHDSA": "SLH-DSA"}[m.group(1).upper().replace("-", "")]
            said = m.group(2)
            out.append((family, said if family != "SLH-DSA" else said[:-1].upper() + said[-1].lower()))
    return list(dict.fromkeys(out))


def _curve(names: list[str]) -> str | None:
    from .detectors import _curves_named
    found = {c for name in names for c in _curves_named(name)}
    return found.pop() if len(found) == 1 else None


def _signature_family(family: str) -> str | None:
    return {"EC": "ECDSA"}.get(family, family if family not in ("DH", "X25519", "X448", "ML-KEM") else None)


def _family_for(method: str, key: tuple) -> str | None:
    """The family a method on a key of a known type is, or None where the type has no such call."""
    family = key[0]
    if method in _SIGNS:
        return _signature_family(family)
    if method == "derive":
        return {"EC": "ECDH", "DH": "DH", "X25519": "X25519", "X448": "X448", "SM2": "SM2"}.get(family)
    if method == "compute_key":
        return "DH" if family == "DH" else None
    if method in ("encapsulate", "decapsulate"):
        return family if family in ("ML-KEM", "X25519", "X448", "RSA", "EC") else None
    if method in ("box", "open", "mult"):
        return family if family == "X25519" else None
    if method in ("sign_attached", "verify_attached"):
        return family if family == "Ed25519" else None
    if method in ("encrypt", "decrypt") and family == "X25519":     # a box; OpenSSL's keys have no such call
        return family
    if method in ("encrypt", "decrypt"):
        return family if family in ("RSA", "SM2") else None
    return family if family in ("EC", "DH") else None          # generate_key!, PKey::EC#generate_key


def _unique_calls(text: str) -> Iterator[tuple[str, str, int]]:
    r"""(what stands before the dot, the method, where it starts) of each call of a method one key type
    alone has: `([\w)\]?!@]*)\s*&?\.\s*(method)` read from the dot back. As one pattern it is tried from
    every character of a word and reads the word to its end each time, which took 17 s on a line of
    20 000 characters."""
    last = 0
    for m in _UNIQUE_CALL.finditer(text):
        end = m.start()
        if end > last and text[end - 1] == "&":
            end -= 1
        while end > last and text[end - 1].isspace():
            end -= 1
        start = end
        while start > last and (text[start - 1].isalnum() or text[start - 1] in "_)]?!@"):
            start -= 1
        yield text[start:end], m.group(1), m.start(1)
        last = m.end()


# Row 1056: the hashes of the `digest` library (docs.ruby-lang.org, Digest: Digest::MD5, Digest::SHA1, `Digest(:MD5)`) and
# of OpenSSL::Digest (ext/openssl/lib/openssl/digest.rb: MD4, MD5, SHA1, SHA224 and the longer ones), as far as
# the pattern table reports the family.
_DIGEST = re.compile(r"(?<![\w:])(?:::)?(?:OpenSSL\s*::\s*)?Digest(?:\s*::\s*(MD4|MD5|SHA1|SHA224)\b(?!\s*::)|\(\s*:(MD5|SHA1)\s*\))")
_DIGEST_CALL = re.compile(r"\s*&?\.\s*(?:new|digest|hexdigest|base64digest|bubblebabble|file)\b(?![?!=])")
_DIGEST_SAID = {"MD4": "MD4 usage", "MD5": "MD5 usage", "SHA1": "SHA-1 usage", "SHA224": "SHA-224 usage"}


def digests(findings: list[dict[str, Any]], lines: list[str], rel_path: str, ext: str,
            in_test_code) -> list[dict[str, Any]]:
    """A row for each line that names one of these hashes and has no row of it yet."""
    if ext not in EXT or not any("Digest" in x for x in lines):
        return findings
    bare = _mask(lines)[1]
    seen = {(r["line"], r["algorithm"]) for r in findings if r.get("evidence_kind") != "comment"}
    added = []
    for m in _DIGEST.finditer(bare):
        line, family = bare.count("\n", 0, m.start()) + 1, m.group(1) or m.group(2)
        if (line, family) in seen:
            continue
        seen.add((line, family))
        added.append({"path": rel_path, "line": line, "algorithm": family, "description": _DIGEST_SAID[family],
                      "excerpt": lines[line - 1].strip()[:200],
                      "evidence_kind": "call" if _DIGEST_CALL.match(bare, m.end()) else "reference",
                      "in_test_code": in_test_code(rel_path)})
    return sorted(findings + added, key=lambda r: r["line"]) if added else findings


def calls(findings: list[dict[str, Any]], lines: list[str], rel_path: str, ext: str,
          in_test_code) -> list[dict[str, Any]]:
    if ext not in EXT or not any("PKey" in x or "OpenSSL" in x or "RbNaCl" in x or any(u in x for u in _UNIQUE) for x in lines):
        return findings
    f = _File(lines)
    added: list[dict[str, Any]] = []

    def row(at: int, end: int, family: str, said: str, extra: dict[str, Any], operation: str | None) -> None:
        first, last = f.line(at), f.line(max(at, end - 1))
        here = [r for r in findings + added if r.get("algorithm") == family and first <= r["line"] <= last
                and r.get("evidence_kind") not in ("comment", "ban")]
        item = min(here, key=lambda r: r.get("evidence_kind") in _WORDS_ALONE) if here else None
        if item is not None and item.get("evidence_kind") in _WORDS_ALONE:
            item["evidence_kind"] = "call"      # read as a word on its line, and it is this call's
            item.pop("not_a_use_rule", None)
        for r in findings if family == "EC" and last > first else ():
            if r["algorithm"] == "ECDSA" and first <= r["line"] <= last and r.get("evidence_kind") in _WORDS_ALONE:
                r["evidence_kind"] = "call"         # `ec_paramgen_curve: "secp256k1"`, this call's argument
                r.pop("not_a_use_rule", None)
        if item is None:
            item = {"path": rel_path, "line": first, "algorithm": family, "description": said,
                    "excerpt": lines[first - 1].strip()[:200], "evidence_kind": "call",
                    "in_test_code": in_test_code(rel_path)}
            added.append(item)
        for name, value in extra.items():
            if value is not None and item.get(name) in (None, "undetermined"):
                item[name] = value
        if family == "RSA" and operation and item.get("role") in (None, "undetermined"):
            item["role"] = "signature" if operation in ("sign", "verify") else "key_establishment"
        if operation and "operation" not in item and operation in ("sign", "verify", "encrypt", "decrypt"):
            item["operation"] = operation

    def used(at: int, end: int, method: str, key: tuple | None, on: str) -> None:
        family = _UNIQUE[method][0] if method in _UNIQUE else _family_for(method, key) if key else None
        if family is None:
            return
        operation = _UNIQUE[method][1] if method in _UNIQUE else _SIGNS.get(method) or _OTHER[method]
        size, curve = (key[1], key[2]) if key else (None, None)
        if family == "ML-DSA" or family == "ML-KEM" or family == "SLH-DSA":
            size, extra = None, {"parameter_set": key[1]}
        else:
            extra = {"curve": curve, "key_size": size}
        row(at, end, family, f"{family}: {'RbNaCl' if nacl and family in ('X25519', 'Ed25519') else 'OpenSSL::PKey'} "
            f"{method} on {on}", extra, None if family == "X25519" or operation in ("keygen", "derive", "encapsulate", "decapsulate") else operation)

    # The names the module and its classes go by in this file.
    modules, classes = [r"(?:::)?OpenSSL\s*::\s*PKey"], {}
    for m in _INCLUDE.finditer(f.bare):
        if m.group(1):
            classes.update({c: c for c in ("RSA", "DSA", "DH", "EC")})
        else:
            modules.append("PKey")
    for m in _MODULE_ALIAS.finditer(f.bare):
        if m.group(3):
            classes[m.group(1)] = m.group(3)
        elif m.group(2):
            modules.append(re.escape(m.group(1)))
        else:
            modules.append(re.escape(m.group(1)) + r"\s*::\s*PKey")
    heads = [rf"(?:{'|'.join(modules)})\s*(?:(?:::\s*(RSA|DSA|DH|EC)\b(?!\s*::\s*Point)(\s*::\s*Group)?)\s*(?:&?\.|::)\s*(new|generate)\b"
             r"|(?:&?\.|::)\s*(generate_key|generate_parameters|new_raw_private_key|new_raw_public_key|read)\b"
             r"|\.\s*const_get[ \t]*\(\s*(?::|(?=\"))\s*\"?(RSA|DSA|DH|EC)?\"?\s*\)\s*\.\s*(new|generate)\b)"]
    made = re.compile(r"(?<![\w.:@$])(?:" + heads[0] + ")")
    # Asked of the code for const_get("EC"), whose name is a string.
    constructs = [(m.start(), m.end(), m.group(1) or m.group(5), m.group(2), m.group(3) or m.group(4) or m.group(6))
                  for m in made.finditer(f.code)
                  if f.bare[m.start()] == f.code[m.start()] and (m.group(1) or m.group(4) or m.group(5))]
    if classes:
        named = re.compile(rf"(?<![\w.:@$])({'|'.join(sorted(map(re.escape, classes)))})(\s*::\s*Group)?\s*\.\s*(new|generate)\b")
        constructs += [(m.start(), m.end(), classes[m.group(1)], m.group(2), m.group(3)) for m in named.finditer(f.bare)]
    # Row 1018: RbNaCl's classes, under the module, another name for it, or included.
    nacl: dict[int, str] = {}
    if "RbNaCl" in f.bare:
        named = [re.escape(m.group(1)) for m in _NACL_MODULE.finditer(f.bare)]
        under = rf"(?:(?:::)?(?:{'|'.join(['RbNaCl', *named])})::)" + ("?" if _NACL_INCLUDE.search(f.bare) else "")
        for m in re.finditer(rf"(?<![\w.:@$]){under}{_NACL_CLASS}\s*\.\s*{_NACL_METHODS}(?![\w?!])", f.bare):
            nacl[m.start()] = "".join(m.group(0).split()).lstrip(":")
            constructs.append((m.start(), m.end(), "X25519" if m.group(1) else "Ed25519", None, m.group(2)))
    constructs.sort(key=lambda c: c[:2])

    for a, b in ((m.start(1), m.group(1)) for m in _ATTR.finditer(f.bare)):
        for name in re.findall(r":(\w+)", b):
            f.keys.setdefault((-2, name), f.keys.setdefault((-1, "@" + name), set()))

    for again in range(4):                 # a key made from another key's parameters, a parameter
        changed = False
        for start, at, cls, group, method in constructs:
            _, end, spans = _arguments(f.bare, at)
            size = curve = None
            if cls:
                found = [(cls, None)]
                if spans and cls != "EC":
                    size = f.integer(*spans[0])
                elif spans:
                    names = f.values(*spans[0])
                    curve = _curve(names)
                    word = f.code[slice(*spans[0])].strip()
                    held = f.key(word, start) if re.fullmatch(_NAME, word) else None
                    if curve is None and held and held[0] == "EC":
                        curve = held[2]
            elif method == "read" or not spans:
                found = []
            else:
                found = _families(f.values(*spans[0]))
                word = f.code[slice(*spans[0])].strip()
                if not found and re.fullmatch(rf"(?:self\.)?{_NAME}", word):
                    held = f.key(word, start)
                    if held:
                        found, size, curve = [(held[0], None)], held[1], held[2]
                options = f.code[spans[0][1]:end]
                m = _OPTION_SIZE.search(options)
                if m:
                    i = spans[0][1]
                    size = f.integer(i + m.start(1), i + m.end(1))
                m = _OPTION_GROUP.search(options)
                if m:
                    size = int(m.group(1))
                m = _OPTION_CURVE.search(options)
                if m:
                    i = spans[0][1]
                    curve = _curve(f.values(i + m.start(1), i + m.end(1)))
            if size not in _SIZES and not (found and found[0][0] in ("ML-DSA", "ML-KEM", "SLH-DSA")):
                size = None
            keys = []
            for family, said in found:
                bits = int(curve[2:]) if curve and curve[2:] in _NIST else size
                keys.append((family, said or bits, curve if family == "EC" else None))
            if again == 0 or changed or not cls:
                for family, detail, curved in keys:
                    what = f"PKey::{cls}{'::Group' if group else ''}.{method}" if cls else f"PKey.{method}"
                    row(start, end, family, f"{family}: {nacl[start]}" if start in nacl else f"{family} key: OpenSSL::{what}",
                        {"parameter_set": detail} if family in ("ML-DSA", "ML-KEM", "SLH-DSA")
                        else {"curve": curved, "key_size": detail}, None)
            if len(keys) != 1:
                continue
            key = keys[0]
            on = end
            m = _CHAINED.match(f.bare, on)
            if m and again == 0 and not group:
                used(m.start(1), m.start(1) + 1, m.group(1), key, "the key made here")
            tail = re.match(r"(?:\s*\.\s*(?:generate_key!?|freeze|tap[ \t]*(?:do|\{)|public_key)(?!\w))*", f.bare[on:])
            on += tail.end()
            before = f.bare[:start]
            m = _ALSO_ASSIGNED_TO.search(before[-200:])
            names = [m.group(1), m.group(2)] if m else []
            m = _ASSIGNED_TO.search(before[-200:])
            names += [m.group(1)] if m and not names else []
            for name in names:
                changed |= f.bind(name, start, key)
            m = _RETURNED.search(before[-300:])
            if m and _ENDS.match(f.bare, on):
                held = f.keys.setdefault((-2, m.group(1)), set())
                changed |= key not in held
                held.add(key)
        for m in _COPY.finditer(f.bare):
            left, right = re.split(r"[ \t]*(?:\|\|)?=[ \t]*", m.group(0).rstrip(" \t;"), maxsplit=1)
            right, _, part = right.removeprefix("self.").partition(".")
            held = f.key(right, m.start())
            if held and left != right and not (held[0] == "EC" and part == "public_key"):   # an EC::Point
                changed |= f.bind(left, m.start(), held)
        for place, method in enumerate(f.defs):
            for p in method[2]:
                m = re.match(r"[*&]*([a-z_]\w*)", p)
                if not m:
                    continue
                for a, b in f.arguments_for(method, m.group(1)):
                    word = f.code[a:b].strip()
                    held = f.key(word, a) if re.fullmatch(rf"(?:self\.)?{_NAME}", word) else None
                    if held:
                        held_by = f.keys.setdefault((place + 1, m.group(1)), set())
                        changed |= held not in held_by
                        held_by.add(held)
        if not changed:
            break

    for m in _CALL_ON.finditer(f.bare):
        key = f.key(m.group(1), m.start())
        if key and m.group(2) not in _UNIQUE:
            at = m.start(2)
            used(at, at + 1, m.group(2), key, f"the key {m.group(1)} holds")
    for m in (m for p in (_X509_SIGN, *_SIGN_WITH) for m in p.finditer(f.bare)):
        key = f.key(m.group(2), m.start())
        family = _signature_family(key[0]) if key else None
        if family:
            at = m.start(1)
            row(at, at + 1, family, f"{family}: {m.group(1).replace('create_', 'sign ')} with the key {m.group(2)} holds",
                {"parameter_set": key[1]} if family in ("ML-DSA", "SLH-DSA") else {"curve": key[2], "key_size": key[1]},
                "verify" if m.group(1) == "verify" else "sign")
    own = {d[1] for d in f.defs}
    wrong: set[int] = set()
    for before, method, at in _unique_calls(f.bare):
        name = re.search(rf"(?:self\.)?{_NAME}\Z", before)
        key = f.key(name.group(0), at) if name else None
        if method in own and key is None:
            continue                       # a method of this file's own class by the same name
        used(at, at + 1, method, key if key and key[0] in ("EC", "RSA", "DSA") else None,
             f"the key {name.group(0)} holds" if key else "a key")
        wrong.add(f.line(at))
    # `dsa_sign_asn1` is ECDSA and `dh_compute_key` is ECDH: the rows their names alone gave go.
    kept = []
    for r in findings:
        text = lines[r["line"] - 1] if 0 < r["line"] <= len(lines) else ""
        if r["line"] in wrong and r["algorithm"] in ("DSA", "DH"):
            rest = re.sub(r"dsa_(?:sign|verify)_asn1|dh_compute_key", "", text)
            if rest != text and not re.search(r"(?i)(?<![a-z])(?:dsa|dh|diffie)(?![a-z])", rest):
                continue
        kept.append(r)
    return sorted(kept + added, key=lambda r: r["line"]) if added or len(kept) != len(findings) else findings
