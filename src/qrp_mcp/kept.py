"""A name that is kept, described or shown is no use of a public key (W20). `narrowed` asks this module last, of the rows of a
public-key family that still say `use`; it only lowers. A row stays a use where its own line hands the algorithm to an operation.

* `key_material` (open): a certificate, a PGP block or an SSH public key written into the source under a name, in a record or
  handed to something that is not known to load it; a JWK (RFC 7517) or a certificate in a JSON document of a test. Who loads it is a row of its own.
* `field`: the members of a JWK, a point or a key type written into an object that no operation takes; a field of a TLS message
  read (`x = message.ecdh_Yc`) or filled (`serverKeyExchange.createECDH(...)`). Open where the object may be a setting,
  and for the `alg` (RFC 7515) of a JSON document of a test or of an array that PHP returns.
* `stored`: `save_x25519_secret(handle, key)`; `table`: `{'rsa': paramiko.RSAKey}`, `suites.update(dheDsaSuites)`.
* `text`: a sentence in a file of messages, a line of a log.
* `recorded_message`, `expected_output`, `message_document`: a cassette of VCR, a folder of expected results or snapshots, the
  metadata of an OAuth client or server (RFC 8414, RFC 7591) in a test.
* `comparison`: what a test expects or wants refused; `library_bytes`: a signature read from its bytes; `wrong_family`:
  `EdDSACurve25519` is no X25519, `makePubDH` in a file of Curve25519 no DH.
* `constant`, and a row more: `ALG = "RS256"` outside a function whose reader in the same file signs with it, a certificate held
  under a name that the same file loads. The line that signs or loads is the use (`moved`), with the same family; the constant
  is a mention.

No regular expression: the Rust twin (crates/qrpscan/src/kept.rs) reads the same bytes."""

from __future__ import annotations

from typing import Any, Callable

from .notuse import (_KEYED, _SPACE, _WEAK, _WORD, _flat, _hits, _of_name, _of_string, _Places,
                     _read_as, _split, _words_of)

_Said = tuple[str, str]
_STORE = frozenset("store save persist put insert".split())
_DATA = frozenset({".json", ".yaml", ".yml", ".xml", ".toml", ".txt", ".properties", ".resx", ".strings", ".arb", ".po", ".snap"})
_EXPECTED = frozenset("expected golden snapshot snapshots cassette cassettes".split())
_METADATA = ("_alg_values_supported", "_signing_alg", "_response_alg", "_encryption_alg", "_object_alg")
_MESSAGES = ("serverkeyexchange", "clientkeyexchange", "serverhello", "clienthello")
_FILLS = frozenset("create set write read parse process".split())
_JSON = frozenset("stringify dumps json_encode writevalueasstring tojson to_json encodetostring marshal".split())
_LOADS = frozenset("load loads parse decode read import append verify check".split())
_ELEMENTS = frozenset("encryptionmethod signingmethod signaturemethod digestmethod".split())
_SAYS = frozenset("die fail error warn skip abort".split())
_MODIFIERS = frozenset("public private internal package open fileprivate convenience required override".split())
_REFUSED = ("wanterr", "expectederr", "expecterr", "shouldfail", "shoulderr")
_WANTED = frozenset("want wanted expect expected".split())
_TAP = ("like(", "unlike(", "is(", "isnt(", "ok(", "is_deeply(", "cmp_ok(")


def _where(p: _Places, start: int, end: int, family: str) -> list[int]:
    """Where code or a string of the line spells the family; not a comment."""
    return [h for h in _hits(p.f.text, p.low, start, end, family)
            if h >= 0 and not (p.f.code[h] in _SPACE and p.f.text[h] not in _SPACE)]


def _made(p: _Places, opener: int) -> int:
    """Where the literal of this bracket begins: at its type, `Jwk { ... }`."""
    at = p.before(opener)
    return p.chain(at)[0] if p.bare[opener] == "{" and p.char(at) in _WORD and p.char(at) else opener


def _holds(p: _Places, opener: int, key: str) -> bool:
    """Whether the literal itself has this key."""
    return any(_flat(w) == key for piece in p.pieces(opener) for w in _split(piece.partition(":")[0].partition("=")[0])[:1]) or any(
        _flat(p.f.text[a + 1:b - 1]) == key and p.char(p.after(b)) in (":", "=") for a, b in _strings(p, opener))


def _strings(p: _Places, opener: int) -> list[tuple[int, int]]:
    close = p.close(opener)
    return [(a, b) for a, b in p.f.strings if opener < a < close and p.f.opener(a) == opener]


def _key_text(p: _Places, start: int, end: int) -> tuple[int, int] | None:
    """The text that holds a certificate, a PGP block or an SSH key."""
    text = p.f.text
    at = next((i for i in (text.find(w, start, end) for w in ("-----BEGIN ", " AAAA", "LS0tLS1CRUdJTi")) if i >= 0), -1)      # the last: in base64
    if at < 0:
        return None
    string = p.f.string_at(at)
    if string:
        return string
    if text[max(start, at - 2):at] == '@"' and (close := text.find('"', at)) > 0:       # @"-----BEGIN over several lines (C#)
        return at - 2, close + 1
    # A text that begins with `<<~EOF` further up (Ruby, PHP), which the reader of strings does not know.
    n = p.f.line_of(at)
    for k in range(n - 1, max(-1, n - 500), -1):
        a, b = p.f.span(k)
        i = text.find("<<", a, b)
        if i >= 0 and text[i + 2:i + 3] in tuple("<~-'\"ABCDEFGHIJKLMNOPQRSTUVWXYZ_"):
            return i, b
    return None


def _held_text(p: _Places, start: int, end: int) -> _Said | None:
    """A use where the text itself is given to an operation. A bare public key says `use` only where the file loads it (W14)."""
    at = _key_text(p, start, end)
    if at is None and p.bare[start:end].rstrip(_SPACE).endswith("{") and p.char(p.before(start + p.bare[start:end].rindex("{"))) == "=":
        return "not_established", "key_material"                        # unsigned char CERT[] = {
    return ("not_established", "key_material") if at and "PUBLIC KEY-----" not in p.f.text[start:end] and p.goes(*at, None)[0] != "use" else None


def _php_array(p: _Places, opener: int, key: str) -> _Said | None:
    """`return ['alg' => 'RS256', 'kid' => $id];`, `merge(['kty' => 'RSA', 'alg' => 'RS256', ...])`: a header or a public JWK whose reader is elsewhere."""
    if key != "alg" or p.ext != ".php" or _php_holds(p, opener, "d"):
        return None
    if p.word_before(opener) == "return":
        return "not_established", "field"
    around = p.f.opener(opener)
    called = p.callee(around) if around >= 0 and p.bare[around] == "(" else None
    if called is None or not _php_holds(p, opener, "kty"):
        return None
    words = _words_of(p.segments(*called)[-1])
    return None if set(words) & (_LOADS | {"jwk", "key", "create"}) else ("not_established", "field")


def _php_holds(p: _Places, opener: int, key: str) -> bool:
    return any(p.f.text[a + 1:b - 1] == key and p.bare[p.after(b):p.after(b) + 2] == "=>" for a, b in _strings(p, opener))


def _described(p: _Places, at: int) -> _Said | None:
    """The word at `at` is the value of a member that describes a key."""
    string = p.f.string_at(at)
    a = string[0] if string else p.chain(at)[0]
    opener = p.f.opener(a)
    if opener >= 0 and _flat(p.key(opener, a)) == "sigalg" and any(_flat(p.f.text[x + 1:y - 1]) == "signature" for x, y in _strings(p, opener)):
        return "not_established", "field"                               # a signed message of SAML (Bindings, 3.4.4.1), who checks it is elsewhere
    if opener >= 0 and p.bare[opener] == "[":
        return _php_array(p, opener, _flat(p.key(opener, a)))
    if opener < 0 or p.bare[opener] != "{" or p.block(opener) != "literal":
        return None
    key = _flat(p.key(opener, a))
    if key not in ("kty", "crv", "keytype", "alg", "algorithm"):
        return None
    made = _made(p, opener)
    name = _flat(p.segments(*p.chain(made))[-1]) if made < opener else ""
    jwk = name.endswith(("jwk", "jsonwebkey"))
    if key in ("alg", "algorithm") and not jwk and not (key == "alg" and _holds(p, opener, "kty")) or _holds(p, opener, "d") or _holds(p, opener, "priv"):      # the private part: RFC 7518, and of the type AKP
        return None
    first = p.before(made)
    start = made if p.word_before(made) != "new" else p.chain(first)[0]
    if p.goes(start, p.close(opener) + 1, None)[0] == "use":
        return None
    return ("mention" if jwk or key in ("kty", "crv") else "not_established"), "field"


def _of_a_document(p: _Places, at: int, test: bool) -> _Said | None:
    """`new EncryptionMethod(Uri::fromString(...))`: an element of XML Encryption, XML Signature or the metadata of SAML. In a test of
    Go, `&acmpca.DescribeCertificateAuthorityOutput{...}`: what an operation of the AWS SDK answers."""
    opener = p.f.opener(at)
    for _ in range(2):
        called = p.callee(opener) if opener >= 0 and p.bare[opener] == "(" else None
        if called is None:
            break
        if _flat(p.segments(*called)[-1]) in _ELEMENTS and p.word_before(called[0]) == "new":
            return "not_established", "field"
        opener = p.f.opener(opener)
    while test and p.ext == ".go" and opener >= 0 and p.bare[opener] == "{" and p.block(opener) == "literal":
        made = _made(p, opener)
        if made < opener and p.segments(*p.chain(made))[-1].endswith("Output"):
            return "not_established", "field"
        opener = p.f.opener(opener)
    return None


def _declares(p: _Places, start: int, end: int, hits: list[int]) -> bool:
    """`public init(key: P256.Signing.PrivateKey) {` of Swift."""
    line = p.bare[start:end].strip(_SPACE)
    if p.ext != ".swift" or not line.endswith("{") or "=" in line:
        return False
    at = p.bare.find("init(", start, end)
    return at >= 0 and set(_split(p.bare[start:at])) <= _MODIFIERS and all(h > at for h in hits)


def _made_empty(p: _Places, at: int) -> bool:
    """`new RsaJsonWebKey()`, `new ECPoint { ... }`: numbers of a key put in an object."""
    a, b = p.chain(at)
    name = _flat(p.segments(a, b)[-1])
    n = p.after(b)
    empty = p.char(n) == "{" or p.char(n) == "(" and p.after(n + 1) == p.close(n)
    return empty and p.word_before(a) == "new" and name.endswith(("jsonwebkey", "jwk", "ecpoint"))


def _wanted(p: _Places, at: int) -> bool:
    """Whether a test names the value as what it expects, or the case around it expects an error."""
    opener = p.f.opener(at)
    while opener >= 0:
        if p.bare[opener] == "{" and p.block(opener) == "literal":
            for piece in p.pieces(opener):
                key, sign, value = piece.partition(":")
                if sign and _flat(key.strip(_SPACE)).startswith(_REFUSED) and value.strip(_SPACE) not in ("nil", "null", "false", "None", "undefined", ""):
                    return True
            made = _made(p, opener)
            i = p.before(made)
            while p.char(i) in ("&", "*", "]", "["):
                i = p.before(i)
            if p.char(i) == "=":
                i -= p.char(i - 1) == ":"
                if set(_words_of(p.word_before(i))[:1]) & _WANTED:
                    return True
        elif p.bare[opener] == "{":
            return False
        opener = p.f.opener(opener)
    return False


def _of_call(p: _Places, a: int, b: int, family: str) -> _Said | None:
    """What a call named after the algorithm does, where its name says that it keeps the key or fills a message."""
    segments = p.segments(a, b)
    words = _words_of(segments[-1])
    if not words or not _hits(segments[-1], segments[-1].lower(), 0, len(segments[-1]), family):
        return None
    if words[0] in _STORE and not set(words) & (_KEYED | {"generate", "create"}):
        return "mention", "stored"
    if len(segments) > 1 and words[0] in _FILLS and _flat(segments[-2]).endswith(_MESSAGES):
        return "mention", "field"
    return None


def _alone(p: _Places, start: int, end: int, a: int) -> bool:
    """Whether no other call of the line operates."""
    at = p.bare.find("(", start, end)
    while at >= 0:
        called = p.callee(at)
        if called and called[0] != a and p.does(*called) == "use":
            return False
        at = p.bare.find("(", at + 1, end)
    return True


def _passed(p: _Places, at: int, string: bool) -> _Said | None:
    """What the call around does with the name it is given."""
    opener = p.f.opener(at)
    called = p.callee(opener) if opener >= 0 and p.bare[opener] == "(" else None
    if called is None:
        return None
    last = p.segments(*called)[-1]
    words = set(_words_of(last))
    if string and words & {"log", "history"} and not words & _KEYED:
        return "mention", "text"
    if last == "update" and not string and p.ext == ".py" and len(p.segments(*p.chain(at))) > 1:
        return "not_established", "table"                               # include.update(CipherSuite.dheDsaSuites)
    return None


def _wrong(p: _Places, hits: list[int], family: str) -> bool:
    if family == "X25519":
        for h in hits:
            a = h
            while a > 0 and p.f.text[a - 1] in _WORD:
                a -= 1
            before = p.low[a:h].replace("_", "")
            if not before.endswith(("eddsa", "ed25519")):
                return False
        return bool(hits)
    if family == "DH" and "25519" in p.low and not any(w in p.low for w in ("modp", "ffdhe", "openssl/dh", "dhparam", "diffie")):
        return bool(hits) and all(not p.f.string_at(h) and _words_of(p.segments(*p.chain(h))[-1])[-1:] == ["dh"]
                                  and len(_words_of(p.segments(*p.chain(h))[-1])) > 1 for h in hits)
    return False


def of_code(p: _Places, row: dict[str, Any], line: int) -> _Said | None:
    start, end = p.f.span(line)
    family, reason, test = row["algorithm"], row.get("use_reason"), bool(row.get("in_test_code"))
    if reason == "key_material":
        return _held_text(p, start, end)
    hits = _where(p, start, end, family)
    if _wrong(p, hits, family):
        return "mention", "wrong_family"
    if _declares(p, start, end, hits):
        return "mention", "declaration"
    if not hits:
        return None
    # Each word of the line must say so: what stands beside it may be the use.
    said: _Said | None = None
    filled = -1
    for h in hits:
        string = p.f.string_at(h)
        a, b = (string if string else p.chain(h))
        if filled >= 0 and p.f.opener(a) == filled:
            continue                                                    # createECDH(ECCurveType.named_curve, ...): a part of the message
        now: _Said | None = None
        if test and reason == "option" and _wanted(p, h):
            now = "mention", "comparison"
        elif reason in ("option", "creates"):
            now = _described(p, h) or (("mention", "field") if not string and _made_empty(p, h) else None)
        if now is None and reason in ("option", "creates", "argument_of_an_operation"):
            now = _of_a_document(p, a, test)
        if now is None and string is None:
            if p.char(p.after(b)) == "(":
                now = _of_call(p, a, b, family) if _alone(p, start, end, a) else None
                filled = p.after(b) if now else -1
                parts = p.segments(a, b)
                if now is None and p.ext == ".rs" and len(parts) > 1 and parts[-2].lower().endswith(("signature", "sig")) and parts[-1].startswith(("from_", "try_from")) and _alone(p, start, end, a):
                    now = "mention", "library_bytes"
            elif reason == "constant_of_an_operation":
                parts = p.segments(a, b)
                eq = p.char(p.before(a)) == "="
                if eq and len(parts) > 1 and parts[0][:1].islower() and parts[-1][:1].islower() and p.char(p.after(b)) in (";", "") or eq and len(
                        parts) > 1 and p.ext == ".py" and p.f.line_of(p.after(b)) != line and parts[0][:1].islower() and parts[-1][:1].islower():
                    now = "mention", "field"
                elif eq and p.first_word(p.f.starts[line]) == "case" and p.char(n := p.after(b)) == ";" and p.bare[p.after(n + 1):].startswith("break"):
                    now = "not_established", "table"                    # case 0x0401: algorithm = SIGN_RSA_SHA256; break;
                elif p.char(p.after(b)) == "=":
                    continue                                            # ecdhYc = message.ecdh_Yc: the name it is given to
        if now is None and reason == "argument_of_an_operation":
            now = _passed(p, h, bool(string))
        if now is None and reason == "constant_of_an_operation":
            opener = p.f.opener(a)
            if opener >= 0 and p.bare[opener] == "{" and p.block(opener) == "literal" and p.char(p.after(b)) in (",", "}") \
                    and p.f.string_at(p.before(p.before(a))) and p.scope(h)[0] == "function" and string is None:
                now = "not_established", "table"
            elif string and p.char(p.after(b)) == ":":
                continue                                                # the key of the entry, 'rsa'
        if now is None and reason == "option" and string:
            opener = p.f.opener(a)
            if opener >= 0 and p.bare[opener] == "{" and _flat(p.key(opener, a)) in ("algorithm", "signaturealgorithm"):
                around = p.f.opener(opener)
                called = p.callee(around) if around >= 0 and p.bare[around] == "(" else None
                if called and p.segments(*called)[-1].lower() in _JSON:
                    now = "not_established", "field"                    # what is written of a signature made elsewhere
        if now is None:
            return None
        said = now if said is None or now[0] == "not_established" else said
    return said


# -- a constant whose use stands at another line --------------------------------------------------


def moved(p: _Places, row: dict[str, Any], line: int) -> tuple[int, str] | None:
    """(the line, from 0, that hands the constant to an operation, its name), where the row is the constant's or the key text's.
    A list of several, `"X25519MLKEM768:X25519"`, is a setting and stays the use (W17)."""
    start, end = p.f.span(line)
    if row.get("use_reason") == "key_material":
        at = _key_text(p, start, end)
        given: list[tuple[str, int]] = []
        opener = p.f.opener(at[0]) if at else -1
        member = _flat(p.key(opener, at[0])) if at and opener >= 0 and p.bare[opener] == "{" else ""
        said = p.goes(*at, given) if at else ("use", "")
        if said == ("mention", "constant") and not given and at and (named := p.f.declares(p.f.line_of(at[0]))):
            given = [(named[0], 0)]                                     # kCommonNamePEM, KEY_USAGE: words that hold no algorithm, but here a key
        return _taken(p, given, p.scope(at[0]), line, lambda p, x: _loads(p, x) and _same_member(p, x, member)) if at and said[0] != "use" else None
    if row.get("use_reason") != "constant_of_an_operation":
        return None
    scope = p.scope(end - 1)
    if scope[0] == "function":
        return None
    for h in _where(p, start, end, row["algorithm"]):
        names: list[tuple[str, int]] = []
        string = p.f.string_at(h)
        opener = p.f.opener(string[0] if string else h)
        if string and any(c in p.f.text[string[0]:string[1]] for c in ":,") or opener >= 0 and "," in p.bare[opener:p.close(opener)] and (
                p.bare[opener] == "[" or p.bare[opener] == "{" and p.block(opener) == "literal"):
            return None
        if string:
            _of_string(p, *string, names, h)
        else:
            _of_name(p, h, row["algorithm"], names, bool(row.get("in_test_code")))
        if there := _taken(p, names, scope, line):
            return there
    return None


def _same_member(p: _Places, at: int, member: str) -> bool:
    """`certificateFromPem(data.root)` loads what stands under `root` of `data`, not under another key."""
    names = p.segments(*p.chain(at))
    return not member or len(names) < 2 or member in [_flat(n) for n in names]


def _loads(p: _Places, at: int) -> bool:
    """Whether a call around says that it loads a key: `pem.Decode([]byte(root))`, `Certificate.new(TEXT)`; not `write_file(root)`."""
    opener = p.f.opener(at)
    while opener >= 0 and p.bare[opener] == "(":
        words = [_words_of(s) for s in p.segments(*called)] if (called := p.callee(opener)) else [[]]
        if set(words[-1]) & _LOADS or words[-1][:1] == ["openssl"] or {"mem", "buf"} <= set(words[-1]) or {"create", "key"} <= set(words[-1]) or words[-1][-2:] in (["from", "pem"], ["from", "der"]) or words[-1] == ["new"] and any(w in ("certificate", "rsa", "ec", "key") for s in words[:-1] for w in s):
            return True
        opener = p.f.opener(opener)
    return False


def _taken(p: _Places, names: list[tuple[str, int]], scope: tuple[str, int, int], line: int,
           wanted: Callable[[_Places, int], bool] = lambda p, at: True) -> tuple[int, str] | None:
    """The first other line where an operation takes one of the names."""
    for name, kind in names:
        at: list[int] = []
        if kind != _WEAK and _read_as(p, name, scope, at) in ("use", "option") and at:
            there = p.f.line_of(at[0])
            if there != line and wanted(p, at[0]):
                return there, name
    return None


# -- a file that is no source code ----------------------------------------------------------------


def _value(line: str) -> tuple[str, str]:
    """The key, flat but for `_`, and the value of `"key": "value"`, `key = value`."""
    at = min((i for i in (line.find(":"), line.find("=")) if i > 0), default=-1)
    if at < 0:
        return "", line
    return line[:at].strip(" \t\"'-{[<").lower(), line[at + 1:].strip(" \t\r\n\"',;")


def _sentence(value: str) -> bool:
    """Whether the value is written for a person: words of a language, not names of algorithms."""
    if sum(1 for c in value if ord(c) > 0xBF and c.isalpha()) >= 4:
        return True
    words = [w.strip(".,:;'\"()!?") for w in value.replace("\t", " ").split(" ")]
    return sum(1 for w in words if len(w) > 1 and w.isascii() and w.isalpha() and w == w.lower()) >= 5


def _message(lines: list[str], at: int, family: str) -> bool:
    """Whether a statement of a shell script names the family only in the message of `die`, `fail`, `skip`."""
    line, k = lines[at], at - 1
    while k >= 0 and lines[k].rstrip().endswith("\\"):                  # "$TOOL" ecparam -name secp384r1 -genkey \
        if any(h >= 0 for h in _hits(lines[k], lines[k].lower(), 0, len(lines[k]), family)):
            return False
        k -= 1
    hits = [h for h in _hits(line, line.lower(), 0, len(line), family) if h >= 0]
    return bool(hits) and all(line.count('"', 0, h) % 2 and (line[:line.rfind('"', 0, h)].split() or [""])[-1] in _SAYS for h in hits)


def _in_a_jwk(lines: list[str], line: int) -> bool:
    """Whether the object around the line has the member `kty` (RFC 7517, section 4.1)."""
    for step in (-1, 1):
        k, depth = line, 0
        while 0 <= k < len(lines) and abs(k - line) < 60:
            text = lines[k]
            if '"kty"' in text and depth == 0:
                return True
            if k != line or "{" not in text:
                depth += (text.count("}") - text.count("{")) * (1 if step < 0 else -1)
                if depth < 0:
                    break
            k += step
    return False


def of_data(path: str, ext: str, lines: list[str], line: int, row: dict[str, Any]) -> _Said | None:
    reason, text = row.get("use_reason"), lines[line]
    low = text.lower().strip(" \t\r\n")
    if ext == ".t" and reason == "setting" and low.startswith(_TAP):
        return "mention", "comparison"                                  # Test::More
    if ext in (".sh", ".bash", ".ksh", ".zsh") and reason == "command" and _message(lines, line, row["algorithm"]):
        return "mention", "text"                                        # || die "the list (ML-DSA) failed"
    if ext not in _DATA or reason not in ("setting", "key_material"):
        return None
    if ext in (".yml", ".yaml") and any(x.startswith("http_interactions:") for x in lines[:5]):
        return "mention", "recorded_message"
    test = bool(row.get("in_test_code"))
    if test and set(w for part in path.lower().split("/") for w in _split(part.replace("_", " ").replace("-", " "))) & _EXPECTED:
        return "mention", "expected_output"
    if test and ext == ".json" and reason == "key_material" and "-----begin " in low:
        return "not_established", "key_material"                        # a list of signed messages with the certificate of each
    if reason != "setting":
        return None
    key, value = _value(low)
    if _sentence(value):
        return "mention", "text"
    if test and ext == ".json":
        if key.endswith(_METADATA):
            return "mention", "message_document"
        if key in ("kty", "crv", "alg") and _in_a_jwk(lines, line):
            return "not_established", "key_material"
        if key in ("alg", "sigalg"):
            return "not_established", "field"                           # RFC 7515, section 4.1.1: the header of a message the test reads
    return None


__all__ = ["moved", "of_code", "of_data"]
