"""A list of defaults is a setting: an SSH algorithm list or a TLS group list kept in the code.

`notuse` reads a row in its own place, and there `kex: only(['mlkem768x25519-sha256', ...], known)` is a word in a list
and `#define CURVES "X25519MLKEM768,P-384"` a constant whose reader nobody saw. Here the list is followed to the place
that takes it, through the names it is given: the key it stands under, the call that passes it on, the variable, macro or
field it is kept in, the function that returns it, in the file and in the other files of the language. It arrives

* at an option or a call that an SSH library documents for it (_SSH_KEYS, _SSH_CALLS): ssh2's `algorithms`, x/crypto/ssh's
  `KeyExchanges`, paramiko's `_preferred_kex`, asyncssh's `kex_algs`, Ruby's `Net::SSH.start(kex:)`, libssh, libssh2, JSch, phpseclib;
* at a setter of TLS groups (_TLS_KEYS, _TLS_CALLS): SSL_CTX_set1_groups_list(3), tls_config_set_ecdhecurves(3), crypto/tls
  `CurvePreferences`, node:tls `ecdhCurve`, ssl.SSLContext.set_groups, SSLParameters.setNamedGroups, CURLOPT_SSL_EC_CURVES;
  or inside the definition of such a setter, where a parameter is given the list;
* or at a reader in a program that speaks SSH itself (it holds the identification string of RFC 4253 4.2), where the names
  on the way say both that it is a default and what of the handshake it is.

Then the row is a use with the reason `offered`. A list that is compared, printed, searched, refused or expected by a test
arrives nowhere and keeps its row. No regular expression: the Rust twin (crates/qrpscan/src/offers.rs) reads the same bytes."""

from __future__ import annotations

from typing import Any, Callable

from . import assets, detectors, pathname
from .declared import _LONGEST_LINE, _File
from .unseen import _C, _CODE, _LANGUAGE, _words

REASON = "offered"
_HOPS = 6                       # names between the list and what takes it
_SPACE = " \t\r\n"
_TOKEN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._-")
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
_BY_INDENT = (".py", ".rb", ".rake")
# The registered names (IANA, Secure Shell Protocol Parameters) and OpenSSH's own, by how they begin.
_SSH_NAMES = ("mlkem", "sntrup", "curve25519-sha", "curve448-sha", "ecdh-sha2-", "ecdh-nistp", "diffie-hellman-group", "ssh-ed25519", "ssh-ed448",
              "ssh-rsa", "ssh-dss", "ssh-mldsa", "ecdsa-sha2-", "rsa-sha2-", "sk-ssh-", "sk-ecdsa-", "aes128-", "aes192-", "aes256-", "chacha20-poly1305@",
              "3des-", "blowfish-", "arcfour", "cast128-", "hmac-", "umac-")
# How a family is spelled in such a name; a family that is not here is not asked.
_SPELLED = {"ML-KEM": ("mlkem", "kyber"), "Kyber": ("kyber",), "NTRU": ("ntru",), "X25519": ("25519",), "X448": ("448",), "DH": ("diffie", "ffdhe"),
            "ECDH": ("ecdh", "nistp", "p256", "p384", "p521", "secp", "p-", "prime", "brainpool", "sect"), "ECDSA": ("ecdsa",), "Ed25519": ("ed25519",),
            "Ed448": ("ed448",), "RSA": ("rsa",), "DSA": ("dss",), "ML-DSA": ("mldsa",)}
_GROUP_PREFIX = ("ssl_group_", "ssl_curve_", "mbedtls_ssl_iana_tls_group_", "nid_")

# extension -> what the file must hold, the keys, fields and named arguments that take a list
_SSH_KEYS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    ".go": (("/ssh", ("KeyExchanges", "HostKeyAlgorithms", "PublicKeyAuthAlgorithms", "Ciphers", "MACs")),),
    ".py": (("asyncssh", ("kex_algs", "encryption_algs", "mac_algs", "server_host_key_algs", "signature_algs")),
            ("paramiko", ("_preferred_kex", "_preferred_keys", "_preferred_pubkeys", "_preferred_ciphers", "_preferred_macs")),
            ("get_security_options", ("kex", "key_types", "ciphers", "digests"))),
}
_SSH2 = ("kex", "serverHostKey", "cipher", "hmac")                                      # under `algorithms`
_NET_SSH = ("kex", "host_key", "encryption", "hmac")                                    # of Net::SSH.start
# call -> a word its brackets must hold as well, or none
_SSH_CALLS = {"ssh_options_set": ("SSH_OPTIONS_KEY_EXCHANGE", "SSH_OPTIONS_HOSTKEYS", "SSH_OPTIONS_CIPHERS_C_S", "SSH_OPTIONS_CIPHERS_S_C",
                                  "SSH_OPTIONS_PUBLICKEY_ACCEPTED_TYPES", "SSH_OPTIONS_HMAC_C_S", "SSH_OPTIONS_HMAC_S_C"),
              "ssh_bind_options_set": ("SSH_BIND_OPTIONS_KEY_EXCHANGE", "SSH_BIND_OPTIONS_HOSTKEY_ALGORITHMS", "SSH_BIND_OPTIONS_CIPHERS_C_S",
                                       "SSH_BIND_OPTIONS_CIPHERS_S_C", "SSH_BIND_OPTIONS_PUBKEY_ACCEPTED_KEY_TYPES"),
              "libssh2_session_method_pref": (), "setPreferredAlgorithms": (),
              "setConfig": ("kex", "server_host_key", "cipher.c2s", "cipher.s2c", "mac.c2s", "mac.s2c", "PubkeyAcceptedAlgorithms")}
_TLS_CALLS: dict[str, tuple[str, ...]] = {
    **dict.fromkeys("""SSL_CTX_set1_groups_list SSL_set1_groups_list SSL_CTX_set1_curves_list SSL_set1_curves_list SSL_CTX_set1_groups SSL_set1_groups
        SSL_CTX_set1_group_ids SSL_set1_group_ids wolfSSL_CTX_set1_groups_list wolfSSL_set1_groups_list wolfSSL_CTX_set_groups
        wolfSSL_set_groups tls_config_set_ecdhecurves mbedtls_ssl_conf_groups set_groups_list set_curves_list set_groups set_ecdh_curve
        setNamedGroups""".split(), ()),
    **dict.fromkeys(("curl_easy_setopt", "curl_setopt", "setopt"), ("CURLOPT_SSL_EC_CURVES", "SSL_EC_CURVES")),
    "SSL_CONF_cmd": ("Groups", "Curves", "-groups", "-curves"), "setProperty": ("jdk.tls.namedGroups",)}
_TLS_KEYS = {**dict.fromkeys(_JS, ("ecdhCurve", "DEFAULT_ECDH_CURVE")), ".go": ("CurvePreferences",), ".rb": ("ecdh_curves",)}

# A name or a call with one of these words takes nothing that is offered.
_REFUSES = frozenset("""refuse refused refuses disable disabled disallow disallowed deny denied denylist block blocked blocklist blacklist forbid forbidden
ban banned reject rejected weak insecure deprecated remove removed exclude excluded unsupported obsolete vulnerable broken without skip skipped ignore
ignored policy policies audit expect expected expects expectation""".split())
_LOOKS = frozenset("""is has have include includes contain contains match matches test equal equals compare strcmp strncmp strcasecmp strncasecmp memcmp
strstr index find search assert check verify parse lookup get print printf println sprintf snprintf fprintf log warn error info debug trace puts echo
describe it format len length sizeof count panic throw raise""".split())
_ADDS = frozenset({"push", "unshift", "append", "prepend", "add", "addall", "extend", "insert", "concat"})
_KEEPS = frozenset({"join", "filter", "map", "slice", "concat", "freeze", "split", "clone", "to_vec", "as_ref", "iter", "into", "dup", "copy", "encode",
                    "tostring", "to_string", "as_str", "tolist", "toarray", "to_a", "values", "c_str", "data", "begin", "stream", "reject", "select"})
_CONTROL = frozenset({"if", "while", "for", "foreach", "switch", "elif", "elsif", "unless", "until", "catch", "case", "when", "match", "with", "else", "do", "try"})
_DEFAULT = frozenset({"default", "defaults", "preferred", "preference", "preferences", "supported", "offered", "proposal", "myproposal"})
_HANDSHAKE = frozenset({"kex", "hostkey", "hostkeys", "cipher", "ciphers", "encryption", "mac", "macs", "hmac", "proposal", "myproposal"})
_IDENTIFIES = "SSH-2.0-"        # RFC 4253 4.2, the identification string


def _parts(name: str) -> list[str]:
    """The words of a name, lower case: `algDefault`, `SSH_KEX`, `supported-kex`."""
    out, word = [], ""
    for i, c in enumerate(name):
        if not c.isalnum():
            out, word = [*out, word], ""
            continue
        if c.isupper() and word and (not name[i - 1].isupper() or name[i + 1:i + 2].islower()):
            out, word = [*out, word], ""
        word += c.lower()
    return [w for w in (*out, word) if w]


def _flat(name: str) -> str:
    return name.replace("_", "").replace("-", "").lower()


def _tokens(text: str) -> list[tuple[str, int]]:
    out, at = [], -1
    for i, c in enumerate(text + " "):
        if c in _TOKEN:
            at = i if at < 0 else at
        elif at >= 0:
            out.append((text[at:i], at))
            at = -1
    return out


def _kind(token: str) -> str:
    """`ssh` or `tls` where the token is a name of theirs."""
    low = token.lower()
    if token.startswith("ssh.KeyExchange") or low == token and "-" in token and low.startswith(_SSH_NAMES):
        return "ssh"
    low = low.rpartition(".")[2]
    for prefix in _GROUP_PREFIX:
        low = low.removeprefix(prefix)
    key = low.replace("-", "").replace("_", "")
    if key in assets.CLASSICAL_GROUPS or low in detectors.HYBRIDS or key in _HYBRID_KEYS or key in ("mlkem512", "mlkem768", "mlkem1024"):
        return "tls"
    return ""


_HYBRID_KEYS = frozenset(k.replace("-", "").replace("_", "") for k in detectors.HYBRIDS)


# A row, (path, line, algorithm) -> what takes its list: the file, the line from 0 and the name it is read through.
Where = dict[tuple[str, int, str], tuple[str, int, str]]


class _Value:
    """Where a value is on its way: its file, its place, the keys it stands under and the names it was given."""

    def __init__(self, path: str, at: int, keys: tuple[str, ...], names: tuple[str, ...]):
        self.path, self.at, self.keys, self.names = path, at, keys, names
        self.within: tuple[int, int] | None = None              # the function the last name is local to


class _Flow:
    def __init__(self, files_read: list[str], lines_of: Callable[[str], list[str] | None]):
        self.lines_of = lines_of
        self.files: dict[str, _File | None] = {}
        self.paths = [p for p in files_read if pathname.suffix(p).lower() in _CODE and not detectors.in_test_code(p)]
        self.known: dict[tuple[str, int, str], bool] = {}
        self.holds: dict[tuple[str, str], list[str]] = {}
        self.speaks: bool | None = None

    def file(self, path: str) -> _File | None:
        if path not in self.files:
            lines = self.lines_of(path)
            self.files[path] = _File("\n".join(lines), pathname.suffix(path).lower()) if lines is not None else None
        return self.files[path]

    def with_word(self, word: str, language: str) -> list[str]:
        """The files of the language that hold this text."""
        key = (word, language)
        if key not in self.holds:
            self.holds[key] = [p for p in self.paths if _LANGUAGE.get(e := pathname.suffix(p).lower(), e) == language
                               and any(word in line for line in self.lines_of(p) or ())]
        return self.holds[key]

    def speaks_ssh(self) -> bool:
        if self.speaks is None:
            self.speaks = any(_IDENTIFIES in line for p in self.paths for line in self.lines_of(p) or ())
        return self.speaks

    # -- reading one place --------------------------------------------------------------------------------------
    def back(self, f: _File, at: int, block: bool) -> int:
        """Where the piece of code that `at` stands in begins: after a comma in brackets, at the statement in a block."""
        i = at - 1
        while i >= 0 and at - i < 2000:
            c = f.bare[i]
            if c in ")]}":
                if block and c == "}":
                    return i + 1
                depth = 1
                while i > 0 and depth:
                    i -= 1
                    depth += (f.bare[i] in ")]}") - (f.bare[i] in "([{")
            elif c in "([{;" or c == "," and not block:
                return i + 1
            elif c == "\n" and block:
                last = f.bare[:i].rstrip(_SPACE)[-1:] if i else ""
                if last not in ("=", ",", "(", "\\", "&", "|", "+", "?") and f.bare[:i].rstrip(_SPACE)[-2:] != "=>":
                    return i + 1
            i -= 1
        return i + 1

    def literal(self, f: _File, opener: int) -> bool:
        """Whether this `{` opens a value and not a block."""
        i = opener - 1
        while i >= 0 and f.bare[i] in _SPACE:
            i -= 1
        c = f.bare[i] if i >= 0 else ""
        if c == ">":
            return f.ext in (".rb", ".rake", ".php")
        if c and c in "=:(,[{]?|&":
            return True
        if c in _WORD:
            words = f.bare[self.back(f, i + 1, True):i + 1].split()
            if f.ext == ".go":
                return i == opener - 1
            return bool(words) and (words[-1] == "return" or "new" in words or f.ext == ".rs" and words[-1][:1].isupper()
                                    and not set(words) & {"impl", "struct", "enum", "trait", "for", "if", "match", "fn", "union", "mod"})
        return False

    def callee(self, f: _File, opener: int) -> tuple[str, int]:
        """The name in front of a bracket, with what owns it, and where that begins."""
        end = opener
        while end and f.bare[end - 1] in " \t":
            end -= 1
        at = end
        while at and (f.bare[at - 1] in _WORD or f.bare[at - 1] in ".:!?" or f.bare[at - 1] == ">" and f.bare[at - 2:at] == "->"
                      or f.bare[at - 1] == "-" and f.bare[at - 1:at + 1] == "->"):
            at -= 1
        while at < end and f.bare[at] in ".:!?->":
            at += 1
        return f.bare[at:end], at

    def function(self, f: _File, at: int) -> tuple[str, list[str]] | None:
        """The function this place is in: its name (or "") and its parameters."""
        if f.ext in _BY_INDENT:
            line = f.line_of(at)
            start, end = f.span(line)
            indent = len(f.bare[start:end]) - len(f.bare[start:end].lstrip(" \t"))
            while line and indent:
                line -= 1
                start, end = f.span(line)
                text = f.bare[start:end]
                body = text.lstrip(" \t")
                if not body.strip(" \t\r") or len(text) - len(body) >= indent:
                    continue
                indent = len(text) - len(body)
                words = body.replace("(", " ").replace(":", " ").split()
                if words[:1] == ["async"]:
                    words = words[1:]
                if words[:1] == ["def"] and len(words) > 1:
                    return words[1].removeprefix("self."), [w for w, _, _ in _words(body)]
                if words[:1] in (["class"], ["module"]):
                    return None
            return None
        opener = f.opener(at)
        while opener >= 0:
            if said := self.heads(f, opener):
                return said
            opener = f.opener(opener)
        return None

    def heads(self, f: _File, opener: int) -> tuple[str, list[str]] | None:
        """The name and the parameters of the function whose body this bracket opens."""
        if f.bare[opener] != "{" or self.literal(f, opener):
            return None
        head = max(f.bare.rfind(c, 0, opener) for c in ";}{") + 1
        text = f.bare[head:opener]
        given = text.rfind(")")
        first = text.split("(")[0].split()
        if "=>" in text:
            name = [w for w, _, _ in _words(text.split("=")[0])][-1:]
            return (name or [""])[0], [w for w, _, _ in _words(text.partition("=")[2])]
        if given >= 0 and first and first[-1] not in _CONTROL and first[0] not in _CONTROL and not first[-1].endswith("}"):
            open_at = f.opener(head + given)
            if open_at < 0:
                return None
            return self.callee(f, open_at)[0].replace("::", ".").rpartition(".")[2], [w for w, _, _ in _words(f.bare[open_at:head + given])]
        return None

    def scope(self, f: _File, at: int) -> tuple[int, int] | None:
        """From where to where the outermost function around this place goes."""
        out = None
        if f.ext not in _BY_INDENT:
            opener = f.opener(at)
            while opener >= 0:
                if self.heads(f, opener):
                    out = opener, f.closer(opener)
                opener = f.opener(opener)
            return out
        line, at_def = f.line_of(at), None
        text = f.bare[slice(*f.span(line))]
        indent = len(text) - len(text.lstrip(" \t"))
        while line and indent:
            line -= 1
            text = f.bare[slice(*f.span(line))]
            body = text.lstrip(" \t")
            if not body.strip(" \t\r") or len(text) - len(body) >= indent:
                continue
            indent = len(text) - len(body)
            words = body.split()
            if words[0] in ("class", "module"):
                break
            if words[0] == "def" or words[:2] == ["async", "def"]:
                at_def = line, indent
        if at_def is None:
            return None
        stop = at_def[0] + 1
        while stop < len(f.starts):
            text = f.bare[slice(*f.span(stop))]
            body = text.lstrip(" \t")
            if body.strip(" \t\r") and len(text) - len(body) <= at_def[1] and not body.startswith(")"):
                break
            stop += 1
        return f.starts[at_def[0]], f.span(stop - 1)[1]

    def local(self, f: _File, at: int, name: str) -> tuple[int, int] | None:
        """The function a name given here is known in, or None where the file knows it outside any function."""
        for p in f.places(name):
            opener = f.opener(p)
            if (opener < 0 or f.bare[opener] != "(") and self.scope(f, p) is None:
                return None
        return self.scope(f, at)

    # -- what takes a list -------------------------------------------------------------------------------------------
    def call_takes(self, f: _File, name: str, opener: int, kind: str) -> bool:
        last = name.replace("::", ".").replace("->", ".").rstrip("!?").rpartition(".")[2]
        needs = (_SSH_CALLS if kind == "ssh" else _TLS_CALLS).get(last)
        if needs is None:
            return False
        words = {w for w, _ in _tokens(f.text[opener + 1:f.closer(opener)])}
        return not needs or bool(words & set(needs))

    def key_takes(self, f: _File, key: str, keys: tuple[str, ...], kind: str, at: int) -> bool:
        if kind == "tls":
            return key in _TLS_KEYS.get(f.ext, ())
        if f.ext in _JS:
            return key == "algorithms" and any(k in _SSH2 for k in keys) and bool(self.with_word("ssh", "js"))
        if f.ext in (".rb", ".rake"):
            opener = f.opener(at)
            said = f.bare[self.back(f, opener if opener >= 0 and f.bare[opener] == "(" else at, True):at]
            return key in _NET_SSH and any(w in said for w in ("Net::SSH.start", "Net::SCP.", "Net::SFTP."))
        return any(needs in f.text and key in taken for needs, taken in _SSH_KEYS.get(f.ext, ()))

    def climb(self, v: _Value, kind: str) -> tuple[bool, list[tuple[str, bool, bool, _Value]]]:
        """Whether the value here is taken, and otherwise the names it is given: (name, whether a function gives it back,
        whether other files may read it, the value)."""
        f = self.file(v.path)
        at, keys, nothing = v.at, v.keys, (False, [])
        while f is not None:
            opener = f.opener(at)
            bracket = f.bare[opener] if opener >= 0 else ""
            block = opener < 0 or bracket == "{" and not self.literal(f, opener)
            start = self.back(f, at, block)
            head = f.bare[start:at]
            if any(sign in head for sign in ("==", "!=", "~=")) or head.lstrip(_SPACE).startswith(("import ", "from ", "use ")):
                return nothing
            gives_back = False
            if "=>" in head and f.ext in _JS + (".cs", ".scala"):               # () => ({ ... })
                head, gives_back = head[:head.rfind("=>")], True
            if "?" in head and f.ext not in (".rb", ".rake"):                    # a ? b : LIST
                head = head[:head.find("?")]
            words = [w for w, _, _ in _words(head)]
            if block and words[:1] and words[0] in ("if", "elif", "while", "switch", "for", "assert", "throw", "raise") and "=" not in head:
                return nothing
            define = f.ext in _C and head.lstrip(" \t").startswith("#") and "define" in words[:1]
            key, sign = ("", -1)
            if define and len(words) > 1:
                return False, [(words[1], False, True, _Value(v.path, start, keys, (*v.names, words[1])))]
            sign = self.sign(f, head, start)
            if sign >= 0:
                key = self.named(f, start, start + sign)
            if not key and (gives_back or words[-1:] == ["return"] or block and f.ext in (".rb", ".rs") and not head.strip(_SPACE)):
                if not block and not gives_back:
                    return nothing
                around = self.function(f, at)
                return (False, [(around[0], True, True, _Value(v.path, at, keys, (*v.names, around[0])))]) if around and around[0] else nothing
            if key:
                if set(_parts(key)) & _REFUSES:
                    return nothing
                if self.key_takes(f, key, keys, kind, start + sign):
                    return True, []
                if block:
                    around = self.function(f, at)
                    setters = _SSH_CALLS if kind == "ssh" else _TLS_CALLS
                    if around and around[0] in setters and not setters[around[0]] and key in around[1]:
                        return True, []                                         # the setter itself gives its default
                    owner, _, inside = head[:sign].rstrip(_SPACE).rpartition("[")
                    member = inside.endswith("]") and [w for w, _, _ in _words(owner)][-1:] != [key] or any(mark + key in head for mark in (".", "->"))
                    to = _Value(v.path, start, keys, (*v.names, key))
                    if around is not None and not member and "@" + key not in head:
                        to.within = self.local(f, start, key)
                    return False, [(key, gives_back, around is None or member, to)]
                keys = (*keys, key)
            elif block:
                return nothing
            if bracket == "(":
                name, begins = self.callee(f, opener)
                last = name.replace("::", ".").replace("->", ".").rstrip("!?").rpartition(".")[2]
                if last in _CONTROL or self.defined(f, begins):
                    return nothing
                if last and last != "w" and last != "return":
                    if self.call_takes(f, name, opener, kind):
                        return True, []
                    if last.lower() in _ADDS and "." in name:
                        owner = name.replace("::", ".").split(".")[-2]
                        return (False, [(owner, False, True, _Value(v.path, begins, keys, (*v.names, owner)))]) if owner else nothing
                    if set(_parts(last)) & (_LOOKS | _REFUSES):
                        return nothing
                at = begins if last != "return" else opener
            elif bracket == "[":
                before = f.bare[opener - 1:opener]
                if before and (before in _WORD or before in ")]") and f.bare[opener - 2:opener] not in ("%w", "%i") \
                        and f.bare[max(0, opener - 6):opener].split()[-1:] not in (["return"], ["in"]):
                    return nothing                                              # table[NAME]
                at = opener
            elif bracket == "{":
                if not key and (f.ext in _C or f.ext == ".go") and f.bare[:opener].rstrip(_SPACE)[-1:] in ("{", ","):
                    return nothing                                              # { { GROUP, 1 } }: a record, not a list
                at = opener
            else:
                return nothing
            if at <= 0:
                return nothing
        return nothing

    def defined(self, f: _File, begins: int) -> bool:
        return f.bare[max(0, begins - 12):begins].split()[-1:] in (["def"], ["func"], ["function"], ["fn"], ["fun"])

    def sign(self, f: _File, head: str, start: int) -> int:
        """Where the `=`, `:` or `=>` stands that gives this piece its name, or -1."""
        found, i = -1, 0
        while i < len(head):
            c = head[i]
            if c in "([{":
                i = min(len(head), f.closer(start + i) - start)
            elif c == "=" and head[i + 1:i + 2] != "=" and head[i - 1:i] not in ("=", "!", "<", ">"):
                return i - 1 if head[i - 1:i] in (":", "+", "|", "?") else i
            elif c == ":" and ":" not in (head[i + 1:i + 2], head[i - 1:i]) and head[i + 1:i + 2] != "=" and found < 0 and head[:i].strip(_SPACE):
                found = i
            i += 1
        return found

    def named(self, f: _File, start: int, end: int) -> str:
        """The name in front of that sign: `const X`, `X: &str`, `c.X`, `'x'`, `:x`, `X[]`, `a[:x]`."""
        raw, bare = f.text[start:end].rstrip(_SPACE), f.bare[start:end].rstrip(_SPACE)
        if raw[-1:] in ("'", '"') and len(raw) > 1:
            return raw[max(raw.rfind(raw[-1], 0, len(raw) - 1), 0) + 1:-1]
        if ":" in bare.lstrip(" \t:").replace("::", "..") and f.ext in (".rs", ".py", ".ts", ".tsx", ".mts", ".cts", ".kt", ".kts", ".swift", ".scala"):
            bare = bare.lstrip(" \t:").replace("::", "..").partition(":")[0]
        if f.ext == ".go" and bare.lstrip(_SPACE).startswith(("var ", "const ")):
            return (_words(bare)[1:2] or [("", 0, 0)])[0][0]
        if bare.endswith("]") and "[" in bare:
            inside = _words(raw[raw.rfind("[") + 1:])
            if inside and not inside[0][0].isdigit() and raw[raw.rfind("[") + 1:raw.rfind("[") + 2] in (":", "'", '"'):
                return inside[0][0]
            bare = bare[:bare.rfind("[")]
        return ([w for w, _, _ in _words(bare)] or [""])[-1].lstrip("$")

    # -- following a name ----------------------------------------------------------------------------------------------
    def reads(self, path: str, name: str, function: bool, keys: tuple[str, ...]) -> list[int]:
        """The places of this file where the name gives its value: where the expression it is in begins."""
        f = self.file(path)
        out: list[int] = []
        for at in [*f.places(name), *f.places("$" + name)] if f else ():
            end = at + len(name) + (f.bare[at] == "$" and name[:1] != "$")
            line = f.span(f.line_of(at))
            if line[1] - line[0] > _LONGEST_LINE or self.defined(f, at):
                continue
            rest = f.bare[end:end + 60].lstrip(" \t")
            if function:
                if not rest.startswith("("):
                    continue
                opener = f.bare.find("(", end)
                rest = f.bare[f.closer(opener) + 1:f.closer(opener) + 61].lstrip(" \t")
                if rest.startswith("{") or rest.startswith("\n{"):
                    continue                                                    # its definition in C
            elif rest.startswith("("):
                continue
            if rest.startswith(("==", "!=")) or rest.startswith(("=", ":=", "+=")) and not rest.startswith("=>") or rest.startswith(("in ", "[] =", "[]=")):
                continue
            if rest.startswith("["):
                inside = f.text[end:f.closer(f.bare.find("[", end))]
                word = [w for w, _, _ in _words(inside)][:1]
                if ("'" in inside or '"' in inside or ":" in inside) and word and keys and word[0] not in keys:
                    continue
            for mark in (".", "?.", "->", "&."):
                if rest.startswith(mark) and not rest.startswith(".."):
                    member = (_words(rest[len(mark):]) or [("", 0, 0)])[0][0]
                    if member not in keys and member.lower() not in _KEEPS:
                        break
            else:
                begins = at
                while begins and (f.bare[begins - 1] in _WORD or f.bare[begins - 1] in ".:" and f.bare[begins - 2:begins] != ": "
                                  or f.bare[begins - 1] == ">" and f.bare[begins - 2:begins - 1] == "-" or f.bare[begins - 1:begins + 1] == "->"):
                    begins -= 1
                while begins < at and f.bare[begins] not in _WORD:
                    begins += 1
                out.append(begins)
        return out

    def arrives(self, path: str, at: int, kind: str) -> tuple[str, int, str] | None:
        """What takes the list this place is in, or None: the file, the place there and the last name on the way."""
        f = self.file(path)
        around = f.string_at(at)
        begins = around[0] if around else at
        opener = f.opener(begins)
        key = (path, opener if opener >= 0 and f.bare[opener] in "[({" and f.line_of(opener) != 0 and not around else begins, kind)
        if key in self.known:
            return self.known[key]
        after = f.next_char(around[1] if around else at)
        if around and after == ":" and f.bare[opener:opener + 1] == "{":
            return None                                                         # { 'curve25519-sha256': Curve }
        waits = [_Value(path, begins, (), ())]
        seen: set[tuple] = set()
        found: tuple[str, int, str] | None = None
        for _ in range(_HOPS):
            nexts: list[_Value] = []
            for v in waits:
                taken, given = self.climb(v, kind)
                if taken:
                    found = v.path, v.at, (*v.names, "")[0]
                    break
                for name, function, abroad, to in given:
                    if not name or set(_parts(name)) & _REFUSES or (to.path, name, function, to.within) in seen:
                        continue
                    seen.add((to.path, name, function, to.within))
                    e = pathname.suffix(to.path).lower()
                    others = [p for p in self.with_word(name, _LANGUAGE.get(e, e)) if p != to.path] if abroad and len(name) > 4 else []
                    for p in (to.path, *others):
                        places = [a for a in self.reads(p, name, function, to.keys) if not to.within or to.within[0] <= a < to.within[1]]
                        nexts += [_Value(p, place, to.keys, to.names) for place in places]
                    if kind == "ssh" and nexts and (reader := self.own_default(to, nexts)):
                        found = reader.path, reader.at, (*to.names, "")[0]
                        break
                if found:
                    break
            if found or not nexts:
                break
            waits = nexts[:200]
        self.known[key] = found
        return found

    def own_default(self, to: _Value, readers: list[_Value]) -> _Value | None:
        """The program's own handshake: the names say that it is a default and what of, and the code reads it."""
        said = {w for name in (*to.names, *to.keys) for w in _parts(name)}
        flat = {_flat(name) for name in (*to.names, *to.keys)}
        if said & _REFUSES or not said & _DEFAULT or not (said & _HANDSHAKE or any("hostkey" in n or "keyexchange" in n for n in flat)):
            return None
        reader = next((r for r in readers if self.takes_on(r)), None)
        return reader if reader and self.speaks_ssh() else None

    def takes_on(self, v: _Value) -> bool:
        """Whether the name is read there for its value, and not compared, printed or searched."""
        f = self.file(v.path)
        opener = f.opener(v.at)
        block = opener < 0 or f.bare[opener] == "{" and not self.literal(f, opener)
        head = f.bare[self.back(f, v.at, block):v.at]
        if block and not ("=" in head and "==" not in head or head.split()[-1:] == ["return"]):
            return False
        while opener >= 0 and f.bare[opener] in "([":
            if set(_parts(self.callee(f, opener)[0])) & (_LOOKS | _REFUSES):
                return False
            opener = f.opener(opener)
        return True


def label(evidence: dict[str, list[dict[str, Any]]], files_read: list[str], lines_of: Callable[[str], list[str] | None]) -> tuple[set[str], Where]:
    """Make a use of each row that stands in a list handed on as a default; the algorithms it did so for, and what takes each list."""
    flow = _Flow(files_read, lines_of)
    out: set[str] = set()
    where: Where = {}
    for row in evidence.get("source_code") or ():
        path, line, family = str(row.get("path")), row.get("line"), str(row.get("algorithm") or "")
        asked = row.get("use") != "use"                                          # a constant of an operation: only what takes it
        if not asked and row.get("use_reason") != "constant_of_an_operation" or row.get("evidence_kind") in ("comment", "ban") or row.get("banned") or row.get("build_state") == "off" \
                or row.get("in_test_code") or detectors.in_test_code(path) or not isinstance(line, int) or pathname.suffix(path).lower() not in _CODE:
            continue
        lines = lines_of(path)
        if lines is None or not 0 < line <= len(lines) or len(lines[line - 1]) > _LONGEST_LINE:
            continue
        if not any(_kind(token) for token, _ in _tokens(lines[line - 1])):
            continue
        f = flow.file(path)
        start, end = f.span(line - 1)
        for token, at in _tokens(f.code[start:end]):
            kind = _kind(token)
            if kind and any(s in token.lower() for s in _SPELLED.get(family, ("",))) and (taken := flow.arrives(path, start + at, kind)):
                if asked:
                    row["use"], row["use_reason"] = "use", REASON
                    out.add(family)
                there = flow.file(taken[0])
                where[path, line, family] = taken[0], there.line_of(taken[1]), taken[2]
                break
    return out, where


def is_ready_too(families: set[str], findings: list[dict[str, Any]], set_aside: set[str]) -> None:
    """A family set aside because its rows only name it (`available_not_ready`) is counted where its list is handed on."""
    for finding in findings:
        if finding["algorithm_family"] in families and finding.pop("available_not_ready", None):
            set_aside.discard(finding["algorithm_family"])
