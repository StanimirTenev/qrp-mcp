"""PROTOTYPE A (branch shum-a): hashes, MACs, ciphers, key derivation and password functions, each
place proven. Off by default (`--symmetric`); see nosht/2-PROEKTI.md, design 2.

A row needs two proofs: the name resolves through the file's own imports to a library name of the
closed table (data/symuse.json; in C a library name inside a function body), and it stands where a
program computes or selects: called, assigned, listed, passed. An import, a type, a comparison, a
size constant, a comment or a name in a sentence makes none. The digest inside an HMAC or a key
derivation is a parameter of that row. In a configuration file: a key that asks for an algorithm,
and a value that is wholly the name of one. Beside these: the hash functions of
SQL inside a string or a .sql file, and the registered SSH names quoted whole in a list or a table.

The section stands outside `findings`, the fingerprint and every gate, as `randomness` does.
Python is read by `ast`; the other languages by one lexer that blanks comments and strings.
"""

from __future__ import annotations

import ast
import json
import re
from functools import cache
from pathlib import Path
from typing import Any

from . import detectors, pathname

_SUFFIX = {s: lang for lang, ss in {
    "Python": ".py .pyi", "Go": ".go", "Java": ".java .kt .kts .groovy .scala",
    "JS": ".js .mjs .cjs .jsx .ts .tsx .mts .cts", "C#": ".cs", "Rust": ".rs",
    "SQL": ".sql", "C": ".c .h .cc .cpp .cxx .hh .hpp .m .mm",
    "config": ".yml .yaml .toml .ini .conf .cfg .properties .env .json .config .cnf",
}.items() for s in ss.split()}
# Languages with cryptography libraries and no table here: named in the result, never silent.
_NO_TABLE = {".php": "PHP", ".rb": "Ruby", ".swift": "Swift", ".vb": "Visual Basic", ".pl": "Perl",
             ".dart": "Dart", ".ex": "Elixir", ".lua": "Lua", ".sh": "shell", ".ps1": "PowerShell"}


# --- One algorithm from one whole name: "aes-256-gcm", "HmacSHA256", "AES/CBC/PKCS5Padding" ------

_HASH = (r"md[245]|sha1|sha|sha2?(?:512)?(?:224|256)|sha2?(?:384|512)|sha3(?:224|256|384|512)|"
         r"shake(?:128|256)|keccak(?:256|512)?|ripemd160|rmd160|blake2[bs]\d*|blake3|sm3|whirlpool")
_MODE = r"ecb|cbc|ctr|gcm|gcmsiv|ccm\d*|cfb\d*|ofb\d*|xts|ocb|siv|kw|wrap"
_CIPHERS = (("AES", r"aes|rijndael"), ("3DES", r"3des|desede3?|tripledes|des3"), ("DES", "des"),
            ("RC4", "rc4|arcfour|arc4"), ("RC2", "rc2"), ("Blowfish", "blowfish|bf"),
            ("Camellia", "camellia"), ("CAST5", "cast5|cast128"), ("IDEA", "idea"),
            ("SEED", "seed"), ("ARIA", "aria"), ("SM4", "sm4"), ("Twofish", "twofish"),
            ("Serpent", "serpent"), ("Salsa20", "x?salsa20"))
_CIPHER = re.compile("(?:" + "|".join(rf"(?P<c{i}>{rx})" for i, (_, rx) in enumerate(_CIPHERS))
                     + rf")(?P<b1>128|192|256)?(?:ede3?)?(?P<mode>{_MODE})?(?P<b2>128|192|256)?"
                     r"(?:nopadding|pkcs[57](?:padding)?|noiv)?")
_KDF = {"pbkdf2": "PBKDF2", "hkdf": "HKDF", "scrypt": "scrypt", "bcrypt": "bcrypt",
        "argon2": "Argon2", "argon2id": "Argon2", "argon2i": "Argon2", "argon2d": "Argon2"}
# What a library adds to the algorithm in its own names.
_TAIL = re.compile(r"(?:hex|managed|cryptoserviceprovider|cng|digest|engine|legacysha1)$")


def _hash_name(s: str) -> str:
    if s in ("sha", "sha1"):
        return "SHA1"                       # the names of the families the scanner has already
    if s.startswith("sha3") and len(s) == 7:
        return "SHA3-" + s[4:]
    m = re.fullmatch(r"sha2?(512)?(224|256|384|512)", s)
    if m:
        return "SHA-" + (f"512/{m[2]}" if m[1] else m[2])
    m = re.fullmatch(r"(blake2[bs])\d*", s)
    if m:
        return "BLAKE2" + m[1][-1]
    return {"ripemd160": "RIPEMD-160", "rmd160": "RIPEMD-160", "whirlpool": "Whirlpool",
            }.get(s, "Keccak" if s.startswith("keccak") else s.upper())


@cache
def named(text: str) -> dict[str, str] | None:
    """The algorithm a whole name says, or None. A public-key name is None: not this section's."""
    s = re.sub(r"@(?:openssh\.com|libssh\.org)$|[-_/ .]|\(\)", "", text.lower())
    for t in (s, _TAIL.sub("", s)):
        if re.fullmatch(_HASH, t):
            return {"algorithm": _hash_name(t)}
        m = (re.fullmatch(rf"hmac(?:with)?({_HASH})?(?:etm|96)*", t)
             or re.fullmatch(rf"({_HASH})hmac", t))
        if m:
            return {"algorithm": "HMAC", **({"digest": _hash_name(m[1])} if m[1] else {})}
        m = re.fullmatch(rf"({'|'.join(_KDF)})(?:(?:with)?(?:hmac)?({_HASH}))?", t)
        if m:
            return {"algorithm": _KDF[m[1]], **({"digest": _hash_name(m[2])} if m[2] else {})}
        if re.fullmatch(r"x?chacha20(?:ietf)?poly1305(?:ietf)?", t):
            return {"algorithm": "ChaCha20-Poly1305"}
        if t in ("chacha20", "xchacha20", "poly1305"):
            return {"algorithm": "Poly1305" if t == "poly1305" else "ChaCha20"}
        m = _CIPHER.fullmatch(t)
        if m:
            i = next(i for i in range(len(_CIPHERS)) if m[f"c{i}"])
            return {"algorithm": _CIPHERS[i][0],
                    **({"mode": m["mode"]} if m["mode"] else {}),
                    **({"bits": m["b1"] or m["b2"]} if m["b1"] or m["b2"] else {})}
    return None


def kind(algorithm: str) -> str:
    if algorithm in ("HMAC", "CMAC", "Poly1305"):
        return "mac"
    if algorithm in ("bcrypt", "Argon2", "scrypt"):
        return "password"
    if algorithm in ("PBKDF2", "HKDF", "bcrypt-pbkdf"):
        return "kdf"
    if algorithm.startswith(("SHA", "MD", "BLAKE", "RIPEMD", "Keccak", "SM3", "Whirl")):
        return "hash"
    return "cipher"


# --- The table ------------------------------------------------------------------------------------

@cache
def _table() -> dict[str, list[tuple[re.Pattern[str], str]]]:
    raw = json.loads((Path(__file__).parent / "data" / "symuse.json").read_text(encoding="utf-8"))
    return {lang: [(re.compile("(?:" + key.replace(".", r"\.").replace("(|", "(?:|")
                               .replace("{}", r"(?P<alg>\w+?)") + ")"), value)
                   for key, value in names.items()]
            for lang, names in raw.items() if lang != "about"}


@cache
def _look(lang: str, name: str) -> tuple[dict[str, str] | None, bool, bool] | None:
    """(algorithm or None, named by the arguments, only where constructed) for a resolved name."""
    for rx, value in _table()[lang]:
        m = rx.fullmatch(name)
        if not m:
            continue
        if value == "@":
            return None, True, False
        only = value.startswith("constructor ")
        value = value.removeprefix("constructor ")
        if "{}" in value:
            # `(MD5|SHA1)`, without a {} in the key, is itself the name.
            part = m.groupdict().get("alg") or m[1]
            found = named(value.replace("{}", part))
            if not found:
                continue
        else:
            found = named(value) or {"algorithm": value}
        return found, False, only
    return None


# --- Reading one file -----------------------------------------------------------------------------

_BLANK = {
    "Python": r"#[^\n]*|\"\"\".*?\"\"\"|'''.*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'",
    "Rust": r"//[^\n]*|/\*.*?\*/|r#\".*?\"#|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\\n])'",
    "C#": r"//[^\n]*|/\*.*?\*/|@\"(?:[^\"]|\"\")*\"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])+'",
    "JS": r"//[^\n]*|/\*.*?\*/|`(?:\\.|[^`\\])*`|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'",
    "Go": r"//[^\n]*|/\*.*?\*/|`[^`]*`|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])+'",
}
_BLANK["Java"] = r'"""' + r".*?" + r'"""|' + _BLANK["C#"].replace('@\\"(?:[^\\"]|\\"\\")*\\"|', "")
_BLANK["C"] = _BLANK["C#"].replace('@\\"(?:[^\\"]|\\"\\")*\\"|', "")
_BLANK = {k: re.compile(v, re.S) for k, v in _BLANK.items()}
_KEEP_LINES = re.compile(r"[^\n]")
_WORD_STRING = re.compile(r"[\"'`]([A-Za-z0-9][\w./@ -]{1,40})[\"'`]")
_IDENT = re.compile(r"[A-Za-z_]\w*")


def _clean(text: str, lang: str) -> str:
    """The text with comments and the insides of strings blanked: same length, same lines."""
    def blank(m: re.Match[str]) -> str:
        s = m[0]
        if s.startswith(("//", "/*", "#")):
            return _KEEP_LINES.sub(" ", s)
        return s[0] + _KEEP_LINES.sub(" ", s[1:-1]) + s[-1]
    return _BLANK[lang].sub(blank, text)


def _call_end(code: str, at: int, limit: int = 1500) -> int:
    """The end of the bracket that opens at `at` (its own closing bracket, or the limit)."""
    depth = 0
    for i in range(at, min(len(code), at + limit)):
        if code[i] in "([{":
            depth += 1
        elif code[i] in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
    return min(len(code), at + limit)


_VALUE = re.compile(r"[\"'`]([\w./@-]{2,40})[\"'`]")
_GIVEN = re.compile(r"\b([A-Za-z_]\w*)\s*(?::\s*&?(?:'static\s+)?[\w.<>]+\s*)?(?::=|=(?!=)|:)\s*$")
_DEFINED = re.compile(r"#[ \t]*define[ \t]+(\w+)[ \t]+$")


def _constants(text: str, lang: str) -> dict[str, set[str]]:
    """The names given a string that is wholly an algorithm's name."""
    out: dict[str, set[str]] = {}
    for m in _VALUE.finditer(text):
        if named(m[1]):
            to = (_DEFINED if lang == "C" else _GIVEN).search(text[max(0, m.start() - 80):m.start()])
            if to:
                out.setdefault(to[1], set()).add(m[1])
    return out


def _from_arguments(raw: str, constants: dict[str, set[str]]) -> dict[str, str] | None | list[str]:
    """What the arguments name: an algorithm; else the identifiers that may hold it."""
    if re.search(r"[\"'`](?:RSA|EC|ECDSA|ECDH|Ed25519|X25519|DSA|DH)", raw):
        return None                                  # a public-key name: the other rules' work
    said = [{**f, "named": m[1]} for m in _WORD_STRING.finditer(raw) for f in [named(m[1])] if f]
    if said:                                         # {name: "HMAC", hash: "SHA-256"} is an HMAC
        first = next((f for f in said if kind(f["algorithm"]) in ("mac", "kdf")), said[0])
        digest = next((f["algorithm"] for f in said if kind(f["algorithm"]) == "hash"), None)
        if first is not said[0] or kind(first["algorithm"]) in ("mac", "kdf"):
            return {**({"digest": digest} if digest else {}), **first}
        return first
    names = [m[0] for m in _IDENT.finditer(_WORD_STRING.sub(" ", raw))]
    for name in names:
        values = constants.get(name) or set()
        if len(values) == 1:
            value = next(iter(values))
            return {**named(value), "named": value}
    return names


# A file without one of these words can hold no name of the table: not read further.
_HINT = {lang: re.compile(rx) for lang, rx in {
    "Python": r"hashlib|hmac|cryptography|Crypto|nacl|blake3|bcrypt|passlib|argon2|scrypt",
    "Go": r"\"(?:crypto|golang\.org/x/crypto)[/\"]",
    "Java": r"java\.security|javax\.crypto|codec\.digest|common\.hash|bouncycastle|jbcrypt|security\.crypto",
    "JS": r"[cC]rypt|argon2|md5|sha1|sha256|subtle|@noble",
    "C#": r"Cryptography|BCrypt|BouncyCastle",
    "Rust": r"md5|md_5|sha\d|blake|ripemd|hmac|aes|chacha|des::|blowfish|rc4|salsa|kdf|scrypt|bcrypt|argon2"
            r"|ring::|aws_lc_rs|openssl",
    "C": r"EVP_|HMAC|CMAC|PBKDF2|_Init|MD5|SHA\d|_set_\w+_key|RC4|mbedtls_|MBEDTLS_|PSA_ALG_|GCRY_|BCRYPT_"
         r"|CALG_|CC_|crypto_|bcrypt_pbkdf",
}.items()}


# Local name -> the name it was imported from, by language.
def _imports(lang: str, text: str, code: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if lang == "Go":
        for block in re.finditer(r"^import\s*(?:\(([^)]*)\)|([^\n(]+))", text, re.M):
            for m in re.finditer(r"(?:^|\n)\s*(?:([\w.]+)\s+)?\"([\w./-]+)\"",
                                 block[1] or block[2]):
                out[m[1] or re.sub(r"/v\d+$", "", m[2]).rsplit("/", 1)[-1]] = m[2]
    elif lang == "JS":
        for m in re.finditer(r"\bimport\s+([^;'\"]+?)\s+from\s*['\"]([^'\"\n]+)['\"]|"
                             r"\b(?:const|let|var)\s+([\w$]+|\{[^}]*\})\s*=\s*(?:\w+\()?"
                             r"require\(\s*['\"]([^'\"\n]+)['\"]", text):
            what, module = m[1] or m[3], (m[2] or m[4]).removeprefix("node:")
            braces = re.search(r"\{([^}]*)\}", what)
            for part in (braces[1].split(",") if braces else ()):
                names = re.split(r"\s+as\s+|\s*:\s*", part.strip())
                if names[0]:
                    out[names[-1]] = f"{module}.{names[0]}"
            m2 = re.match(r"(?:\*\s+as\s+)?([\w$]+)", what)
            if m2 and m2[1] != "type":
                out[m2[1]] = module
        out.setdefault("crypto", "crypto")           # the global Web Crypto object
        out.setdefault("subtle", "crypto.subtle")
        out.setdefault("CryptoJS", "crypto-js")
    elif lang in ("Java", "C#"):
        word = r"import(?:\s+static)?" if lang == "Java" else r"(?:global\s+)?using"
        for m in re.finditer(rf"^\s*{word}\s+(?:(\w+)\s*=\s*)?([\w.]+?)(\.\*)?\s*;?\s*$", code, re.M):
            if lang == "C#" and not m[1]:
                out.setdefault("*", "")
                out["*"] += m[2] + " "
            elif m[3]:
                out["*"] = out.get("*", "") + m[2] + " "
            else:
                out[m[1] or m[2].rsplit(".", 1)[-1]] = m[2]
    elif lang == "Rust":
        for m in re.finditer(r"\buse\s+([^;]+);", code):
            for local, path in _rust_use(m[1]):           # the line itself is no use: _others
                out[local] = path
        for crate in ("sha1", "sha2", "sha3", "md5", "hmac", "blake3", "ring", "openssl", "bcrypt",
                      "argon2", "pbkdf2", "aes_gcm", "chacha20poly1305"):
            if crate + "::" in code:
                out.setdefault(crate, crate)
    return out


def _rust_use(tree: str, prefix: str = "") -> list[tuple[str, str]]:
    tree = tree.strip()
    m = re.match(r"((?:\w+\s*::\s*)*)\{(.*)\}$", tree, re.S)
    if m:
        parts, depth, start = [], 0, 0
        for i, c in enumerate(m[2] + ","):
            depth += (c == "{") - (c == "}")
            if c == "," and depth == 0:
                parts.append((m[2] + ",")[start:i])
                start = i + 1
        base = prefix + re.sub(r"\s", "", m[1]).replace("::", ".")
        return [x for p in parts if p.strip() for x in _rust_use(p, base)]
    m = re.match(r"([\w:\s]+?)(?:\s+as\s+(\w+))?$", tree)
    if not m:
        return []
    path = prefix + re.sub(r"\s", "", m[1]).replace("::", ".")
    path = path.removesuffix(".self")
    return [(m[2] or path.rsplit(".", 1)[-1], path)]


@cache
def _star_classes(lang: str, package: str) -> frozenset[str]:
    """The classes of a package the table names, for `import p.*` and `using p`; "" = any."""
    out = set()
    for rx, _ in _table()[lang]:
        key = rx.pattern[3:-1].replace(r"\.", ".")
        if key.startswith(package + "."):
            first = key[len(package) + 1:]
            m = re.match(r"\((\w+(?:\|\w+)*)\)|(\w+)", first)
            out.update((m[1] or m[2]).split("|") if m and "alg" not in first.split(".")[0] else [""])
    return frozenset(out)


_NAME = {"C": re.compile(r"\b(?:EVP|HMAC|CMAC|PKCS5|mbedtls|MBEDTLS|PSA_ALG|GCRY|BCRYPT|CALG|CC|crypto|bcrypt|MD\d|SHA"
                         r"|AES|DES|RC\d|BF|CAST|Camellia|RIPEMD|BLAKE2|SM\d|WHIRLPOOL)\w*"),
         "Rust": re.compile(r"(?<![\w.])[A-Za-z_]\w*(?:\s*::\s*(?:<[^<>()]*(?:<[^<>()]*>)?[^<>()]*>\s*::\s*)?[A-Za-z_]\w*)*")}
_NAME_OTHER = re.compile(r"(?<![\w.$])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_]\w*)*")
_EQUAL_BEFORE = re.compile(r"[=!]=\s*(?:\(\w+\)\s*)?\(?\s*&?$")
_EQUAL_AFTER = re.compile(r"\s*(?:\(\s*\))?\s*[=!]=")
_NOT_AFTER = re.compile(r"(?:\bcase|\binstanceof|\bis(?:\s+not)?|\btypeof|\bfunc|\bfunction|\bdef|\bfn"
                        r"|\bclass|EVP_MD_(?:get_)?(?:size|nid|type|name|block_size)\s*\(|\bnameof\s*\(|\btypeof\s*\()\s*\(?\s*&?$")
_NOT_BEFORE = re.compile(r"\s*(?:\(\s*\))?\s*(?:\.\s*(?:digest_size|block_size|Size|BlockSize|"
                         r"output_len|Available|HashFunc|name|Name)\b)")


_PUBLIC_KEY_CALL = re.compile(r"\b(Sign(?:PKCS1v15|PSS|Data|Hash|ASN1)|Verify(?:PKCS1v15|PSS|Data|Hash)|"
                              r"(?:Encrypt|Decrypt)OAEP|EVP_Digest(?:Sign|Verify)Init)\([^()]*$")


def _resolved(lang: str, name: str, imports: dict[str, str]) -> list[str]:
    head, dot, rest = name.partition(".")
    if lang == "C":
        return [name]
    if head in imports:
        q = imports[head] + dot + rest
        if lang == "JS":
            q = re.sub(r"^(crypto)\.webcrypto\b", r"\1", q).replace(".default.", ".")
        return [q]
    if lang == "JS" and head in ("window", "globalThis", "self", "global"):
        return [rest]
    out = [p + "." + name for p in imports.get("*", "").split()
           if _star_classes(lang, p) & {head, ""}]
    return out + ([name] if lang in ("Java", "C#") and "." in rest else [])


def _others(lang: str, text: str, constants: dict[str, set[str]]) -> tuple[list[dict], list[dict]]:
    """Every language but Python: names of the table in the blanked text, in a using position."""
    code = _clean(text, lang)
    imports = _imports(lang, text, code)
    depth_at = _c_depth(code) if lang == "C" else None
    alias: dict[str, str] = {}
    if lang == "Rust":                               # type HmacSha256 = Hmac<Sha256>;
        alias = {m[1]: m[2] for m in re.finditer(r"\btype\s+(\w+)\s*=\s*([^;]+);", code)}
    hits: list[dict[str, Any]] = []
    open_: list[dict[str, Any]] = []
    modules = {v for v in imports.values()}
    if lang == "Rust":
        code = re.sub(r"\buse\s+[^;]+;", lambda m: _KEEP_LINES.sub(" ", m[0]), code)
    if lang not in ("C", "JS") and not modules:
        return [], []
    for m in _NAME.get(lang, _NAME_OTHER).finditer(code):
        name = m[0]
        if lang == "Rust":
            head = re.match(r"\w+", name)[0]
            name = alias.get(head, head) + name[len(head):]
            name = re.sub(r"\s", "", re.sub(r"(?:::)?<.*?>+", "", name, flags=re.S)).replace("::", ".")
        elif lang != "C":
            name = re.sub(r"[\s?]", "", name)
        found = None
        for q in _resolved(lang, name, imports):
            found = _look(lang, q)
            if found:
                break
        if not found:
            continue
        algorithm, by_argument, constructed = found
        end = m.end()
        called = re.match(r"\s*(?:::)?\s*(?:<[^()<>]*(?:<[^()<>]*>)?>)?\s*\(", code[end:end + 200])
        before = code[max(0, m.start() - 60):m.start()]
        if lang == "C" and not depth_at(m.start()):
            continue
        after = _call_end(code, end + called.end() - 1) if called else end
        if _NOT_AFTER.search(before) or _NOT_BEFORE.match(code, after):
            continue
        # `md == EVP_sha256()` asks which one it is; `x === hash('sha256', y)` computes.
        if (not called or lang == "C") and (_EQUAL_BEFORE.search(before)
                                            or _EQUAL_AFTER.match(code, after)):
            continue
        new = bool(re.search(r"\bnew\s*$", before))
        # A class is a use where it is constructed; its bare name is a type.
        last = name.rsplit(".", 1)[-1]
        if lang in ("Java", "C#") and (constructed or not called) and not (new and called):
            if constructed or not re.search(r"HashAlgorithmName", name):
                continue
        # A callable is a use where it is called or handed on, never where a type may stand.
        if by_argument and not called:
            continue
        if lang == "C" and not called and re.match(r"(?:HMAC|\w+_Init)", name):
            continue
        stop = after
        row: dict[str, Any] = {"at": m.start(), "stop": stop, "symbol": q,
                               "how": "call" if called else "selected"}
        if by_argument:
            said = _from_arguments(text[end:stop], constants)
            if not isinstance(said, dict):
                if said:
                    open_.append({**row, "names": said})
                continue
            row.update(said)
        else:
            row.update(algorithm)
        # Generic arguments and the arguments hold the digest: Hmac::<Sha256>::new(...).
        if kind(row["algorithm"]) in ("mac", "kdf", "password") and "digest" not in row:
            said = _from_arguments(text[end:stop], constants)
            generic = re.search(r"<\s*(?:[\w:]*::)?(\w+)\s*[<>,]",
                                m[0] + "".join(alias.get(w, "") for w in _IDENT.findall(m[0])))
            for d in (said if isinstance(said, dict) else None,
                      named(generic[1]) if generic else None):
                if d and kind(d["algorithm"]) == "hash":
                    row["digest"] = d["algorithm"]
        row["last"] = last
        to = _PUBLIC_KEY_CALL.search(before)
        if to and kind(row["algorithm"]) == "hash":
            row["role"] = ("padding of a public-key operation" if to[1].endswith("OAEP")
                           else "signature")
            row["role_basis"] = f"passed to {to[1]}()"
        hits.append(row)
    return _absorb(hits), open_


def _absorb(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The digest handed to a MAC or a key derivation is its parameter, not a row; a hash that is
    itself computed there (`hmac.New(sha256.New, sha256.Sum256(k))`) stays one."""
    parents = [h for h in hits if kind(h["algorithm"]) in ("mac", "kdf")]
    out = []
    for h in hits:
        inside = [p for p in parents if p is not h and p["at"] < h["at"] < p["stop"]]
        if inside and kind(h["algorithm"]) == "hash" and not h.get("computes") \
                and not re.match(r"Sum|HashData|digest$|compute|getInstance", h.get("last", "")):
            inside[-1].setdefault("digest", h["algorithm"])
            continue
        out.append(h)
    return out


def _c_depth(code: str):
    """Whether a place is inside a function body: brace depth above 0, preprocessor lines out
    (with their continuations). `extern "C" {` and `namespace x {` open no body."""
    code = re.sub(r"\b(?:extern\s*\"[^\"]*\"|namespace(?:\s+[\w:]+)?)\s*\{", lambda m: " " * len(m[0]), code)
    pre = [(m.start(), m.end()) for m in re.finditer(r"^[ \t]*#(?:\\\n|[^\n])*", code, re.M)]
    depth, inside, i, spans, start = 0, 0, 0, [], 0
    for m in re.finditer(r"[{}]", code):
        while inside < len(pre) and pre[inside][1] <= m.start():
            inside += 1
        if inside < len(pre) and pre[inside][0] <= m.start():
            continue
        if m[0] == "{":
            depth += 1
            start = m.start() if depth == 1 else start
        elif depth:
            depth -= 1
            if not depth:
                spans.append((start, m.start()))
    if depth:
        spans.append((start, len(code)))

    def body(at: int) -> bool:
        return any(a < at < b for a, b in spans) and not any(a <= at < b for a, b in pre)
    return body


def _python(text: str, constants: dict[str, set[str]]) -> tuple[list[dict], list[dict]]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return [], []
    imports: dict[str, str] = {}
    parent: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
        if isinstance(node, ast.Import):
            for a in node.names:
                imports[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                imports[a.asname or a.name] = f"{node.module}.{a.name}"
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))

    def dotted(node: ast.AST) -> str | None:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name) and node.id in imports:
            return ".".join([imports[node.id], *parts[::-1]])
        return None

    hits, open_ = [], []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Name, ast.Attribute)) or not isinstance(node.ctx, ast.Load):
            continue
        q = dotted(node)
        found = q and _look("Python", q)
        if not found:
            continue
        up = parent[node]
        called = isinstance(up, ast.Call) and up.func is node
        if not called and _python_not_a_use(node, up, parent):
            continue
        if called and isinstance(parent[up], ast.Attribute) and parent[up].attr in (
                "digest_size", "block_size", "name"):
            continue
        whole = up if called else node
        algorithm, by_argument, _ = found
        # Lines, not columns: what stands before is needed only to order the rows of a call.
        row = {"at": starts[node.lineno - 1] + node.col_offset, "symbol": q, "line": node.lineno,
               "stop": starts[whole.end_lineno - 1] + whole.end_col_offset,
               "how": "call" if called else "selected",
               "computes": called and q.startswith("hashlib.")}
        arguments = (" , ".join(ast.unparse(a) for a in [*up.args, *(k.value for k in up.keywords)])
                     if called else "")
        if by_argument:
            said = _from_arguments(arguments, constants)
            if not isinstance(said, dict):
                if called and said:
                    open_.append({**row, "names": said})
                continue
            row.update(said)
        else:
            row.update(algorithm)
        if called and kind(row["algorithm"]) in ("mac", "kdf") and "digest" not in row:
            said = _from_arguments(arguments, constants)
            if isinstance(said, dict) and kind(said["algorithm"]) == "hash":
                row["digest"] = said["algorithm"]
        if called and any(k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant)
                          and k.value.value is False for k in up.keywords):
            row["role"], row["role_basis"] = "not security", "usedforsecurity=False"
        outer = up if not called else parent[up]
        if isinstance(outer, ast.keyword):               # sign(algorithm=hashes.SHA256())
            outer = parent[outer]
        if isinstance(outer, ast.Call):
            to = outer.func.attr if isinstance(outer.func, ast.Attribute) else getattr(
                outer.func, "id", "")
            if to in ("sign", "verify", "ECDSA", "PSS", "PKCS1v15"):
                row.setdefault("role", "signature")
                row.setdefault("role_basis", f"passed to {to}()")
            elif to in ("OAEP", "MGF1"):
                row.setdefault("role", "padding of a public-key operation")
                row.setdefault("role_basis", f"passed to {to}()")
        hits.append(row)
    hits.sort(key=lambda h: h["at"])
    return _absorb(hits), open_


def _python_not_a_use(node: ast.AST, up: ast.AST, parent: dict[ast.AST, ast.AST]) -> bool:
    """An attribute of it, a comparison, an annotation, a base class, isinstance()."""
    if isinstance(up, (ast.Attribute, ast.Compare, ast.ClassDef, ast.Subscript, ast.Expr, ast.arg,
                       ast.FunctionDef, ast.AsyncFunctionDef, ast.BinOp, ast.ExceptHandler)):
        return True
    if isinstance(up, ast.AnnAssign) and up.annotation is node:
        return True
    call = parent.get(up) if isinstance(up, ast.Tuple) else up
    return isinstance(call, ast.Call) and isinstance(call.func, ast.Name) \
        and call.func.id in ("isinstance", "issubclass", "hasattr", "cast")


# A key of a configuration that asks for an algorithm, and a value that is wholly one (or a list).
_SETTING = re.compile(r"^\s*(?:-\s+)?[\"']?([\w.-]*?(?:ciphers?|macs?|digest|hash|algorithms?|algo|prf|kdf"
                      r"|encryption|hashing|encoder))[\"']?\s*[:=\s]\s*[\"']?([\w@.,/+ -]{2,300}?)[\"']?"
                      r"\s*[,;]?\s*(?:[#;].*)?$", re.I)
_NOT_CONFIG = re.compile(r"(?:^|/)(?:package-lock|yarn|composer|poetry|cargo|pnpm-lock|[\w.-]*\.lock)", re.I)


def _config(text: str) -> list[dict[str, Any]]:
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 400:
            continue
        m = _SETTING.match(line)
        if not m:
            continue
        values = [v.strip(" +^-") for v in re.split(r"[,:]", m[2]) if v.strip()]
        found = [(v, named(v)) for v in values]
        if found and all(f for _, f in found):
            for value, f in found:
                rows.append({"line": number, "symbol": f"setting {m[1]}", "how": "configured",
                             "named": value, **f})
    return rows


# SQL, in a string of any language or a .sql file: the functions of PostgreSQL, pgcrypto and MySQL.
_SQL = re.compile(r"\b(?:select\s|insert\s+into\s|update\s+\S+\s+set\s|delete\s+from\s|on\s+conflict\s|"
                  r"(?:create|alter)\s+(?:unique\s+)?(?:table|index|function|view)\s|where\s)", re.I)
_SQL_CALL = re.compile(r"(?<![\w.])(?:(?P<f>md5|sha1|sha224|sha256|sha384|sha512|aes(?=_(?:en|de)crypt))"
                       r"(?:_encrypt|_decrypt)?\s*\((?!\s*\))|(?:digest|hmac)\s*\([^;]{1,200}?,\s*'(?P<d>\w+)'\s*\)"
                       r"|gen_salt\s*\(\s*'(?P<s>bf|md5)')", re.I)


def _sql(text: str, lang: str) -> list[dict[str, Any]]:
    if not _SQL_CALL.search(text):
        return []
    if lang == "SQL":
        spans = [(0, len(text))]
        text = re.sub(r"--[^\n]*|/\*.*?\*/", lambda m: _KEEP_LINES.sub(" ", m[0]), text, flags=re.S)
    else:
        spans = [m.span() for m in _BLANK[lang].finditer(text)
                 if not m[0].startswith(("//", "/*", "#")) and _SQL.search(m[0])]
    rows = []
    for a, b in spans:
        for m in _SQL_CALL.finditer(text, a, b):
            word = m["f"] or m["d"] or ("bcrypt" if m["s"].lower() == "bf" else "MD5")
            found = named(word)
            if found and m[0].lower().startswith("hmac"):
                found = {"algorithm": "HMAC", "digest": found["algorithm"]}
            if found:
                rows.append({"at": m.start(), "how": "call", "symbol": "SQL " + re.match(
                    r"\w+", m[0])[0].lower(), **found})
    return rows


# The registered SSH names of ciphers and MACs, quoted whole, where a value stands.
_SSH_NAME = re.compile(r"[\"']((?:aes(?:128|192|256)|3des|blowfish|cast128|arcfour)(?:-cbc|-ctr|-gcm@openssh\.com|"
                       r"128|256)?|chacha20-poly1305@openssh\.com|hmac-(?:sha1|md5|sha2-256|sha2-512|ripemd160)"
                       r"(?:-96)?(?:-etm@openssh\.com)?)[\"']")
_COMPARED = re.compile(r"(?:[=!]=\s*(?:\w+\s*\(\s*)?|\bcase|\bin|\w*cmp\s*\([^)]*|\w*[aA]ssert\w*\W[^)]*|equals\s*\(|\.\w+\s*\()\s*$")


def _ssh_names(text: str, code: str) -> list[dict[str, Any]]:
    rows = []
    for m in _SSH_NAME.finditer(text):
        if "-" not in m[1] or code[m.start()] != text[m.start()]:     # a comment
            continue
        before, after = code[max(0, m.start() - 80):m.start()], code[m.end():m.end() + 20]
        if (re.search(r"(?:[=\[({,:]|=>)\s*$", before) and re.match(r"\s*[,\])}:;\n]", after)
                and not _COMPARED.search(before) and not re.match(r"\s*[=!]=", after)):
            rows.append({"at": m.start(), "how": "configured", "symbol": "registered SSH name",
                         "named": m[1], **named(m[1])})
    return rows


_REGISTERED = re.compile(r"\b(rsa-sha2-(?:256|512)|ecdsa-sha2-\w+|hmac-(?:sha1|sha2-\d+|md5)|"
                         r"(?:SHA\d+|MD5)with(?:RSA|ECDSA)\w*|(?:ecdh|diffie-hellman)[\w-]+)", re.I)


def _role(row: dict[str, Any], line: str) -> None:
    """From the API or a registered name on the line; never from a variable's name."""
    if "role" in row:
        return
    k = kind(row["algorithm"])
    if k != "hash":
        row["role"] = {"mac": "MAC", "cipher": "encryption", "kdf": "key derivation",
                       "password": "password or key derivation"}[k]
        row["role_basis"] = "the function called"
        return
    m = _REGISTERED.search(line)
    if m:
        name = m[1].lower()
        row["role"] = ("MAC" if name.startswith("hmac") else "key exchange"
                       if name.startswith(("ecdh", "diffie")) else "signature")
        row["role_basis"] = f"named {m[1]}"
    else:
        row["role"], row["role_basis"] = "not established", "the code does not say"


def section(files_read: list[str], root: Path) -> dict[str, Any]:
    """The `symmetric` section: one row per proven place (path, line, algorithm)."""
    rows: list[dict[str, Any]] = []
    waiting: list[tuple[str, dict[str, Any], list[str]]] = []
    everywhere: dict[str, set[str]] = {}
    not_read: dict[str, int] = {}

    def keep(path: str, row: dict[str, Any], lines: list[str]) -> None:
        text = lines[row["line"] - 1] if row["line"] <= len(lines) else ""
        _role(row, text)
        rows.append({"path": path, "line": row["line"], "kind": kind(row["algorithm"]),
                     **{k: row[k] for k in ("algorithm", "digest", "bits", "mode", "named", "symbol",
                                            "how", "role", "role_basis") if k in row},
                     **({"in_test_code": True} if detectors.in_test_code(path) else {})})

    for path in files_read:
        suffix = pathname.suffix(path).lower()
        name = path.rsplit("/", 1)[-1]
        lang = _SUFFIX.get(suffix) or ("config" if name.startswith(".env") or name in (
            "sshd_config", "ssh_config") else None)
        if lang is None:
            if suffix in _NO_TABLE:
                not_read[_NO_TABLE[suffix]] = not_read.get(_NO_TABLE[suffix], 0) + 1
            continue
        try:
            text = (root / path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.split("\n")
        if lang == "config":
            for row in () if _NOT_CONFIG.search(path) else _config(text):
                keep(path, row, lines)
            continue
        if lang == "SQL":
            for row in _sql(text, lang):
                keep(path, {**row, "line": text.count("\n", 0, row["at"]) + 1}, lines)
            continue
        constants = _constants(text, lang)
        for key, values in constants.items():
            everywhere.setdefault(key, set()).update(values)
        found, open_ = (([], []) if not _HINT[lang].search(text) else _python(text, constants)
                        if lang == "Python" else _others(lang, text, constants))
        found += _sql(text, lang)
        if _SSH_NAME.search(text):
            found += _ssh_names(text, _clean(text, lang))
        for row in [*found, *open_]:
            row.setdefault("line", text.count("\n", 0, row["at"]) + 1)
        for row in found:
            keep(path, row, lines)
        waiting += [(path, row, lines) for row in open_]
    # A constant of another file, where its name stands for one algorithm in the whole tree.
    unresolved = []
    for path, row, lines in waiting:
        value = next((v for n in row["names"] for v in [everywhere.get(n, set())]
                      if len(v) == 1 and len(n) > 3 and n.upper() == n), None)
        if value:
            value = next(iter(value))
            keep(path, {**row, **named(value), "named": value}, lines)
        else:
            unresolved.append({"path": path, "line": row["line"], "symbol": row["symbol"]})
    seen: dict[tuple, dict[str, Any]] = {}
    for row in rows:
        seen.setdefault((row["path"], row["line"], row["algorithm"]), row)
    rows = sorted(seen.values(), key=lambda r: (r["path"], r["line"], r["algorithm"]))
    return {"meaning": __doc__.split("\n\n")[1].replace("\n", " "), "count": len(rows),
            "places": rows,
            "algorithm_not_established": sorted(unresolved, key=lambda r: (r["path"], r["line"])),
            "not_read": {"languages_without_a_table": dict(sorted(not_read.items())),
                         "what": "a project's own wrapper functions (their body is read, their "
                                 "callers are not counted), an algorithm chosen at run time, "
                                 "libraries not in the table"}}
