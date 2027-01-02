"""A name of an algorithm handed to the operation that takes it.

`#define DIGEST EVP_sha1()` is no use, and `EVP_Digest(m, n, out, &len, DIGEST, NULL)` is one that names no
algorithm. The first line has a row; this module gives one to the second (`rows`), which says where the
value came from: a macro, a string constant, a function pointer, a field of a struct with one value, an
entry of an enum handed to `getInstance`. In the same file first; then a constant of another file, where
the tree defines the name once.

Only the operations of OPERATIONS are read, each from its library's own documentation as a function that
is given the algorithm (OpenSSL's EVP, HMAC, RSA_sign and the group setters; liboqs; Mbed TLS; wolfSSL; the
JCA's getInstance; PyJWT, ruby-jwt, jsonwebtoken, golang-jwt; hashlib, node:crypto). The name must stand
directly in the call's brackets: `EVP_DigestInit_ex(c, pick(DIGEST), NULL)` hands it to `pick`.

`label` then says of such rows that they are a use; and of a row that names the algorithm in the call
itself, where the general reading of `notuse` took a number or a class for a mention
(`EVP_get_digestbynid(NID_sha1)`, java-jwt's `Algorithm.ECDSA256(pub, priv)`, `wolfSSL_UseKeyShare(ssl, X)`).

No regular expression here: the Rust twin (crates/qrpscan/src/handed.rs) reads the same bytes.
"""

from __future__ import annotations

from typing import Any, Callable

from . import libcalls, notuse, pathname, plain
from .declared import _LONGEST_LINE, _File, folded, holds_name
from .certificates import PUBLIC_KEY_IN_CODE
from .unseen import REASON, _material, _C, _CODE, _LANGUAGE, _SPACE, _WORD, _enum, _flat, _table, _words

# language -> (the owner's name, or "" for any and for a plain function; the functions)
OPERATIONS: dict[str, tuple[tuple[str, frozenset[str]], ...]] = {
    "c": (("", frozenset("""
        EVP_get_digestbyname EVP_get_cipherbyname EVP_get_digestbynid EVP_get_cipherbynid EVP_MD_fetch EVP_CIPHER_fetch
        EVP_KDF_fetch EVP_MAC_fetch EVP_KEM_fetch EVP_SIGNATURE_fetch EVP_KEYEXCH_fetch EVP_KEYMGMT_fetch
        EVP_PKEY_CTX_new_id EVP_PKEY_CTX_new_from_name EVP_PKEY_Q_keygen EVP_PKEY_new_raw_private_key EVP_PKEY_new_raw_public_key
        EVP_Digest EVP_Q_digest EVP_DigestInit EVP_DigestInit_ex EVP_DigestInit_ex2 EVP_SignInit EVP_SignInit_ex EVP_VerifyInit
        EVP_VerifyInit_ex EVP_DigestSignInit EVP_DigestVerifyInit EVP_DigestSignInit_ex EVP_DigestVerifyInit_ex
        EVP_EncryptInit EVP_EncryptInit_ex EVP_EncryptInit_ex2 EVP_DecryptInit EVP_DecryptInit_ex EVP_DecryptInit_ex2
        EVP_CipherInit EVP_CipherInit_ex EVP_CipherInit_ex2 EVP_SealInit EVP_OpenInit EVP_BytesToKey PKCS5_PBKDF2_HMAC
        EVP_PKEY_CTX_set_signature_md EVP_PKEY_CTX_set_rsa_mgf1_md EVP_PKEY_CTX_set_rsa_oaep_md EVP_PKEY_CTX_set_hkdf_md
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid EC_KEY_new_by_curve_name EC_GROUP_new_by_curve_name
        HMAC HMAC_Init_ex RSA_sign RSA_verify X509_sign X509_REQ_sign X509_CRL_sign
        SSL_CTX_set1_groups SSL_CTX_set1_groups_list SSL_set1_groups SSL_set1_groups_list SSL_CTX_set1_curves SSL_CTX_set1_curves_list
        SSL_set1_curves SSL_set1_curves_list SSL_CTX_set1_sigalgs_list SSL_set1_sigalgs_list
        OQS_KEM_new OQS_SIG_new
        mbedtls_md_info_from_type mbedtls_md_info_from_string mbedtls_cipher_info_from_type mbedtls_cipher_info_from_string
        mbedtls_pk_info_from_type mbedtls_ecp_group_load mbedtls_pk_sign mbedtls_pk_verify mbedtls_rsa_pkcs1_sign
        mbedtls_rsa_pkcs1_verify mbedtls_pkcs5_pbkdf2_hmac_ext
        wolfSSL_UseKeyShare wolfSSL_UseSupportedCurve wolfSSL_CTX_UseSupportedCurve wolfSSL_CTX_set_groups wolfSSL_set_groups
        wolfSSL_CTX_set1_groups wolfSSL_set1_groups wolfSSL_CTX_set1_groups_list wolfSSL_set1_groups_list
        wolfSSL_CTX_set1_curves_list wolfSSL_set1_curves_list wolfSSL_CTX_set1_sigalgs_list wolfSSL_set1_sigalgs_list
        SSL_CTX_set1_group_ids SSL_set1_group_ids
        psa_set_key_algorithm psa_set_key_type psa_sign_message psa_verify_message psa_sign_hash psa_verify_hash
        psa_asymmetric_encrypt psa_asymmetric_decrypt psa_raw_key_agreement psa_key_derivation_key_agreement
        psa_hash_compute psa_hash_compare psa_hash_setup
        """.split())),),
    "java": (("", frozenset(("getInstance", "NamedParameterSpec"))),),
    ".py": (("jwt", frozenset(("encode", "decode"))), ("jws", frozenset(("sign", "verify"))), ("hashlib", frozenset(("new", "pbkdf2_hmac"))),
            ("hmac", frozenset(("new", "digest"))), ("oqs", frozenset(("KeyEncapsulation", "Signature")))),
    ".rb": (("JWT", frozenset(("encode", "decode"))), ("Digest", frozenset(("new",))), ("Cipher", frozenset(("new",))),
            ("HMAC", frozenset(("new", "digest", "hexdigest"))), ("PKey", frozenset(("generate_key",)))),
    ".rs": (("Header", frozenset(("new",))), ("Validation", frozenset(("new",)))),
    ".go": (("jwt", frozenset(("New", "NewWithClaims", "GetSigningMethod"))),),
    "js": (("jwt", frozenset(("sign", "verify"))),
           ("", frozenset(("createHash", "createHmac", "createSign", "createVerify", "createECDH", "createCipheriv", "createDecipheriv",
                           "generateKeyPairSync")))),
}
# A plain owner's name that means the library only where the file names it.
_NEEDS = {".rs": "jsonwebtoken"}
# The operations that take a list of groups, and so all that an array of them holds.
_TAKES_LIST = frozenset("""SSL_CTX_set1_groups SSL_set1_groups SSL_CTX_set1_group_ids SSL_set1_group_ids SSL_CTX_set1_curves SSL_set1_curves
wolfSSL_CTX_set_groups wolfSSL_set_groups wolfSSL_CTX_set1_groups wolfSSL_set1_groups""".split())
_NO_GROUP = ("RSA", "DSA")               # what such a list cannot hold
# java-jwt (com.auth0.jwt.algorithms.Algorithm): the static methods that make the signer and verifier.
_JAVA_JWT = {"RSA256": "RSA", "RSA384": "RSA", "RSA512": "RSA", "ECDSA256": "ECDSA", "ECDSA384": "ECDSA", "ECDSA512": "ECDSA"}
# A constant with such a word is a number about the algorithm, not its name.
_MEASURES = frozenset("len length size sizes bytes bits max min count num offset rounds iterations".split())
_JOSE = {"RSA": ("RS", "PS"), "ECDSA": ("ES",)}
# Calls that make a key, agree or hash, under names the general reading does not know for one: asked only of
# a row `libcalls` made (the receiver is the library's).
_CALLED = frozenset("""random random_from_rng diffie_hellman as_diffie_hellman to_diffie_hellman shared_key Sum Seal Open
SealAnonymous OpenAnonymous Precompute x25519 x448 GenerateSharedSecret PrivateKey SigningKey VerifyKey Box
SealedBox""".split())
# What of the definition's row is as true of the line that reads it.
_CARRIED = ("curve", "key_size", "parameter_set")


def _language(ext: str) -> str:
    return _LANGUAGE.get(ext, ext)


def _parts(name: str) -> set[str]:
    return set(name.lower().replace("-", "_").split("_"))


def _before(f: _File, at: int) -> int:
    at -= 1
    while at >= 0 and f.bare[at] in _SPACE:
        at -= 1
    return at


def _callee(f: _File, opener: int) -> tuple[str, str]:
    """(the owner's name, the function's) of the call this `(` opens; empty for a bracket or a cast."""
    end = _before(f, opener) + 1
    start = end
    while start > 0 and f.bare[start - 1] in _WORD:
        start -= 1
    name = f.bare[start:end]
    at = start
    while at > 0 and f.bare[at - 1] in ".:>-":
        at -= 1
    if at == start or f.bare[at:start] not in (".", "::", "->"):
        return "", name
    end = at
    while at > 0 and f.bare[at - 1] in _WORD:
        at -= 1
    return f.bare[at:end], name


def _operation(f: _File, position: int, language: str) -> int:
    """The `(` of the documented operation whose argument stands here, or -1."""
    opener = f.opener(position)
    while opener >= 0:
        if f.bare[opener] == "(":
            owner, name = _callee(f, opener)
            if name and name not in ("return", "if", "sizeof"):
                need = _NEEDS.get(language)
                known = any(name in names and (not of or of == owner) for of, names in OPERATIONS.get(language, ()))
                return opener if known and (not need or need in f.bare) else -1
        opener = f.opener(opener)
    return -1


def _places(f: _File, name: str) -> list[tuple[int, int]]:
    """(start, end) of each word of the code that is this name; `conf.cipher` also as `conf->cipher`."""
    owner, dot, field = name.partition(".")
    if not dot:
        return [(i, i + len(name)) for i in f.places(name)]
    out = []
    for i in f.places(owner):
        for one in (name, owner + "->" + field):
            j = i + len(one)
            if f.bare.startswith(one, i) and f.bare[j:j + 1] not in _WORD:
                out.append((i, j))
    return out


def _value_names(value: str, name: str, family: str) -> bool:
    """Whether the family is the value's, and not only the name's: `RSA_KEY = load()` says nothing."""
    text, family_flat = value.strip(_SPACE + ";,"), _flat(family)
    if not text or not text.strip("0123456789xXuUlL()"):
        return False
    if family_flat not in _flat(name) or family_flat in _flat(text):
        return True
    word = text.lstrip("\"'")
    return any(word.startswith(p) and word[len(p):len(p) + 3] in ("256", "384", "512") for p in _JOSE.get(family, ()))


def _defined(f: _File, line: int, family: str) -> tuple[str, str] | None:
    """(what the line defines, the name it is read by): ("macro", "DIGEST"), ("field", "conf.cipher")."""
    start, end = f.span(line)
    text = f.bare[start:end]
    first = start + len(text) - len(text.lstrip(" \t"))
    given = f.declares(line)
    if given:
        name, _, to = given
        # A list or a record holds several values: which one an operation takes is not settled here.
        value = f.code[to:end].lstrip(" \t=")
        if value[:1] in ("{", "[") or _parts(name) & _MEASURES or not _value_names(value, name, family):
            return None
        if f.bare[first:first + 1] == "#":
            return "macro", name
        fixed = name != name.lower() or {"const", "static", "final"} & {w for w, _, _ in _words(f.bare[first:to])}
        return "constant" if fixed else "variable", name
    if f.ext in _C and f.bare[first:first + 1] == ".":              # .cipher = EVP_des_ede3_cbc,
        words = _words(f.bare[first:end])
        owner = _table(f, first)
        opener = f.opener(first)
        if words and owner and f.opener(opener) < 0 and f.bare[first + words[0][2]:end].lstrip(" \t")[:1] == "=":
            return "field", owner + "." + words[0][0]
    return None


def _array(f: _File, line: int) -> tuple[str, int] | None:
    """The C array of plain values this line declares or is a part of, and the line that names it:
    `const uint16_t groups[] = { SSL_GROUP_X25519 };`."""
    if f.ext not in _C:
        return None
    start, end = f.span(line)
    first = start + len(f.bare[start:end]) - len(f.bare[start:end].lstrip(" \t"))
    given = f.declares(line)
    if given:
        opener = given[2] + len(f.bare[given[2]:end]) - len(f.bare[given[2]:end].lstrip(" \t"))
    else:
        opener = f.opener(first)
        equals = _before(f, opener) if opener >= 0 else -1
        given = f.declares(f.line_of(equals)) if equals >= 0 and f.bare[equals] == "=" else None
        if given is None or given[2] != equals + 1:
            return None
    if f.bare[opener:opener + 1] != "{" or "{" in f.bare[opener + 1:f.closer(opener)] or "=" in f.bare[opener + 1:f.closer(opener)]:
        return None
    return given[0], f.line_of(given[1])


def _scope(f: _File, line: int) -> tuple[int, int]:
    """Where a name defined on this line is known: the braces around it, or in Python and Ruby the lines up
    to the first that stands further left."""
    start, end = f.span(line)
    if f.ext not in (".py", ".rb", ".rake"):
        opener = f.opener(start)
        while opener >= 0 and f.bare[opener] != "{":
            opener = f.opener(opener)
        return (opener, f.closer(opener)) if opener >= 0 else (-1, len(f.bare))
    if f.bare[start:end][:1] not in (" ", "\t"):
        return -1, len(f.bare)
    to = f.dedent(line)
    return start, f.starts[to] if to < len(f.starts) else len(f.bare)


def _given_once(f: _File, kind: str, name: str) -> bool:
    """Whether the file gives the name one value."""
    times = 0
    if kind == "field":
        for start, end in _places(f, name):
            after = f.bare[end:end + 40].lstrip(_SPACE)
            if after[:1] == "=" and after[1:2] != "=":
                return False
        return True
    for start, end in _places(f, name):
        if times > 1:
            return False
        line = f.line_of(start)
        given = f.declares(line)
        if given and given[1] == start:
            times += 1
            continue
        after = f.bare[end:end + 40].lstrip(_SPACE)
        times += after[:1] == "=" and after[1:2] not in ("=", ">", "~") and _operation(f, start, _language(f.ext)) < 0
    return times == 1


def _entry(f: _File, line: int) -> tuple[str, str] | None:
    """(the enum, the entry) where the line is an entry of a Java enum with a value: `WEAK("MD5")`."""
    start, end = f.span(line)
    first = start + len(f.bare[start:end]) - len(f.bare[start:end].lstrip(" \t"))
    enum = _enum(f, first) if f.ext == ".java" else None
    words = _words(f.bare[first:end])
    if not enum or not enum[0] or not words or f.bare[first + words[0][2]:first + words[0][2] + 1] != "(":
        return None
    return enum[0], words[0][0]


def _from_enum(f: _File, enum: str) -> list[int]:
    """The positions of the names a `getInstance(` is given that are a field of this enum: `a.jca`, `name`,
    `algo.getJca()`."""
    head = f.bare.find("enum " + enum)
    opener = f.bare.find("{", head) if head >= 0 else -1
    if opener < 0:
        return []
    close, fields = f.closer(opener), set()
    for word, a, b in _words(f.bare[opener:close]):
        if f.bare[opener + b:close].lstrip(_SPACE)[:1] == ";" and f.opener(opener + a) == opener:
            fields.add(word)                                        # private final String jca;
    out = []
    i = f.bare.find("getInstance(")
    while i >= 0:
        opener = i + len("getInstance")
        words = _words(f.bare[opener + 1:f.closer(opener)].split(",")[0])
        if words:
            last = words[-1][0]
            if last in fields or last[:3] == "get" and (last[3:4].lower() + last[4:]) in fields:
                out.append(opener + 1 + words[-1][1])
        i = f.bare.find("getInstance(", opener)
    return out


def rows(findings: list[dict[str, Any]], files_read: list[str], lines_of: Callable[[str], list[str] | None],
         in_test_code: Callable[[str], bool]) -> list[dict[str, Any]]:
    """The rows of the operations a defined name is handed to."""
    files: dict[str, _File] = {}

    def read(path: str) -> _File | None:
        if path not in files:
            lines = lines_of(path)
            if lines is None:
                return None
            files[path] = _File("\n".join(lines), pathname.suffix(path).lower())
        return files[path]

    have = {(r["path"], r["line"], r["algorithm"]) for r in findings if r.get("evidence_kind") not in ("comment", "ban")}
    out: list[dict[str, Any]] = []

    def add(row: dict[str, Any], f: _File, path: str, at: int, what: str) -> None:
        line = f.line_of(at)
        if (path, line + 1, row["algorithm"]) in have or f.span(line)[1] - f.span(line)[0] > _LONGEST_LINE:
            return
        have.add((path, line + 1, row["algorithm"]))
        place = f"line {row['line']}" if path == row["path"] else f"{row['path']}:{row['line']}"
        text = lines_of(path)
        out.append({"path": path, "line": line + 1, "algorithm": row["algorithm"],
                    "description": f"{row['description']}; read through {what} ({place})",
                    "excerpt": (text or [""] * (line + 1))[line].strip()[:200], "evidence_kind": "call",
                    "in_test_code": in_test_code(path), **{k: row[k] for k in _CARRIED if row.get(k)}})

    # A file may define one name on every line, and an enum may have as many entries: asked once.
    once: dict[tuple[str, str, str], bool] = {}
    given_to: dict[tuple[str, str], list[int]] = {}
    # name -> its definitions, by language: a name of the whole tree is followed where there is one.
    defined: dict[tuple[str, str], list[tuple[dict[str, Any], str]]] = {}
    for row in findings:
        ext = pathname.suffix(row["path"]).lower()
        # `chachaKey = decode(rsaPlain)`: a name that holds the word defines no algorithm to hand on.
        if ext not in _CODE or row.get("evidence_kind") in ("comment", "ban", "identifier") or row.get("banned") or row.get("build_state") == "off" \
                or not OPERATIONS.get(_language(ext)):
            continue
        f = read(row["path"])
        line = row["line"] - 1
        if f is None or not 0 <= line < len(f.starts) or f.span(line)[1] - f.span(line)[0] > _LONGEST_LINE:
            continue
        entry = _entry(f, line)
        if entry:
            # An entry nobody names is not known to reach the call.
            if any(f.bare[max(0, a - 1):a] == "." and f.bare[max(0, a - 1 - len(entry[0])):a - 1] == entry[0] for a, _ in _places(f, entry[1])):
                enum = (row["path"], entry[0])
                if enum not in given_to:
                    given_to[enum] = _from_enum(f, entry[0])
                for at in given_to[enum]:
                    add(row, f, row["path"], at, f"the entry {entry[1]} of the enum {entry[0]}")
            continue
        said = _defined(f, line, row["algorithm"])
        if said is None and row["algorithm"] not in _NO_GROUP and (array := _array(f, line)):
            said, line = ("array", array[0]), array[1]              # known where it is declared, not inside itself
        if said is None:
            continue
        if (row["path"], *said) not in once:
            once[(row["path"], *said)] = _given_once(f, *said)
        if not once[(row["path"], *said)]:
            continue
        kind, name = said
        after, before = _scope(f, line) if kind not in ("macro", "field") else (-1, len(f.bare))
        if kind in ("macro", "constant") and name != name.lower() and (kind == "macro" or after < 0 or ext in (".java", ".rb")):
            defined.setdefault((_language(ext), name), []).append((row, kind))
        for start, _ in _places(f, name):
            opener = _operation(f, start, _language(ext)) if f.line_of(start) != line and after < start < before else -1
            if opener >= 0 and (kind != "array" or _callee(f, opener)[1] in _TAKES_LIST):
                add(row, f, row["path"], start, f"the {kind} {name}")
    wanted = {k: v for k, v in defined.items() if len({(r["path"], r["line"]) for r, _ in v}) == 1 and len(k[1]) >= 4}
    if not wanted:
        return out
    # Another file: one that defines the name itself reads its own.
    uses: dict[tuple[str, str], list[tuple[str, int]]] = {}
    again: set[tuple[str, str]] = set()
    for path in files_read:
        ext = pathname.suffix(path).lower()
        names = [k for k in wanted if k[0] == _language(ext)] if ext in _CODE else []
        if not names:
            continue
        if path not in files:
            raw = "\n".join(lines_of(path) or [])
            text = folded(raw)
            names = [k for k in names if holds_name(k[1], text, raw)]
            if not names:
                continue
        f = read(path)
        if f is None:
            continue
        for key in names:
            if path == wanted[key][0][0]["path"]:
                continue
            for start, _ in _places(f, key[1]):
                given = f.declares(f.line_of(start))
                if given and given[1] == start:
                    again.add(key)
                elif _operation(f, start, key[0]) >= 0:
                    uses.setdefault(key, []).append((path, start))
    for key, places in uses.items():
        if key not in again:
            for path, start in places:
                for row, kind in wanted[key]:
                    add(row, files[path], path, start, f"the {kind} {key[1]}")
    return out


def _ssh_key(row: dict[str, Any]) -> bool:
    return row.get("use_reason") == "text" and " AAAA" in row.get("excerpt", "") and pathname.suffix(row["path"]).lower() in _CODE


def _own_name(row: dict[str, Any]) -> bool:
    """Whether only a name of the code's own says the family: `createSign(rsaLabel)`. The libraries write their
    types and constants with a capital."""
    _, carried, name = row.get("description", "").partition(" carried by the identifier ")
    return bool(carried) and not "A" <= name[:1] <= "Z"


def label(evidence: dict[str, list[dict[str, Any]]], lines_of: Callable[[str], list[str] | None]) -> bool:
    """Set `use` on the rows `rows` made, and on those that name the algorithm in a documented operation's
    own brackets. Whether any changed."""
    files: dict[str, _File | None] = {}
    operations: dict[str, set[tuple[int, str]]] = {}
    documented: dict[str, plain.Uses] = {}
    changed = False
    for row in evidence.get("source_code") or ():
        key = row.get("description", "").endswith(PUBLIC_KEY_IN_CODE) or _ssh_key(row)
        if row.get("use") == "use" or row.get("evidence_kind") in ("comment", "ban") and not key or row.get("banned"):
            continue
        if "; read through the " in row.get("description", "") and row["description"].endswith(")") and row.get("evidence_kind") == "call":
            row["use"], row["use_reason"] = "use", "constant_of_an_operation"
            changed = True
            continue
        path = row["path"]
        if not key and path not in operations:
            text = lines_of(path) if pathname.suffix(path).lower() in libcalls.EXACT_EXT else None
            operations[path] = {(line, lib.family) for line, lib, *_ in libcalls.operations("\n".join(text), pathname.suffix(path).lower())} if text else set()
        if not key and (row["line"], row["algorithm"]) in operations[path] and row.get("build_state") != "off":
            row["use"], row["use_reason"] = "use", "operation"          # a documented operation of an object of the library
            changed = True
            continue
        ext = pathname.suffix(path).lower()
        if not key and ext in plain.EXTENSIONS and row.get("build_state") != "off" and row.get("use_reason") != "wrong_family" and not _own_name(row):
            if path not in documented:
                documented[path] = plain.Uses("\n".join(lines_of(path) or []), ext)
            if documented[path].holds(row["line"], row["algorithm"]):
                row["use"], row["use_reason"] = "use", "operation"
                changed = True
                continue
        language = _language(ext)
        library = row.get("use_reason") in ("not_settled", "constant") and " (a call into " in row.get("description", "")
        if not key and (not library and language not in ("c", "java") or row.get("use_reason") not in (
                "cast", "argument", "passed_on", "type", "unknown_function", "lookup", "not_settled", "constant", "accessor")):
            continue
        if path not in files:
            lines = lines_of(path)
            files[path] = _File("\n".join(lines), pathname.suffix(path).lower()) if lines is not None else None
        f = files[path]
        line = row["line"] - 1
        if f is None or not 0 <= line < len(f.starts):
            continue
        start, end = f.span(line)
        if end - start > _LONGEST_LINE:
            continue
        if key:                                                 # who checks with the key is not on its line
            if plain.loaded(f, line, notuse._Places(f.text, f.ext)):
                row["use"], row["use_reason"] = "use", "key_material"
                changed = True
                continue
            if _material(f, line):
                row["use"], row["use_reason"] = "not_established", REASON
                changed = True
            continue
        for word, a, _ in _words(f.bare[start:end]):
            at = start + a
            if library:
                found = word in _CALLED and f.bare[at + len(word):at + len(word) + 1] == "("
            elif language == "java":
                found = _JAVA_JWT.get(word) == row["algorithm"] and f.bare[max(0, at - 10):at] == "Algorithm." \
                    and "com.auth0.jwt" in f.bare
            else:
                found = _flat(row["algorithm"]) in _flat(word) and _operation(f, at, language) >= 0
            if found:
                row["use"], row["use_reason"] = "use", "operation" if library or language == "java" else "argument_of_an_operation"
                changed = True
                break
    return changed
