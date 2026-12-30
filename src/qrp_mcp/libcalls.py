"""Calls into a cryptographic library, read only in a file that imports it (release 0.54.0).

The pattern table in detectors.py reads names that mean one thing wherever they stand:
`secp256k1`, `ecrecover`, `Groth16`. A wallet library's calls do not: `Wallet.createRandom()`,
`Account.sign_message(...)`, `crypto.Sign(h, key)`, `signer.sign_message_sync(...)` are ECDSA over
secp256k1 only because of what the file imports, and `crypto.Sign` is Go's standard library in a
file that does not import go-ethereum. So each library here is read as `_vrf_calls` reads a VRF
library (row 535): only in a file that imports it, under the name it is bound to there.

A library (`Lib`) gives:
  * `modules`: what the file imports -- a Python or JS module (a sub-path counts), a Go import
    path, a Rust crate path;
  * `classes`: names exported by it whose every constructor and member is the cryptography
    (`Wallet`, `Account`, `PrivateKeySigner`): `Wallet.createRandom()`, `new Wallet(k)`,
    `PrivateKeySigner::random()`;
  * `functions`: names exported by it that are the cryptography when called (`verifyMessage`,
    `GenerateKey`);
  * `methods`: names that are the cryptography when called on a value the file got from the
    library (`w.signMessage(...)` where `w = Wallet.createRandom()`). A method name alone, on a
    receiver the file did not bind from the library, is not read: `cert.Verify(...)` is not BLS.

The bound name is what the file binds: an alias (`import ckzg`, `const e = require("ethers")`, a Go
package name or its alias), a named import (`from eth_account import Account`, `import { Wallet }
from "ethers"`, `use alloy_signer_local::PrivateKeySigner`), and in Rust the crate's own name
(`solana_sdk::signature::Keypair::new()` needs no `use`). A receiver is a variable assigned from an
expression headed by a bound name or by another receiver (`hd = HDNodeWallet.fromPhrase(p)`,
`child = hd.derivePath(path)`).

Every library is listed with the page its names come from; a name not on that page is marked И
(inferred) beside it. The rows this module adds carry evidence_kind `call` (or `import` on the
import line), the library's family and, where the library has one curve only, that curve.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from . import libpaths


@dataclass(frozen=True)
class Lib:
    lang: str                      # "py", "js", "go", "rs"
    modules: tuple[str, ...]
    family: str
    curve: str | None
    what: str                      # the library, as the description names it
    classes: tuple[str, ...] = ()
    functions: tuple[str, ...] = ()
    methods: tuple[str, ...] = ()
    # Names that bind a receiver for `methods` without being read as a call themselves (a second
    # entry for the same library, of another family: ethers' computeSharedSecret is ECDH).
    binds: tuple[str, ...] = ()
    # The import line is a row of this entry's family. False for a second entry of the same library
    # (ethers' ECDH, tiny-secp256k1's Schnorr): importing ethers is not key agreement.
    import_row: bool = True
    # Go: the package name a path is bound to when it is imported without an alias.
    go_names: dict[str, str] = field(default_factory=dict)
    # Sub-modules of the library that are another scheme (rows 735, 713: `secp.schnorr.sign`,
    # `k256::schnorr::SigningKey`): a path through one of them is not this entry's.
    skip_sub: tuple[str, ...] = ()
    # C (rows 641, 636): the family named elsewhere in the same file, (regex, family): where
    # exactly one family is named, the call's is that one; else `family` stands.
    family_in_file: tuple[tuple[str, str], ...] = ()
    # C (row 641): a key size the file sets, (regex, its group being the bits); read only where
    # the file sets one size and no other.
    size_in_file: str | None = None
    # JS (row 894): names the library exports that hold the others (`import { utils } from
    # 'ethers'`, ethers v5), read under the name the file binds and where it is taken apart.
    namespaces: tuple[str, ...] = ()
    # Go: read only where the file imports the package with a dot. The standard library's packages are
    # read by their own names (`md5.Sum`) elsewhere; `. "crypto/md5"` leaves `Sum(...)` alone.
    dot_only: bool = False
    # Read by libpaths.py: `functions` and `binds` are paths from the module ("p256.sign",
    # "PublicKey.RSA.generate", "" for a module that is itself the function), `binds` make an object that is
    # no operation itself (its own constructors too: "RsaPrivateKey" is `RsaPrivateKey::from_pkcs8_pem`), and
    # `methods` are called on what one of the two made. Names are followed by scope, and a call found is a use.
    exact: bool = False
    # exact: a word among the arguments of the call, or of the one that made its object -> the curve.
    curves: dict[str, str] = field(default_factory=dict)
    # exact: a number there is the key's size in bits.
    sized: bool = False
    # exact: one of these words must stand there, none of those may (`EC("ed25519")` is no ECDSA).
    needs: tuple[str, ...] = ()
    never: tuple[str, ...] = ()
    # exact: the first argument of the call that made the object is itself made by one of these (`DSS.new(key)`).
    given: tuple[str, ...] = ()


_EXT = {".py": "py", ".pyi": "py", ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js",
        ".tsx": "js", ".jsx": "js", ".mts": "js", ".cts": "js", ".go": "go", ".rs": "rs",
        # Rows 641, 636: C and C++.
        ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c"}

# The files whose `exact` entries are read.
EXACT_EXT = frozenset(e for e, lang in _EXT.items() if lang != "c" and e != ".pyi")

LIBRARIES: list[Lib] = []


def register(*libs: Lib) -> None:
    LIBRARIES.extend(libs)


# ---- imports ---------------------------------------------------------------------------------

def _module_re(modules: tuple[str, ...], sep: str) -> str:
    # The module itself or a sub-path of it.
    return "(?:" + "|".join(re.escape(m) for m in modules) + ")(?:" + re.escape(sep) + r"[\w.@/-]*)?"


def _split_names(text: str, as_word: str) -> dict[str, str]:
    """`a, b as c` / `a, b: c` -> {bound name: exported name}: {a: a, c: b}."""
    out = {}
    for part in text.replace("\n", " ").split(","):
        part = part.strip().strip("{}()").strip()
        if part.startswith("type "):
            part = part[5:].strip()
        if not part or part == "*":
            continue
        if as_word == ":" and ":" in part:
            orig, bound = (s.strip() for s in part.split(":", 1))
        elif re.search(rf"\s{as_word}\s", part):
            orig, bound = (s.strip() for s in part.split(f" {as_word} ", 1))
        else:
            orig = bound = part.split()[-1] if part.split() else part
        if re.fullmatch(r"[A-Za-z_$][\w$]*", bound) and re.fullmatch(r"[A-Za-z_$][\w$]*", orig):
            out[bound] = orig
    return out


def _imports(lib: Lib, text: str) -> tuple[set[str], dict[str, str], list[int]]:
    """(aliases, named, import line numbers) the file binds for `lib`."""
    aliases: set[str] = set()
    named: dict[str, str] = {}
    lines: list[int] = []

    def at(m: re.Match) -> None:
        lines.append(text.count("\n", 0, m.start()) + 1)

    if lib.lang == "py":
        mod = _module_re(lib.modules, ".")
        for m in re.finditer(rf"(?m)^[ \t]*import[ \t]+({mod})(?:[ \t]+as[ \t]+(\w+))?[ \t]*$", text):
            aliases.add(m.group(2) or m.group(1).split(".")[0])
            if not m.group(2):
                aliases.add(m.group(1))
            at(m)
        for m in re.finditer(rf"(?m)^[ \t]*from[ \t]+({mod})[ \t]+import[ \t]+(\([^)]*\)|[^\n#]+)", text):
            named.update(_split_names(m.group(2), "as"))
            at(m)
    elif lib.lang == "js":
        mod = _module_re(lib.modules, "/")
        q = r"[\"']"
        for m in re.finditer(rf"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?require\(\s*{q}{mod}{q}\s*\)", text):
            aliases.add(m.group(1))
            at(m)
        for m in re.finditer(rf"\b(?:const|let|var)\s*\{{([^}}]*)\}}\s*=\s*(?:await\s+)?require\(\s*{q}{mod}{q}\s*\)", text):
            named.update(_split_names(m.group(1), ":"))
            at(m)
        # A dynamic import: `const { HDNodeWallet } = await import('ethers')`, `const e = await
        # import('ethers')` (Juice Shop routes/checkKeys.ts, row 598).
        for m in re.finditer(rf"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?import\(\s*{q}{mod}{q}\s*\)", text):
            aliases.add(m.group(1))
            at(m)
        for m in re.finditer(rf"\b(?:const|let|var)\s*\{{([^}}]*)\}}\s*=\s*(?:await\s+)?import\(\s*{q}{mod}{q}\s*\)", text):
            named.update(_split_names(m.group(1), ":"))
            at(m)
        for m in re.finditer(rf"(?m)^[ \t]*import\s+([^;'\"]*?)\s+from\s+{q}{mod}{q}", text):
            clause = m.group(1)
            star = re.search(r"\*\s+as\s+(\w+)", clause)
            if star:
                aliases.add(star.group(1))
            braces = re.search(r"\{([^}]*)\}", clause)
            if braces:
                named.update(_split_names(braces.group(1), "as"))
            default = re.match(r"\s*(?:type\s+)?([A-Za-z_$][\w$]*)\s*(?:,|$)", clause)
            if default and default.group(1) != "type":
                aliases.add(default.group(1))
                # A default export may be the library's class or function (`import BIP32Factory
                # from 'bip32'`).
                named.setdefault(default.group(1), default.group(1))
            at(m)
    elif lib.lang == "go":
        for path in lib.modules:
            # Every exported name of a package imported with a dot is the file's own.
            for m in re.finditer(r"(?m)^[ \t]*(?:import[ \t]+)?\.[ \t]+\"" + re.escape(path) + r"\"", text):
                named.update({n: n for n in lib.classes + lib.functions + lib.binds})
                at(m)
            if lib.dot_only:
                continue
            for m in re.finditer(r"(?m)^[ \t]*(?:import[ \t]+)?(?:(\w+)[ \t]+)?\"" + re.escape(path)
                                 + r"\"", text):
                alias = m.group(1)
                if alias == "_":
                    continue
                aliases.add(alias or lib.go_names.get(path) or path.rstrip("/").split("/")[-1])
                at(m)
    elif lib.lang == "rs":
        crates = [m.split("::")[0] for m in lib.modules]
        aliases.update(crates)
        mod = "(?:" + "|".join(re.escape(m) for m in lib.modules) + r")(?:::\w+)*"
        for m in re.finditer(rf"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+({mod})::\{{([^}}]*)\}}", text):
            if _skipped(lib, m.group(1)):
                continue
            named.update(_split_names(m.group(2), "as"))
            at(m)
        for m in re.finditer(rf"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+({mod})::(\w+)(?:[ \t]+as[ \t]+(\w+))?[ \t]*;", text):
            if _skipped(lib, m.group(1)):
                continue
            named[m.group(3) or m.group(2)] = m.group(2)
            at(m)
        for m in re.finditer(rf"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+({mod})(?:[ \t]+as[ \t]+(\w+))?[ \t]*;", text):
            if m.group(2):
                aliases.add(m.group(2))
            at(m)
        for m in re.finditer(rf"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+({mod})::\*[ \t]*;", text):
            named.update({n: n for n in lib.classes + lib.functions + lib.binds})
            at(m)
        # `use p256::{ecdsa::{SigningKey as Key}, ecdh}`: a name inside brackets inside brackets.
        for path, bound in _use_trees(text):
            head, _, last = path.rpartition("::")
            if last != "*" and any(head == m or head.startswith(m + "::") for m in lib.modules) and not _skipped(lib, head):
                named.setdefault(bound, last)
    return aliases, named, sorted(set(lines))


_USE_TREE = re.compile(r"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+([\w:]+)::\{([^;]*)\}[ \t]*;")


def _use_trees(text: str) -> list[tuple[str, str]]:
    """(the whole path, the name bound) of each leaf of the `use` statements that nest paths."""
    out: list[tuple[str, str]] = []
    for m in _USE_TREE.finditer(text):
        if "::" not in m.group(2):
            continue
        prefix, stack, word = m.group(1), [], ""
        for c in "{" + re.sub(r"//[^\n]*", "", m.group(2)) + "}":
            if c == "{":
                stack.append(prefix)
                if len(stack) > 1:
                    prefix += "::" + word.strip().rstrip(":")
                word = ""
            elif c in ",}":
                parts = word.split()
                if parts:
                    path = prefix if parts[0] == "self" else prefix + "::" + parts[0]
                    out.append((path, parts[2] if len(parts) == 3 and parts[1] == "as" else path.rsplit("::", 1)[-1]))
                word = ""
                if c == "}":
                    prefix = stack.pop() if stack else prefix
            else:
                word += c
    return out


def _taken_apart(lib: Lib, text: str, aliases: set[str], named: dict[str, str]) -> None:
    """Names bound from a name of the library: `const { recoverAddress } = utils`, `const { utils }
    = ethers`, `const u = ethers.utils`; twice, for one taken from another."""
    for _ in range(2):
        aliases |= {b for b, o in named.items() if o in lib.namespaces}
        if not aliases:
            return
        spaces = f"(?:\\s*\\.\\s*(?:{_alt(lib.namespaces)}))"
        for m in re.finditer(rf"\b(?:const|let|var)\s*\{{([^}}]*)\}}\s*=\s*(?:{_alt(aliases)}){spaces}?[ \t]*(?=;|\n|$)", text):
            named.update(_split_names(m.group(1), ":"))
        for m in re.finditer(rf"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:{_alt(aliases)}){spaces}[ \t]*(?=;|\n|$)", text):
            aliases.add(m.group(1))


def _skipped(lib: Lib, path: str) -> bool:
    return any(part in lib.skip_sub for part in path.split("::")[1:])


# ---- calls -----------------------------------------------------------------------------------

_COMMENT_START = {"py": ("#",), "js": ("//", "/*", "*"), "go": ("//", "/*", "*"), "rs": ("//", "/*", "*"),
                  "c": ("//", "/*", "*")}
_STRING = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`[^`]*`")


def _code(line: str, lang: str) -> str:
    text = _STRING.sub(lambda m: '""', line)
    marker = "#" if lang == "py" else "//"
    return text.split(marker, 1)[0]


def _alt(names) -> str:
    return "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))


def _call_patterns(lib: Lib, aliases: set[str], named: dict[str, str],
                   receivers: set[str]) -> list[re.Pattern]:
    sep = r"(?:\.|::)"
    pats: list[str] = []
    members = list(lib.classes) + list(lib.functions)
    if aliases and members:
        # alias.Class..., alias.function(...), with sub-modules between (`ethers.utils.SigningKey`).
        cls = _alt(lib.classes) if lib.classes else None
        fns = _alt(lib.functions) if lib.functions else None
        body = []
        if cls:
            body.append(rf"(?:{cls})\b")
        if fns:
            body.append(rf"(?:{fns})\s*(?:<[^>()]*>\s*)?\(")
        sub = rf"(?!(?:{_alt(lib.skip_sub)})\b)" if lib.skip_sub else ""
        pats.append(rf"(?<![\w.$])(?:{_alt(aliases)})(?:{sep}{sub}\w+)*?{sep}(?:{'|'.join(body)})")
    named_classes = {b for b, o in named.items() if o in lib.classes}
    named_functions = {b for b, o in named.items() if o in lib.functions}
    if named_classes:
        pats.append(rf"(?<![\w.$])(?:new\s+)?(?:{_alt(named_classes)})(?:\s*{sep}\s*\w+|\s*(?:<[^>()]*>\s*)?\()")
        # Rust: `Groth16::<Bn254>::prove`
        pats.append(rf"(?<![\w.$])(?:{_alt(named_classes)})::<[^>]*>::\w+")
    if named_functions:
        pats.append(rf"(?<![\w.$])(?:{_alt(named_functions)})\s*(?:<[^>()]*>\s*)?\(")
    type_news = [b for b in named if b.startswith("new(")]
    if type_news and lib.methods:
        # Go: `new(Signature).Sign(sk, msg, dst)`
        pats.append(rf"(?:{_alt(type_news)})\s*\.\s*(?:{_alt(lib.methods)})\s*\(")
    if receivers and lib.methods:
        pats.append(rf"(?<![\w.$])(?:{_alt(receivers)})(?:\s*\.\s*\w+(?:\(\s*\))?)*?\s*\.\s*(?:{_alt(lib.methods)})\s*(?:<[^>()]*>\s*)?\(")
    return [re.compile(p) for p in pats]


# The names assigned (several in a tuple: `pub, priv, _ := falcon.GenerateKey(seed)`), and the value.
_ASSIGN = {
    "py": re.compile(r"^\s*((?:\w+\s*,\s*)*\w+)\s*(?::[^=]+)?=(?!=)\s*(?:await\s+)?(.+)$"),
    "js": re.compile(r"^\s*(?:(?:const|let|var)\s+)?(\w+)\s*(?::[^=]+)?=(?![=>])\s*(?:await\s+)?(?:new\s+)?(.+)$"),
    "go": re.compile(r"^\s*(?:var\s+)?((?:\w+\s*,\s*)*\w+)\s*:?=(?!=)\s*(.+)$"),
    "rs": re.compile(r"^\s*let\s+\(?\s*((?:(?:mut\s+)?\w+\s*,\s*)*(?:mut\s+)?\w+)\s*\)?\s*(?::[^=]+)?=(?!=)\s*(.+)$"),
}


def _receivers(lib: Lib, lines: list[str], aliases: set[str], named: dict[str, str]) -> set[str]:
    """Variables assigned from the library: from a bound name, then from those, to a fixed point."""
    if not lib.methods:
        return set()
    heads = set(aliases) | {b for b, o in named.items()
                            if o in lib.classes or o in lib.functions or o in lib.binds}
    assigns = []
    for line in lines:
        m = _ASSIGN[lib.lang].match(_code(line, lib.lang))
        if m:
            head = re.match(r"\(?\s*(?:new\s+)?(\w+)", m.group(2))
            if head:
                for var in m.group(1).split(","):
                    assigns.append((var.replace("mut ", "").strip(), head.group(1)))
    found: set[str] = set()
    while True:
        more = {var for var, head in assigns if (head in heads or head in found) and var not in found}
        if not more:
            return found - {"_"}
        found |= more


def _in_file(lib: Lib, text: str) -> tuple[str, int | None]:
    """The family and key size of a C entry from the rest of its file (family_in_file,
    size_in_file); the entry's own family and no size where the file does not settle them."""
    named = {family for pattern, family in lib.family_in_file if re.search(pattern, text)}
    family = named.pop() if len(named) == 1 else lib.family
    sizes = set(re.findall(lib.size_in_file, text)) if lib.size_in_file else set()
    return family, (int(sizes.pop()) if len(sizes) == 1 else None)


def _said(lib: Lib, family: str, lang: str, kind: str) -> str:
    if kind == "import":
        return f"{family} usage ({lib.what}, which this file imports)"
    if lang == "c":
        return f"{family} usage (a call into {lib.what})"
    return f"{family} usage (a call into {lib.what}, which this file imports)"


def calls(findings: list[dict[str, Any]], lines: list[str], rel_path: str, ext: str,
          in_test_code) -> list[dict[str, Any]]:
    lang = _EXT.get(ext)
    if lang is None or not lines:
        return findings
    text = "\n".join(lines)
    added: list[dict[str, Any]] = []
    for lib in LIBRARIES:
        if lib.exact or lib.lang != lang or not any(m.split("::")[0] in text for m in lib.modules):
            continue
        if lang == "c":
            # Rows 641, 636: a C function is one global name, reached through any header (an
            # include is often in another header), and these names are the vendor's alone: the
            # call is read without an include. `modules` holds the names, to skip a file fast.
            aliases, named, import_lines = set(), {f: f for f in lib.functions}, []
        else:
            aliases, named, import_lines = _imports(lib, text)
        # A named import of the library's namespace (`const { ethers } = require("ethers")`).
        bases = {m.replace("::", "/").split("/")[-1].split(".")[-1] for m in lib.modules}
        aliases |= {b for b, o in named.items() if o in bases}
        if lib.namespaces:
            _taken_apart(lib, text, aliases, named)
        if lang == "rs":
            # The crate's own name counts only where it is used as a path (`solana_sdk::...`).
            aliases = {a for a in aliases if re.search(rf"(?<![\w:]){re.escape(a)}::", text)}
        if not (aliases or named) and not import_lines:
            continue
        receivers = _receivers(lib, lines, aliases, named)
        if lang == "go" and aliases and lib.methods:
            # Go types (row 582): `var sec bls.SecretKey`, `type PublicKey = blst.P1Affine` and
            # `new(PublicKey)` bind a value of the library's type.
            a = _alt(aliases)
            types = set(re.findall(rf"(?m)^\s*type\s+(\w+)\s*=?\s*\*?(?:{a})\.\w+", text))
            receivers |= set(re.findall(rf"(?m)^\s*var\s+(\w+)\s+\*?(?:{a})\.\w+", text))
            if types:
                t_alt = _alt(types)
                receivers |= set(re.findall(rf"(?m)^\s*var\s+(\w+)\s+\*?(?:{t_alt})\b", text))
                receivers |= set(re.findall(
                    rf"(?m)^\s*(\w+)(?:\s*,\s*\w+)*\s*:?=\s*new\(\s*(?:{t_alt})\s*\)", text))
                named = {**named, **{f"new({ty})": ty for ty in types}}
            receivers |= set(re.findall(rf"(?m)^\s*(\w+)(?:\s*,\s*\w+)*\s*:?=\s*new\(\s*(?:{a})\.\w+\s*\)", text))
            # Values got from those, to a fixed point.
            for _ in range(3):
                more = {m.group(1) for line in lines
                        for m in [re.match(r"^\s*(\w+)(?:\s*,\s*\w+)*\s*:?=\s*(\w+)\s*\.", line)]
                        if m and m.group(2) in receivers}
                if more <= receivers:
                    break
                receivers |= more
        patterns = _call_patterns(lib, aliases, named, receivers)
        if not patterns and not import_lines:
            continue
        family, key_size = _in_file(lib, text)
        here = {}
        for f in findings + added:
            if f["algorithm"] == family:
                here.setdefault(f["line"], f)
        for n, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if not stripped or stripped.startswith(_COMMENT_START[lang]):
                continue
            if n in import_lines:
                if not lib.import_row:
                    continue
                kind = "import"
            elif any(p.search(_code(line, lang)) for p in patterns):
                kind = "call"
            else:
                # Rows 735, 713: a row of the family already on a line that names the library
                # by its bound name (`_ = schnorr.Sign`, a reference and no call) takes its curve.
                held = here.get(n)
                if (lib.curve and held is not None and not held.get("curve") and aliases
                        and re.search(rf"(?<![\w.$])(?:{_alt(aliases)})\s*(?:\.|::)",
                                      _code(line, lang))):
                    held["curve"] = lib.curve
                continue
            held = here.get(n)
            if held is not None and kind == "call" and held.get("evidence_kind") == "comment":
                # S2 (0.63.0): the comment beside the call says the family; the call uses it.
                held.pop("not_a_use_rule", None)
                held["evidence_kind"] = "call"
                held["description"] = _said(lib, family, lang, kind)
            if held is not None:
                if kind == "call" and held.get("evidence_kind") in ("import", "identifier",
                                                                   "declaration", "reference"):
                    held["evidence_kind"] = "call"
                if lib.curve and not held.get("curve"):
                    held["curve"] = lib.curve
                continue
            item = {"path": rel_path, "line": n, "algorithm": family,
                    "description": _said(lib, family, lang, kind),
                    "excerpt": line.strip()[:200], "evidence_kind": kind,
                    "in_test_code": in_test_code(rel_path)}
            if lib.curve:
                item["curve"] = lib.curve
            if key_size:
                item["key_size"] = key_size
            added.append(item)
            here[n] = item
    _exact(findings, added, lines, text, rel_path, ext, in_test_code)
    return sorted(findings + added, key=lambda f: f["line"]) if added else findings


def operations(text: str, ext: str) -> list[tuple[int, Lib, str | None, int | None]]:
    """(line, entry, curve, bits) of each call of the text that is a documented operation of an `exact` entry."""
    lang = _EXT.get(ext) if ext in EXACT_EXT else None
    libs = [lib for lib in LIBRARIES if lib.exact and lib.lang == lang and any(m in text for m in lib.modules)]
    if not libs or not any(m in text for m in ("import", "require", "::")):
        return []
    if max(map(len, text.split("\n"))) > libpaths.LONGEST_LINE:        # minified: its names say nothing
        return []
    reader = libpaths.Reader(text, ext, lang, [m for lib in libs for m in lib.modules])
    out, seen = [], set()
    for operation in reader.operations():
        line = reader.f.line_of(operation.position) + 1
        for n, lib in enumerate(libs):
            said = libpaths.found(lib, reader, operation)
            if said and (line, n) not in seen:
                seen.add((line, n))
                out.append((line, lib, *said))
    return out


# The sizes of the curves the detectors' own table leaves out.
_SMALL = {"P-192": 192, "P-224": 224}


def _exact(findings: list[dict[str, Any]], added: list[dict[str, Any]], lines: list[str], text: str, rel_path: str,
           ext: str, in_test_code) -> None:
    """The rows of the `exact` entries; a row that stands on the line already takes the curve and the size."""
    found = operations(text, ext)
    if not found:
        return
    here: dict[tuple[int, str], dict[str, Any]] = {}
    for f in findings + added:
        here.setdefault((f["line"], f["algorithm"]), f)
    for line, lib, curve, bits in found:
        held = here.get((line, lib.family))
        if held is None:
            held = {"path": rel_path, "line": line, "algorithm": lib.family, "description": _said(lib, lib.family, lib.lang, "call"),
                    "excerpt": lines[line - 1].strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)}
            added.append(held)
            here[(line, lib.family)] = held
        elif held.get("evidence_kind") in ("import", "identifier", "declaration", "reference", "comment"):
            held.pop("not_a_use_rule", None)
            held["evidence_kind"] = "call"
            held["description"] = _said(lib, lib.family, lib.lang, "call")     # the import says what the object is
        if curve and not held.get("curve"):
            held["curve"] = curve
        bits = bits or _SMALL.get(curve)
        if bits and not held.get("key_size"):
            held["key_size"] = bits


# ---- the libraries ---------------------------------------------------------------------------
# Rows 562, 563: pairing-based cryptography whose calls carry no curve or scheme word. Names that
# do (bn254, Groth16, KZG, snarkjs) are read by the pattern table wherever they stand.
register(
    # py_ecc: "Elliptic curve crypto in python including secp256k1, alt_bn128, and bls12_381"
    # (README). The modules are pairing curves; `pairing` is their pairing (И: the function is not
    # on the saved README page).
    Lib("py", ("py_ecc.optimized_bn128", "py_ecc.bn128"), "Pairing", "BN254",
        "py_ecc's alt_bn128 pairing", functions=("pairing", "final_exponentiate")),
    Lib("py", ("py_ecc.optimized_bls12_381", "py_ecc.bls12_381"), "Pairing", "BLS12-381",
        "py_ecc's BLS12-381 pairing", functions=("pairing", "final_exponentiate")),
    # gnark "currently supports: Groth16, PLONK" (README); the PLONK backend's package path and its
    # Setup/Prove/Verify are И (the README shows the Groth16 ones).
    Lib("go", ("github.com/consensys/gnark/backend/plonk",), "Pairing", None,
        "gnark's PLONK backend", functions=("Setup", "Prove", "Verify")),
)

# Rows 561, 568-572, 574, 581, 583-588, 591-593: wallet and chain libraries (pages in the docstring of
# tests/test_wallet_library_calls.py; a name not on its page is marked И).
_K1 = "secp256k1"
_ETHERS_SIGNERS = ("Wallet", "HDNodeWallet", "BaseWallet", "SigningKey", "HDNodeVoidWallet")
_ETHERS_METHODS = ("signMessage", "signMessageSync", "signTransaction", "signTypedData",
                   "_signTypedData", "authorize", "authorizeSync", "derivePath", "deriveChild",
                   "sign", "signDigest")
_BTC_SCHNORR = ("signSchnorr", "verifySchnorr", "xOnlyPointAddTweak", "xOnlyPointFromScalar",
                "xOnlyPointFromPoint", "tweak")
NOBLE_BLS12 = "noble-curves' BLS12-381"
_NOBLE_BLS = ("getPublicKey", "sign", "verify", "aggregatePublicKeys", "aggregateSignatures",
              "verifyBatch")
register(
    # go-ethereum/crypto (pkg.go.dev): secp256k1 keys and signatures.
    # go-ethereum's crypto holds Keccak256 too: the import alone is no ECDSA row.
    Lib("go", ("github.com/ethereum/go-ethereum/crypto",), "ECDSA", _K1, "go-ethereum's crypto",
        import_row=False,
        functions=("CompressPubkey", "DecompressPubkey", "Ecrecover", "FromECDSA", "FromECDSAPub",
                   "GenerateKey", "HexToECDSA", "LoadECDSA", "PubkeyToAddress", "S256",
                   "SaveECDSA", "Sign", "SigToPub", "ToECDSA", "ToECDSAUnsafe", "UnmarshalPubkey",
                   "ValidateSignatureValues", "VerifySignature")),
    # ethers v6 (docs.ethers.org/v6/api/wallet, /crypto) and v5 (/v5/api/signer, utils/signing-key).
    # Row 598: importing ethers is no signature (providers, contracts, unit helpers); its calls are.
    Lib("js", ("ethers",), "ECDSA", _K1, "ethers", import_row=False,
        classes=_ETHERS_SIGNERS,
        functions=("verifyMessage", "verifyTypedData", "recoverAddress", "computeAddress",
                   "recoverPublicKey", "computePublicKey"),
        methods=_ETHERS_METHODS, namespaces=("utils",)),
    # SigningKey.computeSharedSecret: "Returns the ECDH shared secret between this private key and
    # the other key".
    Lib("js", ("ethers",), "ECDH", _K1, "ethers", binds=_ETHERS_SIGNERS,
        methods=("computeSharedSecret",), import_row=False, namespaces=("utils",)),
    # viem (site/pages/docs/accounts/local/*, utilities/*).
    # viem is an Ethereum client (createPublicClient, ...): the import alone is no ECDSA row.
    Lib("js", ("viem",), "ECDSA", _K1, "viem", import_row=False,
        functions=("generatePrivateKey", "privateKeyToAccount", "mnemonicToAccount",
                   "hdKeyToAccount", "privateKeyToAddress", "verifyMessage", "verifyTypedData",
                   "verifyHash", "recoverAddress", "recoverMessageAddress", "recoverPublicKey",
                   "recoverTypedDataAddress", "signMessage", "signTypedData", "sign"),
        methods=("signMessage", "signTypedData", "signTransaction", "sign", "signAuthorization")),
    # web3.js v4 accounts (docs.web3js.org/libdocs/Accounts): the curve of its rows.
    Lib("js", ("web3", "web3-eth-accounts"), "ECDSA", _K1, "web3.js", import_row=False,
        binds=("Web3",),
        functions=("create", "privateKeyToAccount", "sign", "signTransaction", "recover",
                   "recoverTransaction", "privateKeyToAddress", "privateKeyToPublicKey"),
        methods=("create", "privateKeyToAccount", "sign", "signTransaction", "recover",
                 "recoverTransaction", "privateKeyToAddress", "privateKeyToPublicKey")),
    # web3.py (web3py.readthedocs.io, web3.eth.account): `w3.eth.account.create()`,
    # `.sign_transaction(...)`; the other account methods are eth_account's (И on this page).
    Lib("py", ("web3",), "ECDSA", _K1, "web3.py", import_row=False, binds=("Web3",),
        methods=("create", "sign_transaction", "sign_message", "from_key", "recover_message",
                 "recover_transaction", "unsafe_sign_hash", "sign_typed_data")),
    # eth_account (eth-account.readthedocs.io) and eth_keys (README).
    Lib("py", ("eth_account",), "ECDSA", _K1, "eth_account", classes=("Account",),
        methods=("sign_message", "sign_transaction", "sign_typed_data", "unsafe_sign_hash",
                 "sign_authorization")),
    Lib("py", ("eth_keys",), "ECDSA", _K1, "eth_keys", classes=("keys", "KeyAPI"),
        methods=("sign_msg", "sign_msg_hash", "verify_msg", "verify_msg_hash", "recover_from_msg",
                 "recover_from_msg_hash", "ecdsa_sign", "ecdsa_verify", "ecdsa_recover")),
    # alloy-signer-local / alloy-signer (docs.rs); ethers-signers (docs.rs).
    Lib("rs", ("alloy_signer_local", "alloy_signer", "alloy::signers"), "ECDSA", _K1, "alloy",
        classes=("PrivateKeySigner", "LocalSigner", "MnemonicBuilder"),
        methods=("sign_message", "sign_message_sync", "sign_hash", "sign_hash_sync",
                 "sign_typed_data", "sign_typed_data_sync", "sign_transaction",
                 "sign_transaction_sync", "recover_address_from_msg",
                 "recover_address_from_prehash")),
    Lib("rs", ("ethers_signers", "ethers::signers"), "ECDSA", _K1, "ethers-rs",
        classes=("LocalWallet", "Wallet", "MnemonicBuilder"),
        methods=("sign_message", "sign_transaction", "sign_typed_data", "sign_hash", "verify",
                 "recover")),
    # tiny-secp256k1 (README), bip32 (README), bitcoinjs-lib Psbt (README, ts_src/psbt.ts).
    Lib("js", ("tiny-secp256k1", "@bitcoinerlab/secp256k1"), "ECDSA", _K1, "tiny-secp256k1",
        functions=("sign", "signRecoverable", "verify", "recover", "pointFromScalar", "pointAdd",
                   "pointAddScalar", "pointCompress", "pointMultiply", "privateAdd", "privateSub",
                   "privateNegate")),
    Lib("js", ("tiny-secp256k1", "@bitcoinerlab/secp256k1"), "Schnorr", _K1, "tiny-secp256k1",
        functions=("signSchnorr", "verifySchnorr", "xOnlyPointAddTweak", "xOnlyPointFromScalar",
                   "xOnlyPointFromPoint"), import_row=False),
    Lib("js", ("bip32",), "ECDSA", _K1, "bip32", classes=("BIP32Factory",),
        methods=("fromSeed", "fromBase58", "fromPrivateKey", "fromPublicKey", "derivePath",
                 "derive", "deriveHardened", "sign", "verify")),
    Lib("js", ("bip32", "ecpair"), "Schnorr", _K1, "bip32", binds=("BIP32Factory", "ECPairFactory"),
        methods=("signSchnorr", "verifySchnorr", "tweak"), import_row=False),
    Lib("js", ("ecpair",), "ECDSA", _K1, "ecpair", classes=("ECPairFactory",),
        methods=("makeRandom", "fromWIF", "fromPrivateKey", "fromPublicKey", "sign", "verify")),
    Lib("js", ("bitcoinjs-lib",), "ECDSA", _K1, "bitcoinjs-lib", classes=("Psbt",),
        methods=("signInput", "signAllInputs", "signInputHD", "signAllInputsHD",
                 "signInputAsync", "signAllInputsAsync", "validateSignaturesOfInput",
                 "validateSignaturesOfAllInputs")),
    Lib("js", ("bitcoinjs-lib",), "Schnorr", _K1, "bitcoinjs-lib", functions=("p2tr",),
        import_row=False),
    # rust-secp256k1 (src/lib.rs, src/schnorr.rs, src/ecdh.rs).
    # Keypair is a secp256k1 key pair, read with the key types: the scheme is the method's.
    Lib("rs", ("secp256k1",), "ECDSA", _K1, "rust-secp256k1",
        classes=("Secp256k1", "SecretKey", "PublicKey", "Keypair"),
        methods=("generate_keypair", "sign_ecdsa", "verify_ecdsa", "sign_ecdsa_recoverable",
                 "recover_ecdsa", "sign_ecdsa_low_r", "sign_ecdsa_with_noncedata")),
    Lib("rs", ("secp256k1",), "Schnorr", _K1, "rust-secp256k1",
        classes=("XOnlyPublicKey",), binds=("Secp256k1", "Keypair"),
        methods=("sign_schnorr", "verify_schnorr", "sign_schnorr_no_aux_rand",
                 "sign_schnorr_with_aux_rand", "x_only_public_key"), import_row=False),
    Lib("rs", ("secp256k1::ecdh",), "ECDH", _K1, "rust-secp256k1's ecdh", import_row=False,
        classes=("SharedSecret",), functions=("shared_secret_point",)),
    # python-bitcoinlib (README example sign-message.py).
    Lib("py", ("bitcoin.wallet", "bitcoin.signmessage", "bitcoin.core.key"), "ECDSA", _K1,
        "python-bitcoinlib", classes=("CBitcoinSecret", "CKey", "CECKey"),
        functions=("SignMessage", "VerifyMessage")),
    # Rows 735, 713: libraries whose name carries the curve (pages in the docstring of
    # tests/test_row_735_curve_named_libraries.py). coincurve (docs/api.md):
    Lib("py", ("coincurve",), "ECDSA", _K1, "coincurve", classes=("PrivateKey", "PublicKey"),
        functions=("verify_signature",),
        methods=("sign", "sign_recoverable", "verify", "from_signature_and_message")),
    Lib("py", ("coincurve",), "Schnorr", _K1, "coincurve", classes=("PublicKeyXOnly",),
        binds=("PrivateKey",), methods=("sign_schnorr",), import_row=False),
    Lib("py", ("coincurve",), "ECDH", _K1, "coincurve", binds=("PrivateKey",),
        methods=("ecdh",), import_row=False),
    # secp256k1-py (README): the module is `secp256k1`.
    Lib("py", ("secp256k1",), "ECDSA", _K1, "secp256k1-py", classes=("PrivateKey", "PublicKey"),
        methods=("ecdsa_sign", "ecdsa_sign_recoverable", "ecdsa_verify", "ecdsa_recover")),
    Lib("py", ("secp256k1",), "Schnorr", _K1, "secp256k1-py", binds=("PrivateKey", "PublicKey"),
        methods=("schnorr_sign", "schnorr_verify"), import_row=False),
    Lib("py", ("secp256k1",), "ECDH", _K1, "secp256k1-py", binds=("PrivateKey", "PublicKey"),
        methods=("ecdh",), import_row=False),
    # @noble/secp256k1 (README). `randomPrivateKey` is the name before v3 (И); `secp.schnorr.*`
    # is BIP-340, never ECDSA.
    Lib("js", ("@noble/secp256k1",), "ECDSA", _K1, "@noble/secp256k1", skip_sub=("schnorr",),
        functions=("keygen", "keygenAsync", "getPublicKey", "sign", "signAsync", "verify",
                   "verifyAsync", "recoverPublicKey", "recoverPublicKeyAsync", "randomSecretKey",
                   "randomPrivateKey")),
    Lib("js", ("@noble/secp256k1",), "Schnorr", _K1, "@noble/secp256k1", classes=("schnorr",),
        import_row=False),
    Lib("js", ("@noble/secp256k1",), "ECDH", _K1, "@noble/secp256k1",
        functions=("getSharedSecret",), import_row=False),
    # k256 (docs.rs: crate root and k256::ecdsa). `random`, `sign_prehash`, `verify_prehash`,
    # `sign_recoverable` and `recover_from_prehash` are not on those pages (И). Its BIP-340
    # module (k256::schnorr) has types of the same names, so names imported from it are not
    # read as ECDSA, and neither is k256::ecdh.
    Lib("rs", ("k256",), "ECDSA", _K1, "k256", skip_sub=("schnorr", "ecdh"),
        classes=("SigningKey", "VerifyingKey", "SecretKey", "PublicKey", "RecoveryId"),
        methods=("sign", "verify", "sign_prehash", "verify_prehash", "sign_recoverable",
                 "recover_from_digest", "recover_from_prehash")),
    # btcec (pkg.go.dev: btcec/v2, btcec/v2/ecdsa, btcec/v2/schnorr). The v2 path's package is
    # `btcec`, not its last segment.
    Lib("go", ("github.com/btcsuite/btcd/btcec/v2", "github.com/btcsuite/btcd/btcec"), "ECDSA",
        _K1, "btcec", functions=("NewPrivateKey", "PrivKeyFromBytes", "PrivKeyFromScalar",
                                 "ParsePubKey", "NewPublicKey"),
        go_names={"github.com/btcsuite/btcd/btcec/v2": "btcec"}),
    Lib("go", ("github.com/btcsuite/btcd/btcec/v2", "github.com/btcsuite/btcd/btcec"), "ECDH",
        _K1, "btcec", functions=("GenerateSharedSecret",), import_row=False,
        go_names={"github.com/btcsuite/btcd/btcec/v2": "btcec"}),
    Lib("go", ("github.com/btcsuite/btcd/btcec/v2/ecdsa",), "ECDSA", _K1, "btcec's ecdsa",
        functions=("Sign", "SignCompact", "RecoverCompact", "ParseSignature", "ParseDERSignature",
                   "NewSignature")),
    Lib("go", ("github.com/btcsuite/btcd/btcec/v2/schnorr",), "Schnorr", _K1, "btcec's schnorr",
        functions=("Sign", "ParseSignature", "ParsePubKey", "SerializePubKey", "NewSignature")),
    # Solana: @solana/keys, @solana/kit, @solana/signers (README); web3.js v1 Keypair.
    Lib("js", ("@solana/keys", "@solana/kit", "@solana/signers"), "Ed25519", None, "the Solana kit",
        functions=("generateKeyPair", "createKeyPairFromBytes", "createKeyPairFromPrivateKeyBytes",
                   "generateKeyPairSigner", "createKeyPairSignerFromBytes",
                   "createKeyPairSignerFromPrivateKeyBytes", "createSignerFromKeyPair",
                   "signBytes", "verifySignature")),
    Lib("js", ("@solana/web3.js",), "Ed25519", None, "@solana/web3.js",
        classes=("Keypair",), methods=("sign", "partialSign")),
    # Stellar: Keypair "represents public (and secret) keys of the account" and "only supports ed25519" (js-stellar-base).
    Lib("js", ("@stellar/stellar-sdk", "@stellar/stellar-base", "stellar-sdk", "stellar-base"), "Ed25519", None, "the Stellar SDK",
        classes=("Keypair",), methods=("sign", "verify"), import_row=False),
    Lib("rs", ("solana_sdk", "solana_keypair", "solana_signer", "solana_signature"), "Ed25519",
        None, "the Solana SDK", classes=("Keypair",), functions=("read_keypair_file",),
        methods=("sign_message", "try_sign_message")),
    # CometBFT crypto/ed25519, crypto/secp256k1, cosmos-sdk crypto/keys/secp256k1 (pkg.go.dev).
    Lib("go", ("github.com/cometbft/cometbft/crypto/ed25519",
               "github.com/tendermint/tendermint/crypto/ed25519"), "Ed25519", None, "CometBFT's ed25519",
        functions=("GenPrivKey", "GenPrivKeyFromSecret"), methods=("Sign", "VerifySignature")),
    Lib("go", ("github.com/cometbft/cometbft/crypto/secp256k1",
               "github.com/tendermint/tendermint/crypto/secp256k1",
               "github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"), "ECDSA", _K1,
        "CometBFT's secp256k1", functions=("GenPrivKey", "GenPrivKeyFromSecret"),
        methods=("Sign", "VerifySignature")),
    # cosmjs proto-signing / amino (README, directsecp256k1hdwallet.ts, secp256k1hdwallet.ts).
    Lib("js", ("@cosmjs/proto-signing", "@cosmjs/amino"), "ECDSA", _K1, "cosmjs", import_row=False,
        classes=("DirectSecp256k1HdWallet", "DirectSecp256k1Wallet", "Secp256k1HdWallet",
                 "Secp256k1Wallet"),
        methods=("signDirect", "signAmino")),
    # bnb-chain tss-lib (README): threshold ECDSA, keygen and signing parties.
    Lib("go", tuple(f"github.com/bnb-chain/tss-lib{v}/ecdsa/{p}" for v in ("", "/v2")
                    for p in ("keygen", "signing", "resharing")), "ECDSA", None,
        "tss-lib (threshold ECDSA)", functions=("NewLocalParty", "GeneratePreParams")),
    # blst Rust (bindings/rust/README): BLS12-381 signatures. Row 1044: the import alone is the curve
    # (`use blst::{blst_p1, blst_miller_loop}` is a pairing or a commitment); the calls sign.
    Lib("rs", ("blst::min_pk", "blst::min_sig", "blst"), "BLS", "BLS12-381", "blst", import_row=False,
        classes=("SecretKey", "PublicKey", "Signature", "AggregateSignature", "AggregatePublicKey"),
        methods=("sk_to_pk", "sign", "verify", "aggregate_verify", "fast_aggregate_verify",
                 "aggregate", "key_gen")),
    # py_ecc.bls (README): G2Basic, G2MessageAugmentation, G2ProofOfPossession.
    Lib("py", ("py_ecc.bls",), "BLS", "BLS12-381", "py_ecc.bls",
        classes=("G2Basic", "G2MessageAugmentation", "G2ProofOfPossession")),
    # noble-curves bls12-381 (README): longSignatures / shortSignatures. The same object is the
    # curve (`bls12_381.pairing(p, q)`, `.G1`, `.fields.Fr`), so only its signing methods are read
    # as the signature (row 1044).
    Lib("js", ("@noble/curves/bls12-381", "@noble/curves/bls12-381.js", "@noble/bls12-381"), "BLS",
        "BLS12-381", "noble-curves bls12-381", import_row=False, namespaces=("bls12_381",),
        functions=_NOBLE_BLS, methods=_NOBLE_BLS),
    Lib("js", ("@noble/curves/bls12-381", "@noble/curves/bls12-381.js", "@noble/bls12-381"), "Pairing",
        "BLS12-381", NOBLE_BLS12, import_row=False, classes=("bls12_381",), functions=("pairing",)),
)

# FROST (ZcashFoundation/frost, book/src/tutorial: importing.md, dkg.md, signing.md): threshold
# Schnorr. Over secp256k1 it is Schnorr, not ECDSA (row 588); over Ed25519 it gives Ed25519 signatures.
_FROST = ("generate_with_dealer", "split", "part1", "part2", "part3", "commit", "sign", "aggregate")
register(
    Lib("rs", ("frost_secp256k1", "frost_secp256k1_tr"), "Schnorr", "secp256k1", "FROST",
        functions=_FROST),
    Lib("rs", ("frost_p256", "frost_ristretto255", "frost_ed448"), "Schnorr", None, "FROST",
        functions=_FROST),
    Lib("rs", ("frost_ed25519",), "Ed25519", None, "FROST", functions=_FROST),
)

# Row 578: Algorand's Falcon (github.com/algorand/falcon, falcon.go: GenerateKey, and SignCompressed,
# ConvertToCT, Verify, VerifyCTSignature on its keys and signatures); go-algorand's
# crypto.GenerateFalconSigner (И: not on the saved pkg.go.dev page, which names FalconSeed only).
register(
    Lib("go", ("github.com/algorand/falcon",), "Falcon", None, "Algorand's falcon",
        functions=("GenerateKey", "GenerateKeyCompressed"),
        methods=("SignCompressed", "ConvertToCT", "Verify", "VerifyCTSignature")),
    # go-algorand's crypto is mostly not Falcon (hashes, ed25519): its import is no Falcon row.
    Lib("go", ("github.com/algorand/go-algorand/crypto",), "Falcon", None, "go-algorand's crypto",
        functions=("GenerateFalconSigner", "NewFalconSigner"), import_row=False),
    # Row 579: RustCrypto slh-dsa (docs.rs/slh-dsa): SigningKey, VerifyingKey and their methods.
    Lib("rs", ("slh_dsa",), "SLH-DSA", None, "RustCrypto slh-dsa",
        classes=("SigningKey", "VerifyingKey"),
        methods=("try_sign", "sign", "verifying_key", "verify", "try_sign_with_context",
                 "sign_with_context", "try_verify_with_context")),
)

# Row 582: blst's Go binding (bindings/go/README) and herumi's bls-eth-go-binary (readme): BLS12-381.
register(
    Lib("go", ("github.com/supranational/blst/bindings/go",), "BLS", "BLS12-381", "blst",
        import_row=False,       # row 1044, as for Rust
        functions=("KeyGen", "KeyGenV3", "KeyGenV45", "KeyGenV5", "DeriveMasterEip2333"),
        methods=("From", "Sign", "Verify", "AggregateVerify", "FastAggregateVerify", "Aggregate",
                 "VerifyCompressed"), go_names={"github.com/supranational/blst/bindings/go": "blst"}),
    Lib("go", ("github.com/herumi/bls-eth-go-binary/bls", "github.com/herumi/bls-go-binary/bls"),
        "BLS", "BLS12-381", "herumi bls",
        functions=("Init", "SetETHmode", "SignByte", "VerifyByte"),
        methods=("SetByCSPRNG", "GetPublicKey", "SignByte", "Sign", "VerifyByte", "Verify",
                 "FastAggregateVerify", "AggregateVerify", "Aggregate", "SignHash", "VerifyHash")),
)


# Rows 641, 636 (batch 0.59.0, K9): C APIs of secure elements and crypto accelerators that sign,
# verify or make keys with no algorithm word in the name. From each vendor's own header, read in
# its tree (only the function names are taken; nothing of the code):
#   * Microchip cryptoauthlib d0b9a77 lib/atca_basic.h:154 atcab_genkey, :270 atcab_sign,
#     :279 atcab_verify_extern (and their _ext twins beside them). The ATECC508A/608A sign,
#     verify, make keys and agree on keys on NIST P-256 only (И: the device data sheets are not
#     read here); atcab_ecdh is read as ECDH by the pattern table already and takes the curve.
#   * Espressif esp-idf a2c3a03 components/esp_security/include/esp_ds.h:151 esp_ds_sign, an RSA
#     signature by the Digital Signature peripheral; :61-64 `ESP_DS_RSA_1024 = (1024 / 32) - 1`
#     ... 4096: the size, where the file sets one (the enum's own lines name all four).
#   * STM32 HAL `HAL_PKA_ModExp`: modular exponentiation by the PKA, the RSA operation (И: the
#     HAL header is not in the trees read here; ModExp also serves finite-field DH).
#   * NXP SE05x Plug&Trust `sss_asymmetric_sign_digest` / `sss_asymmetric_verify_digest` (И: not
#     in the trees read here): the family is the key's, `kSSS_CipherType_EC_NIST_P/NIST_K/
#     BRAINPOOL` (ECDSA), `_EC_TWISTED_ED` (Ed25519) or `_RSA` in the same file; where the file
#     names none or more than one, the row says so instead of a family.
#   * Mbed TLS `mbedtls_pk_verify` / `mbedtls_pk_sign` (row 636; include/mbedtls/pk.h): the
#     family is the pk context's, named in the same file (MBEDTLS_PK_RSA, mbedtls_pk_rsa(),
#     MBEDTLS_PK_ECKEY/ECDSA, mbedtls_pk_ec()), or not named.
# A call whose family the file does not settle (it names none, or more than one) is a row of
# PK_NOT_NAMED: seen, not counted as any family (the classifier reads it as `unknown`).
PK_NOT_NAMED = "public-key signature, key family not settled by the file"
_ATCAB = "Microchip cryptoauthlib"
register(
    Lib("c", ("atcab_sign", "atcab_verify_extern"), "ECDSA", "P-256", _ATCAB,
        functions=("atcab_sign", "atcab_sign_ext", "atcab_verify_extern", "atcab_verify_extern_ext")),
    Lib("c", ("atcab_genkey",), "EC", "P-256", _ATCAB, functions=("atcab_genkey", "atcab_genkey_ext")),
    Lib("c", ("atcab_ecdh",), "ECDH", "P-256", _ATCAB, functions=("atcab_ecdh",)),
    Lib("c", ("esp_ds_sign", "esp_ds_start_sign"), "RSA", None, "Espressif's Digital Signature peripheral",
        functions=("esp_ds_sign", "esp_ds_start_sign"),
        size_in_file=r"\bESP_DS_RSA_(1024|2048|3072|4096)\b(?!\s*=)"),
    Lib("c", ("HAL_PKA_ModExp",), "RSA", None, "the STM32 PKA (HAL)",
        functions=("HAL_PKA_ModExp", "HAL_PKA_ModExp_IT")),
    Lib("c", ("sss_asymmetric_",), PK_NOT_NAMED, None, "NXP Plug&Trust (SE05x)",
        functions=("sss_asymmetric_sign_digest", "sss_asymmetric_verify_digest"),
        # The Weierstrass curve types sign with ECDSA; EC_TWISTED_ED is EdDSA's, EC_MONTGOMERY
        # agrees on keys only, so neither says ECDSA.
        family_in_file=((r"\bkSSS_CipherType_EC_(?:NIST_P|NIST_K|BRAINPOOL)\b", "ECDSA"),
                        (r"\bkSSS_CipherType_EC_TWISTED_ED\b", "Ed25519"),
                        (r"\bkSSS_CipherType_RSA", "RSA"))),
    Lib("c", ("mbedtls_pk_verify", "mbedtls_pk_sign"), PK_NOT_NAMED, None, "Mbed TLS's pk layer",
        functions=("mbedtls_pk_verify", "mbedtls_pk_verify_ext", "mbedtls_pk_sign"),
        family_in_file=((r"\bMBEDTLS_PK_RSA\b|\bmbedtls_pk_rsa\s*\(", "RSA"),
                        (r"\bMBEDTLS_PK_EC(?:KEY|DSA)\b|\bmbedtls_pk_ec\s*\(", "ECDSA"))),
)


# A signing or key agreement object made from an imported type: the call names no family. The import has
# its own row from the pattern table, so none is added here. Pages: docs.rs of ed25519-dalek 2, ecdsa 0.16
# with p224/p256/p384/p521/k256 0.13, elliptic-curve 0.13 (ecdh), x25519-dalek 2, x448 0.6, rsa 0.9;
# pynacl.readthedocs.io (signing, public); pkg.go.dev of golang.org/x/crypto/nacl/box and /sign, of
# decred/dcrd/dcrec/secp256k1 v2 to v4 and of the standard library's packages named below.
_ECDSA_METHODS = ("sign", "try_sign", "sign_with_rng", "sign_prehash", "sign_prehash_with_rng", "sign_prehash_recoverable",
                  "sign_recoverable", "sign_digest", "verify", "verify_prehash", "verify_digest")
_NIST = (("p224", "P-224"), ("p256", "P-256"), ("p384", "P-384"), ("p521", "P-521"))
_DCREC = "github.com/decred/dcrd/dcrec/secp256k1"
register(
    Lib("rs", ("ed25519_dalek",), "Ed25519", None, "ed25519-dalek", import_row=False,
        classes=("SigningKey", "VerifyingKey", "Keypair", "SecretKey", "PublicKey", "ExpandedSecretKey"),
        functions=("verify_batch",),
        methods=("sign", "try_sign", "sign_prehashed", "verify", "verify_strict", "verify_prehashed",
                 "verify_prehashed_strict")),
    *(Lib("rs", (f"{crate}::ecdsa",), "ECDSA", curve, f"RustCrypto's {crate}", import_row=False,
          classes=("SigningKey", "VerifyingKey"), methods=_ECDSA_METHODS) for crate, curve in _NIST),
    *(Lib("rs", (f"{crate}::ecdh",), "ECDH", curve, f"RustCrypto's {crate}", import_row=False,
          classes=("EphemeralSecret",), functions=("diffie_hellman",), methods=("diffie_hellman",))
      for crate, curve in (*_NIST, ("k256", _K1))),
    Lib("rs", ("x25519_dalek",), "X25519", None, "x25519-dalek", import_row=False,
        classes=("EphemeralSecret", "ReusableSecret", "StaticSecret", "PublicKey"), functions=("x25519",),
        methods=("diffie_hellman",)),
    Lib("rs", ("x448",), "X448", None, "the x448 crate", import_row=False, classes=("Secret", "PublicKey"),
        functions=("x448",), methods=("as_diffie_hellman", "to_diffie_hellman")),
    Lib("rs", ("rsa::pkcs1v15", "rsa::pss", "rsa::oaep"), "RSA", None, "RustCrypto's rsa", import_row=False,
        classes=("SigningKey", "BlindedSigningKey", "VerifyingKey", "EncryptingKey", "DecryptingKey"),
        methods=("sign", "try_sign", "sign_with_rng", "try_sign_with_rng", "verify", "encrypt_with_rng", "decrypt",
                 "decrypt_with_rng")),
    Lib("py", ("nacl.signing",), "Ed25519", None, "PyNaCl", import_row=False, classes=("SigningKey", "VerifyKey"),
        methods=("sign", "verify")),
    Lib("py", ("nacl.public",), "X25519", None, "PyNaCl", import_row=False, classes=("PrivateKey", "Box", "SealedBox"),
        methods=("encrypt", "decrypt", "shared_key")),
    Lib("go", ("golang.org/x/crypto/nacl/box",), "X25519", None, "Go's nacl/box", import_row=False,
        functions=("GenerateKey", "Seal", "Open", "Precompute", "SealAnonymous", "OpenAnonymous")),
    Lib("go", ("golang.org/x/crypto/nacl/sign",), "Ed25519", None, "Go's nacl/sign", import_row=False,
        functions=("GenerateKey", "Sign", "Open")),
    *(Lib("go", tuple(_DCREC + v for v in ("", "/v2", "/v3", "/v4")), family, _K1, "dcrec's secp256k1", import_row=False,
          functions=functions, go_names={_DCREC + v: "secp256k1" for v in ("/v2", "/v3", "/v4")})
      for family, functions in (("ECDSA", ("GeneratePrivateKey", "GeneratePrivateKeyFromRand", "PrivKeyFromBytes",
                                           "ParsePubKey", "NewPrivateKey", "NewPublicKey")),
                                ("ECDH", ("GenerateSharedSecret",)))),
    Lib("go", tuple(_DCREC + v + "/ecdsa" for v in ("/v3", "/v4")), "ECDSA", _K1, "dcrec's ecdsa", import_row=False,
        functions=("Sign", "SignCompact", "RecoverCompact", "ParseDERSignature", "NewSignature")),
    Lib("go", tuple(_DCREC + v + "/schnorr" for v in ("/v3", "/v4")), "Schnorr", _K1, "dcrec's schnorr",
        import_row=False, functions=("Sign", "ParseSignature", "NewSignature")),
    # . "crypto/md5": the exported functions that make or do the operation.
    *(Lib("go", (path,), family, None, f"Go's {path}", import_row=False, dot_only=True, functions=functions)
      for path, family, functions in (
          ("crypto/md5", "MD5", ("New", "Sum")), ("crypto/sha1", "SHA1", ("New", "Sum")),
          ("crypto/rc4", "RC4", ("NewCipher",)), ("crypto/des", "DES", ("NewCipher",)),
          ("crypto/des", "3DES", ("NewTripleDESCipher",)),
          ("crypto/rsa", "RSA", ("GenerateKey", "GenerateMultiPrimeKey", "SignPKCS1v15", "SignPSS", "VerifyPKCS1v15",
                                 "VerifyPSS", "EncryptOAEP", "DecryptOAEP", "EncryptPKCS1v15", "DecryptPKCS1v15",
                                 "DecryptPKCS1v15SessionKey")),
          ("crypto/ecdsa", "ECDSA", ("GenerateKey", "Sign", "SignASN1", "Verify", "VerifyASN1")),
          ("crypto/ed25519", "Ed25519", ("GenerateKey", "NewKeyFromSeed", "Sign", "Verify", "VerifyWithOptions")),
          ("crypto/ecdh", "X25519", ("X25519",)), ("crypto/ecdh", "ECDH", ("P256", "P384", "P521")),
          ("crypto/dsa", "DSA", ("GenerateKey", "GenerateParameters", "Sign", "Verify")))),
)


# ---- operations of an object, read by libpaths.py -----------------------------------------------
# The name of the family stands in the import, or in the object's constructor. The operations are those of
# each library's own page: create a key, sign, verify, agree, encrypt, decrypt. Loading a key, its text and its
# bytes are none. A key pair a curve object makes is read as the signature's, as in the entries above.
_NIST_WORDS = {"p192": "P-192", "nist192p": "P-192", "p-192": "P-192", "secp192r1": "P-192", "p224": "P-224", "nist224p": "P-224",
               "p-224": "P-224", "secp224r1": "P-224", "p256": "P-256", "nist256p": "P-256", "p-256": "P-256", "secp256r1": "P-256",
               "prime256v1": "P-256", "p384": "P-384", "nist384p": "P-384", "p-384": "P-384", "secp384r1": "P-384",
               "p521": "P-521", "nist521p": "P-521", "p-521": "P-521", "secp521r1": "P-521", "secp256k1": _K1,
               "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1", "brainpoolp512r1": "brainpoolP512r1",
               "curve25519": "Curve25519"}


def _of(names: tuple[str, ...], members: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(f"{n}.{m}" if n else m for n in names for m in members)


def _exact_lib(lang: str, modules: tuple[str, ...], family: str, curve: str | None, what: str, **more: Any) -> Lib:
    return Lib(lang, modules, family, curve, what, import_row=False, exact=True, **more)


# noble-curves (README, "ECDSA, EdDSA, Schnorr signatures", "ECDH"; v1: `utils.randomPrivateKey`,
# `scalarMult`). webcrypto.js exports objects of the same names and methods.
_CURVES = ("@noble/curves",)
_NOBLE_WEIERSTRASS = ((("p256", "secp256r1"), "P-256"), (("p384", "secp384r1"), "P-384"), (("p521", "secp521r1"), "P-521"),
                      (("secp256k1",), _K1), *(((f"brainpoolP{n}r1",), f"brainpoolP{n}r1") for n in (256, 384, 512)))
_SIGNER = ("keygen", "getPublicKey", "sign", "verify", "utils.randomPrivateKey", "utils.randomSecretKey")
register(
    *(_exact_lib("js", _CURVES, "ECDSA", curve, "@noble/curves", functions=_of(names, (*_SIGNER, "recoverPublicKey")))
      for names, curve in _NOBLE_WEIERSTRASS),
    *(_exact_lib("js", _CURVES, "ECDH", curve, "@noble/curves", functions=_of(names, ("getSharedSecret",)))
      for names, curve in _NOBLE_WEIERSTRASS),
    _exact_lib("js", _CURVES, "Schnorr", _K1, "@noble/curves", functions=_of(("schnorr",), _SIGNER)),
    _exact_lib("js", _CURVES, "Ed25519", None, "@noble/curves", functions=_of(("ed25519", "ed25519ctx", "ed25519ph"), _SIGNER)),
    _exact_lib("js", _CURVES, "Ed448", None, "@noble/curves", functions=_of(("ed448", "ed448ctx", "ed448ph"), _SIGNER)),
    *(_exact_lib("js", _CURVES, family, None, "@noble/curves",
                 functions=_of((name,), ("keygen", "getPublicKey", "getSharedSecret", "scalarMult", "scalarMultBase",
                                         "utils.randomPrivateKey", "utils.randomSecretKey")))
      for name, family in (("x25519", "X25519"), ("x448", "X448"))),
    # noble-ed25519 (README, "API").
    _exact_lib("js", ("@noble/ed25519",), "Ed25519", None, "@noble/ed25519",
               functions=("keygen", "keygenAsync", "getPublicKey", "getPublicKeyAsync", "sign", "signAsync", "verify", "verifyAsync",
                          "utils.randomSecretKey", "utils.randomPrivateKey")),
    # tweetnacl-js (README, "Documentation"): box and scalarMult are x25519, sign is ed25519.
    _exact_lib("js", ("tweetnacl",), "X25519", None, "tweetnacl",
               functions=("box", "box.open", "box.before", "box.keyPair", "box.keyPair.fromSecretKey", "scalarMult", "scalarMult.base")),
    _exact_lib("js", ("tweetnacl",), "Ed25519", None, "tweetnacl",
               functions=("sign", "sign.open", "sign.detached", "sign.detached.verify", "sign.keyPair", "sign.keyPair.fromSecretKey",
                          "sign.keyPair.fromSeed")),
    # node-forge (README, "RSA", "ED25519"): the keys it reads from PEM and ASN.1 are RSA keys.
    _exact_lib("js", ("node-forge",), "RSA", None, "node-forge", sized=True,
               functions=_of(("pki.rsa", "rsa"), ("generateKeyPair", "createKeyPairGenerationState")),
               binds=_of(("pki",), ("privateKeyFromPem", "publicKeyFromPem", "privateKeyFromAsn1", "publicKeyFromAsn1",
                                    "decryptRsaPrivateKey", "setRsaPublicKey", "setRsaPrivateKey", "rsa.setPublicKey", "rsa.setPrivateKey")),
               methods=("sign", "verify", "encrypt", "decrypt")),
    _exact_lib("js", ("node-forge",), "Ed25519", None, "node-forge",
               functions=_of(("pki.ed25519", "ed25519"), ("generateKeyPair", "sign", "verify"))),
    # elliptic (README, "ECDSA", "EdDSA", "ECDH").
    _exact_lib("js", ("elliptic",), "ECDSA", None, "elliptic", binds=("ec",), curves=_NIST_WORDS,
               methods=("genKeyPair", "sign", "verify", "recoverPubKey")),
    _exact_lib("js", ("elliptic",), "ECDH", None, "elliptic", binds=("ec",), curves=_NIST_WORDS, methods=("derive",)),
    _exact_lib("js", ("elliptic",), "Ed25519", None, "elliptic", binds=("eddsa",), methods=("sign", "verify")),
    # secp256k1-node (API.md, v4 and v3).
    _exact_lib("js", ("secp256k1",), "ECDSA", _K1, "secp256k1-node",
               functions=("publicKeyCreate", "ecdsaSign", "ecdsaVerify", "ecdsaRecover", "sign", "verify", "recover")),
    _exact_lib("js", ("secp256k1",), "ECDH", _K1, "secp256k1-node", functions=("ecdh",)),
    # node-rsa (README, "Usage"): `new NodeRSA({b: 2048})` makes a key, `new NodeRSA(pem)` reads one.
    *(_exact_lib("js", ("node-rsa",), "RSA", None, "node-rsa", sized=True, **more) for more in (
        {"functions": ("", "NodeRSA"), "needs": ("b",)},
        {"binds": ("", "NodeRSA"), "methods": ("generateKeyPair", "encrypt", "encryptPrivate", "decrypt", "decryptPublic", "sign", "verify")})),
    # jsencrypt (documentation site and README).
    _exact_lib("js", ("jsencrypt",), "RSA", None, "jsencrypt", binds=("", "JSEncrypt"),
               methods=("encrypt", "decrypt", "sign", "signSha256", "verify", "verifySha256", "getKey")),
    # eccrypto (README, "Usage").
    _exact_lib("js", ("eccrypto",), "ECDSA", _K1, "eccrypto", functions=("sign", "verify", "generatePrivate", "getPublic")),
    _exact_lib("js", ("eccrypto",), "ECDH", _K1, "eccrypto", functions=("derive",)),
    _exact_lib("js", ("eccrypto",), "ECIES", _K1, "eccrypto", functions=("encrypt", "decrypt")),
    # Node's own crypto (nodejs.org/api/crypto.html, "crypto.publicEncrypt"): RSA is the only key these take.
    _exact_lib("js", ("crypto", "node:crypto"), "RSA", None, "Node's crypto",
               functions=("publicEncrypt", "publicDecrypt", "privateEncrypt", "privateDecrypt")),
    # keypair (README).
    _exact_lib("js", ("keypair",), "RSA", None, "keypair", functions=("",), sized=True),
)

# Python. rsa (stuvel.eu/python-rsa-doc: usage, reference); ecdsa (README: keys, ECDH); pycryptodome
# (Doc/src: public_key, signature, cipher); PyNaCl (signing, public); paramiko (docs.paramiko.org, keys).
_CRYPTODOME = ("Crypto", "Cryptodome")
_ECC_KEYS = _of(("PublicKey.ECC",), ("generate", "import_key", "construct"))
_ECDSA_KEYS = ("SigningKey", "VerifyingKey", "keys.SigningKey", "keys.VerifyingKey")
_ECDSA_PY = ("sign", "sign_deterministic", "sign_digest", "sign_digest_deterministic", "verify", "verify_digest")
register(
    Lib("py", ("rsa",), "RSA", None, "python-rsa"),         # the import's own row; the calls are the entry below
    _exact_lib("py", ("rsa",), "RSA", None, "python-rsa", sized=True,
               functions=("newkeys", "encrypt", "decrypt", "sign", "sign_hash", "verify", "find_signature_hash", *_of(("pkcs1",), ("encrypt", "decrypt", "sign", "sign_hash", "verify")), *_of(("cli",), ("keygen", "encrypt", "decrypt", "sign", "verify")),
                          "key.newkeys")),
    _exact_lib("py", ("ecdsa",), "ECDSA", None, "python-ecdsa", curves=_NIST_WORDS, never=("ed25519", "ed448"),
               functions=_of(("SigningKey", "keys.SigningKey"), ("generate",)), binds=_ECDSA_KEYS, methods=_ECDSA_PY),
    _exact_lib("py", ("ecdsa",), "Ed25519", None, "python-ecdsa", needs=("ed25519",),
               functions=_of(("SigningKey", "keys.SigningKey"), ("generate",)), binds=_ECDSA_KEYS, methods=("sign", "verify")),
    _exact_lib("py", ("ecdsa",), "ECDH", None, "python-ecdsa", curves=_NIST_WORDS, binds=("ECDH", "ecdh.ECDH"),
               methods=("generate_private_key", "generate_sharedsecret", "generate_sharedsecret_bytes")),
    _exact_lib("py", _CRYPTODOME, "RSA", None, "pycryptodome", sized=True, functions=("PublicKey.RSA.generate",)),
    _exact_lib("py", _CRYPTODOME, "RSA", None, "pycryptodome", methods=("sign", "verify", "encrypt", "decrypt"),
               binds=(*_of(("Signature.pkcs1_15", "Signature.pss", "Signature.PKCS1_v1_5", "Signature.PKCS1_PSS", "Cipher.PKCS1_OAEP",
                            "Cipher.PKCS1_v1_5"), ("new",)),)),
    _exact_lib("py", _CRYPTODOME, "DSA", None, "pycryptodome", sized=True, functions=("PublicKey.DSA.generate",)),
    _exact_lib("py", _CRYPTODOME, "ECDSA", None, "pycryptodome", binds=("Signature.DSS.new",), given=_ECC_KEYS, methods=("sign", "verify")),
    _exact_lib("py", _CRYPTODOME, "DSA", None, "pycryptodome", binds=("Signature.DSS.new",), methods=("sign", "verify"),
               given=_of(("PublicKey.DSA",), ("generate", "import_key", "importKey", "construct"))),
    _exact_lib("py", _CRYPTODOME, "EdDSA", None, "pycryptodome", binds=("Signature.eddsa.new",), methods=("sign", "verify")),
    _exact_lib("py", ("nacl",), "Ed25519", None, "PyNaCl", functions=("signing.SigningKey.generate",),
               binds=("signing.SigningKey", "signing.VerifyKey"), methods=("sign", "verify")),
    _exact_lib("py", ("nacl",), "X25519", None, "PyNaCl", functions=("public.PrivateKey.generate",),
               binds=("public.Box", "public.SealedBox"), methods=("encrypt", "decrypt", "shared_key")),
    *(_exact_lib("py", ("paramiko",), family, None, "paramiko", functions=_of((name, f"{module}.{name}"), ("generate",)),
                 binds=(name, f"{module}.{name}"), methods=("sign_ssh_data", "verify_ssh_sig"), sized=family == "RSA")
      for name, module, family in (("RSAKey", "rsakey", "RSA"), ("ECDSAKey", "ecdsakey", "ECDSA"), ("Ed25519Key", "ed25519key", "Ed25519"))),
)

# Rust (docs.rs). rsa 0.9: RsaPrivateKey, RsaPublicKey; 0.10: PrivateKey, PublicKey with `oaep_encrypt`, `pss_sign`.
# ring 0.17 and aws-lc-rs: signature, agreement. ed25519-dalek 2, ml-kem 0.2.
_RINGS = ("ring", "aws_lc_rs")
_RING_CURVES = {f"ecdsa_p{n}_sha{h}_{form}{end}": f"P-{n}" for n in (256, 384, 521) for h in (256, 384, 512) for form in ("asn1", "fixed")
                for end in ("", "_signing")}
_RING_RSA = tuple(f"rsa_{pad}_{sizes}_sha{h}" for pad in ("pkcs1", "pss") for sizes in ("2048_8192", "3072_8192", "1024_8192") for h in (256, 384, 512))
_ML_KEM_TYPES = ("MlKem512", "MlKem768", "MlKem1024")
register(
    _exact_lib("rs", ("rsa",), "RSA", None, "RustCrypto's rsa", sized=True,
               functions=("RsaPrivateKey.new", "RsaPrivateKey.new_with_exp", "PrivateKey.generate", "PrivateKey.try_generate",
                          "PrivateKey.generate_from_rng", "PrivateKey.try_generate_from_rng"),
               binds=("RsaPrivateKey", "RsaPublicKey", "PrivateKey", "PublicKey"),
               methods=("sign", "sign_with_rng", "verify", "encrypt", "decrypt", "decrypt_blinded", "oaep_encrypt", "oaep_decrypt",
                        "pkcs1v15_sign", "pkcs1v15_verify", "pss_sign", "pss_verify", "pkcs1v15_encrypt", "pkcs1v15_decrypt")),
    _exact_lib("rs", ("ed25519_dalek",), "Ed25519", None, "ed25519-dalek",
               functions=("SigningKey.generate", "Keypair.generate", "SecretKey.generate", "verify_batch"),
               binds=("SigningKey", "VerifyingKey", "Keypair", "PublicKey", "ExpandedSecretKey"),
               methods=("sign", "try_sign", "sign_prehashed", "verify", "verify_strict", "verify_prehashed", "verify_prehashed_strict")),
    _exact_lib("rs", _RINGS, "Ed25519", None, "ring's signature", functions=_of(("signature.Ed25519KeyPair",), ("generate_pkcs8", "generate_pkcs8v1", "generate")),
               binds=("signature.Ed25519KeyPair",), methods=("sign", "try_sign")),
    _exact_lib("rs", _RINGS, "ECDSA", None, "ring's signature", functions=_of(("signature.EcdsaKeyPair",), ("generate_pkcs8", "generate")),
               binds=("signature.EcdsaKeyPair",), methods=("sign",), curves=_RING_CURVES),
    _exact_lib("rs", _RINGS, "RSA", None, "ring's signature", functions=_of(("signature.RsaKeyPair",), ("generate",)),
               binds=("signature.RsaKeyPair", "rsa.KeyPair"), methods=("sign",)),
    *(_exact_lib("rs", _RINGS, family, None, "ring's signature", binds=("signature.UnparsedPublicKey",), methods=("verify",), needs=needs, curves=curves)
      for family, needs, curves in (("Ed25519", ("ed25519",), {}), ("ECDSA", tuple(_RING_CURVES), _RING_CURVES), ("RSA", _RING_RSA, {}))),
    *(_exact_lib("rs", _RINGS, family, None, "ring's agreement", functions=_of(("agreement.EphemeralPrivateKey", "agreement.PrivateKey"), ("generate",)),
                 needs=needs, curves=curves)
      for family, needs, curves in (("X25519", ("x25519",), {}), ("ECDH", ("ecdh_p256", "ecdh_p384", "ecdh_p521"),
                                                                  {"ecdh_p256": "P-256", "ecdh_p384": "P-384", "ecdh_p521": "P-521"}))),
    _exact_lib("rs", ("ml_kem",), "ML-KEM", None, "RustCrypto's ml-kem", functions=_of(_ML_KEM_TYPES, ("generate", "generate_keypair")),
               methods=("encapsulate", "decapsulate")),
)

# Go (pkg.go.dev). A package under a name of the file's own, and the methods of a key: crypto.Signer's Sign,
# crypto.Decrypter's Decrypt, ecdh's ECDH.
_GO_CURVES = {"p224": "P-224", "p256": "P-256", "p384": "P-384", "p521": "P-521"}
register(
    _exact_lib("go", ("crypto/rsa",), "RSA", None, "Go's crypto/rsa", sized=True,
               functions=("GenerateKey", "GenerateMultiPrimeKey", "SignPKCS1v15", "SignPSS", "VerifyPKCS1v15", "VerifyPSS", "EncryptOAEP",
                          "DecryptOAEP", "EncryptPKCS1v15", "DecryptPKCS1v15", "DecryptPKCS1v15SessionKey"),
               binds=("PrivateKey",), methods=("Sign", "Decrypt")),
    _exact_lib("go", ("crypto/ecdsa",), "ECDSA", None, "Go's crypto/ecdsa", curves=_GO_CURVES,
               functions=("GenerateKey", "Sign", "SignASN1", "Verify", "VerifyASN1"), binds=("PrivateKey",), methods=("Sign",)),
    _exact_lib("go", ("crypto/ed25519", "golang.org/x/crypto/ed25519"), "Ed25519", None, "Go's crypto/ed25519",
               functions=("GenerateKey", "NewKeyFromSeed", "Sign", "Verify", "VerifyWithOptions"), binds=("PrivateKey",), methods=("Sign",)),
    _exact_lib("go", ("crypto/dsa",), "DSA", None, "Go's crypto/dsa", functions=("GenerateKey", "GenerateParameters", "Sign", "Verify")),
    _exact_lib("go", ("crypto/ecdh",), "X25519", None, "Go's crypto/ecdh", binds=("X25519",), methods=("GenerateKey", "ECDH")),
    *(_exact_lib("go", ("crypto/ecdh",), "ECDH", curve, "Go's crypto/ecdh", binds=(name,), methods=("GenerateKey", "ECDH"))
      for name, curve in (("P256", "P-256"), ("P384", "P-384"), ("P521", "P-521"), ("PrivateKey", None))),
    _exact_lib("go", ("golang.org/x/crypto/curve25519",), "X25519", None, "Go's x/crypto/curve25519",
               functions=("X25519", "ScalarMult", "ScalarBaseMult")),
    *(_exact_lib("go", (f"github.com/cloudflare/circl/dh/{name}",), family, None, f"circl's {name}", functions=("KeyGen", "Shared"))
      for name, family in (("x25519", "X25519"), ("x448", "X448"))),
    *(_exact_lib("go", (f"github.com/cloudflare/circl/sign/{name}",), family, None, f"circl's {name}",
                 functions=("GenerateKey", "NewKeyFromSeed", "Sign", "SignPh", "SignWithCtx", "Verify", "VerifyPh", "VerifyWithCtx", "VerifyAny"),
                 binds=("PrivateKey",), methods=("Sign",)) for name, family in (("ed25519", "Ed25519"), ("ed448", "Ed448"))),
)

# The second group: post-quantum libraries and the bindings of libsodium (each library's README; docs.rs for ml-dsa,
# fips203, fips204; pkg.go.dev for crypto/mlkem). Not read: noble's hybrids (`ml_kem768_x25519`), openpgp's default ECC key.
_KEM, _SIGN = ("keygen", "encapsulate", "decapsulate"), ("keygen", "sign", "verify")
_SLH = tuple(f"slh_dsa_{h}_{n}{s}" for h in ("sha2", "shake") for n in (128, 192, 256) for s in "fs")
_SODIUM_SIGN = ("keypair", "seed_keypair", "detached", "open", "verify_detached", "init", "update", "final_create", "final_verify")
_SODIUM_BOX = ("keypair", "seed_keypair", "easy", "open_easy", "detached", "open_detached", "beforenm", "easy_afternm", "open_easy_afternm",
               "seal", "seal_open")
register(
    _exact_lib("js", ("@noble/post-quantum",), "ML-KEM", None, "@noble/post-quantum", functions=_of(("ml_kem512", "ml_kem768", "ml_kem1024"), _KEM)),
    _exact_lib("js", ("@noble/post-quantum",), "ML-DSA", None, "@noble/post-quantum", functions=_of(("ml_dsa44", "ml_dsa65", "ml_dsa87"), _SIGN)),
    _exact_lib("js", ("@noble/post-quantum",), "SLH-DSA", None, "@noble/post-quantum", functions=_of(_SLH, _SIGN)),
    _exact_lib("js", ("mlkem",), "ML-KEM", None, "mlkem", binds=("MlKem512", "MlKem768", "MlKem1024"),
               methods=("generateKeyPair", "deriveKeyPair", "encap", "decap")),
    _exact_lib("js", ("libsodium-wrappers", "libsodium-wrappers-sumo"), "Ed25519", None, "libsodium.js",
               functions=("crypto_sign", *(f"crypto_sign_{n}" for n in _SODIUM_SIGN))),
    _exact_lib("js", ("libsodium-wrappers", "libsodium-wrappers-sumo"), "X25519", None, "libsodium.js",
               functions=(*(f"crypto_box_{n}" for n in _SODIUM_BOX), "crypto_scalarmult", "crypto_scalarmult_base",
                          *(f"crypto_kx_{n}" for n in ("keypair", "seed_keypair", "client_session_keys", "server_session_keys")))),
    _exact_lib("js", ("openpgp",), "RSA", None, "OpenPGP.js", functions=("generateKey",), needs=("rsa",), sized=True),
    _exact_lib("js", ("ed25519",), "Ed25519", None, "ed25519", functions=("MakeKeypair", "Sign", "Verify")),
    _exact_lib("py", ("libnacl",), "Ed25519", None, "libnacl", binds=("sign.Signer", "sign.Verifier"), methods=("sign", "signature", "verify"),
               functions=("crypto_sign_keypair", "crypto_sign", "crypto_sign_detached", "crypto_sign_open", "crypto_sign_seed_keypair")),
    _exact_lib("py", ("libnacl",), "X25519", None, "libnacl", binds=("public.Box", "sealed.SealedBox"), methods=("encrypt", "decrypt"),
               functions=("crypto_box_keypair", "crypto_box", "crypto_box_open", "crypto_box_seal", "crypto_box_seal_open", "crypto_scalarmult_base")),
    _exact_lib("rs", ("ml_dsa",), "ML-DSA", None, "RustCrypto's ml-dsa", binds=("SigningKey", "VerifyingKey", "ExpandedSigningKey"),
               functions=(*_of(("MlDsa44", "MlDsa65", "MlDsa87"), ("key_gen", "from_seed")), "SigningKey.generate"),
               methods=("sign", "try_sign", "sign_deterministic", "sign_randomized", "verify", "verify_with_context")),
    _exact_lib("rs", ("fips204",), "ML-DSA", None, "fips204", binds=_of(("ml_dsa_44", "ml_dsa_65", "ml_dsa_87"), ("PrivateKey", "PublicKey")),
               functions=(*_of(("ml_dsa_44", "ml_dsa_65", "ml_dsa_87"), ("try_keygen", "try_keygen_with_rng")),
                          *_of(("ml_dsa_44.KG", "ml_dsa_65.KG", "ml_dsa_87.KG"), ("try_keygen", "try_keygen_with_rng", "keygen_from_seed"))),
               methods=("try_sign", "try_sign_with_rng", "try_hash_sign", "verify", "hash_verify")),
    _exact_lib("rs", ("fips203",), "ML-KEM", None, "fips203", binds=_of(("ml_kem_512", "ml_kem_768", "ml_kem_1024"), ("EncapsKey", "DecapsKey")),
               functions=_of(("ml_kem_512.KG", "ml_kem_768.KG", "ml_kem_1024.KG"), ("try_keygen", "try_keygen_with_rng", "keygen_from_seed")),
               methods=("try_encaps", "try_encaps_with_rng", "try_decaps")),
    _exact_lib("go", ("crypto/mlkem",), "ML-KEM", None, "Go's crypto/mlkem", functions=("GenerateKey768", "GenerateKey1024"),
               binds=("NewDecapsulationKey768", "NewDecapsulationKey1024", "NewEncapsulationKey768", "NewEncapsulationKey1024", "DecapsulationKey768",
                      "DecapsulationKey1024", "EncapsulationKey768", "EncapsulationKey1024"), methods=("Encapsulate", "Decapsulate")),
)
