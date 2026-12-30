"""Uses reached through one step of indirection (release E; 05-novi-merki metric T5).

The metamorphic pilot of 25.10.2026 rewrote five seeds sixteen ways without changing what
they do, and the scan lost five rewrites: a JS destructured alias, a string concatenated
from two literals (Java, JS) and a constant from another file (Java, JS). It kept four more
only through the import line, not the call: an aliased module (`rsa as keyalg`, Go
`asym "crypto/rsa"`).

Each case is resolved lexically, on the line, never by running anything:

  alias       `from ...asymmetric import rsa as keyalg`, Go `asym "crypto/rsa"`, Rust
              `use rsa::RsaPrivateKey as Priv;` (`Priv::new(` reads as the path): `keyalg.`
              and `asym.` read as `rsa.`, only where the alias's own line already names a
              family, and a row found that way must be of that family. JS `{ generateKeyPairSync:
              mk } = require('crypto')` (or `import { x as mk } from 'node:crypto'`): `mk(`
              reads as `generateKeyPairSync(`.
  literals    `"R" + "SA"` on one line folds to `"RSA"`, when the result is an algorithm name.
              A name assembled across statements or at run time stays out of reach.
  constant    `Algs.ASYM` (Java, `Algs.java` beside the file) and a name taken from a
              relative `require`/`import` (JS) or `from x import NAME` (Python, `x.py` beside
              the file) read as the string the other file assigns it, when that string is an
              algorithm name and is assigned once.

A row found only this way is added with the original line as its excerpt and says how it was
read (`; read through ...`), which also lowers its confidence one step. Rows the scan already
had are not touched, so nothing here can remove a finding.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable

from . import detectors
from . import pathname
from . import statements
from . import symuse

_PY_ALIAS = re.compile(r"^\s*(?:from\s+[\w.]+\s+)?import\s+(.+)$")
_PY_FROM = re.compile(r"^\s*from\s+([\w.]+)\s+import\b")
_RUST_USE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?use\s+")
_PY_AS = re.compile(r"([\w.]+)\s+as\s+(\w+)")
_GO_ALIAS = re.compile(r"^\s*(?:import\s+)?(\w+)\s+\"([\w./\-]+)\"")
_JS_DESTRUCTURE = re.compile(
    r"\{([^}]*)\}\s*=\s*require\(\s*['\"](?:node:)?crypto['\"]\s*\)"
    r"|import\s*\{([^}]*)\}\s*from\s*['\"](?:node:)?crypto['\"]")
_JS_PAIR = re.compile(r"(\w+)\s*(?::|\bas\b)\s*(\w+)")
_CONCAT = re.compile(r"([\"'])([^\"'\\]*)\1\s*\+\s*([\"'])([^\"'\\]*)\3")
_JAVA_CONST_USE = re.compile(r"(?<![\w.])([A-Z]\w*)\.([A-Z][A-Z0-9_]*)\b")
_JAVA_GETINSTANCE_NAME = re.compile(r"\bgetInstance\s*\(\s*([A-Za-z_]\w*)\s*[,)]")
_JS_REL_REQUIRE = re.compile(
    r"(?:const|let|var)\s+(?:\{([^}]*)\}|(\w+))\s*=\s*require\(\s*['\"](\.{1,2}/[^'\"]+)['\"]\s*\)"
    r"|import\s*\{([^}]*)\}\s*from\s*['\"](\.{1,2}/[^'\"]+)['\"]")
_PY_REL_IMPORT = re.compile(r"^\s*from\s+(\.?)(\w+)\s+import\s+([\w\s,]+)$")
_ASSIGN = r"(?:^|[\s{{,]|\bexports\.|\bconst\s+|\blet\s+|\bvar\s+){name}\s*[:=]\s*([\"'])([^\"'\\]*)\1"
_LIMIT = 1 << 20
# One import path of two families: Go's crypto/des and RustCrypto's des hold DES and triple DES.
_MEMBERS = {"DES": ("DES", "3DES"), "3DES": ("DES", "3DES")}
_JS_EXT = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")
# The extensions _aliases and _constants find anything in. A file of any other is passed
# over without walking its lines: curl's C files spent 2 s there finding nothing (3c).
_ALIAS_EXT = {".py", ".go", ".rs", *_JS_EXT}
_CONSTANT_EXT = {".java", ".py", *_JS_EXT}


def _vocabulary() -> set[str]:
    return {k.upper() for table in (detectors._JCA_NAME_FAMILY, detectors._FETCH_NAME_FAMILY,
                                    detectors._KEY_TYPE_FAMILY, detectors._VALUE_FAMILY)
            for k in table}


_VOCABULARY: set[str] | None = None


def _is_algorithm_name(value: str) -> bool:
    global _VOCABULARY
    if _VOCABULARY is None:
        _VOCABULARY = _vocabulary()
    head = value.strip().upper()
    return bool(head) and (head in _VOCABULARY or head.split("/")[0] in _VOCABULARY
                           or detectors._algorithm_value(value) is not None)


def _read(path: Path, root: Path) -> list[str] | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _LIMIT:
            return None
        if not path.resolve().is_relative_to(root.resolve()):
            return None
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _assigned_once(lines: list[str], name: str, pattern: str = _ASSIGN) -> str | None:
    # Compiled once, and asked only of the lines holding the name, which every match spells
    # out (release 3c: per line it was formatted and looked up again, 4% of a curl scan).
    assignment = re.compile(pattern.format(name=re.escape(name)))
    values = {m.group(2) for text in lines if name in text
              for m in assignment.finditer(text)}
    if len(values) == 1:
        value = values.pop()
        return value if _is_algorithm_name(value) else None
    return None


def _rust_aliases(lines: list[str]) -> list[tuple[str, str]]:
    """(alias, path) of each `use path::Name as Alias;`, nested braces and several lines included."""
    out, held = [], ""
    for text in lines:
        code = text.split("//", 1)[0].strip()
        if held or _RUST_USE.match(code):
            held = f"{held} {code}"
            if ";" in code or len(held) > 2000:
                tree = _RUST_USE.sub("", held.strip(), count=1).split(";", 1)[0]
                if " as " in tree:
                    out += [(local, path.replace(".", "::")) for local, path in symuse._rust_use(tree, "")
                            if local not in ("_", path.rsplit(".", 1)[-1])]
                held = ""
    return out


def _aliases(lines: list[str], ext: str, families_of: Callable[[str], set[str]]
             ) -> list[tuple[re.Pattern[str], str, str, set[str] | None]]:
    """(use pattern, replacement, how, families allowed or None) for each alias in the file."""
    out = []
    if ext not in _ALIAS_EXT:
        return out
    if ext == ".rs":
        for alias, path in _rust_aliases(lines) if any(" as " in text for text in lines) else ():
            families = families_of(f"use {path};")
            if families:
                out.append((re.compile(rf"(?<![\w.:]){re.escape(alias)}(?=\s*(?:::|\())"), path,
                            f"the alias {alias} for {path}", families))
        return out
    in_import = False
    for text in lines:
        if ext == ".go":
            stripped = text.strip()
            if stripped.startswith("import ("):
                in_import = True
                continue
            if in_import and stripped.startswith(")"):
                in_import = False
            if not (in_import or stripped.startswith("import ")):
                continue
        if ext == ".py" and " as " in text:
            match = _PY_ALIAS.match(text)
            if match:
                module = _PY_FROM.match(text)
                for target, alias in _PY_AS.findall(match.group(1)):
                    canonical = target.rsplit(".", 1)[-1]
                    # The import's line, and the name with its module: `hashlib.md5`.
                    families = alias != canonical and (families_of(text.strip()) | (
                        families_of(f"{module.group(1)}.{target}") if module else set()))
                    if families:
                        out.append((re.compile(rf"(?<![\w.]){re.escape(alias)}(?=\s*[.(])"),
                                    canonical, f"the alias {alias} for {canonical}", families))
        elif ext == ".go" and '"' in text:
            match = _GO_ALIAS.match(text)
            if match and match.group(1) not in ("import", "_"):
                alias, canonical = match.group(1), match.group(2).rsplit("/", 1)[-1]
                families = alias != canonical and families_of(text.strip())
                if families:
                    out.append((re.compile(rf"(?<![\w.]){re.escape(alias)}(?=\.)"), canonical,
                                f"the alias {alias} for {canonical}", families))
        elif ext in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx") and "crypto" in text:
            for match in _JS_DESTRUCTURE.finditer(text):
                for target, alias in _JS_PAIR.findall(match.group(1) or match.group(2) or ""):
                    if alias != target:
                        out.append((re.compile(rf"(?<![\w.]){re.escape(alias)}(?=\s*\()"),
                                    target, f"the alias {alias} for {target}", None))
    return out


def _constants(path: Path, lines: list[str], ext: str, root: Path
               ) -> list[tuple[re.Pattern[str], str, str]]:
    """(use pattern, quoted value, how) for constants another file assigns."""
    out: list[tuple[re.Pattern[str], str, str]] = []
    if ext not in _CONSTANT_EXT:
        return out
    here = path.parent
    if ext == ".java":
        classes: dict[str, list[str] | None] = {}
        for text in lines:
            if "(" not in text:
                continue
            for cls, name in _JAVA_CONST_USE.findall(text):
                if cls not in classes:
                    classes[cls] = (_read(here / f"{cls}.java", root)
                                    if cls != pathname.stem(path) else None)
                other = classes[cls]
                if other is None:
                    continue
                value = _assigned_once(other, name, r"\bstatic\s+final\s+String\s+{name}\s*="
                                                    r"\s*(\")([^\"]*)\"\s*;")
                if value:
                    out.append((re.compile(rf"(?<![\w.]){cls}\.{name}\b"), f'"{value}"',
                                f"the constant {cls}.{name} in {cls}.java"))
        # apiname/Java closure (zatv-a): the name given to a JCA getInstance through a String
        # constant of the same file, `static final String ALGORITHM = "RSA";` then
        # `Cipher.getInstance(ALGORITHM)`. Only in the call's argument, and only a constant
        # the file assigns once; any value, since what getInstance takes is a name.
        for name in sorted({m.group(1) for text in lines if "getInstance" in text
                            for m in _JAVA_GETINSTANCE_NAME.finditer(text)}):
            assignment = re.compile(rf"\b(?:final\s+)?String\s+{re.escape(name)}\s*=\s*\"([^\"\\]+)\"\s*;")
            values = {m.group(1) for text in lines if name in text for m in assignment.finditer(text)}
            # Row 1025: assigned another name later (`if (b) a = "RSA";`), it is a choice of two.
            again = re.compile(rf"(?:^|[;{{}})])\s*{re.escape(name)}\s*=\s*\"([^\"\\]+)\"\s*;")
            values |= {m.group(1) for text in lines if name in text for m in again.finditer(text)}
            value = values.pop() if len(values) == 1 else None
            if value:
                out.append((re.compile(rf"(\bgetInstance\s*\(\s*){name}\b"), rf'\g<1>"{value}"',
                            f"the constant {name} of this file"))
                continue
            # Row 715 (06.12.2026): the name is a String parameter of the method around the call
            # (`fresh(String alg)` ... `KeyPairGenerator.getInstance(alg)`), and the file calls that
            # method with a literal in its place (`fresh("RSA")`). Only one method declares the
            # parameter, and only where every call of it in the file passes the same literal.
            parameter = re.compile(rf"\b(\w+)\s*\(([^()]*\bString\s+{re.escape(name)}\b[^()]*)\)"
                                   rf"\s*(?:throws\s+[\w.,\s]+)?\{{")
            methods = {(m.group(1), m.group(2)) for text in lines for m in parameter.finditer(text)
                       if m.group(1) not in ("if", "for", "while", "switch", "catch")}
            if len(methods) != 1:
                continue
            method, params = methods.pop()
            names = [p.strip().split()[-1] if p.strip() else "" for p in params.split(",")]
            if name not in names:
                continue
            position = names.index(name)
            calls = re.compile(rf"(?<![\w.]){re.escape(method)}\s*\(([^()]*)\)")
            passed = set()
            for text in lines:
                if parameter.search(text):
                    continue
                for m in calls.finditer(text):
                    args = [a.strip() for a in m.group(1).split(",")]
                    if position < len(args):
                        passed.add(args[position])
            literal = passed.pop() if len(passed) == 1 else None
            if literal and re.fullmatch(r'"[^"\\]+"', literal) and _is_algorithm_name(literal[1:-1]):
                out.append((re.compile(rf"(\bgetInstance\s*\(\s*){name}\b"), rf"\g<1>{literal}",
                            f"the parameter {name} of {method}, given {literal} in this file"))
    elif ext in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"):
        for text in lines:
            for m in _JS_REL_REQUIRE.finditer(text):
                names, module, spec = m.group(1) or m.group(4), m.group(2), m.group(3) or m.group(5)
                other = None
                for suffix in ("", ".js", ".mjs", ".cjs", ".ts", "/index.js"):
                    other = _read(here / f"{spec}{suffix}", root)
                    if other is not None:
                        break
                if other is None:
                    continue
                if names:
                    for part in names.split(","):
                        bits = re.findall(r"\w+", part)
                        if not bits:
                            continue
                        source, local = bits[0], bits[-1]
                        value = _assigned_once(other, source)
                        if value:
                            out.append((re.compile(rf"(?<![\w.'\"]){local}\b(?!\s*[:=(])"),
                                        f"'{value}'", f"the constant {source} in {spec}"))
                elif module:
                    for name in sorted(set(re.findall(rf"\b{module}\.(\w+)", "\n".join(lines)))):
                        value = _assigned_once(other, name)
                        if value:
                            out.append((re.compile(rf"(?<![\w.]){module}\.{name}\b"),
                                        f"'{value}'", f"the constant {name} in {spec}"))
    elif ext == ".py":
        for text in lines:
            m = _PY_REL_IMPORT.match(text)
            if not m:
                continue
            other = _read(here / f"{m.group(2)}.py", root)
            if other is None:
                continue
            for name in re.findall(r"\w+", m.group(3)):
                value = _assigned_once(other, name, r"^{name}\s*(?::\s*\w+\s*)?=\s*([\"'])([^\"'\\]*)\1")
                if value:
                    out.append((re.compile(rf"(?<![\w.'\"]){name}\b(?!\s*=)"), f'"{value}"',
                                f"the constant {name} in {m.group(2)}.py"))
    return out


def _fold(text: str) -> str:
    previous = None
    while previous != text:
        previous = text
        text = _CONCAT.sub(lambda m: (m.group(0) if not _is_algorithm_name(m.group(2) + m.group(4))
                                      else f"{m.group(1)}{m.group(2)}{m.group(4)}{m.group(1)}"),
                           text)
    return text


def resolve(path: Path, rel_path: str, lines: list[str], found: list[dict[str, Any]],
            root: Path, scan: Callable[..., list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """The rows reached only through an alias, a folded literal or another file's constant."""
    ext = pathname.suffix(path).lower()
    # Row 1016: a call over several lines is read on its first one (statements.py).
    lines, spans = statements.whole_lines(lines, ext)
    first_of = {n + 1: first + 1 for first, last in spans for n in range(first, last + 1)}
    known: dict[str, set[str]] = {}

    def families_of(text: str) -> set[str]:
        # S2 (0.63.0): the families the import names, read from the import alone. They were taken from
        # `found`, where an import row is gone once the family is spelled plainly anywhere in the
        # file: one `RSA.generate(2048)` hid every `Keys.generate(1024)`.
        if text not in known:
            known[text] = {family for f in scan(path, rel_path, [text])
                           if f.get("evidence_kind") not in ("comment", "ban")
                           for family in _MEMBERS.get(f["algorithm"], (f["algorithm"],))}
        return known[text]
    aliases = _aliases(lines, ext, families_of)
    constants = _constants(path, lines, ext, root)
    changed: dict[int, tuple[str, list[str], set[str] | None]] = {}
    # Without an alias or a constant, only folding can change a line, and it needs a plus
    # and a quote: the other lines are not walked (release 3c).
    numbered = (enumerate(lines, 1) if aliases or constants else
                ((n, t) for n, t in enumerate(lines, 1)
                 if "+" in t and ('"' in t or "'" in t)))
    for number, text in numbered:
        new, how = text, []
        # The families a row found through a Python or Go alias may have: the alias line's.
        # None while nothing restricts the line (a JS alias, a constant, folded literals).
        allowed: set[str] | None = None
        for pattern, canonical, said, families in aliases:
            replaced = pattern.sub(canonical, new)
            if replaced != new:
                new = replaced
                how.append(said)
                if families is not None:
                    allowed = (allowed or set()) | families
        # Asked only where a constant could be replaced: two regexes on every line of
        # every file was most of this function's time.
        if constants and "(" in new and not (_JS_REL_REQUIRE.search(text)
                                             or _PY_REL_IMPORT.match(text)):
            for pattern, value, said in constants:
                if "(" not in new:
                    break       # and no replacement can bring one back
                replaced = pattern.sub(value, new)
                if replaced != new:
                    new = replaced
                    how.append(said)
        # _CONCAT needs a quote beside the plus.
        if "+" in new and ('"' in new or "'" in new):
            folded = _fold(new)
            if folded != new:
                new = folded
                how.append("literals concatenated on the line")
        if new != text:
            changed[number] = (new, how, allowed)
    if not changed:
        return []
    rewritten = [changed[n][0] if n in changed else t for n, t in enumerate(lines, 1)]
    # A row that is only a comment's word or a variable's name does not stand for the call beside it
    # (`rsa_key = Keys.generate(1024)`, `Keys.generate(1024)  # RSA`): the call takes its place.
    have, weak = set(), {}
    for f in found:
        place = (first_of.get(f["line"], f["line"]), f["algorithm"])
        if f.get("evidence_kind") in ("comment", "identifier"):
            weak.setdefault(place, f)
        else:
            have.add(place)
    out = []
    for f in scan(path, rel_path, rewritten):
        line = f["line"]
        if line not in changed or (line, f["algorithm"]) in have:
            continue
        if f.get("evidence_kind") in ("comment", "ban"):
            continue
        _, how, allowed = changed[line]
        if allowed is not None and f["algorithm"] not in allowed:
            continue
        have.add((line, f["algorithm"]))
        f["excerpt"] = lines[line - 1].strip()[:200]
        f["description"] = f"{f['description']}; read through {', '.join(how)}"
        held = weak.get((line, f["algorithm"]))
        if held is None:
            out.append(f)
        elif f.get("evidence_kind") != "identifier":
            held.clear()
            held.update(f)
    return out
