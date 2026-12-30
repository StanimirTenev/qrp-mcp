"""Row 1016: every spelling of the catalogue, written in more than one layout.

A spelling was tested in one layout and one file, and five documented spellings were missed inside
closed pairs for it (rows 558, 608, 711, 865, 894). The layouts are made here from the catalogue
itself, so a new spelling is covered when it is added:

  many_lines  every argument of the calls on the expected line on a line of its own
  one_line    a call the catalogue writes over several lines, on one
  chain       a line break before each `.name(` (after the dot in Go)
  list        a configuration value followed by another one in the same list
  extension   another extension of the same format, taking them in turn from case to case
  import      the other form of the same import

`layout(name, text, file, lines)` gives the files to scan, or the reason the layout does not apply;
no case is left out without one. `facts` is what the scan says about a case -- family, parameter
set, curve, size, role, whether it is a use, and the hybrid names -- and a layout must say all that
the catalogue's own layout says, not only the halves of a hybrid.

`python tests/_layouts.py` (PYTHONPATH=src) prints what each layout loses."""

from __future__ import annotations

import collections
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

LAYOUTS = ("many_lines", "one_line", "chain", "list", "extension", "import")

_PARENS = {"c", "h", "cc", "cpp", "java", "kt", "cs", "vb", "ps1", "psm1", "js", "ts", "py", "go", "rs", "sol",
           "vy", "circom", "php", "rb"}
_CHAINS = {"java", "kt", "cs", "js", "ts", "rs", "go", "rb"}
_EXTENSIONS = {"c": ("h", "cc", "cpp", "cxx", "hpp", "hh"), "cpp": ("cc", "cxx"), "js": ("mjs", "cjs", "ts"),
               "ts": ("mts", "cts"), "yml": ("yaml",), "yaml": ("yml",), "ps1": ("psm1",), "psm1": ("ps1",),
               "cmd": ("bat",), "bat": ("cmd",), "sh": ("bash",), "csproj": ("vbproj",), "vbproj": ("csproj",),
               "pem": ("crt", "cer", "key"), "crt": ("cer", "pem"), "rb": ("rake",)}
_LISTS = {"ike": ",", "tlsgroups": ":", "ssh": ","}
# Another value of the same setting, of a family the case does not name: a list of two sizes of one
# family keeps the smaller (key_size_on_line), which is not a layout's doing.
_NEIGHBOUR = {"ike": "aes256-sha256", "tlsgroups": "X25519", "ssh": "ssh-ed25519"}
_NEIGHBOUR_OF = {"kexalgorithms": "curve25519-sha256", "authby": "secret"}
_STRING = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`[^`\n]*`')


def _blank(text: str, ext: str) -> str:
    """Strings and comments as spaces of the same length."""
    text = _STRING.sub(lambda m: '"' + " " * (len(m.group(0)) - 2) + '"', text)
    mark = r"#" if ext in ("py", "vy", "rb", "ps1", "psm1") else r"'" if ext == "vb" else r"//"
    return re.sub(mark + r"[^\n]*", lambda m: " " * len(m.group(0)), text)


def _statement(bare: list[str], n: int) -> tuple[int, int]:
    """The lines of the call that line `n` (0-based) belongs to, by its open parentheses."""
    first = depth = 0
    for i, line in enumerate(bare):
        if depth <= 0:
            first, depth = i, 0
        depth += line.count("(") - line.count(")")
        if i >= n and depth <= 0:
            return first, i
    return first, len(bare) - 1


def _many_lines(text: str, ext: str, lines: list[int]) -> str | None:
    rows, bare = text.split("\n"), _blank(text, ext).split("\n")
    changed = False
    for n in sorted({x - 1 for x in lines}, reverse=True):
        line, code = rows[n], bare[n]
        if code.lstrip().startswith("#") and ext in ("c", "cpp") or line.rstrip().endswith("\\"):
            continue
        out, depth = [], 0
        for i, ch in enumerate(line):
            c = code[i]
            nxt = code[i + 1:].lstrip()[:1]
            depth += (c == "(") - (c == ")")
            if c == ")" and ext not in ("go", "vb") and out[-1:] != ["("] and code[:i].rstrip()[-1:] != "(":
                out.append("\n    ")
            out.append(ch)
            if (c == "(" and nxt not in (")", "")) or (c == "," and depth > 0 and nxt):
                out.append("\n        ")
        new = "".join(out)
        if new != line:
            rows[n], changed = new, True
    return "\n".join(rows) if changed else None


def _one_line(text: str, ext: str, lines: list[int]) -> str | None:
    rows, bare = text.split("\n"), _blank(text, ext).split("\n")
    changed = False
    for n in sorted({x - 1 for x in lines}, reverse=True):
        a, b = _statement(bare, n)
        if b <= a or any("//" in r or "{" in r for r in bare[a:b]):
            continue
        rows[a:b + 1] = [rows[a].rstrip() + "".join(
            (" " if r[-1:] == "," else "") + s.strip() for r, s in zip([x.rstrip() for x in rows[a:b]], rows[a + 1:b + 1]))]
        bare, changed = _blank("\n".join(rows), ext).split("\n"), True
    return "\n".join(rows) if changed else None


def _chain(text: str, ext: str, lines: list[int]) -> str | None:
    rows, bare = text.split("\n"), _blank(text, ext).split("\n")
    changed = False
    for n in sorted({x - 1 for x in lines}, reverse=True):
        if bare[n].lstrip().startswith(("import ", "using ", "package ", "@")):
            continue
        dots = [m.start() for m in re.finditer(r"(?<=[\w)\]>])\.(?=[A-Za-z_]\w*(?:::<[^>]*>)?\s*\()", bare[n])]
        for d in reversed(dots):
            cut = d + 1 if ext == "go" else d
            rows[n] = rows[n][:cut] + "\n        " + rows[n][cut:]
            changed = True
    return "\n".join(rows) if changed else None


def _import(text: str, ext: str) -> str | None:
    new = text
    if ext in ("js", "ts"):
        if re.search(r"\brequire\(", text):
            new = re.sub(r"(?m)^(?:const|let|var) (\w+) = require\((['\"][^'\"]+['\"])\)", r"import \1 from \2", new)
            new = re.sub(r"(?m)^(?:const|let|var) \{([^}]*)\} = require\((['\"][^'\"]+['\"])\)",
                         lambda m: "import {" + m.group(1).replace(":", " as") + "} from " + m.group(2), new)
        else:
            new = re.sub(r"(?m)^import (?:\* as )?(\w+) from (['\"][^'\"]+['\"])", r"const \1 = require(\2)", new)
            new = re.sub(r"(?m)^import \{([^}]*)\} from (['\"][^'\"]+['\"])",
                         lambda m: "const {" + m.group(1).replace(" as ", ": ") + "} = require(" + m.group(2) + ")", new)
    elif ext == "py":
        new = re.sub(r"(?m)^from ([\w.]+) import ([\w, ]+)$", r"from \1 import (\n    \2,\n)", new)
    elif ext == "go":
        def alias(m: re.Match) -> str:
            name = m.group(3).rsplit("/", 1)[-1]
            if not re.search(rf"(?<![\w.]){re.escape(name)}\.", text):
                return m.group(0)
            renamed.append(name)
            return f'{m.group(1)}{m.group(2) or ""}x{name} "{m.group(3)}"'
        renamed: list[str] = []
        new = re.sub(r'(?m)^([ \t]*)(import )?"([\w./-]+)"', alias, new)
        for name in renamed:
            new = re.sub(rf"(?<![\w./\"]){re.escape(name)}\.", f"x{name}.", new)
    elif ext == "rs":
        new = re.sub(r"(?m)^use ((?:\w+::)+)(\w+);", r"use \1{\2};", new)
    return new if new != text else None


def layout(name: str, op: str, text: str, file: str, lines: list[int], turn: int = 0) -> tuple[dict[str, str] | None, str]:
    """({file: text}, "") for the layout, or (None, why it does not apply)."""
    base = file.rsplit("/", 1)[-1]
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    if name == "extension":
        others = _EXTENSIONS.get(ext, ())
        stem = file[:-len(ext)] if ext else file
        return ({stem + others[turn % len(others)]: text}, "") if others else (None, f"{base}: the format has one file name here")
    if name == "list":
        if op not in _LISTS:
            return None, "the spelling is not a value of a configuration list"
        rows = text.split("\n")
        done = False
        for n in {x - 1 for x in lines}:
            m = re.search(r"([\w@.\-:,+?*/]+)([\"']?;?\s*)$", rows[n])
            word = re.match(r"\s*(\w*)", rows[n]).group(1).lower()
            if word in ("auth", "leftauth", "rightauth", "auth2"):
                continue                    # one value (swanctl.conf, ipsec.conf: auth = <type>)
            if m and not (_blank(rows[n], "conf").lstrip().startswith("#")) and re.search(r"[\s=]", rows[n][:m.start()].strip() + " "):
                rows[n] = rows[n][:m.end(1)] + _LISTS[op] + _NEIGHBOUR_OF.get(word, _NEIGHBOUR[op]) + m.group(2)
                done = True
        return ({file: "\n".join(rows)}, "") if done else (None, "no value ends the line")
    if name == "import":
        if ext not in ("js", "ts", "py", "go", "rs"):
            return None, "the language names no library in an import the scan depends on"
        new = _import(text, ext)
        return ({file: new}, "") if new else (None, "no import with another form")
    if ext not in _PARENS:
        return None, "the format has no call to break over lines"
    if name == "chain" and ext not in _CHAINS:
        return None, "the language does not continue a statement at a dot"
    new = {"many_lines": _many_lines, "one_line": _one_line, "chain": _chain}[name](text, ext, lines)
    if new is None:
        return None, {"many_lines": "no call with an argument on the line", "one_line": "written on one line already",
                      "chain": "no method call on the line"}[name]
    return {file: new}, ""


def cases():
    """(id, operation, text, file, expected lines) for each spelling and variant of the catalogue."""
    import test_operation_closure as closure
    if "MLDSA65_SPKI_PEM" not in closure._MADE:
        import _pqc_material
        closure._MADE.update(_pqc_material.make())
    for param in closure._cases():
        op, _eco, s = param.values
        if "material" in s:
            text = None
        else:
            with tempfile.TemporaryDirectory() as d:
                closure._write(Path(d), s)
                text = (Path(d) / s["file"]).read_text(encoding="utf-8")
        found = [r["match"]["line"] for r in s["expect"].get("rows", []) if "line" in r["match"] and not r.get("absent")]
        yield param.id, op, text, s["file"], found or list(range(1, len((text or "").split("\n")) + 1))


_SAID = ("algorithm", "parameter_set", "curve", "key_size", "role", "algorithm_family")
_NOT_USES = ("comment", "ban", "import", "declaration", "reference", "identifier")


def facts(result: dict, prefix: str) -> set[tuple]:
    out = set()

    def walk(value, where: str) -> None:
        if isinstance(value, dict):
            if isinstance(value.get("path"), str) and (value["path"] + "/").startswith(prefix):
                said = tuple((k, str(value[k])) for k in _SAID
                             if value.get(k) not in (None, "undetermined"))
                if said:
                    out.add((where, value.get("evidence_kind") not in _NOT_USES, *said))
                return
            for key, item in value.items():
                walk(item, key)
        elif isinstance(value, list):
            for item in value:
                walk(item, where)

    walk(result["evidence"], "evidence")
    for h in result.get("hybrid_names") or []:
        if (h["path"] + "/").startswith(prefix):
            out.add(("hybrid_names", str(h.get("name") or h.get("hybrid"))))
    return out


def scan_all(trees: dict[str, dict[str, str]], scan) -> dict[str, set[tuple]]:
    """facts of each tree, scanned together: one directory per tree. A repository's own places
    (.github, a Jenkinsfile at the root) are read from the root, so those are scanned alone."""
    out: dict[str, set[tuple]] = {}
    together = {k: v for k, v in trees.items() if not any("/" in f or f.startswith((".", "Dockerfile")) for f in v)}
    for group in ([together] if together else []) + [{k: v} for k, v in trees.items() if k not in together]:
        with tempfile.TemporaryDirectory() as d:
            alone = len(group) == 1
            where = {}
            for n, (key, files) in enumerate(group.items()):
                where[key] = "" if alone else f"c{n:05d}/"
                for file, text in files.items():
                    path = Path(d) / where[key] / file
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding="utf-8")
            result = scan(d)
            for key, prefix in where.items():
                out[key] = facts(result, prefix)
    return out


# What a layout loses and why it stays: read by test_batch062_1016.py, which fails for a loss that
# is not here and for one here that is no longer lost.
_SETTING = ("the ECDH row was the word in `ssl_ecdh_curve`; it goes when the list names a group of a family "
            "(detectors._drop_ecdh_named_only_by_the_setting)")
KNOWN = {
    **{f"tlsgroups/nginx/{name}/list": _SETTING for name in (
        "iana-gc256a", "iana-gc256b", "iana-gc256c", "iana-gc256d", "iana-gc512a", "iana-gc512b", "iana-gc512c",
        "iana-ffdhe2048", "iana-ffdhe3072", "iana-ffdhe4096", "iana-ffdhe6144", "iana-ffdhe8192",
        "nginx-ssl-ecdh-curve-auto")},
    "rng_source/Go/crypto-rand-reader/many_lines":
        "open: a one-line function whose result list and body are both broken over lines is taken for a definition",
    "sign/Solidity/rip7212-p256verify~v1/many_lines":
        "open: the RIP-7212 precompile rule reads `address(0x100)` and `staticcall` on one line of its own",
    **{f"apiname/Go/w9-go-crypto-ecdh-{name}/import":
        "open: the pattern for `ecdh.P256()` as an EC key does not read a renamed package; the call keeps its row"
       for name in ("c-generatekey", "c-generatekey~v1", "key-ecdh", "key-ecdh~v1")},
    **{f"apiname/JS/w9-mlkem-r-{name}~v1/import":
        "open: the parameter set is read from the name of the class, which `MlKem768 as Zz` leaves on the import"
       for name in ("generatekeypair", "encap", "decap")},
}


def lost(scan, ops=None, layouts=LAYOUTS) -> tuple[dict[str, list[str]], dict[str, str], int]:
    """({case/layout: facts the layout loses}, {case/layout: why it does not apply}, tried)."""
    trees, why = {}, {}
    for turn, (case, op, text, file, lines) in enumerate(cases()):
        if ops and not case.startswith(tuple(ops)):
            continue
        if text is None:
            why[case] = "a binary or a key made when the test runs: it has no lines to lay out"
            continue
        trees[case] = {file: text}
        for name in layouts:
            files, reason = layout(name, op, text, file, lines, turn)
            if files is None:
                why[f"{case}/{name}"] = reason
                continue
            for other, new in files.items():
                key = f"{case}/{name}" + (":" + other.rsplit(".", 1)[-1] if name == "extension" else "")
                trees[key] = {other: new}
    said: dict[str, set[tuple]] = {}
    keys = list(trees)
    for i in range(0, len(keys), 1500):
        said.update(scan_all({k: trees[k] for k in keys[i:i + 1500]}, scan))
    out = {}
    for key in keys:
        case = key.rsplit("/", 1)[0]
        if case in trees and key != case:
            # An import line is an import in one form and a call in the other (`require`).
            same = 1 if key.endswith("/import") else 2
            gone = [f for f in said[case]
                    if not any(f[:same] == g[:same] and set(f[2:]) <= set(g[2:]) for g in said[key])]
            if gone:
                out[key] = sorted(map(str, gone))
    return out, why, len(trees) - sum(1 for k in trees if k.rsplit("/", 1)[0] not in trees)


if __name__ == "__main__":
    from qrp_mcp.scan import scan_directory
    gaps, reasons, tried = lost(lambda d: scan_directory(Path(d)), sys.argv[1:] or None)
    for key, gone in gaps.items():
        print(key, *gone, sep="\n    ")
    print(collections.Counter(k.split("/")[0] + "/" + k.split("/")[1] + "/" + k.rsplit("/", 1)[1] for k in gaps))
    print(collections.Counter(reasons.values()))
    print(f"{len(gaps)} of {tried} layouts lose something")
