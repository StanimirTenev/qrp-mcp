"""Every rule of data/symuse.json as a program: each alternative of each key once in a using
position (`found`), and the same text as a comment, as a string, and with the library replaced
by another one (`not found`). Run it to write the answers the Rust test reads."""
from __future__ import annotations

import itertools
import json
import re
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "crates/qrpscan/tests/fixtures/symuse_rules.json"
SAMPLES = ["SHA256", "sha256", "Sha256", "SHA3_256", "AES", "aes", "aes_256_gcm", "AES_256_GCM", "Aes256", "AES256",
           "Aes256Gcm", "AESGCM", "SHA256Digest", "Sha256Digest", "AESEngine", "AesEngine", "sha256Hex", "hmacSha256Hex",
           "HMAC_SHA256", "PBKDF2_HMAC_SHA256", "CHACHA20_POLY1305", "AES_CBC", "md5", "MD5", "Aes256Ctr"]
WANTED = {"@hash": "sha512", "@cipher": "aes-128-cbc", "@mac": "HMAC", "@kdf": "HKDF", "@password": "bcrypt",
          "@": "AES", "@generic": ""}
FILE = {"Python": "a.py", "Go": "a.go", "Java": "A.java", "JS": "a.js", "C#": "A.cs", "Rust": "a.rs", "C": "a.c",
        "Ruby": "a.rb", "PHP": "a.php", "Perl": "a.pl", "Swift": "a.swift"}


def spellings(key: str) -> list[str]:
    """Every alternative of a key; `{}` stays; a free word is one word."""
    key = re.sub(r"\[\\w-\]\+|\\w\+", "v1", key).replace(r"\w*", "").replace("x?", "(x)?")
    parts = re.split(r"(\([^()]*\)\??)", key)
    if any("(" in p for p in parts[::2]):          # nested: open the inner ones first
        inner = re.search(r"\([^()]*\)\??", key)
        body = inner[0].rstrip("?")[1:-1].split("|") + ([""] if inner[0].endswith("?") else [])
        return [s for b in body for s in spellings(key[:inner.start()] + b + key[inner.end():])]
    options = [[p] if i % 2 == 0 else p.rstrip("?")[1:-1].split("|") + ([""] if p.endswith("?") else [])
               for i, p in enumerate(parts)]
    return ["".join(x) for x in itertools.product(*options)]


def _answers(symuse, lang: str, name: str) -> str | None:
    """The key that answers for a name: the first that matches and gives an algorithm."""
    for rx, key, value, _ in symuse._rules(lang):
        m = rx.fullmatch(name)
        if m and ("{}" not in value and "$1" not in value or symuse.named(value.replace(
                "{}", m.groupdict().get("alg") or m[1]).replace("$1", m[1] or ""))):
            return key
    return None


def programs(lang: str) -> tuple[str, dict[int, list[str]], list[str]]:
    """(the file, the line -> the algorithms it must give, the keys no spelling was found for)."""
    from qrp_mcp import symuse
    head, body, off, expected, missing, n = [], [], [], {}, [], 0
    for key, value in symuse.table()["languages"][lang]["rules"].items():
        what, *flags = value.split(" | ")
        done = 0
        for spelling in spellings(key):
            names = [spelling.replace("{}", s) for s in (SAMPLES if "{}" in spelling else [""])]
            name = next((x for x in names if _answers(symuse, lang, x) == key), None)
            if name is None:
                continue
            by, found, _ = symuse._look(lang, name)
            n += 1
            done += 1
            arg = WANTED.get(by, "x")
            algorithm = found.get("algorithm") or ("AES" if by == "@generic" else symuse.named(arg)["algorithm"])
            m, (path, _, last) = f"m{n}", name.rpartition(".")
            alone = "id" in flags or "value" in flags
            other = ""
            if lang == "Python":
                head.append(f"import {path} as {m}")
                use = f"x = {m}.{last}('{arg}')"
                head.append(f"import own.{path} as o{n}")
                other = f"x = o{n}.{last}('{arg}')"
            elif lang == "Go":
                head.append(f'import {m} "{path}"')
                head.append(f'import o{n} "own/{path}"')
                use = f"\tf({m}.{last})" if alone else f'\tx := {m}.{last}("{arg}")'
                other = use.replace(m + ".", f"o{n}.")
            elif lang in ("Java", "C#"):
                new = "new" in flags
                target = name if new else path
                alias = (lambda a, t: f"using {a} = {t};") if lang == "C#" else (lambda a, t: f"import {t}; //")
                local = m if lang == "C#" else target.rpartition(".")[2]
                tail = f'("{arg}")' if new else f'.{last}("{arg}")'
                use = f"f({local}.{last});" if alone else f"x = {'new ' if new else ''}{local}{tail};"
                if lang == "C#":
                    head += [alias(m, target), alias(f"o{n}", "Own." + target)]
                    other = use.replace(m, f"o{n}", 1)
                else:                               # Java has no alias: the whole name in the code
                    use = f"x = {'new ' if new else ''}{target}{tail};"
                    other = use.replace(target, "own." + target, 1)
            elif lang == "JS":
                head += [f"import * as {m} from '{path or name}';", f"import * as o{n} from './own/{path or name}';"]
                use = f"x = {m}.{last}('{arg}');" if path else f"x = {m}('{arg}');"
                other = use.replace(m, f"o{n}", 1)
            elif lang == "Rust":
                full = path.replace(".", "::")
                head += [f"use {full} as {m};", f"use own::{full} as o{n};"]
                use = (f"f(&{m}::{last});" if alone else f"let x = {m}::<Aes128>::{last}(k);" if by == "@generic"
                       else f'let x = {m}::{last}("{arg}");')
                other = use.replace(m, f"o{n}", 1)
            elif lang == "C":
                use = f"f({name});" if alone else f'x = {name}("{arg}");'
                other = f'x = o->{name}("{arg}");'
            elif lang == "Ruby":
                use, other = f"x = {name}('{arg}')", f"x = Own::{name}('{arg}')"
            elif lang == "Perl":
                called = path.replace(".", "::") + ("->" if last == "new" or path == "Digest" else "::") + last
                use, other = f"$x = {called}('{arg}');", f"$x = Own::{called}('{arg}');"
            elif lang == "Swift":
                head += ["import CryptoKit"] if not head else []
                own = name.removeprefix("CryptoKit.")
                use, other = f'x = {own}("{arg}")', f'x = Own.{own}("{arg}")'
            elif path:
                head += [f"use {name.replace('.', chr(92))} as {m};", f"use Own{chr(92)}{name.replace('.', chr(92))} as o{n};"]
                use, other = f"$x = new {m}('{arg}');", f"$x = new o{n}('{arg}');"
            else:
                use, other = f"$x = {name}('{arg}');", f"$x = $o->{name}('{arg}');"
            place = (symuse._chosen(lang, name) or "").partition(",")[0].partition("|")[0]
            if place.isdigit():                     # the algorithm stands where the documentation puts it, behind the data
                before = ("$k, " if lang == "PHP" else "k, ") * int(place)
                use, other = (u.replace(f"({q}{arg}{q}", f"({before}{q}{arg}{q}") for q in "'\"" for u in (use, other) if q + arg in u)
            body.append((use, algorithm))
            quoted = use.strip().replace('"', "").replace("'", "")
            off += [("# " if lang in ("Python", "Ruby", "Perl") else "// ") + use,
                    f'y = "{quoted}"' + ("" if lang in ("Python", "Ruby", "Go") else ";"), other]
        if not done:
            missing.append(key)
    start = {"Go": ["package a"], "PHP": ["<?php"]}.get(lang, []) + head
    start += {"Go": ["func g() {"], "C": ["void g(void) {"], "Rust": ["fn g() {"], "Java": ["class A { void g() {"],
              "C#": ["class A { void G() {"]}.get(lang, [])
    end = {"Go": ["}"], "C": ["}"], "Rust": ["}"], "Java": ["} }"], "C#": ["} }"]}.get(lang, [])
    for i, (_, algorithm) in enumerate(body, len(start) + 1):
        expected[i] = [algorithm]
    return "\n".join([*start, *(u for u, _ in body), *off, *end]) + "\n", expected, missing


def answers() -> dict:
    from qrp_mcp import symuse
    out = {}
    for lang, name in FILE.items():
        text = programs(lang)[0]
        out[lang] = {"file": name, "text": text, "section": symuse.section([name], lambda _, t=text: t)}
    return out


if __name__ == "__main__":
    OUT.write_text(json.dumps(answers(), separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
