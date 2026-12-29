"""Key generation and its size in JavaScript and TypeScript (row 1015, operation `keysize`,
ecosystem JS), read as calls over any number of lines. The line rules read `modulusLength` beside a
family; these are the documented calls they left out or gave without the size.

Sources (read 29.12.2026):
  Node.js 24, doc/api/crypto.md: generateKeyPair(Sync) with `primeLength` "Prime length in bits (DH)"
    or `groupName`; the groups of DiffieHellmanGroup, 'modp1' (768 bits) to 'modp18' (8192 bits).
  node-forge, README: rsa.generateKeyPair({bits: 2048}), pki.rsa.generateKeyPair(2048),
    rsa.createKeyPairGenerationState(2048, 0x10001).
  node-rsa, README: new NodeRSA({b: 512}), key.generateKeyPair([bits], [exp]).
  jsencrypt, README: new JSEncrypt({ default_key_size: 2048 }).
  jsrsasign, src/keyutil-1.0.js: KEYUTIL.generateKeypair("RSA", 1024).
  node-jose, README: keystore.generate(kty, size), "second is the key size (in bits)", JWK.createKey.

A size is a number, a name this file gives one number, or an option of an object given either way.
The twin is crates/qrpscan/src/jskeys.rs, with the same patterns from rules.json."""

from __future__ import annotations

import re
from typing import Any

from . import blocks, calltext, registry, statements

_HINT = re.compile(r"generateKeyPair|generateKeypair|createKeyPairGenerationState|DiffieHellman|NodeRSA|node-rsa|"
                   r"JSEncrypt|jsencrypt|node-jose|subtle")
_CALL = re.compile(r"(?<![\w$.])(?:(new)\s+)?((?:[\w$]+\s*\??\.\s*)*)([\w$]+)\s*\(")
_BOUND = re.compile(r"(?<![\w$])(?:import\s+(?:\*\s+as\s+)?([\w$]+)\s+from|([\w$]+)\s*=\s*require\s*\()\s*[\"'](node-rsa|jsencrypt)[\"']")
_MADE = re.compile(r"(?<![\w$])([\w$]+)\s*(?::\s*[\w$.]+\s*)?=\s*$")
_GROUPS = {"modp1": 768, "modp2": 1024, "modp5": 1536, "modp14": 2048, "modp15": 3072, "modp16": 4096, "modp17": 6144,
           "modp18": 8192}
_QUOTED = re.compile(r"\s*[\"'`]([\w-]+)[\"'`]\s*(?:,|$)")
_WORD = re.compile(r"\s*([\w$]+)\s*(?:,|$)")
_BRACES = r"\{(?:[^{}]|\{[^{}]*\})*\}"           # an object, with objects in it
_OBJECT = re.compile(r"\s*(" + _BRACES + ")")
_INNER = re.compile(r"\{[^{}]*\}")
_CALLBACK = re.compile(r"(?<![\w$])function(?![\w$])|=>")
_FAMILY = {"rsa": "RSA", "rsa-pss": "RSA", "dsa": "DSA", "dh": "DH"}
_SUBTLE = re.compile(r"(?<![\w$])subtle\s*\??\.\s*$")
_KEY_CALLS = frozenset(("generateKeyPair", "generateKeyPairSync"))
_GROUP_CALLS = frozenset(("getDiffieHellman", "createDiffieHellmanGroup", "DiffieHellmanGroup"))


def _only(code: str, name: str, value: str) -> str | None:
    """What this file gives the name, where it gives it once."""
    given = re.findall(rf"(?<![\w$.]){re.escape(name)}\s*(?::\s*[\w$.]+\s*)?=(?!=|>)\s*({value})?", code)
    return given[0] or None if len(given) == 1 else None


def _number(code: str, word: str | None) -> int | None:
    if word and not word.isdecimal():
        word = _only(code, word, r"\d{3,5}(?![\w.])")
    return int(word) if word and word.isdecimal() and len(word) < 6 and int(word) in registry._SIZES else None


def _options(code: str, args: str) -> str | None:
    """The object an argument is, or is the name of."""
    m, w = _OBJECT.match(args), _WORD.match(args)
    given = m.group(1) if m else _only(code, w.group(1), _BRACES) if w and not w.group(1).isdecimal() else None
    return given and _INNER.sub(" ", given[1:-1])


def _option(code: str, options: str | None, *names: str) -> int | None:
    m = options and re.search(rf"(?<![\w$])[\"']?({'|'.join(names)})[\"']?\s*(?::\s*[\"']?([\w$]+)|(?=,|\s*$))", options)
    return _number(code, m.group(2) or m.group(1)) if m else None


def _group(options: str | None) -> int | None:
    m = options and re.search(r"(?<![\w$])[\"']?group(?:Name)?[\"']?\s*:\s*[\"'`](\w+)[\"'`]", options)
    return _GROUPS.get(m.group(1)) if m else None


def _calls(code: str, bare: str) -> list[tuple[int, int, int, str, int | None, str]]:
    """(start, end, where the type is named, family, size, what is said) of each call that makes a key."""
    out: list[tuple[int, int, int, str, int | None, str]] = []
    made = {"NodeRSA": "node-rsa", "JSEncrypt": "jsencrypt"}
    made.update({m.group(1) or m.group(2): m.group(3) for m in _BOUND.finditer(code)})
    forge, jose, node_rsa = "forge" in code, "node-jose" in code, set()
    for m in _CALL.finditer(bare):
        new, receiver, name = m.group(1), re.sub(r"[\s?]", "", m.group(2)).rstrip("."), m.group(3)
        if not (new and name in made or name in _KEY_CALLS or name in _GROUP_CALLS
                or name in ("createKeyPairGenerationState", "generateKeypair", "generate", "createKey")):
            continue
        end = calltext.closes(bare, m.end() - 1)
        if end is None:
            continue
        args, last = code[m.end():end], receiver.rsplit(".", 1)[-1]
        first = _QUOTED.match(args)
        rest = args[first.end():] if first else args
        word = _WORD.match(rest)
        said = None
        if new and name in made:
            size = _option(code, _options(code, args), "b" if made[name] == "node-rsa" else "default_key_size")
            begins = max(bare.rfind(c, 0, m.start()) for c in ";{}") + 1
            if made[name] == "node-rsa" and (var := _MADE.search(bare[begins:m.start()])):
                node_rsa.add(var.group(1))
            if size:
                said = "RSA", size, f"RSA key pair of {made[name]}"
        elif name in _KEY_CALLS and first and first.group(1).lower() in _FAMILY:
            family, options = _FAMILY[first.group(1).lower()], _options(code, rest)
            size = (_option(code, options, "primeLength") or _group(options)) if family == "DH" else _option(code, options, "modulusLength")
            said = family, size, f"{family} key pair: {name}"
        elif name in _KEY_CALLS | {"createKeyPairGenerationState"} and not first:
            if forge and last == "rsa":
                said = "RSA", _number(code, word and word.group(1)) or _option(code, _options(code, args), "bits"), f"RSA key pair: node-forge {name}"
            elif last in node_rsa and name == "generateKeyPair":
                said = "RSA", _number(code, word and word.group(1)), "RSA key pair of node-rsa"
        elif name in _GROUP_CALLS and first and first.group(1) in _GROUPS:
            said = "DH", _GROUPS[first.group(1)], f"DH group {first.group(1)}: {name}"
        elif first and first.group(1).upper() == "RSA" and (last == "KEYUTIL" if name == "generateKeypair" else jose and name in ("generate", "createKey")):
            said = "RSA", _number(code, word and word.group(1)), f"RSA key pair: {last}.{name}"
        if said:
            if callback := _CALLBACK.search(bare, m.end(), end):
                end = callback.start()           # what the callback does with the key is not the call
            out.append((m.start(), end, m.end() + first.start(1) if first else m.start(), *said))
    return out


def _whole(findings: list[dict[str, Any]], code: str, bare: str, at, one_line) -> list[dict[str, Any]]:
    """The rows of a generateKeyPair or a WebCrypto call of any number of lines, as if it were on one."""
    out, added = list(findings), []
    for m in _CALL.finditer(bare):
        if not (m.group(3) in _KEY_CALLS or m.group(3) in ("generateKey", "importKey") and _SUBTLE.search(m.group(2))):
            continue
        end = calltext.closes(bare, m.end() - 1)
        if end is None:
            continue
        cut = code.find("\n", end)
        if callback := _CALLBACK.search(bare, m.end(), end):
            cut = end = callback.start()
        first, last = at(m.start()), at(end)
        if first == last:
            continue
        named = _QUOTED.match(code[m.end():end])
        line = at(m.end() + named.start(1)) if named and m.group(3) in _KEY_CALLS else first
        own = code[code.rfind("\n", 0, m.start()) + 1:cut if cut >= 0 else len(code)].split("\n")
        for item in one_line(statements.joined(own, (0, len(own) - 1), ".js")):
            if item.get("evidence_kind") != "call":
                continue
            held = [n for n, f in enumerate(out) if first <= f["line"] <= last and f["algorithm"] == item["algorithm"]
                    and f.get("evidence_kind") not in ("comment", "ban")]
            uses = [n for n in held if out[n].get("evidence_kind") == "call"]
            said = {**item, "description": item["description"] + " (the call is written over several lines)"}
            if not held:
                added.append({**said, "line": line})
            elif not uses or item.get("key_size") not in (None, "undetermined") and out[uses[0]].get("key_size") in (None, "undetermined"):
                n = (uses or held)[0]
                out[n] = {**said, "line": out[n]["line"]}
    return sorted(out + added, key=lambda f: f["line"])


def read(findings: list[dict[str, Any]], lines: list[str], rel_path: str, in_test_code, one_line) -> list[dict[str, Any]]:
    """`one_line(text)` reads a line of code as a file of its own."""
    text = "\n".join(lines)
    if not _HINT.search(text):
        return findings
    code, bare = calltext.views(text, js=True)
    at = blocks.line_finder(text)
    out, added = _whole(findings, code, bare, at, one_line), []
    for start, end, named, family, size, said in _calls(code, bare):
        first, last, line = at(start), at(end), at(named)
        held = [f for f in out if first <= f["line"] <= last and f["algorithm"] == family
                and f.get("evidence_kind") not in ("comment", "ban")]
        for f in held:
            if size and f.get("key_size") in (None, "undetermined"):
                f["key_size"] = size
            if f.get("evidence_kind") in ("identifier", "reference"):
                f["evidence_kind"] = "call"
                f.pop("not_a_use_rule", None)
        # Behind a block comment on its line the call was taken for a part of the comment.
        hidden = next((f for f in out if f["line"] == first and f["algorithm"] == family and f.get("evidence_kind") == "comment"), None)
        if not held and hidden:
            hidden.update({"evidence_kind": "call", "description": said}, **({"key_size": size} if size else {}))
            hidden.pop("not_a_use_rule", None)
        elif not held and not any(a["line"] == line and a["algorithm"] == family for a in added):
            item = {"path": rel_path, "line": line, "algorithm": family, "description": said,
                    "excerpt": lines[line - 1].strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)}
            if size:
                item["key_size"] = size
            added.append(item)
    return sorted(out + added, key=lambda f: f["line"])
