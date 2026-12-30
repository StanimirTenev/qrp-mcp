"""Key generation, loading and agreement in C, C#, Go and Java that the line rules left out
(row 1018), each from its library's documentation:

  C     EVP_PKEY_derive_init, _derive_set_peer, _derive "derive public key algorithm shared secret"
        (EVP_PKEY_derive(3)), for the algorithm of the context. The call names no family: it is the
        one the file's key type is (EVP_PKEY_EC, EVP_EC_gen, a name given to EVP_PKEY_Q_keygen),
        where the function around it, or else the file, names one. HKDF, TLS1-PRF and scrypt go
        through the same call: where one of them is named, only _set_peer is key agreement.
  C#    AsymmetricAlgorithm.Create and CryptoConfig.CreateFromName with a class name as well as a
        short one (learn.microsoft.com, CryptoConfig, the table of names); RSA's
        Import/ExportRSA{Private,Public}Key[Pem]; Bouncy Castle's GeneratorUtilities,
        AgreementUtilities, SignerUtilities and CipherUtilities, which take the JCA's names
        (bc-csharp, crypto/src/security/*Utilities.cs).
  Go    x509.ParseECPrivateKey returns, and MarshalECPrivateKey takes, an *ecdsa.PrivateKey
        (crypto/x509/sec1.go): an ECDSA row beside the line's EC one.
  Java  getInstance(flag ? "RSA" : "DH"): both names are in the call.

The twin is crates/qrpscan/src/keycalls.rs, with the same regular expressions."""

from __future__ import annotations

import re
from typing import Any

from . import statements

_C = frozenset((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"))
_JAVA = frozenset((".java", ".kt", ".kts", ".scala"))
_NET = frozenset((".cs", ".vb", ".ps1", ".psm1"))

_DERIVE = re.compile(r"\bEVP_PKEY_derive(_init(?:_ex)?|_set_peer(?:_ex)?)?\s*\(")
_DECLARES = re.compile(r"^\s*(?:extern\s+|static\s+|__owur\s+)*(?:int|size_t|void)\s+EVP_PKEY_derive")
_FETCHED = r"\bEVP_(?:PKEY_Q_keygen|PKEY_CTX_new_from_name|KEYMGMT_fetch)\s*\([^\"]*(?:\"[^\"]*\"\s*,\s*)?\"%s\""
_KEY_TYPES = (("ECDH", re.compile(r"\bEVP_PKEY_EC\b|\bEVP_EC_gen\b|\bEC_KEY_new\w*|\bEVP_PKEY_(?:set1|assign|get0|get1)_EC_KEY\b"
                                  r"|\bEVP_PKEY_CTX_set_ec(?:dh)?_\w+|" + _FETCHED % "EC")),
              ("X25519", re.compile(r"\bEVP_PKEY_X25519\b|" + _FETCHED % "X25519")),
              ("X448", re.compile(r"\bEVP_PKEY_X448\b|" + _FETCHED % "X448")),
              ("DH", re.compile(r"\bEVP_PKEY_DHX?\b|\bEVP_PKEY_(?:set1|assign|get0|get1)_DH\b|\bEVP_PKEY_CTX_set_dh_\w+|"
                                + _FETCHED % "DHX?")))
# A function that asks the key its type serves several (strongSwan's openssl_compute_shared_key).
_ASKS = re.compile(r"[=!]=\s*EVP_PKEY_[A-Z]|\bEVP_PKEY_[A-Z]\w*\s*[=!]=|\bcase\s+EVP_PKEY_|"
                   r"\bEVP_PKEY_(?:is_a|(?:base_)?id|type|get_(?:base_)?id)\s*\(")
_KDF = re.compile(r"\bEVP_PKEY_(?:HKDF|TLS1_PRF|SCRYPT)\b|\bEVP_PKEY_CTX_(?:set1?|add1)_(?:hkdf|tls1_prf|scrypt)_\w+|"
                  + _FETCHED % "(?:HKDF|TLS1-PRF|SCRYPT)")
_NET_NAME = re.compile(r"\b(?:AsymmetricAlgorithm|CryptoConfig)\]?(?:\.|::)Create(?:FromName)?\s*\(\s*\"(?:System\.Security\.Cryptography\.)?"
                       r"(RSA|DSA|ECDsa|ECDiffieHellman|ECDH)(?:CryptoServiceProvider|Cng|OpenSsl)?\"")
_NET_FAMILY = {"RSA": "RSA", "DSA": "DSA", "ECDsa": "ECDSA", "ECDiffieHellman": "ECDH", "ECDH": "ECDH"}
_NET_RSA = re.compile(r"\.\s*((?:Try)?(?:Import|Export)RSA(?:Private|Public)Key(?:Pem)?)\s*\(")
_BC_NAME = re.compile(r"\b(?:Generator|Agreement|Signer|Cipher)Utilities\s*\.\s*(GetKeyPairGenerator|GetBasicAgreement|GetRawAgreement|"
                      r"GetSigner|GetCipher)\s*\(\s*(\"[^\"\\]+\")")
_BC_JCA = {"GetKeyPairGenerator": "KeyPairGenerator", "GetBasicAgreement": "KeyAgreement", "GetRawAgreement": "KeyAgreement",
           "GetSigner": "Signature", "GetCipher": "Cipher"}
_GO_SEC1 = re.compile(r"\bx509\.(Parse|Marshal)ECPrivateKey\s*\(")
_JAVA_CHOICE = re.compile(r"\b(KeyPairGenerator|KeyFactory|KeyAgreement|Signature|Cipher|KeyGenerator|AlgorithmParameterGenerator|"
                          r"AlgorithmParameters)\s*\.\s*getInstance\s*\([^?\"]*\?\s*(\"[^\"\\]+\")\s*:\s*(\"[^\"\\]+\")")

# `using Asymmetric = System.Security.Cryptography.RSA;` (C# reference, using directive: "a type
# alias"), and Visual Basic's `Imports X = ...`.
_NET_ALIAS = re.compile(r"^\s*(?:global\s+)?(?:using|Imports)\s+(\w+)\s*=\s*(?:global::|Global\.)?System\.Security\.Cryptography\.((?:RSA|DSA|ECDsa|ECDiffieHellman)(?:Cng|OpenSsl|CryptoServiceProvider)?)\s*;?\s*$")
# Java, Kotlin, Scala: a list this file writes with one value, an element of it as the name, and a
# loop over it. A list of several values is several names, and is not guessed (row 715).
_JAVA_ONE = re.compile(r'''\b(\w+)\s*(?:\[\s*\])?\s*(?::\s*[\w<>\[\] ]+)?=\s*(?:(?:new\s+String\s*\[\s*\]\s*)?\{|(?:List|Set|Arrays|Collections|ImmutableList|ImmutableSet)\s*\.\s*(?:of|asList|singletonList|singleton)\s*\(|(?:arrayOf|listOf|setOf|Array|List|Seq)\s*\()\s*("[^"\\]+")\s*,?\s*[)}]''')
_JAVA_ELEMENT = re.compile(r"\b(KeyPairGenerator|KeyFactory|KeyAgreement|Signature|Cipher|KeyGenerator|AlgorithmParameterGenerator|AlgorithmParameters)\s*\.\s*getInstance\s*\(\s*(?:\w+\s*\.\s*)*?(\w+)(\s*(?:\[\s*\w+\s*\]|\(\s*\d+\s*\)|\.\s*(?:get\s*\(\s*\w+\s*\)|getFirst\s*\(\s*\)|first\s*\(\s*\)|iterator\s*\(\s*\)\s*\.\s*next\s*\(\s*\)|head\b)))?\s*[,)]")
_JAVA_LOOP = re.compile(r"\bfor\s*\(\s*(?:final\s+)?(?:String\s+|var\s+|val\s+)?(\w+)\s*(?::|\bin\b|<-)\s*(?:\w+\s*\.\s*)*?(\w+)\s*\)")


def _one_value_lists(code: str) -> dict[str, str]:
    """The names this file gives a list of one string, and nothing else, with the string quoted."""
    out = {}
    for m in _JAVA_ONE.finditer(code):
        name = m.group(1)
        given = re.findall(rf"(?<!\w){name}\s*(?:\[\s*\w*\s*\])?\s*(?::\s*[\w<>\[\] ]+)?=(?!=)|(?<!\w){name}\s*\.\s*(?:add|set)\w*\s*\(", code)
        if len(given) == 1:
            out[name] = m.group(2)
    for name in {m.group(1) for m in _JAVA_LOOP.finditer(code)}:
        over = {out.get(m.group(2)) for m in _JAVA_LOOP.finditer(code) if m.group(1) == name}
        if len(over) == 1 and None not in over and not re.search(
                rf"\bString\s+{name}\s*[=,);]|(?<!\w){name}\s*=(?!=)|(?<!\w){name}\s*:\s*String", code):
            out[" " + name] = over.pop()         # the loop's variable: the name alone is the string
    return out


def _functions(lines: list[str]) -> list[int]:
    """For each line, the number of the function it is in: a `}` in the first column ends one."""
    out, n = [], 0
    for line in lines:
        out.append(n)
        n += line.startswith("}")
    return out


def _key_types(text: str) -> set[str]:
    return {family for family, pattern in _KEY_TYPES if pattern.search(text)}


def read(findings: list[dict[str, Any]], lines: list[str], rel_path: str, ext: str, in_test_code,
         one_line) -> list[dict[str, Any]]:
    """`one_line(text)` reads a line of code as a file of its own."""
    found: list[tuple] = []          # line, family, description, and the size where read
    if ext in _C:
        if not any("EVP_PKEY_derive" in line for line in lines):
            return findings
        code = [statements.shown(line, ext) for line in lines]
        inside = _functions(code)
        whole = "\n".join(code)
        for n, line in enumerate(code):
            m = _DERIVE.search(line)
            if not m or _DECLARES.match(line):
                continue
            around = "\n".join(x for x, f in zip(code, inside) if f == inside[n])
            if _ASKS.search(around):
                continue
            where, families = "the function", _key_types(around)
            if not families:
                where, families, around = "the file", _key_types(whole), whole
            peer = (m.group(1) or "").startswith("_set_peer")
            if len(families) == 1 and (peer or not _KDF.search(around)):
                family = families.pop()
                found.append((n + 1, family, f"{family}: EVP_PKEY_derive on the key type {where} names"))
    elif ext in _NET:
        aliases = dict(m.groups() for m in map(_NET_ALIAS.match, lines) if m) if any(
            "Security.Cryptography." in line for line in lines) else {}
        named = re.compile(rf"(?<![\w.])({'|'.join(aliases)})(?=\s*[.(])") if aliases else None
        for n, line in enumerate(lines):
            code = statements.shown(line, ext) if named else ""
            m = next((m for m in named.finditer(code) if code.count('"', 0, m.start()) % 2 == 0), None) if named else None
            if m:                                   # not inside a string
                for item in one_line(code[:m.start()] + aliases[m.group(1)] + code[m.end():]):
                    if item.get("evidence_kind") == "call":
                        found.append((n + 1, item["algorithm"], f"{item['algorithm']}: System.Security.Cryptography."
                                      f"{aliases[m.group(1)]} under another name", item.get("key_size")))
            if "Create" not in line and "RSA" not in line and "Utilities" not in line:
                continue
            code = statements.shown(line, ext)
            for m in _NET_NAME.finditer(code):
                family = _NET_FAMILY[m.group(1)]
                found.append((n + 1, family, f"{family}: a .NET algorithm made by its name"))
            for m in _NET_RSA.finditer(code):
                found.append((n + 1, "RSA", f"RSA key: {m.group(1)}"))
            for m in _BC_NAME.finditer(code):
                for item in one_line(f"{_BC_JCA[m.group(1)]}.getInstance({m.group(2)});"):
                    if item.get("evidence_kind") == "call":
                        found.append((n + 1, item["algorithm"], f"{item['algorithm']}: Bouncy Castle {m.group(1)}"))
    elif ext == ".go":
        for n, line in enumerate(lines):
            m = _GO_SEC1.search(statements.shown(line, ext)) if "ECPrivateKey" in line else None
            if m:
                found.append((n + 1, "ECDSA", f"ECDSA key: x509.{m.group(1)}ECPrivateKey's *ecdsa.PrivateKey"))
    elif ext in _JAVA:
        for n, line in enumerate(lines):
            m = _JAVA_CHOICE.search(statements.shown(line, ext)) if "getInstance" in line and "?" in line else None
            for name in m.groups()[1:] if m else ():
                for item in one_line(f"{m.group(1)}.getInstance({name});"):
                    if item.get("evidence_kind") == "call":
                        found.append((n + 1, item["algorithm"], item["description"]))
        if any("getInstance" in line for line in lines):
            code = [statements.shown(line, ext) for line in lines]
            lists = _one_value_lists("\n".join(code))
            for n, line in enumerate(code) if lists else ():
                for m in _JAVA_ELEMENT.finditer(line):
                    value = lists.get(m.group(2) if m.group(3) else " " + m.group(2))
                    for item in one_line(f"{m.group(1)}.getInstance({value});") if value else ():
                        if item.get("evidence_kind") == "call":
                            found.append((n + 1, item["algorithm"], f"{item['description']}; read through the constant "
                                          f"{m.group(2)} of this file"))
    if not found:
        return findings
    out, added = list(findings), []
    for line, family, said, *size in found:
        held = [i for i, f in enumerate(out) if f["line"] == line and f["algorithm"] == family]
        if any(out[i].get("evidence_kind") not in ("identifier", "comment") for i in held) or any(
                a["line"] == line and a["algorithm"] == family for a in added):
            continue
        item = {"path": rel_path, "line": line, "algorithm": family, "description": said,
                "excerpt": lines[line - 1].strip()[:200], "evidence_kind": "call", "in_test_code": in_test_code(rel_path)}
        if size and size[0]:
            item["key_size"] = size[0]
        if held:
            out[held[0]] = item             # a word in a name or a comment, and the call it is of
        else:
            added.append(item)
    return sorted(out + added, key=lambda f: f["line"])
