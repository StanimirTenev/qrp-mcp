"""A call that agrees on a key, or unwraps one, says what a tree does with keys, whatever says which algorithm.

Two readings. `label`: a call whose own name says ECDH, X25519, X448 or DH and that it agrees (`pair.ecdh_multiply(point)`,
`ecdh(secret, public)`, `p256_ecdh(their, mine, out)`) is a use of it, not a function nobody knows. `say`: a call of a
library's documentation that takes a key and not an algorithm (CALLS) settles the role and not the family. Where the key
establishment of the tree read `none_found` or `not_established`, the part names those calls in `decided_by_the_key`, and
`none_found` is not said. PHP manual, openssl_pkey_derive: "remote and local DH or ECDH key"; openssl_private_decrypt;
openssl_open: "an envelope key that is decrypted from encrypted_key using private_key"; EVP_PKEY_derive(3), EVP_PKEY_decrypt(3),
EVP_PKEY_decapsulate(3), EVP_OpenInit(3); node:crypto diffieHellman, privateDecrypt, decapsulate; Ruby's OpenSSL::PKey;
pyca/cryptography `exchange`; javax.crypto.KeyAgreement; Apple's Security. Test code is not asked.

No regular expression: the Rust twin (crates/qrpscan/src/agreed.rs) reads the same bytes."""

from __future__ import annotations

from typing import Any, Callable

from . import detectors, pathname
from .declared import _LONGEST_LINE, _File
from .offers import _parts
from .unseen import _CODE, _LANGUAGE, _SPACE, _words

LISTED = 50
MEANING = ("calls that agree on a key or unwrap one with a key given to them: that the tree establishes keys is settled by the "
           "call, and by which algorithm only by the key, which these lines do not say")
# language -> (what the file must hold, whether the name must be called on an object, the calls)
CALLS: dict[str, tuple[tuple[str, bool, tuple[str, ...]], ...]] = {
    ".php": (("", False, ("openssl_pkey_derive", "openssl_private_decrypt", "openssl_public_encrypt", "openssl_open", "openssl_seal",
                          "openssl_dh_compute_key")),),
    "c": (("", False, ("EVP_PKEY_derive", "EVP_PKEY_decrypt", "EVP_PKEY_encrypt", "EVP_PKEY_decapsulate", "EVP_PKEY_encapsulate", "EVP_OpenInit",
                       "EVP_SealInit")),),
    ".rb": (("OpenSSL", True, ("derive", "dh_compute_key", "private_decrypt", "public_encrypt", "decapsulate", "encapsulate")),),
    "js": (("crypto", False, ("privateDecrypt", "publicEncrypt", "diffieHellman", "decapsulate", "encapsulate")),),
    ".py": (("cryptography", True, ("exchange", "decapsulate", "encapsulate")),),
    "java": (("KeyAgreement", True, ("doPhase",)),),
    ".swift": (("Security", False, ("SecKeyCopyKeyExchangeResult", "SecKeyCreateDecryptedData", "SecKeyCreateEncryptedData")),
               ("CryptoKit", True, ("sharedSecretFromKeyAgreement",))),
}
_FAMILIES = {"ECDH": ("ecdh",), "X25519": ("x25519",), "X448": ("x448",), "DH": ("dh",)}
_DOES = frozenset({"multiply", "mult", "mul", "derive", "compute", "agree", "agreement", "exchange", "shared", "secret", "calc", "calculate", "raw"})
_BESIDE = _DOES | {"key", "point", "x", "async", "sync"}
_CURVE = frozenset({"ec", "ecc", "crypto", "curve", "do"})
_ASKS = frozenset("""is has have use uses using supports support supported enable enabled disable disabled set get parse to from new init free print test
check verify validate name dump export import load read write add register select choose no needs want allow allows can""".split())


def _agrees(name: str, family: str) -> bool:
    """Whether the name of a call says that it agrees on a key: `ecdh`, `ecdh_multiply`, `ps256_ecdh`, `computeECDHSecret`."""
    parts = [p for p in _parts(name) if p]
    at = next((i for i, p in enumerate(parts) if p in _FAMILIES[family]), -1)
    if at < 0 or name[:1].isupper() and name == name.upper() or set(parts) & _ASKS:
        return False
    after, before = set(parts[at + 1:]), set(parts[:at])
    of_a_curve = all(p in _CURVE or any(c.isdigit() for c in p) for p in before)              # `bigBytesECDH` turns a number into bytes
    return after <= _BESIDE and (bool((after | before) & _DOES) or not after and family == "ECDH" and of_a_curve)


def label(evidence: dict[str, list[dict[str, Any]]], lines_of: Callable[[str], list[str] | None]) -> None:
    files: dict[str, _File | None] = {}
    for row in evidence.get("source_code") or ():
        path, line, family = str(row.get("path")), row.get("line"), row.get("algorithm")
        if row.get("use") != "not_established" or row.get("use_reason") != "unknown_function" or family not in _FAMILIES or not isinstance(line, int) \
                or row.get("evidence_kind") in ("comment", "ban") or row.get("banned") or row.get("build_state") == "off":
            continue
        if path not in files:
            lines = lines_of(path)
            files[path] = _File("\n".join(lines), pathname.suffix(path).lower()) if lines is not None else None
        f = files[path]
        if f is None or not 0 < line <= len(f.starts) or f.span(line - 1)[1] - f.span(line - 1)[0] > _LONGEST_LINE:
            continue
        start, end = f.span(line - 1)
        for word, _, b in _words(f.bare[start:end]):
            if f.bare[start + b:start + b + 1] == "(" and _agrees(word, family) \
                    and f.bare[start + b + 1:f.closer(start + b)].strip(_SPACE):
                row["use"], row["use_reason"] = "use", "operation"
                break


def places(files_read: list[str], lines_of: Callable[[str], list[str] | None]) -> list[dict[str, Any]]:
    """Each call of CALLS in the code that is no test: path, line, call."""
    out = []
    for path in files_read:
        ext = pathname.suffix(path).lower()
        asked = CALLS.get(_LANGUAGE.get(ext, ext)) if ext in _CODE else None
        if not asked or detectors.in_test_code(path):
            continue
        lines = lines_of(path)
        if lines is None:
            continue
        here = [(owned, [c for c in calls if any(c in line for line in lines)]) for needs, owned, calls in asked
                if any(needs in line for line in lines)]
        if not any(calls for _, calls in here):
            continue
        f = _File("\n".join(lines), ext)
        for owned, calls in here:
            for call in calls:
                for at in f.places(call):
                    if f.next_char(at + len(call)) != "(" or owned and f.bare[max(0, at - 1):at] != "." \
                            or not owned and f.bare[max(0, at - 1):at] in (".", ">") and ext not in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts") \
                            or _defines(f, at, ext):
                        continue
                    out.append({"path": path, "line": f.line_of(at) + 1, "call": call})
    return sorted(out, key=lambda p: (p["path"], p["line"], p["call"]))


def _defines(f: _File, at: int, ext: str) -> bool:
    """`function x(`, `def x(`, and in C the declaration or the head of the definition."""
    before = [w for w, _, _ in _words(f.bare[max(0, at - 40):at].rpartition("\n")[2])]
    if before[-1:] and before[-1] in ("function", "def", "func", "fun"):
        return True
    return f.opener(at) < 0 and _LANGUAGE.get(ext, ext) == "c"


def say(result: dict[str, Any], files_read: list[str], lines_of: Callable[[str], list[str] | None]) -> list[str]:
    """Write the calls into the key establishment of the summary; the reason that is now open, for the headline."""
    role = result["summary"]["by_role"]["key_establishment"]
    if role["pqc_readiness"] not in ("none_found", "not_established"):
        return []
    found = places(files_read, lines_of)
    if not found:
        return []
    role["decided_by_the_key"] = {"meaning": MEANING, "count": len(found), "places": found[:LISTED]}
    more = f" and {len(found) - 1} more" if len(found) > 1 else ""
    because = [f"{found[0]['call']} at {found[0]['path']}:{found[0]['line']}{more} agrees on a key or unwraps one, and the key, not the line, "
               "says by which algorithm (by_role.key_establishment.decided_by_the_key)"]
    role["because"] = [*(role.get("because") or []), *because]
    role["pqc_readiness"] = "not_established"
    return because
