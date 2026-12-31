"""A public-key operation whose algorithm the file does not name (W25).

`Signature.getInstance(algorithm)` signs, and is a row of jcachoice's NOT_SETTLED or libcalls' PK_NOT_NAMED (UNNAMED). Its
family is none the classifier knows, so every count of families passed it by: a signing program read as one without
signatures. `places` lists those rows, and the lines where the symmetric section saw a signature and only its hash is
named; `say` writes them into the summary, the page (whatfirst.py) lists them and the gates say they did not judge them.

What is said is what is known: not `classical_only`, for the algorithm could be ML-DSA, and not `none_found`. A value
another row settles stays, with the open places in `readiness_open`. The role follows what the row's description says the
call does; a call that loads, makes or reads a key shows none, and is the part `undetermined`, as RSA without a role is.
Test code is asked only where nothing else answers (W17).

No regular expression: the Rust twin (crates/qrpscan/src/unnamed.rs) reads the same bytes."""

from __future__ import annotations

from typing import Any

from .detectors import in_test_code
from .jcachoice import _DOES, UNNAMED
from .keyuse import TABLE

NAME = "public-key operation, algorithm not named"
WHY = "a public-key operation is here and the file does not name its algorithm"
_SETTING = "names the private key of a TLS server or client"
_NEAR = 3               # a named algorithm so many lines from a hash is the signature's
# What the calls do, in the words of the tables that make the rows, the longest first.
KINDS = tuple(sorted({entry["does"] for language in TABLE["languages"] for entry in language["calls"]} | set(_DOES.values()) | {_SETTING},
                     key=lambda k: (-len(k), k)))
_ROLES = ("key_establishment", "signature")
_REASSURING = ("pqc_ready", "pqc_pre_standard", "mechanism_protected", "no_quantum_vulnerable_detected")
_NOT_USE = ("comment", "ban", "named_but_not_used", "identifier")


def kind(row: dict[str, Any]) -> str:
    """What the call does: `signs or verifies`, `agrees on a key`, `loads a private key`."""
    said = str(row.get("description") or "").partition("; the algorithm")[0]
    return next((k for k in KINDS if said.endswith(" " + k)), "works with a key" if said.partition(" ")[0] != "public-key" else "signs or verifies")


def role(does: str) -> str | None:
    if "encrypts with a private" in does or "decrypts with a public" in does:
        return None                                     # RSA turned round: PHP's manual gives it for signing data
    if "sign" in does or "checks tokens" in does:
        return "signature"
    return "key_establishment" if any(w in does for w in ("agree", "Diffie-Hellman", "encrypts", "decrypts")) else None


HASH_ONLY = "signs or verifies (only the hash is named)"


def is_unnamed(row: dict[str, Any]) -> bool:
    """Whether the row is such an operation, in use or not settled."""
    return (row.get("algorithm") in UNNAMED and row.get("use") != "mention" and row.get("evidence_kind") not in _NOT_USE
            and not row.get("banned") and row.get("build_state") != "off")


def places(result: dict[str, Any], suppressed: bool = False) -> list[dict[str, Any]]:
    """Each place once, in the order of the paths and lines."""
    held = [result["evidence"]] + ([(result.get("suppressed") or {}).get("evidence") or {}] if suppressed else [])
    rows = [row for evidence in held for category in ("source_code", "iac", "ci_pipeline") for row in evidence.get(category) or ()
            if isinstance(row, dict)]
    out: dict[tuple[str, int], dict[str, Any]] = {}

    def add(row: dict[str, Any], does: str, of: str | None) -> None:
        at = (str(row.get("path")), row.get("line") or 0)
        place = {"path": at[0], "line": at[1], "kind": does, "role": of, "use": row["use"],
                 "test": bool(row.get("in_test_code", in_test_code(at[0])))}
        if at not in out or out[at]["use"] != "use" and place["use"] == "use":
            out[at] = place

    for row in rows:
        if is_unnamed(row):
            add(row, kind(row), role(kind(row)))
    hashes = [row for row in (result.get("symmetric") or {}).get("places") or ()
              if row.get("role") == "signature" and row.get("use") in ("use", "not_established")]
    if hashes:
        near = {(str(row.get("path")), row["line"] + d) for row in rows for d in range(-_NEAR, _NEAR + 1)
                if row.get("algorithm") and row.get("use") != "mention" and isinstance(row.get("line"), int)
                and row["algorithm"] not in {h["algorithm"] for h in hashes}}
        for row in hashes:
            if (str(row.get("path")), row.get("line")) not in near:
                add(row, HASH_ONLY, "signature")
    return [out[at] for at in sorted(out)]


def hash_only(result: dict[str, Any]) -> list[dict[str, Any]]:
    """The places among them that have no row of their own: a signature of which only the hash is named."""
    return [p for p in places(result) if p["kind"] == HASH_ONLY]


def because(at: list[dict[str, Any]]) -> str:
    first, doubt = at[0], sum(p["use"] != "use" for p in at)
    return (f"{WHY}: {len(at)} place(s), {first['kind']} at {first['path']}:{first['line']}" + (f" and {len(at) - 1} more" if len(at) > 1 else "")
            + (f"; of {doubt} no row settles that it is used" if doubt else "") + ("; all in test code" if all(p["test"] for p in at) else ""))


def not_judged(at: list[str]) -> str:
    """What a gate says of the places it could not judge."""
    return (f"{len(at)} place(s) do a public-key operation whose algorithm the file does not name, so they were not judged: "
            + ", ".join(at[:5]) + (f" and {len(at) - 5} more" if len(at) > 5 else ""))


def _open(held: dict[str, Any], at: list[dict[str, Any]]) -> None:
    """Beside a value that stays: what it could read, and the places."""
    before = held.get("readiness_open") or {}
    said = held["pqc_readiness"]
    held["readiness_open"] = {"could_read": before.get("could_read") or ("hybrid_partial" if said == "classical_only" else said),
                              "places": before.get("places", 0) + len(at), "because": [*before.get("because", []), because(at)]}


def _part(held: dict[str, Any], at: list[dict[str, Any]]) -> None:
    """One role: `not_established` where nothing in use answers for it, else the places beside the answer."""
    rest = [p for p in at if not p["test"]]
    said = held["pqc_readiness"]
    asked = rest or (at if said in ("none_found", "unknown") else [])
    if not asked:
        return
    if said in ("none_found", "unknown", "not_established", *_REASSURING):
        held["pqc_readiness"] = "not_established"
        held["because"] = [*(held.get("because") or []), because(asked)]
    else:
        _open(held, asked)


def say(result: dict[str, Any], not_established) -> None:
    """Write the places into the summary; `not_established` is scan's own way to withhold a headline."""
    at = places(result, suppressed=True)
    if not at:
        return
    summary = result["summary"]
    parts = summary["by_role"]
    rest = [p for p in at if not p["test"]]
    said = summary["pqc_readiness"]
    asked = rest or (at if said == "unknown" else [])
    if asked and said in ("unknown", "not_established", *_REASSURING):
        not_established(summary, [because(asked)])
        summary["readiness_not_established"]["places"] = len(asked)
    elif asked:
        _open(summary, asked)
    unread = [p for p in at if p["role"] is None]
    for part in _ROLES:
        reassured = parts[part]["pqc_readiness"] in _REASSURING         # a key of no known role may be this role's
        if of := [p for p in at if p["role"] == part or reassured and p["role"] is None]:
            _part(parts[part], of)
    if unread:
        if "undetermined" not in parts:
            last = parts.pop("role_not_determined")
            parts.update(undetermined={"families": [], "pqc_readiness": "none_found"}, role_not_determined=last)
        _part(parts["undetermined"], unread)
    by_role = {part: parts[part]["pqc_readiness"] for part in ("key_establishment", "signature", "vrf", "proof", "undetermined") if part in parts}
    summary["readiness_by_role"] = {**by_role, "roles_differ": len(set(by_role.values())) > 1}
