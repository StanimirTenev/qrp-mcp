"""A baseline: findings already known, told apart from new ones, and never hidden.

`--write-baseline FILE` records every occurrence of a run; `--baseline FILE` marks each
occurrence of a later run `baseline_state: baselined` or `new`. The row stays in `evidence`
either way -- the inventory is what the code holds, not what is new -- and `baseline` counts
both, plus what the baseline held that this run did not find (`absent`).

The key is path + family + the line's text with its whitespace collapsed, never the line
number: an edit above a known finding moves it down without making it new. It is stored as a
digest, because a baseline gets committed and the line it stands for can hold more than the
algorithm. An entry says `weak` where the row was weak that day: a line that reads the same can
stand for less, when a constant it names falls from 4096 to 1024, and what is weak now and was not
then is new. Two identical lines in one file are two entries; one baseline entry matches one
occurrence.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

FORMAT = "qrp-mcp baseline 1"
MEANING = ("occurrences already recorded in the baseline file, told apart from new ones; "
           "both stay in `evidence`")
# Fields that are not the occurrence itself (closure keeps the same list for the same reason),
# and what this run adds.
_NOT_IDENTITY = {"line", "in_test_code", "role", "provider", "tls_termination", "signing_key",
                 "provider_pin", "fips_provider_configured_in", "group_places", "serves",
                 "serves_group_places", "owners", "owners_source", "baseline_state",
                 "weak_since_baseline",
                 "mandates", "hndl_exposed", "suppression", "path", "confidence",
                 "key_exchange", "unowned_by", "imported_in", "imported_count", "imported",
                 "confidence_basis", "curve",
                 # Row 500: read from whether the key is a file of the tree.
                 "key_algorithm",
                 # Row 519: read from another line of the file (the KMS client, the import).
                 "key_location",
                 # Row 555, as in closure.
                 "standalone_pqc", "standalone_basis",
                 # Row 554, as in closure.
                 "reached_from", "reached_from_count", "reached",
                 # Row 594, as in closure.
                 "verified_after"}


def family(item: dict[str, Any]) -> str:
    for key in ("algorithm", "family", "type", "protocol", "command_type", "package"):
        if item.get(key):
            return str(item[key])
    return ",".join(str(f) for f in item.get("families") or []) or "?"


def key(category: str, item: dict[str, Any]) -> str:
    """Path + family + normalised line text. An occurrence that carries no line text (a TLS
    group has file, setting and group) is keyed by the fields that identify it instead."""
    text = item.get("excerpt")
    if isinstance(text, str) and text:
        text = " ".join(text.split())
    else:
        text = json.dumps({k: v for k, v in item.items() if k not in _NOT_IDENTITY},
                          sort_keys=True, ensure_ascii=False, default=str)
    material = "\0".join((str(item.get("path")), category, family(item), text))
    return "sha256:" + hashlib.sha256(material.encode("utf-8", "surrogatepass")).hexdigest()


def _occurrences(evidence: dict[str, list[dict[str, Any]]]):
    for category, items in sorted(evidence.items()):
        for item in items:
            if isinstance(item, dict) and "path" in item and "line" in item:
                yield category, item


def _weak(result: dict[str, Any]):
    """Whether a row of this result is weak today, as --fail-on weak reads it."""
    from . import failon
    families = failon.Families(result)
    return lambda category, item: bool(failon.is_use(item) and failon.is_built(category, item)
                                       and failon.why_weak(category, item, families))


def document(result: dict[str, Any]) -> dict[str, Any]:
    """The baseline file for one full-level result: every occurrence, suppressed ones too."""
    from . import failon
    entries = []
    weak = _weak(result)
    for evidence in (result["evidence"], (result.get("suppressed") or {}).get("evidence") or {}):
        for category, item in _occurrences(evidence):
            entries.append({"key": key(category, item), "path": item["path"],
                            "family": family(item),
                            **({"weak": True} if weak(category, item) else {})})
    entries.sort(key=lambda e: (e["path"], e["family"], e["key"]))
    return {"format": FORMAT, "tool": "qrp-mcp", "version": result["coverage"]["instrument"]
            ["version"], "target": result["target"],
            # What the run read, for --fail-on new, which refuses a baseline of another scope.
            "scope": failon.scope_of(result),
            # That an entry without `weak` was not: a baseline of before 0.63.0 does not know.
            "says_weak": True, "entries": entries}


class BaselineError(ValueError):
    """The baseline file is not one. The message is ours: it names the file, never its text."""


def read(path: str | Path) -> dict[str, Any]:
    p = Path(path).expanduser()
    if not p.is_file():
        raise BaselineError(f"no baseline file at {path}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        raise BaselineError(f"not a JSON baseline: {path}") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise BaselineError(f"not a qrp-mcp baseline ({FORMAT!r}): {path}")
    return doc


def _weak_since(result: dict[str, Any], doc: dict[str, Any]) -> set[int]:
    """The rows whose line the baseline holds, weak now and not then. Of identical lines the weak
    entries go to the weak rows first."""
    if doc.get("says_weak") is not True:
        return set()
    lines: dict[str, int] = {}
    strong: dict[str, int] = {}
    for entry in doc.get("entries") or []:
        lines[entry["key"]] = lines.get(entry["key"], 0) + 1
        strong[entry["key"]] = strong.get(entry["key"], 0) + (entry.get("weak") is not True)
    weak, out = _weak(result), set()
    rows: dict[str, list[tuple[bool, int]]] = {}
    for category, item in _occurrences(result["evidence"]):
        k = key(category, item)
        if k in lines and len(rows.setdefault(k, [])) < lines[k]:
            rows[k].append((weak(category, item), id(item)))
    for k, held in rows.items():
        weak_rows = [n for is_weak, n in held if is_weak]
        out.update(weak_rows[lines[k] - strong[k]:])
    return out


def _brief(category: str, item: dict[str, Any]) -> dict[str, Any]:
    return {"category": category, "path": item["path"], "line": item["line"],
            "family": family(item), "baseline_state": "new"}


def apply(result: dict[str, Any], doc: dict[str, Any], file: str | Path) -> dict[str, Any]:
    """Mark every occurrence new or baselined; return the `baseline` block."""
    remaining: dict[str, int] = {}
    for entry in doc.get("entries") or []:
        remaining[entry["key"]] = remaining.get(entry["key"], 0) + 1
    grown = _weak_since(result, doc)
    new_items, counts, other_line = [], {"new": 0, "baselined": 0}, []
    doubt = {"new": 0, "baselined": 0}
    for evidence in (result["evidence"], (result.get("suppressed") or {}).get("evidence") or {}):
        for category, item in _occurrences(evidence):
            k = key(category, item)
            if remaining.get(k):
                remaining[k] -= 1
                if id(item) not in grown:
                    item["baseline_state"] = "baselined"
                else:
                    item["baseline_state"], item["weak_since_baseline"] = "new", True
                    new_items.append({**_brief(category, item), "weak_since_baseline": True})
            elif "suppression" in item:
                other_line.append(item)     # settled below
            else:
                item["baseline_state"] = "new"
                new_items.append(_brief(category, item))
            if "suppression" not in item:
                counts[item["baseline_state"]] += 1
                doubt[item["baseline_state"]] += item.get("use") == "not_established"
    # S1: a marker written beside other words changes the line. A suppressed row takes an entry of
    # its family in its file that no line matched: suppressed, not `absent`.
    unmatched: dict[tuple[str, str], list[str]] = {}
    for entry in doc.get("entries") or []:
        unmatched.setdefault((str(entry.get("path")), str(entry.get("family"))), []).append(entry["key"])
    for item in other_line:
        k = next((k for k in unmatched.get((str(item["path"]), family(item)), ())
                  if remaining.get(k)), None)
        item["baseline_state"] = "baselined" if k else "new"
        if k:
            remaining[k] -= 1
    return {
        "meaning": MEANING,
        "file": str(file),
        "entries": len(doc.get("entries") or []),
        "new": counts["new"],
        "baselined": counts["baselined"],
        # Of these, the ones the file does not settle as a use or a mention.
        "use_not_established": doubt,
        # In the baseline, not found by this run: fixed, moved out of what was read, or
        # the line changed. Counted, not claimed as fixed -- `prove_closure` says which.
        "absent": sum(remaining.values()),
        "new_items": new_items,
    }
