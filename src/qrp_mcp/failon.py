"""`scan --fail-on new|weak`: exit 1 for what is new since a baseline, or weak today.

Both are read from the finished result; nothing is detected here.

  weak   a use that is broken or too short today: a family classified `deprecated_weak` (MD5, RC4,
         a broken post-quantum scheme), a key below the classical minimum for its family
         (classifier.classical_status), an EC key whose private half is recoverable
         (evidence.weak_keys), a private key or shared secret in the tree, a protocol version that is enabled and deprecated.
  new    a use of a finding that the baseline does not hold, or holds as not weak: weak as above, broken by a quantum
         computer, or a signing or public-key encryption command in a pipeline or script.

What trips neither: a suppressed row, test code, a file read as a template, and a row that is not a
use (a comment, a ban, an identifier, a row labelled `use: mention`), and a row no build holds
(`build_state: off`: `#if 0`). The block counts them, so the reader sees what was set aside. A row
whose use is not established counts, as it always did, and says so (`use_not_established`). A new
post-quantum use does not trip `new` and is counted.

A baseline that does not say its scope, or was written for another one, cannot answer `new`:
read_baseline and check_baseline raise, and the command exits 2, never 0.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import baseline as baseline_mod
from .classifier import SIZED_FAMILIES, classical_status
from . import unnamed
from .detectors import in_test_code
from .mandates import below_minimum

VALUES = ("new", "weak")
SHOWN = 20          # places in the result's block
SAID = 5            # places on stderr
_NOT_USE = {"comment", "ban", "named_but_not_used", "identifier"}
# Rows that are a use of a finding by construction, whatever family they carry.
_CLASSICAL_BY_CATEGORY = ("tls_groups", "ssh_kex", "ike_proposals", "static_rsa_kex")

MEANING = {
    "weak": "uses that are broken or too short today, in product code",
    "new": "uses of a finding that the baseline does not hold, in product code",
}


class Families:
    """The result's findings, by the family name a row carries."""

    def __init__(self, result: dict[str, Any]):
        self._by: dict[str, dict[str, Any]] = {}
        self._at: dict[str, dict[str, Any]] = {}      # commands and key material, by place
        for f in result["findings"]:
            if str(f.get("source")).startswith("repo_"):
                self._at.setdefault(str(f.get("location")), f)
            self._by.setdefault(f["algorithm_family"], f)
            self._by.setdefault(str(f.get("raw_value")), f)

    def of(self, item: dict[str, Any]) -> dict[str, Any] | None:
        name = baseline_mod.family(item)
        if name in self._by:
            return self._by[name]
        return next((f for raw, f in self._by.items() if raw.startswith(name + "-")), None)


    def at(self, item: dict[str, Any]) -> dict[str, Any] | None:
        return self._at.get(f"{item.get('path')}:{item.get('line')}")


def is_use(item: dict[str, Any]) -> bool:
    return (item.get("evidence_kind") not in _NOT_USE and not item.get("banned")
            and item.get("use") != "mention")


def is_built(category: str, item: dict[str, Any]) -> bool:
    """False for a row under `#if 0`, of an `#undef X` or of a `#define X 0` (preproc.py): no build
    holds it. A key in the text is in the tree whatever is built."""
    return item.get("build_state") != "off" or category in ("embedded_keys", "weak_keys")


def why_weak(category: str, item: dict[str, Any], families: Families) -> str | None:
    """Why this row is weak today, or None. The caller has asked is_use."""
    if category == "weak_keys":
        return "the private key is recoverable from the public one"
    if category == "embedded_keys":         # weak_key and critical in the findings, and counted
        return "key material in the tree"
    if category == "protocols":
        return "deprecated protocol version" if item.get("deprecated") else None
    # Declared not for security (row 147), or verified on a later line (row 594).
    if item.get("role") == "non_security_use" or item.get("verified_after"):
        return None
    size, family = item.get("key_size"), item.get("algorithm")
    if isinstance(size, int) and family in SIZED_FAMILIES:
        status = classical_status(family, size)
        if status and status["status"] in ("disallowed", "broken_in_public"):
            return f"{size}-bit key, below the minimum"
    finding = families.of(item)
    if category in ("source_code", "iac") and finding \
            and finding["classification"] == "deprecated_weak":
        return "broken or withdrawn"
    return None


def why_counts_as_new(category: str, item: dict[str, Any], families: Families) -> str | None:
    weak = why_weak(category, item, families)
    if weak:
        return weak
    if category in _CLASSICAL_BY_CATEGORY:
        return "classical key exchange offered"
    if category == "ci_pipeline":
        return ("public-key encryption command" if item.get("operation") == "public_key_encryption"
                else "signing command")
    finding = families.of(item) if category in ("source_code", "iac") else None
    if finding and finding["classification"] == "deprecated_weak":
        return "broken or withdrawn"
    if finding and finding.get("quantum_vulnerable"):
        return "broken by a quantum computer"
    return None


def scope_of(result: dict[str, Any]) -> dict[str, Any]:
    """What a run read, as far as two checkouts can be compared: the place of the scanned
    directory in its repository, and the configured excludes."""
    target = Path(result["coverage"]["corpus"]["target"])
    inside = ""
    for parent in (target, *target.parents):
        if (parent / ".git").exists():
            inside = "" if parent == target else target.relative_to(parent).as_posix()
            break
    return {"directory_in_repository": inside,
            "exclude": sorted((result["coverage"].get("config") or {}).get("exclude") or [])}


def read_baseline(file: str) -> dict[str, Any]:
    """The baseline, or ValueError where its entries cannot be read. Asked before the scan."""
    doc = baseline_mod.read(file)
    entries = doc.get("entries")
    if not isinstance(entries, list) or not all(
            isinstance(e, dict) and isinstance(e.get("key"), str) and isinstance(e.get("path"), str)
            for e in entries):
        raise ValueError(f"--fail-on new: the baseline {file} has no readable list of entries")
    return doc


def check_baseline(result: dict[str, Any], doc: dict[str, Any], file: str) -> None:
    """Raise ValueError where `doc` cannot say what is new in `result`."""
    then, now = doc.get("scope"), scope_of(result)
    again = "write it again with --write-baseline, from the same directory and configuration"
    if not isinstance(then, dict):
        raise ValueError(f"--fail-on new: the baseline {file} does not say what it was made from "
                         f"(written by qrp-mcp {doc.get('version')}); {again}")
    if then != now:
        said = "; ".join(f"{k}: baseline {then.get(k)!r}, this run {now[k]!r}"
                         for k in now if then.get(k) != now[k]) or "unknown fields"
        raise ValueError(f"--fail-on new: the baseline {file} was made with another scope "
                         f"({said}); {again}")
    root = Path(result["coverage"]["corpus"]["target"])
    if doc["entries"] and not any((root / e["path"]).exists() for e in doc["entries"]):
        raise ValueError(f"--fail-on new: no file the baseline {file} names is in this tree, so it "
                         f"was made from another one; {again}")


def apply(result: dict[str, Any], values: list[str], min_coverage: float | None = None) -> bool:
    """Write `fail_on` into the result; True when a value asked for tripped."""
    families = Families(result)
    templates = {f["path"] for f in (result.get("templates") or {}).get("files") or []}
    unread = result["coverage"]["scope"].get("files_not_examined") or 0
    unknown = result["coverage"]["scope"].get("coverage_pct_not_established")
    short = below_minimum(result["coverage"]["scope"], min_coverage)
    out: dict[str, Any] = {}
    # W25: which algorithm these places use no file says, so neither value can judge them. The exit code stays a pass's.
    not_named = [(item, f"{item['path']}:{item.get('line')}") for category in ("source_code", "iac")
                 for item in result["evidence"].get(category) or ()
                 if unnamed.is_unnamed(item) and not item.get("in_test_code", in_test_code(item["path"])) and item["path"] not in templates]
    for value in [v for v in VALUES if v in values]:
        why = why_weak if value == "weak" else why_counts_as_new
        places: dict[tuple[str, int, str], dict[str, Any]] = {}
        aside = {"suppressed": 0, "test_code": 0, "template": 0, "mention": 0, "not_built": 0}
        if value == "new":
            aside["post_quantum"] = 0

        def asked(item: dict[str, Any]) -> bool:
            return value != "new" or item.get("baseline_state") == "new"

        def due(item: dict[str, Any]) -> bool:
            return is_use(item) and asked(item)

        for category, items in sorted(((result.get("suppressed") or {}).get("evidence")
                                       or {}).items()):
            aside["suppressed"] += sum(1 for i in items if due(i) and why(category, i, families))
        for category, items in sorted(result["evidence"].items()):
            for item in items:
                if not isinstance(item, dict) or "path" not in item:
                    continue
                if not due(item):
                    if item.get("use") == "mention" and asked(item) and why(category, item, families):
                        aside["mention"] += 1
                    continue
                because = why(category, item, families)
                if because is not None and not is_built(category, item):
                    aside["not_built"] += 1
                    continue
                if because is None:
                    if value == "new" and category in ("source_code", "iac") and str(
                            (families.of(item) or {}).get("classification")).startswith("pqc_"):
                        aside["post_quantum"] += 1
                    continue
                path = item["path"]
                if item.get("in_test_code", in_test_code(path)):
                    aside["test_code"] += 1
                elif path in templates:
                    aside["template"] += 1
                else:
                    name = item.get("version") if category == "protocols" else None
                    name = str(name or baseline_mod.family(item))
                    if value == "new" and item.get("weak_since_baseline"):
                        because += "; not weak at the baseline"
                    place = places.setdefault((path, item.get("line") or 0, name),
                                              {"path": path, "line": item.get("line"),
                                               "family": name, "because": because,
                                               "use": "not_established"})
                    if item.get("use") != "not_established":        # one row that is a use is enough
                        place.pop("use", None)
        listed = [places[k] for k in sorted(places)]
        block: dict[str, Any] = {"meaning": MEANING[value], "count": len(listed),
                                 "use_not_established": sum("use" in p for p in listed),
                                 "gate": "fail" if listed else "pass",
                                 "places": listed[:SHOWN]}
        if len(listed) > SHOWN:
            block["places_not_shown"] = len(listed) - SHOWN
        block["not_counted"] = aside
        at = {where for item, where in not_named if asked(item)}
        if value == "weak":                             # a baseline does not hold these, so `new` cannot ask for them
            at |= {f"{p['path']}:{p['line']}" for p in unnamed.hash_only(result) if not p["test"] and p["path"] not in templates}
        at = sorted(at)
        aside["algorithm_not_named"] = len(at)
        # As the mandate gate (row 204): a pass over files nobody read is not a pass; exit 0,
        # unless fewer were read than --min-coverage asks for.
        if min_coverage is not None:
            block["min_coverage"] = min_coverage
        if short:
            block["gate"], block["gate_failed_because"] = "fail", short
        elif not listed and (unread or unknown):
            block["gate"] = "not_established"
            block["gate_not_established_because"] = unknown or (
                f"{unread} file(s) were not read (coverage.not_examined)")
        if at and not listed and not short:
            why = block.get("gate_not_established_because")
            block["gate"] = "not_established"
            block["gate_not_established_because"] = (f"{why}; and " if why else "") + unnamed.not_judged(at)
        out[value] = block
    result["fail_on"] = out
    return any(b["gate"] == "fail" for b in out.values())


def counted(count: int, doubt: int) -> str:
    """The uses first, and beside them the places whose use no file settles."""
    return f"{count - doubt} place(s) in use" + (f", and {doubt} whose use is not established" if doubt else "")


def messages(result: dict[str, Any]) -> list[str]:
    """One line per value that failed: why, and where. What a pass does not cover is notjudged's."""
    lines = []
    for value, block in result["fail_on"].items():
        if block["count"]:
            said = ", ".join(f"{p['path']}:{p['line']} {p['family']} ({p['because']})"
                             for p in block["places"][:SAID])
            more = block["count"] - SAID
            doubt = block["use_not_established"]
            lines.append(f"--fail-on {value}: {counted(block['count'], doubt)}, {block['meaning']}: {said}"
                         + (f", and {more} more (fail_on.{value})" if more > 0 else ""))
        if block.get("gate_failed_because"):
            lines.append(f"--fail-on {value}: {block['gate_failed_because']}")
    return lines
