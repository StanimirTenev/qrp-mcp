"""What decides the headline: not the test code where the rest of the tree says something, and not a TLS question about SSH.

* `rest`: the places by family (scan._places_by_use) outside test code. The readiness is asked of them first, and of all of
  them only where they name nothing in use;
* `answers`: whether a hybrid in use, outside test code, is one of SSH, and whether one is a TLS group in the code. A TLS server
  without a group (row 1058) holds back `hybrid_partial`. It does not where the hybrid is SSH's: what a TLS library picks says
  nothing of it. Nor do the TLS settings of a source file where the code hands on a hybrid group list as its default: they
  are parts of a program, not a server of their own. The question is then in `summary.tls_question_open`."""

from __future__ import annotations

from typing import Any, Callable, Iterable

from . import detectors, pathname
from .offers import _kind, _tokens
from .unseen import _CODE

# What the readiness may say of the tree without its test code.
SAYS = ("classical_only", "hybrid_partial", "hybrid_pre_standard", "broken_pqc_present", "pqc_ready", "pqc_pre_standard", "mechanism_protected")
_POST_QUANTUM = ("mlkem", "kyber", "sntrup")


def is_test(row: dict[str, Any]) -> bool:
    return bool(row.get("in_test_code", detectors.in_test_code(str(row.get("path") or ""))))


def rest(evidence: dict[str, list[dict[str, Any]]]) -> dict[str, list[dict[str, Any]]]:
    return {category: [row for row in items if not (isinstance(row, dict) and is_test(row))] for category, items in evidence.items()}


def only_tests(families: Iterable[str]) -> str:
    """Said of a part of `by_role` that only test code would make better than classical."""
    return f"only test code uses {', '.join(sorted(set(families)))} here: it does not say what the rest of the tree does"


def _hybrid(text: str, kind: str) -> bool:
    return any(_kind(token) == kind and any(p in token.lower().replace("-", "").replace("_", "") for p in _POST_QUANTUM) for token, _ in _tokens(text))


def answers(evidence: dict[str, list[dict[str, Any]]], lines_of: Callable[[str], list[str] | None]) -> tuple[bool, bool]:
    """(a hybrid of SSH is in use, a hybrid TLS group is in use in the code)"""
    ssh = tls = False
    for category in ("source_code", "iac"):
        for row in evidence.get(category) or ():
            if row.get("use") != "use" or row.get("algorithm") not in ("ML-KEM", "Kyber", "NTRU") or is_test(row):
                continue
            if ssh and tls:
                return ssh, tls
            path, line = str(row["path"]), row.get("line")
            lines = lines_of(path)
            text = lines[line - 1] if lines and isinstance(line, int) and 0 < line <= len(lines) else ""
            tls = tls or pathname.suffix(path).lower() in _CODE and _hybrid(text, "tls")
            ssh = ssh or _hybrid(text, "ssh")
    return ssh, tls


def holds_back(open_at: list[dict[str, Any]], evidence: dict[str, list[dict[str, Any]]], lines_of: Callable[[str], list[str] | None]) -> bool:
    """Whether the TLS servers without a group keep `hybrid_partial` from being said."""
    if all(detectors.in_test_code(x["path"]) for x in open_at):
        return False
    ssh, tls = answers(evidence, lines_of)
    return not (ssh or tls and all(x["server"] == "TLS settings of this file" and pathname.suffix(x["path"]).lower() in _CODE for x in open_at))
