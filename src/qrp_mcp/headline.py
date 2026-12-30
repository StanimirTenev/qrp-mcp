"""What decides the headline: not the test code where the rest of the tree says something, and not a TLS question about SSH.

* `rest`: the places by family (scan._places_by_use) outside test code. The readiness is asked of them first, and of all of
  them only where they name nothing in use;
* `answers`: whether a hybrid in use, outside test code, is one of SSH, and whether one is a TLS group in the code. A TLS server
  without a group (row 1058) holds back `hybrid_partial`. It does not where the hybrid is SSH's: what a TLS library picks says
  nothing of it. Nor do the TLS settings of a source file where the code hands on a hybrid group list as its default: they
  are parts of a program, not a server of their own. The question is then in `summary.tls_question_open`;
* `go_default`: a Go program that leaves the key exchange to crypto/tls offers a hybrid. The Go 1.24 release notes: "The new
  post-quantum X25519MLKEM768 key exchange mechanism is now supported and is enabled by default when Config.CurvePreferences
  is nil. GODEBUG setting tlsmlkem=0 reverts the default." The default follows the go line of go.mod (go.dev/doc/godebug)."""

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
    """Said of a part of `by_role` that only test code names, where the rest of the tree says something (W17, W20)."""
    return f"only test code uses {', '.join(sorted(set(families)))} here: it does not say what the rest of the tree does"


def _hybrid(text: str, kind: str) -> bool:
    return any(_kind(token) == kind and any(p in token.lower().replace("-", "").replace("_", "") for p in _POST_QUANTUM) for token, _ in _tokens(text))


def answers(evidence: dict[str, list[dict[str, Any]]], lines_of: Callable[[str], list[str] | None]) -> tuple[bool, bool]:
    """(a hybrid of SSH is in use, a hybrid TLS group is in use in the code)"""
    ssh = tls = False
    for category in ("source_code", "iac"):
        for row in evidence.get(category) or ():
            if row.get("use") != "use" and not row.get("used_at") or row.get("algorithm") not in ("ML-KEM", "Kyber", "NTRU") or is_test(row):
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


def _go_version(line: str) -> tuple[int, int] | None:
    """(1, 24) of `go 1.24.3`."""
    words = line.split("//")[0].split()
    parts = words[1].split(".") if len(words) == 2 and words[0] == "go" else []
    return (int(parts[0]), int(parts[1])) if len(parts) > 1 and all(p.isascii() and p.isdigit() for p in parts[:2]) else None


def _go_program(files: list[str], lines_of: Callable[[str], list[str] | None]) -> str | None:
    """Where a module of Go 1.24 or later uses crypto/tls outside its tests, and nothing of the module sets the groups, a
    highest version below TLS 1.3 or `tlsmlkem=0`."""
    modules: dict[str, str] = {}
    for path in sorted(f for f in files if f.rsplit("/", 1)[-1] == "go.mod"):
        lines = lines_of(path) or []
        n, version = next(((n, v) for n, line in enumerate(lines, 1) if (v := _go_version(line))), (0, (0, 0)))
        modern = version >= (1, 24) and not detectors.in_test_code(path) and not any("tlsmlkem=0" in line for line in lines)
        modules[path[:-len("go.mod")]] = f"{path}:{n} says Go {version[0]}.{version[1]}" if modern else ""
    found: dict[str, str] = {}
    if not any(modules.values()):
        return None
    for path in sorted(f for f in files if f.endswith(".go")):
        module = max((m for m in modules if path.startswith(m)), key=len, default="")
        if not modules.get(module) or "/vendor/" in f"/{path}" or detectors.in_test_code(path):
            continue
        lines = [line.split("//")[0] if "tlsmlkem=0" not in line else line for line in lines_of(path) or []]
        if any("CurvePreferences" in line or "tlsmlkem=0" in line or "MaxVersion" in line and "VersionTLS13" not in line for line in lines):
            modules[module] = ""
        elif any('"crypto/tls"' in line for line in lines):
            n = next((n for n, line in enumerate(lines, 1) if any(w in line for w in ("tls.Config{", "tls.Dial", "tls.Listen"))), 0)
            if n:
                found.setdefault(module, f"{modules[module]} and {path}:{n} uses crypto/tls")
    return next((found[m] for m in sorted(found) if modules[m]), None)


def go_default(result: dict[str, Any], lines_of: Callable[[str], list[str] | None]) -> None:
    """Key establishment does not read `classical_only` beside a hybrid that the Go library offers by default."""
    role = result["summary"]["by_role"]["key_establishment"]
    if role["pqc_readiness"] not in ("classical_only", "not_established"):
        return
    if where := _go_program(result.get("files_read") or [], lines_of):
        role["pqc_readiness"] = "not_established"
        role["because"] = [*role.get("because", []), f"{where} with no CurvePreferences: it then offers X25519MLKEM768 by default"]
