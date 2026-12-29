"""The labelled exam: what the scan finds, misses and wrongly reports on our own small cases.

    python tests/exam/exam.py                    both engines, compared with baseline.json
    python tests/exam/exam.py --engine python    one engine (python or rust)
    python tests/exam/exam.py --update           write the present result as the baseline

cases/ holds the code, labels.json what each line of it does. A row counts as a use unless its
evidence_kind is a comment, a ban, an identifier or a name that is not used. A labelled use with
no such row, or with another role, is missed; a use on a line with no label for that family is
false. The comparison is by line, so one miss repaired does not hide a new one.

Exit 1: a use newly missed, a new false row, a label gone from the baseline, or the engines
disagree. Better than the baseline: exit 0, and it asks for --update.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
CASES, LABELS, BASELINE = HERE / "cases", HERE / "labels.json", HERE / "baseline.json"
NOT_USE = {"comment", "ban", "named_but_not_used", "identifier"}
CATEGORIES = ("source_code", "ci_pipeline", "iac", "embedded_keys")
SUFFIX_FREE = {".github": "ci"}


class ExamError(Exception):
    """The exam could not be taken; never a pass."""


def language(at: str) -> str:
    top = at.split("/", 1)[0]
    return SUFFIX_FREE.get(top, top)


def rows(engine: str, tree: Path = CASES) -> dict[tuple[str, str], set[str]]:
    """(path:line, family) -> the roles its use rows say, as one engine reads the tree."""
    from qrp_mcp import baseline, classifier, scan
    kinds = {a["family"]: a["kind"] for a in classifier.known_algorithms()}
    before = os.environ.get("QRP_ENGINE")
    os.environ["QRP_ENGINE"] = "python" if engine == "python" else ""
    try:
        result = scan.scan_directory(tree, settings=None, rust=engine == "rust")
    finally:
        if before is None:
            del os.environ["QRP_ENGINE"]
        else:
            os.environ["QRP_ENGINE"] = before
    ran = str(result["coverage"]["instrument"]["engine"])
    if not ran.startswith("qrpscan" if engine == "rust" else "python"):
        raise ExamError(f"asked for the {engine} engine, {ran} read the tree")
    out: dict[tuple[str, str], set[str]] = {}
    for category in CATEGORIES:
        for item in result["evidence"][category]:
            if item.get("evidence_kind") in NOT_USE:
                continue
            family = baseline.family(item)
            role = item.get("role") or {"key_exchange": "key_establishment"}.get(
                kinds.get(family, ""), kinds.get(family))
            if category == "ci_pipeline":
                role = role or "signature"
            out.setdefault((f"{item['path']}:{item['line']}", family), set()).add(
                role or ("hash" if family in ("MD5", "SHA1") else "undetermined"))
    return out


def judge(found: dict[tuple[str, str], set[str]], labels: dict[str, Any]) -> dict[str, Any]:
    """{"table": {language: {role: {labelled, found, missed, false}}}, "missed", "false"}"""
    table: dict[str, dict[str, dict[str, int]]] = {}

    def cell(at: str, role: str) -> dict[str, int]:
        return table.setdefault(language(at), {}).setdefault(
            role, {"labelled": 0, "found": 0, "missed": 0, "false": 0})

    known, missed, false = set(), [], []
    for label in labels["find"]:
        at, role = label["at"], label["role"]
        names = [label["family"], *label.get("or", [])]
        known |= {(at, n) for n in names}
        c = cell(at, role)
        c["labelled"] += 1
        if any(role in found.get((at, n), ()) for n in names):
            c["found"] += 1
        else:
            c["missed"] += 1
            missed.append(f"{at} {label['family']} {role}")
    known |= {(a["at"], a["family"]) for a in labels["also"]}
    for (at, family), roles in found.items():
        if (at, family) not in known:
            role = sorted(roles)[0]
            cell(at, role)["false"] += 1
            false.append(f"{at} {family} {role}")
    return {"table": {lang: dict(sorted(r.items())) for lang, r in sorted(table.items())},
            "labels": sorted(f"{x['at']} {x['family']} {x['role']}" for x in labels["find"]),
            "quiet": sorted(f"{x['at']} {x['family']}" for x in labels["quiet"]),
            "missed": sorted(missed), "false": sorted(false)}


def compare(now: dict[str, Any], then: dict[str, Any]) -> tuple[list[str], list[str]]:
    """What is worse than the baseline, and what is better."""
    worse = [f"missed now: {x}" for x in now["missed"] if x not in then["missed"]]
    worse += [f"false now: {x}" for x in now["false"] if x not in then["false"]]
    worse += [f"label gone: {x}" for k in ("labels", "quiet") for x in then[k] if x not in now[k]]
    better = [f"found now: {x}" for x in then["missed"]
              if x not in now["missed"] and x in now["labels"]]
    better += [f"no longer false: {x}" for x in then["false"] if x not in now["false"]]
    better += [f"new label: {x}" for k in ("labels", "quiet") for x in now[k] if x not in then[k]]
    return worse, better


def show(result: dict[str, Any]) -> str:
    lines = [f"{'language':<12}{'role':<20}{'labelled':>9}{'found':>7}{'missed':>8}{'false':>7}"]
    total = [0, 0, 0, 0]
    for lang, roles in result["table"].items():
        for role, c in roles.items():
            values = [c[k] for k in ("labelled", "found", "missed", "false")]
            total = [a + b for a, b in zip(total, values)]
            lines.append(f"{lang:<12}{role:<20}{values[0]:>9}{values[1]:>7}{values[2]:>8}{values[3]:>7}")
    lines.append(f"{'all':<32}{total[0]:>9}{total[1]:>7}{total[2]:>8}{total[3]:>7}")
    lines.append(f"{len(result['quiet'])} quiet lines")
    return "\n".join(lines)


def run(engines: list[str], update: bool = False, baseline: Path = BASELINE) -> int:
    labels = json.loads(LABELS.read_text(encoding="utf-8"))
    try:
        results = {e: judge(rows(e), labels) for e in engines}
    except ExamError as err:
        print(f"exam: {err}")
        return 1
    first = results[engines[0]]
    print(show(first))
    for e in engines[1:]:
        if results[e] != first:
            print(show(results[e]))
            for kind in ("missed", "false"):
                for x in sorted(set(first[kind]) ^ set(results[e][kind])):
                    print(f"{engines[0]} and {e} disagree, {kind}: {x}")
            return 1
    print("engines: " + ", ".join(engines))
    if update:
        baseline.write_text(json.dumps(first, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {baseline.name}")
        return 0
    if not baseline.is_file():
        print(f"no {baseline.name}; write one with --update")
        return 1
    worse, better = compare(first, json.loads(baseline.read_text(encoding="utf-8")))
    for x in worse + better:
        print(x)
    if worse:
        print("worse than the baseline")
        return 1
    print("better than the baseline: run with --update" if better else "same as the baseline")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--engine", choices=("both", "python", "rust"), default="both")
    p.add_argument("--update", action="store_true")
    a = p.parse_args(argv)
    return run(["python", "rust"] if a.engine == "both" else [a.engine], a.update)


if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parent.parent / "src"))
    raise SystemExit(main())
