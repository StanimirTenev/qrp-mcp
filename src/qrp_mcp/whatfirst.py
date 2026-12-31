"""`scan --format markdown`: the finished scan, grouped by what there is to do.

Nothing is inferred here. A row's group comes from what the scan already said of it: weak today
(failon.why_weak), read from a certificate, its role. The replacement is the finding's own
(remediation.suggest), and what was not read is coverage's own list. A row stands in one group, the
first that takes it; test code and suppressed rows are counted and not listed.

No engine, no time of day and no quoted line is written, so the same tree gives the same bytes
from both engines and at every --level.
"""

from __future__ import annotations

from typing import Any

from . import baseline as baseline_mod
from . import failon, unnamed
from .classifier import known_algorithms
from .detectors import in_test_code

SHOWN = 10          # places listed in a group, and files under a reason
GROUPS = (
    ("weak", "Weak now", "Broken, too short or exposed today, without a quantum computer."),
    ("key_establishment", "Key establishment", "Classical key exchange and key transport."),
    ("certificates", "Certificates", "Classical keys and signatures read from certificates."),
    ("signature", "Signatures", "Classical signatures, and signing steps in build pipelines."),
    ("not_established", "Not established", "Classical public-key uses whose line does not say "
     "whether the key signs or establishes keys, public-key operations whose algorithm the file "
     "does not name, and what the scan says it could not settle."),
)
_ROLE = {"key_exchange": "key_establishment", "signature": "signature"}


def _code(text: Any) -> str:
    """Inline code, whatever the text holds: a file name can hold a backtick or a line break."""
    said = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(text))
    if "`" not in said:
        return f"`{said}`"
    run = max(len(r) for r in "".join(c if c == "`" else " " for c in said).split())
    fence = "`" * (run + 1)
    return f"{fence} {said} {fence}"


def _name(category: str, item: dict[str, Any]) -> str:
    if category == "protocols":
        return str(item.get("version") or item.get("protocol"))
    return str(item.get("algorithm") or item.get("family") or baseline_mod.family(item))


def _group(category: str, item: dict[str, Any], families: failon.Families,
           kinds: dict[str, str]) -> str | None:
    if failon.why_weak(category, item, families):
        return "weak"
    if category in failon._CLASSICAL_BY_CATEGORY:
        return "key_establishment"
    if category == "ci_pipeline":
        return ("key_establishment" if item.get("operation") == "public_key_encryption"
                else "signature")
    if category not in ("source_code", "iac") or item.get("algorithm") in unnamed.UNNAMED:      # the last are listed by place
        return None
    finding = families.of(item)
    if not finding or not finding.get("quantum_vulnerable"):
        return None
    if item.get("certificate"):
        return "certificates"
    role = item.get("role") or _ROLE.get(kinds.get(finding["algorithm_family"], ""))
    return role if role in ("key_establishment", "signature") else "not_established"


def _replacements(group: str, rows: list[tuple[str, dict[str, Any]]],
                  families: failon.Families) -> list[str]:
    """The findings' own replacement text, families with the same text together."""
    said: dict[str, list[str]] = {}

    def say(text: str, family: str) -> None:
        if family not in said.setdefault(text, []):
            said[text].append(family)

    for category, item in rows:
        family, finding = _name(category, item), families.of(item)
        suggestion = (finding or {}).get("replacement")
        if category == "protocols":
            say("Enabled and deprecated; this version carries no replacement text for a protocol "
                "version.", family)
            continue
        if category in ("embedded_keys", "weak_keys", "ci_pipeline"):
            say(str((families.at(item) or {}).get("reason") or item.get("description")), family)
            continue
        if not suggestion:
            continue
        for option in suggestion["options"]:
            if group == "key_establishment" and not option["for"].startswith("key establishment"):
                continue
            if group == "signature" and option["for"].startswith("key establishment"):
                continue
            cited = "; ".join(s.get("standard") or s.get("document") or s.get("url", "")
                              for s in option["sources"])
            say(f"{option['use']}, for {option['for']}" + (f" ({cited})" if cited else ""), family)
        say(suggestion["note"], family)
    return [f"- {', '.join(names)}: {text}" for text, names in said.items()]


def _unsettled(result: dict[str, Any]) -> list[str]:
    """The scan's own statements of what it did not establish, each once."""
    summary = result["summary"]
    said = list((summary.get("readiness_not_established") or {}).get("because") or [])
    for part in (summary.get("by_role") or {}).values():
        if isinstance(part, dict) and part.get("pqc_readiness") == "not_established":
            said += part.get("because") or []
    exchange = (result.get("tls_termination") or {}).get("key_exchange") or {}
    if exchange.get("statement") and not any("tls_termination.key_exchange" in s for s in said):
        said.append(exchange["statement"])
    return [f"- {s}" for s in dict.fromkeys(map(str, said))]


def _beside(summary: dict[str, Any]) -> list[str]:
    """What stands beside the headline and did not decide it (W17)."""
    lines = []
    if question := summary.get("tls_question_open"):
        lines += ["Not settled for TLS: " + " ".join(f"{s}." for s in map(str, question["because"])), ""]
    if tests := summary.get("test_code_set_aside"):
        lines += [f"Set aside: with the test code it would read {_code(tests['would_read'])}"
                  + (f" ({', '.join(tests['families'])})" if tests["families"] else "") + ".", ""]
    return lines


def _not_read(result: dict[str, Any]) -> list[str]:
    cov = result["coverage"]
    scope = cov["scope"]
    lines = ["## Not read", "", result["verdict"], ""]
    for entry in cov["not_examined"]:
        if not entry["count"]:
            continue
        lines.append(f"- {_code(entry['reason'])}: {entry['count']}. {entry['meaning']}")
        paths = entry.get("paths") or []
        lines += [f"  - {_code(p)}" for p in paths[:SHOWN]]
        if entry["count"] > len(paths[:SHOWN]):
            lines.append(f"  - and {entry['count'] - len(paths[:SHOWN])} more")
    folders = cov.get("directories_not_entered") or {}
    if folders.get("count"):
        lines.append(f"- directories that could not be entered: {folders['count']}. The files "
                     "inside are unknown")
        lines += [f"  - {_code(p)}" for p in (folders.get("paths") or [])[:SHOWN]]
    left = (scope.get("files_excluded_before_counting") or {}).get("by_directory") or {}
    lines += [f"- left out before counting: {n} file(s) in {_code(d + '/')}"
              for d, n in sorted(left.items()) if d != ".git"]
    if scope.get("read_in_part"):
        lines.append(f"- read in part only: {scope['read_in_part']} file(s)")
    return lines[:-1] if lines[-1] == "" else lines


def _authorities(evidence: dict[str, list[dict[str, Any]]]) -> set[str]:
    """The files that are lists of certificate authorities: ten certificates or more, nine in ten of them an authority's."""
    held: dict[str, dict[str, bool]] = {}
    for row in evidence.get("source_code") or ():
        if cert := isinstance(row, dict) and row.get("certificate"):
            held.setdefault(row["path"], {})[str(cert.get("sha256"))] = cert.get("is_ca") is True
    return {path for path, all_ in held.items() if len(all_) >= 10 and sum(all_.values()) * 10 >= len(all_) * 9}


def build(result: dict[str, Any]) -> str:
    families = failon.Families(result)
    kinds = {a["family"]: a["kind"] for a in known_algorithms()}
    groups: dict[str, dict[tuple[str, int, str], tuple[str, dict[str, Any]]]] = {
        key: {} for key, _, _ in GROUPS}
    test = 0
    settled: set[tuple[str, tuple[str, int, str]]] = set()
    for category, items in sorted(result["evidence"].items()):
        for item in items:
            if not isinstance(item, dict) or "path" not in item or not failon.is_use(item):
                continue
            group = _group(category, item, families, kinds)
            if group is None:
                continue
            if item.get("in_test_code", in_test_code(item["path"])):
                test += 1
                continue
            place = (item["path"], item.get("line") or 0, _name(category, item))
            groups[group].setdefault(place, (category, item))
            if item.get("use") != "not_established":
                settled.add((group, place))
    for at in unnamed.places(result):                                   # W25: a public-key operation, and no algorithm
        if at["test"]:
            test += 1
            continue
        place = (at["path"], at["line"], f"{unnamed.NAME}: {at['kind']}")
        groups["not_established"][place] = ("unnamed", {"algorithm": unnamed.NAME, **at})
        if at["use"] == "use":
            settled.add(("not_established", place))
    lines = ["# What first", "",
             f"qrp-mcp {result['coverage']['instrument']['version'].split()[0]}, a scan of "
             f"{_code(result['target'])}. Replacements follow the "
             f"{_code(result['replacement_profile'])} profile and are suggestions, not applied.", "",
             "| Group | In use | Named, use not settled |", "|---|---|---|"]
    used = {key: sum((key, place) in settled for place in groups[key]) for key, _, _ in GROUPS}
    lists = _authorities(result["evidence"])
    trusted = [place for place in groups["weak"] if place[0] in lists]
    for key, title, _ in GROUPS:
        apart = trusted if key == "weak" else []
        sure = sum((key, place) in settled for place in apart)
        lines.append(f"| {title} | {used[key] - sure} | {len(groups[key]) - used[key] - len(apart) + sure} |")
        if apart:
            lines.append(f"| {title}, in lists of certificate authorities | {sure} | {len(apart) - sure} |")
    lines += [f"| Not read | {result['coverage']['scope']['files_not_examined']} file(s) | |", ""]
    # The scan's own verdict: a post-quantum name that is only declared or listed is set aside there.
    said = result["summary"].get("readiness_by_role") or {}
    lines += [f"Post-quantum readiness, as the scan reads it: {_code(result['summary']['pqc_readiness'])}; " + ", ".join(
        f"{role.replace('_', ' ')} {_code(said[role])}"
        for role in ("key_establishment", "signature") if said.get(role)) + ".", ""]
    still = result["summary"].get("readiness_open")
    if still:
        could = "" if still["could_read"] == result["summary"]["pqc_readiness"] else f"it could read {_code(still['could_read'])}. "
        lines += [f"Open: {could}" + " ".join(f"{s}." for s in map(str, still["because"])), ""]
    for role in ("key_establishment", "signature"):                     # W22: rows without proof that could change a role's answer
        if (still := ((result["summary"].get("by_role") or {}).get(role) or {}).get("readiness_open")):
            of = any(str(s).startswith(unnamed.WHY) for s in still["because"])
            could = "" if still["could_read"] == said.get(role) else f", and with them it could read {_code(still['could_read'])}"
            lines += [f"Open for {role.replace('_', ' ')}: {still['places']} place(s) {'are not settled' if of else 'show no operation'}{could}. " + " ".join(f"{s}." for s in map(str, still["because"])), ""]
    lines += _beside(result["summary"])
    aside = [f"{test} row(s) in test code"] if test else []
    if (result.get("suppressed") or {}).get("count"):
        aside.append(f"{result['suppressed']['count']} suppressed row(s)")
    if aside:
        lines += [f"Not listed below: {' and '.join(aside)}.", ""]
    for key, title, meaning in GROUPS:
        held = groups[key]
        doubt = {place for place in held if (key, place) not in settled}
        lines += [f"## {title}", "", f"{meaning} {failon.counted(len(held), len(doubt))}."
                  + (" Where it is not settled, the place says so." if doubt else ""), ""]
        if key == "weak" and trusted:
            by_file = {path: sum(p[0] == path for p in trusted) for path in sorted({p[0] for p in trusted})}
            lines += [f"{len(trusted)} of these place(s) are in lists of certificate authorities, which the program trusts and does not sign with: "
                      + ", ".join(f"{_code(path)} ({n})" for path, n in list(by_file.items())[:SHOWN])
                      + (f" and {len(by_file) - SHOWN} more file(s)" if len(by_file) > SHOWN else "")
                      + f". The program's own places are {len(held) - len(trusted)}, and stand first.", ""]
        by_key = result["summary"]["by_role"]["key_establishment"].get("decided_by_the_key") if key == "key_establishment" else None
        if by_key:
            lines += [f"{by_key['count']} call(s) agree on a key or unwrap one, and the key says by which algorithm: " + ", ".join(
                f"{p['call']} at " + _code(f"{p['path']}:{p['line']}") for p in by_key["places"][:SHOWN])
                + (f" and {by_key['count'] - SHOWN} more" if by_key["count"] > SHOWN else "") + ".", ""]
        unsettled = _unsettled(result) if key == "not_established" else []
        if unsettled:
            lines += ["Said by the scan:", "", *unsettled, ""]
        if not held:
            continue
        # The places that are used first; the ones no file settles stand apart below them.
        for apart in (False, True):
            places = sorted((where for where in held if (where in doubt) == apart), key=lambda w: (key == "weak" and w[0] in lists, w))
            if apart and places:
                lines += [*([""] if len(places) < len(held) else []), "Named, and no file settles that it is used:", ""]
            for where in places[:SHOWN]:
                path, line, name = where
                why = failon.why_weak(*held[where], families) if key == "weak" else None
                lines.append(f"- {_code(f'{path}:{line}')} {name}" + (f": {why}" if why else "")
                             + (" (use not established)" if apart else ""))
            if len(places) > SHOWN:
                lines.append(f"- and {len(places) - SHOWN} more; `--format json` lists every place")
        text = _replacements(key, [held[w] for w in sorted(held)], families)
        if text:
            lines += ["", "What the scan suggests:", "", *text]
        lines.append("")
    lines += _not_read(result)
    gates = [f"- {_code('--mandate ' + n)}: {_code(b.get('gate'))}"
             for n, b in (result.get("mandates") or {}).items()]
    gates += [f"- {_code('--fail-on ' + n)}: {_code(b['gate'])}, {failon.counted(b['count'], b['use_not_established'])}"
              for n, b in (result.get("fail_on") or {}).items()]
    if gates:
        lines += ["", "## Gates", "", *gates]
    digest = (result.get("findings_fingerprint") or {}).get("sha256")
    if digest:
        lines += ["", f"Findings sha256 {_code(digest)}, the same for every scan that finds the same."]
    return "\n".join(lines) + "\n"
