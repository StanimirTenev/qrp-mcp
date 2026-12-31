"""Compare a qrpscan result with the qrp-mcp 0.57.0 reference result for the same tree.

    python -I conform.py NAME REF.json RUST.json [--detail N]

Coverage: every number of coverage.scope, files_scanned, files_skipped_by_type, the verdict,
the symlink count, the set of files read, and every file that was not read with its reason
(which the findings fingerprint does not hold), equal or not. Findings: the rows of
evidence.source_code + iac + ci_pipeline matched by (path, line, algorithm) as multisets;
matched / only in Python / only in Rust, by description for the unmatched, and field
agreement (description, evidence_kind, in_test_code, role) on the matched rows.
Phase 2 adds: every evidence category (count, and the fingerprint's occurrence tuples as
multisets), detected_algorithms, algorithm_key_sizes, the findings as the fingerprint's
[family, raw_value, classification, severity] tuples, the summary, and the findings
fingerprint, rebuilt here from each document by the rules the document states (the rebuild of
the reference must equal the reference's own `findings_fingerprint.sha256`).
Standard library only.
"""
import hashlib
import collections
import json
import sys


def rows(doc):
    out = []
    for sec in ("source_code", "iac", "ci_pipeline"):
        out += [r for r in (doc.get("evidence") or {}).get(sec, []) if "algorithm" in r]
    return out


def key(r):
    return (r["path"], r["line"], r["algorithm"])


def _family(item):
    for k in ("algorithm", "family", "type", "protocol", "command_type", "package"):
        if item.get(k):
            return item[k]
    return None


def _order(row):
    return [(0,) if v is None else (1, 0, v) if isinstance(v, (int, float)) and not isinstance(v, bool)
            else (1, 1, str(v)) for v in row]


def fingerprint_lists(doc):
    """The two lists of qrp-mcp's findings fingerprint 1 (FINGERPRINT_RULES in the document)."""
    findings = sorted([f.get("algorithm_family"), f.get("raw_value"), f.get("classification"),
                       f.get("severity")] for f in doc.get("findings") or [])
    occ = sorted(([cat, i.get("path"), i.get("line"), _family(i), i.get("role"), i.get("key_size")]
                  for cat, items in (doc.get("evidence") or {}).items() for i in items
                  if isinstance(i, dict)), key=_order)
    material = json.dumps({"findings": findings, "evidence": occ}, sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False, default=str)
    return findings, occ, hashlib.sha256(material.encode("utf-8", "surrogatepass")).hexdigest()


def sections(ref, rust):
    """Markdown lines and a dict of equal/not for the phase-2 sections."""
    out, eq = [], {}
    rf, ro, rsha = fingerprint_lists(ref)
    pf, po, psha = fingerprint_lists(rust)
    own = (ref.get("findings_fingerprint") or {}).get("sha256")
    out += ["| section | qrp-mcp 0.57.0 | qrpscan | equal |", "|---|---|---|---|"]
    cats = sorted(set(ref.get("evidence", {})) | set(rust.get("evidence", {})))
    for c in cats:
        a = [o for o in ro if o[0] == c]
        b = [o for o in po if o[0] == c]
        ca = collections.Counter(json.dumps(o) for o in a)
        cb = collections.Counter(json.dumps(o) for o in b)
        same = ca == cb
        eq[f"evidence.{c}"] = same
        out.append(f"| evidence.{c} (rows; occurrence tuples equal) | {len(a)} | {len(b)} | "
                   f"{'yes' if same else '**no** (' + str(sum((ca - cb).values())) + ' only ref, ' + str(sum((cb - ca).values())) + ' only rust)'} |")
    for k, a, b in (
            ("coverage.examined_partly items (path, line, label, reason)",
             sorted(json.dumps([i.get("path"), i.get("line"), i.get("label"), i.get("reason")]) for i in ref["coverage"]["examined_partly"]["items"]),
             sorted(json.dumps([i.get("path"), i.get("line"), i.get("label"), i.get("reason")]) for i in rust["coverage"]["examined_partly"]["items"])),
            ("coverage.examined_without_result paths", sorted(ref["coverage"]["examined_without_result"]["paths"]),
             sorted(rust["coverage"]["examined_without_result"]["paths"]))):
        eq[k] = a == b
        out.append(f"| {k} | {len(a)} | {len(b)} | {'yes' if a == b else '**no**'} |")
    for k in ("detected_algorithms", "algorithm_key_sizes", "named_but_not_used"):
        same = ref.get(k) == rust.get(k)
        eq[k] = same
        out.append(f"| {k} | {json.dumps(ref.get(k))} | {json.dumps(rust.get(k))} | {'yes' if same else '**no**'} |")
    same = rf == pf
    eq["findings"] = same
    out.append(f"| findings ([family, raw_value, classification, severity]) | {len(rf)} | {len(pf)} | {'yes' if same else '**no**'} |")
    # Every field of each finding, paired by (algorithm_family, raw_value).
    fa = {(f.get("algorithm_family"), f.get("raw_value")): f for f in ref.get("findings") or []}
    fb = {(f.get("algorithm_family"), f.get("raw_value")): f for f in rust.get("findings") or []}
    field_diff = collections.Counter()
    for k in fa.keys() & fb.keys():
        for fld in set(fa[k]) | set(fb[k]):
            if fa[k].get(fld) != fb[k].get(fld):
                field_diff[fld] += 1
    whole = sum(1 for k in fa.keys() & fb.keys() if fa[k] == fb[k])
    eq["findings (every field)"] = whole == len(fa) == len(fb)
    out.append(f"| findings, every field | {len(fa)} | {whole} identical | "
               f"{'yes' if eq['findings (every field)'] else '**no**: ' + ', '.join(f'{f} ({n})' for f, n in sorted(field_diff.items()))} |")
    keys = sorted(set(ref.get("summary") or {}) | set(rust.get("summary") or {}))
    diff = [k for k in keys if (ref.get("summary") or {}).get(k) != (rust.get("summary") or {}).get(k)]
    eq["summary"] = not diff
    out.append(f"| summary ({len(keys)} keys) | | | {'yes' if not diff else '**no**: ' + ', '.join(diff)} |")
    eq["fingerprint"] = rsha == psha
    out.append(f"| findings fingerprint | {rsha[:16]}… (rebuild {'=' if rsha == own else '!='} own) | {psha[:16]}… | {'yes' if rsha == psha else '**no**'} |")
    # Phase 2b: the row-level fields the CBOM carries, on rows paired by (category, path, line,
    # family) in document order; and the top-level blocks the tail of scan.py writes.
    ROW_FIELDS = ("confidence", "confidence_basis", "excerpt", "owners", "owners_source", "unowned_by", "evidence_kind")
    diffs = collections.Counter()
    examples = {}
    paired = 0
    for c in cats:
        ga, gb = collections.defaultdict(list), collections.defaultdict(list)
        for i in (ref.get("evidence") or {}).get(c, []):
            ga[(i.get("path"), i.get("line"), _family(i))].append(i)
        for i in (rust.get("evidence") or {}).get(c, []):
            gb[(i.get("path"), i.get("line"), _family(i))].append(i)
        for k in ga.keys() & gb.keys():
            for x, y in zip(ga[k], gb[k]):
                paired += 1
                for fld in ROW_FIELDS:
                    if x.get(fld) != y.get(fld):
                        diffs[fld] += 1
                        examples.setdefault(fld, (c, k, x.get(fld), y.get(fld)))
    for fld in ROW_FIELDS:
        eq[f"rows.{fld}"] = diffs[fld] == 0
    out.append(f"| row fields on {paired} paired rows ({', '.join(ROW_FIELDS)}) | | | "
               + ("yes" if not diffs else "**no**: " + ", ".join(f"{f} ({n})" for f, n in sorted(diffs.items()))) + " |")
    for k, a, b in (("excerpt_level", ref.get("excerpt_level"), rust.get("excerpt_level")),
                    ("codeowners", ref.get("codeowners"), rust.get("codeowners")),
                    ("suppressed", ref.get("suppressed"), rust.get("suppressed")),
                    ("coverage.suppressed", ref["coverage"].get("suppressed"), rust["coverage"].get("suppressed")),
                    ("coverage.confidence", ref["coverage"].get("confidence"), rust["coverage"].get("confidence")),
                    ("coverage.corpus", ref["coverage"].get("corpus"), rust["coverage"].get("corpus")),
                    ("coverage.claims", ref["coverage"].get("claims"), rust["coverage"].get("claims")),
                    ("weak_key_check", ref.get("weak_key_check"), rust.get("weak_key_check")),
                    ("evidence_file_sha256", ref.get("evidence_file_sha256"), rust.get("evidence_file_sha256")),
                    ("evidence_file_sha256_crlf_as_lf", ref.get("evidence_file_sha256_crlf_as_lf"), rust.get("evidence_file_sha256_crlf_as_lf")),
                    ("tls_termination", ref.get("tls_termination"), rust.get("tls_termination")),
                    ("replacement_profile", ref.get("replacement_profile"), rust.get("replacement_profile"))):
        eq[k] = a == b
        out.append(f"| {k} | | | {'yes' if a == b else '**no**'} |")
    if diffs:
        out += ["", "Row field differences, first example each:"]
        out += [f"- {f}: {json.dumps(examples[f], ensure_ascii=False)[:400]}" for f in sorted(examples)]
    if rf != pf:
        a, b = collections.Counter(map(json.dumps, rf)), collections.Counter(map(json.dumps, pf))
        out += ["", "Findings only in qrp-mcp: " + "; ".join(sorted(a - b)), "",
                "Findings only in qrpscan: " + "; ".join(sorted(b - a))]
    if ro != po:
        a, b = collections.Counter(map(json.dumps, ro)), collections.Counter(map(json.dumps, po))
        out += ["", "Occurrences only in qrp-mcp (first 8): " + "; ".join(list((a - b).elements())[:8]),
                "", "Occurrences only in qrpscan (first 8): " + "; ".join(list((b - a).elements())[:8])]
    return out, eq


def not_read(doc):
    """Every file, directory and link the document names as not read, with the reason."""
    c = doc["coverage"]
    out = [[r["reason"], p] for r in c["not_examined"] for p in r.get("paths") or [f"{r['count']} not named"] * bool(r["count"])]
    out += [["directory_not_entered", p] for p in c["directories_not_entered"]["paths"]]
    out += [["symlink", p] for p in c["symlinks_not_followed"]["paths"]]
    out += [["excluded directory", p] for d in c["scope"]["files_excluded_before_counting"]["directories"]
            for p in d.get("paths") or [d["directory"]]]
    return sorted(out, key=json.dumps)


def main():
    name, ref_path, rust_path = sys.argv[1:4]
    detail = int(sys.argv[sys.argv.index("--detail") + 1]) if "--detail" in sys.argv else 0
    ref = json.load(open(ref_path, encoding="utf-8"))
    rust = json.load(open(rust_path, encoding="utf-8"))
    out = [f"## {name}", ""]
    rs, ps = ref["coverage"]["scope"], rust["coverage"]["scope"]
    out += ["| coverage | qrp-mcp 0.57.0 | qrpscan | equal |", "|---|---|---|---|"]
    checks = [(k, rs.get(k), ps.get(k)) for k in (
        "files_present", "files_examined", "files_not_examined", "coverage_pct", "read_in_part",
        "read_in_full_pct")]
    checks += [("files_excluded_before_counting", rs["files_excluded_before_counting"]["by_directory"],
                ps["files_excluded_before_counting"]["by_directory"]),
               ("files_present_by_extension", rs["files_present_by_extension"], ps["files_present_by_extension"]),
               ("files_scanned", ref["files_scanned"], rust["files_scanned"]),
               ("files_skipped_by_type", ref["files_skipped_by_type"], rust["files_skipped_by_type"]),
               ("symlinks_not_followed", ref["coverage"]["symlinks_not_followed"]["count"],
                rust["coverage"]["symlinks_not_followed"]["count"]),
               ("files_read (set)", len(ref["files_read"]), len(rust["files_read"])),
               ("not read (file and reason)", not_read(ref), not_read(rust)),
               ("verdict", ref["verdict"], rust["verdict"])]
    cov_equal = True
    for k, a, b in checks:
        same = a == b if k != "files_read (set)" else set(ref["files_read"]) == set(rust["files_read"])
        cov_equal &= same
        show = (lambda v: json.dumps(v, ensure_ascii=False)) if isinstance(a, (dict, list, str)) else str
        if isinstance(a, dict) and same:
            a_s = b_s = f"{len(a)} keys, same"
        else:
            a_s, b_s = show(a), show(b)
        out.append(f"| {k} | {a_s} | {b_s} | {'yes' if same else '**no**'} |")
    out.append("")
    a = collections.Counter(key(r) for r in rows(ref))
    b = collections.Counter(key(r) for r in rows(rust))
    matched = sum((a & b).values())
    only_py, only_rs = a - b, b - a
    total_py, total_rs = sum(a.values()), sum(b.values())
    out += ["| findings | count |", "|---|---|",
            f"| qrp-mcp rows | {total_py} |", f"| qrpscan rows | {total_rs} |",
            f"| matched by (path, line, algorithm) | {matched} ({100 * matched / total_py:.1f}% of qrp-mcp's)" if total_py else "| matched | 0",
            f"| only in qrp-mcp | {sum(only_py.values())} |", f"| only in qrpscan | {sum(only_rs.values())} |", ""]
    # Field agreement on the matched rows (first row per key on each side).
    first_py, first_rs = {}, {}
    for r in rows(ref):
        first_py.setdefault(key(r), r)
    for r in rows(rust):
        first_rs.setdefault(key(r), r)
    both = [k for k in first_py if k in first_rs]
    fields = []
    for f in ("description", "evidence_kind", "in_test_code", "role"):
        same = sum(1 for k in both if first_py[k].get(f) == first_rs[k].get(f))
        fields.append(f"{f} {same}/{len(both)}")
    out += ["Field agreement on matched rows: " + "; ".join(fields), ""]
    by_desc_py = collections.Counter()
    for r in rows(ref):
        if only_py[key(r)] > 0:
            by_desc_py[r["description"][:90]] += 1
    by_desc_rs = collections.Counter()
    for r in rows(rust):
        if only_rs[key(r)] > 0:
            by_desc_rs[r["description"][:90]] += 1
    if by_desc_py:
        out += ["Only in qrp-mcp, by description (top 15):", ""]
        out += [f"- {n} x {d}" for d, n in by_desc_py.most_common(15)]
        out.append("")
    if by_desc_rs:
        out += ["Only in qrpscan, by description (top 15):", ""]
        out += [f"- {n} x {d}" for d, n in by_desc_rs.most_common(15)]
        out.append("")
    if detail:
        out += ["Examples only in qrp-mcp:", ""] + [f"- `{k}`" for k in list(only_py)[:detail]] + [""]
        out += ["Examples only in qrpscan:", ""] + [f"- `{k}`" for k in list(only_rs)[:detail]] + [""]
    more, eq = sections(ref, rust)
    out += ["", *more, ""]
    summary = {"tree": name, "sections_equal": sorted(k for k, v in eq.items() if v),
               "sections_differ": sorted(k for k, v in eq.items() if not v), "coverage_equal": cov_equal, "python": total_py, "rust": total_rs,
               "matched": matched, "only_python": sum(only_py.values()), "only_rust": sum(only_rs.values())}
    print("\n".join(out))
    print("<!-- summary " + json.dumps(summary) + " -->")


if __name__ == "__main__":
    main()
