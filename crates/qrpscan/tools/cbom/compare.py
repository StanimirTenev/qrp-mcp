"""Compare two CBOMs: component sets (bom-ref), components field by field, the CBOM's findings
fingerprint property, and the rest of the document.
usage: compare.py NAME REF.cbom.json OTHER.cbom.json   (prints one markdown block and a summary)"""
import collections, json, sys
name, a_path, b_path = sys.argv[1:4]
A = json.load(open(a_path, encoding="utf-8")); B = json.load(open(b_path, encoding="utf-8"))
ca = {c["bom-ref"]: c for c in A.get("components", [])}
cb = {c["bom-ref"]: c for c in B.get("components", [])}
same_set = set(ca) == set(cb)
both = set(ca) & set(cb)
identical = sum(1 for k in both if ca[k] == cb[k])
diff = collections.Counter(); ex = {}
for k in sorted(both):
    if ca[k] == cb[k]:
        continue
    pa = {p["name"]: p.get("value") for p in ca[k].get("properties", [])}
    pb = {p["name"]: p.get("value") for p in cb[k].get("properties", [])}
    for p in set(pa) | set(pb):
        if pa.get(p) != pb.get(p):
            diff["property " + p] += 1; ex.setdefault("property " + p, (k, str(pa.get(p))[:160], str(pb.get(p))[:160]))
    if [p["name"] for p in ca[k].get("properties", [])] != [p["name"] for p in cb[k].get("properties", [])] and pa == pb:
        diff["property order"] += 1; ex.setdefault("property order", (k, "", ""))
    for f in set(ca[k]) | set(cb[k]):
        if f != "properties" and ca[k].get(f) != cb[k].get(f):
            diff["field " + f] += 1; ex.setdefault("field " + f, (k, json.dumps(ca[k].get(f), ensure_ascii=False)[:300], json.dumps(cb[k].get(f), ensure_ascii=False)[:300]))
def prop(doc, n):
    return next((p["value"] for p in doc.get("properties", []) if p["name"] == n), None)
fa, fb = prop(A, "qrp:findings_fingerprint:sha256"), prop(B, "qrp:findings_fingerprint:sha256")
top = {}
for k in sorted(set(A) | set(B)):
    if k != "components":
        top[k] = A.get(k) == B.get(k)
pa = {p["name"]: p["value"] for p in A.get("properties", [])}; pb = {p["name"]: p["value"] for p in B.get("properties", [])}
doc_props_diff = sorted(n for n in set(pa) | set(pb) if pa.get(n) != pb.get(n))
print(f"## CBOM {name}\n")
print(f"| | value |\n|---|---|")
print(f"| components (bom-refs) | {len(ca)} vs {len(cb)}; sets {'equal' if same_set else 'differ: ' + str(len(set(ca)-set(cb))) + ' only ref, ' + str(len(set(cb)-set(ca))) + ' only other'} |")
print(f"| components identical field by field | {identical} of {len(both)} |")
print(f"| CBOM findings fingerprint | {'equal' if fa == fb and fa else 'differ'} ({(fa or '')[:16]}… / {(fb or '')[:16]}…) |")
print(f"| top-level parts equal | {', '.join(k for k, v in top.items() if v)} |")
print(f"| top-level parts differing | {', '.join(k for k, v in top.items() if not v) or '-'} |")
print(f"| document properties differing | {len(doc_props_diff)}: {', '.join(doc_props_diff[:12])}{' …' if len(doc_props_diff) > 12 else ''} |")
if set(ca) - set(cb): print("\nOnly in ref (first 10):", sorted(set(ca) - set(cb))[:10])
if set(cb) - set(ca): print("\nOnly in other (first 10):", sorted(set(cb) - set(ca))[:10])
if diff:
    print("\nDiffering in components (count, first example):\n")
    for p, n in diff.most_common(40):
        print(f"- {n} x {p}: {json.dumps(ex[p], ensure_ascii=False)[:600]}")
print("<!-- cbom " + json.dumps({"tree": name, "sets_equal": same_set, "components": len(ca), "identical": identical,
       "fingerprint_equal": bool(fa) and fa == fb, "top_differ": [k for k, v in top.items() if not v],
       "doc_props_differ": doc_props_diff}) + " -->")
