"""Which keys of the scan document, absent from qrpscan's, does cyclonedx.build need?
Fill every missing key (top level and coverage.*) from the reference scan, check the CBOM equals
the reference; then drop each filled key alone and record whether the CBOM changes."""
import json, sys, copy
from qrp_mcp import cyclonedx
name, ref_scan, ref_cbom, rust_scan = sys.argv[1:5]
R = json.load(open(ref_scan, encoding="utf-8")); C = json.load(open(ref_cbom, encoding="utf-8"))
Q = json.load(open(rust_scan, encoding="utf-8"))
filled = []
doc = copy.deepcopy(Q)
for k in R:
    if k not in doc: doc[k] = R[k]; filled.append(k)
for k in R["coverage"]:
    if k not in doc["coverage"]: doc["coverage"][k] = R["coverage"][k]; filled.append("coverage." + k)
def norm(c):
    c = copy.deepcopy(c); c.get("metadata", {}).pop("timestamp", None); return c
def comps(c): return {x.get("bom-ref"): x for x in c.get("components", [])}
full = cyclonedx.build(copy.deepcopy(doc))
eq = norm(full) == norm(C)
fa, ca = comps(full), comps(C)
print(f"{name}: filled {len(filled)} keys; CBOM equal to reference: {eq}; components {len(fa)} vs {len(ca)}, equal {sum(1 for k in ca if fa.get(k)==ca[k])}")
if not eq:
    for k in sorted(set(full)|set(C)):
        if k != "components" and norm(full).get(k) != norm(C).get(k): print("   top differs:", k)
    bad = [k for k in ca if fa.get(k) != ca[k]][:5]; print("   differing comps:", bad)
need = []
for k in filled:
    d = copy.deepcopy(doc)
    if k.startswith("coverage."): d["coverage"].pop(k[9:])
    else: d.pop(k)
    try: out = cyclonedx.build(d); changed = norm(out) != norm(full)
    except Exception as e: changed = "error " + type(e).__name__ + ":" + str(e)[:40]
    if changed: need.append((k, changed))
print("   needed:", need)
import collections
dp = collections.Counter()
ex = {}
for k in ca:
    if k in fa and fa[k] != ca[k]:
        pa = {p["name"]: p.get("value") for p in ca[k].get("properties", [])}
        pb = {p["name"]: p.get("value") for p in fa[k].get("properties", [])}
        for p in set(pa) | set(pb):
            if pa.get(p) != pb.get(p):
                dp[p] += 1; ex.setdefault(p, (k, str(pa.get(p))[:150], str(pb.get(p))[:150]))
        for f in set(ca[k]) | set(fa[k]):
            if f != "properties" and ca[k].get(f) != fa[k].get(f): dp["field:" + f] += 1; ex.setdefault("field:"+f, (k, str(ca[k].get(f))[:200], str(fa[k].get(f))[:200]))
for p, n in dp.most_common(30): print(f"   {n:4} {p}  e.g. {ex[p]}")
