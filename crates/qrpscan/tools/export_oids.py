r"""Export qrp-mcp's OID table (oids.OIDS, rows 132-135 and 477) to JSON for the Rust engine.

Run with the reference qrp-mcp importable:  python -I export_oids.py OUT.json
"""
import json, sys
import qrp_mcp
import qrp_mcp.oids as oids

out = {"qrp_mcp_version": qrp_mcp.__version__,
       "oids": [[oid, list(families), label] for oid, (families, label) in oids.OIDS.items()]}
with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
    json.dump(out, f, ensure_ascii=False, indent=1)
    f.write("\n")
print(len(out["oids"]), "OIDs")
