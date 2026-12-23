"""Per-file oracle for the certificate, key and OpenPGP readers of qrp-mcp 0.57.0.

For every file a reference scan read, run the reader qrp-mcp's _read_one would run on it
(scan_certificate_file, small_scalar_keys, is_undecoded, unparsed_material; openpgp.scan;
embedded_material on any other file holding a PEM marker) and write what each returned.
Usage: python -I oracle_certs.py TREE REF.json OUT.json   (SOURCE_DATE_EPOCH pins `expired`)."""
import json, sys
from pathlib import Path
from qrp_mcp import certificates as C, openpgp, dnssec
tree, ref, out = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
doc = json.load(open(ref, encoding="utf-8"))
files = doc["files_read"]
res = {}
for rel in files:
    p = tree / rel
    raw = p.read_bytes()
    suf = p.suffix.lower()
    entry = None
    if suf in openpgp.KEY_EXTENSIONS or p.name == "KEYS":
        a, k = openpgp.scan(rel, raw)
        entry = {"reader": "openpgp", "algorithms": a, "keys": k}
    elif (C.is_certificate_file(p) or C.looks_like_key_file(p)) and not dnssec.KEY_FILE_NAME.match(p.name):
        a, k = C.scan_certificate_file(p, rel, raw)
        checked = []
        weak = C.small_scalar_keys(rel, raw, checked)
        entry = {"reader": "certificate", "algorithms": a, "keys": k,
                 "undecoded": C.is_undecoded(a, k), "problems": C.unparsed_material(p, rel, raw),
                 "weak": weak, "points_checked": len(checked)}
    elif b"-----BEGIN" in raw or C.BASE64_PEM_MARK in raw or b"0x30" in raw:
        rows, keys, problems = C.embedded_material(rel, raw)
        if rows or keys or problems:
            entry = {"reader": "embedded", "rows": rows, "keys": {str(k): v for k, v in keys.items()},
                     "problems": problems}
    if entry is not None:
        res[rel] = entry
json.dump(res, open(out, "w", encoding="utf-8"), indent=1, sort_keys=True, ensure_ascii=False, default=str)
print(tree.name, len(res), "files")
