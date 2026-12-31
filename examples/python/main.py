"""pip install qrpscan; python main.py DIR"""
import sys

import qrpscan

result = qrpscan.scan_repo(sys.argv[1])
# `excerpt` in each row is the line as it stands in the file, secrets included: leave it out of what you store or send.
rows = [r for section in result["evidence"].values() for r in section] + result["symmetric"]["places"]
for r in rows:
    if r.get("use") == "use":
        print(f"{r['path']}:{r['line']} {r['algorithm']}")
print(f"read {len(result['files_read'])} of {result['files_present']} files")
