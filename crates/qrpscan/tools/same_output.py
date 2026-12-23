"""Two qrpscan outputs for the same trees, equal apart from the timing keys? (speed work check)
usage: same_output.py OLD_DIR NEW_DIR tree..."""
import json, sys
SKIP = ('seconds', 'duration_seconds', 'elapsed_seconds', 'scan_seconds', 'started_at', 'finished_at')
def strip(o):
    if isinstance(o, dict):
        return {k: strip(v) for k, v in o.items() if k not in SKIP}
    if isinstance(o, list):
        return [strip(x) for x in o]
    return o
old, new = sys.argv[1], sys.argv[2]
for t in sys.argv[3:]:
    a = strip(json.load(open(f'{old}/{t}.json', encoding='utf8')))
    b = strip(json.load(open(f'{new}/{t}.json', encoding='utf8')))
    if a == b:
        print(t, 'identical (timing keys aside)')
        continue
    for k in sorted(set(a) | set(b)):
        if a.get(k) != b.get(k):
            print(t, 'differs', k)
