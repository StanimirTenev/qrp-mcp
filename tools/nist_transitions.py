"""Write src/qrp_mcp/data/nist_status.json from the two files NIST publishes: the data file
`crypto-status.json` and the page "Transition Timelines" it is shown on.

    python tools/nist_transitions.py crypto-status.json timelines.html --read-on YYYY-MM-DD

Nothing is typed here that NIST dates: every status, date, curve and source is copied from the data
file, and the sentences and the day of the last update from the page. The two addresses are where
the files are fetched from. The copies read are kept in tests/fixtures/nist, and
tests/test_nist_status.py compares the table with them. Run it again when the page changes, then
crates/qrpscan/tools/export_pki.py, which gives the Rust engine what it says from this table.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

PAGE = "https://csrc.nist.gov/projects/crypto-transitions/timelines"
DATA = "https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json"
# The public-key families, and the hashes and the mode the scan names a status for.
FAMILIES = ("rsa", "ecc", "ffc")
ALSO = ("sha-1", "sha-224", "sha3-224", "ecb")
ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "src/qrp_mcp/data/nist_status.json"


def _day(text: str) -> str:
    return datetime.strptime(text, "%B %d, %Y").date().isoformat()


def _page(raw: bytes) -> dict[str, Any]:
    text = re.sub(r"(?s)<(script|style).*?</\1>", "", raw.decode("utf-8"))
    text = re.sub(r"(?i)<(?:br|/?p|/?li|/?h\d|/?div|/?td|/?ul)\b[^>]*>", "\n", text)
    lines = [" ".join(line.split()) for line in html.unescape(re.sub(r"<[^>]+>", "", text)).split("\n")]

    def one(pattern: str) -> re.Match[str]:
        found = [m for line in lines if (m := re.fullmatch(pattern, line))]
        if len(found) != 1:
            raise SystemExit(f"{len(found)} lines of the page match {pattern!r}, 1 expected")
        return found[0]

    def rule(pattern: str) -> dict[str, str]:
        m = one(pattern)
        return {**({"after": _day(m.group(1))} if m.groups() else {}), "quote": m.group(0)}

    after = r"After (December 31, \d{4}): "
    supersede = re.search(r"The statuses and dates on this page supersede [^.]*\.", " ".join(lines))
    if not supersede:
        raise SystemExit("the page does not say what it supersedes")
    return {
        "last_updated": _day(one(r"Last Updated: (\w+ \d+, \d{4})").group(1)),
        "supersedes": supersede.group(0),
        "rules": {
            "small_curves_deprecated": rule(r"Now: elliptic-curve cryptography on curves smaller than 384 bits.*"),
            "small_curves_disallowed": rule(after + "those elliptic curves are disallowed.*"),
            "others_deprecated": rule(after + "other quantum-vulnerable public-key algorithms.*"),
            "others_disallowed": rule(after + "quantum-vulnerable public-key algorithms are planned.*"),
        },
    }


def _check(record: str, timeline: list[dict[str, str]]) -> None:
    """A status runs to the day before the next one begins; the first has no start, the last no end."""
    for a, b in zip(timeline, timeline[1:]):
        if date.fromisoformat(a["until"]) + timedelta(1) != date.fromisoformat(b["from"]):
            raise SystemExit(f"{record}: {a} and {b} do not meet")
    if "from" in timeline[0] or "until" in timeline[-1]:
        raise SystemExit(f"{record}: a first status with a start or a last one with an end")


def build(data: bytes, page: bytes, read_on: str) -> dict[str, Any]:
    d = json.loads(data)
    documents = {s["id"]: s["designation"] for s in d["sources"]}
    curves = next(p for p in d["parameters"] if p["id"] == "curve")["values"]
    records: dict[str, Any] = {}
    for r in d["records"]:
        if r["family"] not in FAMILIES and r["id"] not in ALSO:
            continue
        rows = []
        for s in r["status"]:
            _check(r["id"], s["timeline"])
            rows.append({
                "uses": s["uses"], **({"parameters": s["parameters"]} if "parameters" in s else {}),
                "timeline": s["timeline"],
                **({"conditions": [c["text"] for c in s["conditions"]]} if s.get("conditions") else {}),
                "sources": [{"document": documents[q["source"]], **q["locator"],
                             **({"quote": q["quote"]} if "quote" in q else {})} for q in s["sources"]]})
        records[r["id"]] = {"name": r["name"], "function": r["function"], "status": rows}
    return {
        "document": "NIST, Cryptographic Algorithm Transitions, Transition Timelines",
        "url": PAGE, "read_on": read_on, **_page(page),
        "files": [{"url": DATA, "sha256": hashlib.sha256(data).hexdigest(), "read_on": read_on}],
        "page_sha256": hashlib.sha256(page).hexdigest(),
        "status_terms": {t["id"]: t["definition"] for t in d["status_terms"]["terms"]},
        "curves": {c["value"]: {"names": [*c.get("aliases", []), *([c["common_name"]] if "common_name" in c else [])],
                                "security_strength": c["security_strength"]} for c in curves},
        "records": records,
    }


def text(table: dict[str, Any]) -> str:
    return json.dumps(table, indent=1, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("data", type=Path)
    p.add_argument("page", type=Path)
    p.add_argument("--read-on", required=True, type=date.fromisoformat)
    a = p.parse_args()
    OUT.write_text(text(build(a.data.read_bytes(), a.page.read_bytes(), a.read_on.isoformat())),
                   encoding="utf-8", newline="\n")
    print(OUT)
