"""Write rules/implied.json: the algorithms each named policy or profile fixes (row 1012) and the
subject's forms (row 1014), from qrp-mcp's implied.py and subject.py.
usage: python crates/qrpscan/tools/export_implied.py crates/qrpscan/rules/implied.json"""
import json, sys
from qrp_mcp import implied, subject


def tables():
    return {"algorithms": implied.ALGORITHMS, "held": implied.HELD, "suites": implied.SUITES,
            "table": implied.TABLE,
            "subject": {"types": list(subject.TYPES), "purl": subject.PURL, "tag": subject.TAG}}


if __name__ == "__main__":
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        json.dump(tables(), f, indent=1, ensure_ascii=False)
        f.write("\n")
