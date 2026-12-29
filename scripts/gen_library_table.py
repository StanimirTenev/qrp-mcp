"""Write the library table of docs/what-it-reads.md from the catalogue of closed operations.

Usage: python scripts/gen_library_table.py [--check]

--check writes nothing and exits 1 when the page and the catalogue differ.
"""

from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "what-it-reads.md"


def main(argv: list[str]) -> int:
    sys.path.insert(0, str(ROOT / "src"))
    from qrp_mcp import libraries
    text = PAGE.read_text(encoding="utf-8")
    before, start, rest = text.partition(libraries.START)
    _, end, after = rest.partition(libraries.END)
    if not start or not end:
        print(f"{PAGE.name}: the table's markers are missing")
        return 1
    new = before + libraries.markdown_table() + after
    if "--check" in argv:
        print("the table differs from the catalogue" if new != text else "the table is current")
        return int(new != text)
    PAGE.write_text(new, encoding="utf-8", newline="\n")
    print(f"wrote {PAGE.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
