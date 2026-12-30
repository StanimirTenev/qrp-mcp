"""Task F (0.63.0): the verdict rests on what is used. Each case is a small tree of its own, because the headline is said
of a tree: its files and what must be said of them (`expect`). `python tests/_cases_063f.py fixture` writes Python's
answers, in full, to crates/qrpscan/tests/fixtures/f_trees.json for the Rust twin; without an argument it prints them."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/f_trees.json"

_TOWNS = """AAA AAB AAC AAE AAF BGO BGR BGS BGT CDG CIA DEN DTW EWR FCO GVA HAM IST JFK KZB KZC KZD KZF KZH KZI KZN LAX MUC NRT ORD
PRG SOF VAR VIE WAW ZRH""".split()
_SUITES = "AES DES RC2 RC5 RC6 MD5 SHA CBC GCM CCM CTR CFB OFB PSK SRP DSS RSA DSA ECC KEM MAC PRF KDF XTS".split()


def _rows(form: str, codes: list[str]) -> str:
    return "".join(form.format(c) + "\n" for c in codes)


def _at(codes: list[str], *more: str) -> list[str]:
    return sorted([*codes, *more])


def codes() -> dict:
    """Point 1: place codes, and the same words where they choose an algorithm."""
    pair = "    ('{0}', '{0} (Town, DE)'),"
    return {
        "codes/airports.py": ({"iata.py": "IATA = [\n" + _rows(pair, _at(_TOWNS, "KZG", "RC4", "MD5", "RS1", "DSA", "DES")) + "]\n"}, {}),
        "codes/after_a_country.py": ({"un.py": "PLACES = [\n" + _rows("    ('FR-{0}', 'FR-{0} (Ville, France)'),", _at(_TOWNS, "KZG", "RC4", "DH")) + "]\n"}, {}),
        "codes/with_a_space.py": ({"un.py": "PLACES = [\n" + _rows("    ('FR {0}', 'FR {0} (Ville, France)'),", _at(_TOWNS, "KZG", "RC4")) + "]\n"}, {}),
        "codes/map.json": ({"towns.json": "{\n" + _rows('  "{0}": "Town",', _at(_TOWNS, "KZG", "RC4")) + '  "ZZZ": "Town"\n}\n'}, {}),
        "codes/objects.ts": ({"towns.ts": "export const TOWNS = [\n" + _rows('  {{ code: "{0}", name: "Town" }},', _at(_TOWNS, "KZG", "RC4")) + "];\n"}, {}),
        "codes/objects_over_lines.json": ({"towns.json": "[\n" + _rows('  {{\n    "iata": "{0}",\n    "name": "Town"\n  }},', _at(_TOWNS, "KZG", "RC4")) + '  {}\n]\n'}, {}),
        "codes/one_line.js": ({"towns.js": "const TOWNS = [" + ", ".join(f'"{c}"' for c in _at(_TOWNS, "KZG", "RC4")) + "];\n"}, {}),
        "codes/items.yaml": ({"towns.yaml": "towns:\n" + _rows('  - "{0}"', _at(_TOWNS, "KZG", "RC4"))}, {}),
        # The word chooses: it stays.
        "words/a_list.py": ({"tls.py": 'ciphers = ["RC4", "DES"]\n'}, {"RC4"}),
        "words/a_suite.py": ({"tls.py": 'ctx.set_ciphers("ECDHE-RSA-RC4-SHA")\n'}, {"RC4", "RSA"}),
        "words/a_long_list.py": ({"tls.py": "ALGORITHMS = [\n" + _rows("    '{0}',", _at(_SUITES, "RC4")) + "]\n"}, {"RC4"}),
        "words/few_neighbours.py": ({"t.py": "X = [\n" + _rows(pair, ["AAA", "AAB", "KZG", "RC4"]) + "]\n"}, {"RC4", "Pairing"}),
        "words/a_choice_among_commands.go": ({"c.go": "package c\n\nfunc f(s string) {\n\tswitch s {\n" + _rows('\tcase "{0}":\n\t\tg()', _at(_TOWNS, "RC4")) + "\t}\n}\n"}, {"RC4"}),
        "words/beside_the_table.py": ({"iata.py": "from Crypto.Cipher import ARC4\nIATA = [\n" + _rows(pair, _at(_TOWNS, "RC4")) + "]\nc = ARC4.new(key)\n"}, {"RC4"}),
        "words/on_the_line_too.py": ({"iata.py": "IATA = [\n" + _rows("    ('{0}', 'Town'),", _TOWNS) + "    ('RC4', ARC4.new(key)),\n]\n"}, {"RC4"}),
    }


def trees() -> dict:
    return {**codes()}


def answer(root: Path) -> dict:
    from qrp_mcp.scan import scan_directory
    r = scan_directory(root, symmetric=True)
    line = ("path", "line", "algorithm", "evidence_kind", "not_a_use_rule", "use", "use_reason")
    return {"summary": r["summary"],
            "findings": [[f["algorithm_family"], f.get("use_counts")] for f in r["findings"]],
            "rows": {c: [[x.get(k) for k in line] for x in rows if "path" in x] for c, rows in r["evidence"].items() if rows},
            "symmetric": [[x.get(k) for k in ("path", "line", "algorithm", "use", "use_reason")] for x in r["symmetric"]["places"]],
            "random": [[x.get("path"), x.get("line")] for x in (r["randomness"] or {}).get("calls") or []]}


def answers(root: Path) -> dict:
    out = {}
    for n, (name, (files, *_)) in enumerate(trees().items()):
        folder = root / f"t{n}"
        for path, text in files.items():
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_text(text, encoding="utf-8", newline="\n")
        out[name] = answer(folder)
    return json.loads(json.dumps(out))


if __name__ == "__main__":
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        got = answers(Path(folder))
    if sys.argv[1:] == ["fixture"]:
        FIXTURE.write_text(json.dumps({n: {"files": t[0], "want": got[n]} for n, t in trees().items()}, indent=1) + "\n",
                           encoding="utf-8", newline="\n")
    else:
        for name, said in got.items():
            s = said["summary"]
            print(name, s["pqc_readiness"], {k: v for k, v in s["readiness_by_role"].items() if v not in ("none_found", False, True)}, said["findings"])
            if "-v" in sys.argv:
                print("   ", s["readiness_not_established"], said["rows"], said["symmetric"], said["random"])
