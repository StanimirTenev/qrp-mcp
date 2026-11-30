"""Row 512 (Bogomil Atanasov, 16.11.2026, "constant time and zeroization are properties of the
machine code"; probe linkedin-postove/2026-11-16/bogomil-proba, 0.47.0): a Rust crate with ML-KEM-768
+ X25519, `zeroize()` on both secrets, `#[inline(never)]` and `[profile.release] opt-level = "s"`
gave the families and nothing else. Neither the output nor README said that constant time,
zeroization and the generated code are not checked.

Now the limit is said in `coverage.claims.out_of_scope_by_design` (scan JSON, MCP tools, CBOM) and in
README's "What it is not". Left out of this row: reporting the build profile it saw (opt-level,
target) as a fact.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qrp_mcp import cyclonedx
from qrp_mcp.scan import scan_directory
from qrp_mcp.server import main

ROOT = Path(__file__).resolve().parent.parent
CRATE = {
    "Cargo.toml": '[package]\nname = "k"\nversion = "0.1.0"\n\n[profile.release]\nopt-level = "s"\n',
    "src/lib.rs": ("use ml_kem::{MlKem768, KemCore};\nuse x25519_dalek::StaticSecret;\n"
                   "use zeroize::Zeroize;\n#[inline(never)]\npub fn k() {\n"
                   "    let (dk, ek) = MlKem768::generate(&mut rng);\n"
                   "    let mut s = StaticSecret::random();\n    s.zeroize();\n}\n"),
}
WORDS = ("constant time", "zeroization", "generated code", "side channel")


def _tree(root: Path) -> Path:
    for rel, text in CRATE.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


def test_the_scan_says_it(tmp_path):
    said = json.dumps(scan_directory(str(_tree(tmp_path)))["coverage"]["claims"]
                      ["out_of_scope_by_design"]).lower()
    for word in WORDS:
        assert word in said, word


def test_it_reaches_the_cbom_and_the_command_line(tmp_path):
    bom = json.dumps(cyclonedx.build(scan_directory(str(_tree(tmp_path / "a")))))
    assert "zeroization" in bom
    out = tmp_path / "r.json"
    with pytest.raises(SystemExit):
        main(["scan", str(_tree(tmp_path / "b")), "--no-config", "--out", str(out)])
    assert "constant time" in json.dumps(json.loads(out.read_text())["coverage"]["claims"])


def test_readme_says_it():
    text = " ".join((ROOT / "README.md").read_text().split()).lower()
    start = text.index("## what it is not")
    assert all(w in text[start:start + 8000] for w in WORDS)
