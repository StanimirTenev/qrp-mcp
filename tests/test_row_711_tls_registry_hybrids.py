"""Row 711 (06.12.2026; probe `linkedin-postove/2026-12-06/mattsson/proba/nginx.conf`, 0.55.0):
`ssl_ecdh_curve MLKEM768X448:MLKEM1024X448:SecP384r1MLKEM1024:X448` gave SecP384r1MLKEM1024 as a
hybrid and nothing for the X448 ones. The class: every ML-KEM hybrid in IANA's TLS Supported
Groups registry (read 08.12.2026, last updated 2026-11-05). Three were not in the table:
SecP256r1MLKEM512 (4585), MLKEM512X25519 (4586), MLKEM1024X448 (4591). MLKEM768X448 is not in
the registry and is not added."""

from __future__ import annotations

import pytest

from qrp_mcp import cyclonedx
from qrp_mcp.scan import scan_directory

CASES = [("SecP256r1MLKEM512", [["ECDH", "P-256"], ["ML-KEM", "512"]]),
         ("MLKEM512X25519", [["ML-KEM", "512"], ["X25519", None]]),
         ("MLKEM1024X448", [["ML-KEM", "1024"], ["X448", None]])]


@pytest.mark.parametrize("group, halves", CASES, ids=[c[0] for c in CASES])
def test_the_registry_hybrid_is_a_hybrid_with_its_halves(tmp_path, group, halves):
    (tmp_path / "nginx.conf").write_text(f"http {{\n  server {{\n    ssl_ecdh_curve {group};\n  }}\n}}\n")
    result = scan_directory(tmp_path)
    got = [h for h in result["hybrid_names"] if h["name"] == group]
    assert got and [list(x) for x in got[0]["halves"]] == halves, result["hybrid_names"]
    names = {c.get("name") for c in cyclonedx.build(result)["components"]}
    assert group in names, sorted(n for n in names if n)


def test_the_probe_line(tmp_path):
    (tmp_path / "nginx.conf").write_text(
        "http {\n  server {\n    ssl_ecdh_curve MLKEM768X448:MLKEM1024X448:SecP384r1MLKEM1024:X448;\n"
        "  }\n}\n")
    names = {h["name"] for h in scan_directory(tmp_path)["hybrid_names"]}
    assert {"MLKEM1024X448", "SecP384r1MLKEM1024"} <= names, names
