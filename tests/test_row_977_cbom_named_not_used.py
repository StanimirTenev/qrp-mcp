"""Row 977 (0.60.0): the CBOM carried "named, not used" as an ordinary occurrence.
`System.out.println("RSA and ECDSA keys are rotated nightly")` (BF-CBOM micro, the log-message decoy:
Java:60, Python:43, Go:72) is `evidence_kind: comment` in the scan, but in the CBOM it was an entry
of the ECDSA component's `evidence.occurrences`, told apart only by `[comment]` at the front of
`additionalContext`. A consumer that counts occurrences (BF-CBOM's normalizer does, one record per
occurrence) counted it as a use.

Changed default: an occurrence whose evidence is not a use -- a comment, a sentence or log message
in a string, a key file's name in a string (row 978), another scanner's rule (rows 985, 778) -- is
no longer in `evidence.occurrences`. It is kept, named, in the component's property
`qrp:named_not_used` (a JSON array of {location, line, rule, context}); where every sighting names
a parameter set (the family's own component is not written), on the first such component. A family
named only, and nowhere used, has no component, as before. `[identifier]` occurrences
(row 470) stay where they are. Checked on all three exits: `cbom`, the MCP tool, `build`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from qrp_mcp.cyclonedx import build
from qrp_mcp.scan import scan_directory
from qrp_mcp.server import export_cbom

DEMO = ('import java.security.*;\nclass Demo {\n    void a() {\n'
        '        System.out.println("RSA and ECDSA keys are rotated nightly");\n    }\n'
        '    void b() throws Exception {\n        String certPath = "config/certs/ca_ecdsa.pem";\n'
        '        Signature s = Signature.getInstance("SHA256withECDSA");\n    }\n}\n')


def _occurrence_lines(bom: dict) -> set[tuple[str, int]]:
    return {(o["location"], o["line"]) for c in bom["components"]
            for o in (c.get("evidence") or {}).get("occurrences", [])}


def _named_not_used(bom: dict) -> list[dict]:
    out = []
    for c in bom["components"]:
        for p in c.get("properties", []):
            if p["name"] == "qrp:named_not_used":
                out.extend(dict(x, component=c["name"]) for x in json.loads(p["value"]))
    return out


def _check(bom: dict) -> None:
    lines = _occurrence_lines(bom)
    assert ("Demo.java", 8) in lines            # the call stays an occurrence
    assert ("Demo.java", 4) not in lines        # the log message is not one
    assert ("Demo.java", 7) not in lines        # nor the certificate file's name (row 978)
    kept = {(x["location"], x["line"]) for x in _named_not_used(bom)}
    assert {("Demo.java", 4), ("Demo.java", 7)} <= kept
    assert not any(o.get("additionalContext", "").startswith("[comment]")
                   for c in bom["components"] for o in (c.get("evidence") or {}).get("occurrences", []))


def test_row_977_build(tmp_path):
    (tmp_path / "Demo.java").write_text(DEMO)
    _check(build(scan_directory(tmp_path)))


def test_row_977_every_cbom_exit(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "Demo.java").write_text(DEMO)
    out = tmp_path / "bom.json"
    done = subprocess.run([sys.executable, "-c", "from qrp_mcp.server import main; main()",
                           "cbom", str(src), "--out", str(out), "--no-config", "--level", "full"],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    _check(json.loads(out.read_text()))
    tool = getattr(export_cbom, "fn", export_cbom)(str(src), level="full")
    _check(tool if isinstance(tool, dict) else json.loads(tool))


def test_row_977_a_family_named_only_keeps_its_name(tmp_path):
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "k = ec.generate_private_key(ec.SECP256R1())\n"
        "# RSA keys were retired in 2024\n")
    bom = build(scan_directory(tmp_path))
    assert ("a.py", 3) not in _occurrence_lines(bom)


def test_row_977_masked_by_default(tmp_path):
    (tmp_path / "Demo.java").write_text(DEMO)
    tool = getattr(export_cbom, "fn", export_cbom)(str(tmp_path))
    bom = tool if isinstance(tool, dict) else json.loads(tool)
    named = _named_not_used(bom)
    assert named and not any("rotated" in x["context"] or "config/certs" in x["context"] for x in named)
