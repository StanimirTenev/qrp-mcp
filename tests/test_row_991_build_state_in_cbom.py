"""Row 991 (Madhukar Suluva, LinkedIn 23.12.2026: "CBOM needs a usage state field, not just a
pqc_ready flag"): the preprocessor state of a row (`build_state` active / conditional / off,
`build_gate` the deciding directive, row 910) and each family's count of them (`build_states`,
`not_built_by_default`) were in the scan result and not in the CycloneDX CBOM (В: v0.60.0,
`git grep build_state src/qrp_mcp/cyclonedx.py` -> nothing).

Now on the component, as `qrp:role` is (CycloneDX 1.6 gives an occurrence no properties): a JSON
array `qrp:build_state` with one state per occurrence ("not evaluated" where the row is in no file
the pass reads) and `qrp:build_gate` with the directive or null, where any occurrence is not active;
the family's `qrp:build_states` counts and `qrp:not_built_by_default`.

Found on the way: `build_gate` quotes the directive (`2: #ifdef WITH_X`), and the masked and trimmed
levels left it as written in the scan result while the line's excerpt was masked or dropped. It is
masked as an excerpt is (the line number kept) and, trimmed, reduced to the line number.
"""
import json
import subprocess
import sys

from qrp_mcp.cyclonedx import build
from qrp_mcp.scan import scan_directory

C = ("#include <oqs/oqs.h>\n#ifdef WITH_MLKEM_SECRET\n"
     "OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\n#endif\nRSA *r = RSA_new();\n")


def _props(bom, name):
    """Each property of the components named `name` and its parameter sets, as lists."""
    out = {}
    for c in bom["components"]:
        if c["name"] == name or c["name"].startswith(name + "-"):
            for p in c.get("properties", []):
                out.setdefault(p["name"], []).append(p["value"])
    return out


def _joined(values):
    return [x for v in values for x in json.loads(v)]


def _cli(tmp_path, command, level):
    out = tmp_path.parent / f"{tmp_path.name}-{command}-{level}.json"
    subprocess.run([sys.executable, "-c", "import sys; from qrp_mcp.server import main; "
                    "sys.argv[0] = 'qrp-mcp'; sys.exit(main())", command, str(tmp_path),
                    "--no-config", "--level", level, "--out", str(out)], check=True,
                   capture_output=True)
    return json.loads(out.read_text())


def test_the_states_reach_the_cbom(tmp_path):
    (tmp_path / "a.c").write_text(C)
    bom = build(scan_directory(tmp_path))
    kem = _props(bom, "ML-KEM")
    # ML-KEM-768 at line 3 (the call). Line 2 is the macro's name: a mention (row 1031), named
    # and not an occurrence.
    assert _joined(kem["qrp:build_state"]) == ["conditional"]
    assert _joined(kem["qrp:build_gate"]) == ["2: #ifdef WITH_MLKEM_SECRET"]
    assert [x["line"] for x in _joined(kem["qrp:named_not_used"])] == [2]
    assert [json.loads(v) for v in kem["qrp:build_states"]] == [{"active": 0, "conditional": 2, "off": 0}]
    assert kem["qrp:not_built_by_default"][0].startswith("ML-KEM is named only on lines the build")
    # RSA is active only: no state, as before.
    assert "qrp:build_state" not in _props(bom, "RSA")


def test_a_row_outside_the_pass_is_not_evaluated(tmp_path):
    (tmp_path / "a.c").write_text(C)
    (tmp_path / "k.py").write_text("from pqcrypto.kem import ml_kem_768\nml_kem_768.generate_keypair()\n")
    kem = _props(build(scan_directory(tmp_path)), "ML-KEM")
    states = _joined(kem["qrp:build_state"])
    assert set(states) == {"conditional", "not evaluated"}


def test_the_gate_is_masked_and_trimmed_on_every_path(tmp_path):
    (tmp_path / "a.c").write_text(C)
    for level, want in (("full", "2: #ifdef WITH_MLKEM_SECRET"), ("masked", "2: #***** ****_*****_******"),
                        ("trimmed", "2:")):
        scan = _cli(tmp_path, "scan", level)
        gates = {r.get("build_gate") for r in scan["evidence"]["source_code"] if r["algorithm"] == "ML-KEM"}
        assert gates == {want}, level
        cbom = _cli(tmp_path, "cbom", level)
        assert set(_joined(_props(cbom, "ML-KEM")["qrp:build_gate"])) == {want}, level
