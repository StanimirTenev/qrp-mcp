"""Row 976 (0.60.0; Motohiro Suzuki, LinkedIn 22.12, probe linkedin-postove/2026-12-22/suzuki/proba):
the scan's headline -- `summary.pqc_readiness` and `summary.by_role` (key establishment and signature
apart) -- was not in the CBOM. A reader holding only the CBOM saw `qrp:classification` per algorithm
and had to rebuild the roles by hand.

Now `metadata.properties` carries `qrp:summary:pqc_readiness`, `qrp:summary:by_role` (the scan's
block as JSON) and, where the scan withheld a value, `qrp:summary:readiness_not_established`.
Checked on every exit (`cbom`, the MCP tool), with the probe's two trees (Ed25519 -> ML-DSA).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from qrp_mcp.cyclonedx import build
from qrp_mcp.scan import scan_directory
from qrp_mcp.server import export_cbom

HEAD = ('#include "wolfssl/wolfcrypt/curve25519.h"\n#include "wolfssl/wolfcrypt/mlkem.h"\n')
KX = "int kx(void){ wc_curve25519_make_key(&rng, 32, &k); wc_MlKemKey_MakeKey(&mk, &rng); return 0; }\n"
ED = '#include "wolfssl/wolfcrypt/ed25519.h"\n' + "int sig(void){ return wc_ed25519_sign_msg(m, ml, s, &sl, &ek); }\n"
ML = ('#include "wolfssl/wolfcrypt/dilithium.h"\n'
      "int sig(void){ return wc_dilithium_sign_msg(m, ml, s, &sl, &dk, &rng); }\n")


def _meta(bom: dict) -> dict[str, str]:
    return {p["name"]: p["value"] for p in bom["metadata"].get("properties", [])}


@pytest.mark.parametrize("signer", [ED, ML])
def test_row_976_the_cbom_carries_the_headline_and_the_roles(tmp_path, signer):
    (tmp_path / "boot.c").write_text(HEAD + KX + signer)
    result = scan_directory(tmp_path)
    meta = _meta(build(result))
    assert meta["qrp:summary:pqc_readiness"] == result["summary"]["pqc_readiness"]
    assert json.loads(meta["qrp:summary:by_role"]) == result["summary"]["by_role"]


def test_row_976_every_exit(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "boot.c").write_text(HEAD + KX + ED)
    out = tmp_path / "bom.json"
    done = subprocess.run([sys.executable, "-c", "from qrp_mcp.server import main; main()",
                           "cbom", str(src), "--out", str(out), "--no-config"],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    tool = getattr(export_cbom, "fn", export_cbom)(str(src))
    for bom in (json.loads(out.read_text()), tool if isinstance(tool, dict) else json.loads(tool)):
        meta = _meta(bom)
        assert meta["qrp:summary:pqc_readiness"]
        assert set(json.loads(meta["qrp:summary:by_role"])) >= {"key_establishment", "signature"}
