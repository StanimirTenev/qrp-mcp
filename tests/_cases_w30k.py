"""Row 1138: the SSH key files whose type names an ML-DSA parameter set or a composite, scanned and as a CBOM.
`python tests/_cases_w30k.py fixture` writes the answers the Rust twin is held to."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

from _cases_w28 import scan, write
from test_row_729_new_openssh_key_types import _private, _public, _s

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w30_ssh_keys.json"


def _rfc4716(key_type: str) -> str:
    body = base64.b64encode(_s(key_type.encode()) + b"x" * 40).decode()
    return f"---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"a\"\n{body}\n---- END SSH2 PUBLIC KEY ----\n"


P384 = ["crypto:ecdsa-p-384", "crypto:ml-dsa-87"]
ED = ["crypto:ed25519", "crypto:ml-dsa-44"]
# name: (files, the algorithm components of the CBOM)
CASES: dict[str, tuple[dict[str, str], list[str]]] = {
    "pub_87": ({"id.pub": _public("ssh-mldsa87-p384")}, P384),
    "pub_44": ({"id.pub": _public("ssh-mldsa44-ed25519")}, ED),
    "cert_87": ({"id-cert.pub": _public("ssh-mldsa87-p384-cert")}, P384),
    "cert_44": ({"id-cert.pub": _public("ssh-mldsa44-ed25519-cert")}, ED),
    "private_87": ({"id_mldsa": _private("ssh-mldsa87-p384")}, P384),
    "private_44": ({"id_mldsa": _private("ssh-mldsa44-ed25519")}, ED),
    "rfc4716_87": ({"id.pub": _rfc4716("ssh-mldsa87-p384")}, P384),
    "pub_44_alone": ({"id.pub": _public("ssh-mldsa44")}, ["crypto:ml-dsa-44"]),
    "pub_65_alone": ({"id.pub": _public("ssh-mldsa65@openssh.com")}, ["crypto:ml-dsa-65"]),
    "both_keys": ({"a.pub": _public("ssh-mldsa87-p384"), "b.pub": _public("ssh-ed25519")}, [*P384[:1], "crypto:ed25519", P384[1]]),
    "authorized_keys": ({"authorized_keys": _public("ssh-mldsa44-ed25519")}, ED),
    # One row per family and file, as before: the second key of a file adds none.
    "two_sets": ({"id.pub": _public("ssh-mldsa44") + _public("ssh-mldsa65")}, ["crypto:ml-dsa-44"]),
    "two_composites": ({"id.pub": _public("ssh-mldsa87-p384") * 2}, P384),
    # Twins: no composite, and nothing added to them.
    "pub_ed25519": ({"id.pub": _public("ssh-ed25519")}, ["crypto:ed25519"]),
    "pub_p384": ({"id.pub": _public("ecdsa-sha2-nistp384")}, ["crypto:ecdsa-p-384"]),
    "experimental": ({"id.pub": _public("ssh-mldsa44-ed25519@openssh.com")}, ["crypto:ml-dsa-44-ed25519-experimental"]),
}


def cbom(result: dict[str, Any]) -> list[str]:
    from qrp_mcp.cyclonedx import build
    return [c["bom-ref"] for c in build(result)["components"] if c["bom-ref"].startswith("crypto:")]


def answers(tmp: Path) -> dict[str, Any]:
    out = {}
    for name, (files, _) in CASES.items():
        result = scan(write(tmp / name, files))
        out[name] = {"files": files, "rows": result["evidence"]["source_code"], "components": cbom(result), "summary": result["summary"]}
    return json.loads(json.dumps(out))


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        FIXTURE.write_text(json.dumps(answers(Path(d)), ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
