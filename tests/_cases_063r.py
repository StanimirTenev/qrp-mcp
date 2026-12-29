"""Batch 0.63.0, task R, point 1: an algorithm the scan saw and a policy fixes is one component. The
trees, shared by test_batch063r.py and the Rust twin (crates/qrpscan/src/tests063r.rs).

`python tests/_cases_063r.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/cbom063r.json:
the trees with the components, dependencies and compositions Python writes for them."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from _cases_1012 import opcua_config

FIXTURE = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "cbom063r.json"

HASHES = "import hashlib\na = hashlib.sha256(b'x').hexdigest()\nb = hashlib.sha384(b'x').hexdigest()\nc = hashlib.sha512(b'x').hexdigest()\n"
CHACHA = ("from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n"
          "c = ChaCha20Poly1305(k)\nd = c.encrypt(n, m, None)\n")
AES = "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nc = AESGCM(k)\nd = c.encrypt(n, m, None)\n"
POLICIES = opcua_config(["Basic256Sha256", "ECC_nistP384", "ECC_curve25519_ChaChaPoly"])
ENERGY = ('A = "urn:iso:std:iso:15118:-20:Common"\n')
AWS = 'resource "aws_lb_listener" "l" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'

TREES: dict[str, dict[str, str]] = {
    "opcua_and_hashes": {"server.json5": POLICIES, "a.py": HASHES, "b.py": CHACHA},
    "energy_and_hashes": {"iso.py": ENERGY, "a.py": HASHES},
    "aws_and_hashes": {"lb.tf": AWS, "a.py": HASHES},
    # A cipher whose size and mode the policy does not share, and HMAC beside HMAC-SHA-256, stay apart.
    "opcua_and_aes": {"server.json5": POLICIES, "a.py": AES,
                      "h.py": "import hmac, hashlib\nt = hmac.new(k, m, hashlib.sha256).digest()\n"},
    # Nothing seen: the implied component is all there is. No policy: nothing is implied.
    "opcua_alone": {"server.json5": POLICIES},
    "hashes_alone": {"a.py": HASHES, "b.py": CHACHA},
}


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def document(root: Path, name: str) -> dict:
    from qrp_mcp import cyclonedx
    from qrp_mcp.scan import scan_directory
    return cyclonedx.build(scan_directory(write(root / name, TREES[name]), symmetric=True))


def answers() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        documents = {name: document(Path(tmp), name) for name in TREES}
    return {"trees": [{"name": name, "files": files,
                       **{k: documents[name].get(k) for k in ("components", "dependencies",
                                                              "compositions")}}
                      for name, files in TREES.items()]}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    sys.stdout.reconfigure(encoding="utf-8")
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
