"""Batch 0.63.0, task Z: the trees whose CBOM both engines must write alike, without the module of
hashes and ciphers and with it. `python tests/_cases_063z.py` writes the fixture the Rust test
(tests063z.rs) reads."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent.parent / "crates/qrpscan/tests/fixtures/cbom063z.json"
KEPT = ("components", "dependencies", "compositions")

TREES: dict[str, dict[str, str]] = {
    # The module adds places to a component of the core (MD5) and components of its own.
    "module": {"a.py": "import hashlib, hmac\nh = hashlib.md5(b'')\ns = hashlib.sha256(b'')\n"
                       "m = hmac.new(k, b'', 'sha256')\n",
               "b.js": "const c = require('crypto');\nc.createCipheriv('aes-256-gcm', k, i);\n"
                       "c.createCipheriv('des-ede3-cbc', k, i);\n",
               "C.java": "import org.apache.commons.codec.digest.DigestUtils;\n"
                         "class C { String f(byte[] b) { return DigestUtils.md5Hex(b); } }\n",
               "tests/test_a.py": "import hashlib\nhashlib.sha512(b'')\n"},
}


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def scan(root: Path, name: str, symmetric: bool = False) -> dict:
    from qrp_mcp.scan import scan_directory
    return scan_directory(write(root / name, TREES[name]), symmetric=symmetric)


def answers() -> dict:
    from qrp_mcp import cyclonedx
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, files in TREES.items():
            case: dict = {"name": name, "files": files}
            for symmetric in (False, True):
                result = scan(Path(tmp), name, symmetric)
                document = cyclonedx.build(result)
                case["symmetric" if symmetric else "core"] = {
                    **{k: document.get(k) for k in KEPT}, "summary": result["summary"],
                    "key_exchange": (result.get("tls_termination") or {}).get("key_exchange")}
            out.append(case)
    return {"trees": out}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    sys.stdout.reconfigure(encoding="utf-8")
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
