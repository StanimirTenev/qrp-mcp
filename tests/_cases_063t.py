"""Batch 0.63.0, task T: the trees whose CBOM both engines must write alike, where the use of some places
is not established. `python tests/_cases_063t.py` writes the fixture the Rust test (tests063t.rs) reads."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent.parent / "crates/qrpscan/tests/fixtures/cbom063t.json"
KEPT = ("components", "dependencies", "compositions")

_EC = "from cryptography.hazmat.primitives.asymmetric import ec\n"
_TABLE = "void f%d(void) {\n  CK_MECHANISM m = { CKM_RSA_PKCS, %d, 0 };\n  C_SignInit(s, &m, k);\n}\n"
_USE = "void g(EVP_PKEY_CTX *c) {\n  c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);\n}\n"

TREES: dict[str, dict[str, str]] = {
    # One component with a use and a place in doubt.
    "both": {"a.c": "#include <openssl/rsa.h>\n" + _TABLE % (0, 0) + _USE},
    # Only places in doubt.
    "all_in_doubt": {"a.c": _TABLE % (0, 0) + _TABLE % (1, 1)},
    # The variant decides, not the family: P-256 has a use, P-384 has none.
    "variants": {"a.py": _EC + "k = ec.generate_private_key(ec.SECP256R1())\n"
                               "def f(curve=ec.SECP256R1()):\n    return curve\n"
                               "def g(curve=ec.SECP384R1()):\n    return curve\n"},
    # Beside the use and the doubt, a comparison: each row in one list.
    "three_kinds": {"a.py": _EC + "k = ec.generate_private_key(ec.SECP256R1())\n"
                                  "def f(curve=ec.SECP256R1()):\n    return curve\n"
                                  "if curve == 'secp256r1':\n    pass\n"},
    "many": {"a.c": "".join(_TABLE % (n, n) for n in range(60)) + _USE},
    # A place in doubt that another file calls, one in test code, and one with an operation.
    "reached": {"lib/keys.py": _EC + "def f(curve=ec.SECP256R1()):\n    return curve\n"
                                     "def make():\n    return ec.generate_private_key(ec.SECP256R1())\n",
                "app.py": "from lib.keys import f, make\nf()\nmake()\n",
                "tests/test_a.py": _EC + "def t(curve=ec.SECP256R1()):\n    return curve\n"},
    # A digest of the core with a use, a place in doubt and the module of hashes on the same lines.
    "digest": {"a.py": "import hashlib\nh = hashlib.md5(b'')\n",
               "b.c": "#include <openssl/evp.h>\nconst EVP_MD *pick(void) { return EVP_md5(); }\n"},
    # A library stands for the package: its manifest line stays its occurrence.
    "library": {"requirements.txt": "cryptography==47.0.0\n",
                "a.py": _EC + "k = ec.generate_private_key(ec.SECP256R1())\n"},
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
                document = cyclonedx.build(scan(Path(tmp), name, symmetric))
                case["symmetric" if symmetric else "core"] = {k: document.get(k) for k in KEPT}
            out.append(case)
    return {"trees": out}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    sys.stdout.reconfigure(encoding="utf-8")
    FIXTURE.write_text(json.dumps(answers(), separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
