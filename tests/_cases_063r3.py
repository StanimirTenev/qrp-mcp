"""Batch 0.63.0, task R, point 3: the algorithms the code takes from a declared library (`provides`). The
trees, shared by test_batch063r3.py and the Rust twin (crates/qrpscan/src/tests063r3.rs).

`python tests/_cases_063r3.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/links063r.json."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from _cases_063r import write

FIXTURE = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "links063r.json"

PIN = {"requirements.txt": "cryptography==44.0.0\nparamiko==3.4.0\n"}
RSA = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
       "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
HASH = "from cryptography.hazmat.primitives import hashes\nh = hashes.Hash(hashes.SHA256())\n"
_LOCK = '[[package]]\nname = "cryptography"\nversion = "{}"\n\n'

# The files, and what each library provides.
TREES: dict[str, tuple[dict[str, str], dict[str, list[str]]]] = {
    "used": ({**PIN, "a.py": RSA, "b.py": HASH},
             {"dependency:pypi-cryptography": ["crypto:rsa-2048", "crypto:sha-256"]}),
    "go": ({"go.mod": "module example.org/a\nrequire github.com/cloudflare/circl v1.3.7\n",
            "a.go": 'package p\nimport "github.com/cloudflare/circl/sign/mldsa/mldsa65"\n'
                    "var pk, sk, _ = mldsa65.GenerateKey(nil)\n"},
           {"dependency:go-github-com-cloudflare-circl": ["crypto:ml-dsa-65"]}),
    # Declared and not used; used from somewhere else; used and not declared.
    "declared_only": ({**PIN, "a.py": "print(1)\n"}, {}),
    "of_the_standard_library": ({**PIN, "a.py": "import hashlib\nh = hashlib.sha256(b'x').hexdigest()\n"}, {}),
    "not_declared": ({"a.py": RSA, "b.py": HASH}, {}),
    "in_a_comment": ({**PIN, "a.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                     "# rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"}, {}),
    # Which of the two is used is not said; a system package is not joined to a C file.
    "two_installed": ({"poetry.lock": _LOCK.format("42.0.5") + _LOCK.format("44.0.0"), "a.py": RSA}, {}),
    "system_package": ({"Dockerfile": "FROM x\nRUN apt-get install -y openssl\n",
                        "a.c": "#include <openssl/evp.h>\nvoid f(void) {\n  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);\n"
                               "  EVP_PKEY_keygen_init(c);\n}\n"}, {}),
}


def document(root: Path, name: str) -> dict:
    from qrp_mcp import cyclonedx
    from qrp_mcp.scan import scan_directory
    return cyclonedx.build(scan_directory(write(root / name, TREES[name][0]), symmetric=True))


def answers() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        return {"trees": [{"name": name, "files": files,
                           "dependencies": document(Path(tmp), name).get("dependencies")}
                          for name, (files, _) in TREES.items()]}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
