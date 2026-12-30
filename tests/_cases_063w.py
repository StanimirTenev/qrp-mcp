"""Batch 0.63.0, weak uses that passed unseen (findings S2, S4, M7, M10, M13): the inputs, shared by
test_batch063w.py and the Rust twin (crates/qrpscan/src/tests063w.rs).

`python tests/_cases_063w.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row<STEP>w.json: the
files with Python's answers. A case is (files, rows that must be there, (line, family) pairs that must
not be a use). A row is (line, family, the fields it must carry); "sym" as its family's prefix asks the
symmetric section instead."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

FIXTURES = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures"
FIELDS = ("path", "line", "algorithm", "evidence_kind", "description", "curve", "key_size", "use", "use_reason")
KEY = ("path", "line", "type", "name", "algorithm", "key_algorithm", "key_size", "curve", "description")
PLACE = ("path", "line", "algorithm", "symbol", "mode", "bits", "construction", "purpose")
STEPS: dict[str, dict[str, tuple]] = {}
USE = {"use": "use"}


def _size(bits) -> dict:
    return {"use": "use", "key_size": bits}


def _one(file: str, text: str, *rows, never=()) -> tuple:
    return {file: text}, rows, never


# ---- S2: one spelling never switches another off --------------------------------------------------
_PY = "from Crypto.PublicKey import RSA as Keys\nd = Keys.generate(1024)\n"
_PYCA = "from cryptography.hazmat.primitives.asymmetric import rsa"
STEPS["s2"] = {
    "alias_then_plain": _one("a.py", _PY + "from Crypto.PublicKey import RSA\ne = RSA.generate(2048)\n",
                             (2, "RSA", _size(1024)), (4, "RSA", _size(2048))),
    "alias_then_import_by_name": _one("a.py", _PY + 'import importlib\ne = importlib.import_module("Crypto.PublicKey.RSA").generate(2048)\n',
                                      (2, "RSA", _size(1024))),
    "pyca_both": _one("a.py", _PYCA + " as r\n" + _PYCA + "\nk = r.generate_private_key(public_exponent=65537, key_size=1024)\n"
                      "j = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
                      (3, "RSA", _size(1024)), (4, "RSA", _size(2048))),
    "md5_both": _one("a.py", "import hashlib\nfrom hashlib import md5 as m\na = m(x)\nb = hashlib.md5(y)\n", (3, "MD5", USE), (4, "MD5", USE)),
    "go_alias_des": _one("a.go", 'package a\nimport (\n\td "crypto/des"\n\t"crypto/des"\n)\nfunc f() {\n\tc, _ := d.NewTripleDESCipher(k)\n'
                         "\te, _ := d.NewCipher(k)\n\tg, _ := des.NewTripleDESCipher(k)\n}\n", (7, "3DES", USE), (8, "DES", USE), (9, "3DES", USE)),
    "rust_use_as": _one("a.rs", "use rsa::RsaPrivateKey as Priv;\nuse rsa::{RsaPrivateKey as P2, pkcs8::DecodePrivateKey as _};\nuse sha1::{\n    Digest,\n"
                        "    Sha1 as H,\n};\nuse rsa::RsaPrivateKey;\nfn main() {\n    let a = Priv::new(&mut rng, 1024).unwrap();\n"
                        "    let b = P2::new(&mut rng, 1024).unwrap();\n    let h = H::new();\n    let c = RsaPrivateKey::new(&mut rng, 2048).unwrap();\n}\n",
                        (9, "RSA", _size(1024)), (10, "RSA", _size(1024)), (11, "SHA1", USE), (12, "RSA", _size(2048))),
    "comment_on_the_alias_call": _one("a.py", "from Crypto.PublicKey import RSA as Keys\nd = Keys.generate(1024)  # an RSA key\n", (2, "RSA", _size(1024))),
    "comment_beside_a_later_rule": _one("a.py", "import ecdsa\nk = SigningKey.generate(curve=SECP256k1)  # ECDSA key\n", (2, "ECDSA", USE)),
    "a_name_with_the_family": _one("a.py", "from Crypto.PublicKey import RSA as Keys\nrsa_key = Keys.generate(1024)\n", (2, "RSA", _size(1024))),
    "comment_names_dilithium": _one("a.c", "#include <sodium.h>\n// Dilithium would be better here\nvoid f(void) { crypto_sign_keypair(pk, sk); }\n",
                                    (3, "Ed25519", USE)),
    "two_sizes_on_a_line": _one("a.py", "from Crypto.PublicKey import RSA\na = RSA.generate(2048); b = RSA.generate(1024)\n", (2, "RSA", _size(1024))),
    "a_note_on_slh_dsa": _one("a.py", "import pyspx.shake_128f as sphincs\n# not slh-dsa\npk, sk = sphincs.generate_keypair(seed)\n"),
    # Twins: what was right stays.
    "alias_alone": _one("a.py", _PY, (2, "RSA", _size(1024))),
    "alias_of_something_else": _one("a.py", "from tools import RSAish as Keys\nd = Keys.generate(1024)\nfrom Crypto.PublicKey import RSA\n", never=((2, "RSA"),)),
    "comment_alone": _one("a.py", "x = 1  # an RSA key\n", never=((1, "RSA"),)),
    "rust_cast": _one("a.rs", "use rsa::RsaPrivateKey;\nfn main() { let z = x as u32; let n = z::new(1024); }\n", never=((2, "RSA"),)),
    "sodium_and_oqs": _one("a.c", "#include <sodium.h>\n#include <oqs/oqs.h>\nvoid f(void) { OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65); }\n",
                           never=((3, "Ed25519"),)),
}


def _key() -> tuple[str, str]:
    """(DER, PEM) of that key, each in base64."""
    import base64
    import textwrap
    der = bytes.fromhex("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420" + "00" * 31 + "01" + "a14403420004"
                        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    body = "\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64))
    pem = f"-----BEGIN {'PRIVATE'} KEY-----\n{body}\n-----END {'PRIVATE'} KEY-----\n"
    return base64.b64encode(der).decode(), base64.b64encode(pem.encode()).decode()


def write(directory: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        if "@KEY@" in text or "@PEM@" in text:
            der, pem = _key()
            text = text.replace("@KEY@", der).replace("@PEM@", pem)
        (directory / name).write_text(text, encoding="utf-8", newline="\n")


def said(result: dict) -> dict:
    """What the Rust twin is compared on."""
    section = result.get("symmetric") or {}
    evidence = result["evidence"]
    return {"rows": [{k: e[k] for k in FIELDS if k in e} for e in evidence["source_code"]],
            "keys": [{k: e[k] for k in KEY if k in e} for e in evidence["embedded_keys"]],
            "places": [{k: e[k] for k in PLACE if k in e} for e in section.get("places", [])]}


def answers(step: str) -> dict:
    from qrp_mcp.scan import scan_directory
    out = []
    for name, (files, _, _) in STEPS[step].items():
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), files)
            out.append({"name": name, "files": files, **said(scan_directory(d, symmetric=True))})
    return {"cases": out}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    for step in STEPS:
        (FIXTURES / f"row{step}w.json").write_text(json.dumps(answers(step), separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
