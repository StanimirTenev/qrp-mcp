"""W29, row 1160: keys that spell out the parameters of a curve. `python tests/_cases_w29_curves.py` writes the answers the Rust
twin is held to; they are the same with `cryptography` 50 and 51."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]
KEYS = json.loads((HERE / "_keys_w29_curves.json").read_text(encoding="utf-8"))
FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w29_curves.json"
_LABEL = {"private": "EC PRIVATE KEY", "compressed": "EC PRIVATE KEY", "public": "PUBLIC KEY", "certificate": "CERTIFICATE"}
# What the scanner calls a curve that OpenSSL names otherwise: the NIST names, and the first name of a WTLS curve.
SAME = {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521", "prime192v1": "secp192r1",
        **{f"wap-wsg-idm-ecid-wtls{n}": name for n, name in ((3, "sect163k1"), (4, "sect113r1"), (5, "c2pnb163v1"), (6, "secp112r1"),
                                                             (7, "secp160r2"), (10, "sect233k1"), (11, "sect233r1"), (12, "secp224r1"))}}
WITHOUT = {"SM2", "Oakley-EC2N-3", "Oakley-EC2N-4"}             # no OID of theirs is in the scanner's table


def pem(kind: str, der: bytes) -> str:
    body = base64.b64encode(der).decode()
    # OpenSSL writes a private key on SM2 as PKCS#8 (version 0), not in the form of RFC 5915 (version 1).
    label = "PRIVATE KEY" if kind == "private" and der[4:7] == b"\x02\x01\x00" else _LABEL[kind]
    return "\n".join([f"-----BEGIN {label}-----", *(body[i:i + 64] for i in range(0, len(body), 64)), f"-----END {label}-----", ""])


def _changed(der: bytes, old: bytes, new: bytes) -> bytes:
    assert old in der and len(old) == len(new)
    return der.replace(old, new, 1)


def files() -> dict[str, str]:
    out = {f"{kind}/{name}.pem": pem(kind, base64.b64decode(body)) for kind in _LABEL for name, body in KEYS[kind].items()}
    # One parameter that is not the curve's own: no name. (brainpoolP256r1: the last byte of b, of the base point, of the order.)
    der = base64.b64decode(KEYS["public"]["brainpoolP256r1"])
    for what, tail in (("b", "ff8c07b6"), ("base", "2f046997"), ("order", "974856a7")):
        out[f"public/other_{what}.pem"] = pem("public", _changed(der, bytes.fromhex(tail), bytes.fromhex(tail[:-2] + "01")))
    return out


def answers(tmp: Path) -> dict[str, Any]:
    from _cases_w28 import scan, write
    result, out = scan(write(tmp, files())), {}
    for name in files():
        key = [[r.get("key_algorithm"), r.get("key_size"), r.get("curve")] for r in result["evidence"]["embedded_keys"] if r["path"] == name]
        rows = [[r["algorithm"], r.get("key_size"), r.get("curve"), r.get("key_material")] for r in result["evidence"]["source_code"] if r["path"] == name]
        signed = [r["certificate"].get("self_signature_verified") for r in result["evidence"]["source_code"] if r["path"] == name and "certificate" in r]
        out[name] = [key, rows, signed]
    return out


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        FIXTURE.write_text(json.dumps({"files": files(), "answers": answers(Path(d))}, indent=0, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
