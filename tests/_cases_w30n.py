"""Rows 1106 to 1108 and 1114: names that hold `secp256k1` or spell `EcPair`, and are no ECDSA; ElGamal in a longer name. `python tests/_cases_w30n.py fixture`
writes the answers the Rust twin is held to."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from _cases_w28 import scan, write

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w30_names.json"

_MPT = "#include <secp256k1_mpt.h>\n"
_GETH = 'package a\n\nimport (\n\t"crypto/ecdsa"\n\t"github.com/ethereum/go-ethereum/crypto"\n)\n\nfunc f(pub *ecdsa.PublicKey, key *ecdsa.PrivateKey) {\n'
# name: (file, text, [(line, algorithm, curve)])
CASES: dict[str, tuple[str, str, list[tuple[int, str, str | None]]]] = {
    "encrypt": ("t.cpp", _MPT + "int r = secp256k1_elgamal_encrypt(ctx, &c1, &c2, &pk, amount, blinding);\n", [(1, "ElGamal", "secp256k1"), (2, "ElGamal", "secp256k1")]),
    "keypair": ("t.c", "void f(void) { secp256k1_elgamal_generate_keypair(c, sk, pk); }\n", [(1, "ElGamal", "secp256k1")]),
    "decrypt": ("t.c", "void g(void) { secp256k1_elgamal_decrypt(c, &m, &c1, &c2, sk, 0, 9); }\n", [(1, "ElGamal", "secp256k1")]),
    "add": ("t.h", "int secp256k1_elgamal_add(const secp256k1_context *c, secp256k1_pubkey *o);\n", [(1, "ElGamal", "secp256k1")]),
    "binding": ("t.rs", "fn f() { unsafe { secp256k1_elgamal_subtract(c, a, b, d, e, x, y); } }\n", [(1, "ElGamal", "secp256k1")]),
    "point_pair": ("t.cpp", "struct EcPair { int c1; int c2; };\nEcPair makeEcPair(int a, int b);\n", []),
    "issuer_key": ("t.cpp", "bool f(I const& i) { return i.hasIssuerElGamalKey(); }\n", [(1, "ElGamal", None)]),
    "go_openpgp": ("t.go", "package a\n\nimport \"golang.org/x/crypto/openpgp/elgamal\"\n\nvar e = elgamal.Encrypt(r, p, m)\n", [(5, "ElGamal", None)]),
    # Row 1114: a multiplication of a point says the curve, as with `elliptic.P256()`; a shared secret is ECDH alone.
    "point_times_scalar": ("a.go", _GETH + "\tx, _ := crypto.S256().ScalarMult(pub.X, pub.Y, key.D.Bytes())\n}\n", [(4, "ECDSA", None), (9, "EC", "secp256k1")]),
    "base_times_scalar": ("a.go", _GETH + "\tx, y := crypto.S256().ScalarBaseMult(d)\n}\n", [(4, "ECDSA", None), (9, "EC", "secp256k1")]),
    "p256_times_scalar": ("a.go", 'package a\n\nimport "crypto/elliptic"\n\nvar x, _ = elliptic.P256().ScalarMult(a, b, d)\n', [(5, "EC", "P-256")]),
    "shared_secret": ("a.go", 'package a\n\nimport "github.com/btcsuite/btcd/btcec/v2"\n\nvar s = btcec.GenerateSharedSecret(k, p)\n', [(3, "ECDSA", "secp256k1"), (5, "ECDH", "secp256k1")]),
    "signs_on_s256": ("a.go", _GETH + "\ts, _ := crypto.Sign(h, key)\n\tk, _ := ecdsa.GenerateKey(crypto.S256(), rand.Reader)\n}\n", [(9, "ECDSA", "secp256k1"), (10, "ECDSA", "secp256k1")]),
    # Twins: the signature stays one, and so does bitcoinjs's ECPair.
    "sign": ("t.c", "#include <secp256k1.h>\nint f(void) { return secp256k1_ecdsa_sign(c, &s, m, k, 0, 0); }\n", [(1, "ECDSA", "secp256k1"), (2, "ECDSA", "secp256k1")]),
    "key": ("t.c", "int f(void) { return secp256k1_ec_pubkey_create(c, &p, k); }\n", [(1, "ECDSA", "secp256k1")]),
    "both_on_a_line": ("t.c", "int f(void) { return secp256k1_ecdsa_verify(c, s, m, p) && secp256k1_elgamal_add(c, o); }\n", [(1, "ECDSA", "secp256k1")]),
    "schnorr": ("t.c", "int f(void) { return secp256k1_schnorrsig_sign32(c, s, m, k, 0); }\n", [(1, "Schnorr", "secp256k1")]),
    "ecpair": ("a.js", "const { ECPairFactory } = require('ecpair');\nconst ECPair = ECPairFactory(ecc);\nconst k = ECPair.makeRandom();\n",
               [(1, "ECDSA", "secp256k1"), (2, "ECDSA", "secp256k1"), (3, "ECDSA", "secp256k1")]),
}


def answers(tmp: Path) -> dict[str, Any]:
    out = {}
    for name, (path, text, _) in CASES.items():
        result = scan(write(tmp / name, {path: text}))
        out[name] = {"files": {path: text}, "rows": result["evidence"]["source_code"], "summary": result["summary"]}
    return json.loads(json.dumps(out))


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        FIXTURE.write_text(json.dumps(answers(Path(d)), ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
