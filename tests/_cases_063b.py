"""Batch 0.63.0, rows 1044, 1048, 1049, 1025 and 1021: the inputs, shared by test_batch063b.py and
the Rust twin (crates/qrpscan/src/tests063b.rs).

`python tests/_cases_063b.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row<N>b.json: the
files with Python's answers. A case is (files, rows that must be there, families that must not be
reported as a use). A row is (path, line, family, the fields it must carry)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

FIXTURES = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures"
FIELDS = ("path", "line", "algorithm", "evidence_kind", "description", "curve", "key_size", "parameter_set", "role",
          "operation", "not_a_use_rule", "possible_algorithms")
ROWS: dict[int, dict[str, tuple]] = {}
CURVE = {"curve": "BLS12-381"}


def _one(file: str, text: str, *rows, absent=()) -> tuple:
    return {file: text}, [(file, *r) for r in rows], absent


_GO = "package a\n"
_GNARK = _GO + 'import bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"\n'
_BLST = _GO + 'import blst "github.com/supranational/blst/bindings/go"\n'
_NOBLE = "import { bls12_381 as bls } from '@noble/curves/bls12-381.js';\n"
ROWS[1044] = {
    # A curve: named, imported, used for a pairing, a commitment or a proof.
    "gnark_curve": _one("a.go", _GNARK + "func f() {\n  _, _, g, _ := bls12381.Generators()\n  ok, _ := bls12381.PairingCheck(p, q)\n}\n",
                        (4, "Pairing", CURVE), (5, "Pairing", CURVE), absent=("BLS",)),
    "gnark_groth16": _one("a.go", _GO + "func f() { groth16_bls12381.Verify(proof, vk, w) }\n", (2, "Pairing", CURVE), absent=("BLS",)),
    "mathlib_names": _one("a.go", _GO + "func f() { use(math.BLS12_381_BBS_GURVY) }\n", (2, "Pairing", CURVE), absent=("BLS",)),
    "kilic": _one("a.go", _GO + 'import bls12381 "github.com/kilic/bls12-381"\nfunc f() { g := bls12381.NewG1() }\n', (3, "Pairing", CURVE), absent=("BLS",)),
    "blst_curve": _one("a.go", _BLST + "func f() { g := blst.P1Generator() }\n", (3, "Pairing", CURVE), absent=("BLS",)),
    "blst_rust_curve": _one("a.rs", "use blst::{blst_p1, blst_miller_loop};\n", (1, "Pairing", CURVE), absent=("BLS",)),
    "zkcrypto": _one("a.rs", "use bls12_381::{G1Affine, pairing};\n", (1, "Pairing", CURVE), absent=("BLS",)),
    "arkworks": _one("a.rs", "fn f() { let p = Groth16::<Bls12_381>::prove(&pk, c); }\n", (1, "Pairing", CURVE), absent=("BLS",)),
    "py_ecc_curve": _one("a.py", "from py_ecc.bls12_381 import add, multiply, G1\n", (1, "Pairing", CURVE), absent=("BLS",)),
    "noble_curve": _one("a.js", _NOBLE + "const e = bls.pairing(p, q);\nconst g = bls.G1.ProjectivePoint;\n",
                        (2, "Pairing", CURVE), (3, "Pairing", CURVE), absent=("BLS",)),
    "mcl_relic": _one("a.c", "void f(void) {\n  mclBn_init(MCL_BLS12_381, 46);\n  ep_param_set(B12_P381);\n}\n",
                      (2, "Pairing", CURVE), (3, "Pairing", CURVE), absent=("BLS",)),
    "embedded_curve": _one("a.rs", "use ark_ed_on_bls12_381::EdwardsProjective;\n", (1, "EC", {}), absent=("BLS", "Pairing")),
    # Every other pairing-friendly curve of the libraries' lists.
    **{f"curve_{curve}": _one("a.rs", f"type E = {name};\n", (1, "Pairing", {"curve": curve}), absent=("BLS",))
       for curve, name in (("BLS12-377", "Bls12_377"), ("BLS12-461", "MCL_BLS12_461"), ("BLS24-315", "bls24315"),
                           ("BLS24-317", "BLS24_317"), ("BLS48-581", "BLS48581"), ("BW6-633", "BW6_633"),
                           ("BW6-761", "BW6_761"), ("BW6-767", "BW6_767"), ("CP6-782", "CP6_782"), ("MNT4-298", "MNT4_298"),
                           ("MNT4-753", "MNT4_753"), ("MNT6-298", "MNT6_298"), ("MNT6-753", "MNT6_753"),
                           ("BN382", "MCL_BN382"), ("BN462", "MCL_BN462"), ("FP256BN", "FP256BN"))},
    "two_curves": _one("a.go", _GO + 'import (\n  "github.com/consensys/gnark-crypto/ecc/bls12-381"\n  "github.com/consensys/gnark-crypto/ecc/bw6-761"\n)\n'
                       "func f() { bls12381.Pair(p, q) }\n", (4, "Pairing", {"curve": "BW6-761"}), (6, "Pairing", CURVE)),
    # Controls: a signature stays one.
    "blst_signs": _one("a.go", _BLST + "type PublicKey = blst.P1Affine\nfunc f() {\n  sk := blst.KeyGen(ikm)\n  sig := new(blst.P2Affine).Sign(sk, msg, dst)\n}\n",
                       (3, "BLS", CURVE), (5, "BLS", CURVE), (6, "BLS", CURVE), absent=("Pairing",)),
    "blst_c_signs": _one("a.c", '#include "blst.h"\nvoid f(void) {\n  blst_sign_pk_in_g1(&s, &h, &sk);\n  cp_bls_ver(s, m, l, q);\n}\n', (3, "BLS", {}), (4, "BLS", {})),
    "blst_rust_signs": _one("a.rs", "use blst::min_pk::SecretKey;\nfn f() {\n    let sk = SecretKey::key_gen(&ikm, &[]).unwrap();\n    let sig = sk.sign(msg, dst, &[]);\n}\n",
                            (3, "BLS", CURVE), (4, "BLS", CURVE)),
    "py_ecc_signs": _one("a.py", "from py_ecc.bls import G2ProofOfPossession as bls\nsig = bls.Sign(sk, m)\nok = bls.Verify(pk, m, sig)\n", (2, "BLS", CURVE), (3, "BLS", CURVE)),
    "noble_signs": _one("a.js", _NOBLE + "const pk = bls.getPublicKey(k);\nconst s = bls.longSignatures.sign(m, k);\nconst e = bls.pairing(p, q);\n",
                        (2, "BLS", CURVE), (3, "BLS", CURVE), (4, "Pairing", CURVE)),
    "noble_old_package": _one("a.js", "import * as bls from '@noble/bls12-381';\nconst s = await bls.sign(m, k);\n", (2, "BLS", CURVE)),
    "herumi_signs": _one("a.go", _GO + 'import "github.com/herumi/bls-eth-go-binary/bls"\nfunc f() {\n  var sec bls.SecretKey\n  sig := sec.SignByte(m)\n}\n', (5, "BLS", CURVE)),
    "named_signature": _one("a.rs", "fn f() { bls12381::bls12381_min_sig_verify(a, b, c); }\n", (1, "BLS", CURVE), absent=("Pairing",)),
    "suite_id": _one("a.py", 'DST = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"\n', (1, "BLS", CURVE), absent=("Pairing",)),
    "chainsafe": _one("a.js", "import bls from '@chainsafe/bls';\n", (1, "BLS", {})),
}


def write(directory: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_text(text, encoding="utf-8")


def said(result: dict) -> dict:
    """What the Rust twin is compared on."""
    return {"rows": [{k: e[k] for k in FIELDS if k in e} for e in result["evidence"]["source_code"]],
            "dependencies": result["evidence"]["dependencies"],
            "not_decoded": result["coverage"].get("not_decoded")}


def answers(row: int) -> dict:
    from qrp_mcp.scan import scan_directory
    out = []
    for name, (files, _, _) in ROWS[row].items():
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), files)
            out.append({"name": name, "files": files, **said(scan_directory(d))})
    return {"cases": out}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    for number in ROWS:
        (FIXTURES / f"row{number}b.json").write_text(json.dumps(answers(number), separators=(",", ":")) + "\n", encoding="utf-8")
