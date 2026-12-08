"""Rows 735 and 713 (08.12 and 06.12.2026): libraries whose name carries the curve.

Probe `kvant-panika-manipulacia/proba-skener-2026-12-08/s/keys.py` on 0.56.0: `from coincurve import
PrivateKey` + `PrivateKey()` gave nothing. Row 713 (`linkedin-postove/2026-12-06/buchanan/proba`):
`coincurve.PrivateKey()` silent; btcec's Schnorr without a curve. The class (08.12, the libraries
listed in row 735): coincurve, secp256k1-py, @noble/secp256k1, k256 (Rust), btcec (Go) and
libsecp256k1 (C). The C library already carried the curve on every row (its names do); the others
gave nothing, or ECDSA with `key_size: undetermined`, on their key generation and signing calls.

Names from each library's own page, read 08.12.2026:
  coincurve      github.com/ofek/coincurve docs/api.md
  secp256k1-py   github.com/rustyrussell/secp256k1-py README.md
  @noble/secp256k1  github.com/paulmillr/noble-secp256k1 README.md
  k256           docs.rs/k256 (crate root, ecdsa module)
  btcec          pkg.go.dev btcec/v2, btcec/v2/ecdsa, btcec/v2/schnorr
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory

COINCURVE = """from coincurve import PrivateKey, PublicKey, PublicKeyXOnly
import coincurve
pk = PrivateKey()
sig = pk.sign(b"x")
rec = pk.sign_recoverable(b"x")
pub = PublicKey.from_signature_and_message(rec, b"x")
ok = coincurve.verify_signature(sig, b"x", pub.format())
k2 = coincurve.PrivateKey.from_hex(h)
ss = pk.ecdh(pub.format())
bip340 = pk.sign_schnorr(b"y" * 32)
"""
SECP256K1_PY = """import secp256k1
k = secp256k1.PrivateKey()
s = k.ecdsa_sign(b"x")
ok = k.pubkey.ecdsa_verify(b"x", s)
r = k.ecdsa_sign_recoverable(b"x")
"""
NOBLE = """import * as secp from "@noble/secp256k1";
const sk = secp.utils.randomSecretKey();
const pub = secp.getPublicKey(sk);
const sig = await secp.signAsync(msg, sk);
const ok = secp.verify(sig, msg, pub);
const shared = secp.getSharedSecret(sk, otherPub);
const sch = await secp.schnorr.signAsync(msg, sk);
"""
NOBLE_NAMED = """import { getPublicKey, sign, verify } from "@noble/secp256k1";
const pub = getPublicKey(sk);
const sig = sign(msg, sk);
"""
K256 = """use k256::ecdsa::{SigningKey, Signature, VerifyingKey, signature::Signer};
fn main() {
    let signing_key = SigningKey::random(&mut OsRng);
    let sig: Signature = signing_key.sign(b"x");
    let vk = VerifyingKey::from_sec1_bytes(bytes)?;
    let s2 = k256::SecretKey::from_pem(pem)?;
}
"""
BTCEC = """package main

import (
\t"github.com/btcsuite/btcd/btcec/v2"
\t"github.com/btcsuite/btcd/btcec/v2/ecdsa"
\t"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

func main() {
\tpriv, _ := btcec.NewPrivateKey()
\tsig := ecdsa.Sign(priv, hash)
\tcompact, _ := ecdsa.SignCompact(priv, hash, true)
\tssig, _ := schnorr.Sign(priv, hash)
\t_ = schnorr.Sign
}
"""
LIBSECP = """#include <secp256k1.h>
int main(void) {
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    secp256k1_ecdsa_sign(ctx, &sig, msg, key, NULL, NULL);
}
"""

CASES = [
    # coincurve (row 735: keys.py:4 on the probe; row 713: wallet.py:6)
    *[("cc.py", COINCURVE, n, "ECDSA") for n in (3, 4, 5, 6, 7, 8)],
    ("cc.py", COINCURVE, 9, "ECDH"), ("cc.py", COINCURVE, 10, "Schnorr"),
    *[("s.py", SECP256K1_PY, n, "ECDSA") for n in (2, 3, 4, 5)],
    *[("n.js", NOBLE, n, "ECDSA") for n in (2, 3, 4, 5)],
    ("n.js", NOBLE, 6, "ECDH"), ("n.js", NOBLE, 7, "Schnorr"),
    *[("nn.js", NOBLE_NAMED, n, "ECDSA") for n in (2, 3)],
    *[("k.rs", K256, n, "ECDSA") for n in (3, 4, 5, 6)],
    *[("b.go", BTCEC, n, "ECDSA") for n in (10, 11, 12)],
    *[("b.go", BTCEC, n, "Schnorr") for n in (13, 14)],
    *[("l.c", LIBSECP, n, "ECDSA") for n in (1, 3, 4)],
]
# The import lines are not in the list: where the file calls the library, the import is folded
# into the calls (detectors._drop_imports_covered_by_a_call); test_an_import_alone_is_a_row
# holds the import on its own.

_CACHE: dict = {}


def _scan(tmp_path: Path, name: str, body: str) -> dict:
    key = (name, body)
    if key not in _CACHE:
        (tmp_path / name).write_text(body, encoding="utf-8")
        _CACHE[key] = scan_directory(tmp_path)
    return _CACHE[key]


@pytest.mark.parametrize("name, body, line, family", CASES,
                         ids=[f"{c[0]}:{c[2]}:{c[3]}" for c in CASES])
def test_the_library_gives_its_curve(tmp_path, name, body, line, family):
    rows = [r for r in _scan(tmp_path, name, body)["evidence"]["source_code"]
            if r["path"] == name and r["line"] == line and r["algorithm"] == family]
    assert rows, (line, family, [(r["line"], r["algorithm"], r.get("curve"))
                                 for r in _CACHE[(name, body)]["evidence"]["source_code"]])
    assert rows[0].get("curve") == "secp256k1", rows[0]
    if family != "Schnorr":
        assert rows[0].get("key_size") == 256, rows[0]


def test_noble_schnorr_is_not_also_ecdsa(tmp_path):
    rows = _scan(tmp_path, "n.js", NOBLE)["evidence"]["source_code"]
    assert {r["algorithm"] for r in rows if r["line"] == 7} == {"Schnorr"}, rows


@pytest.mark.parametrize("name, body", [
    ("i.py", "from coincurve import PrivateKey\n"), ("i.js", 'import * as secp from "@noble/secp256k1";\n'),
    ("i.rs", "use k256::ecdsa::SigningKey;\n"),
], ids=["coincurve", "noble", "k256"])
def test_an_import_alone_is_a_row(tmp_path, name, body):
    rows = _scan(tmp_path, name, body)["evidence"]["source_code"]
    assert [r for r in rows if r["line"] == 1 and r["algorithm"] == "ECDSA"
            and r.get("curve") == "secp256k1"], rows


def test_the_probe_of_row_735(tmp_path):
    """keys.py of the probe, as it is: line 4 `pk = PrivateKey()` and line 2, its import."""
    body = ("from ecdsa import SigningKey, SECP256k1\nfrom coincurve import PrivateKey\n"
            "sk = SigningKey.generate(curve=SECP256k1)\npk = PrivateKey()\n"
            "from py_ecc.bn128 import pairing\n")
    rows = _scan(tmp_path, "keys.py", body)["evidence"]["source_code"]
    got = {(r["line"], r.get("curve")) for r in rows if r["algorithm"] == "ECDSA"}
    assert (4, "secp256k1") in got, rows


@pytest.mark.parametrize("name, body", [
    # The class names alone, with no library imported.
    ("plain.py", "pk = PrivateKey()\nsig = pk.sign(b'x')\n"),
    # Go's standard crypto/ecdsa is not btcec's.
    ("std.go", "package main\n\nimport \"crypto/ecdsa\"\n\nfunc f() {\n"
               "\tsig, _ := ecdsa.SignASN1(rand.Reader, priv, hash)\n}\n"),
    # p256 is not k256.
    ("p.rs", "use p256::ecdsa::SigningKey;\nfn f() { let k = SigningKey::random(&mut OsRng); }\n"),
], ids=["no-import-py", "go-stdlib", "p256-rust"])
def test_no_secp256k1_without_the_library(tmp_path, name, body):
    rows = _scan(tmp_path, name, body)["evidence"]["source_code"]
    assert not [r for r in rows if r.get("curve") == "secp256k1"], rows


def test_the_manifest_names_them(tmp_path):
    """requirements.txt with coincurve and secp256k1: the library table holds both."""
    (tmp_path / "requirements.txt").write_text("coincurve==21.0.0\nsecp256k1==0.14.0\n")
    result = scan_directory(tmp_path)
    assert "coincurve" not in str(result["dependencies_not_in_table"]["packages"])
    assert "secp256k1" not in str(result["dependencies_not_in_table"]["packages"])
