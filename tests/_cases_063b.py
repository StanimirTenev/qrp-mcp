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

_NONE = ("X448", "Ed25519", "RSA", "MD5", "DH")
_MOD = "module example.com/p\ngo 1.21\nrequire (\n\t%s v1.0.0\n)\n"
_POM = "<project>\n<dependency>\n<groupId>%s</groupId>\n<artifactId>%s</artifactId>\n</dependency>\n</project>\n"
_CI = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: %s@v1\n"
ROWS[1048] = {
    # The owner of a module, a namespace or a host.
    "go_mod": _one("go.mod", _MOD % "github.com/x448/float16", absent=_NONE),
    "go_import": _one("a.go", _GO + 'import "github.com/x448/float16"\nfunc f() { x := float16.Inf(1) }\n', absent=_NONE),
    "go_import_org": _one("a.go", _GO + 'import "github.com/ed25519/colors"\n', absent=_NONE),
    "npm_scope": _one("a.js", 'import f from "@ed25519/colors";\n', absent=_NONE),
    "npm_repository": _one("package.json", '{\n "name": "p",\n "repository": "https://github.com/x448/float16"\n}\n', absent=_NONE),
    "cargo_git": _one("Cargo.toml", '[dependencies]\nhalf = { git = "https://github.com/x448/half" }\n', absent=_NONE),
    "pip_vcs": _one("requirements.txt", "half @ git+https://github.com/x448/half.git\ngit+ssh://git@github.com/x448/half.git@v1#egg=half\n", absent=_NONE),
    "action": _one(".github/workflows/ci.yml", _CI % "ed25519/colors", absent=_NONE),
    "maven_group": _one("pom.xml", _POM % ("com.github.x448", "float16"), absent=_NONE),
    "gradle_group": _one("build.gradle", "dependencies { implementation 'com.github.x448:float16:1.0' }\n", absent=_NONE),
    "docker_image": _one("docker-compose.yml", 'services:\n  a:\n    image: "ghcr.io/ed25519/web:1"\n', absent=_NONE),
    "docker_clone": _one("Dockerfile", "FROM ed25519/web:1\nRUN git clone https://github.com/x448/float16\n", absent=_NONE),
    "plain_url": _one("a.py", 'URL = "https://github.com/x448/half"\nHOST = "https://ed25519.example.com/index.html"\n', absent=_NONE),
    "dhparam_table": _one("config.ts", "export const KEYS = {\n    crl: URL_ANY,\n    dhparam: URL_ANY,\n    key: URL_ANY\n};\ninterface T { dhparam: string; }\n", absent=("DH",)),
    # Controls: the module or the package in it is the algorithm.
    "go_circl": _one("a.go", _GO + 'import "github.com/cloudflare/circl/dh/x448"\n', (2, "X448", {})),
    "go_x_crypto": _one("a.go", _GO + 'import "golang.org/x/crypto/curve25519"\n', (2, "X25519", {})),
    "go_mod_repo": _one("go.mod", _MOD % "github.com/someone/ed25519", (4, "Ed25519", {})),
    "npm_noble": _one("a.js", 'import { sign } from "@noble/ed25519";\n', (1, "Ed25519", {})),
    "npm_same_name": _one("a.js", 'import { sign } from "@ed25519/ed25519";\n', (1, "Ed25519", {})),
    "cargo_git_repo": _one("Cargo.toml", '[dependencies]\nx448 = { git = "https://github.com/x448/x448" }\n', (2, "X448", {})),
    "pip_vcs_repo": _one("requirements.txt", "git+https://github.com/someone/ed25519.git#egg=ed25519\n", (1, "Ed25519", {})),
    "action_repo": _one(".github/workflows/ci.yml", _CI % "someone/ed25519-sign", (6, "Ed25519", {})),
    "xmldsig_uri": _one("a.py", 'ALG = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"\n', (1, "RSA", {})),
    "dhparam_value": _one("tls.js", "const o = { key, cert, dhparam: fs.readFileSync('dh.pem') };\nconst p = { dhparam: DH_PEM };\nconst q = { key, dhparam: params };\n",
                          (1, "DH", {}), (2, "DH", {}), (3, "DH", {})),
}

_ENGLISH = ("group3DestinationCreated", "step3Description", "page3DesignId", "row3DescText", "GROUP3DESIGN", "GROUP3DESTINATION_X",
            "group_3describable", "nodesEden", "web3Desktop", "col3Desc", "addr3dest", "v3DhList", "src4rc", "table4Rc2023",
            "page2DhcpServer", "level2EcoMode", "is3DSecure")
_CIPHERS = ("create3DESCipher(k)", "use3Des(k)", "new3DesCipher(k)", "make3DesEde(k)", "SSH_3DESCBC(k)", "OPT_3DES_WRAP(k)",
            "x3DESDecrypt(k)", "c3desdecrypt(k)", "group3DESKey(k)", "OIDEncryptionAlgorithmDESEDE3CBC(k)", 'f("3desede")', 'f("des-ede3-cbc")',
            'f("3DES")', 'f("DESedeKeySpec")', "newTripleDESCipher(k)")
ROWS[1049] = {
    **{f"word_{n}": _one("a.ts", f"  await expect({n}).toBe(1);\n  let {n} = 5;\n", absent=("3DES", "DES", "DH", "RC4", "RC2", "EC")) for n in _ENGLISH},
    "word_go": _one("a.go", _GO + "func f() {\n  group3DestinationCreated := 1\n}\n", absent=("3DES",)),
    "word_yaml": _one("a.yaml", "group3DestinationCreated: 1\n", absent=("3DES",)),
    **{f"cipher_{i}": _one("a.ts", f"  await {c};\n", (1, "3DES", {"evidence_kind": "call"})) for i, c in enumerate(_CIPHERS)},
    **{f"identifier_{n}": _one("a.ts", f"import crypto from 'crypto';\n  let {n} = 5;\n", (2, "3DES", {})) for n in ("tripleDesKey", "useDES3", "des3_ede")},
    "both": _one("a.ts", "  use3DES(group3DestinationCreated);\n", (1, "3DES", {"evidence_kind": "call"})),
}

_NS = "public-key algorithm not settled by the file"


def _java(body: str, *rows, absent=(), file="A.java") -> tuple:
    return _one(file, "import java.security.*;\n" + body + "\n", *rows, absent=absent)


def _of(*names) -> dict:
    return {"evidence_kind": "call", "possible_algorithms": list(names)}


_PICKED = ("RSA", "EC", "DSA", "ECDSA", "ECDH", "DH", "3DES")
ROWS[1025] = {
    "array": _java('class A { static final String[] LABELS = {"RSA", "EC"};\n KeyPairGenerator f(int i) { return KeyPairGenerator.getInstance(LABELS[i]); } }',
                   (3, _NS, _of("RSA", "EC"))),
    "array_over_lines": _java('class A { private static final String[] L = new String[] {\n  "SHA256withRSA", // the old one\n  "SHA256withECDSA",\n };\n'
                              " void f(int i) {\n  Signature.getInstance(L[i], P);\n } }", (7, _NS, _of("SHA256withRSA", "SHA256withECDSA"))),
    "list_get": _java('class A { List<String> names = List.of("DH", "X25519");\n void f(int i) { KeyAgreement.getInstance(names.get(i)); } }', (3, _NS, _of("DH", "X25519"))),
    "for_each": _java('class A { static final String[] L = {"RSA", "EC"};\n void f() {\n  for (String s : L) {\n   KeyPairGenerator.getInstance(s);\n  } } }', (5, _NS, _of("RSA", "EC"))),
    "assigned_twice": _java('class A { void f(boolean b) {\n  String a = "DSA";\n  if (b) a = "RSA";\n  KeyPairGenerator.getInstance(a);\n } }', (5, _NS, _of("DSA", "RSA"))),
    "ternary": _java('class A { void f(boolean b) {\n  String a = b ? "RSA" : "EC";\n  KeyFactory.getInstance(a);\n } }', (4, _NS, _of("RSA", "EC"))),
    "parameter": _java('class A {\n void f(String a) {\n  KeyPairGenerator.getInstance(a); }\n void g() { f("RSA"); f("EC"); } }', (4, _NS, _of("RSA", "EC"))),
    "cipher": _java('class A { static final String[] L = {"DESede/CBC/PKCS5Padding", "AES/GCM/NoPadding"};\n void f(int i) { Cipher.getInstance(L[i]); } }',
                    (3, _NS, _of("DESede/CBC/PKCS5Padding", "AES/GCM/NoPadding"))),
    "not_visible": _java("class A { void f(Cert c) {\n  Signature.getInstance(c.getSigAlgName()); } }", (3, _NS, {"evidence_kind": "call"})),
    "kotlin": _java('val names = arrayOf("RSA", "EC")\nfun f(i: Int) = KeyPairGenerator.getInstance(names[i])', (3, _NS, _of("RSA", "EC")), file="A.kt"),
    # Controls: what is settled keeps its family; what is no public key has no row.
    "literal": _java('class A { void f() { KeyPairGenerator.getInstance("RSA"); } }', (2, "RSA", {"evidence_kind": "call"}), absent=(_NS,)),
    "constant_on_the_next_line": _java('class A { void f() {\n  KeyPairGenerator.getInstance(\n    KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");\n } }',
                                       (4, "RSA", {}), absent=(_NS,)),
    "constant": _java('class A { static final String K = "RSA";\n void f() { KeyPairGenerator.getInstance(K); } }', (3, "RSA", {"evidence_kind": "call"}), absent=(_NS,)),
    "one_literal_passed": _java('class A {\n void f(String a) {\n  KeyPairGenerator.getInstance(a); }\n void g() { f("RSA"); } }', (4, "RSA", {}), absent=(_NS,)),
    "aes_only": _java('class A { static final String[] L = {"AES/CBC/PKCS5Padding", "AES/GCM/NoPadding"};\n void f(int i) { Cipher.getInstance(L[i]); } }', absent=(_NS,)),
    "cipher_unknown": _java("class A { void f(String a) { Cipher.getInstance(a); MessageDigest.getInstance(a); } }", absent=(_NS,)),
    "comment": _java("class A {\n // KeyPairGenerator.getInstance(names[i]);\n /* Signature.getInstance(x) */\n}", absent=(_NS,)),
    "environment": _java('class A { void f() { String a = System.getenv("ALG"); KeyPairGenerator.getInstance(a); } }', absent=(_NS,)),
}
# Never one of several: no family stands on the call's line, and the arrays' own rows are not calls of it.
NEVER_PICKED = ("array", "list_get", "for_each", "assigned_twice", "ternary", "parameter", "not_visible", "kotlin")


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
