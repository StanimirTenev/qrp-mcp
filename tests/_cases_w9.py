"""Operations of an object of a known library whose call names no algorithm (task W9).

PROBES: one probe for each library, operation and shape of the import. The operations are those of the
library's own documentation (`source`). TWINS: what looks like one and is none.
`python tests/_cases_w9.py table` prints the table library x operation x shape as this checkout answers;
`python tests/_cases_w9.py fixture` writes the fixture of the Rust twin with the Python engine's answers."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w9_objects.json"

NOBLE = "https://github.com/paulmillr/noble-curves#usage"
SIGNS = (("%s.keygen()", 0), ("%s.getPublicKey(k)", 0), ("%s.sign(m, k)", 0), ("%s.verify(s, m, p)", 0), ("%s.utils.randomPrivateKey()", 0),
         ("%s.utils.randomSecretKey()", 0))
AGREES = (("%s.getSharedSecret(k, p)", 1),)


def _object(name, module, families, ops, curve=None, source=NOBLE):
    """A name the module exports: named, renamed, of the namespace, required, taken apart, imported when it runs."""
    return {"lang": "ts", "name": name, "source": source, "curve": curve,
            "ops": [(op, families[n]) for op, n in ops],
            "shapes": {"named": (f"import {{ {name} }} from '{module}';", name),
                       "renamed": (f"import {{ {name} as zz }} from '{module}';", "zz"),
                       "namespace": (f"import * as ns from '{module}';", f"ns.{name}"),
                       "require": (f"const ns = require('{module}');", f"ns.{name}"),
                       "require taken apart": (f"const {{ {name}: zz }} = require('{module}');", "zz"),
                       "dynamic": (f"const {{ {name} }} = await import('{module}');", name),
                       "through a variable": (f"import {{ {name} }} from '{module}';\nconst zz = {name};", "zz")}}


def _whole(module, name, ops, source, curve=None, setup="", size=None, of="%s"):
    """A module that is one object: default import, namespace, required, imported when it runs."""
    def shape(head, bound):
        return head + (("\n" + setup.replace("$", bound)) if setup else ""), of.replace("%s", bound) if not setup else of
    return {"lang": "ts", "name": name, "source": source, "curve": curve, "size": size, "ops": ops,
            "shapes": {"default": shape(f"import zz from '{module}';", "zz"),
                       "namespace": shape(f"import * as zz from '{module}';", "zz"),
                       "require": shape(f"const zz = require('{module}');", "zz"),
                       "dynamic": shape(f"const zz = await import('{module}');", "zz")}}


def _shapes(name, lang, shapes, ops, source, curve=None, size=None):
    return {"lang": lang, "name": name, "source": source, "curve": curve, "size": size, "ops": ops, "shapes": shapes}


EC2 = ("ECDSA", "ECDH")
ELLIPTIC = "https://github.com/indutny/elliptic#usage"
NACL = "https://github.com/dchest/tweetnacl-js#documentation"
FORGE = "https://github.com/digitalbazaar/forge#rsa"
LIBRARIES = {
    "@noble/curves p256": _object("p256", "@noble/curves/p256", EC2, SIGNS + AGREES, "P-256"),
    "@noble/curves p256 nist.js": _object("p256", "@noble/curves/nist.js", EC2, SIGNS + AGREES, "P-256"),
    "@noble/curves p384": _object("p384", "@noble/curves/nist.js", EC2, SIGNS + AGREES, "P-384"),
    "@noble/curves p521": _object("p521", "@noble/curves/p521", EC2, SIGNS + AGREES, "P-521"),
    "@noble/curves secp256k1": _object("secp256k1", "@noble/curves/secp256k1.js", EC2, SIGNS + AGREES, "secp256k1"),
    "@noble/curves schnorr": _object("schnorr", "@noble/curves/secp256k1.js", ("Schnorr",), SIGNS[1:4], "secp256k1"),
    "@noble/curves ed25519": _object("ed25519", "@noble/curves/ed25519", ("Ed25519",), SIGNS),
    "@noble/curves ed448": _object("ed448", "@noble/curves/ed448.js", ("Ed448",), SIGNS),
    "@noble/curves x25519": _object("x25519", "@noble/curves/ed25519", ("X25519", "X25519"), (SIGNS[0], SIGNS[1]) + AGREES),
    "@noble/curves x448": _object("x448", "@noble/curves/ed448", ("X448", "X448"), (SIGNS[0], SIGNS[1]) + AGREES),
    "@noble/curves brainpool": _object("brainpoolP256r1", "@noble/curves/misc.js", EC2, SIGNS[:4] + AGREES, "brainpoolP256r1"),
    "tweetnacl": _whole("tweetnacl", "nacl", [("%s.box.keyPair()", "X25519"), ("%s.box(m, n, p, k)", "X25519"), ("%s.box.open(c, n, p, k)", "X25519"),
                        ("%s.box.before(p, k)", "X25519"), ("%s.scalarMult(n, p)", "X25519"), ("%s.sign.keyPair()", "Ed25519"),
                        ("%s.sign.keyPair.fromSeed(s)", "Ed25519"), ("%s.sign(m, k)", "Ed25519"), ("%s.sign.open(m, p)", "Ed25519"),
                        ("%s.sign.detached(m, k)", "Ed25519"), ("%s.sign.detached.verify(m, s, p)", "Ed25519")], NACL),
    "@noble/ed25519": _whole("@noble/ed25519", "ed", [("%s.keygen()", "Ed25519"), ("%s.getPublicKey(k)", "Ed25519"), ("%s.getPublicKeyAsync(k)", "Ed25519"),
                             ("%s.sign(m, k)", "Ed25519"), ("%s.signAsync(m, k)", "Ed25519"), ("%s.verify(s, m, p)", "Ed25519"),
                             ("%s.verifyAsync(s, m, p)", "Ed25519"), ("%s.utils.randomSecretKey()", "Ed25519")], "https://github.com/paulmillr/noble-ed25519#api"),
    "elliptic ec": _whole("elliptic", "elliptic", [("ec.genKeyPair()", "ECDSA"), ("key.sign(m)", "ECDSA"), ("key.verify(m, s)", "ECDSA"),
                          ("ec.sign(m, k)", "ECDSA"), ("ec.verify(m, s, p)", "ECDSA"), ("key.derive(p)", "ECDH")], ELLIPTIC, "P-256",
                          "const ec = new $.ec('p256');\nconst key = ec.keyFromPrivate(k);"),
    "elliptic EC": _shapes("EC", "ts", {
        "require taken apart": ("const { ec: EC } = require('elliptic');\nconst ec = new EC('secp256k1');\nconst key = ec.keyFromPrivate(k);", ""),
        "require member": ("const EC = require('elliptic').ec;\nconst ec = new EC('secp256k1');\nconst key = ec.keyFromPrivate(k);", ""),
        "named": ("import { ec as EC } from 'elliptic';\nconst ec = new EC('secp256k1');\nconst key = ec.keyFromPrivate(k);", ""),
        "factory": ("import { ec as EC } from 'elliptic';\nconst ec = EC('secp256k1');\nconst key = ec.keyFromPrivate(k);", "")},
        [("ec.genKeyPair()", "ECDSA"), ("key.sign(m)", "ECDSA"), ("key.verify(m, s)", "ECDSA"), ("key.derive(p)", "ECDH")], ELLIPTIC, "secp256k1"),
    "elliptic eddsa": _whole("elliptic", "elliptic", [("key.sign(m)", "Ed25519"), ("key.verify(m, s)", "Ed25519"), ("ec.sign(m, k)", "Ed25519"),
                             ("ec.verify(m, s, p)", "Ed25519")], ELLIPTIC, None, "const ec = new $.eddsa('ed25519');\nconst key = ec.keyFromSecret(k);"),
    "node-forge rsa": _whole("node-forge", "forge", [("%s.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 })", "RSA"),
                             ("%s.rsa.generateKeyPair(2048)", "RSA")], FORGE, size=2048),
    "node-forge keys": _whole("node-forge", "forge", [("key.sign(md)", "RSA"), ("key.decrypt(c)", "RSA"), ("pub.verify(d, s)", "RSA"),
                              ("pub.encrypt(m)", "RSA")], FORGE, None, "const key = $.pki.privateKeyFromPem(pem);\nconst pub = $.pki.publicKeyFromPem(pem);"),
    "node-forge ed25519": _whole("node-forge", "forge", [("ed.generateKeyPair()", "Ed25519"), ("ed.sign({ message: m, privateKey: k })", "Ed25519"),
                                 ("ed.verify({ message: m, signature: s, publicKey: p })", "Ed25519")], "https://github.com/digitalbazaar/forge#ed25519", None,
                                 "const ed = $.pki.ed25519;"),
    "secp256k1 (npm)": _whole("secp256k1", "secp256k1", [("%s.publicKeyCreate(k)", "ECDSA"), ("%s.ecdsaSign(m, k)", "ECDSA"),
                              ("%s.ecdsaVerify(s, m, p)", "ECDSA"), ("%s.ecdsaRecover(s, r, m)", "ECDSA"), ("%s.ecdh(p, k)", "ECDH")],
                              "https://github.com/cryptocoinjs/secp256k1-node/blob/master/API.md", "secp256k1"),
    "node-rsa": _whole("node-rsa", "NodeRSA", [("new %s({ b: 2048 })", "RSA")], "https://github.com/rzcoder/node-rsa#usage", size=2048),
    "node-rsa key": _whole("node-rsa", "NodeRSA", [("key.generateKeyPair()", "RSA"), ("key.encrypt(m)", "RSA"), ("key.decrypt(c)", "RSA"), ("key.sign(m)", "RSA"),
                           ("key.verify(m, s)", "RSA")], "https://github.com/rzcoder/node-rsa#usage", setup="const key = new $(pem);"),
    "jsencrypt": _whole("jsencrypt", "JSEncrypt", [("c.encrypt(m)", "RSA"), ("c.decrypt(m)", "RSA"), ("c.sign(m, d, 'sha256')", "RSA"),
                        ("c.verify(m, s, d)", "RSA"), ("c.getKey()", "RSA")], "https://travistidwell.com/jsencrypt", setup="const c = new $();"),
    "eccrypto": _whole("eccrypto", "eccrypto", [("%s.sign(k, m)", "ECDSA"), ("%s.verify(p, m, s)", "ECDSA"), ("%s.derive(k, p)", "ECDH"),
                       ("%s.encrypt(p, m)", "ECIES"), ("%s.decrypt(k, c)", "ECIES")], "https://github.com/bitchan/eccrypto#usage"),
    "python rsa": _shapes("rsa", "py", {"module": ("import rsa", "rsa"), "renamed": ("import rsa as zz", "zz"), "named": ("from rsa import newkeys, encrypt, decrypt, sign, sign_hash, verify", "")},
                          [("%s.newkeys(2048)", "RSA"), ("%s.encrypt(m, p)", "RSA"), ("%s.decrypt(c, k)", "RSA"), ("%s.sign(m, k, 'SHA-256')", "RSA"),
                           ("%s.sign_hash(h, k, 'SHA-256')", "RSA"), ("%s.verify(m, s, p)", "RSA")], "https://stuvel.eu/python-rsa-doc/usage.html"),
    "python ecdsa": _shapes("ecdsa", "py", {
        "named": ("from ecdsa import SigningKey, VerifyingKey, NIST256p\nsk = SigningKey.from_pem(pem)\nvk = VerifyingKey.from_pem(pem)", "SigningKey"),
        "renamed": ("from ecdsa import SigningKey as SK, VerifyingKey as VK, NIST256p\nsk = SK.from_pem(pem)\nvk = VK.from_pem(pem)", "SK"),
        "module": ("import ecdsa\nsk = ecdsa.SigningKey.from_pem(pem)\nvk = ecdsa.VerifyingKey.from_pem(pem)", "ecdsa.SigningKey")},
        [("%s.generate(curve=NIST256p)", "ECDSA"), ("sk.sign(m)", "ECDSA"), ("sk.sign_deterministic(m)", "ECDSA"), ("sk.sign_digest(m)", "ECDSA"),
         ("vk.verify(s, m)", "ECDSA"), ("vk.verify_digest(s, m)", "ECDSA")], "https://github.com/tlsfuzzer/python-ecdsa#usage"),
    "python ecdsa ECDH": _shapes("ecdsa", "py", {"named": ("from ecdsa import ECDH, NIST256p\ne = ECDH(curve=NIST256p)", ""), "module": ("import ecdsa\ne = ecdsa.ECDH(curve=ecdsa.NIST256p)", "")},
                                 [("e.generate_private_key()", "ECDH"), ("e.generate_sharedsecret_bytes()", "ECDH")], "https://github.com/tlsfuzzer/python-ecdsa#usage", "P-256"),
    "pycryptodome RSA": _shapes("Crypto", "py", {
        "named": ("from Crypto.PublicKey import RSA\nfrom Crypto.Signature import pkcs1_15, pss\nfrom Crypto.Cipher import PKCS1_OAEP\nsig = pkcs1_15.new(k)\nps = pss.new(k)\noaep = PKCS1_OAEP.new(k)", "RSA"),
        "renamed": ("from Crypto.PublicKey import RSA as zz\nfrom Crypto.Signature import pkcs1_15 as p15, pss as pp\nfrom Crypto.Cipher import PKCS1_OAEP as oa\nsig = p15.new(k)\nps = pp.new(k)\noaep = oa.new(k)", "zz")},
        [("%s.generate(2048)", "RSA"), ("sig.sign(h)", "RSA"), ("sig.verify(h, s)", "RSA"), ("ps.sign(h)", "RSA"), ("oaep.encrypt(m)", "RSA"), ("oaep.decrypt(m)", "RSA")],
        "https://pycryptodome.readthedocs.io/en/latest/src/signature/pkcs1_v1_5.html"),
    "pycryptodome DSS": _shapes("Crypto", "py", {"ECC key": ("from Crypto.PublicKey import ECC\nfrom Crypto.Signature import DSS\nkey = ECC.import_key(pem)\nd = DSS.new(key, 'fips-186-3')", "")},
                                [("d.sign(h)", "ECDSA"), ("d.verify(h, s)", "ECDSA")], "https://pycryptodome.readthedocs.io/en/latest/src/signature/dsa.html"),
    "pycryptodome eddsa": _shapes("Crypto", "py", {"named": ("from Crypto.Signature import eddsa\nd = eddsa.new(key, 'rfc8032')", "")},
                                  [("d.sign(h)", "EdDSA"), ("d.verify(h, s)", "EdDSA")], "https://pycryptodome.readthedocs.io/en/latest/src/signature/eddsa.html"),
    "PyNaCl signing": _shapes("nacl", "py", {
        "named": ("from nacl.signing import SigningKey\nsk = SigningKey(seed)", "SigningKey"), "module": ("import nacl.signing\nsk = nacl.signing.SigningKey(seed)", "nacl.signing.SigningKey"),
        "submodule": ("from nacl import signing\nsk = signing.SigningKey(seed)", "signing.SigningKey")},
        [("%s.generate()", "Ed25519"), ("sk.sign(m)", "Ed25519"), ("sk.verify_key.verify(m)", "Ed25519")], "https://pynacl.readthedocs.io/en/latest/signing/"),
    "PyNaCl public": _shapes("nacl", "py", {
        "named": ("from nacl.public import PrivateKey, Box\nbox = Box(k, p)", "PrivateKey"), "module": ("import nacl.public\nbox = nacl.public.Box(k, p)", "nacl.public.PrivateKey"),
        "submodule": ("from nacl import public\nbox = public.Box(k, p)", "public.PrivateKey")},
        [("%s.generate()", "X25519"), ("box.encrypt(m)", "X25519"), ("box.decrypt(m)", "X25519"), ("box.shared_key()", "X25519")], "https://pynacl.readthedocs.io/en/latest/public/"),
    "paramiko": _shapes("paramiko", "py", {
        "named": ("from paramiko import RSAKey, ECDSAKey, Ed25519Key\nk1 = RSAKey(filename=f)\nk2 = ECDSAKey(filename=f)\nk3 = Ed25519Key(filename=f)", "RSAKey"),
        "module": ("import paramiko\nk1 = paramiko.RSAKey(filename=f)\nk2 = paramiko.ECDSAKey(filename=f)\nk3 = paramiko.Ed25519Key(filename=f)", "paramiko.RSAKey"),
        "submodule": ("from paramiko.rsakey import RSAKey as zz\nfrom paramiko.ecdsakey import ECDSAKey as ee\nfrom paramiko.ed25519key import Ed25519Key as dd\nk1 = zz(filename=f)\nk2 = ee(filename=f)\nk3 = dd(filename=f)", "zz")},
        [("%s.generate(2048)", "RSA"), ("k1.sign_ssh_data(m)", "RSA"), ("k1.verify_ssh_sig(m, s)", "RSA"), ("k2.sign_ssh_data(m)", "ECDSA"),
         ("k3.sign_ssh_data(m)", "Ed25519")], "https://docs.paramiko.org/en/stable/api/keys.html"),
    "rust rsa": _shapes("rsa", "rs", {
        "named": ("use rsa::{RsaPrivateKey, RsaPublicKey};\nlet key = RsaPrivateKey::from_pkcs8_pem(pem)?;\nlet p = RsaPublicKey::from(&key);", "RsaPrivateKey"),
        "renamed": ("use rsa::RsaPrivateKey as Zz;\nuse rsa::RsaPublicKey as Pp;\nlet key = Zz::from_pkcs8_pem(pem)?;\nlet p = Pp::from(&key);", "Zz"),
        "crate path": ("let key = rsa::RsaPrivateKey::from_pkcs8_pem(pem)?;\nlet p = rsa::RsaPublicKey::from(&key);", "rsa::RsaPrivateKey")},
        [("%s::new(&mut rng, 2048)", "RSA"), ("key.sign(pad, &h)", "RSA"), ("key.decrypt(pad, &c)", "RSA"), ("p.encrypt(&mut rng, pad, &m)", "RSA"),
         ("p.verify(pad, &h, &s)", "RSA")], "https://docs.rs/rsa/0.9/rsa/"),
    "ring Ed25519": _shapes("ring", "rs", {
        "named": ("use ring::signature::Ed25519KeyPair;\nlet kp = Ed25519KeyPair::from_pkcs8(b)?;", "Ed25519KeyPair"),
        "module": ("use ring::signature;\nlet kp = signature::Ed25519KeyPair::from_pkcs8(b)?;", "signature::Ed25519KeyPair")},
        [("%s::generate_pkcs8(&rng)", "Ed25519"), ("kp.sign(m)", "Ed25519")], "https://docs.rs/ring/latest/ring/signature/"),
    "ring ECDSA": _shapes("ring", "rs", {
        "named": ("use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};\nlet kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, b, &rng)?;", "EcdsaKeyPair")},
        [("kp.sign(&rng, m)", "ECDSA")], "https://docs.rs/ring/latest/ring/signature/", "P-256"),
    "ring RSA": _shapes("ring", "rs", {"named": ("use ring::signature::RsaKeyPair;\nlet kp = RsaKeyPair::from_pkcs8(b)?;", "")},
                        [("kp.sign(pad, &rng, m, &mut s)", "RSA")], "https://docs.rs/ring/latest/ring/signature/"),
    "ed25519-dalek": _shapes("ed25519_dalek", "rs", {
        "named": ("use ed25519_dalek::SigningKey;\nlet key = SigningKey::from_bytes(&b);", "SigningKey"), "renamed": ("use ed25519_dalek::SigningKey as Zz;\nlet key = Zz::from_bytes(&b);", "Zz"),
        "crate path": ("let key = ed25519_dalek::SigningKey::from_bytes(&b);", "ed25519_dalek::SigningKey")},
        [("%s::generate(&mut rng)", "Ed25519"), ("key.sign(m)", "Ed25519"), ("key.verifying_key().verify(m, &s)", "Ed25519")], "https://docs.rs/ed25519-dalek/latest/ed25519_dalek/"),
    "ml-kem": _shapes("ml_kem", "rs", {"named": ("use ml_kem::{MlKem768, KemCore};\nlet (dk, ek) = MlKem768::generate(&mut rng);", "MlKem768")},
                      [("ek.encapsulate(&mut rng)", "ML-KEM"), ("dk.decapsulate(&c)", "ML-KEM")], "https://docs.rs/ml-kem/0.2/ml_kem/"),
    "go crypto/rsa": _shapes("rsa", "go", {"package": ('"crypto/rsa"', "rsa"), "renamed": ('zz "crypto/rsa"', "zz")},
                             [("%s.GenerateKey(rand.Reader, 2048)", "RSA"), ("%s.SignPKCS1v15(r, k, h, d)", "RSA"), ("%s.VerifyPSS(p, h, d, s, nil)", "RSA"),
                              ("%s.EncryptOAEP(h, r, p, m, nil)", "RSA"), ("%s.DecryptPKCS1v15(r, k, c)", "RSA")], "https://pkg.go.dev/crypto/rsa"),
    "go crypto/rsa key": _shapes("rsa", "go", {"made": ('"crypto/rsa"', "key, _ := rsa.GenerateKey(r, 2048)"), "typed": ('"crypto/rsa"', "var key *rsa.PrivateKey")},
                                 [("key.Sign(r, d, h)", "RSA"), ("key.Decrypt(r, c, nil)", "RSA")], "https://pkg.go.dev/crypto/rsa"),
    "go crypto/ecdsa": _shapes("ecdsa", "go", {"package": ('"crypto/ecdsa"', "ecdsa"), "renamed": ('zz "crypto/ecdsa"', "zz")},
                               [("%s.GenerateKey(elliptic.P256(), r)", "ECDSA"), ("%s.Sign(r, k, d)", "ECDSA"), ("%s.SignASN1(r, k, d)", "ECDSA"),
                                ("%s.VerifyASN1(p, d, s)", "ECDSA")], "https://pkg.go.dev/crypto/ecdsa"),
    "go crypto/ecdsa key": _shapes("ecdsa", "go", {"made": ('"crypto/ecdsa"', "key, _ := ecdsa.GenerateKey(c, r)"), "typed": ('"crypto/ecdsa"', "var key *ecdsa.PrivateKey")},
                                   [("key.Sign(r, d, h)", "ECDSA")], "https://pkg.go.dev/crypto/ecdsa"),
    "go crypto/ed25519": _shapes("ed25519", "go", {"package": ('"crypto/ed25519"', "ed25519"), "renamed": ('zz "crypto/ed25519"', "zz"), "x/crypto": ('"golang.org/x/crypto/ed25519"', "ed25519")},
                                 [("%s.GenerateKey(r)", "Ed25519"), ("%s.NewKeyFromSeed(s)", "Ed25519"), ("%s.Sign(k, m)", "Ed25519"), ("%s.Verify(p, m, s)", "Ed25519")], "https://pkg.go.dev/crypto/ed25519"),
    "go crypto/ed25519 key": _shapes("ed25519", "go", {"made": ('"crypto/ed25519"', "key := ed25519.NewKeyFromSeed(s)"), "typed": ('"crypto/ed25519"', "var key ed25519.PrivateKey")},
                                     [("key.Sign(r, m, o)", "Ed25519")], "https://pkg.go.dev/crypto/ed25519"),
    "go x/crypto/curve25519": _shapes("curve25519", "go", {"package": ('"golang.org/x/crypto/curve25519"', "curve25519"), "renamed": ('zz "golang.org/x/crypto/curve25519"', "zz")},
                                      [("%s.X25519(k, p)", "X25519"), ("%s.ScalarMult(&d, &k, &p)", "X25519"), ("%s.ScalarBaseMult(&d, &k)", "X25519")],
                                      "https://pkg.go.dev/golang.org/x/crypto/curve25519"),
    "go crypto/ecdh": _shapes("ecdh", "go", {"made": ('"crypto/ecdh"', "c := ecdh.P256()\n\tkey, _ := c.GenerateKey(r)"), "chained": ('"crypto/ecdh"', "c := ecdh.P256()\n\tkey, _ := ecdh.P256().GenerateKey(r)")},
                              [("c.GenerateKey(r)", "ECDH"), ("key.ECDH(p)", "ECDH")], "https://pkg.go.dev/crypto/ecdh", "P-256"),
    "go circl x25519": _shapes("x25519", "go", {"package": ('"github.com/cloudflare/circl/dh/x25519"', "x25519"), "renamed": ('zz "github.com/cloudflare/circl/dh/x25519"', "zz")},
                               [("%s.KeyGen(&p, &k)", "X25519"), ("%s.Shared(&s, &k, &p)", "X25519")], "https://pkg.go.dev/github.com/cloudflare/circl/dh/x25519"),
    "@noble/post-quantum ml_kem768": _object("ml_kem768", "@noble/post-quantum/ml-kem.js", ("ML-KEM",), (("%s.keygen()", 0), ("%s.encapsulate(p)", 0),
                                             ("%s.decapsulate(c, k)", 0)), source="https://github.com/paulmillr/noble-post-quantum#usage"),
    "@noble/post-quantum ml_dsa65": _object("ml_dsa65", "@noble/post-quantum/ml-dsa.js", ("ML-DSA",), (("%s.keygen()", 0), ("%s.sign(m, k)", 0),
                                            ("%s.verify(s, m, p)", 0)), source="https://github.com/paulmillr/noble-post-quantum#usage"),
    "@noble/post-quantum slh_dsa_sha2_128f": _object("slh_dsa_sha2_128f", "@noble/post-quantum/slh-dsa.js", ("SLH-DSA",), (("%s.keygen()", 0),
                                                     ("%s.sign(m, k)", 0), ("%s.verify(s, m, p)", 0)), source="https://github.com/paulmillr/noble-post-quantum#usage"),
    "mlkem": _shapes("mlkem", "ts", {"named": ("import { MlKem768 } from 'mlkem';\nconst r = new MlKem768();", ""),
                                     "require": ("const { MlKem768: Zz } = require('mlkem');\nconst r = new Zz();", "")},
                     [("r.generateKeyPair()", "ML-KEM"), ("r.encap(p)", "ML-KEM"), ("r.decap(c, k)", "ML-KEM")], "https://github.com/dajiaji/crystals-kyber-js"),
    "libsodium-wrappers": _whole("libsodium-wrappers", "sodium", [("%s.crypto_sign_keypair()", "Ed25519"), ("%s.crypto_sign_detached(m, k)", "Ed25519"),
                                 ("%s.crypto_sign_verify_detached(s, m, p)", "Ed25519"), ("%s.crypto_box_keypair()", "X25519"),
                                 ("%s.crypto_box_easy(m, n, p, k)", "X25519"), ("%s.crypto_scalarmult(k, p)", "X25519")], "https://github.com/jedisct1/libsodium.js"),
    "openpgp": _whole("openpgp", "openpgp", [("%s.generateKey({ type: 'rsa', rsaBits: 2048 })", "RSA")], "https://github.com/openpgpjs/openpgpjs", size=2048),
    "ed25519 (npm)": _whole("ed25519", "ed", [("%s.MakeKeypair(s)", "Ed25519"), ("%s.Sign(m, k)", "Ed25519"), ("%s.Verify(m, s, p)", "Ed25519")],
                            "https://github.com/dazoe/ed25519"),
    "libnacl": _shapes("libnacl", "py", {"module": ("import libnacl.sign\nimport libnacl.public\ns1 = libnacl.sign.Signer()\nb1 = libnacl.public.Box(k, p)", ""),
                                         "named": ("from libnacl.sign import Signer\nfrom libnacl.public import Box as Bb\ns1 = Signer()\nb1 = Bb(k, p)", "")},
                       [("s1.sign(m)", "Ed25519"), ("s1.signature(m)", "Ed25519"), ("b1.encrypt(m)", "X25519"), ("b1.decrypt(m)", "X25519")],
                       "https://libnacl.readthedocs.io/en/latest/topics/public.html"),
    "ml-dsa": _shapes("ml_dsa", "rs", {"named": ("use ml_dsa::{MlDsa65, KeyGen};\nlet kp = MlDsa65::key_gen(&mut rng);", "MlDsa65")},
                      [("%s::key_gen(&mut rng)", "ML-DSA"), ("kp.signing_key().sign(m)", "ML-DSA"), ("kp.verifying_key().verify(m, &s)", "ML-DSA")],
                      "https://docs.rs/ml-dsa/latest/ml_dsa/"),
    "fips204": _shapes("fips204", "rs", {"named": ("use fips204::ml_dsa_65;\nlet (pk, sk) = ml_dsa_65::try_keygen()?;", "ml_dsa_65"),
                                         "crate path": ("let (pk, sk) = fips204::ml_dsa_65::try_keygen()?;", "fips204::ml_dsa_65")},
                       [("%s::try_keygen()", "ML-DSA"), ("sk.try_sign(m, &[])", "ML-DSA"), ("pk.verify(m, &s, &[])", "ML-DSA")], "https://docs.rs/fips204/latest/fips204/"),
    "fips203": _shapes("fips203", "rs", {"named": ("use fips203::ml_kem_512;\nlet (ek, dk) = ml_kem_512::KG::try_keygen()?;", "ml_kem_512")},
                       [("%s::KG::try_keygen()", "ML-KEM"), ("ek.try_encaps()", "ML-KEM"), ("dk.try_decaps(&c)", "ML-KEM")], "https://docs.rs/fips203/latest/fips203/"),
    "go crypto/mlkem": _shapes("mlkem", "go", {"made": ('"crypto/mlkem"', "c, _ := mlkem.GenerateKey768()\n\tkey := c.EncapsulationKey()"),
                                               "typed": ('"crypto/mlkem"', "var c *mlkem.DecapsulationKey768\n\tvar key *mlkem.EncapsulationKey768")},
                               [("key.Encapsulate()", "ML-KEM"), ("c.Decapsulate(b)", "ML-KEM")], "https://pkg.go.dev/crypto/mlkem"),
}
EXT = {"ts": "ts", "py": "py", "rs": "rs", "go": "go"}


def probe(entry: dict, shape: str) -> tuple[str, list[tuple[int, str, str]]]:
    """(the file, [(line, operation, family)])."""
    head, bound = entry["shapes"][shape]
    lang, out, at = entry["lang"], [], []
    if lang == "go":
        out += ["package a", "", "import (", "\t" + head, ")", "", "func f() {"]
        if " " in bound:
            out += ["\t" + b.strip() for b in bound.split("\n")]
    elif lang == "rs":
        uses = [h for h in head.split("\n") if h.startswith("use ")]
        out += [*uses, "", "fn f() {", *("    " + h for h in head.split("\n") if h not in uses)]
    elif lang == "py":
        out += [*head.split("\n"), "", "def f(m, k, p, s, h, c):"]
    else:
        out += [*head.split("\n"), "", "export function f(m, k, p, s) {"]
    for op, family in entry["ops"]:
        text = op.replace("%s.", bound + "." if bound else "").replace("%s", bound)
        out.append({"go": "\t%s", "py": "    %s", "rs": "    %s;", "ts": "  %s;"}[lang] % text)
        at.append((len(out), op, family))
    if lang != "py":
        out.append("}")
    return "\n".join(out) + "\n", at


# What is no operation of the library: (file, text, line, family). No row that is a use may stand there.
TS = "import { p256 } from '@noble/curves/p256';\n"
TWINS = {
    "caught": ("a.ts", TS + "try {\n  a();\n} catch (p256) {\n  p256.sign(m, k);\n}\n", 5, "ECDSA"),
    "of_a_loop": ("a.ts", TS + "for (const p256 of all) {\n  p256.sign(m, k);\n}\n", 3, "ECDSA"),
    "python_opened_as": ("a.py", "from nacl import signing\nwith open(f) as signing:\n    signing.SigningKey.generate()\n", 3, "Ed25519"),
    "go_number_of_a_key": ("a.go", 'package a\n\nimport "crypto/ecdsa"\n\nfunc f(key *ecdsa.PrivateKey) bool {\n\treturn key.D.Sign() <= 0\n}\n', 6, "ECDSA"),
    "own_object": ("a.ts", "import { p256 } from './curves';\np256.sign(m, k);\n", 2, "ECDSA"),
    "own_const": ("a.ts", "const p256 = make();\np256.sign(m, k);\n", 2, "ECDSA"),
    "own_beside_another_import": ("a.ts", "import { p384 } from '@noble/curves/nist.js';\nconst p256 = make();\np256.sign(m, k);\n", 3, "ECDSA"),
    "reassigned": ("a.ts", "let { p256 } = require('@noble/curves/p256');\np256 = fake();\np256.sign(m, k);\n", 3, "ECDSA"),
    "parameter": ("a.ts", TS + "export function f(p256: Mock) {\n  p256.sign(m, k);\n}\n", 3, "ECDSA"),
    "parameter_of_an_arrow": ("a.ts", TS + "const f = (p256) => p256.sign(m, k);\n", 2, "ECDSA"),
    "parameter_alone": ("a.ts", TS + "list.map(p256 => p256.sign(m, k));\n", 2, "ECDSA"),
    "parameter_apart": ("a.ts", TS + "function f({ p256 }) {\n  return p256.sign(m, k);\n}\n", 3, "ECDSA"),
    "local_const": ("a.ts", TS + "function f() {\n  const p256 = mock();\n  p256.sign(m, k);\n}\n", 4, "ECDSA"),
    "member_of_another": ("a.ts", TS + "mine.p256.sign(m, k);\n", 2, "ECDSA"),
    "no_operation": ("a.ts", TS + "p256.CURVE;\np256.toString();\np256.Point.fromHex(h);\n", 3, "ECDSA"),
    "no_operation_curve": ("a.ts", TS + "const n = p256.CURVE.n;\n", 2, "ECDSA"),
    "utils_of_bytes": ("a.ts", "import { bytesToHex } from '@noble/curves/utils.js';\nbytesToHex(b);\n", 2, "ECDSA"),
    "type_import": ("a.ts", "import type { p256 } from '@noble/curves/p256';\np256.sign(m, k);\n", 2, "ECDSA"),
    "type_import_inside": ("a.ts", "import { type p256, p384 } from '@noble/curves/nist.js';\np256.sign(m, k);\n", 2, "ECDSA"),
    "in_a_comment": ("a.ts", TS + "// p256.sign(m, k)\n", 2, "ECDSA"),
    "in_a_text": ("a.ts", TS + "log('p256.sign(m, k)');\n", 2, "ECDSA"),
    "library_in_a_text": ("a.ts", "const p256 = load();\nlog(\"from '@noble/curves/p256'\");\np256.sign(m, k);\n", 3, "ECDSA"),
    "elliptic_no_operation": ("a.js", "const EC = require('elliptic').ec;\nconst ec = new EC('p256');\nec.keyFromPublic(p).getPublic().encode('hex');\n", 3, "ECDSA"),
    "elliptic_other_key": ("a.js", "const EC = require('elliptic').ec;\nconst ec = new EC('p256');\nfunction f(key) {\n  return key.sign(m);\n}\n", 4, "ECDSA"),
    "nacl_secretbox": ("a.js", "const nacl = require('tweetnacl');\nnacl.secretbox(m, n, k);\nnacl.verify(a, b);\n", 2, "X25519"),
    "nacl_verify": ("a.js", "const nacl = require('tweetnacl');\nnacl.verify(a, b);\n", 2, "Ed25519"),
    "forge_hash": ("a.js", "const forge = require('node-forge');\nconst md = forge.md.sha256.create();\nmd.sign(x);\n", 3, "RSA"),
    "node_rsa_import": ("a.js", "const NodeRSA = require('node-rsa');\nconst k = new NodeRSA(pem);\nk.exportKey('pkcs8');\n", 3, "RSA"),
    "python_parameter": ("a.py", "import rsa\n\ndef f(rsa):\n    return rsa.encrypt(m, k)\n", 4, "RSA"),
    "python_own": ("a.py", "from mine import SigningKey\n\nsk = SigningKey.generate()\nsk.sign(m)\n", 4, "ECDSA"),
    "python_local": ("a.py", "from ecdsa import SigningKey\n\ndef f():\n    SigningKey = Mock()\n    SigningKey.generate()\n", 5, "ECDSA"),
    "python_other_function": ("a.py", "from ecdsa import SigningKey\n\ndef f():\n    sk = SigningKey.generate()\n\ndef g(sk):\n    sk.sign(m)\n", 7, "ECDSA"),
    "python_no_operation": ("a.py", "from ecdsa import SigningKey\n\nsk = SigningKey.from_pem(p)\nsk.to_pem()\n", 4, "ECDSA"),
    "python_save": ("a.py", "import rsa\n\nrsa.PublicKey.load_pkcs1(b).save_pkcs1()\n", 3, "RSA"),
    "rust_parameter": ("a.rs", "use rsa::RsaPrivateKey;\n\nfn f(key: &Mine) {\n    key.sign(pad, &h);\n}\n", 4, "RSA"),
    "rust_own": ("a.rs", "use mine::RsaPrivateKey;\n\nfn f() {\n    let key = RsaPrivateKey::load(b);\n    key.sign(pad, &h);\n}\n", 5, "RSA"),
    "rust_no_operation": ("a.rs", "use rsa::RsaPrivateKey;\n\nfn f(key: &RsaPrivateKey) {\n    key.size();\n}\n", 4, "RSA"),
    "go_shadowed": ("a.go", 'package a\n\nimport "crypto/rsa"\n\nfunc f(rsa Mine) {\n\trsa.Load(k)\n\tkey := mine()\n\tkey.Sign(r, d, h)\n}\n', 8, "RSA"),
    "go_other_package": ("a.go", 'package a\n\nimport zz "example.com/rsa"\n\nfunc f() {\n\tzz.GenerateKey(r, 2048)\n}\n', 6, "RSA"),
}


# More shapes of an object: (file, text, line, family, curve). A use stands there.
EC_TS = "import { ec as EC } from 'elliptic';\n"
SHAPES = {
    # A name at the start of the file has nothing before it, and a closed bracket may have no opener.
    "go_number_named_first": ("a.go", 'package k\n\nimport (\n\t"crypto/ecdsa"\n)\n\nfunc Make() {\n\tif k, err := ecdsa.GenerateKey(elliptic.P256(), cr.Reader); err == nil {\n\t\t_ = k\n\t}\n}\n', 8, "ECDSA", "P-256"),
    "after_a_loop": ("a.ts", TS + "for (const p256 of all) {\n  use(p256);\n}\np256.sign(m, k);\n", 5, "ECDSA", "P-256"),
    "field_of_a_class": ("a.ts", EC_TS + "class W {\n  private ec: EC;\n  constructor() {\n    this.ec = new EC('p256');\n  }\n  s(m) {\n    return this.ec.sign(m, k);\n  }\n}\n", 8, "ECDSA", "P-256"),
    "field_with_a_value": ("a.ts", EC_TS + "class W {\n  s(m) {\n    const key = this.ec.keyFromPrivate(k);\n    return key.sign(m);\n  }\n  init() {\n    this.ec = new EC('secp256k1');\n  }\n}\n", 5, "ECDSA", "secp256k1"),
    "given_later": ("a.js", "const EC = require('elliptic').ec;\nlet ec;\nfunction init() {\n  ec = new EC('p384');\n}\nfunction s(m) {\n  return ec.sign(m, k);\n}\n", 7, "ECDSA", "P-384"),
    "chained": ("a.js", "const EC = require('elliptic').ec;\nconst s = new EC('p256').keyFromPrivate(k).sign(m);\n", 2, "ECDSA", "P-256"),
    "over_lines": ("a.js", "const nacl = require('tweetnacl');\nconst s = nacl.sign\n  .detached(m, k);\n", 3, "Ed25519", None),
    "import_over_lines": ("a.ts", "import {\n  p256,\n  p384 as big,\n} from '@noble/curves/nist.js';\nbig.sign(m, k);\n", 5, "ECDSA", "P-384"),
    "awaited_in_brackets": ("a.ts", "async function f() {\n  const { p256 } = (await import('@noble/curves/p256'));\n  return p256.sign(m, k);\n}\n", 3, "ECDSA", "P-256"),
    "operation_taken_apart": ("a.ts", "import { p521 } from '@noble/curves/p521';\nconst { sign, verify: check } = p521;\nsign(m, k);\ncheck(s, m, p);\n", 4, "ECDSA", "P-521"),
    "default_and_named": ("a.ts", "import nacl, { box } from 'tweetnacl';\nbox.keyPair();\n", 2, "X25519", None),
    "of_the_default": ("a.js", "const ed = require('@noble/ed25519').default;\ned.sign(m, k);\n", 2, "Ed25519", None),
    "after_a_shadow": ("a.ts", TS + "const g = (p256) => p256;\np256.sign(m, k);\n", 3, "ECDSA", "P-256"),
    "typed_arguments": ("a.ts", TS + "export function f(m: Uint8Array): Uint8Array {\n  return p256.sign(m, k).toCompactRawBytes();\n}\n", 3, "ECDSA", "P-256"),
    "forge_pair": ("a.js", "const forge = require('node-forge');\nconst pair = forge.pki.rsa.generateKeyPair({ bits: 3072 });\npair.privateKey.sign(md);\n", 3, "RSA", None),
    "python_self": ("a.py", "from ecdsa import SigningKey, NIST384p\n\nclass A:\n    def __init__(self):\n        self.sk = SigningKey.generate(curve=NIST384p)\n\n    def s(self, m):\n        return self.sk.sign(m)\n", 8, "ECDSA", "P-384"),
    "python_typed": ("a.py", "from ecdsa import SigningKey\n\ndef f(sk: SigningKey, m):\n    return sk.sign(m)\n", 4, "ECDSA", None),
    "python_pair": ("a.py", "import rsa as r\n\n(pub, priv) = r.newkeys(1024)\n", 3, "RSA", None),
    "python_import_over_lines": ("a.py", "from rsa import (\n    newkeys,\n    sign as put,\n)\nput(m, k, 'SHA-1')\n", 5, "RSA", None),
    "python_edwards": ("a.py", "from ecdsa import SigningKey, Ed25519\n\nsk = SigningKey.generate(curve=Ed25519)\nsk.sign(m)\n", 4, "Ed25519", None),
    "python_dsa": ("a.py", "from Crypto.PublicKey import DSA\nfrom Crypto.Signature import DSS\n\nkey = DSA.import_key(b)\ns = DSS.new(key, 'fips-186-3')\ns.sign(h)\n", 6, "DSA", None),
    "rust_field": ("a.rs", "use ed25519_dalek::SigningKey;\n\npub struct Node {\n    key: SigningKey,\n}\n\nimpl Node {\n    fn s(&self, m: &[u8]) {\n        self.key.sign(m);\n    }\n}\n", 9, "Ed25519", None),
    "rust_typed": ("a.rs", "use rsa::RsaPrivateKey;\n\nfn f(key: &RsaPrivateKey, m: &[u8]) {\n    key.sign(pad, m);\n}\n", 4, "RSA", None),
    "rust_alias": ("a.rs", "use rsa::RsaPrivateKey;\n\ntype Key = RsaPrivateKey;\n\nfn f() {\n    let k = Key::new(&mut rng, 3072)?;\n}\n", 6, "RSA", None),
    "rust_nested_use": ("a.rs", "use ring::{rand, signature::{self, Ed25519KeyPair as Pair}};\n\nfn f() {\n    let k = Pair::from_pkcs8(b).unwrap();\n    k.sign(m);\n}\n", 5, "Ed25519", None),
    "rust_star": ("a.rs", "use ring::signature::*;\n\nfn f() {\n    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, p).verify(m, s);\n}\n", 4, "ECDSA", "P-384"),
    "go_typed": ("a.go", 'package a\n\nimport "crypto/ecdsa"\n\nfunc f(key *ecdsa.PrivateKey) {\n\tkey.Sign(r, d, h)\n}\n', 6, "ECDSA", None),
    "go_dot": ("a.go", 'package a\n\nimport . "golang.org/x/crypto/curve25519"\n\nfunc f() {\n\ts, err := X25519(k, p)\n}\n', 6, "X25519", None),
}




def said(rows) -> str:
    uses = {r["use"] for r in rows}
    return "use" if "use" in uses else "undecided" if "not_established" in uses else "mention" if rows else "no row"


def write(root: Path) -> dict[str, list]:
    """Every probe and twin as a file of one tree: {path: [(library, shape, line, operation, family)]}."""
    index = {}
    for n, (library, entry) in enumerate(LIBRARIES.items()):
        for k, shape in enumerate(entry["shapes"]):
            text, at = probe(entry, shape)
            path = f"p{n:02d}/s{k}.{EXT[entry['lang']]}"
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text, encoding="utf-8", newline="\n")
            index[path] = [(library, shape, line, op, family) for line, op, family in at]
    for name, (file, text, *_) in {**TWINS, **SHAPES}.items():
        (root / "twins" / name).mkdir(parents=True, exist_ok=True)
        (root / "twins" / name / file).write_text(text, encoding="utf-8", newline="\n")
    return index


def answers(root: Path) -> dict:
    """{"probes": {library: {operation: {shape: answer}}}, "twins": {name: answer}, "rows": {path: rows}}."""
    from qrp_mcp.scan import scan_directory
    index = write(root)
    scan = scan_directory(root)
    out: dict = {"probes": {}, "twins": {}, "rows": {}, "wrong": []}
    by_path: dict = {}
    for rs in scan["evidence"].values():
        for r in rs:
            by_path.setdefault(r.get("path"), []).append(r)
    for path, items in index.items():
        for library, shape, line, op, family in items:
            rows = [r for r in by_path.get(path, []) if r["line"] == line]
            mine = [r for r in rows if r["algorithm"] == family]
            got = said(mine)
            entry = LIBRARIES[library]
            if got == "use":
                if entry["curve"] and not any(r.get("curve") == entry["curve"] for r in mine):
                    out["wrong"].append((library, op, shape, "curve", mine[0].get("curve")))
                if entry.get("size") and not any(r.get("key_size") == entry["size"] for r in mine):
                    out["wrong"].append((library, op, shape, "size", mine[0].get("key_size")))
            elif [r for r in rows if r["use"] == "use"]:
                got += " (as " + ", ".join(sorted({r["algorithm"] for r in rows if r["use"] == "use"})) + ")"
            out["probes"].setdefault(library, {}).setdefault(op, {})[shape] = got
    for name, (file, _, line, family) in TWINS.items():
        out["twins"][name] = said([r for r in by_path.get(f"twins/{name}/{file}", []) if r["line"] == line and r["algorithm"] == family])
    out["shapes"] = {}
    for name, (file, _, line, family, curve) in SHAPES.items():
        rows = [r for r in by_path.get(f"twins/{name}/{file}", []) if r["line"] == line and r["algorithm"] == family]
        out["shapes"][name] = said(rows) if not curve or any(r.get("curve") == curve for r in rows) else "no curve"
    for path in [*index, *(f"twins/{n}/{t[0]}" for n, t in {**TWINS, **SHAPES}.items())]:
        out["rows"][path] = [[r["line"], r["algorithm"], r.get("curve"), r.get("key_size"), r["use"], r["use_reason"]] for r in by_path.get(path, [])]
    return out


if __name__ == "__main__":
    import tempfile
    if "PLAIN" not in sys.argv:
        sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        got = answers(Path(folder))
    if sys.argv[1:2] == ["table"]:
        counts: dict = {}
        print("| Library | Operation | " + "Shape: answer |\n|---|---|---|")
        for library, ops in got["probes"].items():
            for op, shapes in ops.items():
                for answer in shapes.values():
                    counts[answer.split(" (")[0]] = counts.get(answer.split(" (")[0], 0) + 1
                same = set(shapes.values())
                text = f"all {len(shapes)}: {same.pop()}" if len(same) == 1 else "; ".join(f"{s}: {a}" for s, a in shapes.items())
                print(f"| {library} | `{op.replace('%s', '_')}` | {text} |")
        print("\ncounts:", counts, "\nwrong curve or size:", len(got["wrong"]), got["wrong"][:12], "\ntwins that are a use:", [n for n, a in got["twins"].items() if a == "use"],
              "\nshapes that are none:", {n: a for n, a in got["shapes"].items() if a != "use"})
    else:
        with tempfile.TemporaryDirectory() as folder:
            files = {p: (Path(folder) / p).read_text(encoding="utf-8") for p in write(Path(folder))}
            files.update({f"twins/{n}/{t[0]}": t[1] for n, t in {**TWINS, **SHAPES}.items()})
        FIXTURE.write_text(json.dumps({"files": files, "rows": got["rows"]}, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
