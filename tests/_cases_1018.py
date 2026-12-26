"""Rows 1018, 1016, 865 and 894: the inputs, shared by test_batch062_1018.py and the Rust twin.

`python tests/_cases_1018.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row1018.json: the
files with Python's answers. Each case is (files, rows that must be there, families that must not).
A row is (line, family, the fields it must carry)."""

from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "row1018.json"
FIELDS = ("line", "algorithm", "evidence_kind", "description", "curve", "key_size", "parameter_set", "role", "operation",
          "not_a_use_rule")
_R = "require 'openssl'\n"


def _rb(body: str, *rows, absent=()) -> tuple:
    return {"a.rb": _R + body + "\n"}, rows, absent


def _java(body: str, *rows, absent=()) -> tuple:
    return {"A.java": "import java.security.*;\nimport javax.crypto.*;\nclass A { void f() throws Exception {\n"
                      + body + "\n}}\n"}, rows, absent


def _cs(body: str, *rows, absent=()) -> tuple:
    return {"A.cs": "using System.Security.Cryptography;\nclass A { void F() {\n" + body + "\n}}\n"}, rows, absent


def _c(body: str, *rows, absent=()) -> tuple:
    return {"a.c": "#include <openssl/evp.h>\n" + body + "\n"}, rows, absent


def _pgp(kind: str) -> str:
    """An armored RSA-2048 packet (RFC 9580, 5.5.2) around a number that is no key's modulus."""
    n = (1 << 2047) | 1
    body = b"\x04\x00\x00\x00\x00\x01" + (2048).to_bytes(2, "big") + n.to_bytes(256, "big") + b"\x00\x11\x01\x00\x01"
    tag = 6 if kind == "PUBLIC" else 5
    packet = bytes([0x80 | tag << 2 | 1]) + len(body).to_bytes(2, "big") + body
    text = base64.b64encode(packet).decode()
    return (f"-----BEGIN PGP {kind} KEY BLOCK-----\n\n" + "\n".join(text[i:i + 64] for i in range(0, len(text), 64))
            + f"\n-----END PGP {kind} KEY BLOCK-----\n")


PUBLIC, PRIVATE = _pgp("PUBLIC"), _pgp("PRIVATE")
P256 = {"curve": "P-256", "key_size": 256}
K1 = {"curve": "secp256k1", "key_size": 256}
_E = "import { utils } from 'ethers';\n"

CASES: dict[str, tuple] = {
    # -- 1018, Ruby: keys made
    "rb_generate_key_names": _rb(
        "\n".join(f"k{i} = OpenSSL::PKey.generate_key('{n}')" for i, n in enumerate(
            ("RSA", "DSA", "DH", "EC", "X25519", "X448", "ED25519", "ED448", "ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s"))),
        (2, "RSA", {}), (3, "DSA", {}), (4, "DH", {}), (5, "EC", {}), (6, "X25519", {}), (7, "X448", {}), (8, "Ed25519", {}),
        (9, "Ed448", {}), (10, "ML-KEM", {"parameter_set": "768"}), (11, "ML-DSA", {"parameter_set": "65"}),
        (12, "SLH-DSA", {"parameter_set": "SHA2-128s"})),
    "rb_options": _rb(
        "a = OpenSSL::PKey.generate_key('RSA', rsa_keygen_bits: 3072)\n"
        "b = OpenSSL::PKey.generate_parameters('DSA', 'dsa_paramgen_bits' => 2048)\n"
        "c = OpenSSL::PKey.generate_key(b)\n"
        "d = OpenSSL::PKey.generate_key('EC', 'ec_paramgen_curve' => 'P-256')\n"
        "e = OpenSSL::PKey.generate_parameters('DH', 'dh_paramgen_prime_len' => 2048)",
        (2, "RSA", {"key_size": 3072}), (3, "DSA", {"key_size": 2048}), (4, "DSA", {"key_size": 2048}), (5, "EC", P256),
        (6, "DH", {"key_size": 2048})),
    "rb_lower_case_and_lines": _rb("a = OpenSSL::PKey.generate_key('dsa')\nb = OpenSSL::PKey.generate_key(\n  'DSA',\n"
                                   "  'dsa_paramgen_bits' => 2048\n)\nc = OpenSSL::PKey\n  .generate_key('DH')",
                                   (2, "DSA", {}), (3, "DSA", {"key_size": 2048}), (7, "DH", {})),
    "rb_through_a_constant": _rb("ALG = 'X448'.freeze\nBITS = 3072\na = OpenSSL::PKey.generate_key(ALG)\n"
                                 "b = OpenSSL::PKey::RSA.new(BITS)", (4, "X448", {}), (5, "RSA", {"key_size": 3072})),
    "rb_through_a_hash": _rb("TYPES = { a: 'X448', b: 'DSA' }\ndef mk(t)\n  OpenSSL::PKey.generate_key(TYPES.fetch(t))\nend\n"
                             "OpenSSL::PKey.generate_key(TYPES[:b])", (4, "X448", {}), (4, "DSA", {}), (6, "DSA", {})),
    "rb_through_a_loop": _rb("%w[X25519 X448].each do |n|\n  k = OpenSSL::PKey.generate_key(n)\nend", (3, "X25519", {}),
                             (3, "X448", {})),
    "rb_through_a_parameter": _rb("def make(alg, opts = {})\n  OpenSSL::PKey.generate_key(alg, opts)\nend\nmake('DSA')\n"
                                  "make('ML-KEM-1024')", (3, "DSA", {}), (3, "ML-KEM", {"parameter_set": "1024"})),
    "rb_other_names_of_the_module": _rb(
        "include OpenSSL\na = PKey::RSA.new(2048)\nb = PKey::DSA.new(2048)\nPK = OpenSSL::PKey\nc = PK::DH.new(2048)\n"
        "KEY = OpenSSL::PKey::EC\nd = KEY.generate('prime256v1')\ne = OpenSSL::PKey.const_get(:DSA).new(2048)",
        (3, "RSA", {"key_size": 2048}), (4, "DSA", {"key_size": 2048}), (6, "DH", {"key_size": 2048}), (8, "EC", P256),
        (9, "DSA", {"key_size": 2048})),
    # -- 1018, Ruby: keys loaded and used
    "rb_raw_keys": _rb("a = OpenSSL::PKey.new_raw_private_key('X448', b)\nc = OpenSSL::PKey.new_raw_public_key('X448', d)\n"
                       "a.derive(c)", (2, "X448", {}), (3, "X448", {}), (4, "X448", {})),
    "rb_ecdh": _rb("k = OpenSSL::PKey::EC.generate('prime256v1')\nk.dh_compute_key(p)\nk.derive(q)", (2, "EC", P256),
                   (3, "ECDH", P256), (4, "ECDH", P256), absent=("DH", "DSA")),
    "rb_ecdsa": _rb("k = OpenSSL::PKey::EC.new('secp384r1')\nk.generate_key!\nk.dsa_sign_asn1(d)\nk.dsa_verify_asn1(d, s)\n"
                    "k.sign('SHA256', d)\nk.sign_raw(nil, d)\nk.verify('SHA256', s, d)",
                    (2, "EC", {"curve": "P-384"}), (4, "ECDSA", {"curve": "P-384", "operation": "sign"}),
                    (5, "ECDSA", {"operation": "verify"}), (6, "ECDSA", {"operation": "sign"}), (7, "ECDSA", {}),
                    (8, "ECDSA", {"operation": "verify"}), absent=("DSA", "DH")),
    "rb_curve_not_named": _rb("k = OpenSSL::PKey::EC.new(pem)\nk.sign('SHA256', d)", (2, "EC", {"key_size": "undetermined"}),
                              (3, "ECDSA", {"key_size": "undetermined"})),
    "rb_dh_dsa_rsa": _rb("a = OpenSSL::PKey::DH.new(2048)\na.compute_key(b)\nc = OpenSSL::PKey::DSA.new(2048)\nc.syssign(d)\n"
                         "e = OpenSSL::PKey::RSA.new(2048)\ne.sign_pss('SHA256', d, salt_length: 32, mgf1_hash: 'SHA256')\n"
                         "e.public_encrypt(x)", (3, "DH", {}), (5, "DSA", {"operation": "sign"}),
                         (7, "RSA", {"role": "signature"}), (8, "RSA", {"role": "key_establishment"})),
    "rb_post_quantum_uses": _rb("a = OpenSSL::PKey.generate_key('ML-KEM-768')\na.encapsulate\n"
                                "b = OpenSSL::PKey.generate_key('ML-DSA-65')\nb.sign(nil, d)",
                                (3, "ML-KEM", {"parameter_set": "768"}), (5, "ML-DSA", {"operation": "sign"})),
    "rb_attribute": _rb("class S\n  attr_reader :key\n  def initialize\n    @key = OpenSSL::PKey::EC.generate('prime256v1')\n  end\n"
                        "  def s(d)\n    key.sign('SHA256', d)\n  end\nend", (8, "ECDSA", P256)),
    "rb_memoised_method": _rb("def key\n  @key ||= OpenSSL::PKey.generate_key('X25519')\nend\ndef a(p)\n  key.derive(p)\nend",
                              (6, "X25519", {})),
    "rb_key_passed_on": _rb("def s(k, d)\n  k.sign('SHA256', d)\nend\nq = OpenSSL::PKey::DSA.new(2048)\ns(q, 'x')",
                            (3, "DSA", {"operation": "sign"})),
    "rb_certificate_signed": _rb("k = OpenSSL::PKey::RSA.new(2048)\nc = OpenSSL::X509::Certificate.new\n"
                                 "c.sign(k, OpenSSL::Digest.new('SHA256'))", (4, "RSA", {"role": "signature"})),
    "rb_two_methods_two_keys": _rb("def a\n  key = OpenSSL::PKey::RSA.new(2048)\n  key.sign('SHA256', d)\nend\ndef b\n"
                                   "  key = OpenSSL::PKey::DSA.new(2048)\n  key.sign('SHA256', d)\nend", (4, "RSA", {}),
                                   (8, "DSA", {})),
    # -- 1018, Ruby: the same words where they are not a use (each beside its control above)
    "rb_not_in_words": _rb("# k = OpenSSL::PKey.generate_key('DH')\nputs \"PKey.generate_key('DH') failed\"\nt = <<~EOS\n"
                           "  OpenSSL::PKey.generate_key('DH')\nEOS\n=begin\nOpenSSL::PKey.generate_key('DH')\n=end", absent=("DH",)),
    "rb_not_in_a_rescue": _rb("begin\n  f\nrescue OpenSSL::PKey::DHError, OpenSSL::PKey::ECError => e\n  raise \"#{e} sign\"\nend",
                              absent=("EC", "ECDSA", "ECDH")),
    "rb_not_the_projects_own": ({"a.rb": "class My\n  def generate_key(a, b)\n  end\n  def derive(x)\n  end\nend\nk = My.new\n"
                                         "k.generate_key('EC', 1)\nk.derive(2)\nk.sign('SHA256', d)\nk.syssign = 1\n"}, (),
                                ("EC", "ECDSA", "ECDH", "DSA")),
    "rb_not_two_families": _rb("@k = OpenSSL::PKey::RSA.new(2048)\n@k = OpenSSL::PKey::EC.new(pem)\n@k.sign('SHA256', d)",
                               (2, "RSA", {}), (3, "EC", {}), absent=("ECDSA",)),
    "rb_not_known": _rb("k = OpenSSL::PKey.generate_key(ENV['ALG'])\nk.sign('SHA256', d)\nredis.compute_key(1)",
                        absent=("RSA", "DSA", "DH", "EC", "ECDSA", "ECDH")),
    # -- 1018, the other languages
    "c_derive_ec": _c("int f(EVP_PKEY *p) {\nEVP_PKEY *k = EVP_EC_gen(\"P-256\");\nEVP_PKEY_derive_init(c);\n"
                      "EVP_PKEY_derive_set_peer(c, p);\nEVP_PKEY_derive(c, s, &n);\n}", (4, "ECDH", {}), (5, "ECDH", {}),
                      (6, "ECDH", {})),
    "c_derive_by_name": _c("void a() {\nk = EVP_PKEY_Q_keygen(NULL, NULL, \"X25519\");\nEVP_PKEY_derive(c, s, &n);\n}\nvoid b() {\n"
                           "c = EVP_PKEY_CTX_new_from_name(NULL, \"DH\", NULL);\nEVP_PKEY_derive(c, s, &n);\n}", (4, "X25519", {}),
                           (8, "DH", {}), absent=("ECDH",)),
    "c_not_a_kdf": _c("void a() {\nc = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);\nEVP_PKEY_derive(c, s, &n);\n}\nvoid b() {\n"
                      "k = EC_KEY_new_by_curve_name(NID_secp384r1);\n}", absent=("ECDH", "DH")),
    "c_not_one_type": _c("int f(EVP_PKEY *k) {\nif (EVP_PKEY_base_id(k) == EVP_PKEY_EC)\n  g(k);\n"
                         "EVP_PKEY_derive(c, s, &n);\n}", absent=("ECDH", "DH")),
    "c_not_known": _c("int f(EVP_PKEY *k, EVP_PKEY *p) {\nEVP_PKEY_derive_set_peer(c, p);\n}", absent=("ECDH", "DH", "X25519")),
    "cs_by_name": _cs('var a = AsymmetricAlgorithm.Create("RSA");\n'
                      'var b = CryptoConfig.CreateFromName("System.Security.Cryptography.RSACryptoServiceProvider");\n'
                      'var c = AsymmetricAlgorithm.Create(kind);', (3, "RSA", {}), (4, "RSA", {})),
    "cs_rsa_keys_loaded": _cs("k.ImportRSAPrivateKey(b, out _);\nk.ExportRSAPublicKeyPem();\nImportRSAPrivateKeyName = 1;",
                              (3, "RSA", {"evidence_kind": "call"}), (4, "RSA", {"evidence_kind": "call"})),
    "cs_bouncy_castle": _cs('var a = GeneratorUtilities.GetKeyPairGenerator("RSA");\nvar b = AgreementUtilities.GetBasicAgreement("DH");\n'
                            'var c = CipherUtilities.GetCipher("RSA/ECB/PKCS1Padding");\n// GeneratorUtilities.GetKeyPairGenerator("DSA")',
                            (3, "RSA", {}), (4, "DH", {}), (5, "RSA", {}), absent=("DSA",)),
    "go_sec1": ({"a.go": 'package a\nimport "crypto/x509"\nfunc f() {\n\tk, _ := x509.ParseECPrivateKey(d)\n\t'
                         "b, _ := x509.MarshalECPrivateKey(k)\n\tq, _ := x509.ParsePKCS8PrivateKey(d)\n}\n"},
                ((4, "ECDSA", {}), (4, "EC", {}), (5, "ECDSA", {})), ()),
    "java_choice": _java('KeyPairGenerator g = KeyPairGenerator.getInstance(old ? "RSA" : "DH");\n'
                         'String s = old ? "DSA" : "EC";', (4, "RSA", {}), (4, "DH", {}), absent=("DSA",)),
    # -- 1016: over several lines
    "java_lines": _java('KeyPairGenerator g = KeyPairGenerator\n  .getInstance(\n    "RSA");\nKeyAgreement a = KeyAgreement.getInstance(\n'
                        '  "ECDH",\n  "BC");', (4, "RSA", {}), (8, "ECDH", {"evidence_kind": "call"})),
    "java_constant_lines": _java('final String ALG = "DH";\nKeyAgreement a = KeyAgreement.getInstance(\n  ALG);', (5, "DH", {})),
    "c_lines": _c("RSA *k = RSA_generate_key(\n  1024,\n  RSA_F4, NULL, NULL);\nmbedtls_ecp_group_load(\n  &grp,\n  MBEDTLS_ECP_DP_SECP256R1);",
                  (2, "RSA", {"key_size": 1024}), (5, "EC", P256)),
    "go_lines": ({"a.go": 'package a\nimport (\n\t"github.com/ethereum/go-ethereum/crypto"\n)\nfunc f() {\n\tk, _ := crypto.\n\t\t'
                          'LoadECDSA("n")\n}\n'}, ((6, "ECDSA", K1),), ()),
    "py_import_lines": ({"a.py": "from Crypto.PublicKey import (\n    DSA,\n)\nk = DSA.generate(3072)\n"},
                        ((4, "DSA", {"key_size": 3072}),), ()),
    # A comment inside the call, a declaration block, and a block longer than a statement.
    "lines_not_comments": _java('KeyPairGenerator g = KeyPairGenerator.getInstance(\n  // "DSA"\n  "RSA");\nlog(\n  "a",\n'
                                '  /* DiffieHellman */ "b");', (4, "RSA", {}), absent=("DSA",)),
    "lines_a_condition": _c("int g(void) {\n  if (type != KEY_RSA &&\n      type != KEY_X448)\n    return 1;\n"
                            "  if (h(a,\n      RSA_generate_key(1024, RSA_F4, NULL, NULL)))\n    return 2;\n}",
                            (7, "RSA", {"key_size": 1024, "evidence_kind": "call"})),
    "lines_two_sizes_stay": _c("f(\n  EVP_PKEY_CTX_set_rsa_keygen_bits(c, 2048),\n  EVP_PKEY_CTX_set_rsa_keygen_bits(d, 3072));",
                               (3, "RSA", {"key_size": 2048}), (4, "RSA", {"key_size": 3072})),
    # -- 894
    "ethers_utils": ({"a.ts": _E + "const a = utils.recoverAddress(h, s);\nutils.verifyMessage(m, s);\n"},
                     ((2, "ECDSA", K1), (3, "ECDSA", K1)), ()),
    "ethers_taken_apart": ({"a.ts": _E + "const { recoverAddress, recoverPublicKey: rpk } = utils;\nrecoverAddress(h, s);\nrpk(h, s);\n"},
                           ((3, "ECDSA", K1), (4, "ECDSA", K1)), ()),
    "ethers_required": ({"a.js": "const { utils: u } = require('ethers');\nconst { SigningKey } = u;\nconst k = new SigningKey(p);\n"
                                 "k.computeSharedSecret(q);\n"}, ((3, "ECDSA", K1), (4, "ECDH", K1)), ()),
    "ethers_namespace": ({"a.js": "const ethers = require('ethers');\nconst { utils } = ethers;\nconst w = ethers.utils;\n"
                                  "utils.recoverAddress(h, s);\nw.recoverAddress(h, s);\nconst { computeAddress } = ethers.utils;\n"
                                  "computeAddress(k);\n"}, ((4, "ECDSA", K1), (5, "ECDSA", K1), (7, "ECDSA", K1)), ()),
    "ethers_not_its_own": ({"a.ts": "import { utils } from './mine';\nimport { BigNumber } from 'ethers';\n"
                                    "const { recoverAddress } = utils;\nutils.recoverAddress(h, s);\nrecoverAddress(h);\n"},
                           (), ("ECDSA", "ECDH")),
    "ethers_not_signing": ({"a.ts": _E + "utils.formatEther(x);\nconst { parseUnits } = utils;\nparseUnits('1');\n"
                                         "// utils.recoverAddress(h, s)\n"}, (), ("ECDSA",)),
    # -- 865
    "pgp_key_file": ({"server.key": PRIVATE, "a.pub": "\n" + PUBLIC, "b.pem": PUBLIC}, ((1, "RSA", {"key_size": 2048}),), ()),
    "pgp_in_code": ({"a.php": "<?php\n$x = 1;\n$k = <<<EOT\n" + PUBLIC + "EOT;\n"}, ((4, "RSA", {"key_size": 2048}),), ()),
    "pgp_in_json": ({"a.json": '{"k": "' + PUBLIC.replace("\n", "\\n") + '"}\n'}, ((1, "RSA", {"key_size": 2048}),), ()),
    "pgp_in_yaml": ({"a.yaml": "k: |\n" + "".join(f"  {x}\n" for x in PUBLIC.split("\n"))}, ((2, "RSA", {"key_size": 2048}),), ()),
    "pgp_in_an_array": ({"a.js": "const k = [\n" + "".join(f' "{x}",\n' for x in PUBLIC.split("\n")) + '].join("\\n");\n'},
                        ((2, "RSA", {"key_size": 2048}),), ()),
    "pgp_not_a_key": ({"b.key": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nzzzz\n-----END PGP PUBLIC KEY BLOCK-----\n",
                       "b.py": "# paste the -----BEGIN PGP PUBLIC KEY BLOCK----- here\nx = 1\n"}, (), ("RSA",)),
}


def write(directory: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")


def rows(result: dict) -> list[dict]:
    return [{"path": e["path"], **{k: e[k] for k in FIELDS if k in e}} for e in result["evidence"]["source_code"]]


def answers() -> dict:
    from qrp_mcp.scan import scan_directory
    before, os.environ["QRP_ENGINE"] = os.environ.get("QRP_ENGINE"), "python"
    try:
        out = []
        for name, (files, _, _) in CASES.items():
            with tempfile.TemporaryDirectory() as d:
                write(Path(d), files)
                result = scan_directory(d)
            out.append({"name": name, "files": files, "rows": rows(result),
                        "keys": result["evidence"].get("embedded_keys") or []})
        return {"cases": out}
    finally:
        if before is None:
            del os.environ["QRP_ENGINE"]
        else:
            os.environ["QRP_ENGINE"] = before


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(answers(), indent=1) + "\n", encoding="utf-8")
