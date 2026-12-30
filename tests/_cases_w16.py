"""W16: a row that says "use" must be a use of the algorithm it names.

LOWERED and TWINS: point of the task -> name -> (file, text, the line by a piece of it, family). A row of LOWERED is no use; a
twin keeps the answer it had: `use/` a real use, `mention/` a mention. The names of the libraries are those of their
public headers (data/crypto_libraries.json says which); no text here is copied from a project that was measured.
`python tests/_cases_w16.py` prints what this checkout answers; `... fixture` writes the Rust twin's fixture."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w16_narrowed.json"



def c(body: str, head: str = "") -> str:
    """A C file with one function that holds these lines, so that each is a statement of a body."""
    return f"{head}\nint work(void)\n{{\n    {body}\n    return 1;\n}}\n"


LOWERED: dict[int, dict[str, tuple[str, str, str, str]]] = {1: {
    "k1_sha": ("a.c", c("secp256k1_sha256_finalize(&hash, out);"), "secp256k1_sha", "ECDSA"),
    "k1_hmac": ("a.c", c("secp256k1_hmac_sha256_write(&hmac, data, 32);"), "secp256k1_hmac", "ECDSA"),
    "k1_rfc6979": ("a.c", c("secp256k1_rfc6979_hmac_sha256_generate(&rng, nonce, 32);"), "secp256k1_rfc", "ECDSA"),
    "k1_scalar": ("a.c", c("secp256k1_scalar_split_lambda_verify(r1, r2, k);"), "secp256k1_scalar", "ECDSA"),
    "k1_inverse": ("a.c", c("secp256k1_modinv64_update_de_62(&d, &e, &t, info);"), "secp256k1_modinv", "ECDSA"),
    "k1_mult": ("a.c", c("secp256k1_ecmult_gen(ctx, &point, &number);"), "secp256k1_ecmult", "ECDSA"),
    "k1_load": ("a.c", c("secp256k1_ecdsa_signature_load(ctx, &r, &s, sig);"), "signature_load", "ECDSA"),
    "k1_parse": ("a.c", c("if (!secp256k1_ecdsa_signature_parse_der(ctx, &sig, in, len)) return 0;", '#include <secp256k1.h>'), "parse_der", "ECDSA"),
    "k1_key_bytes": ("a.c", c("secp256k1_ec_pubkey_serialize(ctx, out, &len, &key, SECP256K1_EC_COMPRESSED);", '#include <secp256k1.h>'), "pubkey_serialize", "ECDSA"),
    "uecc_field": ("a.c", c("uECC_sign(key, hash, 32, sig, uECC_secp256r1());\n    uECC_vli_modMult_fast(t1, t1, z, curve);", '#include "uECC.h"'), "uECC_vli", "EC"),
    "uecc_product": ("a.c", c("uECC_sign(key, hash, 32, sig, uECC_secp256r1());\n    uECC_vli_mult(product, left, right, words);", '#include "uECC.h"'), "uECC_vli", "EC"),
    "donna_field": ("a.c", c("curve25519_mul(out, a, b);"), "curve25519_mul", "X25519"),
    "donna_square": ("a.c", c("curve25519_square_times(out, a, 5);"), "curve25519_square", "X25519"),
    "donna_hash": ("a.c", c("ed25519_hash_final(&ctx, hashr);"), "ed25519_hash", "Ed25519"),
    "mbed_point": ("a.c", c("mbedtls_ecp_mul(&grp, &R, &m, &P, rng, state);", '#include "mbedtls/ecp.h"'), "ecp_mul", "EC"),
    "mbed_bytes": ("a.c", c("mbedtls_ecp_point_write_binary(&grp, &P, 0, &len, buf, sizeof(buf));", '#include "mbedtls/ecp.h"'), "point_write", "EC"),
    "mbed_rsa_bytes": ("a.c", c("mbedtls_rsa_export_raw(&rsa, n, 256, 0, 0, 0, 0, 0, 0, e, 4);", '#include "mbedtls/rsa.h"'), "export_raw", "RSA"),
    "bear_asn1": ("a.c", c("len = br_ecdsa_raw_to_asn1(sig, len);", '#include "bearssl.h"'), "raw_to_asn1", "ECDSA"),
    "tom_point": ("a.c", c("ltc_ecc_mulmod(k, base, result, a, modulus, 1);", '#include <tomcrypt.h>'), "ltc_ecc", "EC"),
    "tom_bytes": ("a.c", c("err = rsa_export(out, &len, PK_PUBLIC, &key);", '#include <tomcrypt.h>'), "rsa_export", "RSA"),
    "wolf_point": ("a.c", c("wc_ecc_mulmod(k, G, R, a, modulus, 1);", '#include <wolfssl/wolfcrypt/ecc.h>'), "wc_ecc", "EC"),
    "wolf_bytes": ("a.c", c("ret = wc_ecc_export_x963(&key, out, &len);", '#include <wolfssl/wolfcrypt/ecc.h>'), "export_x963", "EC"),
    "pqclean_ntt": ("a.c", c("PQCLEAN_MLKEM512_CLEAN_poly_ntt(&p);"), "poly_ntt", "ML-KEM"),
    "pqclean_hash": ("a.c", c("PQCLEAN_MLKEM512_CLEAN_kyber_shake128_absorb(&state, seed, x, y);"), "shake128", "ML-KEM"),
    "trezor_der": ("a.c", c("int len = ecdsa_sig_to_der(sig, der);"), "sig_to_der", "ECDSA"),
    "mono_scalar": ("a.c", c("crypto_eddsa_mul_add(s, h, a, r);", '#include "monocypher.h"'), "mul_add", "EdDSA"),
    "swift_bytes": ("a.swift", "import secp256k1\n\nfunc f() {\n    _ = secp256k1_ecdsa_signature_serialize_der(context, &out, &length, &signature)\n}\n", "serialize_der", "ECDSA"),
}, 2: {
    "rsa_meth": ("a.c", c("RSA_METHOD *m = RSA_meth_new(\"engine\", 0);", "#include <openssl/rsa.h>"), "RSA_meth_new", "RSA"),
    "rsa_meth_set": ("a.c", c("RSA_meth_set_priv_enc(m, my_rsa_private_encrypt);", "#include <openssl/rsa.h>"), "RSA_meth_set", "RSA"),
    "rsa_default": ("a.c", c("const RSA_METHOD *d = RSA_get_default_method();", "#include <openssl/rsa.h>"), "RSA_get_default", "RSA"),
    "ec_method": ("a.c", c("table = EC_KEY_METHOD_new(EC_KEY_OpenSSL());", "#include <openssl/ec.h>"), "EC_KEY_METHOD_new", "EC"),
    "ec_method_get": ("a.c", c("EC_KEY_METHOD_get_sign(table, &sign, &setup, NULL);", "#include <openssl/ec.h>"), "METHOD_get_sign", "EC"),
    "rsa_index": ("a.c", c("static int idx = RSA_get_ex_new_index(0, NULL, NULL, NULL, NULL);", "#include <openssl/rsa.h>"), "ex_new_index", "RSA"),
    "ec_index": ("a.c", c("idx = EC_KEY_get_ex_new_index(0, NULL, NULL, NULL, NULL);", "#include <openssl/ec.h>"), "ex_new_index", "EC"),
    "ec_extra": ("a.c", c("if (EC_KEY_set_ex_data(key, 1, config) == 0) return 0;", "#include <openssl/ec.h>"), "set_ex_data", "EC"),
    "rsa_extra": ("a.c", c("struct engine *e = RSA_get_ex_data(rsa, idx);", "#include <openssl/rsa.h>"), "get_ex_data", "RSA"),
    "own_method": ("a.c", c("ecdsa_table = agent_ecdsa_method();", "#include <openssl/ec.h>"), "agent_ecdsa", "ECDSA"),
    "rsa_getter": ("a.c", c("RSA_get0_key(rsa, &n, &e, NULL);", "#include <openssl/rsa.h>"), "RSA_get0", "RSA"),
}, 3: {
    "prototype": ("rnd.h", "#include <stdint.h>\n\nuint32_t arc4random(void);\n", "arc4random(", "CSPRNG"),
    "prototype_words": ("rnd.h", "unsigned int arc4random(void);\nvoid arc4random_buf(void *, size_t);\n", "arc4random(", "CSPRNG"),
    "prototype_extern": ("rnd.h", "extern void arc4random_buf(void *buf, size_t n);\n", "arc4random_buf", "CSPRNG"),
    "definition": ("rnd.c", "#include <stddef.h>\n\nvoid\narc4random_buf(void *buf, size_t n)\n{\n    fill(buf, n);\n}\n", "arc4random_buf", "CSPRNG"),
    "definition_line": ("rnd.c", "uint32_t arc4random(void) {\n    return next();\n}\n", "arc4random(", "CSPRNG"),
}, 4: {
    "alone": ("a.rb", "class Curve\n  ALGORITHM = \"X25519\"\n\n  def name\n    \"curve\"\n  end\nend\n", "ALGORITHM", "X25519"),
    "unsigned_js": ("token.test.js", "function fake(kid) {\n  const head = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString('base64url');\n  return [head, body, 'x'].join('.');\n}\n", "alg:", "RSA"),
    "unsigned_py": ("test_token.py", "import base64, json\n\ndef fake():\n    head = base64.urlsafe_b64encode(json.dumps({'alg': 'RS256', 'typ': 'JWT'}).encode())\n    return head + b'.e30.' + b'x'\n", "'alg'", "RSA"),
    "removed": ("a.js", "async function f() {\n  await removeKnownHost({\n    host: 'a.test',\n    keyType: 'ssh-ed25519',\n    path\n  });\n}\n", "keyType", "Ed25519"),
    "saved": ("a.ts", "async function f(db: Db) {\n  await db.saveHost({ host: 'a.test', keyType: 'ssh-rsa' });\n}\n", "keyType", "RSA"),
    "compared": ("a.js", "function f(k) {\n  return k.keyType === 'ssh-ed25519';\n}\n", "keyType", "Ed25519"),
    "text_end": ("a.rb", "def params\n  OpenSSL::PKey::DH.new(\n    <<~DH_KEY\n      -----BEGIN DH PARAMETERS-----\n      MEYCQQDkZMgCTieW40x/bmCpf6m1XHERNnyOodot21UsJkCidr+T6aAcy/Oz4mWo\n      -----END DH PARAMETERS-----\n    DH_KEY\n  )\nend\n", "\n    DH_KEY", "DH"),
    "settings": ("A.cs", "using System.Security.Cryptography;\nnamespace A\n{\n    internal class Order : IOrder\n    {\n        public IRsaOptions Rsa => new DefaultRsaOptions(Parents.Select(c => c?.Rsa));\n    }\n}\n", "new Default", "RSA"),
    "settings_get": ("A.cs", "namespace A\n{\n    internal class Order\n    {\n        public RsaOptions Rsa { get { return new RsaOptions(Section); } }\n    }\n}\n", "new RsaOptions", "RSA"),
    "curve_signed": ("a.rb", "require 'openssl'\n\ndef f(key)\n  curve_name = OpenSSL::PKey::EC::CurveNames[key.group.curve_name]\n  digest.sign(curve_name)\nend\n", "CurveNames", "EC"),
    "curve_name": ("a.rb", "require 'openssl'\n\ndef f(key)\n  case key.ssh_type\n  when /^ecdsa$/\n    curve_name = OpenSSL::PKey::EC::CurveNames[key.group.curve_name]\n    Wire::Buffer.from(:string, curve_name, :mstring, key.public_key.to_bn.to_s(2)).to_s\n  end\nend\n", "CurveNames", "EC"),
}, 7: {
    "todo": (".rubocop_todo.yml", "Metrics/MethodLength:\n  Exclude:\n    - 'lib/hash/block_group14_sha1.rb'\n    - 'lib/hash/block_sha2_small.rb'\n", "group14_sha1", "SHA1"),
    "coverage": ("codecov.yml", "ignore:\n  - \"src/crypto/rsa_sign.go\"\n  - \"src/crypto/ecdsa_keys.go\"\n", "rsa_sign", "RSA"),
    "eslint_json": (".eslintrc.json", "{\n  \"ignorePatterns\": [\n    \"src/ed25519.js\",\n    \"src/rsa.ts\"\n  ]\n}\n", "ed25519.js", "Ed25519"),
    "glob": ("golangci.yml", "issues:\n  exclude-rules:\n    - path: internal/ed25519/.*_test\\.go\n      linters: [gosec]\n", "internal/ed25519", "Ed25519"),
}}

# A certificate in a text of a test that no call takes: it is open, and no use.
_PEM = (ROOT / "tests/fixtures/row-200/certs/site.crt").read_text(encoding="utf-8").strip()
_PEM = _PEM[_PEM.index("-----BEGIN"):]
_LINE = _PEM.replace("\n", "\\r\\n")
_RECORD = "<?php\n$input = [\n    'code' => '0',\n    'cert' => \"" + _PEM + "\",\n    'n' => '1',\n];\n"
OPEN: dict[str, tuple[str, str, str, str]] = {
    "cert_line": ("LineTest.php", '<?php\n$reply = "code=0&cert=' + _LINE + '&n=1";\n$same = $reply === $other;\n', "BEGIN", "RSA"),
    "cert_lines": ("LinesTest.php", '<?php\n$reply = "code=0&cert=' + _PEM + '&n=1";\n$same = $reply === $other;\n', "BEGIN", "RSA"),
    "cert_field": ("FieldTest.php", _RECORD + "$n = $input['n'];\n", "BEGIN", "RSA"),
}

# A hexadecimal or other literal is no name: file -> (text, piece of the line, the family that must have no use and no finding).
NUMBERS: dict[str, tuple[str, str, str]] = {
    "table.c": ("static const unsigned t[] = {\nS(a0be98a5,ed448c02,8c2f8ffc,607b316,1b9cb9a7,a2291bed),\n};\n", "ed448c02", "Ed448"),
    "table2.c": ("static const unsigned t[] = {\nS(1b9cb9a7,5ed44802,ed25519a,607b316,ff02582b,a2291bed)\n};\n", "ed25519a", "Ed25519"),
    "number.go": ("package a\n\nvar magic = \"ed25519a00112233\"\n", "ed25519a", "Ed25519"),
    "color.css.ts": ("export const accent = '#ed448c';\n", "#ed448c", "Ed448"),
    "digest.py": ("K = bytes.fromhex('ed25519a00')\n", "ed25519a00", "Ed25519"),
    "uuid.java": ("class A {\n  static final String ID = \"ed448c02-1c2d-4e5f-8a9b-0c1d2e3f4a5b\";\n}\n", "ed448c02", "Ed448"),
    "lock.yaml": ("id: ed448c02\nother: 1\n", "ed448c02", "Ed448"),
    "a.json": ("{\"id\": \"ed448c02\"}\n", "ed448c02", "Ed448"),
}

TWINS: dict[int, dict[str, tuple[str, str, str, str]]] = {1: {
    "use/k1_tweak": ("a.c", c("ok = secp256k1_xonly_pubkey_tweak_add_check(ctx, out, parity, &key, tweak);", "#include <secp256k1_extrakeys.h>"), "tweak_add_check", "Schnorr"),
    "use/mono_inverse": ("a.c", c("crypto_x25519_inverse(blind_salt, private_key, curve_point);", '#include "monocypher.h"'), "x25519_inverse", "X25519"),
    "use/mbed_jpake": ("a.c", c("ret = mbedtls_ecjpake_read_round_one(&ctx, buf, len);", '#include "mbedtls/ecjpake.h"'), "read_round_one", "EC"),
    "use/k1_sign": ("a.c", c("secp256k1_ecdsa_sign(ctx, &sig, msg, key, NULL, NULL);", "#include <secp256k1.h>"), "ecdsa_sign(", "ECDSA"),
    "use/k1_verify": ("a.c", c("if (!secp256k1_ecdsa_verify(ctx, &sig, msg, &pub)) return 0;", "#include <secp256k1.h>"), "ecdsa_verify(", "ECDSA"),
    "use/k1_recover": ("a.c", c("if (!secp256k1_ecdsa_recover(ctx, &pub, &sig, msg)) return 0;", "#include <secp256k1.h>"), "ecdsa_recover(", "ECDSA"),
    "use/k1_create": ("a.c", c("if (!secp256k1_ec_pubkey_create(ctx, &pub, key)) return 0;", "#include <secp256k1.h>"), "pubkey_create(", "ECDSA"),
    "use/k1_inner": ("a.c", c("ret = secp256k1_ecdsa_sig_sign(&ctx->gen, r, s, &sec, &msg, &non, recid);"), "sig_sign(", "ECDSA"),
    "use/k1_both": ("a.c", c("ok = secp256k1_ecdsa_verify(ctx, secp256k1_ecdsa_signature_load(ctx, sig), msg, &pub);", "#include <secp256k1.h>"), "ecdsa_verify(", "ECDSA"),
    "use/uecc_sign": ("a.c", c("int ok = uECC_sign(key, digest, 32, sig, uECC_secp256r1());", '#include "uECC.h"'), "uECC_sign(", "EC"),
    "use/uecc_verify": ("a.c", c("int ok = uECC_verify(pub, digest, 32, sig, uECC_secp256r1());", '#include "uECC.h"'), "uECC_verify(", "EC"),
    "use/uecc_shared": ("a.c", c("int ok = uECC_shared_secret(pub, key, out, uECC_secp256r1());", '#include "uECC.h"'), "uECC_shared", "EC"),
    "use/nacl_mult": ("a.c", c("crypto_scalarmult_curve25519(shared, key, peer);", '#include "tweetnacl.h"'), "crypto_scalarmult", "X25519"),
    "not_established/donna_mult": ("a.c", c("curve25519_donna(shared, key, peer);"), "curve25519_donna", "X25519"),
    "use/donna_sign": ("a.c", c("ed25519_sign(m, mlen, sk, pk, sig);", '#include "ed25519.h"'), "ed25519_sign", "Ed25519"),
    "use/donna_open": ("a.c", c("ok = ed25519_sign_open(m, mlen, pk, sig);", '#include "ed25519.h"'), "ed25519_sign", "Ed25519"),
    "use/mbed_key": ("a.c", c("mbedtls_rsa_gen_key(&rsa, rng, state, 2048, 65537);", '#include "mbedtls/rsa.h"'), "gen_key", "RSA"),
    "use/mbed_sign": ("a.c", c("mbedtls_ecdsa_write_signature(&key, md, hash, 32, sig, 80, &len, rng, state);", '#include "mbedtls/ecdsa.h"'), "write_signature", "ECDSA"),
    "use/mbed_verify": ("a.c", c("ret = mbedtls_ecdsa_read_signature(&key, hash, 32, sig, len);", '#include "mbedtls/ecdsa.h"'), "read_signature", "ECDSA"),
    "use/mbed_agree": ("a.c", c("mbedtls_ecdh_calc_secret(&ctx, &len, buf, sizeof(buf), rng, state);", '#include "mbedtls/ecdh.h"'), "calc_secret", "ECDH"),
    "use/wolf_sign": ("a.c", c("ret = wc_ecc_sign_hash(hash, 32, sig, &len, &rng, &key);", '#include <wolfssl/wolfcrypt/ecc.h>'), "sign_hash", "EC"),
    "use/tom_sign": ("a.c", c("err = ecc_sign_hash(hash, 32, sig, &len, prng, idx, &key);", '#include <tomcrypt.h>'), "ecc_sign", "EC"),
    "use/tom_key": ("a.c", c("err = rsa_make_key(prng, idx, 256, 65537, &key);", '#include <tomcrypt.h>'), "rsa_make", "RSA"),
    "use/bear_sign": ("a.c", c("len = br_ecdsa_i31_sign_asn1(ec, &br_sha256_vtable, hash, &key, sig);", '#include "bearssl.h"'), "sign_asn1", "ECDSA"),
    "not_established/pqclean_enc": ("a.c", c("PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(ct, ss, pk);"), "crypto_kem_enc", "ML-KEM"),
    "use/pqclean_pair": ("a.c", c("PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk);"), "crypto_kem_keypair", "ML-KEM"),
    "not_established/openssl_point": ("a.c", c("EC_POINT_mul(group, r, NULL, peer, key, ctx);", "#include <openssl/ec.h>"), "EC_POINT_mul", "EC"),
    "use/openssl_load": ("a.c", c("RSA *rsa = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL);", "#include <openssl/pem.h>"), "PEM_read", "RSA"),
    "not_established/k1_word": ("a.c", "/* secp256k1_sha256 */\nconst char *name = \"secp256k1\";\n", "const char", "ECDSA"),
}, 2: {
    "not_established/through_the_table": ("a.c", c("return (RSA_meth_get_priv_enc(table)(len, from, to, rsa, padding));", "#include <openssl/rsa.h>"), "RSA_meth_get", "RSA"),
    "use/rsa_sign": ("a.c", c("RSA_sign(NID_sha256, hash, 32, sig, &len, rsa);", "#include <openssl/rsa.h>"), "RSA_sign", "RSA"),
    "use/rsa_new_key": ("a.c", c("RSA_generate_key_ex(rsa, 2048, e, NULL);", "#include <openssl/rsa.h>"), "RSA_generate", "RSA"),
    "use/ec_sign": ("a.c", c("sig = ECDSA_do_sign(hash, 32, key);", "#include <openssl/ecdsa.h>"), "ECDSA_do_sign", "ECDSA"),
    "use/rsa_priv": ("a.c", c("ret = RSA_private_encrypt(len, from, to, rsa, RSA_PKCS1_PADDING);", "#include <openssl/rsa.h>"), "RSA_private_encrypt", "RSA"),
    "use/rsa_method_run": ("a.c", c("ret = RSA_private_decrypt(len, from, to, method_rsa(RSA_get_ex_data(r, 0)), 1);", "#include <openssl/rsa.h>"), "RSA_private_decrypt", "RSA"),
}, 3: {
    "use/call": ("a.c", c("unsigned x = arc4random();", "#include <stdlib.h>"), "arc4random", "CSPRNG"),
    "use/call_buf": ("a.c", c("arc4random_buf(key, sizeof(key));", "#include <stdlib.h>"), "arc4random", "CSPRNG"),
    "use/returned": ("a.c", "#include <stdlib.h>\n\nunsigned pick(void)\n{\n    return arc4random();\n}\n", "return arc4", "CSPRNG"),
    "use/given": ("a.c", c("mix(state, arc4random());", "#include <stdlib.h>"), "arc4random", "CSPRNG"),
    "use/in_a_struct_maker": ("a.c", "#include <stdlib.h>\n\nstruct config *\nconfig_new(void)\n{\n    unsigned char sid[32];\n\n    arc4random_buf(sid, sizeof(sid));\n    return keep(sid);\n}\n", "arc4random", "CSPRNG"),
    "use/after_line": ("a.c", c("if (ready)\n        arc4random_buf(key, 32);", "#include <stdlib.h>"), "arc4random", "CSPRNG"),
}, 4: {
    "use/handed": ("a.rb", "require 'openssl'\n\nclass Curve\n  ALGORITHM = \"X25519\"\n\n  def self.make\n    OpenSSL::PKey.generate_key(ALGORITHM)\n  end\nend\n", "generate_key", "X25519"),
    "not_established/signed_js": ("token.js", "const { createSign } = require('crypto');\nfunction token(key) {\n  const head = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');\n  const s = createSign('RSA-SHA256');\n  s.update(head);\n  return head + '.' + s.sign(key, 'base64url');\n}\n", "alg:", "RSA"),
    "mention/signed_py": ("token.py", "import base64, json\n\ndef token(key):\n    head = base64.urlsafe_b64encode(json.dumps({'alg': 'RS256', 'typ': 'JWT'}).encode())\n    return head + b'.' + key.sign(head)\n", "'alg'", "RSA"),
    "use/made": ("a.js", "import { generateKeys } from './keys.js';\nconst pair = await generateKeys({ keyType: 'ed25519', bits: 256 });\n", "keyType", "Ed25519"),
    "use/openssl_doc": ("a.rb", "require 'openssl'\n\ndef params\n  OpenSSL::PKey::DH.new(File.read('dh.pem'))\nend\n", "DH.new", "DH"),
    "use/rsa_new": ("A.cs", "using System.Security.Cryptography;\nclass A\n{\n    public RSA Key => new RSACryptoServiceProvider(2048);\n}\n", "new RSACrypto", "RSA"),
    "use/ec_new": ("a.rb", "require 'openssl'\n\ndef f\n  key = OpenSSL::PKey::EC.generate('prime256v1')\n  key\nend\n", "EC.generate", "EC"),
    "mention/setting_type": ("A.cs", "public class Order\n{\n    public RsaSettings? Rsa { get; set; }\n}\n", "RsaSettings", "RSA"),
}, 5: {
    "use/word": ("a.c", c("EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, \"ED448\");", "#include <openssl/evp.h>"), "Q_keygen", "Ed448"),
    "use/word_py": ("a.py", "from cryptography.hazmat.primitives.asymmetric import ed448\n\nkey = ed448.Ed448PrivateKey.generate()\n", "generate", "Ed448"),
    "use/word_js": ("a.js", "const crypto = require('crypto');\nconst k = crypto.generateKeyPairSync('ed25519', {});\n", "generateKey", "Ed25519"),
    "use/ssh": ("setup.sh", "ssh-keygen -t ed25519 -f key\n", "ssh-keygen", "Ed25519"),
}, 7: {
    "use/host_key": ("sshd_config", "HostKey /etc/ssh/ssh_host_ed25519_key\n", "HostKey", "Ed25519"),
    "use/run": ("ci.yml", "jobs:\n  a:\n    steps:\n      - run: openssl genrsa -out rsa.key 2048\n", "genrsa", "RSA"),
}}


_COMPUTES = """
{
    unsigned i;
    for (i = 0; i < 32; i++)
        out[i] = (unsigned char)((a[i] * 38 + (a[i] >> 3)) ^ out[i]);
    return 1;
}
"""


def library() -> str:
    """The functions of the cryptography libraries that the cases call, copied into the tree: each has a body that computes."""
    names: list[str] = []
    for cases in (LOWERED[1], TWINS[1]):
        for file, text, *_ in cases.values():
            for part in text.split("(")[:-1]:
                name = part.replace("&", " ").replace("!", " ").split()[-1] if part.split() else ""
                if file.endswith(".c") and "_" in name and name not in names and not name.startswith(("EC_", "PEM_")):
                    names.append(name)
    return "".join(f"\nint {name}(unsigned char *out, const unsigned char *a){_COMPUTES}" for name in names)


TWINS[4].update({
    "not_established/cert_reply": ("ReplyTest.php", '<?php\n$reply = "code=0&cert=' + _LINE + '&n=1";\n$http->andReturn(new Response(200, [], $reply));\n', "BEGIN", "RSA"),
    "not_established/cert_taken": ("FieldTest.php", _RECORD + "$r = Gateway::receive($input);\n", "BEGIN", "RSA"),
    "use/cert_checked": ("CheckTest.php", '<?php\n$reply = "code=0&cert=' + _PEM + '&n=1";\nGateway::verifySign($reply, $sign);\n', "verifySign", "RSA"),
    "use/cert_checked_line": ("CheckTest.php", '<?php\n$reply = "code=0&cert=' + _LINE + '&n=1";\nGateway::verifySign($reply, $sign);\n', "verifySign", "RSA"),
    "use/cert_alone": ("KeyTest.php", '<?php\n$pem = "' + _PEM + '";\n$key = openssl_pkey_get_public($pem);\n', "$key", "RSA"),
    "use/cert_file": ("site.crt", _PEM + "\n", "BEGIN", "RSA"),
})


def files() -> dict[str, tuple[str, int, str]]:
    """path -> (text, line, family)"""
    out = {}
    for kind, cases in (("lowered", LOWERED), ("open", {4: OPEN}), ("twins", TWINS)):
        for point, named in cases.items():
            for name, (file, text, piece, family) in named.items():
                at = text.index(piece) + len(piece) - len(piece.lstrip("\n"))
                out[f"{kind}/{point}/{name}/{file}"] = (text, text.count("\n", 0, at) + 1, family)
    for file, (text, piece, family) in NUMBERS.items():
        out[f"numbers/5/{file.replace('.', '_')}/{file}"] = (text, text.count("\n", 0, text.index(piece)) + 1, family)
    return out


def tree() -> dict[str, str]:
    return {**{path: text for path, (text, *_) in files().items()}, "library/all.c": library()}


def write(root: Path, path: str, text: str) -> None:
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text, encoding="utf-8", newline="\n")


def rows_of(result: dict) -> dict[str, list[dict]]:
    by_path: dict[str, list[dict]] = {}
    for r in [*(r for rows in result["evidence"].values() for r in rows), *result["symmetric"]["places"]]:
        if r.get("algorithm"):
            by_path.setdefault(r.get("path"), []).append(r)
    return by_path


def answers(root: Path) -> dict:
    """The uses among the twins keep each family in use, so that what is lowered is a mention and not the last of its family."""
    from qrp_mcp.scan import scan_directory
    for path, text in tree().items():
        write(root, path, text)
    by_path = rows_of(scan_directory(root, symmetric=True))
    out: dict = {"said": {}, "rows": {}}
    for path, (_, line, family) in files().items():
        rows = by_path.get(path, [])
        here = {r["use"] for r in rows if r["line"] == line and r["algorithm"] == family}
        out["said"][path] = next((u for u in ("use", "not_established", "mention") if u in here), "none")
        out["rows"][path] = [[r["line"], r["algorithm"], r.get("evidence_kind"), r.get("not_a_use_rule"), r["use"], r["use_reason"]] for r in rows]
    return out


if __name__ == "__main__":
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        got = answers(Path(folder))
    if sys.argv[1:] == ["fixture"]:
        FIXTURE.write_text(json.dumps({"files": tree(), "rows": got["rows"]}, indent=1, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    else:
        for path, said in got["said"].items():
            right = said == path.split("/")[2] if path.startswith("twins") else said not in ("use", "none")
            if not right or "-a" in sys.argv:
                print("ok " if right else "NO ", path, said, got["rows"][path] if "-v" in sys.argv else "")
