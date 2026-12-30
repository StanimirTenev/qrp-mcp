"""W14: calls that stand in the code with the algorithm beside them, by the documentation of their libraries.

USES and TWINS: point of the task -> name -> (file, text, the line by a piece of it, family). A twin is not a use.
`python tests/_cases_w14.py` prints what this checkout answers; `... fixture` writes the Rust twin's fixture."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qrpscan" / "tests" / "fixtures" / "w14_plain.json"

RSA_PEM = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----"""

# point -> name -> (file, text, a piece of the line, family)
USES: dict[int, dict[str, tuple[str, str, str, str]]] = {1: {
    "rb_encode": ("a.rb", "require 'jwt'\n\ndef issue(payload, key)\n  JWT.encode(payload, key, 'RS256')\nend\n", "JWT.encode", "RSA"),
    "rb_encode_bare": ("a.rb", "require 'jwt'\n\ndef issue(payload, key)\n  JWT.encode payload, key, 'ES256'\nend\n", "JWT.encode", "ECDSA"),
    "rb_encode_header": ("a.rb", "require 'jwt'\ntoken = JWT.encode({ sub: id }, key, 'PS384', { kid: kid })\n", "JWT.encode", "RSA"),
    "rb_decode": ("a.rb", "require 'jwt'\n\ndef read(token, key)\n  JWT.decode(token, key, true, { algorithm: 'RS256' })\nend\n", "JWT.decode", "RSA"),
    "rb_decode_bare": ("a.rb", "require 'jwt'\nbody, = JWT.decode token, key, true, { algorithm: 'ES384' }\n", "JWT.decode", "ECDSA"),
    "rb_decode_list": ("a.rb", "require 'jwt'\nbody = JWT.decode(token, nil, true, algorithms: ['RS512'], jwks: keys)\n", "JWT.decode", "RSA"),
    "rb_decode_lines": ("a.rb", "require 'jwt'\nbody = JWT.decode(\n  token,\n  key,\n  true,\n  algorithm: 'RS256'\n)\n", "algorithm:", "RSA"),
    "js_literal": ("a.js", "const jwt = require('jsonwebtoken');\nconst t = jwt.sign({ sub }, key, { algorithm: 'RS256' });\n", "jwt.sign", "RSA"),
    "js_literal_full": ("a.ts", "import jwt from 'jsonwebtoken';\nexport const t = (u: User) => jwt.sign({ sub: u.id, role: 'a' }, key, { algorithm: 'ES256', expiresIn: '1h' });\n", "jwt.sign", "ECDSA"),
    "js_literal_lines": ("a.js", "const jwt = require('jsonwebtoken');\nfunction f(sub, key) {\n  return jwt.sign(\n    { sub },\n    key,\n    { algorithm: 'RS256' }\n  );\n}\n", "algorithm:", "RSA"),
    "js_literal_lines2": ("a.js", "const jwt = require('jsonwebtoken');\nfunction f(sub, key) {\n  return jwt.sign({ sub }, key, {\n    algorithm: 'PS256',\n    expiresIn: '5m',\n  });\n}\n", "algorithm:", "RSA"),
    "js_other_name": ("a.js", "import * as tokens from 'jsonwebtoken';\nexport const t = tokens.sign({ sub: 1 }, key, { algorithm: 'RS384' });\n", "tokens.sign", "RSA"),
    "js_named": ("a.js", "import { sign, verify } from 'jsonwebtoken';\nexport const t = sign({ sub: 1 }, key, { algorithm: 'RS384' });\n", "= sign(", "RSA"),
    "js_verify": ("a.js", "const jwt = require('jsonwebtoken');\nconst c = jwt.verify(token, key, { algorithms: ['RS256'] });\n", "jwt.verify", "RSA"),
    "jose_header": ("a.ts", "import { SignJWT } from 'jose';\nconst t = await new SignJWT({ sub }).setProtectedHeader({ alg: 'ES256' }).sign(key);\n", "SignJWT({", "ECDSA"),
    "jose_header_lines": ("a.ts", "import { SignJWT } from 'jose';\nconst t = await new SignJWT({ sub })\n  .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })\n  .setIssuedAt()\n  .sign(key);\n", "alg:", "RSA"),
    "jose_compact": ("a.js", "import * as jose from 'jose';\nconst t = await new jose.CompactSign(data)\n  .setProtectedHeader({ alg: 'PS256' })\n  .sign(key);\n", "alg:", "RSA"),
    "jose_encrypt": ("a.js", "import * as jose from 'jose';\nconst t = await new jose.EncryptJWT({ sub })\n  .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })\n  .encrypt(key);\n", "alg:", "RSA"),
    "jose_generate": ("a.js", "import { generateKeyPair } from 'jose';\nconst { privateKey } = await generateKeyPair('PS256');\n", "generateKeyPair('", "RSA"),
    "jose_import": ("a.js", "import { importPKCS8 } from 'jose';\nconst key = await importPKCS8(pem, 'RS256');\n", "importPKCS8(pem", "RSA"),
    "jose_verify": ("a.js", "import { jwtVerify } from 'jose';\nconst r = await jwtVerify(token, key, { algorithms: ['ES256'] });\n", "jwtVerify(t", "ECDSA"),
    "py_encode": ("a.py", "import jwt\n\ndef f(key):\n    return jwt.encode({'sub': '1'}, key, algorithm='RS256')\n", "jwt.encode", "RSA"),
    "py_encode_place": ("a.py", "import jwt\n\ndef f(key):\n    return jwt.encode({'sub': '1'}, key, 'ES256')\n", "jwt.encode", "ECDSA"),
    "py_encode_dict": ("a.py", "import jwt\n\ndef f(key):\n    return jwt.encode(dict(sub='1'), key, 'RS256', headers={'kid': 'a'})\n", "jwt.encode", "RSA"),
    "py_decode": ("a.py", "import jwt\n\ndef f(t, key):\n    return jwt.decode(t, key, algorithms=['RS256', 'ES256'])\n", "jwt.decode", "RSA"),
    "py_named": ("a.py", "from jwt import encode, decode\n\ndef f(key):\n    return encode({'sub': '1'}, key, 'RS256')\n", "return encode", "RSA"),
    "py_lines": ("a.py", "import jwt\n\ndef f(key):\n    return jwt.encode(\n        {'sub': '1'},\n        key,\n        'RS256',\n    )\n", "'RS256'", "RSA"),
    "pyjose_encode": ("a.py", "from jose import jwt\n\ndef f(key):\n    return jwt.encode({'sub': '1'}, key, algorithm='RS256')\n", "jwt.encode", "RSA"),
    "go_claims": ("a.go", 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc f(k any) (string, error) {\n\tt := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "a"})\n\treturn t.SignedString(k)\n}\n', "NewWithClaims", "RSA"),
    "go_new": ("a.go", 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc f() *jwt.Token {\n\treturn jwt.New(jwt.SigningMethodES256)\n}\n', "jwt.New", "ECDSA"),
    "go_get": ("a.go", 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc f() *jwt.Token {\n\treturn jwt.New(jwt.GetSigningMethod("RS256"))\n}\n', "jwt.New", "RSA"),
    "go_valid": ("a.go", 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc f(s string, kf jwt.Keyfunc) (*jwt.Token, error) {\n\treturn jwt.Parse(s, kf, jwt.WithValidMethods([]string{"RS256"}))\n}\n', "WithValidMethods", "RSA"),
    "go_lines": ("a.go", 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc f() *jwt.Token {\n\treturn jwt.NewWithClaims(\n\t\tjwt.SigningMethodPS256,\n\t\tjwt.MapClaims{},\n\t)\n}\n', "SigningMethodPS256", "RSA"),
    "java_auth0": ("A.java", 'import com.auth0.jwt.JWT;\nimport com.auth0.jwt.algorithms.Algorithm;\nclass A {\n  String f(RSAPublicKey p, RSAPrivateKey k) {\n    return JWT.create().withIssuer("a").sign(Algorithm.RSA256(p, k));\n  }\n}\n', "Algorithm.RSA256", "RSA"),
    "java_auth0_kt": ("A.kt", 'import com.auth0.jwt.JWT\nimport com.auth0.jwt.algorithms.Algorithm\nfun f(p: ECPublicKey, k: ECPrivateKey): String =\n  JWT.create().withIssuer("a").sign(Algorithm.ECDSA256(p, k))\n', "Algorithm.ECDSA256", "ECDSA"),
    "java_auth0_var": ("A.java", 'import com.auth0.jwt.algorithms.Algorithm;\nclass A {\n  void f(ECPublicKey p, ECPrivateKey k) {\n    Algorithm a = Algorithm.ECDSA384(p, k);\n    use(a);\n  }\n}\n', "Algorithm.ECDSA384", "ECDSA"),
    "jjwt_enum": ("A.java", 'import io.jsonwebtoken.Jwts;\nimport io.jsonwebtoken.SignatureAlgorithm;\nclass A {\n  String f(PrivateKey k) {\n    return Jwts.builder().setSubject("a").signWith(k, SignatureAlgorithm.RS256).compact();\n  }\n}\n', "signWith", "RSA"),
    "jjwt_old": ("A.java", 'import io.jsonwebtoken.*;\nclass A {\n  String f(PrivateKey k) {\n    return Jwts.builder().setSubject("a").signWith(SignatureAlgorithm.ES256, k).compact();\n  }\n}\n', "signWith", "ECDSA"),
    "jjwt_sig": ("A.java", 'import io.jsonwebtoken.Jwts;\nclass A {\n  String f(PrivateKey k) {\n    return Jwts.builder()\n        .subject("a")\n        .signWith(k, Jwts.SIG.RS256)\n        .compact();\n  }\n}\n', "signWith", "RSA"),
    "jjwt_pair": ("A.kt", 'import io.jsonwebtoken.Jwts\nval pair = Jwts.SIG.ES384.keyPair().build()\n', "Jwts.SIG", "ECDSA"),
    "jjwt_keys": ("A.java", 'import io.jsonwebtoken.SignatureAlgorithm;\nimport io.jsonwebtoken.security.Keys;\nclass A {\n  KeyPair p = Keys.keyPairFor(SignatureAlgorithm.PS512);\n}\n', "keyPairFor", "RSA"),
    "net_creds": ("A.cs", 'using Microsoft.IdentityModel.Tokens;\nclass A {\n  object F(RSA rsa) {\n    return new SigningCredentials(new RsaSecurityKey(rsa), SecurityAlgorithms.RsaSha256);\n  }\n}\n', "SigningCredentials(", "RSA"),
    "net_creds_ec": ("A.cs", 'using Microsoft.IdentityModel.Tokens;\nclass A {\n  void F(SecurityKey k) {\n    var c = new SigningCredentials(k, SecurityAlgorithms.EcdsaSha256);\n    Use(c);\n  }\n}\n', "SigningCredentials(", "ECDSA"),
    "net_creds_text": ("A.cs", 'using Microsoft.IdentityModel.Tokens;\nclass A {\n  void F(SecurityKey k) {\n    var c = new SigningCredentials(k, "RS256");\n    Use(c);\n  }\n}\n', "SigningCredentials(", "RSA"),
    "net_creds_lines": ("A.cs", 'using Microsoft.IdentityModel.Tokens;\nclass A {\n  void F(SecurityKey k) {\n    var d = new SecurityTokenDescriptor {\n      SigningCredentials = new SigningCredentials(\n        k,\n        SecurityAlgorithms.RsaSsaPssSha256)\n    };\n  }\n}\n', "RsaSsaPssSha256", "RSA"),
    "php_encode": ("a.php", "<?php\nuse Firebase\\JWT\\JWT;\n$t = JWT::encode($payload, $key, 'RS256');\n", "JWT::encode", "RSA"),
    "php_encode_array": ("a.php", "<?php\nuse Firebase\\JWT\\JWT;\nfunction f($key) {\n    return JWT::encode(['sub' => 1], $key, 'ES256', 'kid');\n}\n", "JWT::encode", "ECDSA"),
    "php_decode": ("a.php", "<?php\nuse Firebase\\JWT\\JWT;\nuse Firebase\\JWT\\Key;\n$c = JWT::decode($jwt, new Key($pub, 'RS256'));\n", "JWT::decode", "RSA"),
    "php_key": ("a.php", "<?php\nuse Firebase\\JWT\\{JWT, Key};\n$k = new Key($pub, 'RS256');\n$c = JWT::decode($jwt, $k);\n", "new Key", "RSA"),
    "go_alias": ("a.go", 'package a\n\nimport tok "github.com/golang-jwt/jwt/v4"\n\nfunc f() tok.ParserOption {\n\treturn tok.WithValidMethods([]string{"ES256"})\n}\n', "WithValidMethods", "ECDSA"),
    "authlib": ("a.py", "from authlib.jose import jwt\n\ndef f(key):\n    return jwt.encode({'alg': 'RS256'}, {'sub': '1'}, key)\n", "jwt.encode", "RSA"),
}, 2: {
    "cs_multiline": ("A.cs", f'class A {{\n  const string Pem = @"{RSA_PEM}";\n  void F(RSA r) {{\n    r.ImportFromPem(Pem);\n  }}\n}}\n', "r.ImportFromPem", "RSA"),
    "py_load": ("a.py", f"from cryptography.hazmat.primitives.serialization import load_pem_public_key\n\nPEM = b\"\"\"{RSA_PEM}\"\"\"\n\nkey = load_pem_public_key(PEM)\n", "key = load", "RSA"),
    "py_load_encode": ("a.py", f"from cryptography.hazmat.primitives import serialization\n\nPEM = \"\"\"{RSA_PEM}\"\"\"\n\ndef f():\n    return serialization.load_pem_public_key(PEM.encode())\n", "PEM.encode", "RSA"),
    "js_create": ("a.js", f"const crypto = require('crypto');\nconst PEM = `{RSA_PEM}`;\nconst key = crypto.createPublicKey(PEM);\n", "const key", "RSA"),
    "js_create_named": ("a.js", f"import {{ createPublicKey }} from 'node:crypto';\nconst PEM = `{RSA_PEM}`;\nconst key = createPublicKey({{ key: PEM, format: 'pem' }});\n", "const key", "RSA"),
    "go_decode": ("a.go", f'package a\n\nimport "encoding/pem"\n\nconst pub = `{RSA_PEM}`\n\nfunc f() *pem.Block {{\n\tb, _ := pem.Decode([]byte(pub))\n\treturn b\n}}\n', "pem.Decode", "RSA"),
    "rb_new": ("a.rb", f"require 'openssl'\nPEM = <<~KEY\n{RSA_PEM}\nKEY\nK = OpenSSL::PKey::RSA.new(PEM)\n", "K = Open", "RSA"),
    "php_get": ("a.php", f"<?php\n$pem = '{RSA_PEM}';\n$k = openssl_pkey_get_public($pem);\n", "$k =", "RSA"),
    "rs_from": ("a.rs", f'use rsa::{{RsaPublicKey, pkcs8::DecodePublicKey}};\n\nconst PEM: &str = "{RSA_PEM}";\n\nfn f() -> RsaPublicKey {{\n    RsaPublicKey::from_public_key_pem(PEM).unwrap()\n}}\n', "from_public_key_pem", "RSA"),
    "go_group": ("a.go", f'package a\n\nimport "encoding/pem"\n\nconst (\n\tname = "a"\n\tpub = `{RSA_PEM}`\n)\n\nfunc f() {{\n\tblock, _ := pem.Decode([]byte(pub))\n\t_ = block\n}}\n', "pem.Decode", "RSA"),
    "go_group_typed": ("a.go", f'package a\n\nimport "encoding/pem"\n\nvar (\n\tpub string = `{RSA_PEM}`\n)\n\nfunc f() {{\n\tblock, _ := pem.Decode([]byte(pub))\n\t_ = block\n}}\n', "pem.Decode", "RSA"),
}, 3: {
    "size": ("A.cs", "using R = System.Security.Cryptography.RSACryptoServiceProvider;\nclass A {\n  void F() {\n    var r = new R(1024);\n    r.ExportParameters(false);\n  }\n}\n", "new R", "RSA"),
    "create": ("A.cs", "using R = System.Security.Cryptography.RSA;\nclass A {\n  void F() {\n    using var r = R.Create();\n  }\n}\n", "R.Create", "RSA"),
    "create_size": ("A.cs", "using Alg = System.Security.Cryptography.RSA;\nclass A {\n  void F() {\n    var r = Alg.Create(2048);\n  }\n}\n", "Alg.Create", "RSA"),
    "ecdsa": ("A.cs", "using Signer = System.Security.Cryptography.ECDsa;\nclass A {\n  object F() => Signer.Create();\n}\n", "Signer.Create", "ECDSA"),
    "ecdh": ("A.cs", "global using Agree = System.Security.Cryptography.ECDiffieHellmanCng;\nclass A {\n  object F() => new Agree();\n}\n", "new Agree", "ECDH"),
    "dsa": ("A.cs", "using D = global::System.Security.Cryptography.DSACryptoServiceProvider;\nclass A {\n  object F() {\n    return new D(1024);\n  }\n}\n", "new D", "DSA"),
}, 4: {
    "kt_x448_gen": ("A.kt", "import org.bouncycastle.crypto.generators.X448KeyPairGenerator\nfun f() {\n    val g = X448KeyPairGenerator()\n    g.init(p)\n}\n", "= X448", "X448"),
    "kt_x25519_agree": ("A.kt", "import org.bouncycastle.crypto.agreement.X25519Agreement\nfun f() {\n    val a = X25519Agreement()\n    a.init(p)\n}\n", "= X25519", "X25519"),
    "kt_rsa_gen": ("A.kt", "import org.bouncycastle.crypto.generators.RSAKeyPairGenerator\nfun f() {\n    val g = RSAKeyPairGenerator()\n    g.init(p)\n}\n", "= RSA", "RSA"),
    "kt_rsa_apply": ("A.kt", "import org.bouncycastle.crypto.generators.*\nfun f() = RSAKeyPairGenerator().apply { init(p) }.generateKeyPair()\n", "= RSA", "RSA"),
    "kt_ed": ("A.kt", "import org.bouncycastle.crypto.signers.Ed25519Signer\nfun f(m: ByteArray) {\n    val s = Ed25519Signer()\n    s.init(true, k)\n}\n", "= Ed25519", "Ed25519"),
    "kt_ecdsa": ("A.kt", "import org.bouncycastle.crypto.signers.ECDSASigner\nfun f() {\n    val s = ECDSASigner(HMacDSAKCalculator(d))\n}\n", "= ECDSA", "ECDSA"),
    "kt_ecdh": ("A.kt", "import org.bouncycastle.crypto.agreement.ECDHBasicAgreement\nfun f(): Any {\n    return ECDHBasicAgreement()\n}\n", "return ECDH", "ECDH"),
    "java_named": ("A.java", 'import org.bouncycastle.jce.ECNamedCurveTable;\nclass A {\n  void f() {\n    var s = ECNamedCurveTable.getParameterSpec("secp384r1");\n    g.initialize(s);\n  }\n}\n', "getParameterSpec", "EC"),
    "java_named_sec": ("A.java", 'import org.bouncycastle.jce.ECNamedCurveTable;\nimport org.bouncycastle.jce.spec.ECParameterSpec;\nclass A {\n  private static final ECParameterSpec S = ECNamedCurveTable.getParameterSpec("P-256");\n}\n', "getParameterSpec", "EC"),
    "kt_named": ("A.kt", 'import org.bouncycastle.jce.ECNamedCurveTable\nval s = ECNamedCurveTable.getParameterSpec("secp384r1")\n', "getParameterSpec", "EC"),
    "java_custom": ("A.java", 'import org.bouncycastle.crypto.ec.CustomNamedCurves;\nclass A {\n  X9ECParameters p = CustomNamedCurves.getByName("secp256r1");\n}\n', "CustomNamedCurves.g", "EC"),
    "kt_custom": ("A.kt", 'import org.bouncycastle.crypto.ec.CustomNamedCurves\nfun f() = CustomNamedCurves.getByName("secp256k1")\n', "CustomNamedCurves.g", "ECDSA"),
    "java_table": ("A.java", 'import org.bouncycastle.asn1.x9.ECNamedCurveTable;\nclass A {\n  void f() {\n    X9ECParameters p = ECNamedCurveTable.getByName("secp521r1");\n  }\n}\n', "getByName", "EC"),
    "psa_set": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;\n  psa_set_key_algorithm(&a, PSA_ALG_ECDSA(PSA_ALG_SHA_256));\n}\n", "psa_set_key_algorithm", "ECDSA"),
    "psa_set_rsa": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_set_key_algorithm(&a, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256));\n}\n", "psa_set_key_algorithm", "RSA"),
    "psa_set_any": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_set_key_algorithm(&a, PSA_ALG_ECDSA_ANY);\n}\n", "psa_set_key_algorithm", "ECDSA"),
    "psa_ecdh": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);\n}\n", "psa_set_key_algorithm", "ECDH"),
    "psa_type": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_set_key_type(&a, PSA_KEY_TYPE_RSA_KEY_PAIR);\n  psa_generate_key(&a, &id);\n}\n", "psa_set_key_type", "RSA"),
    "psa_type_ec": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));\n  psa_generate_key(&a, &id);\n}\n", "psa_set_key_type", "EC"),
    "psa_sha1": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_hash_compute(PSA_ALG_SHA_1, m, n, out, 20, &len);\n}\n", "psa_hash_compute", "SHA1"),
    "psa_md5": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_status_t s = psa_hash_setup(&op, PSA_ALG_MD5);\n}\n", "psa_hash_setup", "MD5"),
    "psa_sign": ("a.c", "#include <psa/crypto.h>\nint f(void) {\n  return psa_sign_hash(id, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256), h, 32, s, n, &len);\n}\n", "psa_sign_hash", "RSA"),
    "psa_agree": ("a.c", "#include <psa/crypto.h>\nint f(void) {\n  return psa_raw_key_agreement(PSA_ALG_ECDH, id, p, n, o, m, &len);\n}\n", "psa_raw_key", "ECDH"),
}, 5: {
    "hpke_kem": ("a.go", 'package a\n\nimport "crypto/hpke"\n\nfunc f() (hpke.PrivateKey, error) {\n\treturn hpke.MLKEM768X25519().GenerateKey()\n}\n', "hpke.MLKEM768X25519", "ML-KEM"),
    "hpke_kem_x": ("a.go", 'package a\n\nimport "crypto/hpke"\n\nfunc f() (hpke.PrivateKey, error) {\n\treturn hpke.MLKEM768X25519().GenerateKey()\n}\n', "hpke.MLKEM768X25519", "X25519"),
    "hpke_plain": ("a.go", 'package a\n\nimport "crypto/hpke"\n\nfunc f() {\n\tk := hpke.MLKEM1024()\n\tsk, _ := k.GenerateKey()\n\t_ = sk\n}\n', "hpke.MLKEM1024", "ML-KEM"),
    "hpke_p256": ("a.go", 'package a\n\nimport "crypto/hpke"\n\nfunc f() {\n\tsk, _ := hpke.MLKEM768P256().GenerateKey()\n\t_ = sk\n}\n', "hpke.MLKEM768P256", "ML-KEM"),
    "circl_hybrid": ("a.go", 'package a\n\nimport "github.com/cloudflare/circl/kem/hybrid"\n\nfunc f() {\n\tpk, sk, err := hybrid.X25519MLKEM768().GenerateKeyPair()\n\t_, _, _ = pk, sk, err\n}\n', "hybrid.X25519", "ML-KEM"),
    "circl_hybrid_var": ("a.go", 'package a\n\nimport "github.com/cloudflare/circl/kem/hybrid"\n\nfunc f() {\n\ts := hybrid.Kyber768X25519()\n\tpk, sk, err := s.GenerateKeyPair()\n\t_, _, _ = pk, sk, err\n}\n', "hybrid.Kyber", "Kyber"),
    "circl_schemes": ("a.go", 'package a\n\nimport "github.com/cloudflare/circl/kem/schemes"\n\nfunc f() {\n\ts := schemes.ByName("X25519MLKEM768")\n\tpk, sk, err := s.GenerateKeyPair()\n\t_, _, _ = pk, sk, err\n}\n', "ByName", "ML-KEM"),
    "circl_schemes_one": ("a.go", 'package a\n\nimport "github.com/cloudflare/circl/kem/schemes"\n\nfunc f() {\n\tpk, _, _ := schemes.ByName("ML-KEM-768").GenerateKeyPair()\n\t_ = pk\n}\n', "ByName", "ML-KEM"),
    "circl_sign": ("a.go", 'package a\n\nimport "github.com/cloudflare/circl/sign/schemes"\n\nfunc f() {\n\ts := schemes.ByName("ML-DSA-65")\n\tpk, _, _ := s.GenerateKey()\n\t_ = pk\n}\n', "ByName", "ML-DSA"),
}, 6: {
    "java_template": ("A.java", 'import com.google.crypto.tink.KeyTemplates;\nimport com.google.crypto.tink.KeysetHandle;\nclass A {\n  void f() throws Exception {\n    KeysetHandle h = KeysetHandle.generateNew(KeyTemplates.get("ECDSA_P256"));\n  }\n}\n', "generateNew", "ECDSA"),
    "java_ed": ("A.java", 'import com.google.crypto.tink.*;\nclass A {\n  KeysetHandle f() throws Exception {\n    return KeysetHandle.generateNew(KeyTemplates.get("ED25519"));\n  }\n}\n', "generateNew", "Ed25519"),
    "java_params": ("A.java", 'import com.google.crypto.tink.KeysetHandle;\nimport com.google.crypto.tink.signature.PredefinedSignatureParameters;\nclass A {\n  void f() throws Exception {\n    KeysetHandle h = KeysetHandle.generateNew(PredefinedSignatureParameters.ECDSA_P256);\n  }\n}\n', "generateNew", "ECDSA"),
    "java_rsa": ("A.java", 'import com.google.crypto.tink.KeysetHandle;\nimport com.google.crypto.tink.signature.PredefinedSignatureParameters;\nclass A {\n  void f() throws Exception {\n    KeysetHandle h = KeysetHandle.generateNew(\n        PredefinedSignatureParameters.RSA_SSA_PKCS1_3072_SHA256_F4);\n  }\n}\n', "RSA_SSA_PKCS1", "RSA"),
    "java_old": ("A.java", 'import com.google.crypto.tink.KeysetHandle;\nimport com.google.crypto.tink.signature.SignatureKeyTemplates;\nclass A {\n  void f() throws Exception {\n    KeysetHandle h = KeysetHandle.generateNew(SignatureKeyTemplates.ECDSA_P384);\n  }\n}\n', "generateNew", "ECDSA"),
    "kt_template": ("A.kt", 'import com.google.crypto.tink.KeyTemplates\nimport com.google.crypto.tink.KeysetHandle\nval h = KeysetHandle.generateNew(KeyTemplates.get("RSA_SSA_PSS_3072_SHA256_F4"))\n', "generateNew", "RSA"),
    "go_sign": ("a.go", 'package a\n\nimport (\n\t"github.com/tink-crypto/tink-go/v2/keyset"\n\t"github.com/tink-crypto/tink-go/v2/signature"\n)\n\nfunc f() (*keyset.Handle, error) {\n\treturn keyset.NewHandle(signature.ECDSAP256KeyTemplate())\n}\n', "NewHandle", "ECDSA"),
    "go_ed": ("a.go", 'package a\n\nimport (\n\t"github.com/google/tink/go/keyset"\n\t"github.com/google/tink/go/signature"\n)\n\nfunc f() {\n\tkh, err := keyset.NewHandle(signature.ED25519KeyTemplate())\n\t_, _ = kh, err\n}\n', "NewHandle", "Ed25519"),
    "go_rsa": ("a.go", 'package a\n\nimport (\n\t"github.com/tink-crypto/tink-go/v2/keyset"\n\t"github.com/tink-crypto/tink-go/v2/signature"\n)\n\nfunc f() {\n\tkh, err := keyset.NewHandle(signature.RSA_SSA_PKCS1_3072_SHA256_F4_Key_Template())\n\t_, _ = kh, err\n}\n', "NewHandle", "RSA"),
    "py_sign": ("a.py", "import tink\nfrom tink import signature\n\nsignature.register()\nh = tink.new_keyset_handle(signature.signature_key_templates.ECDSA_P256)\n", "new_keyset_handle", "ECDSA"),
    "py_ed": ("a.py", "import tink\nfrom tink import signature\n\ndef f():\n    return tink.new_keyset_handle(signature.signature_key_templates.ED25519)\n", "new_keyset_handle", "Ed25519"),
    "py_rsa": ("a.py", "import tink\nfrom tink.signature import signature_key_templates as t\n\nh = tink.new_keyset_handle(t.RSA_SSA_PSS_3072_SHA256_SHA256_32_F4)\n", "new_keyset_handle", "RSA"),
}, 7: {
    "req_sign": ("a.js", "const { createSign: sign } = require('crypto');\nconst s = sign('RSA-SHA256').update(m).sign(key);\n", "= sign(", "RSA"),
    "imp_pair": ("a.js", "import { generateKeyPairSync as gen } from 'node:crypto';\nconst { privateKey } = gen('rsa', { modulusLength: 2048 });\n", "= gen(", "RSA"),
    "imp_pair_ec": ("a.ts", "import { generateKeyPairSync as gen } from 'crypto';\nexport const pair = gen('ec', { namedCurve: 'P-256' });\n", "= gen(", "EC"),
    "imp_pair_ed": ("a.ts", "import { generateKeyPairSync as gen, randomBytes } from 'crypto';\nexport const pair = gen('ed25519');\n", "= gen(", "Ed25519"),
    "req_hash": ("a.js", "const { createHash: h } = require('node:crypto');\nmodule.exports = (m) => h('md5').update(m).digest('hex');\n", "=> h(", "MD5"),
    "imp_ecdh": ("a.js", "import { createECDH as agree } from 'crypto';\nconst a = agree('secp256k1');\n", "= agree(", "ECDH"),
    "imp_dh": ("a.js", "import { createDiffieHellman as mk } from 'crypto';\nconst a = mk(2048);\n", "= mk(", "DH"),
    "imp_verify": ("a.js", "import { createVerify as check } from 'crypto';\nexport function f(m, s, k) {\n  return check('RSA-SHA1').update(m).verify(k, s);\n}\n", "return check(", "RSA"),
    "imp_enc": ("a.js", "import { publicEncrypt as wrap } from 'crypto';\nexport const f = (k, m) => wrap(k, m);\n", "=> wrap(", "RSA"),
    "ns_other": ("a.js", "import * as nc from 'node:crypto';\nconst { privateKey } = nc.generateKeyPairSync('rsa', { modulusLength: 2048 });\n", "nc.gen", "RSA"),
}, 8: {
    "go_gen": ("a.go", 'package a\n\nimport "crypto/rsa"\n\nfunc f() {\n\tk, err := rsa.\n\t\tGenerateKey(rand.Reader, 2048)\n\t_, _ = k, err\n}\n', "GenerateKey", "RSA"),
    "go_ecdsa": ("a.go", 'package a\n\nimport "crypto/ecdsa"\n\nfunc f() {\n\tr, s, err := ecdsa.\n\t\tSign(rand.Reader, k, h)\n\t_, _, _ = r, s, err\n}\n', "Sign(", "ECDSA"),
    "go_md5": ("a.go", 'package a\n\nimport "crypto/md5"\n\nfunc f(b []byte) [16]byte {\n\treturn md5.\n\t\tSum(b)\n}\n', "return md5", "MD5"),
    "go_ed": ("a.go", 'package a\n\nimport "crypto/ed25519"\n\nfunc f() {\n\tp, k, err := ed25519.\n\t\tGenerateKey(nil)\n\t_, _, _ = p, k, err\n}\n', "GenerateKey", "Ed25519"),
    "c_two": ("a.c", "#include <openssl/rsa.h>\nvoid f(void) {\n  RSA_generate_key_ex\n    (rsa, 2048, e, NULL);\n}\n", "RSA_generate_key_ex", "RSA"),
    "java_two": ("A.java", 'class A {\n  void f() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance\n        ("RSA");\n  }\n}\n', '("RSA")', "RSA"),
    "js_two": ("a.js", "const crypto = require('crypto');\nconst p = crypto\n  .generateKeyPairSync\n  ('rsa', { modulusLength: 2048 });\n", "('rsa'", "RSA"),
    "cs_two": ("A.cs", "using System.Security.Cryptography;\nclass A {\n  void F() {\n    var r = RSA.Create\n      (2048);\n  }\n}\n", "RSA.Create", "RSA"),
    "php_two": ("a.php", "<?php\n$h = hash\n  ('md5', $m);\n", "('md5'", "MD5"),
}, 9: {
    "c_id_macro": ("a.c", "#include <openssl/evp.h>\n#define KEY_KIND EVP_PKEY_RSA\nvoid f(void) {\n  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(KEY_KIND, NULL);\n}\n", "new_id(", "RSA"),
    "c_id_local": ("a.c", "#include <openssl/evp.h>\nvoid f(void) {\n  int kind = EVP_PKEY_X25519;\n  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(kind, NULL);\n}\n", "new_id(", "X25519"),
    "c_id_const": ("a.c", "#include <openssl/evp.h>\nstatic const int kind = EVP_PKEY_ED25519;\nvoid f(void) {\n  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(kind, NULL);\n}\n", "new_id(", "Ed25519"),
    "c_groups_array": ("a.c", "#include <openssl/ssl.h>\nvoid f(SSL_CTX *ctx) {\n  const uint16_t groups[] = { SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519 };\n  SSL_CTX_set1_group_ids(ctx, groups, 2);\n}\n", "set1_group_ids", "ML-KEM"),
    "c_groups_static": ("a.c", "#include <openssl/ssl.h>\nstatic const uint16_t kGroups[] = {\n    SSL_GROUP_X25519_MLKEM768,\n};\nvoid f(SSL_CTX *ctx) {\n  SSL_CTX_set1_group_ids(ctx, kGroups, 1);\n}\n", "set1_group_ids", "ML-KEM"),
    "c_wolf_macro": ("a.c", '#include <wolfssl/ssl.h>\n#define GROUPS "X25519MLKEM768"\nvoid f(WOLFSSL_CTX *ctx) {\n  wolfSSL_CTX_set1_groups_list(ctx, GROUPS);\n}\n', "groups_list(ctx", "ML-KEM"),
    "c_wolf_local": ("a.c", '#include <wolfssl/ssl.h>\nvoid f(WOLFSSL_CTX *ctx) {\n  char groups[] = "X25519MLKEM768:P-256";\n  wolfSSL_CTX_set1_groups_list(ctx, groups);\n}\n', "groups_list(ctx", "ML-KEM"),
    "java_named": ("A.java", 'import java.security.spec.NamedParameterSpec;\nclass A {\n  static final String CURVE = "X25519";\n  void f() throws Exception {\n    g.initialize(new NamedParameterSpec(CURVE));\n  }\n}\n', "NamedParameterSpec(C", "X25519"),
    "java_named_local": ("A.java", 'import java.security.spec.NamedParameterSpec;\nclass A {\n  void f() throws Exception {\n    String curve = "Ed448";\n    var s = new NamedParameterSpec(curve);\n    g.initialize(s);\n  }\n}\n', "NamedParameterSpec(c", "Ed448"),
    "py_curve_const": ("a.py", "from cryptography.hazmat.primitives.asymmetric import ec\n\nCURVE = ec.SECP384R1()\n\ndef f():\n    return ec.generate_private_key(CURVE)\n", "generate_private_key", "EC"),
    "py_curve_default": ("a.py", "from cryptography.hazmat.primitives.asymmetric import ec\n\ndef f(curve=ec.SECP256R1()):\n    return ec.generate_private_key(curve)\n", "generate_private_key", "EC"),
    "py_curve_local": ("a.py", "from cryptography.hazmat.primitives.asymmetric import ec\n\ndef f():\n    curve = ec.SECP256K1()\n    return ec.generate_private_key(curve, None)\n", "generate_private_key", "EC"),
}}

TWINS: dict[int, dict[str, tuple[str, str, str, str]]] = {1: {
    "rb_other": ("a.rb", "require 'jwt'\nTokens.describe(payload, key, 'RS256')\n", "RS256", "RSA"),
    "rb_own": ("a.rb", "module JWTish\n  def self.encode(a, b, c); end\nend\nJWTish.encode(payload, key, 'RS256')\n", "'RS256'", "RSA"),
    "rb_compare": ("a.rb", "require 'jwt'\nraise 'no' if alg == 'RS256'\n", "RS256", "RSA"),
    "rb_text": ("a.rb", "require 'jwt'\nJWT.decode(token, key, true, { algorithm: 'HS256', sub: 'RSA user' })\n", "RSA user", "RSA"),
    "js_payload": ("a.js", "const jwt = require('jsonwebtoken');\nconst t = jwt.sign({ note: 'RS256' }, secret, { algorithm: 'HS256' });\n", "RS256", "RSA"),
    "js_own": ("a.js", "import { sign } from './paint';\nexport const t = sign({ sub: 1 }, key, { shape: 'RS384' });\n", "RS384", "RSA"),
    "js_decode": ("a.js", "const jwt = require('jsonwebtoken');\nconst h = jwt.decode(token, { complete: true });\nif (h.header.alg !== 'RS256') throw new Error('x');\n", "RS256", "RSA"),
    "jose_type": ("a.ts", "import type { JWTHeaderParameters } from 'jose';\nexport type H = { alg: 'RS256' };\n", "RS256", "RSA"),
    "js_own_name": ("a.js", "const crypto = require('crypto');\nconst rsaLabel = 'session';\nconst s = crypto.createSign(rsaLabel);\n", "createSign", "RSA"),
    "rb_own_name": ("a.rb", "require 'jwt'\nJWT.encode(payload, key, rsa_alg)\n", "JWT.encode", "RSA"),
    "py_payload": ("a.py", "import jwt\n\ndef f(key):\n    return jwt.encode({'wants': 'RS256'}, key, algorithm='HS256')\n", "RS256", "RSA"),
    "py_header": ("a.py", "import jwt\n\ndef f(t):\n    return jwt.get_unverified_header(t)['alg'] == 'RS256'\n", "RS256", "RSA"),
    "go_type": ("a.go", 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc f(t *jwt.Token) bool {\n\t_, ok := t.Method.(*jwt.SigningMethodRSA)\n\treturn ok\n}\n', "SigningMethodRSA", "RSA"),
    "go_compare": ("a.go", 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nfunc f(t *jwt.Token) bool {\n\treturn t.Method == jwt.SigningMethodRS256\n}\n', "SigningMethodRS256", "RSA"),
    "jjwt_compare": ("A.java", 'import io.jsonwebtoken.SignatureAlgorithm;\nclass A {\n  boolean f(SignatureAlgorithm a) {\n    return a == SignatureAlgorithm.RS256;\n  }\n}\n', "RS256", "RSA"),
    "jjwt_name": ("A.java", 'import io.jsonwebtoken.SignatureAlgorithm;\nclass A {\n  String f() {\n    return SignatureAlgorithm.RS256.getDescription();\n  }\n}\n', "RS256", "RSA"),
    "own_algorithm": ("A.java", 'class A {\n  Object f() {\n    return Algorithm.RSA256(1, 2);\n  }\n}\n', "RSA256", "RSA"),
    "net_compare": ("A.cs", 'using Microsoft.IdentityModel.Tokens;\nclass A {\n  bool F(string a) {\n    return a == SecurityAlgorithms.RsaSha256;\n  }\n}\n', "RsaSha256", "RSA"),
    "net_list": ("A.cs", 'using Microsoft.IdentityModel.Tokens;\nclass A {\n  static readonly string[] Known = { SecurityAlgorithms.RsaSha256 };\n}\n', "RsaSha256", "RSA"),
    "php_own": ("a.php", "<?php\n$k = new Key($room, 'RS256');\n", "RS256", "RSA"),
    "php_compare": ("a.php", "<?php\nuse Firebase\\JWT\\JWT;\nif ($alg === 'RS256') { echo 'a'; }\n", "RS256", "RSA"),
}, 2: {
    "py_no_loader": ("a.py", f"PEM = b\"\"\"{RSA_PEM}\"\"\"\n", "-----BEGIN", "RSA"),
    "py_other_loaded": ("a.py", f"from cryptography.hazmat.primitives.serialization import load_pem_public_key\n\nPEM = b\"\"\"{RSA_PEM}\"\"\"\n\ndef f(data):\n    print(PEM)\n    return load_pem_public_key(data)\n", "-----BEGIN", "RSA"),
    "js_printed": ("a.js", f"const crypto = require('crypto');\nconst PEM = `{RSA_PEM}`;\nconsole.log(PEM);\n", "-----BEGIN", "RSA"),
    "go_compared": ("a.go", f'package a\n\nimport "encoding/pem"\n\nconst pub = `{RSA_PEM}`\n\nfunc f(s string) bool {{\n\treturn s == pub\n}}\n', "-----BEGIN", "RSA"),
    "js_shadow": ("a.js", f"import {{ createPublicKey }} from 'node:crypto';\nconst PEM = `{RSA_PEM}`;\nexport function f(PEM) {{\n  return createPublicKey(PEM);\n}}\n", "-----BEGIN", "RSA"),
    "go_group": ("a.go", f'package a\n\nconst (\n\tname = "a"\n\tpub = `{RSA_PEM}`\n)\n\nfunc f() string {{\n\treturn name + pub\n}}\n', "-----BEGIN", "RSA"),
    "go_assigned": ("a.go", f'package a\n\nimport "encoding/pem"\n\nfunc f(pub string) {{\n\tpem.Decode([]byte(pub))\n\tpub = `{RSA_PEM}`\n}}\n', "-----BEGIN", "RSA"),
    "js_own_loader": ("a.js", f"const PEM = `{RSA_PEM}`;\nshow(PEM);\n", "-----BEGIN", "RSA"),
}, 3: {
    "alias_line": ("A.cs", "using R = System.Security.Cryptography.RSACryptoServiceProvider;\nclass A {\n  void F() {\n  }\n}\n", "using R", "RSA"),
    "own_class": ("A.cs", "using R = My.Project.RSACounter;\nclass A {\n  void F() {\n    var r = new R(1024);\n  }\n}\n", "new R", "RSA"),
    "own_namespace": ("A.cs", "using R = My.Security.Cryptography.RSA;\nclass A {\n  void F() {\n    var r = R.Create();\n  }\n}\n", "R.Create", "RSA"),
    "parameters": ("A.cs", "using P = System.Security.Cryptography.RSAParameters;\nclass A {\n  void F() {\n    var r = new P();\n  }\n}\n", "new P", "RSA"),
    "type_only": ("A.cs", "using R = System.Security.Cryptography.RSA;\nclass A {\n  void F(R r) {\n    var s = r.ToString();\n  }\n}\n", "void F", "RSA"),
    "member": ("A.cs", "using R = System.Security.Cryptography.RSA;\nclass A {\n  void F(Shop s) {\n    s.R.Create();\n  }\n}\n", "s.R.Create", "RSA"),
}, 4: {
    "kt_own_class": ("A.kt", "class RSAKeyPairGenerator\nfun f() {\n    val g = RSAKeyPairGenerator()\n}\n", "val g", "RSA"),
    "kt_import": ("A.kt", "import org.bouncycastle.crypto.generators.X448KeyPairGenerator\nfun f() {}\n", "import", "X448"),
    "kt_class_ref": ("A.kt", "import org.bouncycastle.crypto.generators.X448KeyPairGenerator\nval names = listOf(X448KeyPairGenerator::class.java.name)\n", "names", "X448"),
    "kt_params": ("A.kt", "import org.bouncycastle.crypto.params.RSAKeyParameters\nfun f(k: RSAKeyParameters) = k.modulus\n", "fun f", "RSA"),
    "java_names": ("A.java", 'import org.bouncycastle.jce.ECNamedCurveTable;\nclass A {\n  boolean f(String s) {\n    return "secp384r1".equals(s);\n  }\n}\n', "equals", "EC"),
    "java_own_table": ("A.java", 'class A {\n  Object f() {\n    return CustomNamedCurves.getByName("secp256r1");\n  }\n}\n', "getByName", "EC"),
    "psa_is": ("a.c", "#include <psa/crypto.h>\nint f(psa_algorithm_t alg) {\n  return PSA_ALG_IS_ECDSA(alg);\n}\n", "PSA_ALG_IS_ECDSA", "ECDSA"),
    "psa_case": ("a.c", '#include <psa/crypto.h>\nconst char *f(psa_algorithm_t alg) {\n  switch (alg) {\n    case PSA_ALG_SHA_1: return "x";\n  }\n  return 0;\n}\n', "case", "SHA1"),
    "psa_compare": ("a.c", "#include <psa/crypto.h>\nint f(void) {\n  return psa_get_key_algorithm(&a) == PSA_ALG_ECDH;\n}\n", "PSA_ALG_ECDH", "ECDH"),
    "psa_size": ("a.c", "#include <psa/crypto.h>\nunsigned char b[PSA_HASH_LENGTH(PSA_ALG_SHA_1)];\n", "PSA_ALG_SHA_1", "SHA1"),
    "psa_own": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_note(PSA_ALG_ECDSA_ANY);\n}\n", "psa_note", "ECDSA"),
    "kt_function": ("A.kt", "import org.bouncycastle.crypto.generators.*\nfun RSAKeyPairGenerator(): Any = other()\nfun f() {\n    val g = RSAKeyPairGenerator()\n}\n", "val g", "RSA"),
    "psa_usage": ("a.c", "#include <psa/crypto.h>\nvoid f(void) {\n  psa_set_key_algorithm(&a, table[PSA_ALG_ECDH == alg]);\n}\n", "PSA_ALG_ECDH", "ECDH"),
}, 5: {
    "own_schemes": ("a.go", 'package a\n\nimport "example.com/shop/schemes"\n\nfunc f() {\n\ts := schemes.ByName("X25519MLKEM768")\n\t_ = s\n}\n', "ByName", "ML-KEM"),
    "circl_names": ("a.go", 'package a\n\nimport "github.com/cloudflare/circl/kem/schemes"\n\nfunc f() string {\n\treturn schemes.ByName("X25519MLKEM768").Name()\n}\n', "ByName", "ML-KEM"),
    "circl_sizes": ("a.go", 'package a\n\nimport "github.com/cloudflare/circl/kem/hybrid"\n\nfunc f() int {\n\treturn hybrid.X25519MLKEM768().PublicKeySize()\n}\n', "hybrid.X25519", "ML-KEM"),
    "hpke_x25519_is_no_ecdh": ("a.go", 'package a\n\nimport (\n\t"crypto/ecdh"\n\t"crypto/hpke"\n)\n\nfunc f() {\n\tk, _ := hpke.DHKEM(ecdh.X25519()).GenerateKey()\n\t_ = k\n}\n', "DHKEM", "ECDH"),
    "hpke_id": ("a.go", 'package a\n\nimport "crypto/hpke"\n\nfunc f() uint16 {\n\treturn hpke.MLKEM768X25519().ID()\n}\n', "hpke.MLKEM", "ML-KEM"),
}, 6: {
    "java_get": ("A.java", 'import com.google.crypto.tink.KeyTemplates;\nclass A {\n  static final String NAME = "ECDSA_P256";\n}\n', "NAME", "ECDSA"),
    "java_own_name": ("A.java", 'import com.google.crypto.tink.KeysetHandle;\nclass A {\n  void f() throws Exception {\n    KeysetHandle h = KeysetHandle.generateNew(rsaParams);\n  }\n}\n', "generateNew", "RSA"),
    "java_own": ("A.java", 'class A {\n  void f() {\n    KeysetHandle h = KeysetHandle.generateNew(MyTemplates.ECDSA_P256);\n  }\n}\n', "generateNew", "ECDSA"),
    "go_own": ("a.go", 'package a\n\nimport "example.com/shop/keyset"\n\nfunc f() {\n\tkeyset.NewHandle(ECDSAP256KeyTemplate())\n}\n', "NewHandle", "ECDSA"),
    "go_template": ("a.go", 'package a\n\nimport "github.com/tink-crypto/tink-go/v2/signature"\n\nfunc f() string {\n\treturn signature.ECDSAP256KeyTemplate().TypeUrl\n}\n', "TypeUrl", "ECDSA"),
    "py_name": ("a.py", "from tink import signature\n\nprint(signature.signature_key_templates.ECDSA_P256)\n", "print", "ECDSA"),
}, 7: {
    "own_module": ("a.js", "import { generateKeyPairSync as gen } from './people';\nconst a = gen('rsa');\n", "gen('", "RSA"),
    "shadow_verify": ("a.js", "import { createVerify as check } from 'crypto';\nexport function f(check) {\n  return check('RSA-SHA1');\n}\n", "return check", "RSA"),
    "method": ("a.js", "import { createSign as sign } from 'crypto';\nexport const f = (doc) => doc.sign('RSA-SHA256');\n", "doc.sign", "RSA"),
    "random": ("a.js", "import { randomBytes as gen } from 'crypto';\nexport const f = () => gen('rsa');\n", "gen('", "RSA"),
}, 8: {
    "go_field": ("a.go", 'package a\n\nimport "example.com/shop/rsa"\n\nfunc f() {\n\trsa.\n\t\tDescribe("RSA")\n}\n', "Describe", "RSA"),
    "go_text": ("a.go", 'package a\n\nfunc f(s Shop) {\n\ts.rsa.\n\t\tPrint("a")\n}\n', "Print", "RSA"),
    "java_text": ("A.java", 'class A {\n  void f() {\n    label.setText\n        ("RSA");\n  }\n}\n', '("RSA")', "RSA"),
    "c_prototype": ("a.c", "int RSA_generate_key_ex\n    (RSA *rsa, int bits, BIGNUM *e, BN_GENCB *cb);\n", "RSA_generate_key_ex", "RSA"),
}, 9: {
    "c_not_given": ("a.c", "#include <openssl/evp.h>\n#define KEY_KIND EVP_PKEY_RSA\nint f(int k) {\n  return k == KEY_KIND;\n}\n", "k == KEY", "RSA"),
    "c_shadow": ("a.c", "#include <openssl/evp.h>\nvoid g(void) {\n  int kind = EVP_PKEY_X25519;\n  show(kind);\n}\nvoid f(int kind) {\n  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(kind, NULL);\n}\n", "new_id(", "X25519"),
    "c_twice": ("a.c", "#include <openssl/evp.h>\nvoid f(int ed) {\n  int kind = EVP_PKEY_X25519;\n  if (ed) kind = other;\n  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(kind, NULL);\n}\n", "new_id(", "X25519"),
    "c_array_sizes": ("a.c", "#include <openssl/ssl.h>\nvoid f(SSL_CTX *ctx, uint16_t *g) {\n  const uint16_t groups[] = { SSL_GROUP_X25519_MLKEM768 };\n  log_all(groups);\n  SSL_CTX_set1_group_ids(ctx, g, 2);\n}\n", "set1_group_ids", "ML-KEM"),
    "c_array_elsewhere": ("a.c", "#include <openssl/ssl.h>\nvoid g(void) {\n  const uint16_t groups[] = { SSL_GROUP_X25519_MLKEM768 };\n  show(groups);\n}\nvoid f(SSL_CTX *ctx, uint16_t *groups) {\n  SSL_CTX_set1_group_ids(ctx, groups, 2);\n}\n", "set1_group_ids", "ML-KEM"),
    "c_no_group": ("a.c", "#include <openssl/ssl.h>\nvoid f(SSL_CTX *ctx) {\n  static const int nids[] = { NID_X25519, NID_rsaEncryption };\n  SSL_CTX_set1_groups(ctx, nids, 2);\n}\n", "set1_groups", "RSA"),
    "c_array_of_records": ("a.c", "#include <openssl/ssl.h>\nstatic const struct row rows[] = { { SSL_GROUP_X25519_MLKEM768, 1 } };\nvoid f(SSL_CTX *ctx) {\n  SSL_CTX_set1_group_ids(ctx, rows, 2);\n}\n", "set1_group_ids", "ML-KEM"),
    "java_shadow": ("A.java", 'import java.security.spec.NamedParameterSpec;\nclass A {\n  static final String CURVE = "X25519";\n  void f(String c) throws Exception {\n    g.initialize(new NamedParameterSpec(c));\n  }\n}\n', "NamedParameterSpec(c", "X25519"),
    "py_param": ("a.py", "from cryptography.hazmat.primitives.asymmetric import ec\n\nCURVE = ec.SECP384R1()\n\ndef f(data):\n    return data.describe(CURVE)\n", "describe", "EC"),
}}


def files() -> dict[str, tuple[str, int, str]]:
    """path -> (text, line, family)."""
    out = {}
    for kind, table in (("uses", USES), ("twins", TWINS)):
        for point, cases in table.items():
            for name, (file, text, piece, family) in cases.items():
                line = next(n for n, x in enumerate(text.split("\n"), 1) if piece in x)
                out[f"{kind}/{point}/{name}/{file}"] = (text, line, family)
    return out


def write(root: Path) -> None:
    for path, (text, *_) in files().items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8", newline="\n")


def answers(root: Path) -> dict:
    from qrp_mcp.scan import scan_directory
    write(root)
    by_path: dict = {}
    for rows in scan_directory(root, symmetric=True)["evidence"].values():
        for r in rows:
            if "algorithm" in r:
                by_path.setdefault(r.get("path"), []).append(r)
    out: dict = {"said": {}, "rows": {}}
    for path, (_, line, family) in files().items():
        rows = by_path.get(path, [])
        here = {r["use"] for r in rows if r["line"] == line and r["algorithm"] == family}
        out["said"][path] = next((u for u in ("use", "not_established", "mention") if u in here), "none")
        out["rows"][path] = [[r["line"], r["algorithm"], r.get("curve"), r.get("key_size"), r["use"], r["use_reason"]] for r in rows]
    return out


if __name__ == "__main__":
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        got = answers(Path(folder))
    if sys.argv[1:] == ["fixture"]:
        FIXTURE.write_text(json.dumps({"files": {p: t[0] for p, t in files().items()}, "rows": got["rows"]}, indent=1, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    else:
        for path, said in got["said"].items():
            if (said == "use") != path.startswith("uses"):
                print(path, said, got["rows"][path] if "-v" in sys.argv else "")
