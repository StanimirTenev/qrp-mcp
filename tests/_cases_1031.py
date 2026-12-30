"""Inputs of row 1031 (use or mention), shared with the Rust twin (crates/qrpscan/tests/fixtures/row1031.json).

Each case is one file: name -> (file name, text, the line looked at, the family, what `use` must be).
For each shape a mention and a twin where the same word is a real use. A `mention` case may answer
`mention` only, a `use` case `use` only; `open` is `not_established`.
A case named `..._unreadable` calls a function that the file neither imports from a library the scanner names nor
defines: a function that nobody can read proves nothing, so it is `not_established` whatever its name says.
Run as a script this writes the fixture, with the Python engine's answers."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/row1031.json"
M, U, N = "mention", "use", "not_established"

CASES = {
    # -- comparison ---------------------------------------------------------------------------
    "cmp_py": ("a.py", 'def f(kind, k):\n    if kind == "ssh-rsa":\n        return 1\n', 2, "RSA", M),
    "cmp_py_twin": ("a.py", 'from cryptography.hazmat.primitives.asymmetric import rsa\ndef f():\n    if rsa.generate_private_key(65537, 2048) == None:\n        return 1\n', 3, "RSA", U),
    "cmp_js": ("a.js", "function f(k) {\n  if (k.type === 'ssh-rsa') {\n    return 1;\n  }\n}\n", 2, "RSA", M),
    "cmp_js_twin": ("a.js", "const c = require('crypto');\nif (c.generateKeyPairSync('rsa', { modulusLength: 2048 }) === null) {\n  fail();\n}\n", 2, "RSA", U),
    "cmp_c": ("a.c", 'int f(const char *name) {\n    return !strcmp(name, "ecdh-sha2-nistp256");\n}\n', 2, "ECDH", M),
    "cmp_c_twin": ("a.c", 'int f(RSA *r) {\n    if(RSA_sign(NID_sha256, m, n, s, &l, r) != 1)\n        return -1;\n    return 0;\n}\n', 2, "RSA", U),
    "cmp_go": ("a.go", 'package a\n\nfunc f(pk ssh.PublicKey) bool {\n\tif pk.Type() != "ssh-rsa" {\n\t\treturn false\n\t}\n\treturn true\n}\n', 4, "RSA", M),
    "cmp_go_curve": ("a.go", 'package a\n\nimport "crypto/ecdh"\n\nfunc f(pk *ecdh.PublicKey) bool {\n\treturn pk.Curve() != ecdh.X25519()\n}\n', 6, "X25519", M),
    "cmp_go_twin": ("a.go", 'package a\n\nimport "crypto/rsa"\n\nfunc f() error {\n\tif err := rsa.VerifyPSS(pub, h, d, s, nil); err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n', 6, "RSA", U),
    "cmp_java": ("A.java", 'class A {\n  boolean f(String t) {\n    return "ssh-rsa".equals(t);\n  }\n}\n', 3, "RSA", M),
    "cmp_java_twin": ("A.java", 'class A {\n  boolean f() throws Exception {\n    return KeyPairGenerator.getInstance("RSA") == null;\n  }\n}\n', 3, "RSA", U),
    "cmp_cs": ("A.cs", 'class A {\n  bool F(string t) {\n    return t == "ssh-rsa";\n  }\n}\n', 3, "RSA", M),
    "cmp_cs_twin": ("A.cs", 'class A {\n  void F() {\n    using (var r = RSA.Create(2048)) { }\n  }\n}\n', 3, "RSA", U),
    "cmp_rb": ("a.rb", "def f(t)\n  t == 'ssh-rsa'\nend\n", 2, "RSA", M),
    "cmp_rb_twin": ("a.rb", "def f\n  OpenSSL::PKey::RSA.new(2048) == nil\nend\n", 2, "RSA", U),
    "cmp_php": ("a.php", "<?php\nif ($t === 'ssh-rsa') {\n  g();\n}\n", 2, "RSA", M),
    "cmp_php_twin": ("a.php", "<?php\nif (hash('md5', $x) === $y) {\n  g();\n}\n", 2, "MD5", U),
    # -- case label, match arm -------------------------------------------------------------------
    "case_js": ("a.js", "switch (t) {\n  case 'ssh-rsa':\n    x = 1;\n    break;\n}\n", 2, "RSA", M),
    "case_js_creates": ("a.js", "switch (t) {\n  case 'rsa': k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); break;\n}\n", 2, "RSA", U),
    "case_go": ("a.go", 'package a\n\nfunc f(i any) int {\n\tswitch i.(type) {\n\tcase *rsa.PublicKey:\n\t\treturn 1\n\t}\n\treturn 0\n}\n', 5, "RSA", M),
    "case_go_twin": ("a.go", 'package a\n\nfunc f(t string) {\n\tswitch t {\n\tcase "r":\n\t\tk, _ = rsa.GenerateKey(rand.Reader, 2048)\n\t}\n}\n', 6, "RSA", U),
    "case_c": ("a.c", "int f(int t) {\n    switch(t) {\n    case EVP_PKEY_RSA:\n        return 1;\n    }\n    return 0;\n}\n", 3, "RSA", M),
    "case_c_creates": ("a.c", "int f(int t) {\n    switch(t) {\n    case EVP_PKEY_RSA: return RSA_generate_key_ex(r, 2048, e, 0);\n    }\n    return 0;\n}\n", 3, "RSA", U),
    "arm_rs": ("a.rs", "fn f(c: Curve) -> u8 {\n    match c {\n        SigningScheme::ECDSA_P521_SHA512_ASN1 => 1,\n        _ => 0,\n    }\n}\n", 3, "ECDSA", M),
    "arm_rs_twin_unreadable": ("a.rs", "fn f(c: Curve) -> Key {\n    match c {\n        Curve::A => RsaPrivateKey::new(&mut rng, 2048),\n        _ => none(),\n    }\n}\n", 3, "RSA", N),
    "arm_php": ("a.php", "<?php\n$x = match ($t) {\n  'ssh-rsa' => 1,\n  default => 0,\n};\n", 3, "RSA", M),
    "case_java": ("A.java", 'class A {\n  int f(String t) {\n    switch (t) {\n      case "SHA256withRSA":\n        return 1;\n    }\n    return 0;\n  }\n}\n', 4, "RSA", M),
    "when_kt": ("a.kt", 'fun f(t: String): Int {\n  return when (t) {\n    "SHA256withRSA" -> 1\n    else -> 0\n  }\n}\n', 3, "RSA", M),
    "when_kt_twin": ("a.kt", 'fun f(t: String) {\n  when (t) {\n    "a" -> KeyPairGenerator.getInstance("RSA")\n    else -> null\n  }\n}\n', 3, "RSA", U),
    "when_rb": ("a.rb", "case t\nwhen 'ssh-rsa'\n  1\nend\n", 2, "RSA", M),
    # -- table or list ------------------------------------------------------------------------------
    "table_py": ("a.py", 'NAMES = {\n    "ssh-rsa": 1,\n    "ssh-dss": 2,\n}\n', 2, "RSA", M),
    "table_py_function": ("a.py", 'import rsa\nSIGNERS = {\n    "rs": rsa.sign,\n}\ndef f(a, m, k):\n    return SIGNERS[a](m, k)\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n', 3, "RSA", U),
    "table_js": ("a.js", "const MESSAGE = {\n  KEXECDH_INIT: 30,\n};\nconst n = ['ecdh-sha2-nistp256'];\n", 4, "ECDH", M),
    "table_js_option": ("a.js", "conn.connect({\n  algorithms: {\n    kex: ['ecdh-sha2-nistp256'],\n  },\n});\n", 3, "ECDH", U),
    "table_c": ("a.c", 'static const char *names[] = {\n    "ssh-rsa",\n    "ssh-dss",\n};\n', 2, "RSA", M),
    "table_go": ("a.go", 'package a\n\nvar names = []string{\n\t"ssh-rsa",\n}\n', 4, "RSA", M),
    "table_go_option": ("a.go", 'package a\n\nfunc f() {\n\tt := x509.CertificateRequest{SignatureAlgorithm: x509.ECDSAWithSHA256}\n\tx509.CreateCertificateRequest(rand.Reader, &t, k)\n}\n', 4, "ECDSA", U),
    "table_java": ("A.java", 'class A {\n  static final String[] NAMES = {"SHA256withRSA", "x"};\n}\n', 2, "RSA", M),
    "table_py_option": ("a.py", 'import jwt\nd = jwt.decode(t, k, algorithms=["RS256"])\n', 2, "RSA", U),
    "table_php": ("a.php", "<?php\n$names = [\n  'ssh-rsa' => 1,\n];\n", 3, "RSA", M),
    "table_rb": ("a.rb", "NAMES = ['ssh-rsa', 'x'].freeze\n", 1, "RSA", M),
    # -- constant ----------------------------------------------------------------------------------
    "const_js": ("a.js", "const MLKEM768_CIPHERTEXT_LEN = 1088;\nconst k = crypto.generateKeyPairSync('ml-kem-768');\n", 1, "ML-KEM", M),
    "const_js_twin": ("a.js", "const MLKEM768_CIPHERTEXT_LEN = 1088;\nconst k = crypto.generateKeyPairSync('ml-kem-768');\n", 2, "ML-KEM", U),
    "const_java_passed": ("A.java", 'class A {\n  static final String ALGO = "SHA256withRSA";\n  void f() throws Exception { Signature.getInstance(ALGO); }\n}\n', 2, "RSA", U),
    "const_java_shown": ("A.java", 'class A {\n  static final String ALGONAME = "SHA256withRSA";\n  void f() { System.out.println(ALGONAME); }\n}\n', 2, "RSA", N),
    "const_py_passed": ("a.py", 'import hashlib\nDIGEST = "sha1"\nh = hashlib.new(DIGEST)\nX = "ssh-rsa"\ndef f(t):\n    return t == X\n', 4, "RSA", N),
    "const_go": ("a.go", 'package a\n\nconst sshRSA = "ssh-rsa"\n\nfunc f(t string) bool { return t == sshRSA }\n', 3, "RSA", N),
    "const_c": ("a.c", "#define LIBSSH2_RSA_SHA1 1\n#define MY_ALG EVP_PKEY_RSA\n", 2, "RSA", M),
    "const_c_passed": ("a.c", "static int alg = EVP_PKEY_RSA;\nint f(void) {\n    c = EVP_PKEY_CTX_new_id(alg, NULL);\n    return 0;\n}\n", 1, "RSA", U),
    "const_rs": ("a.rs", 'const HOST_KIND: &str = "ssh-rsa";\nfn f(t: &str) -> bool { t == HOST_KIND }\n', 1, "RSA", N),
    "const_cs_passed_unreadable": ("A.cs", 'class A {\n  const string Alg = "SHA256withRSA";\n  void F() { SignerUtilities.GetSigner(Alg); }\n}\n', 2, "RSA", N),
    # -- type ------------------------------------------------------------------------------------------
    "type_go": ("a.go", 'package a\n\ntype K struct {\n\tkey *rsa.PrivateKey\n}\nfunc f() { rsa.GenerateKey(rand.Reader, 2048) }\n', 6, "RSA", U),
    "type_rs": ("a.rs", "pub struct EcdsaSigner {\n    k: u8,\n}\nuse p256::ecdsa::SigningKey;\n", 1, "ECDSA", M),
    "type_rs_enum": ("a.rs", "use p384::ecdsa::SigningKey;\npub enum Keys {\n    P384(EcdsaKeys),\n}\n", 3, "ECDSA", M),
    "type_java_field": ("A.java", "class A {\n  private RSAPublicKey key;\n}\n", 2, "RSA", M),
    "type_cpp_field": ("a.cpp", "struct A {\n    Botan::RSA_PrivateKey key;\n};\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\n", 2, "RSA", M),
    "type_cpp_builds": ("a.cpp", "void f() {\n    Botan::RSA_PrivateKey k(rng, 3072);\n}\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\n", 2, "RSA", U),
    "type_cpp_builds_deref": ("a.cpp", "void f() {\n    Botan::Ed25519_PrivateKey ed(*rng);\n}\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\n", 2, "Ed25519", U),
    "type_cpp_file_scope": ("a.cpp", "Botan::AutoSeeded_RNG rng;\nBotan::RSA_PrivateKey k(rng, 3072);\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\n", 2, "RSA", U),
    "type_cpp_unique": ("a.cpp", "void f() {\n    auto k = std::make_unique<Botan::RSA_PrivateKey>(rng, 3072);\n}\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\n", 2, "RSA", U),
    "type_cpp_parameter": ("a.cpp", "void f(const Botan::RSA_PrivateKey& key);\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\nint z(void) { return RSA_sign(1, m, l, s, &n, r) + g(EVP_PKEY_ED25519); }\n", 1, "RSA", M),
    "type_cs_new": ("A.cs", "class A {\n  void F() {\n    var r = new RSACryptoServiceProvider(2048);\n  }\n}\n", 3, "RSA", U),
    "type_cs_field": ("A.cs", "class A {\n  private RSACryptoServiceProvider r;\n}\n", 2, "RSA", M),
    # -- text --------------------------------------------------------------------------------------------
    "text_c": ("a.c", 'int f(void) {\n    return ssh2_err(session, -1, "Invalid DH-SHA1 p and rsa-sha2-256");\n}\n', 2, "RSA", M),
    "text_py": ("a.py", 'import logging\nlogging.info("the ssh-rsa key is old")\n', 2, "RSA", M),
    "text_py_command": ("a.py", 'import subprocess\nsubprocess.run("openssl genrsa -out k.pem 2048", shell=True)\n', 2, "RSA", U),
    "text_js": ("a.js", "console.log('using ssh-rsa for the host key');\n", 1, "RSA", M),
    "text_go": ("a.go", 'package a\n\nfunc f() error {\n\treturn fmt.Errorf("bad key type ssh-rsa here")\n}\n', 4, "RSA", M),
    "text_java": ("A.java", 'class A {\n  void f() {\n    log.info("SHA256withRSA is used here");\n  }\n}\n', 3, "RSA", M),
    "text_random": ("A.java", 'class A {\n  static {\n    MSGS[23] = "m5kX2Kc,L?c64\'#]ja\\"Wg?Cfri7Wau$w]\'M`=A)Y+:9s,0Bl8C]4KGOv+gM0c#-P$ ^7sXH?2*(l[\\\\AfspR$@S/gm>kYOZV8-m47XM6 R#61WG_&HS@uW\' aN@k,X9TiNC9#^U$jTT!cy\\\\|Ti0a=o$a27U1?BG\\\\bXm{8;tG^2DP<[.Qw%@#p/^Tm4\'7`!p;=NEVBwVQ{O``JlPa>1.C#o9z*6QJDg\'dnMiF%fEh43TEI[qm(TDP2i!&s@]n2!D;AGs[vTd|Q5\'!B\'s2.>In[eMASzhT/m_<ndvPo@E_x+^$uF\\\\7nT{t$%)S-USNm/:-HsIL@3+l/6J&2[c$=|IL)Qq!c9YSuT; )\'3r)fWd}.Ws5g?XXt%>,H<*unS@iUywO30g~l-UJPJ\\"*o9qj8xF,a.R&:cWC]^>y:PMU&C\\\\I2HACu.@%881n]DgnWYS^jm~zP<&\\"K%b5/m!mj[X+!*d3P:\\\\oLf]d@OD_x[h[m*c:;TYHZO07S*FuAWo$(,lD6wO!F8xT7hw}\\"gWr?0?P+XC\'@IUJXW%Td[(\\\\=aO*Uy.s\'sw)!jG|kb6=|-4rx?msaQJEWi\\\\TgsKZqB%Ore$&F&#ib+*aTH[5u`>\'Xd_2<S0I~9w\\"9}q\\\\AJ}O]RCBjg<U7(i:*^p/MtxDIcQ7]JpIIk^.cz[g`R`X+ljZ8_gI^M_(!9Dr|g`%142Qfo)\\\\fLpZ\'N%5M7r>X|#44lZP>H@]\\"aYZu(Md%aiP7}MGh>wP`E \\\\M(yz0bphDU%nBB~w>v[j+SqjI^nR\\"Y\\"\\"|}0O_\'2&>Ja6-JR(E^5D9\\"1<Hs%W_#,;Fi\\\\sE|O@8=$)6Ba7E[R78S*zBo@pf[g_u>><NE<}#  ehb1xe*-,RJCGeIQGHiX\'Tqjo(iz77R\\\\D_Hu.VUS*RJx8t54D0Vm_pu`A%_Ojx1@>8\'Bhx@cx_*8xN$CRS.V^Bk2L1b@]C9mA2P\\"ud@DFhiE_SI]T69|hoG+&J<H-EbO.alw9y{[ 1M0\\"lPdV(}.P`9bt(j?ig7|-irnG\\")-@?K 0u:E8!On|kv2jG*osj>?Ky;6^R\'fq%g#)j8]&Z;y=!}H|W/:$Y\\"zz}[S4_-b`=-n;zvTUD8ri_+Yl0K\\\\L6>=bj2/u7@5>jVAOsCxE5%gKi`<kM]7;2<cKn/wyWCiUYNV#BY-G=iA`QO#z|5#;M)@>C.$UafYO?m0{\\"*GfnQg{)9\\\\W$!o(GNKq@6tX[SpLg$0z`/BdgG*i1\'0\'8<xr?7a&x7+[n0@8whP}gG1p7MmUPEyQx$]S%@0kzg7Wk![7K,C`x/h[X&v #5}\'j2FVy\\\\;Ap1*`oZP[H2k_Zk^IQ\'u,B\'?4:/Z5#H*%PT\\\\W{KMr}\\"oAD\' 4%Z[ u`3r.}\\"8_t7>aJ4:w<usK?{bjY/=]Z\\"(q]c+3&$=2}[f5WdyL<So)E+b]yE$!t6!>|A\'V@JS~(RJvj|bbK{DJ:/\\\\*-AJJw2O&7S?3\\"3.vmWT,1s.Nw\\\\M!0O\\"qq>W/JA3?$GAs)=upg*&;}|n@cZ&0EPB-]PIcNp~OpgY;o\'dRrC\\\\Zjaa$E]np43eA8-\'N2n~f|L[e\\\\NHqp%g2v*?e]b{HK>{ekH5fG66MBwftSW#:\\\\s+9].#xA,>ytuj;w6R+`k|b4xq3\'AXML4+ROa~zR/0yG4QP*\'~b/HL@EUrA$KcFz#Wy.f%.@3Jz*Ej%fB/F#e`IpZv@2Q>SAhbLYLVj=.cOx{cu3)<vp)E8\\\\!QR?.$O1A*7y}9FiZ[eEP}\\"*\'b {{(66W_I~\\\\6q|JAqF,N!&P&Yo)q@I$`ZO28y*&F]UB5*Fm6un:!~1+Tf]RbYGjXi)5elgLN#+iGAQ\\\\]U_V,;;S_m,)8Wk.\\"g\\"#3z+KpG^:X]($Ik9c/lXz\\\\MEAwcgZV&Inm_/\'nX!L}1VyZ:d59q~~n\\"geVJ#6x;f\\\\w~$t3Q#N_?r][xuGdl-ySK2F=!uvM3:Vy\'Q/+%n^L?VvmB3ka{C0]AA_al# KGy5NWg2h i!]oJo5sL(%F\\"=N)RR,%`Q@L1CGl8> .\\"Jg";\n  }\n}\n', 3, "Pairing", M),
    # -- passed on ---------------------------------------------------------------------------------------
    "passed_js": ("a.js", "h.update(mlkemSecret).digest();\nconst k = crypto.generateKeyPairSync('ml-kem-768');\n", 1, "ML-KEM", M),
    "passed_js_signs": ("a.js", "const s = crypto.sign('sha256', data, rsaPrivateKey);\nconst k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n", 1, "RSA", U),
    "callback_js": ("a.js", "const s = keys.map(crypto.publicEncrypt);\nrun(crypto.publicEncrypt);\n", 2, "RSA", U),
    "callback_go": ("a.go", "package a\n\nfunc f() {\n\trun(rsa.SignPKCS1v15)\n}\n", 4, "RSA", U),
    # -- declaration ---------------------------------------------------------------------------------------
    "decl_c": ("a.h", "int RSA_verify(int type, const unsigned char *m, unsigned int len);\n", 1, "RSA", M),
    "decl_c_twin": ("a.c", "int f(void) {\n    return RSA_verify(NID_sha1, m, len, s, l, rsa);\n}\n", 2, "RSA", U),
    "decl_c_lines": ("a.c", "int RSA_verify(int type,\n               const unsigned char *m)\n{\n    return 0;\n}\n", 1, "RSA", M),
    "import_py": ("a.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n", 1, "RSA", M),
    "import_go": ("a.go", 'package a\n\nimport (\n\t"crypto/rsa"\n)\n', 4, "RSA", M),
    "sk_sign": ("a.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa_key = load()\ns = rsa_key.sign(data, padding.PSS(), h)\n", 3, "RSA", U),
    # -- build condition --------------------------------------------------------------------------------------
    "build_c": ("a.c", "#ifdef RSA_NO_PADDING\nint x;\n#endif\n", 1, "RSA", M),
    "build_c_twin": ("a.c", "#ifdef X\nint f(void) { return RSA_public_encrypt(n, a, b, r, RSA_NO_PADDING); }\n#endif\n", 2, "RSA", U),
    # -- free, cast, accessor ------------------------------------------------------------------------------------
    "cast_c": ("a.c", "int f(EVP_PKEY *pk) {\n    r = EVP_PKEY_get1_RSA(pk);\n    return 0;\n}\n", 2, "RSA", M),
    "accessor_c": ("a.c", "int f(RSA *r) {\n    return RSA_size(r);\n}\n", 2, "RSA", M),
    "accessor_c_twin": ("a.c", "int f(RSA *r) {\n    return RSA_generate_key_ex(r, RSA_size(o), e, 0);\n}\n", 2, "RSA", U),
    # -- test name ---------------------------------------------------------------------------------------------------
    "test_js": ("a.test.js", "it('ssh-rsa', () => {\n  go();\n});\n", 1, "RSA", M),
    "test_js_twin": ("a.test.js", "it('x', () => {\n  crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n});\n", 2, "RSA", U),
    # -- wrong neighbour family ----------------------------------------------------------------------------------------
    "des_java": ("A.java", 'class A {\n  void f() { e.setAlgorithm("PBEWithMD5AndTripleDES"); }\n}\n', 2, "DES", M),
    "des_java_3des": ("A.java", 'class A {\n  void f() { e.setAlgorithm("PBEWithMD5AndTripleDES"); }\n}\n', 2, "3DES", U),
    "des_java_twin": ("A.java", 'class A {\n  void f() { e.setAlgorithm("PBEWithMD5AndDES"); }\n}\n', 2, "DES", U),
    "des_go": ("a.go", "package a\n\nfunc f() {\n\tc, _ := des.NewTripleDESCipher(k)\n}\n", 4, "3DES", U),
    "ecdh_go": ("a.go", "package a\n\nfunc f() {\n\tk, _ := ecdh.X25519().GenerateKey(rand.Reader)\n}\n", 4, "ECDH", M),
    "ecdh_go_x": ("a.go", "package a\n\nfunc f() {\n\tk, _ := ecdh.X25519().GenerateKey(rand.Reader)\n}\n", 4, "X25519", U),
    "ecdh_go_twin": ("a.go", "package a\n\nfunc f() {\n\tk, _ := ecdh.P256().GenerateKey(rand.Reader)\n}\n", 4, "EC", U),
    # -- found while reading code the rules were not written on ---------------------------------
    "cs_null_forgiving": ("A.cs", "class A {\n  bool F() {\n    return _rsa!.VerifyData(data, sig, h, p);\n  }\n  RSA _rsa = RSA.Create();\n}\n", 3, "RSA", U),
    "py_import_lines": ("a.py", "from cryptography.hazmat.primitives.asymmetric.ec import (\n    SECP256R1,\n    ECDSA,\n)\n", 2, "EC", M),
    "py_loop": ("a.py", "from cryptography.hazmat.primitives.asymmetric import ec\nfor c in (ec.SECP256R1, ec.SECP384R1):\n    ec.generate_private_key(c())\n", 2, "EC", N),
    "py_cast_loads": ("a.py", "from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey\nk = cast(RSAPrivateKey, algo.from_jwk(f.read()))\n", 2, "RSA", N),
    "const_text_name": ("a.go", 'package a\n\nconst pqLabel = "example.org/mlkem768x25519"\n\nfunc f() { hkdf.New(sha256.New, k, s, []byte(pqLabel)) }\n', 3, "ML-KEM", N),
    "js_iterated": ("a.test.js", "const inputs = [\n  { args: ['ed25519'], t: 1 },\n];\nwhile (inputs.length) { const x = inputs.shift(); go(x); }\n", 2, "Ed25519", N),
    # -- found by the first blind sample ---------------------------------------------------------
    "ctor_java": ("KeyPairRSA.java", "class ECDSASigner extends Base {\n  ECDSASigner(byte[] n) {\n    super(n);\n  }\n}\n", 2, "ECDSA", M),
    "ctor_java_twin": ("A.java", "class A {\n  void f() {\n    k = new ECDSASigner(n);\n  }\n}\n", 3, "ECDSA", U),
    "ctor_cpp": ("a.h", "class RSASigner: public Signer\n{\n  public:\n    RSASigner (const uint8_t * key);\n};\n", 4, "RSA", M),
    "dtor_cpp": ("a.h", "class RSASigner: public Signer\n{\n  public:\n    ~RSASigner ();\n};\n", 4, "RSA", M),
    "ctor_cpp_outside": ("a.cpp", "RSASigner::RSASigner (const uint8_t * key): m_Key (key)\n{\n}\n", 1, "RSA", M),
    "ctor_cpp_twin": ("a.cpp", "void f ()\n{\n    auto s = std::make_shared<RSASigner>(key);\n}\n", 3, "RSA", U),
    "ctor_base_unreadable": ("a.h", "class P384Signer: public ECDSASigner\n{\n  public:\n    P384Signer (const uint8_t * k):\n      ECDSASigner (NID_secp384r1, 48, EVP_sha384(), k) {};\n};\n", 5, "ECDSA", N),
    "case_c_branch": ("a.cpp", "void f (int type)\n{\n    switch (type)\n    {\n        case SIGNING_KEY_TYPE_ECDSA_SHA256_P256:\n            GenerateKeyPair (priv, pub);\n        break;\n    }\n}\n", 5, "ECDSA", N),
    "case_c_branch_twin": ("a.cpp", "int f (int type)\n{\n    switch (type)\n    {\n        case SIGNING_KEY_TYPE_ECDSA_SHA256_P256:\n            n = 4;\n        break;\n        default:\n            GenerateKeyPair (priv, pub);\n    }\n}\n", 5, "ECDSA", M),
    "case_go_shared": ("a.go", "package a\n\nfunc f(alg string) {\n\tswitch alg {\n\tcase \"ssh-rsa\":\n\t\treturn deriveKey(alg)\n\t}\n}\n", 5, "RSA", N),
    "case_go_type": ("a.go", "package a\n\nfunc f(k any) {\n\tswitch key := k.(type) {\n\tcase *rsa.PrivateKey:\n\t\treturn fromPrivateKey(key)\n\t}\n}\n", 5, "RSA", M),
    "reassigned_java": ("A.java", "class A {\n  void f(int n) throws Exception {\n    String name = null;\n    if (n == 1) name = \"ssh-rsa\";\n    else name = \"ssh-dss\";\n    KeyFactory.getInstance(name);\n  }\n}\n", 4, "RSA", N),
    "conversion_go": ("a.go", "package a\n\nconst (\n\tPS256 = SignatureAlgorithm(\"PS256\")\n)\n", 4, "RSA", M),
    "conversion_go_twin_unreadable": ("a.go", "package a\n\nfunc f() {\n\tk, _ := NewSigner(\"PS256\")\n}\n", 4, "RSA", N),
    "offset_cpp": ("a.cpp", "void f ()\n{\n    c.SetKey (clearText + ECIES_BUILD_REPLY_KEY_OFFSET);\n}\n", 3, "ECDH", N),
    "red_dsa": ("a.cpp", "void f ()\n{\n    CreateRedDSA25519RandomKeys (priv, pub);\n}\n", 3, "DSA", M),
    "red_dsa_twin_unreadable": ("a.cpp", "void f ()\n{\n    CreateDSARandomKeys (priv, pub);\n}\n", 3, "DSA", N),
    "dh_x25519": ("A.cs", "class A {\n  void F() {\n    var k = X25519DiffieHellman.GenerateKey();\n  }\n}\n", 3, "DH", M),
    "dh_twin_unreadable": ("A.cs", "class A {\n  void F() {\n    var k = DiffieHellman.GenerateKey();\n  }\n}\n", 3, "DH", N),
    # -- found by the second blind sample --------------------------------------------------------
    "enum_derive_rs": ("a.rs", "#[derive(Debug, Clone)]\npub enum PublicKey {\n    X25519(X25519PublicKey),\n}\n", 3, "X25519", M),
    "enum_derive_rs_twin_unreadable": ("a.rs", "fn f() {\n    let k = X25519PublicKey::from(&secret);\n}\n", 2, "X25519", N),
    "oid_rs": ("a.rs", "const SPKI_OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap(\"1.3.101.110\");\n", 1, "X25519", M),
    "named_java": ("A.java", "class A {\n  static final SignatureAlgorithm RS256 = new SignatureAlgorithm(\"SHA256withRSA\", SHA256);\n}\n", 2, "RSA", M),
    "named_java_twin": ("A.java", "class A {\n  Signature f() throws Exception {\n    return Signature.getInstance(\"SHA256withRSA\");\n  }\n}\n", 3, "RSA", U),
    "descriptor_c": ("a.c", "void f(void) {\n    register_hash (&sha1_desc);\n    SHA1_Init(&c);\n}\n", 2, "SHA1", N),
    "descriptor_c_twin": ("a.c", "void f(void) {\n    register_hash (&sha1_desc);\n    SHA1_Init(&c);\n}\n", 3, "SHA1", U),
    # -- a choice made through a name (found with the inputs of row 1017) ---------------------------
    "label_shown": ("a.py", "row = {\"label\": \"ECDSA\"}\n", 1, "ECDSA", M),
    "label_read_back": ("a.py", "row = {\"label\": \"ECDSA\"}\nk = generate_key(row[\"label\"])\n", 1, "ECDSA", N),
    "ternary_js": ("a.js", "use({ alg: x ? 'none' : 'ssh-rsa' });\n", 1, "RSA", N),
    "webcrypto_name": ("a.js", "const k = crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048 }, true, ['encrypt']);\n", 1, "RSA", U),
    "define_read": ("a.c", "#define KEM_ALG \"ML-KEM-768\"\nvoid f(void) {\n    k = OQS_KEM_new(KEM_ALG);\n}\n", 1, "ML-KEM", U),
    "default_argument": ("a.py", "def f(alg=\"ML-KEM-768\"):\n    return K(alg)\n", 1, "ML-KEM", N),
    "display_name_read": ("a.py", "import oqs\nlabel = \"ML-KEM-768\"\nkem = oqs.KeyEncapsulation(label)\n", 2, "ML-KEM", U),
    "after_else": ("a.py", "import oqs\nif x: alg = \"ML-KEM-512\"\nelse: alg = \"ML-KEM-768\"\nkem = oqs.KeyEncapsulation(alg)\n", 3, "ML-KEM", N),
    "list_that_chooses": ("a.py", "groups = [\"ML-KEM-768\"]\n", 1, "ML-KEM", N),
    "config_in_text": ("conf.py", "CONF = \"\"\"\nssl_ciphers AES128-SHA;\nssl_ecdh_curve prime256v1;\nssl_protocols TLSv1;\n\"\"\"\n", 2, "RSA", N),
    # -- configuration ----------------------------------------------------------------------------------------------------
    "conf_sshd": ("sshd_config", "HostKeyAlgorithms ssh-rsa\n", 1, "RSA", U),
    "conf_make": ("Makefile", "EXTRA = keys/ssh-rsa.pub \\\n", 1, "RSA", M),
}


def write(root: Path) -> None:
    for name, (file, text, *_) in CASES.items():
        path = root / name / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def rows(root: Path) -> dict[str, list[dict]]:
    """name -> the rows of the line and family looked at, each case scanned alone."""
    from qrp_mcp.scan import scan_directory
    out = {}
    for name, (file, _, line, family, _) in CASES.items():
        evidence = scan_directory(root / name)["evidence"]
        out[name] = [r for rs in evidence.values() for r in rs
                     if r.get("path") == file and r.get("line") == line and r.get("algorithm") == family]
    return out


def answers(root: Path) -> dict[str, dict]:
    """The fixture: each case with the Python engine's answers, for the Rust twin."""
    write(root)
    got = rows(root)
    return {name: {"file": file, "text": text, "line": line, "family": family, "use": want,
                   "rows": [[r["use"], r["use_reason"]] for r in got[name]]}
            for name, (file, text, line, family, want) in CASES.items()}


if __name__ == "__main__":
    import sys
    import tempfile
    sys.path.insert(0, str(ROOT / "src"))
    with tempfile.TemporaryDirectory() as folder:
        FIXTURE.write_text(json.dumps(answers(Path(folder)), indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
