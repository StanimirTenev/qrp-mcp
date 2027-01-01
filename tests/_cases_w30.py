"""W30, rows 1136 and 1137: code that follows a closed block comment on its line, and an assignment through a pointer, are
read as the same code written plainly; what stands in a comment stays there. `python tests/_cases_w30.py fixture` writes the
answers the Rust twin is held to."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from _cases_w28 import scan, write

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w30_opened.json"

_GO = 'package a\n\nimport (\n\t"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/rand"\n\t"crypto/rsa"\n\t"github.com/golang-jwt/jwt/v5"\n)\n\nfunc f(out any) {\n\t'
_SSL = "#include <openssl/ssl.h>\nvoid f(SSL_CTX *c, int *r) {\n\t"
# name: (file, text before, the operation through a pointer, text after)
POINTER: dict[str, tuple[str, str, str, str]] = {
    "c_rsa": ("a.c", "#include <openssl/rsa.h>\nvoid f(RSA **out) {\n\t", "*out = RSA_new();", "\n}\n"),
    "c_md5": ("a.c", "#include <openssl/evp.h>\nvoid f(const EVP_MD **md) {\n\t", "*md = EVP_md5();", "\n}\n"),
    "c_curve": ("a.c", "#include <openssl/ec.h>\nvoid f(EC_KEY **k) {\n\t", "*k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", "\n}\n"),
    "c_suites": ("a.c", _SSL, '*r = SSL_CTX_set_cipher_list(c, "AES128-SHA:DES-CBC3-SHA");', "\n}\n"),
    "c_version": ("a.c", _SSL, "*r = SSL_CTX_set_min_proto_version(c, TLS1_VERSION);", "\n}\n"),
    "c_groups": ("a.c", _SSL, '*r = SSL_CTX_set1_groups_list(c, "MLKEM768:X25519");', "\n}\n"),
    "c_oqs": ("a.c", "#include <oqs/oqs.h>\nvoid f(OQS_SIG **s) {\n\t", "*s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);", "\n}\n"),
    "c_sodium": ("a.c", "#include <sodium.h>\nvoid f(int *r) {\n\t", "*r = crypto_sign_detached(sig, 0, m, n, sk);", "\n}\n"),
    "c_kem": ("a.c", '#include "api.h"\n#define NAME "ML-KEM-768"\nvoid f(int *r) {\n\t', "*r = crypto_kem_keypair(pk, sk);", "\n}\n"),
    "c_rand": ("a.c", "#include <openssl/rand.h>\nvoid f(int *r) {\n\t", "*r = RAND_bytes(b, 32);", "\n}\n"),
    "c_lines": ("a.c", "#include <openssl/evp.h>\nvoid f(EVP_PKEY **k) {\n\t", '*k = EVP_PKEY_Q_keygen(NULL, NULL,\n\t\t"RSA", (size_t)3072);', "\n}\n"),
    "go_rsa": ("a.go", _GO, "*out, _ = rsa.GenerateKey(rand.Reader, 2048)", "\n}\n"),
    "go_ecdsa": ("a.go", _GO, "*out, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "\n}\n"),
    "go_jwt": ("a.go", _GO, "*out = jwt.New(jwt.SigningMethodRS256)", "\n}\n"),
    "go_unsigned": ("a.go", _GO, "*out = jwt.New(jwt.SigningMethodNone)", "\n}\n"),
    "rust_rsa": ("a.rs", "use rsa::RsaPrivateKey;\nfn f(out: &mut RsaPrivateKey) {\n    ", "*out = RsaPrivateKey::new(&mut rng, 2048).unwrap();", "\n}\n"),
    "rust_sha1": ("a.rs", "use sha1::{Sha1, Digest};\nfn f(out: &mut Sha1) {\n    ", "*out = Sha1::new();", "\n}\n"),
    "cs_rsa": ("a.cs", "using System.Security.Cryptography;\nclass A { unsafe void F(RSA* o) {\n    ", "*o = RSA.Create(2048);", "\n}}\n"),
}
BLOCK: dict[str, tuple[str, str, str, str]] = {
    "java_rsa": ("A.java", "import java.security.KeyPairGenerator;\nclass A { void f() throws Exception {\n    ", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");', "\n}}\n"),
    "js_rsa": ("a.js", "const crypto = require('crypto');\n", "crypto.generateKeyPairSync('rsa', {modulusLength: 2048});", "\n"),
    "ts_jwt": ("a.ts", "import jwt from 'jsonwebtoken';\n", "const t = jwt.sign(p, k, { algorithm: 'RS256' });", "\n"),
    "php_sha1": ("a.php", "<?php\n", "openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA1);", "\n"),
    "cs_ecdsa": ("a.cs", "using System.Security.Cryptography;\nclass A { void F() {\n    ", "var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);", "\n}}\n"),
    "kotlin_ec": ("a.kt", "import java.security.KeyPairGenerator\nfun f() {\n    ", 'val g = KeyPairGenerator.getInstance("EC")', "\n}\n"),
    "c_field": ("a.c", "struct impl { const char *name; };\nconst struct impl k = {\n\t", '"ssh-mldsa87-p384",', "\n};\n"),
    "go_suites": ("a.go", 'package a\n\nimport "crypto/tls"\n\nvar c = &tls.Config{CipherSuites: []uint16{\n\t', "tls.TLS_RSA_WITH_AES_128_CBC_SHA,", "\n}}\n"),
}


def plain(name: str) -> tuple[str, str]:
    path, before, code, after = {**POINTER, **BLOCK}[name]
    return path, before + code.lstrip("*") + after


def same(name: str) -> dict[str, tuple[str, int, str]]:
    """form: (text, lines it adds above the operation, what stands before the operation on its line)."""
    _, before, code, after = {**POINTER, **BLOCK}[name]
    bare = code.lstrip("*")
    out = {"behind": (before + "/* why */ " + bare + after, 0, "/* why */ "),
           "behind_cyrillic": (before + "/* защо */ " + bare + after, 0, "/* защо */ "),
           "behind_two": (before + "/* a */ /* b */ " + bare + after, 0, "/* a */ /* b */ "),
           "where_it_closes": (before + "/* why\n\t   and more */ " + bare + after, 1, "and more */ "),
           "where_a_star_line_closes": (before + "/*\n\t * why */ " + bare + after, 1, "* why */ "),
           "where_stars_close": (before + "/*\n\t * why\n\t */ " + bare + after, 2, "*/ ")}
    if name in POINTER:
        through = re.sub(r"^\*(\w+)", r"*(\1)", code)
        out |= {"through": (before + code + after, 0, "*"), "through_two": (before + "*" + code + after, 0, "**"),
                "through_brackets": (before + through + after, 0, "*("),
                "behind_through": (before + "/* why */ " + code + after, 0, "/* why */ *")}
    return out


def comments(name: str) -> dict[str, str]:
    """The same words in a comment: none is a use, and each reads as it did before."""
    path, before, code, after = {**POINTER, **BLOCK}[name]
    code, bare = code.replace("\n\t\t", " "), code.lstrip("*").replace("\n\t\t", " ")
    out = {"doc": f"/*\n\t * {bare}\n\t */", "doc_through": f"/*\n\t {code}\n\t */", "doc_tight": f"/*\n\t *{bare}\n\t */", "no_stars": f"/**\n {bare}\n */",
           "one_line": f"/* {bare} */", "two": f"/* x */ /* {bare} */", "slashes": f"// /* x */ {bare}", "slashes_behind": f"/* x */ // {bare}",
           "before_it_closes": f"/* x\n\t{code} */", "quote_hides_the_opener": f"char c = ' /* x\n\t * {bare}\n\t */", "nested": f"/* a /* b\n\t * {bare}\n\t */"}
    if path.endswith((".rs", ".kt")):       # these languages nest block comments
        out |= {"nested_line": f"/* a /* b */ {code} */", "nested_lines": f"/* a\n\t/* b */ {code}\n\t*/", "nested_deeper": f"/* a /* b\n\t */ {code}\n\t*/"}
    return {form: before + text + after for form, text in out.items()}


# Stars and slashes that open no comment and assign nothing, and lines no rule may now read as code.
OTHER: dict[str, tuple[str, str]] = {
    "product": ("a.c", "#include <openssl/rsa.h>\nint f(RSA *r) {\n\treturn 2\n\t*RSA_size(r);\n}\n"),
    "compared": ("a.c", "#include <openssl/rsa.h>\nvoid f(void **p) {\n\tg(1,\n\t*p == RSA_new());\n}\n"),
    "bullets": ("a.conf", "* = RSA-2048\n*name = ecdsa-sha2-nistp256\n"),
    "yaml_alias": ("a.yaml", "a:\n  *key = RSA_new()\n"),
    "python": ("a.py", "x = 1\n*a, b = RSA_new()\n"),
    "generator": ("a.js", "class A {\n  *rsa = 1;\n}\n"),
    "shell_glob": ("a.sh", "# *) openssl genrsa -out k 2048\n# case x in *) openssl genrsa 1024 ;;\nls *.pem\n"),
    "shell_case": ("a.sh", "case $1 in\n/*) openssl genrsa -out k 2048 ;;\n*) openssl genrsa -out k 1024 ;;\nesac\n"),
    "string_with_the_end": ("a.c", '#include <openssl/evp.h>\nvoid f(const EVP_MD **md) {\n\t/* x */ g("*/"); *md = EVP_md5();\n}\n'),
}


def said(result: dict[str, Any]) -> list[list[Any]]:
    """Every row of every section, with its line as written, and the hash and cipher section."""
    out = [[section, r.get("line"), r.get("algorithm") or r.get("group") or r.get("version") or r.get("suites"), r.get("evidence_kind"), r.get("use"), r.get("use_reason"),
            r.get("curve"), r.get("key_size"), r.get("description"), r.get("excerpt")]
           for section, rows in result["evidence"].items() for r in rows]
    out += [["symmetric", r["line"], r["algorithm"], r.get("digest"), r["use"], r["symbol"], None, None, None, None] for r in result["symmetric"]["places"]]
    return out + [["summary", None, result["summary"]["pqc_readiness"], None, None, None, None, None, None, None]]


def texts() -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {f"other/{k}": v for k, v in OTHER.items()}
    for name in {**POINTER, **BLOCK}:
        path, text = plain(name)
        out[f"{name}/plain"] = (path, text)
        out |= {f"{name}/{form}": (path, t) for form, (t, _, _) in same(name).items()}
        out |= {f"{name}/comment_{form}": (path, t) for form, t in comments(name).items()}
    return out


def answers(tmp: Path) -> dict[str, Any]:
    out = {}
    for name, (path, text) in texts().items():
        out[name] = {"files": {path: text}, "said": said(scan(write(tmp / name, {path: text})))}
    return json.loads(json.dumps(out))


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        held = answers(Path(d))
        FIXTURE.write_text("{\n" + ",\n".join(f"{json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}" for k, v in held.items()) + "\n}\n", encoding="utf-8", newline="\n")
