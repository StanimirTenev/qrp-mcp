"""W31, the review of 0.64.0. Finding 1: what a literal holds opens no comment, so the code around it reads as it does around a
plain literal. Findings 2 and 3: what can be reached behind a jump. Finding 5: what a name is bound to.
`python tests/_cases_w31.py fixture` writes the answers the Rust twin is held to (tests_w31.rs, literals.rs)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from _cases_w28 import scan, write

from qrp_mcp import literals

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w31.json"

_GO = 'package a\n\nimport (\n\t"crypto/md5"\n\t"crypto/rand"\n\t"crypto/rsa"\n)\n\n'
_JAVA = "import java.security.*;\nclass A { void f() throws Exception {\n"
_CS = "using System.Security.Cryptography;\nclass A { void F(byte[] d) {\n"
# language: (file, what stands before, a line that holds the literal `@`, operations each on a line, what closes)
LANGUAGE: dict[str, tuple[str, str, str, list[str], str]] = {
    "go": ("a.go", _GO + "func f(d []byte) {\n", "\tg := @", ["\tk, _ := rsa.GenerateKey(rand.Reader, 1024)", "\ts, _ := rsa.SignPKCS1v15(rand.Reader, k, h, d)", "\tx := md5.Sum(d)"], "}\n"),
    "js": ("a.js", 'const crypto = require("crypto");\nconst { ethers } = require("ethers");\nconst nacl = require("tweetnacl");\n', "const u = url.replace(@, v);",
           ["const h = crypto.createHash('md5').update(u).digest('hex');", "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });", "const w = ethers.Wallet.createRandom();",
            "const k = nacl.sign.keyPair();", "const p = crypto.createPublicKey(u);"], "\n"),
    "ts": ("a.ts", "import crypto from 'crypto';\nimport jwt from 'jsonwebtoken';\n", "const u: string = url.replace(@, v);",
           ["const h = crypto.createHash('md5').update(u).digest('hex');", "const t = jwt.sign(p, k, { algorithm: 'RS256' });"], "\n"),
    "cpp": ("a.cpp", "#include <openssl/rsa.h>\n#include <openssl/md5.h>\nvoid f(char *d, int n, unsigned char *o) {\n", "  const char *g = @;", ["  RSA *k = RSA_new();", "  MD5(d, n, o);"], "}\n"),
    "rs": ("a.rs", "use md5;\nuse rsa::RsaPrivateKey;\nfn f<'a>(d: &'a [u8]) {\n", "    let g = @;", ["    let k = RsaPrivateKey::new(&mut rng, 1024).unwrap();", "    let h = md5::compute(d);"], "}\n"),
    "cs": ("a.cs", _CS, "  var g = @;", ["  var k = RSA.Create(1024);", "  var h = MD5.HashData(d);"], "}}\n"),
    "java": ("A.java", _JAVA, "  String g = @;", ['  KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");', '  MessageDigest h = MessageDigest.getInstance("MD5");'], "}}\n"),
    "kt": ("a.kt", "import java.security.*\nfun f() {\n", "  val g = @", ['  val k = KeyPairGenerator.getInstance("RSA")', '  val h = MessageDigest.getInstance("MD5")'], "}\n"),
    "scala": ("a.scala", "import java.security._\nobject A { def f() = {\n", "  val g = @", ['  val k = KeyPairGenerator.getInstance("RSA")', '  val h = MessageDigest.getInstance("MD5")'], "}}\n"),
    "swift": ("a.swift", "import CryptoKit\nfunc f(d: Data) {\n", "  let g = @", ["  let h = Insecure.MD5.hash(data: d)", "  let k = P256.Signing.PrivateKey()"], "}\n"),
    "php": ("a.php", "<?php\n", "$g = @;", ["$h = md5($x);", "openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA1);"], "\n"),
    "py": ("a.py", "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n", "g = @", ["h = hashlib.md5(g)", "k = rsa.generate_private_key(65537, 1024)"], "\n"),
}
# language: the literals, each with a plain one over as many lines
LITERAL: dict[str, dict[str, tuple[str, str]]] = {
    "go": {"glob": ("`/api/*`", '"x"'), "two": ("`/*`+`//`", '"x"'), "lines": ("`a\n/* b\nc`", '"x" +\n"y" +\n"z"'), "quote": ('`"/*`', '"x"'), "slashes": ("`http://a`", '"x"'),
           "rune": ("'\"'+`/*`", '"x"'), "string": ('"/*"', '"x"'), "behind": ("`a\nhttps://b/*c`", '"x" +\n"y"')},
    "js": {"stars": (r"/\/*$/", "/x/"), "slashes": (r"/^https?:\/\//", "/x/"), "class": (r"/[/*]/", "/x/"), "quote": (r"""/["'`]/g""", "/x/"), "quote_slashes": ("""/["']\\/\\*/""", "/x/"),
           "template": ("`src/*`", '"x"'), "template_code": ("`${a}/*${b}`", '"x"'), "nested": ("`${a ? `/*` : `//`}`", '"x"'), "lines": ("`a\n/* ${b /* c */}\n`", '"x" +\n "y" +\n"z"'),
           "url": ("`https://a`", '"x"'), "bracket": (r"/\/*\(\{/", "/x/"), "backtick_in_regex": ("/`/", "/x/"), "escaped": (r"`\`/*`", '"x"'), "lines_behind": ("`a\n https://b`", '"x" +\n "y"')},
    "cpp": {"raw": ('R"(/api/*)"', '"x"'), "raw_named": ('R"q(a)" /* )q"', '"x"'), "raw_lines": ('R"(a\n/* "b\n)"', '"x"\n"y"\n"z"'), "wide": ('u8R"(//)"', '"x"'), "digits": ("1'000'000, *q = \"'/*\"", '"x"'),
            "continued": ('"a\\\n/*"', '"x"\n"y"')},
    "rs": {"raw": ('r"/api/*"', '"x"'), "raw_hash": ('r#"a"/*"#', '"x"'), "bytes": ('br##"a"#/*"##', '"x"'), "lines": ('"a\n/* b\n"', '"x".to_owned() +\n"y" +\n"z"'), "end": ('r"a\\"', '"x"'),
           "char": ("('\"', '/', '*', \"/*\")", '"x"'), "raw_lines": ('r#"a\n"//\n"#', '"x".to_owned() +\n"y" +\n"z"')},
    "cs": {"verbatim": ('@"C:\\"', '"x"'), "verbatim_glob": ('@"C:\\*/*"', '"x"'), "verbatim_lines": ('@"a\n/* ""b\n"', '"x" +\n"y" +\n"z"'), "raw": ('"""a "/*" b"""', '"x"'), "raw_lines": ('""""\n"""/*\n""""', '"x" +\n"y" +\n"z"'),
           "filled": ('$@"{a}\\/*"', '"x"')},
    "java": {"block": ('"""\n  /api/* "a"\n  """', '"x" +\n"y" +\n"z"'), "block_end": ('"""\n  a \\""" /*\n  b"""', '"x" +\n"y" +\n"z"'), "char": ("'\"' + \"/*\"", '"x"'), "url": ('"""\n  https://a"""', '"x" +\n"y"')},
    "kt": {"raw": ('"""/api/*"""', '"x"'), "raw_quote": ('"""a\\"""', '"x"'), "raw_lines": ('"""\n  "/*\n  """', '"x" +\n"y" +\n"z"'), "in_code": ('"${m["/*"]}"', '"x"'), "url": ('"""\n  https://a"""', '"x" +\n"y"')},
    "scala": {"raw": ('"""/api/*"""', '"x"'), "raw_lines": ('"""\n  "/*\n  """', '"x" +\n"y" +\n"z"')},
    "swift": {"raw": ('#"/api/*"#', '"x"'), "raw_quote": ('#"a"/*"#', '"x"'), "lines": ('"""\n  "/*\n  """', '"x" +\n"y" +\n"z"'), "in_code": ('"\\(m["/*"]!)"', '"x"')},
    "php": {"lines": ("'a\n/* b\n'", "'x' .\n'y' .\n'z'"), "heredoc": ("<<<EOT\n/* it's\nEOT", "'x' .\n'y' .\n'z'"), "nowdoc": ("<<<'E'\n//\" /*\n  E", "'x' .\n'y' .\n'z'"), "slashes": ("'#^//#'", "'x'")},
    "py": {"lines": ('"""a\n# b\n#"""', '("x"\n"y"\n"z")'), "raw": ('r"\\"#"', '"x"'), "glob": ('"/*"', '"x"')},
}
LITERAL["ts"] = LITERAL["js"]
TAIL = {"none": "", "comment": "run(a /* n */, b);\n", "own_line": "/* n */ run(a, b);\n"}
# The comments of the language beside a literal stay comments: (file, text, line)
STAYS = {
    "js_division": ("a.js", "const c = require('crypto');\nconst a = b / 2 / d; /* c.createHash('md5') */\n", 2),
    "js_division_two": ("a.js", "const c = require('crypto');\nconst a = (b) / d /* c.createHash('md5') / */;\n", 2),
    "js_index": ("a.js", "const c = require('crypto');\nconst a = b[1] / d // c.createHash('md5') /\n", 2),
    "js_regex": ("a.js", "const c = require('crypto');\nconst a = /\\/*$/.test(b); // c.createHash('md5')\n", 2),
    "js_regex_if": ("a.js", "const c = require('crypto');\nif (b) /\\/*$/.test(b); /* c.createHash('md5') */\n", 2),
    "js_template": ("a.js", "const c = require('crypto');\nconst a = `/*`; // c.createHash('md5')\n", 2),
    "js_template_lines": ("a.js", "const c = require('crypto');\nconst a = `\n/*\n`; /* x\nc.createHash('md5')\n*/\n", 5),
    "js_jsx": ("a.jsx", "const c = require('crypto');\nconst a = <b>x</b>; /* c.createHash('md5') */\n", 2),
    "go_raw": ("a.go", _GO + "const g = `/*` // md5.Sum(d)\n", 9),
    "go_lines": ("a.go", _GO + "const g = `\n/*` /* a\nmd5.Sum(d)\n*/\n", 11),
    "cpp_raw": ("a.cpp", '#include <openssl/md5.h>\nauto g = R"(/*)"; // MD5(d, n, o);\n', 2),
    "rs_raw": ("a.rs", 'use md5;\nconst G: &str = r#"/*"#; // md5::compute(d);\n', 2),
    "cs_verbatim": ("a.cs", _CS + '  var g = @"C:\\"; // MD5.HashData(d);\n}}\n', 3),
    "java_block": ("A.java", _JAVA + '  String g = """\n  /*"""; // MessageDigest.getInstance("MD5");\n}}\n', 4),
    "kt_raw": ("a.kt", 'import java.security.*\nval g = """/*""" // MessageDigest.getInstance("MD5")\n', 2),
    "php_heredoc": ("a.php", "<?php\n$g = <<<E\n/*\nE;\n// md5($x);\n", 5),
}


def literal_cases() -> dict[str, tuple[str, str]]:
    """name: (the file, its text); `.../x` has the literal, `.../plain` the plain one in its place."""
    out = {}
    for lang, (path, before, holds, codes, after) in LANGUAGE.items():
        for name, (literal, simple) in LITERAL[lang].items():
            for end, tail in TAIL.items():
                if lang == "py" and end != "none":
                    continue
                body = "\n".join(codes)
                for form, value in ((name, literal), ("plain", simple)):
                    out[f"{lang}/{name}/{end}/above/{'x' if form == name else form}"] = path, before + holds.replace("@", value) + "\n" + body + "\n" + tail + after
                    if end == "none":                                   # and the operation behind the literal on its line
                        join = "; " if lang in ("go", "kt", "scala", "swift", "py") else " "
                        out[f"{lang}/{name}/{end}/beside/{'x' if form == name else form}"] = path, before + holds.replace("@", value) + join + codes[0].strip() + "\n" + after
    return out


def said(result: dict[str, Any]) -> list[list[Any]]:
    """Every row of the document, without its excerpt."""
    out = [[section, *(r.get(k) for k in ("line", "algorithm", "evidence_kind", "use", "use_reason", "key_size"))] for section, rows in result["evidence"].items() for r in rows]
    return out + [["symmetric", *(r.get(k) for k in ("line", "algorithm", "digest", "use", "use_reason", "symbol"))] for r in result["symmetric"]["places"]] \
        + [["summary", None, result["summary"]["pqc_readiness"], None, None, None, None]]


def answers(tmp: Path, cases: dict[str, tuple[str, str]]) -> dict[str, Any]:
    return {name: {"files": {path: text}, "said": said(scan(write(tmp / str(n), {path: text})))} for n, (name, (path, text)) in enumerate(cases.items())}


# -- Findings 2 and 3: what stands behind a jump -------------------------------------------------------------------------------
_CS_OPEN = "using System.Security.Cryptography;\nclass A {\n  byte[] F(byte[] d, int n) {\n"
_C_OPEN = "#include <openssl/md5.h>\nint f(char *d, int n, char *o) {\n"
_JS_OPEN = "const crypto = require('crypto');\n"
_PHP_OPEN = "<?php\nfunction f($x, $n) {\n"
_RS_OPEN = "use md5;\nfn f(d: &[u8], n: u8) {\n"
_PY_OPEN = "import hashlib\n\n\ndef f(d):\n"
_KT_OPEN = "import java.security.*\nfun f(d: ByteArray) {\n"
# name: (file, text); the line of each MD5 that runs holds RUNS, of each that cannot run DEAD, of the others nothing is asked.
JUMPS: dict[str, tuple[str, str]] = {
    # C#, 13.6.4: a local function may be declared behind the return that calls it
    "cs_local": ("a.cs", _CS_OPEN + "    return H(d);\n    byte[] H(byte[] x) {\n      return MD5.HashData(x); // RUNS\n    }\n  }\n}\n"),
    "cs_local_report": ("a.cs", "using System.Security.Cryptography;\nclass A {\n  public byte[] Sign(byte[] s) {\n    Check(s);\n    return Make().SignData(Hash(s), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);\n\n"
                        "    RSA Make() {\n      return RSA.Create(1024);\n    }\n    byte[] Hash(byte[] x) {\n      return MD5.HashData(x); // RUNS\n    }\n  }\n}\n"),
    "cs_local_static": ("a.cs", _CS_OPEN + "    n++;\n    return H(d);\n    static byte[] H(byte[] x) => MD5.HashData(x); // RUNS\n  }\n}\n"),
    "cs_local_async": ("a.cs", _CS_OPEN + "    return await H(d);\n\n    async Task<byte[]> H(byte[] x)\n    {\n      return MD5.HashData(x); // RUNS\n    }\n  }\n}\n"),
    "cs_local_generic": ("a.cs", _CS_OPEN + "    return H<int>(d);\n    byte[] H<T>(byte[] x) where T : struct {\n      return MD5.HashData(x); // RUNS\n    }\n  }\n}\n"),
    "cs_local_tuple": ("a.cs", _CS_OPEN + "    return H(d).a;\n    (byte[] a, int b) H(byte[] x) { return (MD5.HashData(x), 1); } // RUNS\n  }\n}\n"),
    "cs_local_attribute": ("a.cs", _CS_OPEN + "    return H(d);\n    [Pure] byte[] H(byte[] x) { return MD5.HashData(x); } // RUNS\n  }\n}\n"),
    "cs_local_second": ("a.cs", _CS_OPEN + "    return H(d);\n    n = 2;\n    byte[] H(byte[] x) { return MD5.HashData(x); } // RUNS\n  }\n}\n"),
    "cs_goto": ("a.cs", _CS_OPEN + "    if (n > 0) goto last;\n    return d;\n  last:\n    return MD5.HashData(d); // RUNS\n  }\n}\n"),
    "cs_switch": ("a.cs", _CS_OPEN + "    switch (n) {\n      case 1:\n        n = 2; break;\n      case 2:\n        return MD5.HashData(d); // RUNS\n      default:\n        return MD5.HashData(d); // RUNS\n    }\n    return d;\n  }\n}\n"),
    "cs_if": ("a.cs", _CS_OPEN + "#if A\n    n++; return d;\n#else\n    return MD5.HashData(d); // RUNS\n#endif\n  }\n}\n"),
    "cs_yield": ("a.cs", _CS_OPEN + "    n++;\n    yield return d;\n    yield return MD5.HashData(d); // RUNS\n  }\n}\n"),
    "cs_dead": ("a.cs", _CS_OPEN + "    return d;\n    var h = MD5.HashData(d); // DEAD\n  }\n}\n"),
    "cs_dead_block": ("a.cs", _CS_OPEN + "    throw new E(\"x\");\n    if (n > 1) {\n      h = MD5.HashData(d); // DEAD\n    }\n  }\n}\n"),
    # C and C++: labels, case, the preprocessor, macros that may hide a label, GNU's nested functions
    "c_label": ("a.c", _C_OPEN + "  if (n) goto out;\n  n++; return 1;\nout: MD5(d, n, o); // RUNS\n  return 0;\n}\n"),
    "c_label_beside": ("a.c", _C_OPEN + "  if (n) goto out;\n  n++; return 1; out: MD5(d, n, o); // RUNS\n  return 0;\n}\n"),
    "c_label_in_a_block": ("a.c", _C_OPEN + "  if (n) goto out;\n  n++; return 1;\n  { n++;\n out:\n    MD5(d, n, o); } // RUNS\n  return 0;\n}\n"),
    "c_case": ("a.c", _C_OPEN + "  switch (n) {\n  case 1: n++; break;\n  case 'a': MD5(d, n, o); break; // RUNS\n  default: MD5(d, n, o); // RUNS\n  }\n  return 0;\n}\n"),
    "c_case_macro": ("a.c", _C_OPEN + "  switch (n) {\n  CASE(1):\n    n++; break;\n  CASE(2):\n    MD5(d, n, o); break; // RUNS\n  }\n  return 0;\n}\n"),
    "c_case_macro_bare": ("a.c", _C_OPEN + "  switch (n) {\n  CASE(1)\n    n++; break;\n  CASE(2)\n    MD5(d, n, o); break; // RUNS\n  }\n  return 0;\n}\n"),
    "c_label_macro": ("a.c", _C_OPEN + "  n++; return 1;\nON_ERROR\n  MD5(d, n, o); // RUNS\n  return 0;\n}\n"),
    "c_if": ("a.c", _C_OPEN + "  n++;\n#if A\n  n = 1; return 1;\n#elif B\n  MD5(d, n, o); // RUNS\n#endif\n  MD5(d, n, o); // RUNS\n  return 0;\n}\n"),
    "c_define": ("a.c", _C_OPEN + "#define RET n++; return 1;\n  MD5(d, n, o); // RUNS\n  return 0;\n}\n"),
    "c_define_lines": ("a.c", _C_OPEN + "#define RET do { n++; \\\n  return 1; } while (0)\n  MD5(d, n, o); // RUNS\n  return 0;\n}\n"),
    "c_nested": ("a.c", _C_OPEN + "  n++; return g(d);\n  int g(char *x) { MD5(x, n, o); return 1; } // RUNS\n}\n"),
    "c_error_block": ("a.c", _C_OPEN + "  if (n) goto bad;\n  if (0) {\nbad:\n    MD5(d, n, o); // RUNS\n  }\n  return 0;\n}\n"),
    "c_dead": ("a.c", _C_OPEN + "  return 0;\n  MD5(d, n, o); // RUNS\n}\n"),
    "c_dead_loop": ("a.c", _C_OPEN + "  for (;;) {\n    n++; break;\n    while (n) { MD5(d, n, o); } // RUNS\n  }\n  return 0;\n}\n"),
    "c_dead_cast": ("a.c", _C_OPEN + "  return n ? 1 : 2;\n  (void) n; n = (int) MD5(d, n, o); // RUNS\n}\n"),
    "cpp_catch": ("a.cpp", _C_OPEN + "  try { n++; return 1; } catch (E &e) { MD5(d, n, o); } // RUNS\n  MD5(d, n, o); // RUNS\n}\n"),
    "cpp_struct": ("a.cpp", _C_OPEN + "  n++; return 1;\n  struct H { void f(char *x) { MD5(x, 1, x); } }; // RUNS\n}\n"),
    "cpp_raw": ("a.cpp", _C_OPEN + "  auto g = R\"({)\"; if (n) { n++; return 1; }\n  MD5(d, n, o); // RUNS\n  return 0;\n}\n"),
    # Java
    "java_label": ("A.java", _JAVA + "  a: while (n) { n--; continue a; }\n  MessageDigest.getInstance(\"MD5\"); // RUNS\n}}\n"),
    "java_switch": ("A.java", _JAVA + "  switch (n) { case 1 -> { n++; return; } case 2 -> MessageDigest.getInstance(\"MD5\"); } // RUNS\n}}\n"),
    "java_finally": ("A.java", _JAVA + "  try { n++; return; } finally { MessageDigest.getInstance(\"MD5\"); } // RUNS\n}}\n"),
    "java_never": ("A.java", _JAVA + "  if (false) { MessageDigest.getInstance(\"MD5\"); } // DEAD\n}}\n"),
    # JavaScript: functions and `var` are lifted, labels, `case`, methods named like a jump, lines without `;`
    "js_function": ("a.js", _JS_OPEN + "function f(d) {\n  return g(d);\n  async function g(x) { return crypto.createHash('md5'); } // RUNS\n}\n"),
    "js_function_second": ("a.js", _JS_OPEN + "function f(d) {\n  return g(d);\n  var n = 1;\n  function* g(x) { yield crypto.createHash('md5'); } // RUNS\n}\n"),
    "js_case_no_semicolon": ("a.js", _JS_OPEN + "function f(d) {\n  switch (d) {\n    case 1:\n      d = 2\n      ; return d\n    case 2:\n      d = 3; crypto.createHash('md5') // RUNS\n  }\n}\n"),
    "js_return_line": ("a.js", _JS_OPEN + "function f(d) {\n  d++; return\n  function g(x) { return 1 }; crypto.createHash('md5') // ASKED\n}\n"),
    "js_label": ("a.js", _JS_OPEN + "function f(d) {\n  a: for (;;) { d++; break a; }\n  crypto.createHash('md5'); // RUNS\n}\n"),
    "js_method": ("a.js", _JS_OPEN + "class A {\n  n = 1;\n  return(v) { return v; }\n  m = 2;\n  g(x) { return crypto.createHash('md5'); } // RUNS\n}\n"),
    "js_method_allman": ("a.js", _JS_OPEN + "class A {\n  n = 1;\n  throw(v)\n  { return v; }\n  g(x)\n  { return crypto.createHash('md5'); } // RUNS\n}\n"),
    "js_field": ("a.js", _JS_OPEN + "class A {\n  n = 1;\n  break = 1;\n  h = crypto.createHash('md5'); // RUNS\n}\n"),
    "js_finally": ("a.js", _JS_OPEN + "function f(d) {\n  try { d++; return d; } finally { crypto.createHash('md5'); } // RUNS\n}\n"),
    "js_regex": ("a.js", _JS_OPEN + "function f(d) {\n  if (/[{]/.test(d)) { d++; return d; }\n  crypto.createHash('md5'); // RUNS\n}\n"),
    "js_template": ("a.js", _JS_OPEN + "function f(d) {\n  if (`${d}{`) { d++; return d; }\n  crypto.createHash('md5'); // RUNS\n}\n"),
    "js_dead": ("a.js", _JS_OPEN + "function f(d) {\n  return d;\n  const h = crypto.createHash('md5'); // RUNS\n}\n"),
    "js_dead_no_semicolon": ("a.js", _JS_OPEN + "function f(d) {\n  return d\n  const n = 1\n  crypto.createHash('md5') // RUNS\n}\n"),
    "js_dead_throw": ("a.js", _JS_OPEN + "function f(d) {\n  throw new Error(`no ${d}`);\n  if (d) { crypto.createHash('md5'); } // RUNS\n}\n"),
    "ts_dead": ("a.ts", "import crypto from 'crypto';\nfunction f(d: string) {\n  return { a: 1 };\n  const h: string = crypto.createHash('md5').digest('hex'); // RUNS\n}\n"),
    # Rust: items are seen in the whole block
    "rs_item": ("a.rs", _RS_OPEN + "    return g(d);\n    fn g(x: &[u8]) { md5::compute(x); } // RUNS\n}\n"),
    "rs_const": ("a.rs", _RS_OPEN + "    return K;\n    static K: D = md5::compute(b\"a\"); // RUNS\n}\n"),
    "rs_match": ("a.rs", _RS_OPEN + "    match n { 1 => { n += 1; return; } _ => { md5::compute(d); } } // RUNS\n}\n"),
    "rs_dead": ("a.rs", _RS_OPEN + "    return;\n    let h = md5::compute(d); // DEAD\n}\n"),
    "rs_dead_if": ("a.rs", _RS_OPEN + "    return;\n    if n > 1 { md5::compute(d); } // DEAD\n}\n"),
    # PHP: the syntax without braces, goto, functions, a page
    "php_if": ("a.php", _PHP_OPEN + "  if (!$x):\n    log_it();\n    return '';\n  endif;\n  return md5($x); // RUNS\n}\n"),
    "php_else": ("a.php", _PHP_OPEN + "  if (!$x):\n    log_it();\n    return '';\n  else:\n    return md5($x); // RUNS\n  endif;\n}\n"),
    "php_elseif": ("a.php", _PHP_OPEN + "  if (!$x):\n    log_it();\n    return '';\n  elseif ($n):\n    return md5($x); // RUNS\n  endif;\n}\n"),
    "php_foreach": ("a.php", _PHP_OPEN + "  foreach ($x as $y):\n    log_it();\n    break;\n  endforeach;\n  return md5($x); // RUNS\n}\n"),
    "php_while": ("a.php", _PHP_OPEN + "  while ($n):\n    $n--;\n    continue;\n  EndWhile;\n  return md5($x); // RUNS\n}\n"),
    "php_switch": ("a.php", _PHP_OPEN + "  switch ($n):\n    case 1:\n      $n++;\n      break;\n    CASE 2:\n      return md5($x); // RUNS\n  endswitch;\n}\n"),
    "php_goto": ("a.php", _PHP_OPEN + "  if ($n) goto a;\n  return 1;\n  a:\n  return md5($x); // RUNS\n}\n"),
    "php_function": ("a.php", _PHP_OPEN + "  $n++;\n  return g($x);\n  function g($y) { return md5($y); } // RUNS\n}\n"),
    "php_page": ("a.php", _PHP_OPEN + "  if ($n) { $n++; return 1; ?>\n <b>it's {</b>\n<?php }\n  return md5($x); // RUNS\n}\n"),
    "php_heredoc": ("a.php", _PHP_OPEN + "  if ($n) { $a = <<<E\n{ it's\nE;\n    return 1; }\n  return md5($x); // RUNS\n}\n"),
    "php_dead": ("a.php", _PHP_OPEN + "  return 1;\n  $h = md5($x); // DEAD\n}\n"),
    "php_dead_if": ("a.php", _PHP_OPEN + "  throw new E('x');\n  if ($n) { $h = md5($x); } // DEAD\n}\n"),
    # Python
    "py_finally": ("a.py", _PY_OPEN + "    try:\n        return d\n    finally:\n        hashlib.md5(d)  # RUNS\n"),
    "py_except": ("a.py", _PY_OPEN + "    try:\n        raise E\n    except E:\n        hashlib.md5(d)  # RUNS\n    else:\n        hashlib.md5(d)  # RUNS\n"),
    "py_loop_else": ("a.py", _PY_OPEN + "    for x in d:\n        break\n    else:\n        hashlib.md5(d)  # RUNS\n    while False:\n        pass\n    else:\n        hashlib.md5(d)  # RUNS\n"),
    "py_match": ("a.py", _PY_OPEN + "    match d:\n        case 1:\n            return d\n        case 2:\n            hashlib.md5(d)  # RUNS\n"),
    "py_dead": ("a.py", _PY_OPEN + "    try:\n        return d\n        hashlib.md5(d)  # DEAD\n    finally:\n        pass\n"),
    # Read only for `if false {`
    "go_label": ("a.go", 'package a\n\nimport "crypto/md5"\n\nfunc f(d []byte) {\n\tif d == nil {\n\t\tgoto out\n\t}\n\tprintln(1)\n\treturn\nout:\n\tmd5.Sum(d) // RUNS\n}\n'),
    "go_defer": ("a.go", 'package a\n\nimport "crypto/md5"\n\nfunc f(d []byte) {\n\tdefer func() {\n\t\tmd5.Sum(d) // RUNS\n\t}()\n\tprintln(1); return\n}\n'),
    "go_select": ("a.go", 'package a\n\nimport "crypto/md5"\n\nfunc f(d []byte, c chan int) {\n\tselect {\n\tcase <-c:\n\t\tprintln(1); return\n\tdefault:\n\t\tmd5.Sum(d) // RUNS\n\t}\n}\n'),
    "go_else": ("a.go", 'package a\n\nimport "crypto/md5"\n\nfunc f(d []byte) {\n\tif false {\n\t\tmd5.Sum(d) // DEAD\n\t} else {\n\t\tmd5.Sum(d) // RUNS\n\t}\n}\n'),
    "kt_local": ("a.kt", _KT_OPEN + "    fun g(x: ByteArray) = MessageDigest.getInstance(\"MD5\") // RUNS\n    println(1); return\n}\n"),
    "kt_label": ("a.kt", _KT_OPEN + "    d.forEach { println(it); return@forEach }\n    MessageDigest.getInstance(\"MD5\") // RUNS\n}\n"),
    "kt_never": ("a.kt", _KT_OPEN + "    if (false) { MessageDigest.getInstance(\"MD5\") } // DEAD\n}\n"),
    "scala_local": ("a.scala", "import java.security._\nobject A { def f(d: Int) = {\n  def g() = { println(1); return }\n  MessageDigest.getInstance(\"MD5\") // RUNS\n}}\n"),
    "swift_defer": ("a.swift", "import CryptoKit\nfunc f(d: Data) {\n  defer { let h = Insecure.MD5.hash(data: d) } // RUNS\n  print(1); return\n}\n"),
    "swift_local": ("a.swift", "import CryptoKit\nfunc f(d: Data) {\n  print(1); return g()\n  func g() { let h = Insecure.MD5.hash(data: d) } // RUNS\n}\n"),
    "rb_ensure": ("a.rb", "require 'digest'\ndef f(d)\n  return d\nrescue\n  Digest::MD5.hexdigest(d) # RUNS\nensure\n  Digest::MD5.hexdigest(d) # RUNS\nend\n"),
    "sh_function": ("a.sh", "f() {\n  echo a; return\n  g\n}\ng() {\n  openssl dgst -md5 a # RUNS\n}\n"),
}

# -- Finding 5: what a name is bound to. The line, and whether its MD5 is certainly another function (bound_again), open, or used.
_FROM = "from hashlib import md5\n"
BOUND: dict[str, tuple[str, int, str]] = {
    "behind_the_call": (_FROM + "def f(x):\n    return md5(x)\nTAG = f(b\"a\")\nmd5 = str\n", 3, "use"),
    "behind_the_function": (_FROM + "def f(x):\n    return md5(x)\nmd5 = own\n", 3, "use"),
    "behind_a_class": (_FROM + "class A:\n    def f(self, x):\n        return md5(x)\nA().f(b\"a\")\nmd5 = own\n", 4, "use"),
    "parameter": (_FROM + "def g(md5, x): return md5(x)\ng(md5, b\"x\")\n", 2, "use"),          # the name of the parameter stands on the line too
    "parameter_lines": (_FROM + "def g(md5,\n      x):\n    return md5(x)\n", 4, "open"),
    "parameter_none": (_FROM + "def g(x, md5=None):\n    return md5(x)\n", 3, "open"),
    "parameter_keyword": (_FROM + "def g(x, *, md5):\n    return md5(x)\n", 3, "open"),
    "parameter_around": (_FROM + "def g(md5):\n    def h(x):\n        return md5(x)\n    return h\n", 4, "open"),
    "attribute": (_FROM + "class A:\n    def f(self, x):\n        md5 = self.impl\n        return md5(x)\n", 5, "use"),
    "attribute_of_another": (_FROM + "def f(a, x):\n    md5 = a.b.impl\n    return md5(x)\n", 4, "use"),
    "from_a_parameter": (_FROM + "def f(impl, x):\n    md5 = impl\n    return md5(x)\n", 4, "use"),
    "star": (_FROM + "from fastlib import *\nmd5 = digest_fn\nmd5(b\"a\")\n", 4, "use"),
    "star_behind": (_FROM + "md5 = own\nfrom fastlib import *\nmd5(b\"a\")\n", 4, "use"),
    "global": (_FROM + "md5 = own\ndef r():\n    global md5\n    from hashlib import md5\nr()\nmd5(b\"a\")\n", 7, "use"),
    "lambda_of_a_parameter": (_FROM + "def f(h, x):\n    md5 = lambda d: h(d)\n    return md5(x)\n", 4, "use"),
    "again_the_library": (_FROM + "md5 = own\nmd5(b\"a\")\nfrom hashlib import md5\n", 3, "use"),
    "own": (_FROM + "md5 = own\nmd5(b\"a\")\n", 3, "bound_again"),
    "own_in_front": (_FROM + "md5 = own\ndef f(x):\n    return md5(x)\n", 4, "bound_again"),
    "own_function": (_FROM + "def own(d):\n    return d[:16]\nmd5 = own\nprint(md5(b\"a\"))\n", 5, "bound_again"),
    "own_lambda": (_FROM + "def f(x):\n    md5 = lambda d: d\n    return md5(x)\n", 4, "bound_again"),
}


# -- A call of the NIST API (pqm4, PQClean, SUPERCOP, liboqs, mlkem-native) whose family only a comment or another place names:
# the call runs, so it is no mention. name: (file, text); CALL: not_established, USE: use, SAID: a mention, NOTHING: no row.
_K = '#include "api.h"\n/* ML-KEM-768 key generation */\nint make(unsigned char *pk, unsigned char *sk) {\n'
_D = '#include "api.h"\n// ML-DSA-65\nint make(unsigned char *pk, unsigned char *sk) {\n'
NAMED: dict[str, tuple[str, str]] = {
    "report": ("k.c", '#include "api.h"\n/* ML-KEM-768 key generation SAID */\nint make(unsigned char *pk, unsigned char *sk) {\n    return crypto_kem_keypair(pk, sk); // CALL\n}\n'
                      "int open_(unsigned char *ss, const unsigned char *ct, const unsigned char *sk) {\n    return crypto_kem_dec(ss, ct, sk); // CALL\n}\n"),
    "kem_enc": ("k.c", _K + "  int rc = crypto_kem_enc(ct, ss, pk); // CALL\n  if (crypto_kem_dec(ss, ct, sk) != 0) return 1; // CALL\n  return rc;\n}\n"),
    "kem_derand": ("k.cpp", _K + "  crypto_kem_keypair_derand(pk, sk, coins); // CALL\n  return 0;\n}\n"),
    "kem_over_lines": ("k.c", _K + "  return crypto_kem_keypair(pk, // CALL\n      sk);\n}\n"),
    "namespaced": ("k.c", _K + "  return NS_crypto_kem_keypair(pk, sk); // CALL\n}\n"),
    "signature": ("s.c", _D + "  crypto_sign_keypair(pk, sk); // CALL\n  crypto_sign_signature(s, &n, m, l, sk); // CALL\n  return crypto_sign_verify(s, n, m, l, pk); // CALL\n}\n"),
    "sign_and_open": ("s.c", _D + "  crypto_sign(sm, &n, m, l, sk); // CALL\n  return crypto_sign_open(m, &l, sm, n, pk); // CALL\n}\n"),
    "liboqs": ("o.c", "#include <oqs/oqs.h>\n/* ML-KEM-768 */\nint f(OQS_KEM *k) {\n  return OQS_KEM_keypair(k, pk, sk); // CALL\n}\n"),
    "comment_behind": ("k.c", '#include "api.h"\nint f(void) {\n  return crypto_kem_keypair(pk, sk); // CALL\n}\n/* ML-KEM-768 */\n'),
    "comment_on_the_line": ("k.c", '#include "api.h"\nint f(void) {\n  return crypto_kem_keypair(pk, sk); /* ML-KEM-768 CALL */\n}\n'),
    "comment_in_front": ("k.c", '#include "api.h"\nint f(void) {\n  /* ML-KEM-768 */ crypto_kem_keypair(pk, sk); // CALL\n  return 0;\n}\n'),
    "behind_a_literal": ("k.c", _K + '  puts("/*"); crypto_kem_keypair(pk, sk); // CALL\n  return 0;\n}\n'),
    "under_if_zero": ("k.c", _K + "  if (0) {\n    crypto_kem_keypair(pk, sk); // SAID\n  }\n  return 0;\n}\n"),
    "named_by_an_include": ("k.c", '#include "ml-kem-768/api.h"\nint make(void) {\n  return crypto_kem_keypair(pk, sk); // USE\n}\n'),
    "named_by_a_constant": ("k.c", '#include "api.h"\n#define ALG "ML-KEM-768"\nint make(void) {\n  return crypto_kem_keypair(pk, sk); // USE\n}\n'),
    "its_own_name": ("k.c", '#include "api.h"\nint make(void) {\n  return PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk); // CALL\n}\n'),
    "commented_out": ("k.c", _K + "  // return crypto_kem_keypair(pk, sk); NOTHING\n  return 0;\n}\n"),
    "commented_out_block": ("k.c", _K + "  /* crypto_kem_keypair(pk, sk); NOTHING */\n  return 0;\n}\n"),
    "commented_out_lines": ("k.c", _K + "  /*\n  crypto_kem_keypair(pk, sk); NOTHING\n  */\n  return 0;\n}\n"),
    "commented_out_behind_code": ("k.c", _K + "  pk[0] = 0; // crypto_kem_keypair(pk, sk); NOTHING\n  return 0;\n}\n"),
    "declaration": ("api.h", "/* ML-KEM-768 */\nint crypto_kem_keypair(unsigned char *pk, unsigned char *sk); // NOTHING\nint crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk); // NOTHING\n"),
    "declaration_without_names": ("api.h", "/* ML-KEM-768 */\nint crypto_kem_keypair(unsigned char *, unsigned char *); // NOTHING\n"),
    "two_families": ("k.c", '#include "api.h"\n/* ML-KEM-768, or FrodoKEM */\nint make(void) {\n  return crypto_kem_keypair(pk, sk); // NOTHING\n}\n'),
}


# -- Finding 4: the constants of standards and vendors in a setting; finding 6: what only labels a workflow ------------------------
_TF = 'resource "aws_kms_key" "a" {\n  @\n}\n'
_ON = "name: checks\non: push\n"
_STEPS = "    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
_FLOW = ".github/workflows/a.yml"
# name: (file, text, line, family, use)
SETTINGS: dict[str, tuple[str, str, int, str, str]] = {
    "aws_secg": ("a.tf", _TF.replace("@", 'customer_master_key_spec = "ECC_SECG_P256K1"'), 2, "ECDSA", "use"),
    "aws_sign": ("a.tf", _TF.replace("@", 'signing_algorithm = "RSASSA_PKCS1_V1_5_SHA_256"'), 2, "RSA", "use"),
    "gcp_sign": ("a.tf", _TF.replace("@", 'algorithm = "EC_SIGN_SECP256K1_SHA256"'), 2, "ECDSA", "use"),
    "gcp_member": ("a.toml", 'algorithm = "CryptoKeyVersionAlgorithm.RSA_SIGN_PKCS1_2048_SHA256"\n', 1, "RSA", "use"),
    "pkcs11_mechanism": ("a.conf", "mechanism = CKM_RSA_PKCS\n", 1, "RSA", "use"),
    "pkcs11_hash": ("a.ini", "[hsm]\nmechanism = CKM_ECDSA_SHA256\n", 2, "ECDSA", "use"),
    "pkcs11_key_type": ("a.toml", 'key_type = "CKK_RSA"\n', 1, "RSA", "use"),
    "dnssec": ("a.conf", "algorithm = RSASHA1-NSEC3-SHA1\n", 1, "RSA", "use"),
    "tpm": ("a.ini", "[tpm]\nkey_algorithm = TPM_ALG_RSA\n", 2, "RSA", "use"),
    "tpm2": ("a.toml", 'algorithm = "TPM2_ALG_ECDSA"\n', 1, "ECDSA", "use"),
    "android": ("a.conf", "algorithm = KEY_ALGORITHM_RSA\n", 1, "RSA", "use"),
    "ssh_gss": ("a.conf", "kex_algorithms = gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==\n", 1, "DH", "use"),
    "w3c_eddsa": ("a.toml", 'algorithm = "eddsa-rdfc-2022"\n', 1, "EdDSA", "use"),
    "w3c_ecdsa": ("a.toml", 'algorithm = "ecdsa-jcs-2019"\n', 1, "ECDSA", "use"),
    "own_name": ("a.toml", '[owner]\ntype = "rsa-2048-team"\n', 2, "RSA", "not_established"),
    "own_name_of_a_key": ("a.tf", _TF.replace("@", 'algorithm = "acme-rsa-2048-thing"'), 2, "RSA", "not_established"),
    **{f"group_{g}": (_FLOW, _ON + f"concurrency:\n  group: {g}\n  cancel-in-progress: true\njobs:\n  a:\n" + _STEPS, 4, "ML-KEM" if "mlkem" in g else "ML-DSA", "not_established")
       for g in ("mldsa-fast", "mldsa-core-security", "mlkem-hybrid-system", "legacy-mldsa-external", "mldsa")},
    "group_last": (_FLOW, _ON + "concurrency:\n  cancel-in-progress: true\n  # one at a time\n\n  group: 'mldsa'\njobs:\n  a:\n" + _STEPS, 7, "ML-DSA", "not_established"),
    "group_scalar": (_FLOW, _ON + "concurrency: mldsa-fast\njobs:\n  a:\n" + _STEPS, 3, "ML-DSA", "not_established"),
    "group_flow": (_FLOW, _ON + "concurrency: { group: mldsa-fast, cancel-in-progress: true }\njobs:\n  a:\n" + _STEPS, 3, "ML-DSA", "not_established"),
    "group_block": (_FLOW, _ON + "concurrency:\n  group: >-\n    mldsa-fast\njobs:\n  a:\n" + _STEPS, 5, "ML-DSA", "not_established"),
    "group_of_a_job": (".github/workflows/b.yaml", _ON + "jobs:\n  a:\n    concurrency:\n      group: mldsa-fast\n" + _STEPS, 6, "ML-DSA", "not_established"),
    "scalar_of_a_job": (_FLOW, _ON + "jobs:\n  a:\n    concurrency: mldsa-fast\n" + _STEPS, 5, "ML-DSA", "not_established"),
    "name_of_a_job": (_FLOW, _ON + "jobs:\n  a:\n    name: mldsa-fast\n" + _STEPS, 5, "ML-DSA", "mention"),
    "name_of_a_workflow": (_FLOW, "name: mldsa\non: push\njobs:\n  a:\n" + _STEPS, 1, "ML-DSA", "mention"),
    "name_that_reads_as_a_command": (_FLOW, _ON + "jobs:\n  a:\n    name: openssl genrsa 2048\n" + _STEPS, 5, "RSA", "mention"),
    "matrix_group": (_FLOW, _ON + "jobs:\n  a:\n    strategy:\n      matrix:\n        group: [mlkem768, x25519]\n" + _STEPS, 7, "ML-KEM", "use"),
    "a_job_named_concurrency": (_FLOW, _ON + "jobs:\n  concurrency:\n    env:\n      SIG_ALG: mldsa65\n" + _STEPS, 6, "ML-DSA", "use"),
    "a_command_in_a_step": (_FLOW, _ON + "jobs:\n  a:\n    steps:\n      - name: key\n        run: |\n          openssl genrsa 2048\n", 8, "RSA", "use"),
    # Finding 10: the hash of the object whose id stands beside it is recorded; the hash of its signature is used.
    "id_signature": ("r.json", '{\n  "git_commit_signature_hash": "sha1",\n  "git_commit": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca"\n}\n', 2, "SHA1", "use"),
    "id_signature_after": ("r.json", '{\n  "git_commit": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca",\n  "git_commit_signature_hash": "sha1"\n}\n', 3, "SHA1", "use"),
    "id_signing": ("r.json", '{\n  "git_tag_signing_algorithm": "sha1",\n  "git_tag": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca"\n}\n', 2, "SHA1", "use"),
    "id_hmac": ("r.json", '{\n  "git_blob_hmac_algorithm": "sha1",\n  "git_blob": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca"\n}\n', 2, "SHA1", "use"),
    "id_hash": ("r.json", '{\n  "git_commit_id_algorithm": "sha1",\n  "git_commit": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca"\n}\n', 2, "SHA1", "mention"),
    "id_algorithm": ("r.json", '{\n  "git_commit": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca",\n  "git_commit_hash_algorithm": "sha1"\n}\n', 3, "SHA1", "mention"),
    "id_object_type": ("r.json", '{\n  "git-tree-hash-algorithm": "sha1",\n  "git-tree": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca"\n}\n', 2, "SHA1", "mention"),
    "id_format": ("r.json", '{\n  "git_object": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca",\n  "git_object_algorithm": "sha1"\n}\n', 3, "SHA1", "mention"),
}

# The inputs of the review, as it gives them: (file, text, the lines of its uses)
REPORT: dict[str, tuple[str, str, dict[int, str]]] = {
    "go": ("a.go", """package a
import (
	"crypto/rsa"
	"crypto/rand"
)
const g = `/api/*`
func f() {
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	sig, _ := rsa.SignPKCS1v15(rand.Reader, k, h, d)
	run(a /* n */, b)
}
""", {8: "RSA", 9: "RSA"}),
    "js": ("a.js", """const { ethers } = require("ethers");
const base = url.replace(/\\/*$/, "");
const w = ethers.Wallet.createRandom();
const s = await w.signMessage("x");
/* istanbul ignore next */ run();
""", {3: "ECDSA", 4: "ECDSA"}),
    "page": ("a.php", "<?php\n$p .= <<<EOF\n<script>\n/*\nit's\n*/\nx = md5(rot13(y));\n</script>\nEOF;\n", {7: "MD5"}),
    "page_quote": ("a.php", "<?php\n$p .= <<<EOF\n<p>it's here</p>\n<script>\nx = md5(rot13(y));\n</script>\n<p>don't</p>\nEOF;\n$z = sha1($a);\n", {5: "MD5", 9: "SHA1"}),
    "page_hash": ("a.php", "<?php\n$p .= <<<EOF\n<p>it's # here</p>\n<script>\nx = 'a'; y = md5('b' + y);\n</script>\nEOF;\n$z = sha1('a');\n", {5: "MD5", 8: "SHA1"}),
    "page_comment": ("a.php", "<?php\n$p .= <<<EOF\n<p>a /* b</p>\n<script src='a.js'></script>\n<script>\nx = md5(y);\n</script>\nEOF;\n$z = sha1($a);\n", {6: "MD5", 9: "SHA1"}),
    "page_string": ("a.php", "<?php\n$p = '<html><script>\nforge.pki.rsa.generateKeyPair(1024);\nx = md5(y);\n</script></html>';\n$z = sha1($a);\n", {3: "RSA", 4: "MD5", 6: "SHA1"}),
    "page_cpp": ("a.cc", 'const char p[] = R"(<html><script>\nforge.pki.rsa.generateKeyPair(1024);\nx = md5(y);\n</script></html>)";\n', {2: "RSA", 3: "MD5"}),
    "page_cs": ("a.cs", 'class A { string p = @"<html><script>\nforge.pki.rsa.generateKeyPair(1024);\nx = md5(y);\n</script></html>"; }\n', {3: "MD5"}),
    "js_probe": ("a.js", """const crypto = require('crypto');
const u = url.replace(/\\/*$/, "");
const h = crypto.createHash('md5').update(u).digest('hex');
run(a /* n */, b);
""", {3: "MD5"}),
}

# What the reader of the literals says where a file is cut off, or holds what only looks like a literal
ODD = [(".js", t) for t in (
    "`a${b", "`a${`b", "a`", "x = /a", "x = /[/]/ /* a */", "a++ / b /* c */ / d", "if (a) /b/.c()", "f(a) /b/ c", "}/b/.c", "<a/>/*c*/",
    "'a\\\nb/*'", "/* a", "`${{a:{}}}`/*b*/", "a.return /b/ c", "/a\\/*/", "`\\", "x = y /* c */ / z / 2", "return /* c */ /a*/", "'it", "/=/*a*/",
    "(/* a */)/b/")] + [
    (".go", "`a"), (".go", "'\\''`/*`"), (".rs", "'a '\\u{1F600}' r\"\\\" r##\"a\"#"), (".rs", "\"a"), (".rs", "/* /* */"),
    (".cpp", "R\"("), (".cpp", "LR\"a(b)a\""), (".cs", "@\"a"), (".cs", '""""a"""b""""'), (".kt", '"""a""""'), (".kt", "`a /* b`"),
    (".kt", '"${"${"a"}"}/*"'), (".swift", '##"a"#b"##'), (".php", "a 'b"), (".php", "<?php <<<A\nAB\n A"), (".php", "<?php // a ?> 'b <? 'c'"),
    (".php", "<?php #[A('b')]\n# c"), (".dart", "'''a'b'''"), (".groovy", "x = ~/a\\/*/"), (".py", "'''a\\'''#'''#"), (".py", "r'\\'#'"),
    (".txt", "/*"), (".java", "'\\u0022' \"\\\"/*\""), (".ts", "ж = `ю/*${я}` / 2")]


# Finding 7: more files left out than the result lists
LONG = {"a.py": "x = 1\n", **{f"node_modules/{n:03}{'é' if n % 2 else ''}.js": "" for n in range(60)}}


# A certificate over several lines is handed to an operation: the line that hands it over is the use.
_PEM = json.loads((FIXTURE.parent / "w16_narrowed.json").read_text(encoding="utf-8"))["files"]["twins/4/use/cert_alone/KeyTest.php"].split('"')[1]
HANDED = {name: ("a.php", f"<?php\n$pem = {text};\n{call}\n") for name, text, call in (
    ("public", f'"{_PEM}"', "$key = openssl_pkey_get_public($pem);"), ("old_name", f"'{_PEM}'", "$key = openssl_get_publickey($pem);"),
    ("verify", f'"{_PEM}"', "$ok = openssl_verify($data, $sig, $pem);"), ("x509", f'"{_PEM}"', "$cert = openssl_x509_read($pem);"),
    ("one_line", '"' + _PEM.replace("\n", "\\n") + '"', "$key = openssl_pkey_get_public($pem);"))}
HANDED |= {name: (path, text) for name, path, text in (
    ("cpp_namespace", "a.cc", f'#include <openssl/x509.h>\nNS_BEGIN\nnamespace {{\nstatic const char PEM[] = R"(\n{_PEM}\n)";\nauto c = CertFromPEM(PEM);\n'),
    ("cpp_name", "a.cc", f'#include <openssl/x509.h>\nstatic const char kCommonName[] = R"(\n{_PEM}\n)";\nauto c = CertFromPEM(kCommonName);\n'),
    ("cpp_bio", "a.cc", f'#include <openssl/x509.h>\nstatic const char PEM[] = R"({_PEM})";\nBIO *b = BIO_new_mem_buf(PEM, -1);\n'),
    ("cs_verbatim", "a.cs", f'class A {{\n  const string PEM = @"\n{_PEM}";\n  object c = X509Certificate2.CreateFromPem(PEM); }}\n'),
    ("rust_raw", "a.rs", f'const PEM: &str = r#"{_PEM}"#;\nfn f() {{ X509::from_pem(PEM).unwrap(); }}\n'))}


def documents() -> dict[str, tuple[str, str]]:
    """Every case the Rust engine is held to."""
    return {**{k: v for k, v in literal_cases().items() if k.endswith("/x")}, **{f"stays/{k}": v[:2] for k, v in STAYS.items()},
            **{f"jump/{k}": v for k, v in JUMPS.items()}, **{f"bound/{k}": ("a.py", v[0]) for k, v in BOUND.items()},
            **{f"named/{k}": v for k, v in NAMED.items()}, **{f"setting/{k}": v[:2] for k, v in SETTINGS.items()}, **{f"report/{k}": v[:2] for k, v in REPORT.items()},
            **{f"handed/{k}": v for k, v in HANDED.items()}}


# A line of over a megabyte: what stands before it, what is repeated, how often, what stands behind it.
LINE = ('const c=require("crypto");x="', "/* a */ b; ", 110_000, '";c.createHash("md5");\n')


def line(tmp: Path) -> list[Any]:
    result = scan(write(tmp, {"a.js": LINE[0] + LINE[1] * LINE[2] + LINE[3]}))
    return [result["verdict"], result["coverage_fingerprint"], result["coverage"].get("passes_not_finished")]


def read(ext: str, text: str) -> list[Any]:
    return [ext, text, [[s.start, s.end, s.kind, s.special] for s in literals.spans(text, ext)], literals.quiet(text.split("\n"), ext),
            literals.plain(text, ext), literals.without_comments(text, ext),
            literals.views(re.sub(r"[^\x00-\x7f]", "?", text), ext)[0]]


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        docs = answers(Path(d), documents())
        long = scan(write(Path(d) / "long", LONG))["coverage_fingerprint"]
        one_line = line(Path(d) / "line")
    texts = sorted({("." + path.rsplit(".", 1)[1], text) for path, text in documents().values()}) + ODD
    FIXTURE.write_text(json.dumps({"documents": docs, "long": {"files": LONG, "fingerprint": long}, "line": {"made_of": LINE, "said": one_line}, "literals": [read(*t) for t in texts]}, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
