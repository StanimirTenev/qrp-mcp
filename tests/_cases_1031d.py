"""Fourth set of inputs of row 1031, shared with the Rust twin (crates/qrpscan/tests/fixtures/row1031d.json): bodies in JavaScript,
TypeScript, Python and Kotlin; public libraries that tools/operation_libraries.json names; objects that only hold a name; and the label
on the rows of the hash and cipher section. name -> (files, the file and the line looked at, the family, what `use` must be).
Each shape that is no use has a twin with the same words that is one.
Run as a script this writes the fixture, with the Python engine's answers."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/row1031d.json"
M, U, N = "mention", "use", "not_established"

JS = "import { rsaVerify } from './keys.js'\nimport { generateKeyPairSync } from 'crypto'\ngenerateKeyPairSync('rsa', { modulusLength: 2048 })\nexport const ok = rsaVerify(key, sig)\n"
PY = "from keys import rsa_verify\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\nok = rsa_verify(k, sig)\n"
KT = "import java.security.KeyPairGenerator\n\nfun f(k: Key): Boolean {\n    val g = KeyPairGenerator.getInstance(\"RSA\")\n    return rsaVerify(k)\n}\n"
GO_TYPE = "package a\n\nimport (\n\t\"crypto\"\n\t\"crypto/rsa\"\n)\n\nfunc f(k any, d, s []byte) (name string, err error) {\n\tswitch pub := k.(type) {\n\tcase *rsa.PublicKey:\n\t\t%s\n\t}\n\treturn\n}\n"
CIPHERS = "import hashlib\nimport hmac\n"


def _js(body: str, file: str = "keys.js") -> tuple:
    return {"a.js": JS.replace("./keys.js", "./" + file), file: body}, "a.js", 4, "RSA"


def _py(body: str) -> tuple:
    return {"a.py": PY, "keys.py": body}, "a.py", 4, "RSA"


def _kt(body: str) -> tuple:
    return {"a.kt": KT, "b.kt": body}, "a.kt", 5, "RSA"


def _go(library: str, line: str) -> tuple:
    return {"a.go": f"package a\n\nimport (\n\t\"crypto/ed25519\"\n\t\"{library}\"\n)\n\nfunc f() {{\n\t{line}\n\ted25519.GenerateKey(nil)\n}}\n"}, "a.go", 9


def _sym(text: str, line: int, family: str) -> tuple:
    return {"a.py": text}, "a.py", line, family


CASES = {
    # JavaScript and TypeScript
    "js_reaches": (*_js("import crypto from 'crypto'\nexport function rsaVerify(k, s) {\n  return crypto.verify('sha256', data, k, s)\n}\n"), U),
    "js_reaches_twin": (*_js("export function rsaVerify(k, s) {\n  return other.verify(k, s)\n}\n"), N),
    "js_arrow": (*_js("const { createVerify } = require('crypto')\nexport const rsaVerify = (k, s) => createVerify('RSA-SHA256').verify(k, s)\n"), U),
    "js_arrow_twin": (*_js("export const rsaVerify = (k, s) => sent.push(k, s)\n"), N),
    "js_given": (*_js("const c = require('crypto')\nexports.rsaVerify = function (k, s) {\n  return c.createVerify('RSA-SHA256').verify(k, s)\n}\n"), U),
    "js_two_deep": (*_js("import { createVerify } from 'node:crypto'\nfunction inner(k, s) { return createVerify('RSA-SHA256').verify(k, s) }\nexport async function rsaVerify(k, s) {\n  return inner(k, s)\n}\n"), U),
    "ts_reaches": (*_js("import * as jose from 'jose'\nexport async function rsaVerify(k: Key, s: string): Promise<boolean> {\n  return jose.jwtVerify(s, k)\n}\n", "keys.ts"), U),
    "js_computes": (*_js("export function rsaVerify(k, s) {\n  let r = 1n\n  for (let e = k.e; e > 0n; e >>= 1n) { if (e & 1n) r = (r * s) % k.n; s = (s * s) % k.n }\n  return r\n}\n"), U),
    "js_idle": (*_js("export function rsaVerify(k, s) {\n  return k !== null && s !== null\n}\n"), M),
    "js_throws": (*_js("export function rsaVerify(k, s) {\n  throw new Error('not here')\n}\n"), N),
    "js_template": (*_js("export function rsaVerify(k, s) {\n  return s === `${sign(k)}`\n}\n"), N),
    "js_minified": (*_js("const c=require('crypto');" + "var a=1;" * 300 + "function rsaVerify(k,s){return k===s}\n"), N),
    "js_outside": ({"a.js": JS.replace("./keys.js", "some-package"), "b.js": "export function rsaVerify(k, s) {\n  return k === s\n}\n"}, "a.js", 4, "RSA", N),
    # Python
    "py_reaches": (*_py("from cryptography.hazmat.primitives.asymmetric import padding\nimport jwt\n\n\ndef rsa_verify(k, s):\n    \"\"\"Whether it holds.\"\"\"\n    return jwt.decode(s, k, algorithms=['RS256'])\n"), U),
    "py_reaches_twin": (*_py("import other\n\n\ndef rsa_verify(k, s):\n    return other.decode(s, k)\n"), N),
    "py_computes": (*_py("def rsa_verify(k, s):\n    m = pow(s, k.e, k.n)\n    return m == k.m\n"), U),
    "py_formats": (*_py("def rsa_verify(k, s):\n    a = '%s' % k\n    b = '%s' % s\n    return a == b\n"), M),
    "py_idle": (*_py("def rsa_verify(k, s):\n    # signs nothing: rsa.sign(k)\n    return k is not None and len(s) == 256\n"), M),
    "py_abstract": (*_py("def rsa_verify(k, s):\n    raise NotImplementedError\n"), N),
    "py_one_line": (*_py("import jwt\n\n\ndef rsa_verify(k, s): return jwt.decode(s, k)\n\n\ndef after():\n    return 1\n"), U),
    # Kotlin
    "kt_reaches": (*_kt("import java.security.Signature\n\nfun rsaVerify(k: Key): Boolean {\n    val s = Signature.getInstance(\"SHA256withRSA\")\n    return s.verify(k)\n}\n"), U),
    "kt_expression": (*_kt("import java.security.Signature\n\nfun rsaVerify(k: Key): Boolean = Signature.getInstance(\"SHA256withRSA\").verify(k)\n"), U),
    "kt_expression_twin": (*_kt("fun rsaVerify(k: Key): Boolean = sent.add(k)\n"), N),
    "kt_idle": (*_kt("fun rsaVerify(k: Key): Boolean {\n    return k != null\n}\n"), M),
    "kt_declared": (*_kt("interface V {\n    fun rsaVerify(k: Key): Boolean\n}\n"), N),
    # Libraries by name
    "lib_nkeys": (*_go("github.com/nats-io/nkeys", "kp, _ := nkeys.CreatePairWithAlg(p, nkeys.AlgEd25519)"), "Ed25519", U),
    "lib_nkeys_twin": (*_go("example.com/x/pairs", "kp, _ := pairs.CreatePairWithAlg(p, pairs.AlgEd25519)"), "Ed25519", N),
    "lib_age": (*_go("filippo.io/age", "id, _ := age.GenerateX25519Identity()"), "X25519", U),
    "lib_age_twin": (*_go("example.com/x/old", "id, _ := old.GenerateX25519Identity()"), "X25519", N),
    "lib_openiddict": ({"A.cs": "class A {\n  void F(RSA key) {\n    options.AddSigningKey(new RsaSecurityKey(key));\n    var k = RSA.Create(2048);\n  }\n}\n"}, "A.cs", 3, "RSA", U),
    "lib_go_sum": ({"a.go": "package a\n\nimport \"crypto/sha1\"\n\nfunc f(b []byte) [20]byte {\n\treturn sha1.Sum(b)\n}\n"}, "a.go", 6, "SHA1", U),
    # Objects that only hold a name or parameters
    "holds_mechanism_cpp": ({"a.cpp": "void f() {\n    auto m = RSA_SignMechanism(CKM_RSA_PKCS);\n    RSA_generate_key_ex(r, 2048, e, 0);\n}\n"}, "a.cpp", 2, "RSA", N),
    "holds_mechanism_cpp_twin": ({"a.cpp": "void f() {\n    RSA_sign(NID_sha256, m, 32, s, &n, k);\n    RSA_generate_key_ex(r, 2048, e, 0);\n}\n"}, "a.cpp", 2, "RSA", U),
    "holds_constants_cpp": ({"a.cpp": "void f() {\n    MlDsaConstants mode(m);\n    OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);\n}\n"}, "a.cpp", 2, "ML-DSA", N),
    # After round 1: an operation that writes its result as text, and a branch by the key's type
    "writes_result": ({"A.java": "class A {\n    static String encryptMD5ToString(String s) {\n        return hex(encryptMD5(s.getBytes()));\n    }\n    static byte[] encryptMD5(byte[] b) throws Exception {\n        return MessageDigest.getInstance(\"MD5\").digest(b);\n    }\n    String f(String s) {\n        return encryptMD5ToString(s);\n    }\n}\n"}, "A.java", 9, "MD5", U),
    "writes_result_twin": ({"a.c": "void f(void) {\n    RSA_generate_key_ex(r, 2048, e, 0);\n    s = rsa_signature_to_string(sig);\n}\n"}, "a.c", 3, "RSA", M),
    "go_key_type": ({"a.go": GO_TYPE % "err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, d, s)"}, "a.go", 10, "RSA", N),
    "go_key_type_twin": ({"a.go": GO_TYPE % 'name = "RSA"'}, "a.go", 10, "RSA", M),
    "key_method": ({"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa_key = load()\ns = rsa_key.sign(data, pad, h)\n"}, "a.py", 3, "RSA", U),
    "key_method_twin": ({"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nfrom keys import load\nrsa_key = load()\ns = rsa_key.sign(data)\n",
                         "keys.py": "class K:\n    def sign(self, data):\n        return self.agent.ask(data)\n"}, "a.py", 4, "RSA", N),
    # The hash and cipher section
    "sym_call": (*_sym(CIPHERS + "d = hashlib.sha256(b).digest()\n", 3, "SHA-256"), U),
    "sym_option": (*_sym(CIPHERS + "m = make(b, digestmod=hashlib.sha256)\n", 3, "SHA-256"), U),
    "sym_table": (*_sym(CIPHERS + "HASHES = {'a': hashlib.sha256}\n", 3, "SHA-256"), N),
    "sym_called_later": (*_sym(CIPHERS + "digest = hashlib.sha256\nx = digest(b)\n", 3, "SHA-256"), U),
    "sym_ssh_table": ({"a.js": "const NAMES = {\n  'aes128-cbc': info('aes-128-cbc', 16),\n}\nshow(NAMES)\n"}, "a.js", 2, "AES", M),
    "sym_ssh_option": ({"a.js": "connect({\n  algorithms: { cipher: ['aes128-cbc'] },\n})\n"}, "a.js", 2, "AES", U),
    "sym_setting": ({"sshd.conf": "Ciphers aes256-ctr\n"}, "sshd.conf", 1, "AES", U),
}


def write(root: Path) -> None:
    for name, (files, *_) in CASES.items():
        for file, text in files.items():
            path = root / name / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")


def rows(root: Path) -> dict[str, list[dict]]:
    from qrp_mcp.scan import scan_directory
    out: dict[str, list[dict]] = {}
    for name, (_, file, line, family, _) in CASES.items():
        result = scan_directory(root / name, symmetric=True)
        evidence = {**result["evidence"], "symmetric": result["symmetric"]["places"]}
        out[name] = [r for v in evidence.values() for r in v if isinstance(r, dict) and r.get("path") == file
                     and r.get("line") == line and r.get("algorithm") == family]
    return out


if __name__ == "__main__":
    import os
    import tempfile
    os.environ["QRP_ENGINE"] = "python"
    with tempfile.TemporaryDirectory() as d:
        write(Path(d))
        got = rows(Path(d))
    FIXTURE.write_text(json.dumps({n: {"files": c[0], "file": c[1], "line": c[2], "family": c[3], "use": c[4], "rows": [[r["use"], r["use_reason"]] for r in got[n]]}
                                   for n, c in CASES.items()}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    for n, c in CASES.items():
        if {r["use"] for r in got[n]} != {c[4]}:
            print(n, "wants", c[4], "got", [(r["use"], r["use_reason"]) for r in got[n]])
