"""W29: data given to a method or to a call that names its algorithm itself; the answer for a line whatever else the file holds; code
that cannot run and names bound again; the mode of a cipher through a field; a setting in a report. FAULTS read otherwise on the start
commit; TWINS must not change. `python tests/_cases_w29.py fixture` writes the answers the Rust twin is held to."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]
from _cases_w28 import places, rows, scan, write  # noqa: E402

FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w29.json"
U, M, N = "use", "mention", "not_established"
_PY = "import hashlib\nimport hmac\n\n\ndef f(k, m, name):\n    "
_JS = "const crypto = require('crypto');\n"
_JAVA = "import java.security.MessageDigest;\nimport javax.crypto.Mac;\nclass A { void f(String bits) throws Exception {\n    "
_CS = "using System.Security.Cryptography;\nclass A { void F(byte[] salt, byte[] d) {\n    "
_RB = "require 'openssl'\n"
_RS = "use sha2::{Digest, Sha256};\nfn f() {\n    "
_GO = 'package a\n\nimport "crypto/sha256"\n\nfunc f(d []byte) {\n\t'

# name: (file, text, line, [(algorithm, use, reason)] of source_code, [(algorithm, mode)] of the hash and cipher section)
Case = tuple[str, str, int, list[tuple[str, str, str]], list[tuple[str, "str | None"]]]
_MD5, _SHA1, _SHA256 = ("MD5", M, "text"), ("SHA1", M, "text"), ("SHA-256", None)
_DEAD, _BOUND, _RUN = ("MD5", M, "cannot_run"), ("MD5", M, "bound_again"), ("MD5", U, "operation")
_C = "#include <openssl/md5.h>\nvoid f(char *d, int n, char *out) {\n    "
_MD5_USE = ("MD5", U, "argument_of_an_operation")
_AES = "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\nfrom cryptography.hazmat.primitives.ciphers.algorithms import AES\n\n\n"
_FIELD = _AES + "class A:\n    def __init__(self, k):\n        self.alg = AES(k)\n\n    def e(self, iv):\n        return Cipher(self.alg, modes.CBC(iv)).encryptor()\n\n"
_FIELD_2 = _FIELD + "    def d(self, iv):\n        return Cipher(self.alg, modes.CBC(iv)).decryptor()\n"
FAULTS: dict[str, Case] = {
    # The rest of 1161: data chooses nothing
    "data_call": ("a.py", _PY + 'hashlib.sha256(b"md5")\n', 6, [_MD5], [_SHA256]),
    "data_call_md5": ("a.py", _PY + 'hashlib.md5(b"sha1")\n', 6, [("MD5", U, "operation"), _SHA1], [("MD5", None)]),
    "data_method": ("a.py", _PY + 'h = hashlib.sha256()\n    h.update(b"md5")\n', 7, [_MD5], []),
    "data_method_open": ("a.py", _PY + 'h = hashlib.new(name)\n    h.update(b"md5")\n', 7, [_MD5], []),
    "data_hmac_method": ("a.py", _PY + 'h = hmac.new(k, digestmod="sha256")\n    h.update(b"sha1")\n', 7, [_SHA1], []),
    "data_field": ("a.py", 'import hashlib\n\n\nclass A:\n    def __init__(self):\n        self.h = hashlib.sha256()\n\n    def add(self):\n        self.h.update(b"md5")\n', 9, [_MD5], []),
    "data_js_chain": ("a.js", _JS + "crypto.createHmac('sha256', k).update('sha1').digest('hex');\n", 2, [_SHA1], [("HMAC", None)]),
    "data_js_two": ("a.js", _JS + "crypto.createHash('sha256').update(a).update('md5');\n", 2, [_MD5], [_SHA256]),
    "data_js_name": ("a.js", _JS + "const h = crypto.createHash('sha256');\nh.update('md5');\n", 3, [_MD5], []),
    "data_java": ("A.java", _JAVA + 'MessageDigest md = MessageDigest.getInstance("SHA-256");\n    md.update("md5".getBytes());\n}}\n', 5, [_MD5], []),
    "data_java_chain": ("A.java", _JAVA + 'MessageDigest.getInstance("SHA-256").digest("md5".getBytes());\n}}\n', 4, [_MD5], [_SHA256]),
    "data_cs": ("a.cs", _CS + 'SHA256.HashData(Encoding.UTF8.GetBytes("md5"));\n}}\n', 3, [_MD5], [_SHA256]),
    "data_cs_method": ("a.cs", _CS + 'var h = SHA256.Create();\n    h.ComputeHash(Encoding.UTF8.GetBytes("md5"));\n}}\n', 4, [_MD5], []),
    "data_rust": ("a.rs", _RS + 'let mut h = Sha256::new();\n    h.update(b"md5");\n}\n', 4, [_MD5], []),
    "data_rust_call": ("a.rs", _RS + 'let d = Sha256::digest(b"md5");\n}\n', 3, [_MD5], [_SHA256]),
    "data_ruby": ("a.rb", _RB + "OpenSSL::Digest::SHA256.new.update('md5')\n", 2, [_MD5], [_SHA256]),
    # 1164: the mode through a field
    "field_mode": ("a.py", _FIELD_2, 7, [], [("AES", "cbc")]),
    "field_mode_imported": ("a.py", _FIELD_2.replace("modes.CBC", "CBC").replace("\n\n", "\nfrom cryptography.hazmat.primitives.ciphers.modes import CBC\n", 1), 7, [], [("AES", "cbc")]),
    "field_mode_named": ("a.py", _FIELD_2.replace("Cipher(self.alg, ", "Cipher(algorithm=self.alg, mode="), 7, [], [("AES", "cbc")]),
    "field_mode_size": ("a.py", _FIELD_2 + "\n    def n(self):\n        return self.alg.block_size\n", 7, [], [("AES", "cbc")]),
    "field_mode_two_classes": ("a.py", _FIELD_2 + "\n\nclass B:\n    def __init__(self, k):\n        self.alg = AES(k)\n\n    def e(self):\n        return Cipher(self.alg, modes.ECB())\n", 18, [], [("AES", "ecb")]),
    # 1163: a line is seen for what it says itself
    "alone_python": ("a.py", "def f(n):\n    return rc4_encrypt(n)\n", 2, [("RC4", N, "unknown_function")], []),
    "alone_js": ("a.js", "function f(n) {\n  return rc4_encrypt(n);\n}\n", 2, [("RC4", N, "unknown_function")], []),
    "type_in_a_text": ("a.rs", 'fn f(d: &[u8]) {\n    jose.rsa_sign(d);\n}\nconst T: &str = "jose: rsa::Key";\n', 2, [("RSA", N, "unknown_function")], []),
    # 1165: code that cannot run, names bound again
    "dead_if": ("a.py", "import hashlib\nif False:\n    hashlib.md5(b'a')\n", 3, [_DEAD], [("MD5", None)]),
    "dead_if_line": ("a.py", "import hashlib\nif False: hashlib.md5(b'a')\n", 2, [_DEAD], [("MD5", None)]),
    "dead_while": ("a.py", "import hashlib\nwhile False:\n    hashlib.md5(b'a')\n", 3, [_DEAD], [("MD5", None)]),
    "dead_after_return": ("a.py", _PY + "return k\n    hashlib.md5(m)\n", 7, [_DEAD], [("MD5", None)]),
    "dead_after_return_lines": ("a.py", _PY + "return (k,\n  m)\n    if m:\n        hashlib.md5(m)\n", 9, [_DEAD], [("MD5", None)]),
    "dead_after_raise": ("a.py", _PY + "raise ValueError(k)\n    hashlib.md5(m)\n", 7, [_DEAD], [("MD5", None)]),
    "dead_after_continue": ("a.py", _PY + "for x in k:\n        continue\n        hashlib.md5(m)\n", 8, [_DEAD], [("MD5", None)]),
    "dead_js_if": ("a.js", _JS + "if (false) {\n  crypto.createHash('md5');\n}\n", 3, [_DEAD], [("MD5", None)]),
    "dead_js_return": ("a.js", _JS + "function f(d) {\n  return d;\n  crypto.createHash('md5');\n}\n", 4, [_MD5_USE], [("MD5", None)]),       # W32: what stands behind a jump is not read in these two
    "dead_java": ("A.java", _JAVA + 'if (false) {\n    MessageDigest.getInstance("MD5");\n    }\n}}\n', 5, [_DEAD], [("MD5", None)]),
    "dead_c": ("a.c", _C + "return;\n    MD5(d, n, out);\n}\n", 4, [_RUN], [("MD5", None)]),
    "dead_go_if": ("a.go", _GO.replace("sha256", "md5") + "if false {\n\t\tmd5.Sum(d)\n\t}\n}\n", 7, [_DEAD], [("MD5", None)]),
    "dead_rust": ("a.rs", "use md5;\nfn f(d: &[u8]) {\n    return;\n    md5::compute(d);\n}\n", 4, [_DEAD], [("MD5", None)]),
    "bound_function": ("a.py", "from hashlib import md5\n\nmd5 = my_function\nmd5(b'a')\n", 4, [_BOUND], [("MD5", None)]),
    "bound_lambda": ("a.py", "from hashlib import md5\n\nmd5 = lambda d: d\nmd5(b'a')\n", 4, [_BOUND], [("MD5", None)]),
    "bound_parameter": ("a.py", "from hashlib import md5\n\n\ndef f(md5, d):\n    return md5(d)\n", 5, [("MD5", N, "unknown_function")], [("MD5", None)]),
    "bound_in_function": ("a.py", "from hashlib import md5\n\n\ndef f(d):\n    md5 = my_function\n    return md5(d)\n", 6, [_BOUND], [("MD5", None)]),
    "bound_module": ("a.py", "import hashlib\n\nhashlib = my_module\nhashlib.md5(b'a')\n", 4, [_BOUND], [("MD5", None)]),
    # The setting that names how Git computed the id beside it (cloudflare/circl's blob in a report of an interoperability corpus)
    "recorded_id": ("report.json", '{\n  "source": {\n    "fixed_file": "sign/a.go",\n    "fixed_git_blob_algorithm": "git_sha1",\n    "fixed_git_blob_sha": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca"\n  }\n}\n',
                    4, [("SHA1", M, "recorded_id")], []),
    "recorded_id_before": ("report.json", '{\n  "git_commit": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca",\n  "tags": [\n    "a"\n  ],\n  "git_commit_hash_algorithm": "sha1"\n}\n', 6, [("SHA1", M, "recorded_id")], [("SHA1", None)]),
}
TWINS: dict[str, Case] = {
    "setting_alone": ("a.json", '{\n  "git_blob_algorithm": "git_sha1",\n  "path": "a"\n}\n', 2, [("SHA1", U, "setting")], []),
    "setting_id_elsewhere": ("a.json", '{\n  "a": {\n    "git_blob_algorithm": "git_sha1"\n  },\n  "git_blob_sha": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca"\n}\n', 3, [("SHA1", U, "setting")], []),
    "setting_of_a_checksum": ("a.json", '{\n  "hash_algorithm": "sha1",\n  "hash": "0fcf450ef30cfc167775f1c938a20f2f027cf9ca"\n}\n', 2, [("SHA1", U, "setting")], [("SHA1", None)]),
    "setting_signature": ("a.json", '{\n  "signature_algorithm": "sha1WithRSAEncryption"\n}\n', 2, [("SHA1", U, "setting"), ("RSA", N, "no_operation_seen")], []),
    "field_two_modes": ("a.py", _FIELD + "    def d(self):\n        return Cipher(self.alg, modes.ECB())\n", 7, [], [("AES", None)]),
    "field_unknown_mode": ("a.py", _FIELD + "    def d(self, mode):\n        return Cipher(self.alg, mode)\n", 7, [], [("AES", None)]),
    "field_given_twice": ("a.py", _FIELD_2 + "\n    def r(self, k):\n        self.alg = make(k)\n", 7, [], [("AES", None)]),
    "field_of_the_class": ("a.py", _FIELD_2.replace("class A:\n", "class A:\n    alg = None\n\n"), 9, [], [("AES", None)]),
    "field_handed_on": ("a.py", _FIELD_2 + "\n    def g(self):\n        return self.alg\n", 7, [], [("AES", None)]),
    "field_from_outside": ("a.py", _FIELD_2 + "\n\ndef g(a):\n    return Cipher(a.alg, modes.ECB())\n", 7, [], [("AES", None)]),
    "field_in_a_subclass": ("a.py", _FIELD_2 + "\n\nclass B(A):\n    def g(self):\n        return Cipher(self.alg, modes.ECB())\n", 7, [], [("AES", None)]),
    "field_unused": ("a.py", _AES + "class A:\n    def __init__(self, k):\n        self.alg = AES(k)\n", 7, [], [("AES", None)]),
    "field_own_cipher": ("a.py", _FIELD_2.replace("import Cipher, algorithms, modes", "import modes\nfrom .own import Cipher"), 8, [], [("AES", None)]),
    "go_write": ("a.go", _GO + 'h := sha256.New()\n\th.Write([]byte("md5"))\n}\n', 7, [_MD5], []),
    "real_chain": ("a.js", _JS + "crypto.createHash('md5').update('md5');\n", 2, [_MD5_USE], [("MD5", None)]),
    "real_data_is_a_hash": ("a.py", _PY + 'h = hashlib.sha256()\n    h.update(hashlib.new("md5", m).digest())\n', 7, [_MD5_USE], [("MD5", None)]),
    "real_random_chosen": ("A.java", "import java.security.SecureRandom;\nclass A { SecureRandom f() throws Exception {\n    return SecureRandom.getInstance(\"SHA1PRNG\");\n}}\n", 3,
                           [("SHA1", U, "argument_of_an_operation")], [("CSPRNG", None)]),
    "unknown_object": ("a.py", _PY + 'k.update(b"md5")\n', 6, [("MD5", N, "argument")], []),
    "settings_update": ("a.py", _PY + 'k.update({"hash": "md5"})\n', 6, [("MD5", N, "argument")], []),
    "given_twice": ("a.py", _PY + 'h = hashlib.sha256()\n    h = k\n    h.update(b"md5")\n', 8, [_MD5_USE], []),
    "field_of_another": ("a.py", _PY + 'h = hashlib.sha256()\n    k.h.update(b"md5")\n', 7, [_MD5_USE], []),
    "runs_else": ("a.py", "import hashlib\nif False:\n    pass\nelse:\n    hashlib.md5(b'a')\n", 5, [_RUN], [("MD5", None)]),
    "runs_finally": ("a.py", _PY + "try:\n        return k\n    finally:\n        hashlib.md5(m)\n", 9, [_RUN], [("MD5", None)]),
    "runs_if_debug": ("a.py", "import hashlib\nif DEBUG:\n    hashlib.md5(b'a')\n", 3, [_RUN], [("MD5", None)]),
    "runs_after_a_branch": ("a.py", _PY + "if k:\n        return k\n    hashlib.md5(m)\n", 8, [_RUN], [("MD5", None)]),
    "runs_tabs": ("a.py", "import hashlib\ndef f(m):\n    if m:\n\treturn 1\n    hashlib.md5(m)\n", 5, [_RUN], [("MD5", None)]),
    "runs_in_a_text": ("a.py", _PY + 'x = """\n    return\n    """\n    hashlib.md5(m)\n', 9, [_RUN], [("MD5", None)]),
    "runs_do_while": ("a.c", _C + "do { n++; } while (0);\n    MD5(d, n, out);\n}\n", 4, [_RUN], [("MD5", None)]),
    "runs_label": ("a.c", _C + "if (n) goto out;\n    return;\nout:\n    MD5(d, n, out);\n}\n", 6, [_RUN], [("MD5", None)]),
    "runs_case": ("a.c", _C + "switch (n) { case 1: n = 2; return;\n    case 2: MD5(d, n, out); }\n}\n", 4, [_RUN], [("MD5", None)]),
    "runs_preprocessor": ("a.c", _C + "n++;\n#ifdef A\n    n = 1; return;\n#endif\n    MD5(d, n, out);\n}\n", 7, [_RUN], [("MD5", None)]),
    "runs_unbraced": ("a.c", _C + "if (n)\n        return;\n    MD5(d, n, out);\n}\n", 5, [_RUN], [("MD5", None)]),
    "runs_js_function": ("a.js", _JS + "function f(d) {\n  return g(d);\n  function g(x) { return crypto.createHash('md5'); }\n}\n", 4, [_MD5_USE], [("MD5", None)]),
    "bound_to_itself": ("a.py", "import hashlib\nmd5 = hashlib.md5\nmd5(b'a')\n", 3, [("MD5", N, "unknown_function")], []),
    "bound_after": ("a.py", "from hashlib import md5\n\nmd5(b'a')\nmd5 = my_function\n", 3, [_RUN], [("MD5", None)]),
    "bound_under_condition": ("a.py", "from hashlib import md5\n\nif FAST:\n    md5 = my_function\nmd5(b'a')\n", 5, [_RUN], [("MD5", None)]),
    "bound_to_a_call": ("a.py", "from hashlib import md5\n\nmd5 = make()\nmd5(b'a')\n", 4, [_RUN], [("MD5", None)]),
    "bound_to_a_wrapper": ("a.py", "import hashlib\nfrom hashlib import md5\n\n\ndef quick(d):\n    return hashlib.md5(d)\n\n\nmd5 = quick\nmd5(b'a')\n", 10, [_RUN], [("MD5", None)]),
    "bound_to_an_import": ("a.py", "from hashlib import md5\nfrom .fast import quick\n\nmd5 = quick\nmd5(b'a')\n", 5, [_RUN], [("MD5", None)]),
    "parameter_default": ("a.py", "import hashlib\nfrom hashlib import md5\n\n\ndef f(d, md5=hashlib.md5):\n    return md5(d)\n", 6, [_RUN], [("MD5", None)]),
    "parameter_object": ("a.py", "import hashlib\n\n\ndef f(hashlib, d):\n    return hashlib.md5(d)\n", 5, [_RUN], [("MD5", None)]),
}

_NAMES = '"rc4", "md5", "sha1", "rsa", "RSA", "ECDSA", "crypto", "jose"'
_LIST = {"py": f"NAMES = [{_NAMES}]", "rb": f"NAMES = [{_NAMES}]", "js": f"const NAMES = [{_NAMES}];", "go": f"var names = []string{{{_NAMES}}}",
         "java": f"class N {{ String[] names = {{{_NAMES}}}; }}", "cs": f"class N {{ string[] names = {{{_NAMES}}}; }}",
         "json": "", "c": f"static const char *names[] = {{{_NAMES}}};", "rs": f"const NAMES: [&str; 8] = [{_NAMES}];"}


def tails(path: str) -> dict[str, str]:
    """What is put behind the last line of a file: a comment, a list of names, a label. No row above it may change."""
    kind = path.rsplit(".", 1)[1]
    if kind == "json":
        return {}                                                       # nothing may stand behind the value
    mark = "#" if kind in ("py", "rb") else "//"
    return {"comment": f"{mark} uses RSA, ECDSA, MD5 and rc4 over TLS\n", "list": _LIST[kind] + "\n", "label": f'{mark} label: "TLS 1.2 with RSA"\n'}


def answers(tmp: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, (path, text, *_) in {**FAULTS, **TWINS}.items():
        result = scan(write(tmp / name, {path: text}))
        out[name] = {"files": {path: text}, "tails": tails(path), "rows": rows(result), "places": places(result), "open": result["symmetric"]["algorithm_not_established"],
                     "counts": [result["use_counts"], result["symmetric"]["use_counts"]]}
    return {"cases": out}


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        FIXTURE.write_text(json.dumps(answers(Path(d)), indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
