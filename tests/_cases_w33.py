"""W33, the third round of fixes of 0.64.0. `python tests/_cases_w33.py fixture` writes what Python says, which the Rust twin is held to.

LETTERS: names of algorithms with letters of two, three and four bytes beside them, in every kind of file that is read.
RAW: in each text every SHA-256 on a line with RUNS is a use in the `symmetric` section, whatever string stands before or behind it.
CONSTANTS: a constant that another file uses; what is said does not depend on the letters of its name.
PADDINGS: a padding of pyca/cryptography that is given once at the level of the file, and the line where it is an argument.
SQL: statements in strings over several lines, and the lines where the database computes a hash.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path[:0] = [str(HERE.parent / "src"), str(HERE)]

from _cases_w31 import answers, said  # noqa: E402
from _cases_w28 import scan, write  # noqa: E402

FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "w33.json"
Texts = dict[str, tuple[str, str]]

# -- Point 1: a letter that is not ASCII ------------------------------------------------------------------------------------------
# What stopped the scan on 619d40b, and its like: (file, text). In `.sh` and `.ini` it stopped 0.63.0 too.
EVERYDAY: Texts = {
    "tf": ("a.tf", 'resource "tls_private_key" "a" {\n  algorithm = "RSA" # за RSA\n}\n'),
    "yaml": ("a.yaml", "a: 1\nключ = rsa-2048\n"),
    "properties": ("a.properties", "ключ = rsa-2048\n"),
    "ini": ("a.ini", "ключ = rsa-2048\n"),
    "sh": ("a.sh", "openssl genrsa 2048 # ключ за rsa\n"),
    "docker": ("Dockerfile", "# за rsa\nRUN openssl genrsa 2048 # за rsa\n"),
    "ps1": ("a.ps1", "# за RSA\n$r = [System.Security.Cryptography.RSA]::Create(2048) # за RSA\n$İ = New-Object System.Security.Cryptography.DSACryptoServiceProvider\n"),
    "des_four_bytes": ("a.yaml", "a: 🔑des-cbc\nb: 密des3\nc: ßдdes\n"),
    "dotted_i_behind": ("a.swift", "x = 3desİ\ny = 3desı\nz = 3desж\n"),
    "dotted_i_before": ("a.conf", "a = İRSA\nb = ırsa\nc = жrsa\n"),
    "long_s": ("Containerfile", "ß ssl_ſecdhǅ_curve secp384r1;\n"),
    "dotted_i_in_a_word": ("a.sh", "ssh-keygen -t İ-X25519 -f k\n"),
    "a_type": ("a.rs", 'use sha2::{Digest, Sha256};\nfn f() {\n  let mut h = Sha256ж::new();\n  h.update(b"md5");\n}\n'),
}
EXT = (".adb .adoc .asc .bash .bat .c .cairo .cfg .cjs .cmake .cmd .cnf .conf .cpp .cs .csproj .dart .dts .env .fs .go .gotmpl .gradle .groovy .h .hs .html .in .inf .ini .ipynb "
       ".j2 .java .js .json .json5 .jsx .kt .lua .m .md .mk .move .php .pl .plist .pm .properties .proto .ps1 .py .pyx .rb .reg .rs .rst .scala .sh .sol .sql .swift .tcl .tf .tfvars "
       ".toml .tpl .ts .tsx .txt .vb .vcxproj .vue .vy .xml .yaml .yml .zone .zsh /Dockerfile /Makefile /Gemfile /sshd_config /nginx.conf /openssl.cnf /haproxy.cfg /krb5.conf").split()
LETTERS = ("ж", "ß", "é", "İ", "ı", "ſ", "ǅ", "密", "🔑", "за ", " 🔑")
NAMES = ("rsa", "RSA", "RSA-2048", "ecdsa", "des", "DES", "3des", "TripleDES", "md5", "MD5", "SHA-256", "prime256v1", "P-256", "dsa", "dh", "DH", "diffie-hellman", "X25519", "ec", "ecdh",
         "ML-KEM-768", "RC4", "schnorr", "RS256")
LINES = ("%s = %s", "%s: %s", "# %s %s", "// %s %s", '%s("%s");', 'x = "%s %s"', "openssl gen%s -out a 2048 # %s", "ssl_ecdh_curve %s; # %s", "%s.generate(%s)", 'getInstance("%s"); // %s', "ssh-keygen -t %s -f %s")


def letters(per_kind: int = 3) -> dict[str, dict[str, str]]:
    """Trees of files: a letter on, one and two characters before or behind a name."""
    rng = random.Random(64)

    def word() -> str:
        name, letter, far = rng.choice(NAMES), rng.choice(LETTERS), rng.choice(("", "", "-", "_", " ", "a", "ab", "1"))
        return letter + far + name if rng.random() < .5 else name + far + letter
    trees: dict[str, dict[str, str]] = {}
    for n, ext in enumerate(EXT):
        for i in range(per_kind):
            text = "".join(rng.choice(LINES) % (word(), rng.choice(NAMES) if rng.random() < .5 else word()) + "\n" for _ in range(3))
            trees.setdefault(str(n // 16), {})[f"d{n}_{i}{ext}" if ext[0] == "/" else f"f{n}_{i}{ext}"] = text
    return trees


# ext: (the file that gives the constant, the file that uses it), `%s` its name
CONSTANTS: dict[str, tuple[str, str]] = {
    "js": ('const %s = "RSA-OAEP";\nmodule.exports = { %s };\n', 'const { %s } = require("./a");\nfunction f(k, d) { return crypto.subtle.encrypt({ name: %s }, k, d); }\n'),
    "py": ('%s = "ES256"\nOTHER = "%s"\n', "import jwt\nfrom a import %s\n\ndef f(p, k):\n    return jwt.encode(p, k, algorithm=%s)\n"),
    "go": ('package a\n\nconst %s = "RS256"\n// %s\n', "package a\n\nfunc f(k any) { sign(k, %s); use(%s) }\n"),
    "java": ('class A {\n  public static final String %s = "SHA256withRSA"; // %s\n}\n', "class B {\n  void f() throws Exception { java.security.Signature.getInstance(A.%s); } // %s\n}\n"),
    "ts": ('export const %s = { kem: "ML-KEM-768" };\nexport const B = "%s";\n', 'import { %s } from "./a";\nencapsulate(%s.kem);\n'),
    "c": ('#define %s "ML-KEM-768"\n/* %s */\n', "void f(void) { EVP_PKEY_CTX_new_from_name(0, %s, 0); } /* %s */\n"),
}
NAMED = ("ALG_NAMED__", "ALG_NAMEDжш", "ALG_NAMED密ß")


def named() -> dict[str, dict[str, str]]:
    return {f"{ext}/{n}": {f"a.{ext}": a % (name, name), f"b.{ext}": b % (name, name)} for ext, (a, b) in CONSTANTS.items() for n, name in enumerate(NAMED)}


# A field with a letter for a name, `x.ρ`, in another file does not read a constant named `_`.
_BLANKS: dict[str, tuple[str, str]] = {
    "go": ('package a\n\nimport "crypto/mldsa"\n\nvar (\n\ttestMLDSA44Cert = parse(a, b)\n\ttestMLDSA44Key, _ = testMLDSA44Cert.PrivateKey.(*mldsa.PrivateKey)\n)\n', "package a\n\nfunc f(x, y *K) {\n\tx.%s = y.%s\n}\n"),
    "py": ('ALG_NAMED, _ = "ES256", 1\n_ = "RS256"\n', "def f(x, y):\n    x.%s = y.%s\n"),
    "js": ('const [ALG_NAMED, _] = ["ES256", 1];\nconst _ = "RS256";\n', "function f(x, y) { x.%s = y.%s; }\n"),
    "cs": ('class A {\n  const string ALG_NAMED = "ES256", _ = "RS256";\n}\n', "class B { void F(K x, K y) { x.%s = y.%s; } }\n"),
    "java": ('class A {\n  static final String _ = "SHA256withRSA";\n}\n', "class B { void f(K x, K y) { x.%s = y.%s; } }\n"),
    "rb": ('ALG_NAMED, _ = "ES256", 1\n_ = "RS256"\n', "def f(x, y)\n  x.%s = y.%s\nend\n"),
    "c": ('static const char *_ = "ML-KEM-768";\n', "void f(K x, K y) { x.%s = y.%s; }\n"),
}
BLANK = {f"{ext}/{n}": {f"a.{ext}": a, f"b.{ext}": b % (n, n)} for ext, (a, b) in _BLANKS.items() for n in ("r", "ρ", "_")}


# -- Point 2: strings in a row --------------------------------------------------------------------------------------------------
# language: (file, head, the call with its string, the hash that runs, tail, the forms of a string)
_FORMS: dict[str, tuple[str, str, str, str, str, tuple[tuple[str, str], ...]]] = {
    "rs": ("a.rs", "fn f(d: &[u8]) {\n", "  g(%s);\n", "  sha2::Sha256::digest(d); // RUNS\n", "}\n", (('"', '"'), ('r#"', '"#'), ('br##"', '"##'), ('r"', '"'))),
    "swift": ("a.swift", "import CryptoKit\nfunc f(d: Data) {\n", "  g(%s)\n", "  let h = SHA256.hash(data: d) // RUNS\n", "}\n", (('"', '"'), ('#"', '"#'), ('##"', '"##'), ('"""\n', '\n"""'))),
    "cpp": ("a.cpp", "#include <openssl/sha.h>\nvoid f(unsigned char *d, unsigned char *o) {\n", "  g(%s);\n", "  SHA256(d, 1, o); // RUNS\n", "}\n",
            (('"', '"'), ('R"(', ')"'), ('R"x(', ')x"'), ('u8R"##(', ')##"'))),
    "cs": ("a.cs", "using System.Security.Cryptography;\nclass A { void F(byte[] d) {\n", "  G(%s);\n", "  SHA256.HashData(d); // RUNS\n", "} }\n",
           (('"', '"'), ('"""', '"""'), ('"""\n', '\n"""'), ('$$"""', '"""'), ('@"', '"'))),
    "kt": ("a.kt", "import java.security.MessageDigest\nfun f(d: ByteArray) {\n", "  g(%s)\n", '  MessageDigest.getInstance("SHA-256").digest(d) // RUNS\n', "}\n", (('"', '"'), ('"""', '"""'), ('"""\n', '\n"""'))),
    "scala": ("a.scala", "import java.security.MessageDigest\nobject A { def f(d: Array[Byte]) = {\n", "  g(%s)\n", '  MessageDigest.getInstance("SHA-256").digest(d) // RUNS\n', "} }\n",
              (('"', '"'), ('"""', '"""'), ('s"""', '"""'))),
    "java": ("a.java", "import java.security.MessageDigest;\nclass A { void f(byte[] d) throws Exception {\n", "  g(%s);\n", '  MessageDigest.getInstance("SHA-256").digest(d); // RUNS\n', "} }\n",
             (('"', '"'), ('"""\n', '\n"""'))),
}
_HELD = ("id", "#fff", "a // b", "it's", "## a", '{"id": 9}', "a /* b")


def raw() -> Texts:
    out = {"found": ("a.rs", 'use sha2::{Sha256, Digest};\nfn f(d: &[u8]) {\n  g(r#"id"#);\n  let h = Sha256::digest(d); // RUNS\n  let m = md5::compute(d);\n  let c = "#fff";\n}\n')}
    out["swift_quote"] = ("a.swift", 'import CryptoKit\nfunc f(d: Data) {\n  g(#"""#)\n  let h = SHA256.hash(data: d) // RUNS\n  let c = ##"""a"""##\n  let i = SHA256.hash(data: d) // RUNS\n}\n')
    out["swift_lines"] = ("a.swift", 'import CryptoKit\nfunc f(d: Data) {\n  g(#"""\n  a " b\n  """#)\n  let h = SHA256.hash(data: d) // RUNS\n  let c = "#"\n}\n')
    for lang, (path, head, call, runs, tail, forms) in _FORMS.items():
        for a, (begin, end) in enumerate(forms):
            for b, (begin2, end2) in enumerate(forms):
                for i, held in enumerate(_HELD):
                    one, two = held if begin != '"' or '"' not in held else "id", _HELD[(i + 1 + a + b) % len(_HELD)]
                    two = two if '"' not in two or begin2 not in ('"', 'r"', '@"') else "#"
                    one = one if '"' not in one or begin not in ('r"', '@"') else "#"
                    out[f"{lang}_{a}_{b}_{i}"] = (path, head + call % (begin + one + end) + runs + call % (begin2 + two + end2) + runs + tail)
    return out


# -- Point 3: a padding with a name ---------------------------------------------------------------------------------------------
_OPEN = "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding\n"
_GIVEN = _OPEN + "_PADDING = padding.PKCS1v15()\n_SHA256 = hashes.SHA256()\n"
_MGF = "mgf=padding.MGF1(hashes.SHA256()), "


def _method(name: str, line: str) -> str:
    return f"class V:\n    def {name}(self, m, s):\n        {line}\n"


# name: (text, the lines where RSA is used)
PADDINGS: dict[str, tuple[str, set[int]]] = {
    "verify": (_GIVEN + _method("verify", "self._pubkey.verify(s, m, _PADDING, _SHA256)"), {7}),
    "sign": (_GIVEN + _method("sign", "return self._key.sign(m, _PADDING, _SHA256)"), {7}),
    "encrypt": (_GIVEN + _method("encrypt", "return self._key.encrypt(m, _PADDING)"), {7}),
    "decrypt": (_GIVEN + _method("decrypt", "return self._key.decrypt(m, _PADDING)"), {7}),
    "function": (_GIVEN + "def verify(pub, m, s):\n    pub.verify(s, m, _PADDING, _SHA256)\n", {6}),
    "another_method": (_GIVEN + _method("check", "self._pubkey.verify(s, m, _PADDING, _SHA256)"), {7}),
    "by_name": (_GIVEN + _method("verify", "self._pubkey.verify(s, m, padding=_PADDING, algorithm=_SHA256)"), {7}),
    "pss": (_OPEN + f"_PADDING = padding.PSS({_MGF}salt_length=32)\n" + _method("verify", "self._key.verify(s, m, _PADDING, hashes.SHA256())"), {3}),
    "oaep": (_OPEN + f"_PADDING = padding.OAEP({_MGF}algorithm=hashes.SHA256(), label=None)\n" + _method("decrypt", "return self._key.decrypt(m, _PADDING)"), {3}),
    "module_as": ("from cryptography.hazmat.primitives.asymmetric import padding as _p\n_PADDING = _p.PKCS1v15()\n" + _method("verify", "self._k.verify(s, m, _PADDING, h)"), {5}),
    "class_imported": ("from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15\n_PADDING = PKCS1v15()\n" + _method("verify", "self._k.verify(s, m, _PADDING, h)"), {5}),
    # Controls: the name is another thing there, or is not used.
    "other_value": (_OPEN + "_PADDING = b'x'\n" + _method("verify", "self._k.verify(s, m, _PADDING)"), set()),
    "other_library": ("from mylib import padding\n_PADDING = padding.PKCS1v15()\n" + _method("verify", "self._k.verify(s, m, _PADDING)"), set()),
    "other_padding": ("from cryptography.hazmat.primitives import padding\nfrom cryptography.hazmat.primitives.asymmetric import padding as ap\n_PADDING = padding.PKCS7(128)\n_R = ap.PKCS1v15()\n"
                      + _method("encrypt", "return self._k.encrypt(m, _PADDING)"), set()),
    "given_twice": (_GIVEN + "_PADDING = None\n" + _method("verify", "self._k.verify(s, m, _PADDING)"), set()),
    "parameter": (_GIVEN + "class V:\n    def verify(self, m, s, _PADDING):\n        self._k.verify(s, m, _PADDING)\n", set()),
    "shadowed": (_GIVEN + _method("verify", "_PADDING = None\n        self._k.verify(s, m, _PADDING)"), set()),
    "in_a_comment": (_GIVEN + _method("verify", "self._k.verify(s, m)  # _PADDING"), set()),
    "in_a_string": (_GIVEN + _method("verify", "self._k.verify(s, m, '_PADDING')"), set()),
    "unused": (_GIVEN, set()),
    "other_call": (_GIVEN + _method("show", "self._k.show(m, _PADDING)"), set()),
}


# -- SQL in a string over several lines -----------------------------------------------------------------------------------------
# What the database computes is a use, as 0.63.0 said for these strings, also where only a part of the statement stands in the string.
_ROWS = "INSERT INTO users VALUES\n  (1, 'Иван ж', MD5('x')),\n  (2, '密', SHA1('y'));"
_STRINGS = {"php": ("a.php", '<?php\n$q = "%s";\n'), "cs": ("a.cs", 'class A {\n string Q() { return @"%s"; } }\n'),
            "rs": ("a.rs", 'fn f() {\n  c.execute("%s"); }\n'), "cpp": ("a.cpp", 'void f() {\n  run(R"(%s)"); }\n')}
SQL: dict[str, tuple[str, str, set[int]]] = {
    "php": ("a.php", f'<?php\n$q = "{_ROWS}";\n', {3, 4}),
    "php_single": ("a.php", "<?php\n$q = 'UPDATE users SET a = 1,\n  p = MD5(\"x\")';\n", {3}),
    "php_heredoc": ("a.php", f"<?php\n$q = <<<SQL\n{_ROWS}\nSQL;\n", {4, 5}),
    "php_nowdoc": ("a.php", f"<?php\n$q = <<<'SQL'\n{_ROWS}\nSQL;\n", {4, 5}),
    "php_put_in": ("a.php", "<?php\n$q = \"INSERT INTO u VALUES\n  (1,'{$a}',MD5('x'),'{$b}x.jpg'),\n  (2,'{$a['k']}',MD5('y'),'z');\";\n", {3, 4}),
    "php_part": ("a.php", "<?php\n$q .= \"\n  AND p = MD5('x')\";\n", {3}),
    "php_select": ("a.php", "<?php\n$q = \"SELECT\n  MD5('x')\";\n", {3}),
    "php_hmac": ("a.php", "<?php\n$q = \"SELECT\n  hmac('x', 'k', 'sha1')\";\n", {3}),
    "cs": ("a.cs", f'class A {{ void F() {{ var q = @"{_ROWS}"; c.Run(q); }} }}\n', {2, 3}),
    "cs_put_in": ("a.cs", f'class A {{ void F() {{ var q = $@"{_ROWS}"; c.Run(q); }} }}\n', {2, 3}),
    "rs": ("a.rs", f'fn f() {{ c.execute("{_ROWS}"); }}\n', {2, 3}),
    "cpp": ("a.cpp", f'void f() {{ run(R"({_ROWS})"); }}\n', {2, 3}),
    "cpp_named": ("a.cpp", f'void f() {{ run(R"sql({_ROWS})sql"); }}\n', {2, 3}),
    **{f"part_{k}": (path, text % "\n  AND MD5(CONCAT(id, email)) = 'x'", {3}) for k, (path, text) in _STRINGS.items()},
    **{f"begins_{k}": (path, text % '\n  MD5(a.email) AS h,\n  b.c', {3}) for k, (path, text) in _STRINGS.items()},
    **{f"function_{k}": (path, text % 'CREATE OR REPLACE FUNCTION h(t text) RETURNS text AS $f$\nBEGIN\n  RETURN md5(t);\nEND $f$', {4}) for k, (path, text) in _STRINGS.items()},
    **{f"sql_server_{k}": (path, text % "SELECT * FROM u\n  WHERE h = CONVERT(varchar(32), HASHBYTES('MD5', @e), 2)", {3}) for k, (path, text) in _STRINGS.items()},
    **{f"oracle_{k}": (path, text % "SELECT\n  STANDARD_HASH(CONCAT(a, LOWER(b)), 'SHA1') FROM u", {3}) for k, (path, text) in _STRINGS.items()},
    **{f"of_a_part_{k}": (path, text % "\n  AND p = encode(digest(x, 'sha1'), 'hex')", {3}) for k, (path, text) in _STRINGS.items()},
    **{f"semicolon_{k}": (path, text % "SELECT\n  digest(a || ';' || b || ')', 'sha1') FROM t", {3}) for k, (path, text) in _STRINGS.items()},
    **{f"long_{k}": (path, text % ("SELECT\n  digest(" + "coalesce(a_column, '') ||\n" * 20 + "'z', 'sha1') FROM t"), {23}) for k, (path, text) in _STRINGS.items()},
    **{f"hash_{k}": (path, text % "SELECT\n  HASH('MD5', x, 1), ASYMMETRIC_SIGN('RSA', d, @k, 'SHA1') FROM t", {3}) for k, (path, text) in _STRINGS.items()},
    **{f"dbms_crypto_{k}": (path, text % 'BEGIN\n  m := DBMS_CRYPTO.MAC(x, DBMS_CRYPTO.HMAC_MD5, k);\nEND;', {3}) for k, (path, text) in _STRINGS.items()},
    "cpp_cut": ("a.cpp", 'void f() {\n  run(R"(\n AND token = MD5()" + t + R"())"); }\n', {3}),
    "php_cut": ("a.php", '<?php\n$q = "\n  AND p = MD5(" . $x . ")";\n', {3}),
    # Controls
    **{f"page_{k}": (path, text % '<h1>Security</h1>\n<p>Please select a stronger function than md5() or sha1() where you can.</p>', set()) for k, (path, text) in _STRINGS.items()},
    **{f"in_a_list_{k}": (path, text % "INSERT INTO algorithms VALUES\n  ('MD5'), ('SHA1')", set()) for k, (path, text) in _STRINGS.items()},
    **{f"behind_a_comment_{k}": (path, text % 'SELECT a /* MD5(a) */,\n  b /* MD5(b) */ FROM t', set()) for k, (path, text) in _STRINGS.items()},
    **{f"in_a_comment_{k}": (path, text % 'SELECT a\n  /* MD5(a) */ FROM t', set()) for k, (path, text) in _STRINGS.items()},
}
# A name in quotes that is not settled: never a mention.
UNSETTLED: dict[str, tuple[str, str, int]] = {
    **{f"key_{k}": (path, text % 'CREATE ASYMMETRIC KEY k\n  WITH ALGORITHM = RSA_2048', 3) for k, (path, text) in _STRINGS.items()},
    **{f"setting_{k}": (path, text % "SET a = 1;\n  SET password_encryption = 'md5'", 3) for k, (path, text) in _STRINGS.items()},
    **{f"using_{k}": (path, text % "ALTER TABLE t MODIFY (c\n  ENCRYPT USING '3DES168')", 3) for k, (path, text) in _STRINGS.items()},
    **{f"pgp_{k}": (path, text % "SELECT\n  pgp_sym_encrypt(x, 'k', 'cipher-algo=3des') FROM t", 3) for k, (path, text) in _STRINGS.items()},
    **{f"unknown_{k}": (path, text % "SELECT\n  my_sum(x, 'md5') FROM t", 3) for k, (path, text) in _STRINGS.items()},
}
# A string of JavaScript that goes on behind a backslash.
CONTINUED = {f"{ext}_{n}": (f"a.{ext}", f'db.query("INSERT INTO users VALUES \\{end}  (1, MD5(\'x\'))");{end}let c = f("a");{end}') for ext in ("js", "ts") for n, end in (("lf", "\n"), ("crlf", "\r\n"))}


def documents(tmp: Path) -> dict[str, Any]:
    return {**{f"everyday/{n}": d for n, d in answers(tmp / "e", EVERYDAY).items()}, **{f"raw/{n}": d for n, d in answers(tmp / "r", raw()).items()},
            **{f"padding/{n}": d for n, d in answers(tmp / "p", {n: ("a.py", c[0]) for n, c in PADDINGS.items()}).items()},
            **{f"letters/{n}": {"files": files, "said": said(scan(write(tmp / "l" / n, files)))} for n, files in letters().items()},
            **{f"names/{n}": {"files": files, "said": said(scan(write(tmp / "n" / n, files)))} for n, files in named().items()},
            **{f"blank/{n}": {"files": files, "said": said(scan(write(tmp / "b" / n, files)))} for n, files in BLANK.items()},
            **{f"sql/{n}": d for n, d in answers(tmp / "q", {n: c[:2] for n, c in SQL.items()}).items()},
            **{f"unsettled/{n}": d for n, d in answers(tmp / "u", {n: c[:2] for n, c in UNSETTLED.items()}).items()},
            **{f"continued/{n}": d for n, d in answers(tmp / "c", CONTINUED).items()}}


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        FIXTURE.write_text(json.dumps(documents(Path(d)), ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
